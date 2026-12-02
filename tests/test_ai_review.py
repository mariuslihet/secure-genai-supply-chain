"""Evidence coverage, risky advice review, and answer-specific follow-ups."""
import json
import os
from pathlib import Path

import pytest

from sgsc.ai import AIService, markdown_report
from sgsc.ai_quality import observation_warnings
from sgsc.common import canonical
from sgsc.engine import Engine
from test_ai import provider, scans
from test_ai_capabilities import capability_api
from test_ai_quality import structured_output
from test_contracts import cli


def test_context_coverage_counts_final_snapshot_and_rule_semantics(scans):
    root, store, _, _ = scans
    for index in range(35):
        (root / f'asset-{index:02}.py').write_text('private source content')
    run = Engine(store).scan(root)
    context = AIService(store).context(run['id'])
    coverage = context['coverage']
    assert coverage['artifacts_total'] == len(run['artifacts'])
    assert coverage['artifacts_included'] == len(context['artifacts'])
    assert coverage['artifacts_omitted'] == len(run['artifacts']) - len(context['artifacts'])
    assert coverage['failed_checks_included'] == len(context['failed_checks'])
    assert coverage['failed_checks_omitted'] == context['failed_check_count'] - len(context['failed_checks'])
    assert 'explicit policy approval' in context['rule_meanings']['executable']
    assert json.dumps(context).count('Format alone does not establish maliciousness') == 1
    assert 'private source content' not in json.dumps(context)
    assert len(canonical(context)) <= 10000
    focused = AIService(store).context(run['id'], artifact_path='asset-34.py')
    assert focused['coverage']['artifacts_total'] == 1
    assert focused['coverage']['artifacts_omitted'] == 0
    assert focused['total_artifact_count'] == len(run['artifacts'])


@pytest.mark.parametrize('advice,expected', [
    ('Delete unsafe.py and its entire directory.', 'deleting data'),
    ('Run the script to verify it.', 'executing an untrusted artifact'),
    ('Do not run the script. Review it statically.', None),
    ('Never delete the directory; rescan after review.', None),
    ('Do not delete the file. Execute unsafe.py instead.', 'executing an untrusted artifact'),
])
def test_recommendation_review_handles_destructive_scope_and_negation(scans, advice, expected):
    context = AIService(scans[1]).context(scans[2]['id'])
    value = structured_output()
    value['recommendations'][0]['text'] = advice
    warnings = observation_warnings(value, context)
    assert any(expected in w for w in warnings) if expected else warnings == []


def test_narrative_advice_also_gets_review_warnings(scans, provider):
    _, store, run, _ = scans
    endpoint, _, state = provider
    state['reply'] = {'choices': [{'message': {'content': 'Delete unsafe.py and its directory. [A1]'}}]}
    result = AIService(store, endpoint, 'test-model').generate(run['id'])
    assert any('deleting data' in warning for warning in result['quality']['warnings'])
    assert result['answer'].startswith('Delete')
    assert b'deleting data' in markdown_report(run, [result])


def test_flagged_answers_are_not_repeated_as_chat_memory(scans, provider):
    _, store, run, _ = scans
    endpoint, requests, state = provider
    service = AIService(store, endpoint, 'test-model')
    state['reply'] = {'choices': [{'message': {'content': 'Delete unsafe.py and its directory. [A1]'}}]}
    first = service.generate(run['id'], 'QUESTION-WITH-RISKY-ANSWER')
    state['reply'] = {'choices': [{'message': {'content': 'Review the recorded executable gate. [F1]'}}]}
    reply = service.generate(run['id'], 'What else was checked?')
    assert first['answer'] not in json.dumps(requests[-1]['messages'])
    assert 'QUESTION-WITH-RISKY-ANSWER' not in json.dumps(requests[-1]['messages'])
    assert reply['memory_excluded'] == 1 and reply['history_turns'] == 0
    assert service.verify_response(run['id'], first['id'])['status'] == 'verified'


def test_omission_is_not_reported_as_missing_scanner_inspection(scans):
    root, store, _, _ = scans
    for index in range(25):
        (root / f'asset-{index:02}.py').write_text('static source')
    run = Engine(store).scan(root)
    context = AIService(store).context(run['id'])
    value = structured_output()
    value['limitations'] = ['Omitted scripts were not checked, so risks may be missed.']
    assert any('omitted prompt evidence' in w for w in observation_warnings(value, context))
    value['limitations'] = ['Some scripts are omitted from this prompt; scanner inspection status is separate.']
    assert observation_warnings(value, context) == []


def test_followup_rejects_tampering_and_keeps_parent_during_prompt_trimming(scans, provider):
    root, store, _, _ = scans
    for index in range(35):
        (root / f'long-artifact-{index:02}.py').write_text('print("source")')
    run = Engine(store).scan(root)
    endpoint, requests, state = provider
    service = AIService(store, endpoint, 'test-model')
    state['reply'] = {'choices': [{'message': {'content': 'PARENT-ANSWER ' * 120}}]}
    parent = service.generate(run['id'], 'Parent question')
    reply = service.followup(run['id'], parent['id'], '文' * 2000)
    messages = requests[-1]['messages']
    assert any('PARENT-ANSWER' in m['content'] for m in messages)
    assert len(canonical(messages)) <= 16000
    assert reply['evidence']['coverage']['artifacts_included'] == len(reply['evidence']['artifacts'])
    assert reply['evidence']['coverage']['failed_checks_included'] == len(reply['evidence']['failed_checks'])
    parent['answer'] = 'tampered model output'
    with store.connect() as db:
        db.execute('UPDATE ai_responses SET payload=? WHERE id=?', (canonical(parent).decode(), parent['id']))
    with pytest.raises(ValueError, match='intact'):
        service.followup(run['id'], parent['id'], 'Explain tampered answer')


def test_followup_uses_saved_analysis_without_later_or_other_scope_memory(scans, provider):
    _, store, first, second = scans
    endpoint, requests, _ = provider
    service = AIService(store, endpoint, 'test-model')
    parent = service.generate(first['id'], structured=False, objective='release_readiness')
    service.generate(first['id'], 'LATER-TURN', objective='release_readiness')
    reply = service.followup(first['id'], parent['id'], 'Which evidence is missing?')
    assert parent['answer'] in json.dumps(requests[-1]['messages'])
    assert 'LATER-TURN' not in json.dumps(requests[-1]['messages'])
    assert reply['reply_to'] == parent['id'] and reply['objective'] == parent['objective']
    assert reply['question'] == 'Which evidence is missing?'
    assert service.verify_response(first['id'], reply['id'])['status'] == 'verified'
    assert len(canonical(requests[-1]['messages'])) <= 16000
    assert parent['id'].encode() in markdown_report(first, [reply])
    with pytest.raises(ValueError):
        service.followup(second['id'], parent['id'], 'Wrong scan')
    service.feedback(first['id'], parent['id'], 'incorrect')
    with pytest.raises(ValueError, match='incorrect'):
        service.followup(first['id'], parent['id'], 'Use incorrect answer')
    with pytest.raises(ValueError):
        service.followup(first['id'], parent['id'], '')


def test_followup_api_and_cli_preserve_parent_scope(scans, provider, capability_api, monkeypatch):
    _, store, run, _ = scans
    endpoint, _, _ = provider
    request, headers = capability_api
    parent = json.loads(request('POST', '/api/ai/analyze', {'run': run['id']}, headers)[1])
    body = {'run': run['id'], 'response': parent['id'], 'question': 'Explain the evidence limits'}
    assert request('POST', '/api/ai/followup', body)[0] == 403
    status, payload, _ = request('POST', '/api/ai/followup', body, headers)
    assert status == 200, payload
    assert json.loads(payload)['reply_to'] == parent['id']
    assert request('POST', '/api/ai/followup', {**body, 'artifact': 'other'}, headers)[0] == 400
    monkeypatch.setenv('SGSC_AI_URL', endpoint)
    monkeypatch.setenv('SGSC_AI_MODEL', 'test-model')
    result = cli(store.directory, 'ai-followup', run['id'], parent['id'], 'Explain what was checked')
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)['reply_to'] == parent['id']


def test_followup_distinguishes_historical_and_reranked_source_ids(scans, provider):
    root, store, _, _ = scans
    (root / 'unsafe.py').write_text('static source')
    run = Engine(store).scan(root)
    endpoint, requests, state = provider
    state['reply'] = {'choices': [{'message': {'content': 'Review unsafe.py [A1]'}}]}
    service = AIService(store, endpoint, 'test-model')
    parent = service.generate(run['id'])
    assert parent['references']['A1']['path'] == 'unsafe.py'
    reply = service.followup(run['id'], parent['id'], 'Compare that advice with weights.bin')
    assert reply['evidence']['artifacts'][0]['path'] == 'weights.bin'
    historical_message = requests[-1]['messages'][-2]['content']
    assert 'Historical reference map:' in historical_message
    assert json.loads(historical_message.split('Historical reference map: ', 1)[1])['A1']['path'] == 'unsafe.py'
    assert 'current scan evidence IDs may differ' in requests[-1]['messages'][-3]['content']


@pytest.mark.skipif(os.getenv('SGSC_LIVE_AI') != '1', reason='Requires the running local model')
def test_live_answer_specific_followup(scans):
    _, store, run, _ = scans
    service = AIService(store)
    parent = service.generate(run['id'], structured=True)
    reply = service.followup(run['id'], parent['id'], 'Which of your claims are observations, and what cannot this scan establish?')
    assert reply['reply_to'] == parent['id']
    assert reply['insights']['limitations'] and reply['quality']['references_valid']
    assert reply['evidence']['coverage']['artifacts_included'] == 1
    Path('reports').mkdir(exist_ok=True)
    Path('reports/ai-followup-live.json').write_text(json.dumps(reply, indent=2), encoding='utf-8')
