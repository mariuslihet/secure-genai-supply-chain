import json
import os
import uuid
from pathlib import Path

import pytest

from sgsc.ai import AIService, AIUnavailable, evidence, markdown_report
from sgsc.ai_quality import parse_structured_answer, source_catalog, observation_warnings
from sgsc.common import canonical, digest
from sgsc.engine import Engine
from test_ai import provider, scans
from test_ai_capabilities import capability_api
from test_contracts import cli


def structured_output():
    return {'observations': [{'text': 'unsafe.py has an executable finding.', 'sources': ['A1', 'F1']}],
            'recommendations': [{'text': 'Review the source statically before approval.', 'sources': ['F1']}],
            'limitations': ['Static metadata does not prove malicious behavior.']}


def test_structured_answers_references_and_usage(scans, provider):
    _, store, run, _ = scans
    endpoint, requests, state = provider
    value = structured_output()
    state['reply'] = {'choices': [{'message': {'content': json.dumps(value)}, 'finish_reason': 'stop'}],
                      'usage': {'prompt_tokens': 123, 'completion_tokens': 45}}
    service = AIService(store, endpoint, 'test-model')
    result = service.generate(run['id'], structured=True)
    assert result['insights'] == value
    assert result['quality']['structured'] and result['quality']['references_valid']
    assert result['references']['A1']['path'] == 'unsafe.py'
    assert result['performance']['input_tokens'] == 123 and result['performance']['output_tokens'] == 45
    assert result['performance']['seconds'] >= 0
    assert requests[0]['response_format']['json_schema']['schema']['required'] == ['observations', 'recommendations', 'limitations']
    references = requests[0]['response_format']['json_schema']['schema']['properties']['observations']['items']['properties']['sources']['items']['enum']
    assert set(references) == set(source_catalog(result['evidence']))
    assert result['prompt_digest'] == digest(requests[0]['messages'])
    assert service.verify_response(run['id'], result['id'])['status'] == 'verified'


@pytest.mark.parametrize('bad', ['not JSON', '{}', '[]',
    json.dumps({'observations': [], 'recommendations': [], 'limitations': []}),
    json.dumps({'observations': [{'text': 'Claim', 'sources': ['Z99']}], 'recommendations': [{'text': 'Review', 'sources': []}], 'limitations': ['Unknown']}),
    json.dumps({'observations': [{'text': 'Claim', 'sources': []}], 'recommendations': [{'text': 'Review', 'sources': []}], 'limitations': ['Unknown']})])
def test_invalid_structured_answers_never_save_substitutes(scans, provider, bad):
    _, store, run, _ = scans
    endpoint, _, state = provider
    state['reply'] = {'choices': [{'message': {'content': bad}}]}
    service = AIService(store, endpoint, 'test-model')
    with pytest.raises(AIUnavailable):
        service.generate(run['id'], structured=True)
    assert service.history(run['id']) == []


def test_inline_unknown_refs_and_secret_text_are_handled(scans, provider):
    _, store, run, _ = scans
    endpoint, _, state = provider
    service = AIService(store, endpoint, 'test-model')
    value = structured_output()
    value['observations'][0]['text'] += ' [Z99]'
    state['reply'] = {'choices': [{'message': {'content': json.dumps(value)}}]}
    with pytest.raises(AIUnavailable):
        service.generate(run['id'], structured=True)
    value = structured_output()
    value['recommendations'][0]['text'] = 'Do not share api_key=privatevalue'
    state['reply'] = {'choices': [{'message': {'content': json.dumps(value)}}]}
    result = service.generate(run['id'], structured=True)
    assert 'privatevalue' not in result['answer'] and 'privatevalue' not in json.dumps(result['insights'])
    state['reply'] = {'choices': [{'message': {'content': 'Unverified answer [Z99]'}}]}
    result = service.generate(run['id'])
    assert result['quality']['unknown_sources'] == ['Z99']
    assert not result['quality']['references_valid']


def test_observation_review_warnings_use_scan_facts(scans, provider):
    _, store, run, _ = scans
    endpoint, _, state = provider
    value = structured_output()
    value['observations'][0]['text'] = 'unsafe.py is likely malicious and has 1 byte. The scan verdict is passed.'
    state['reply'] = {'choices': [{'message': {'content': json.dumps(value)}}]}
    result = AIService(store, endpoint, 'test-model').generate(run['id'], structured=True)
    assert len(result['quality']['warnings']) == 3
    assert result['quality']['references_valid']
    assert 'likely malicious' in result['answer']
    report = markdown_report(run, [result]).decode('utf-8')
    assert 'Model claims requiring review' in report and 'Referenced scan evidence' in report
    assert 'contradicts the recorded scan verdict' in report
    value['observations'][0]['text'] = 'unsafe.py has 14 bytes. This does not establish malicious behavior.'
    assert observation_warnings(value, result['evidence']) == []


def test_question_retrieval_reaches_artifacts_outside_default_window(scans):
    root, store, _, _ = scans
    for index in range(35):
        (root / f'artifact-{index:02}.bin').write_bytes(b'very-private-content')
    run = Engine(store).scan(root)
    target = 'artifact-34.bin'
    assert target not in {a['path'] for a in evidence(run)['artifacts']}
    context = AIService(store).context(run['id'], question='Explain artifact-34.bin')
    assert context['artifacts'][0]['path'] == target
    assert context['truncated'] and len(canonical(context)) <= 10000
    assert 'very-private-content' not in json.dumps(context)
    assert source_catalog(context)['A1']['path'] == target


def test_conversation_isolation_and_regeneration_history(scans, provider):
    _, store, run, _ = scans
    endpoint, requests, _ = provider
    service = AIService(store, endpoint, 'test-model')
    service.generate(run['id'], 'ORIGINAL-THREAD')
    conversation = str(uuid.uuid4())
    first = service.generate(run['id'], 'NEW-THREAD', conversation=conversation)
    assert 'ORIGINAL-THREAD' not in json.dumps(requests[-1]['messages'])
    service.generate(run['id'], 'LATER-FOLLOWUP', conversation=conversation)
    assert 'NEW-THREAD' in json.dumps(requests[-1]['messages'])
    regenerated = service.regenerate(run['id'], first['id'])
    assert regenerated['regenerated_from'] == first['id'] and regenerated['conversation'] == conversation
    assert regenerated['id'] != first['id'] and regenerated['seed'] != first['seed']
    assert 'LATER-FOLLOWUP' not in json.dumps(requests[-1]['messages'])
    assert first['answer'] not in json.dumps(requests[-1]['messages'])
    assert regenerated['history_turns'] == 0
    assert len(service.history(run['id'])) == 4
    for bad in ('invalid', None, [], 123):
        with pytest.raises(ValueError):
            service.generate(run['id'], 'question', conversation=bad)
    with pytest.raises(ValueError):
        service.generate(run['id'], structured='true')


def test_tampered_response_cannot_be_regenerated(scans, provider):
    _, store, run, _ = scans
    endpoint, requests, _ = provider
    service = AIService(store, endpoint, 'test-model')
    result = service.generate(run['id'], 'original question')
    result['question'] = 'altered question'
    with store.connect() as db:
        db.execute('UPDATE ai_responses SET payload=? WHERE id=?', (canonical(result).decode(), result['id']))
    with pytest.raises(ValueError):
        service.regenerate(run['id'], result['id'])
    assert len(requests) == 1


def test_prompt_budget_keeps_current_question_and_marks_truncation(scans, provider):
    root, store, _, _ = scans
    for index in range(35):
        (root / f'long-artifact-{index}.py').write_text('print("source")')
    run = Engine(store).scan(root)
    endpoint, requests, state = provider
    state['reply'] = {'choices': [{'message': {'content': 'previous answer ' * 500}}]}
    service = AIService(store, endpoint, 'test-model')
    for index in range(4):
        service.generate(run['id'], ('history question ' + str(index) + ' ') * 80)
    question = '文' * 2000
    result = service.generate(run['id'], question)
    assert len(canonical(requests[-1]['messages'])) <= 16000
    assert requests[-1]['messages'][-1]['content'] == question
    assert result['truncated_evidence']


def test_quality_http_api_and_regeneration_permissions(scans, provider, capability_api):
    _, _, run, _ = scans
    _, _, state = provider
    request, headers = capability_api
    value = structured_output()
    state['reply'] = {'choices': [{'message': {'content': json.dumps(value)}}]}
    conversation = str(uuid.uuid4())
    status, payload, _ = request('POST', '/api/ai/chat', {'run': run['id'], 'question': 'Explain unsafe.py', 'structured': True, 'conversation': conversation}, headers)
    assert status == 200, payload
    result = json.loads(payload)
    body = {'run': run['id'], 'response': result['id']}
    assert request('POST', '/api/ai/regenerate', body)[0] == 403
    status, payload, _ = request('POST', '/api/ai/regenerate', body, headers)
    assert status == 200 and json.loads(payload)['regenerated_from'] == result['id']
    assert request('POST', '/api/ai/regenerate', {**body, 'command': 'bad'}, headers)[0] == 400
    assert request('GET', '/api/runs/' + run['id'] + '/ai/evidence?q=unsafe.py')[0] == 200
    assert request('POST', '/api/ai/chat', {'run': run['id'], 'question': 'Explain', 'structured': 'true'}, headers)[0] == 400
    assert request('POST', '/api/ai/chat', {'run': run['id'], 'question': 'Explain', 'conversation': 'bad'}, headers)[0] == 400


def test_structured_cli_and_regeneration(scans, provider, monkeypatch):
    _, store, run, _ = scans
    endpoint, _, state = provider
    monkeypatch.setenv('SGSC_AI_URL', endpoint)
    monkeypatch.setenv('SGSC_AI_MODEL', 'test-model')
    state['reply'] = {'choices': [{'message': {'content': json.dumps(structured_output())}}]}
    result = cli(store.directory, 'analyze', run['id'], '--structured')
    assert result.returncode == 0, result.stderr
    analysis = json.loads(result.stdout)
    assert analysis['insights']['observations']
    conversation = str(uuid.uuid4())
    result = cli(store.directory, 'chat', run['id'], 'Explain unsafe.py', '--structured', '--conversation', conversation)
    assert result.returncode == 0, result.stderr
    original = json.loads(result.stdout)
    result = cli(store.directory, 'ai-regenerate', run['id'], original['id'])
    assert result.returncode == 0, result.stderr
    regenerated = json.loads(result.stdout)
    assert regenerated['regenerated_from'] == original['id'] and regenerated['conversation'] == conversation


@pytest.mark.skipif(os.getenv('SGSC_LIVE_AI') != '1', reason='Requires the running local model')
def test_live_structured_source_references(scans):
    _, store, run, clean = scans
    result = AIService(store).generate(run['id'], 'Why was unsafe.py flagged? Give a short factual observation and a safe next step.', structured=True)
    assert result['insights']['observations']
    assert result['quality']['references_valid'] and result['quality']['has_references']
    assert all(claim['sources'] for claim in result['insights']['observations'])
    assert 'unsafe.py' in result['answer']
    Path('reports').mkdir(exist_ok=True)
    Path('reports/ai-structured-live.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    passed = AIService(store).generate(clean['id'], 'Summarize the recorded result for weights.bin and its evidence limits.', structured=True)
    assert passed['quality']['references_valid'] and passed['quality']['has_references']
    assert set(passed['references']).issubset(source_catalog(passed['evidence']))
    assert 'F1' not in passed['references']
