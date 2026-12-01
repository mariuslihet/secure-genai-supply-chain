import json
import os
from pathlib import Path

import pytest

from sgsc.ai import AIService, AIUnavailable, AIBusy, markdown_report
from sgsc.ai_quality import parse_structured_answer, response_schema, source_catalog
from sgsc.engine import Engine
from test_ai import provider, scans
from test_ai_capabilities import capability_api
from test_ai_quality import structured_output
from test_contracts import cli


def plan_output():
    value = structured_output()
    value['recommendations'][0]['verification'] = 'Repeat the static scan and confirm the executable finding has been addressed through approved policy.'
    return value


def test_safe_richer_evidence_and_objective_ranking(scans):
    root, store, _, _ = scans
    for index in range(25):
        (root / f'asset-{index:02}.bin').write_bytes(b'local bytes')
    (root / 'z-dataset.jsonl').write_text('\n'.join(json.dumps({'feature': 1}) for _ in range(12)))
    run = Engine(store).scan(root, deterministic=True)
    service = AIService(store)
    context = service.context(run['id'], objective='data_quality')
    assert context['artifacts'][0]['path'] == 'z-dataset.jsonl'
    summary = context['artifacts'][0]['dataset_summary']
    assert summary['rows'] == 12 and summary['duplicate_rows'] >= 1
    assert 'schema_hash' in summary
    assert context['integrity']['determinism'] == {'checked': True, 'passed': True}
    assert context['integrity']['signature'] == {'checked': False, 'passed': None}
    assert context['checks_summary']['blocking'] >= 1
    assert source_catalog(context)['I1']['policy_digest'] == run['policy_digest']
    raw = json.dumps(context)
    assert 'numeric' not in raw and 'config_fields' not in raw and str(root) not in raw
    for bad in ('unknown', None, []):
        with pytest.raises(ValueError):
            service.context(run['id'], objective=bad)


def test_remediation_has_cited_verification_and_preserves_verdict(scans, provider):
    _, store, run, _ = scans
    endpoint, requests, state = provider
    state['reply'] = {'choices': [{'message': {'content': json.dumps(plan_output())}}]}
    service = AIService(store, endpoint, 'test-model')
    result = service.generate(run['id'], structured=True, objective='remediation')
    assert result['objective'] == 'remediation'
    assert result['insights']['recommendations'][0]['verification']
    assert 'Verify:' in result['answer']
    assert store.run(run['id']) == run
    assert service.verify_response(run['id'], result['id'])['status'] == 'verified'
    schema = requests[0]['response_format']['json_schema']['schema']
    assert 'verification' in schema['properties']['recommendations']['items']['required']
    assert schema['properties']['recommendations']['items']['properties']['sources']['minItems'] == 1
    with pytest.raises(ValueError):
        service.generate(run['id'], objective='remediation')
    value = plan_output()
    value['recommendations'][0]['verification'] = ''
    with pytest.raises(ValueError):
        parse_structured_answer(json.dumps(value), result['evidence'])


def test_unsafe_execution_criteria_are_flagged_without_hidden_execution(scans, provider):
    _, store, run, _ = scans
    endpoint, requests, state = provider
    value = plan_output()
    value['recommendations'][0]['verification'] = 'Run the script in a controlled environment.'
    state['reply'] = {'choices': [{'message': {'content': json.dumps(value)}}]}
    result = AIService(store, endpoint, 'test-model').generate(run['id'], structured=True, objective='remediation')
    assert any('executing an untrusted artifact' in warning for warning in result['quality']['warnings'])
    assert result['insights']['recommendations'][0]['verification'] == value['recommendations'][0]['verification']
    assert store.run(run['id']) == run and len(requests) == 1
    value = plan_output()
    value['recommendations'][0]['sources'] = []
    with pytest.raises(ValueError):
        parse_structured_answer(json.dumps(value), result['evidence'])


def test_objectives_isolate_memory_and_regenerate_original_objective(scans, provider):
    _, store, run, _ = scans
    endpoint, requests, _ = provider
    service = AIService(store, endpoint, 'test-model')
    service.generate(run['id'], 'SECURITY-MARKER')
    data = service.generate(run['id'], 'DATA-QUALITY-MARKER', objective='data_quality')
    assert 'SECURITY-MARKER' not in json.dumps(requests[-1]['messages'])
    service.generate(run['id'], 'Data follow-up', objective='data_quality')
    assert 'DATA-QUALITY-MARKER' in json.dumps(requests[-1]['messages'])
    regenerated = service.regenerate(run['id'], data['id'])
    assert regenerated['objective'] == 'data_quality' and regenerated['regenerated_from'] == data['id']


def test_incorrect_feedback_changes_future_memory_without_editing_answer(scans, provider):
    _, store, run, _ = scans
    endpoint, requests, _ = provider
    service = AIService(store, endpoint, 'test-model')
    first = service.generate(run['id'], 'OLD-QUESTION')
    original = json.loads(json.dumps(first))
    service.feedback(run['id'], first['id'], 'incorrect', 'Unsupported claim; api_key=privatevalue')
    second = service.generate(run['id'], 'New question')
    assert first['answer'] not in json.dumps(requests[-1]['messages'])
    assert 'OLD-QUESTION' not in json.dumps(requests[-1]['messages'])
    assert second['history_turns'] == 0
    assert service.history(run['id'])[0] == original
    assert service.verify_response(run['id'], first['id'])['status'] == 'verified'
    saved = service.feedback_history(run['id'])[first['id']]
    assert saved['rating'] == 'incorrect' and 'privatevalue' not in saved['note']
    assert b'User feedback: incorrect' in markdown_report(run, service.history(run['id']), service.feedback_history(run['id']))
    service.feedback(run['id'], first['id'], 'helpful', 'Reviewed again')
    service.generate(run['id'], 'Third question')
    assert 'OLD-QUESTION' in json.dumps(requests[-1]['messages'])
    assert service.feedback_history(run['id'])[first['id']]['rating'] == 'helpful'
    assert store.audit_valid()


def test_feedback_validation_and_audit_failure(scans, provider):
    _, store, run, other = scans
    endpoint, _, _ = provider
    service = AIService(store, endpoint, 'test-model')
    record = service.generate(run['id'])
    for bad in ('unknown', [], None):
        with pytest.raises(ValueError):
            service.feedback(run['id'], record['id'], bad)
    for note in ('x' * 1001, []):
        with pytest.raises(ValueError):
            service.feedback(run['id'], record['id'], 'helpful', note)
    with pytest.raises(ValueError):
        service.feedback(other['id'], record['id'], 'helpful')
    with store.log.open('ab') as stream:
        stream.write(b'audit damage')
    with pytest.raises(ValueError):
        service.feedback(run['id'], record['id'], 'helpful')


def test_warmup_and_loaded_model_metadata(scans, provider):
    _, store, run, _ = scans
    endpoint, requests, state = provider
    service = AIService(store, endpoint, 'test-model', 'ollama')
    assert service.status()['loaded'] is True
    state['reply'] = {'model': 'test-model', 'done': True, 'response': ''}
    result = service.warmup()
    assert result['loaded'] is True and result['seconds'] >= 0
    assert requests[-1] == {'model': 'test-model', 'prompt': '', 'stream': False, 'keep_alive': '10m'}
    assert service.history(run['id']) == []
    assert any(e['event'] == 'ai_warmup' for e in store.audit_events()['events'])
    state['reply'] = {'error': 'missing model'}
    with pytest.raises(AIUnavailable):
        service.warmup()
    service.lock.acquire()
    try:
        with pytest.raises(AIBusy):
            service.warmup()
    finally:
        service.lock.release()
    assert AIService(store, endpoint, 'test-model', 'llamacpp').warmup()['loaded'] is True


def test_new_http_controls_and_cli(scans, provider, capability_api, monkeypatch):
    _, store, run, _ = scans
    endpoint, _, state = provider
    request, headers = capability_api
    state['reply'] = {'choices': [{'message': {'content': json.dumps(plan_output())}}]}
    status, payload, _ = request('POST', '/api/ai/analyze', {'run': run['id'], 'structured': True, 'objective': 'remediation'}, headers)
    assert status == 200, payload
    record = json.loads(payload)
    body = {'run': run['id'], 'response': record['id'], 'rating': 'incorrect', 'note': 'Review needed'}
    assert request('POST', '/api/ai/feedback', body)[0] == 403
    assert request('POST', '/api/ai/feedback', body, headers)[0] == 200
    report = json.loads(request('GET', '/api/runs/' + run['id'] + '/report')[1])
    assert report['ai_feedback'][record['id']]['rating'] == 'incorrect'
    assert json.loads(request('GET', '/api/runs/' + run['id'] + '/ai/feedback')[1])[record['id']]['rating'] == 'incorrect'
    assert request('POST', '/api/ai/warmup', {})[0] == 403
    assert request('POST', '/api/ai/warmup', {}, headers)[0] == 200
    assert request('POST', '/api/ai/warmup', {'model': 'other'}, headers)[0] == 400
    monkeypatch.setenv('SGSC_AI_URL', endpoint)
    monkeypatch.setenv('SGSC_AI_MODEL', 'test-model')
    result = cli(store.directory, 'ai-feedback', run['id'], record['id'], '--rating', 'helpful')
    assert result.returncode == 0, result.stderr
    result = cli(store.directory, 'analyze', run['id'], '--structured', '--objective', 'remediation')
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)['objective'] == 'remediation'


@pytest.mark.skipif(os.getenv('SGSC_LIVE_AI') != '1', reason='Requires the running local model')
def test_live_remediation_plan_and_warmup(scans):
    _, store, run, _ = scans
    service = AIService(store)
    warmed = service.warmup()
    assert warmed['loaded'] is True
    result = service.generate(run['id'], 'Give one manual remediation step for unsafe.py and how to verify it.', structured=True, objective='remediation')
    assert result['insights']['recommendations'][0]['verification'].strip()
    assert result['insights']['recommendations'][0]['sources']
    assert result['quality']['references_valid']
    Path('reports').mkdir(exist_ok=True)
    Path('reports/ai-remediation-live.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
