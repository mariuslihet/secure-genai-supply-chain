import http.client
import json
import os
import re
import threading
import uuid

import pytest

from sgsc.ai import AIService, comparison_evidence, markdown_report
from sgsc.common import canonical, digest
from sgsc.engine import Engine
from sgsc.web import make_server
from test_ai import provider, scans
from test_contracts import cli


def test_comparison_evidence_tracks_changes_and_resolved_blockers(scans, provider):
    _, store, first, second = scans
    endpoint, requests, _ = provider
    service = AIService(store, endpoint, 'test-model')
    context = service.context(second['id'], first['id'])
    comparison = context['comparison']
    assert comparison['same_root']
    assert comparison['baseline'] == first['id']
    assert comparison['change_count'] == 2
    assert {(c['path'], c['kind']) for c in comparison['changes']} == {('unsafe.py', 'missing'), ('weights.bin', 'added')}
    assert {'path': 'unsafe.py', 'rule': 'executable'} in comparison['resolved_blockers']
    assert comparison['new_blocker_count'] == 0
    result = service.generate(second['id'], baseline_id=first['id'])
    assert result['baseline'] == first['id']
    assert result['evidence'] == context
    assert result['evidence_digest'] == digest(context)
    assert 'Compare the current scan' in requests[0]['messages'][-1]['content']
    assert service.verify_response(second['id'], result['id'])['status'] == 'verified'


def test_artifact_scope_and_conversation_isolation(scans, provider):
    root, store, _, _ = scans
    (root / 'second.bin').write_bytes(b'another file')
    run = Engine(store).scan(root)
    endpoint, requests, _ = provider
    service = AIService(store, endpoint, 'test-model')
    service.generate(run['id'], 'GENERAL-MARKER')
    focused = service.generate(run['id'], 'FOCUSED-MARKER', artifact_path='weights.bin')
    data = focused['evidence']
    assert len(data['artifacts']) == 1 and data['artifacts'][0]['path'] == 'weights.bin'
    assert data['total_artifact_count'] == 2
    assert 'GENERAL-MARKER' not in json.dumps(requests[-1]['messages'])
    service.generate(run['id'], 'focused follow-up', artifact_path='weights.bin')
    assert 'FOCUSED-MARKER' in json.dumps(requests[-1]['messages'])
    service.generate(run['id'], 'another artifact', artifact_path='second.bin')
    assert 'FOCUSED-MARKER' not in json.dumps(requests[-1]['messages'])
    for bad in ('../outside', '/absolute', 'missing.bin', 123, []):
        with pytest.raises(ValueError):
            service.generate(run['id'], artifact_path=bad)
    assert len(requests) == 4


def test_comparison_scope_validation_and_private_metadata(scans):
    _, store, first, second = scans
    service = AIService(store)
    with pytest.raises(ValueError):
        service.context(second['id'], second['id'])
    with pytest.raises(ValueError):
        service.context(second['id'], [])
    with pytest.raises(ValueError):
        service.context(second['id'], 'missing-run')
    first['manifest']['artifacts'][0]['provenance'] = {'password': 'secret metadata'}
    copy = json.loads(json.dumps(first))
    copy['manifest']['artifacts'][0]['provenance'] = {'password': 'other secret'}
    comparison = comparison_evidence(first, copy)
    assert 'secret metadata' not in json.dumps(comparison) and 'other secret' not in json.dumps(comparison)
    assert comparison['changes'][0]['kind'] == 'metadata'


def test_response_integrity_detects_modified_text_and_evidence(scans, provider):
    _, store, run, _ = scans
    endpoint, _, _ = provider
    service = AIService(store, endpoint, 'test-model')
    record = service.generate(run['id'])
    original = json.loads(json.dumps(record))
    assert service.verify_response(run['id'], record['id'])['status'] == 'verified'
    record['answer'] = 'tampered output'
    with store.connect() as db:
        db.execute('UPDATE ai_responses SET payload=? WHERE id=?', (canonical(record).decode(), record['id']))
    assert store.audit_valid()
    assert service.verify_response(run['id'], record['id'])['status'] == 'mismatch'
    record = original
    record['evidence']['verdict'] = 'changed'
    with store.connect() as db:
        db.execute('UPDATE ai_responses SET payload=? WHERE id=?', (canonical(record).decode(), record['id']))
    assert service.verify_response(run['id'], record['id'])['evidence_valid'] is False
    with pytest.raises(ValueError):
        service.verify_response(scans[3]['id'], record['id'])


def test_legacy_unbound_records_and_corrupt_audit_are_explicit(scans, provider):
    _, store, run, _ = scans
    endpoint, _, _ = provider
    service = AIService(store, endpoint, 'test-model')
    record = service.generate(run['id'])
    legacy = {**record, 'id': str(uuid.uuid4())}
    legacy.pop('evidence')
    store.mutate('ai_response', {'id': legacy['id'], 'run': run['id']}, lambda db: db.execute(
        'INSERT INTO ai_responses VALUES (?,?,?,?)', (legacy['id'], run['id'], legacy['created'], canonical(legacy).decode())))
    assert service.verify_response(run['id'], legacy['id'])['status'] == 'legacy_unbound'
    with store.log.open('ab') as stream:
        stream.write(b'corrupted audit mirror')
    assert service.verify_response(run['id'], record['id'])['status'] == 'mismatch'


def test_markdown_export_escapes_generated_markup_and_cli(scans, provider, tmp_path):
    _, store, run, _ = scans
    endpoint, _, state = provider
    state['reply'] = {'choices': [{'message': {'content': '<script>alert(1)</script> ![image](https://external.test/a)'}}]}
    service = AIService(store, endpoint, 'test-model')
    record = service.generate(run['id'])
    exported = markdown_report(run, service.history(run['id']))
    assert b'<script>' not in exported and b'![image]' not in exported
    assert run['id'].encode() in exported and record['evidence_digest'].encode() in exported
    result = cli(store.directory, 'ai-evidence', run['id'], '--artifact', 'unsafe.py')
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)['artifact'] == 'unsafe.py'
    result = cli(store.directory, 'ai-verify', run['id'], record['id'])
    assert result.returncode == 0 and json.loads(result.stdout)['status'] == 'verified'
    destination = tmp_path / 'reports' / 'ai.md'
    result = cli(store.directory, 'ai-report', run['id'], '--out', destination)
    assert result.returncode == 0 and destination.read_bytes() == exported


@pytest.fixture
def capability_api(scans, provider):
    root, store, _, _ = scans
    endpoint, _, _ = provider
    service = AIService(store, endpoint, 'test-model')
    server = make_server(store, root, 0, ai_service=service)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    def request(method, path, body=None, headers=None):
        connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=10)
        connection.request(method, path, json.dumps(body) if body is not None else None, headers or {})
        response = connection.getresponse()
        result = response.status, response.read(), dict(response.getheaders())
        connection.close()
        return result
    token = re.search(rb'name="sgsc-token" content="([^"]+)"', request('GET', '/')[1])[1].decode()
    try:
        yield request, {'Content-Type': 'application/json', 'X-SGSC-Token': token}
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_new_http_capabilities_and_validation(scans, capability_api):
    _, _, first, second = scans
    request, headers = capability_api
    base = '/api/runs/' + second['id'] + '/ai/'
    assert request('GET', base + 'evidence?baseline=' + first['id'] + '&artifact=weights.bin')[0] == 200
    assert request('GET', base + 'evidence?baseline=a&baseline=b')[0] == 400
    assert request('GET', base + 'evidence?endpoint=http://external.test')[0] == 400
    assert request('POST', '/api/ai/analyze', {'run': second['id'], 'baseline': first['id']})[0] == 403
    status, payload, _ = request('POST', '/api/ai/analyze', {'run': second['id'], 'baseline': first['id'], 'artifact': 'weights.bin'}, headers)
    assert status == 200, payload
    record = json.loads(payload)
    verify_url = '/api/ai/verify?run=' + second['id'] + '&response=' + record['id']
    assert json.loads(request('GET', verify_url)[1])['status'] == 'verified'
    assert request('GET', '/api/ai/verify?run=' + second['id'])[0] == 400
    status, content, download_headers = request('GET', base + 'report.md')
    assert status == 200 and record['model'].encode() in content
    assert download_headers['Content-Type'].startswith('text/markdown')
    assert download_headers['Content-Disposition'].endswith('.md"')


@pytest.mark.skipif(os.getenv('SGSC_LIVE_AI') != '1', reason='Requires the running local model')
def test_live_scoped_comparison(scans):
    _, store, first, second = scans
    service = AIService(store)
    result = service.generate(second['id'], 'In two sentences, explain what changed for the focused artifact.',
                              baseline_id=first['id'], artifact_path='weights.bin')
    assert len(result['answer']) > 20
    assert result['baseline'] == first['id']
    assert result['artifact'] == 'weights.bin'
    assert service.verify_response(second['id'], result['id'])['status'] == 'verified'
