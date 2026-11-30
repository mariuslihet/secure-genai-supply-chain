"""Deterministic integration contracts plus an opt-in real-model test."""
import copy
import http.client
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from sgsc.ai import AIService, AIUnavailable, AIBusy, evidence, redact
from sgsc.engine import Engine
from sgsc.store import Store
from sgsc.web import make_server


@pytest.fixture
def scans(tmp_path):
    root = tmp_path / 'artifacts'
    root.mkdir()
    (root / 'unsafe.py').write_text('print("hello")')
    store = Store(tmp_path / 'state')
    first = Engine(store).scan(root)
    (root / 'unsafe.py').unlink()
    (root / 'weights.bin').write_bytes(b'changed artifact data')
    second = Engine(store).scan(root)
    return root, store, first, second


@pytest.fixture
def provider(monkeypatch):
    monkeypatch.setenv('SGSC_AI_PROVIDER', 'llamacpp')
    received = []
    state = {'reply': None, 'code': 200}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({'data': [{'id': 'test-model'}], 'models': [{'name': 'test-model'}]}).encode())
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            received.append(body)
            self.send_response(state['code'])
            self.end_headers()
            reply = state['reply']
            if reply is None:
                reply = {'choices': [{'message': {'content': 'Model output ' + str(len(received))}, 'finish_reason': 'stop'}]}
            self.wfile.write(json.dumps(reply).encode())
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield 'http://127.0.0.1:' + str(server.server_port), received, state
    finally:
        server.shutdown()
        server.server_close()
        worker.join()


def test_fresh_inference_and_scan_grounding(scans, provider):
    root, store, first, second = scans
    endpoint, requests, _ = provider
    service = AIService(store, endpoint, 'test-model')
    assert service.status()['ready']
    original = copy.deepcopy(store.run(first['id']))
    a = service.generate(first['id'])
    b = service.generate(first['id'])
    c = service.generate(second['id'])
    assert len(requests) == 3
    assert a['answer'] != b['answer']
    assert a['seed'] != b['seed']
    assert a['evidence_digest'] == b['evidence_digest'] != c['evidence_digest']
    assert 'unsafe.py' in requests[0]['messages'][1]['content']
    assert 'weights.bin' in requests[2]['messages'][1]['content']
    assert 'unsafe.py' not in requests[2]['messages'][1]['content']
    assert requests[0]['stream'] is False
    assert requests[0]['temperature'] > 0
    assert store.run(first['id']) == original
    assert len(AIService(Store(store.directory), endpoint, 'test-model').history(first['id'])) == 2
    assert store.audit_valid()


def test_chat_is_persisted_and_isolated_between_scans(scans, provider):
    _, store, first, second = scans
    endpoint, requests, _ = provider
    service = AIService(store, endpoint, 'test-model')
    service.generate(first['id'], 'What caused the block?')
    service.generate(first['id'], 'How can I fix it?')
    assert any(m['content'] == 'What caused the block?' for m in requests[1]['messages'])
    service.generate(second['id'], 'Explain this scan')
    assert not any(m['content'] == 'What caused the block?' for m in requests[2]['messages'])
    assert len(service.history(first['id'])) == 2
    for bad in ['', ' ', 'x' * 2001, 123, {}]:
        with pytest.raises(ValueError):
            service.generate(first['id'], bad)
    assert len(requests) == 3


def test_evidence_allowlist_limits_and_secret_redaction(scans):
    _, _, run, _ = scans
    run['root'] = 'private-root'
    run['artifacts'][0]['details'] = {'password': 'private credential value'}
    run['artifacts'][0]['path'] = 'token=superprivate'
    run['artifacts'] *= 100
    run['traces'] *= 100
    data = evidence(run)
    raw = json.dumps(data)
    assert data['truncated']
    assert len(json.dumps(data).encode()) < 12000
    assert 'private credential value' not in raw and 'superprivate' not in raw
    assert 'private-root' not in raw
    assert redact('sk-abcdefghijklmnop') == '[REDACTED]'


@pytest.mark.parametrize('url', ['https://external.test', 'http://192.168.1.2:8080', 'http://127.0.0.1@external.test',
                                'http://user:password@localhost', 'http://localhost/path', 'http://localhost?x=1',
                                'http://localhost:bad', 'file:///secret'])
def test_local_endpoint_restrictions(scans, url):
    with pytest.raises(ValueError):
        AIService(scans[1], url)


def test_provider_failures_never_save_fallback_answers(scans, provider):
    _, store, run, _ = scans
    endpoint, _, state = provider
    service = AIService(store, endpoint, 'test-model')
    for invalid in ({}, {'choices': []}, {'choices': [{'message': {'content': ''}}]}, {'choices': [{'message': {'content': 5}}]}):
        state['reply'] = invalid
        with pytest.raises(AIUnavailable):
            service.generate(run['id'])
    state['code'] = 500
    with pytest.raises(AIUnavailable):
        service.generate(run['id'])
    assert service.history(run['id']) == []
    state['code'] = 200
    state['reply'] = {'message': {'content': 'Ollama response'}, 'done_reason': 'stop'}
    ollama = AIService(store, endpoint, 'test-model', 'ollama')
    assert ollama.status()['ready']
    assert ollama.generate(run['id'])['answer'] == 'Ollama response'
    service.lock.acquire()
    try:
        with pytest.raises(AIBusy):
            service.generate(run['id'])
    finally:
        service.lock.release()


def test_ai_http_reports_and_csrf(scans, provider):
    root, store, run, _ = scans
    endpoint, _, state = provider
    service = AIService(store, endpoint, 'test-model')
    server = make_server(store, root, 0, ai_service=service)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    def request(method, path, body=None, headers=None):
        connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=10)
        connection.request(method, path, json.dumps(body) if body is not None else None, headers or {})
        response = connection.getresponse()
        result = response.status, response.read()
        connection.close()
        return result
    try:
        html = request('GET', '/')[1]
        token = re.search(rb'name="sgsc-token" content="([^"]+)"', html)[1].decode()
        headers = {'Content-Type': 'application/json', 'X-SGSC-Token': token}
        assert b'AI workspace' in html and b'id="ai-chat-form"' in html
        assert json.loads(request('GET', '/api/ai/status')[1])['ready']
        assert request('POST', '/api/ai/analyze', {'run': run['id']})[0] == 403
        assert request('POST', '/api/ai/analyze', {'run': run['id']}, {**headers, 'Origin': 'http://evil.test'})[0] == 403
        for body in ({'run': run['id'], 'endpoint': 'http://evil.test'}, {}, []):
            assert request('POST', '/api/ai/analyze', body, headers)[0] == 400
        assert request('POST', '/api/ai/chat', {'run': run['id'], 'question': None}, headers)[0] == 400
        assert request('POST', '/api/ai/analyze', {'run': run['id']}, headers)[0] == 200
        assert request('POST', '/api/ai/chat', {'run': run['id'], 'question': 'Explain'}, headers)[0] == 200
        records = json.loads(request('GET', '/api/runs/' + run['id'] + '/ai')[1])
        assert len(records) == 2
        report = json.loads(request('GET', '/api/runs/' + run['id'] + '/report')[1])
        assert len(report['ai_analysis']) == 1 and report['ai_analysis'][0]['answer']
        assert report['manifest'] == run['manifest']
        state['code'] = 500
        assert request('POST', '/api/ai/analyze', {'run': run['id']}, headers)[0] == 503
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.mark.skipif(os.getenv('SGSC_LIVE_AI') != '1', reason='Set SGSC_LIVE_AI=1 with a running local model for real inference')
def test_live_local_model_analysis_and_chat(scans):
    from pathlib import Path
    _, store, run, changed = scans
    service = AIService(store)
    assert service.status()['ready']
    analysis = service.generate(run['id'])
    chat = service.generate(run['id'], 'Name the artifact and explain its main risk in two sentences.')
    other = service.generate(changed['id'])
    Path('reports').mkdir(exist_ok=True)
    Path('reports/ai-live-responses.json').write_text(json.dumps([analysis, chat, other], indent=2), encoding='utf-8')
    assert all(len(r['answer']) > 30 for r in (analysis, chat, other))
    assert analysis['seed'] != chat['seed']
    assert analysis['evidence_digest'] != other['evidence_digest']
    assert analysis['answer'] != other['answer']
    assert 'unsafe.py' in analysis['answer'] + chat['answer']
    assert 'weights.bin' in other['answer']
