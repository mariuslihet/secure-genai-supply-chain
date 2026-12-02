"""Local HTTP transport faults; no real inference or external network needed."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from sgsc.ai import AIService, AIUnavailable
from test_ai import scans


@pytest.fixture
def raw_provider():
    state = {'code': 200, 'body': b'{"message":{"content":"Recovered answer [A1]"},"done":true}',
             'tags': {'models': [{'name': 'test-model:latest'}]},
             'ps': {'models': [{'name': 'test-model:latest', 'size_vram': 1024}]}, 'redirect_hits': 0, 'posts': 0}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def respond(self, code, body):
            self.send_response(code)
            if code in {301, 302, 307}:
                self.send_header('Location', '/redirect-target')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass  # The client intentionally stops reading oversized responses.
        def do_GET(self):
            if self.path == '/redirect-target':
                state['redirect_hits'] += 1
            data = state['tags'] if self.path == '/api/tags' else state['ps'] if self.path == '/api/ps' else None
            self.respond(200, json.dumps(data).encode() if self.path in {'/api/tags', '/api/ps'} else state['body'])
        def do_POST(self):
            self.rfile.read(int(self.headers['Content-Length']))
            state['posts'] += 1
            self.respond(state['code'], state['body'])
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    state['endpoint'] = 'http://127.0.0.1:' + str(server.server_port)
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize('fault', ['non-json', 'invalid-utf8', 'null', 'list', 'empty-content', 'too-long-content', 'oversized', 'http-error', 'redirect'])
def test_transport_faults_save_no_answers_and_release_inference_lock(scans, raw_provider, fault):
    _, store, run, _ = scans
    state = raw_provider
    valid = state['body']
    if fault == 'non-json':
        state['body'] = b'not JSON'
    elif fault == 'invalid-utf8':
        state['body'] = b'\xff'
    elif fault in {'null', 'list'}:
        state['body'] = b'null' if fault == 'null' else b'[]'
    elif fault in {'empty-content', 'too-long-content'}:
        state['body'] = json.dumps({'message': {'content': '' if fault == 'empty-content' else 'x' * 20001}}).encode()
    elif fault == 'oversized':
        state['body'] = b'x' * 262145
    else:
        state['code'] = 503 if fault == 'http-error' else 302
    service = AIService(store, state['endpoint'], 'test-model', 'ollama')
    before = store.audit_events()['total']
    with pytest.raises(AIUnavailable):
        service.generate(run['id'])
    assert service.history(run['id']) == [] and store.audit_events()['total'] == before
    assert not service.lock.locked() and state['redirect_hits'] == 0
    state.update(code=200, body=valid)
    recovered = service.generate(run['id'])
    assert recovered['answer'] == 'Recovered answer [A1]'
    assert service.verify_response(run['id'], recovered['id'])['status'] == 'verified'


@pytest.mark.parametrize('length', [262144, 262145])
def test_response_byte_limit_boundary(scans, raw_provider, length):
    raw_provider['body'] = b'"' + b'x' * (length - 2) + b'"'
    service = AIService(scans[1], raw_provider['endpoint'], 'test-model', 'ollama')
    if length == 262144:
        assert len(service.request('/payload')) == length - 2
    else:
        with pytest.raises(AIUnavailable, match='size limit'):
            service.request('/payload')


@pytest.mark.parametrize('bad', [None, [], {'models': None}, {'models': [None]}, {'models': [42]}])
def test_malformed_model_catalogs_fail_closed(scans, raw_provider, bad):
    raw_provider['tags'] = bad
    status = AIService(scans[1], raw_provider['endpoint'], 'test-model', 'ollama').status()
    assert status['ready'] is False and status['loaded'] is None


@pytest.mark.parametrize('value', [True, -1, '1024', None, 0])
def test_vram_status_rejects_malformed_counts_without_losing_availability(scans, raw_provider, value):
    raw_provider['ps']['models'][0]['size_vram'] = value
    status = AIService(scans[1], raw_provider['endpoint'], 'test-model', 'ollama').status()
    assert status['ready'] and status['loaded']
    assert status['model_vram_bytes'] == (0 if type(value) is int and value == 0 else None)


def test_model_transport_ignores_environment_proxies(scans, raw_provider, monkeypatch):
    monkeypatch.setenv('HTTP_PROXY', 'http://127.0.0.1:1')
    monkeypatch.setenv('NO_PROXY', '')
    service = AIService(scans[1], raw_provider['endpoint'], 'test-model', 'ollama')
    assert service.generate(scans[2]['id'])['answer'] == 'Recovered answer [A1]'
    assert raw_provider['posts'] == 1


@pytest.mark.parametrize('fault', ['unfinished', 'not-loaded'])
def test_failed_warmup_is_not_audited_as_success(scans, raw_provider, fault):
    if fault == 'unfinished':
        raw_provider['body'] = b'{"done":false}'
    else:
        raw_provider['body'] = b'{"done":true}'
        raw_provider['ps'] = {'models': []}
    store = scans[1]
    before = store.audit_events()['total']
    service = AIService(store, raw_provider['endpoint'], 'test-model', 'ollama')
    with pytest.raises(AIUnavailable):
        service.warmup()
    assert store.audit_events()['total'] == before and not service.lock.locked()
