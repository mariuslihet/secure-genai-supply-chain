import csv
import io
import json
import secrets
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .common import canonical, now, timestamp
from .engine import Engine
from .test_runner import TestRunner, TestRunBusy
from .health import health_check
from .reports import scan_sarif, scan_junit, test_junit
from .ai import AIService, AIUnavailable, AIBusy, markdown_report
from .findings import FindingService, findings_csv
from .comparison import compare_runs, comparison_csv, comparison_markdown


def inventory_csv(run):
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["path", "format", "size_bytes", "sha256", "blake3"])
    for artifact in run["artifacts"]:
        # Keep spreadsheet applications from executing artifact names as formulas.
        path = artifact["path"]
        if path.lstrip().startswith(("=", "+", "-", "@")) or path.startswith(("\t", "\r", "\n")):
            path = "'" + path
        writer.writerow([path, artifact["format"], artifact["size"], artifact["sha256"], artifact.get("blake3") or ""])
    return output.getvalue().encode("utf-8-sig")


def metrics(store):
    runs = store.runs()
    formats, risks = Counter(), Counter()
    for run in runs:
        for artifact in store.run(run["id"]).get("artifacts", []):
            formats[artifact["format"]] += 1
            risks[artifact["format"]] += len(artifact["findings"])
    return {"runs": len(runs), "statuses": dict(Counter(r["status"] for r in runs)),
            "latencies": [{"id": r["id"], "seconds": r["duration"]} for r in reversed(runs)],
            "formats": dict(formats), "risks": dict(risks),
            "trend": [{"time": r["time"], "status": r["status"], "id": r["id"]} for r in reversed(runs)]}


def make_server(store, root, port=8765, policy=None, baseline=None, bundle=None, test_runner=None, ai_service=None):
    engine = Engine(store)
    approved = engine.check_root(root)
    token = secrets.token_urlsafe(32)
    static = Path(__file__).parent / "static"
    runner = test_runner or TestRunner(store)
    ai = ai_service or AIService(store)
    findings = FindingService(store)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def respond(self, code, data, content_type="application/json", filename=None):
            raw = canonical(data) if content_type == "application/json" else data
            self.send_response(code)
            self.send_header("Content-Type", content_type + "; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
            self.end_headers()
            self.wfile.write(raw)

        def valid_host(self):
            return self.headers.get("Host") in {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"}

        def do_GET(self):
            if not self.valid_host():
                return self.respond(403, {"error": "Invalid local host"})
            url = urlparse(self.path)
            path = url.path
            try:
                if path in {"/", "/app.js", "/dashboard-model.mjs", "/style.css"}:
                    name = "index.html" if path == "/" else path[1:]
                    data = (static / name).read_bytes().replace(b"__TOKEN__", token.encode())
                    kind = {"index.html": "text/html", "app.js": "text/javascript", "dashboard-model.mjs": "text/javascript", "style.css": "text/css"}[name]
                    return self.respond(200, data, kind)
                if path == "/api/info":
                    return self.respond(200, {"root": str(approved), "signed_baseline": baseline is not None})
                if path == "/api/health":
                    return self.respond(200, health_check(store))
                if path == "/api/ai/status":
                    return self.respond(200, ai.status())
                if path in {'/api/findings', '/api/findings.csv'}:
                    query = parse_qs(url.query, keep_blank_values=True)
                    if 'run' not in query or set(query) - {'run', 'baseline', 'state', 'review', 'q', 'owner', 'assignment', 'due'} or any(len(v) != 1 for v in query.values()):
                        raise ValueError('Choose one scan and valid finding filters')
                    queue = findings.queue(query['run'][0], query.get('baseline', [None])[0], query.get('state', ['all'])[0],
                                           query.get('review', ['all'])[0], query.get('q', [''])[0], query.get('owner', [None])[0],
                                           query.get('assignment', ['all'])[0], query.get('due', ['all'])[0])
                    if path.endswith('.csv'):
                        from uuid import UUID
                        return self.respond(200, findings_csv(queue), 'text/csv', f"findings-{UUID(queue['run'])}.csv")
                    return self.respond(200, queue)
                if path == '/api/findings/history':
                    query = parse_qs(url.query, keep_blank_values=True)
                    if not {'run', 'finding'}.issubset(query) or set(query) - {'run', 'finding', 'limit', 'offset'} or any(len(v) != 1 for v in query.values()):
                        raise ValueError('Choose one scan, finding, and history page')
                    return self.respond(200, findings.history(query['run'][0], query['finding'][0], int(query.get('limit', ['25'])[0]), int(query.get('offset', ['0'])[0])))
                if path == '/api/ai/verify':
                    query = parse_qs(url.query, keep_blank_values=True)
                    if set(query) != {'run', 'response'} or any(len(v) != 1 for v in query.values()):
                        raise ValueError('Choose one scan and one AI response')
                    return self.respond(200, ai.verify_response(query['run'][0], query['response'][0]))
                if path == "/api/tests":
                    return self.respond(200, {"runs": runner.history(), "available": runner.availability()})
                if path.startswith("/api/tests/") and len(path.strip("/").split("/")) == 3:
                    runner.recover()
                    return self.respond(200, store.test_run(path.rsplit("/", 1)[1]))
                if path.startswith("/api/tests/") and len(path.strip("/").split("/")) == 4:
                    parts = path.strip("/").split("/")
                    record = store.test_run(parts[2])
                    from uuid import UUID
                    identifier = str(UUID(record["id"]))
                    if parts[3] == "junit":
                        return self.respond(200, test_junit(record), "application/xml", f"tests-{identifier}.xml")
                    if parts[3] == "report":
                        return self.respond(200, record, filename=f"tests-{identifier}.json")
                    return self.respond(404, {"error": "Unknown test report"})
                if path == "/api/runs":
                    return self.respond(200, store.runs())
                if path.startswith("/api/runs/"):
                    parts = path.strip("/").split("/")
                    if len(parts) == 3:
                        return self.respond(200, store.run(parts[2]))
                    if len(parts) == 4 and parts[3] == "ai":
                        return self.respond(200, ai.history(parts[2]))
                    if len(parts) == 5 and parts[3:] == ['ai', 'feedback']:
                        return self.respond(200, ai.feedback_history(parts[2]))
                    if len(parts) == 5 and parts[3:] == ['ai', 'evidence']:
                        query = parse_qs(url.query, keep_blank_values=True)
                        if set(query) - {'baseline', 'artifact', 'q', 'objective'} or any(len(v) != 1 for v in query.values()):
                            raise ValueError('Choose at most one baseline and artifact')
                        return self.respond(200, ai.context(parts[2], query.get('baseline', [None])[0], query.get('artifact', [None])[0], query.get('q', [None])[0], query.get('objective', ['security'])[0]))
                    if len(parts) == 5 and parts[3:] == ['ai', 'report.md']:
                        from uuid import UUID
                        run = store.run(parts[2])
                        return self.respond(200, markdown_report(run, ai.history(run['id']), ai.feedback_history(run['id'])), 'text/markdown', f"ai-report-{UUID(run['id'])}.md")
                    if len(parts) == 4 and parts[3] in {"manifest", "report", "inventory.csv", "sarif", "junit"}:
                        run = store.run(parts[2])
                        # Download names are generated from the stored UUID, never URL input.
                        from uuid import UUID
                        run_id = str(UUID(run["id"]))
                        if parts[3] == "inventory.csv":
                            return self.respond(200, inventory_csv(run), "text/csv", f"inventory-{run_id}.csv")
                        if parts[3] == "sarif":
                            return self.respond(200, scan_sarif(run), filename=f"scan-{run_id}.sarif")
                        if parts[3] == "junit":
                            return self.respond(200, scan_junit(run), "application/xml", f"scan-{run_id}.xml")
                        payload = run["manifest"] if parts[3] == "manifest" else dict(run)
                        if parts[3] == 'report':
                            analyses = [r for r in ai.history(run_id) if r['kind'] == 'analysis']
                            if analyses:
                                payload['ai_analysis'] = analyses
                            feedback = ai.feedback_history(run_id)
                            if feedback:
                                payload['ai_feedback'] = feedback
                        return self.respond(200, payload, filename=f"{parts[3]}-{run_id}.json")
                    return self.respond(404, {"error": "Unknown run resource"})
                if path in {'/api/compare', '/api/compare.csv', '/api/compare.md'}:
                    query = parse_qs(url.query, keep_blank_values=True)
                    if not {'baseline', 'current'}.issubset(query) or set(query) - {'baseline', 'current', 'kind', 'q'} or any(len(values) != 1 for values in query.values()):
                        raise ValueError("Choose one baseline run and one current run")
                    result = compare_runs(store, query['baseline'][0], query['current'][0], query.get('kind', ['all'])[0], query.get('q', [''])[0])
                    if path != '/api/compare':
                        from uuid import UUID
                        filename = f"comparison-{UUID(result['baseline'])}-{UUID(result['current'])}"
                        return self.respond(200, comparison_csv(result) if path.endswith('.csv') else comparison_markdown(result),
                                            'text/csv' if path.endswith('.csv') else 'text/markdown', filename + ('.csv' if path.endswith('.csv') else '.md'))
                    return self.respond(200, result)
                if path == "/api/metrics":
                    return self.respond(200, metrics(store))
                if path == "/api/lineage":
                    return self.respond(200, store.lineage(parse_qs(url.query).get("digest", [None])[0]))
                if path == "/api/waivers":
                    return self.respond(200, [{**w, "active": timestamp(w["expires"]) > timestamp(now())} for w in store.waivers()])
                if path == "/api/audit":
                    return self.respond(200, {"valid": store.audit_valid()})
                if path == "/api/audit/events":
                    query = parse_qs(url.query, keep_blank_values=True)
                    if set(query) - {"limit", "offset"} or any(len(values) != 1 for values in query.values()):
                        raise ValueError("Audit pagination accepts one limit and one offset")
                    return self.respond(200, store.audit_events(int(query.get("limit", ["50"])[0]), int(query.get("offset", ["0"])[0])))
                if path == "/api/keys":
                    keys = store.trusted_keys()
                    for key in keys:
                        key["status"] = "revoked" if key["revoked"] else "expired" if key["expires"] and timestamp(key["expires"]) <= timestamp(now()) else "trusted"
                    return self.respond(200, keys)
                self.respond(404, {"error": "Unknown endpoint"})
            except (ValueError, KeyError) as exc:
                self.respond(400, {"error": str(exc)})

        def do_POST(self):
            origin = self.headers.get("Origin")
            expected = {f"http://127.0.0.1:{self.server.server_port}", f"http://localhost:{self.server.server_port}"}
            if not self.valid_host() or self.headers.get("X-SGSC-Token") != token or (origin and origin not in expected):
                # Windows can reset a closed socket with unread request bytes,
                # hiding the 403 response. Drain only a bounded body first.
                try:
                    rejected_length = int(self.headers.get("Content-Length", "0"))
                    if 0 < rejected_length <= 65536:
                        self.connection.settimeout(3)
                        self.rfile.read(rejected_length)
                except (ValueError, OSError):
                    pass
                return self.respond(403, {"error": "Local request token required"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 0 or length > 65536 or self.headers.get("Content-Type") != "application/json":
                    raise ValueError("Expected bounded JSON request")
                body = json.loads(self.rfile.read(length))
                if self.path == '/api/ai/warmup':
                    if body != {}:
                        raise ValueError('Model warm-up accepts an empty JSON object')
                    return self.respond(200, ai.warmup())
                if self.path == '/api/ai/feedback':
                    if not isinstance(body, dict) or not {'run', 'response', 'rating'}.issubset(body) or set(body) - {'run', 'response', 'rating', 'note'}:
                        raise ValueError('Choose a scan, response, rating, and optional note')
                    return self.respond(200, ai.feedback(body['run'], body['response'], body['rating'], body.get('note', '')))
                if self.path == '/api/ai/regenerate':
                    if not isinstance(body, dict) or set(body) != {'run', 'response'} or not all(isinstance(body[key], str) for key in body):
                        raise ValueError('Choose a saved scan and AI response to regenerate')
                    return self.respond(200, ai.regenerate(body['run'], body['response']))
                if self.path == '/api/ai/followup':
                    if not isinstance(body, dict) or set(body) != {'run', 'response', 'question'} or not all(isinstance(value, str) for value in body.values()):
                        raise ValueError('Choose a saved scan, response, and follow-up question')
                    return self.respond(200, ai.followup(body['run'], body['response'], body['question']))
                if self.path == '/api/findings/review':
                    if not isinstance(body, dict) or not {'run', 'findings', 'status'}.issubset(body) or set(body) - {'run', 'findings', 'status', 'owner', 'note', 'due'} or not isinstance(body['run'], str):
                        raise ValueError('Provide a scan, finding fingerprints, status, and optional owner/note')
                    return self.respond(200, findings.update(body['run'], body['findings'], body['status'], body.get('owner'), body.get('note'), body.get('due')))
                if self.path in {"/api/ai/analyze", "/api/ai/chat"}:
                    required = {"run", "question"} if self.path.endswith('/chat') else {"run"}
                    allowed = required | {'baseline', 'artifact', 'conversation', 'structured', 'objective'}
                    if not isinstance(body, dict) or not required.issubset(body) or set(body) - allowed or not isinstance(body.get('run'), str):
                        raise ValueError('Provide a saved run and, for chat, a question')
                    if self.path.endswith('/chat') and not isinstance(body['question'], str):
                        raise ValueError('Provide a chat question')
                    return self.respond(200, ai.generate(body['run'], body.get('question'), body.get('baseline'), body.get('artifact'),
                                                        body.get('conversation', 'default'), body.get('structured', False), objective=body.get('objective', 'security')))
                if self.path == "/api/tests":
                    if not isinstance(body, dict) or set(body) - {"suite", "rerun"} or ("suite" in body and "rerun" in body):
                        raise ValueError("Choose a fixed suite or a saved run to rerun")
                    return self.respond(202, runner.start(body.get("suite", "all"), body.get("rerun")))
                if self.path == "/api/policy-preview":
                    if not isinstance(body, dict) or set(body) - {"run", "policy", "stage"} or not isinstance(body.get("policy"), dict):
                        raise ValueError("Provide a saved run, policy object, and optional pipeline stage")
                    return self.respond(200, engine.preview_policy(body["run"], body["policy"], body.get("stage")))
                if self.path == "/api/scan":
                    target = Path(body.get("root", str(approved))).resolve(strict=True)
                    if not target.is_relative_to(approved):
                        return self.respond(403, {"error": "Root outside approved directory"})
                    return self.respond(200, engine.scan(target, body.get("stage", "ingest"), policy, baseline, bundle, deterministic=bool(body.get("deterministic", False))))
                if self.path == "/api/waivers":
                    return self.respond(201, store.add_waiver(body["digest"], body["rule"], body["approver"], body["justification"], body["expires"]))
                self.respond(404, {"error": "Unknown endpoint"})
            except AIUnavailable as exc:
                self.respond(503, {"error": str(exc)})
            except (TestRunBusy, AIBusy) as exc:
                self.respond(409, {"error": str(exc)})
            except Exception as exc:
                self.respond(400, {"error": str(exc) or type(exc).__name__})

    class LocalServer(ThreadingHTTPServer):
        def server_close(self):
            try:
                super().server_close()
            finally:
                runner.close()

    server = LocalServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    return server


def serve(store, root, port, policy=None, baseline=None, bundle=None):
    server = make_server(store, root, port, policy, baseline, bundle)
    print(f"Local dashboard at http://127.0.0.1:{server.server_port}", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()
