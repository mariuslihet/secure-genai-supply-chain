import csv
import io
import json
import secrets
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .common import canonical, now, timestamp
from .engine import Engine, differences
from .test_runner import TestRunner, TestRunBusy
from .health import health_check
from .reports import scan_sarif, scan_junit, test_junit
from .ai import AIService, AIUnavailable, AIBusy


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


def compare_runs(store, baseline_id, current_id):
    baseline, current = store.run(baseline_id), store.run(current_id)
    changes = differences(baseline["manifest"], current["manifest"])
    before = {a["path"]: a for a in baseline["artifacts"]}
    after = {a["path"]: a for a in current["artifacts"]}
    for change in changes:
        path = change["path"]
        change["expected_size"] = before.get(path, {}).get("size")
        change["actual_size"] = after.get(path, {}).get("size")
        if change["kind"] == "modified":
            comparable = before[path].get("chunk_size") == after[path].get("chunk_size")
            change["chunk_maps_comparable"] = comparable
            if not comparable:
                change.pop("chunks", None)
    return {"baseline": baseline_id, "current": current_id, "changes": changes,
            "summary": dict(Counter(change["kind"] for change in changes)),
            "same_root": baseline["root"] == current["root"]}


def make_server(store, root, port=8765, policy=None, baseline=None, bundle=None, test_runner=None, ai_service=None):
    engine = Engine(store)
    approved = engine.check_root(root)
    token = secrets.token_urlsafe(32)
    static = Path(__file__).parent / "static"
    runner = test_runner or TestRunner(store)
    ai = ai_service or AIService(store)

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
                        return self.respond(200, payload, filename=f"{parts[3]}-{run_id}.json")
                    return self.respond(404, {"error": "Unknown run resource"})
                if path == "/api/compare":
                    query = parse_qs(url.query)
                    if set(query) != {"baseline", "current"} or any(len(values) != 1 for values in query.values()):
                        raise ValueError("Choose one baseline run and one current run")
                    return self.respond(200, compare_runs(store, query["baseline"][0], query["current"][0]))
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
                if self.path in {"/api/ai/analyze", "/api/ai/chat"}:
                    allowed = {"run", "question"} if self.path.endswith('/chat') else {"run"}
                    if not isinstance(body, dict) or set(body) != allowed or not isinstance(body.get('run'), str):
                        raise ValueError('Provide a saved run and, for chat, a question')
                    if self.path.endswith('/chat') and not isinstance(body['question'], str):
                        raise ValueError('Provide a chat question')
                    return self.respond(200, ai.generate(body['run'], body.get('question')))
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
