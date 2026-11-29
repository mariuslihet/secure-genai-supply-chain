import http.client
import json
import os
import re
import subprocess
import sys
import threading
import uuid
from pathlib import Path

import pytest

from sgsc.common import write
from sgsc.engine import Engine
from sgsc.signing import generate_key
from sgsc.store import Store
from sgsc.web import make_server


def cli(state, *arguments):
    return subprocess.run([sys.executable, "-m", "sgsc", "--state", str(state), *map(str, arguments)], capture_output=True, text=True)


def make_artifacts(root):
    root.mkdir()
    (root / "weights.bin").write_bytes(os.urandom(300))
    write(root / ".aibom.json", {"defaults": {"license": "MIT", "source": "local:" + uuid.uuid4().hex, "build": {"tool": "pytest"}}})


def test_cli_scan_sign_gate_exit_codes_and_db(tmp_path):
    root, state = tmp_path / "artifacts", tmp_path / "state"
    make_artifacts(root)
    manifest, signature = tmp_path / "baseline.yaml", tmp_path / "signature.json"
    first = cli(state, "scan", root, "--export", manifest, "--deterministic")
    assert first.returncode == 0, first.stderr
    result = json.loads(first.stdout)
    assert result["status"] == "passed"
    key_result = cli(state, "keygen")
    assert key_result.returncode == 0, key_result.stderr
    key = json.loads(key_result.stdout)
    signed = cli(state, "sign", manifest, "--key", key["private_key"], "--out", signature)
    assert signed.returncode == 0, signed.stderr
    gate = cli(state, "gate", root, "--stage", "release", "--manifest", manifest, "--signature", signature)
    assert gate.returncode == 0, gate.stderr
    (root / "weights.bin").write_bytes(os.urandom(300))
    gate = cli(state, "gate", root, "--stage", "release", "--manifest", manifest, "--signature", signature)
    assert gate.returncode == 1, gate.stderr
    blocked = json.loads(gate.stdout)
    assert Store(state).run(blocked["id"])["status"] == "blocked"
    table = cli(state, "--output-format", "table", "scan", root)
    assert "PATH\tRULE\tSTATUS\tREASON" in table.stdout


@pytest.mark.parametrize("arguments", [("scan", "missing-directory"), ("verify", "."), ("diff", "missing-a", "missing-b"), ("run", "unknown")])
def test_cli_error_contract(tmp_path, arguments):
    result = cli(tmp_path / "state", *arguments)
    assert result.returncode == 2
    assert "error" in json.loads(result.stderr)


def test_corrupt_manifest_and_invalid_flags(tmp_path):
    corrupt = tmp_path / "manifest.json"
    corrupt.write_text("{broken")
    result = cli(tmp_path / "state", "sign", corrupt, "--key", "missing", "--out", tmp_path / "out")
    assert result.returncode == 2
    assert cli(tmp_path / "state", "scan", ".", "--unknown-flag").returncode == 2


def test_key_rotation_contract(tmp_path):
    state = tmp_path / "state"
    key = json.loads(cli(state, "keygen").stdout)
    rotated = cli(state, "rotate", key["fingerprint"])
    assert rotated.returncode == 0, rotated.stderr
    keys = json.loads(cli(state, "keys").stdout)
    assert len(keys) == 2
    assert next(k for k in keys if k["fingerprint"] == key["fingerprint"])["revoked"] == 1


def test_git_hooks_verify_staged_bytes(tmp_path):
    repo = tmp_path / "repo"
    make_artifacts(repo)
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    state, manifest, signature = tmp_path / "state", tmp_path / "baseline.json", tmp_path / "sig.json"
    assert cli(state, "scan", repo, "--export", manifest).returncode == 0
    key = json.loads(cli(state, "keygen").stdout)
    assert cli(state, "sign", manifest, "--key", key["private_key"], "--out", signature).returncode == 0
    installed = cli(state, "install-hooks", repo, "--manifest", manifest, "--signature", signature)
    assert installed.returncode == 0, installed.stderr
    assert (repo / ".git/hooks/pre-commit").exists()
    assert cli(state, "install-hooks", repo, "--manifest", manifest, "--signature", signature).returncode == 2
    (repo / "weights.bin").write_bytes(os.urandom(400))
    # Unstaged edits do not alter the index snapshot.
    assert cli(state, "hook", repo, "--manifest", manifest, "--signature", signature).returncode == 0
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    assert cli(state, "hook", repo, "--manifest", manifest, "--signature", signature).returncode == 1


@pytest.fixture
def dashboard(tmp_path):
    root = tmp_path / "artifacts"
    make_artifacts(root)
    store = Store(tmp_path / "state")
    server = make_server(store, root, 0)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    def request(method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
        connection.request(method, path, body, headers or {})
        response = connection.getresponse()
        result = response.status, response.read(), dict(response.getheaders())
        connection.close()
        return result
    try:
        yield root, store, request
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def test_dashboard_assets_empty_states_and_security(dashboard):
    root, store, request = dashboard
    status, html, headers = request("GET", "/")
    assert status == 200
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert b"__TOKEN__" not in html
    assert request("GET", "/app.js")[0] == 200
    assert request("GET", "/style.css")[0] == 200
    assert json.loads(request("GET", "/api/runs")[1]) == []
    assert json.loads(request("GET", "/api/metrics")[1])["runs"] == 0
    assert request("GET", "/api/unknown")[0] == 404
    assert request("POST", "/api/scan", "{}")[0] == 403
    assert request("GET", "/api/runs", headers={"Host": "attacker.example"})[0] == 403


def test_dashboard_scan_metrics_details_and_root_guard(dashboard):
    root, store, request = dashboard
    token = re.search(rb'name="sgsc-token" content="([^"]+)"', request("GET", "/")[1])[1].decode()
    headers = {"Content-Type": "application/json", "X-SGSC-Token": token}
    status, body, _ = request("POST", "/api/scan", json.dumps({"root": str(root), "deterministic": True}), headers)
    assert status == 200, body
    run = json.loads(body)
    assert run["status"] == "passed"
    assert json.loads(request("GET", "/api/runs/" + run["id"])[1])["id"] == run["id"]
    assert json.loads(request("GET", "/api/metrics")[1])["statuses"] == {"passed": 1}
    assert json.loads(request("GET", "/api/audit")[1])["valid"]
    assert request("POST", "/api/scan", json.dumps({"root": str(root.parent)}), headers)[0] == 403
    assert request("POST", "/api/scan", "{}", {**headers, "Origin": "https://attacker.example"})[0] == 403
    assert request("POST", "/api/scan", "{broken", headers)[0] == 400


def test_dashboard_waiver_endpoint(dashboard):
    from datetime import datetime, timedelta, timezone
    root, store, request = dashboard
    token = re.search(rb'name="sgsc-token" content="([^"]+)"', request("GET", "/")[1])[1].decode()
    payload = {"digest": "a" * 64, "rule": "executable", "approver": "reviewer", "justification": "Approved local tool", "expires": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()}
    headers = {"Content-Type": "application/json", "X-SGSC-Token": token}
    assert request("POST", "/api/waivers", json.dumps(payload), headers)[0] == 201
    assert json.loads(request("GET", "/api/waivers")[1])[0]["active"]
