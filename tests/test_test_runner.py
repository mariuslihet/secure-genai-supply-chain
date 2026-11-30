import http.client
import json
import re
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from sgsc.store import Store
from sgsc.test_runner import TestRunner, TestRunBusy
from sgsc.web import make_server


@pytest.fixture
def test_project(tmp_path):
    project = tmp_path / "project"
    tests = project / "tests"
    tests.mkdir(parents=True)
    (project / "fail.flag").write_text(uuid.uuid4().hex)
    (tests / "test_local.py").write_text('''
from pathlib import Path
import time
import pytest

def test_pass():
    time.sleep(.3)
    assert Path(__file__).is_file()

def test_repairable():
    assert not (Path(__file__).parents[1] / "fail.flag").exists(), "Remove the failure flag"

@pytest.mark.skip(reason="Deliberate skip for result accounting")
def test_skip():
    assert False
''', encoding="utf-8")
    (tests / "dashboard.test.mjs").write_text('''
import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync} from 'node:fs';
test('passing case', () => assert.ok(true));
test('repairable (case) + exact', () => assert.equal(existsSync('fail.flag'), false, 'Remove the failure flag'));
''', encoding="utf-8")
    return project, Store(tmp_path / "state")


def wait_result(runner, identifier):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        result = runner.store.test_run(identifier)
        if result["status"] != "running":
            return result
        time.sleep(.05)
    pytest.fail("Test runner did not finish in time")


def test_python_execution_progress_history_failure_and_failed_only_rerun(test_project):
    project, store = test_project
    runner = TestRunner(store, project)
    try:
        started = runner.start("python")
        assert started["status"] == "running"
        failed = wait_result(runner, started["id"])
        assert failed["status"] == "failed", failed
        assert failed["counts"] == {"passed": 1, "failed": 1, "error": 0, "skipped": 1}
        assert failed["completed"] == failed["total"] == 3
        failure = next(case for case in failed["cases"] if case["status"] == "failed")
        assert "Remove the failure flag" in failure["detail"]
        assert failure["id"].endswith("::test_repairable")
        assert failed["duration"] > 0
        assert "failed" in failed["output"]
        (project / "fail.flag").unlink()
        rerun = runner.start(rerun=failed["id"])
        passed = wait_result(runner, rerun["id"])
        assert passed["status"] == "passed", passed
        assert passed["completed"] == 1
        assert passed["parent"] == failed["id"]
        assert passed["cases"][0]["id"] == failure["id"]
        restored = TestRunner(Store(store.directory), project)
        assert len(restored.history()) == 2
        assert store.test_run(failed["id"])["status"] == "failed"
        assert store.audit_valid()
        with pytest.raises(ValueError, match="no failed"):
            runner.start(rerun=passed["id"])
    finally:
        runner.close()


def test_dashboard_execution_and_exact_failed_name_rerun(test_project):
    project, store = test_project
    runner = TestRunner(store, project)
    try:
        failed = wait_result(runner, runner.start("dashboard")["id"])
        assert failed["status"] == "failed", failed
        assert failed["counts"]["passed"] == 1
        assert failed["counts"]["failed"] == 1
        (project / "fail.flag").unlink()
        rerun = wait_result(runner, runner.start(rerun=failed["id"])["id"])
        assert rerun["status"] == "passed", rerun
        assert [case["id"] for case in rerun["cases"] if case["status"] == "passed"] == ['repairable (case) + exact']
    finally:
        runner.close()


def test_both_suites_and_cross_instance_concurrency_gate(test_project):
    project, store = test_project
    runner, other = TestRunner(store, project), TestRunner(Store(store.directory), project)
    try:
        first = runner.start("all")
        with pytest.raises(TestRunBusy):
            other.start("python")
        result = wait_result(runner, first["id"])
        assert result["status"] == "failed", result
        assert {case["suite"] for case in result["cases"]} == {"python", "dashboard"}
        assert result["counts"]["failed"] == 2
    finally:
        runner.close()
        other.close()


def test_live_progress_records_completed_cases_before_process_exit(test_project):
    project, store = test_project
    (project / "tests/test_local.py").write_text('''
import time
def test_first():
    assert True
def test_slow():
    time.sleep(1.5)
    assert True
''', encoding="utf-8")
    runner = TestRunner(store, project)
    try:
        started = runner.start("python")
        deadline = time.monotonic() + 10
        saw_progress = False
        while time.monotonic() < deadline:
            record = store.test_run(started["id"])
            if record["status"] == "running" and record["completed"] == 1:
                saw_progress = True
                break
            if record["status"] != "running":
                break
            time.sleep(.05)
        assert saw_progress
        assert wait_result(runner, started["id"])["status"] == "passed"
    finally:
        runner.close()


@pytest.mark.parametrize("mode", ["timeout", "close"])
def test_timeout_and_shutdown_produce_terminal_results(test_project, mode):
    project, store = test_project
    (project / "tests/test_local.py").write_text("import time\ndef test_slow():\n    time.sleep(30)\n")
    runner = TestRunner(store, project, timeout=.5 if mode == "timeout" else 60)
    try:
        started = runner.start("python")
        if mode == "close":
            time.sleep(.2)
            runner.close()
        result = wait_result(runner, started["id"])
        assert result["status"] == ("error" if mode == "timeout" else "interrupted"), result
        assert result["error"]
        assert store.audit_valid()
    finally:
        runner.close()


def test_schema_upgrade_preserves_artifact_history(test_project):
    project, store = test_project
    store.mutate("before_migration", {"id": uuid.uuid4().hex})
    with store.connect() as db:
        db.execute("DROP TABLE test_runs")
        db.execute("PRAGMA user_version=1")
    upgraded = Store(store.directory)
    assert upgraded.test_runs() == []
    assert upgraded.audit_valid()
    with upgraded.connect() as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 3


def test_stale_running_record_recovers_to_interrupted(test_project):
    project, store = test_project
    identifier = str(uuid.uuid4())
    old = (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat()
    record = {"id": identifier, "created": old, "heartbeat": old, "status": "running", "cases": [], "output": ""}
    with store.connect() as db:
        db.execute("INSERT INTO test_runs VALUES (?,?,?,?)", (identifier, old, "running", json.dumps(record)))
    runner = TestRunner(store, project)
    assert runner.history()[0]["status"] == "interrupted"
    assert store.audit_valid()


def test_collection_errors_are_saved_as_failures_to_inspect(test_project):
    project, store = test_project
    (project / "tests/test_local.py").write_text("def invalid syntax\n")
    runner = TestRunner(store, project)
    try:
        result = wait_result(runner, runner.start("python")["id"])
        assert result["status"] == "error"
        assert result["counts"]["error"] >= 1
        assert "SyntaxError" in result["cases"][0]["detail"]
    finally:
        runner.close()


def test_rejects_unknown_suite_and_unavailable_project(test_project):
    project, store = test_project
    runner = TestRunner(store, project)
    with pytest.raises(ValueError):
        runner.start("shell-command")
    with pytest.raises(ValueError):
        runner._python_target("../outside.py::test_any")
    unavailable = TestRunner(store, project / "missing")
    with pytest.raises(ValueError, match="unavailable"):
        unavailable.start("python")


def test_http_start_progress_history_and_rerun_contract(test_project, tmp_path):
    project, store = test_project
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    runner = TestRunner(store, project)
    server = make_server(store, artifacts, 0, test_runner=runner)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    def request(method, path, body=None, token=None):
        client = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
        headers = {"Content-Type": "application/json"}
        if token:
            headers["X-SGSC-Token"] = token
        client.request(method, path, json.dumps(body) if body is not None else None, headers)
        response = client.getresponse()
        status, value = response.status, response.read()
        client.close()
        return status, value
    try:
        html = request("GET", "/")[1]
        token = re.search(rb'name="sgsc-token" content="([^"]+)"', html)[1].decode()
        assert json.loads(request("GET", "/api/tests")[1])["runs"] == []
        assert request("POST", "/api/tests", {"suite": "python"})[0] == 403
        assert request("POST", "/api/tests", {"suite": "python", "args": ["anything"]}, token)[0] == 400
        status, body = request("POST", "/api/tests", {"suite": "python"}, token)
        assert status == 202, body
        record = json.loads(body)
        assert request("POST", "/api/tests", {"suite": "python"}, token)[0] == 409
        failed = wait_result(runner, record["id"])
        assert json.loads(request("GET", "/api/tests/" + record["id"])[1])["counts"] == failed["counts"]
        (project / "fail.flag").unlink()
        status, body = request("POST", "/api/tests", {"rerun": record["id"]}, token)
        assert status == 202
        assert wait_result(runner, json.loads(body)["id"])["status"] == "passed"
        assert len(json.loads(request("GET", "/api/tests")[1])["runs"]) == 2
        assert request("GET", "/api/tests/unknown")[0] == 400
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
