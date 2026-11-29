"""Run trusted project test suites with durable results and bounded diagnostics."""
import importlib.util
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import timedelta
from pathlib import Path

from .common import canonical, now, timestamp

SUITES = {"python", "dashboard", "all"}
TERMINAL = {"passed", "failed", "error", "interrupted"}


class TestRunBusy(ValueError):
    __test__ = False


def node_executable():
    node = shutil.which("node")
    if node:
        return node
    bundled = Path(sys.base_prefix).parent / "node/bin/node.exe"
    return str(bundled) if bundled.is_file() else None


def merge_case(record, case):
    previous = next((item for item in record["cases"] if item["suite"] == case["suite"] and item["id"] == case["id"]), None)
    if previous:
        severity = {"passed": 0, "skipped": 1, "failed": 2, "error": 3}
        if severity[case["status"]] >= severity[previous["status"]]:
            previous.update(case)
    else:
        record["cases"].append(case)
    record["counts"] = {status: sum(c["status"] == status for c in record["cases"]) for status in ("passed", "failed", "error", "skipped")}
    record["completed"] = len(record["cases"])


class TestRunner:
    __test__ = False

    def __init__(self, store, project=None, timeout=300):
        self.store = store
        self.project = Path(project or Path(__file__).resolve().parent.parent).resolve()
        self.timeout = timeout
        self._workers = []
        self._stop = threading.Event()

    def availability(self):
        return {"python": (self.project / "tests").is_dir() and importlib.util.find_spec("pytest") is not None,
                "dashboard": (self.project / "tests/dashboard.test.mjs").is_file() and node_executable() is not None}

    def recover(self):
        cutoff = timestamp(now()) - timedelta(seconds=30)
        stale = [r for r in self.store.test_runs() if r["status"] == "running" and timestamp(r["heartbeat"]) < cutoff]
        for run in stale:
            def operation(db):
                row = db.execute("SELECT payload FROM test_runs WHERE id=? AND status='running'", (run["id"],)).fetchone()
                if row:
                    record = json.loads(row[0])
                    if timestamp(record["heartbeat"]) < cutoff:
                        record.update(status="interrupted", finished=now(), error="Test runner heartbeat expired. Start a fresh run.")
                        db.execute("UPDATE test_runs SET status=?,payload=? WHERE id=?", (record["status"], canonical(record).decode(), run["id"]))
            self.store.mutate("test_recovery", {"run": run["id"]}, operation)

    def history(self):
        self.recover()
        return self.store.test_runs()

    def _python_target(self, identifier):
        file = identifier.split("::", 1)[0]
        target = (self.project / file).resolve()
        if not target.is_relative_to(self.project / "tests") or not target.is_file() or target.suffix != ".py":
            raise ValueError("Failed test reference is outside the project test suite")
        return identifier

    def start(self, suite="all", rerun=None):
        if self._stop.is_set():
            raise ValueError("Test runner is shutting down")
        targets = None
        if rerun:
            previous = self.store.test_run(rerun)
            if previous["status"] not in TERMINAL or previous["project"] != str(self.project):
                raise ValueError("Choose a completed test run from this project")
            targets = {"python": [], "dashboard": []}
            for case in previous["cases"]:
                if case["status"] in {"failed", "error"}:
                    if case["suite"] == "python":
                        targets["python"].append(self._python_target(case["id"]))
                    elif case["suite"] == "dashboard":
                        targets["dashboard"].append(case["id"])
            if not any(targets.values()):
                raise ValueError("This run has no failed test cases to rerun")
            suite = previous["suite"]
        if suite not in SUITES:
            raise ValueError("Choose python, dashboard, or all")
        requested = [name for name in ("python", "dashboard") if (targets and targets[name]) or (targets is None and suite in {name, "all"})]
        available = self.availability()
        if any(not available[name] for name in requested):
            raise ValueError("Selected suite or its local runtime is unavailable")
        self.recover()
        record = {"id": str(uuid.uuid4()), "created": now(), "heartbeat": now(), "finished": None,
                  "status": "running", "suite": suite, "project": str(self.project), "parent": rerun,
                  "counts": {"passed": 0, "failed": 0, "error": 0, "skipped": 0}, "completed": 0,
                  "total": 0, "cases": [], "output": "", "duration": 0, "error": None,
                  "active_suite": None, "suites": requested}
        def operation(db):
            if db.execute("SELECT 1 FROM test_runs WHERE status='running'").fetchone():
                raise TestRunBusy("A test run is already active in this workspace")
            db.execute("INSERT INTO test_runs VALUES (?,?,?,?)", (record["id"], record["created"], record["status"], canonical(record).decode()))
        self.store.mutate("test_start", {"run": record["id"], "suite": suite, "parent": rerun}, operation)
        worker = threading.Thread(target=self._run, args=(record, requested, targets), daemon=True)
        self._workers.append(worker)
        try:
            worker.start()
        except Exception as exc:
            record.update(status="error", finished=now(), error=str(exc))
            self._save(record, final=True)
            raise
        return self.store.test_run(record["id"])

    def _save(self, record, final=False):
        record["heartbeat"] = now()
        def operation(db):
            changed = db.execute("UPDATE test_runs SET status=?,payload=? WHERE id=? AND status='running'",
                                 (record["status"], canonical(record).decode(), record["id"])).rowcount
            if changed != 1:
                raise ValueError("Test run is no longer active")
        if final:
            self.store.mutate("test_finish", {"run": record["id"], "status": record["status"], "counts": record["counts"]}, operation)
        else:
            with self.store.locked(), self.store.connect() as db:
                operation(db)

    def _terminate(self, process):
        if process.poll() is not None:
            return
        if os.name == "nt":
            subprocess.run([str(Path(os.environ["SystemRoot"]) / "System32/taskkill.exe"), "/PID", str(process.pid), "/T", "/F"], capture_output=True, timeout=10)
        else:
            os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=10)

    def _read_events(self, stream, record):
        while True:
            position = stream.tell()
            line = stream.readline()
            if not line or not line.endswith("\n"):
                stream.seek(position)
                break
            event = json.loads(line)
            if event["event"] == "collected":
                record["total"] = max(record["total"], event["total"] + sum(c["suite"] != "python" for c in record["cases"]))
            elif event["event"] == "case":
                merge_case(record, {"suite": "python", "id": event["id"], "status": event["status"],
                                    "duration": event["duration"], "detail": event["detail"]})

    def _dashboard_cases(self, output, record):
        root = ET.fromstring(output)
        cases = list(root.iter("testcase"))
        if not cases:
            raise ValueError("Dashboard runner produced no test cases")
        for case in cases:
            failure, error, skipped = case.find("failure"), case.find("error"), case.find("skipped")
            status = "error" if error is not None else "failed" if failure is not None else "skipped" if skipped is not None else "passed"
            detail = error if error is not None else failure if failure is not None else skipped
            merge_case(record, {"suite": "dashboard", "id": case.attrib["name"], "status": status,
                                "duration": float(case.get("time", "0")), "detail": "" if detail is None else ((detail.get("message", "") + "\n" + (detail.text or "")).strip()[:12000])})
        record["total"] = max(record["total"], record["completed"])

    def _run_suite(self, record, suite, targets, directory):
        events_path, output_path = directory / "events.jsonl", directory / "output.txt"
        events_path.write_text("", encoding="utf-8")
        environment = {**os.environ, "PYTHONUNBUFFERED": "1", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
                       "SGSC_TEST_EVENTS": str(events_path), "PYTHONPATH": str(Path(__file__).resolve().parent.parent) + os.pathsep + str(self.project)}
        environment.pop("PYTEST_ADDOPTS", None)
        if suite == "python":
            command = [sys.executable, "-m", "pytest", "-p", "sgsc.pytest_reporter", "-p", "no:cacheprovider", "-q", "--tb=short",
                       "--basetemp", str(directory / "pytest-tmp"), *(targets or ["tests"])]
        else:
            command = [node_executable(), "--test", "--test-reporter=junit"]
            if targets:
                command.append("--test-name-pattern=^(?:" + "|".join(re.escape(name) for name in targets) + ")$")
            command.append("tests/dashboard.test.mjs")
        options = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {"start_new_session": True}
        started = time.monotonic()
        with output_path.open("wb") as output, events_path.open("r", encoding="utf-8") as events:
            process = subprocess.Popen(command, cwd=self.project, env=environment, stdout=output, stderr=subprocess.STDOUT, **options)
            try:
                while True:
                    if suite == "python":
                        self._read_events(events, record)
                    with output_path.open("rb") as current:
                        current.seek(max(0, output_path.stat().st_size - 64000))
                        record["output"] = current.read().decode("utf-8", errors="replace")
                    self._save(record)
                    if self._stop.is_set():
                        raise InterruptedError("Test runner stopped")
                    if time.monotonic() - started > self.timeout:
                        raise TimeoutError("Test suite exceeded its execution limit")
                    if output_path.stat().st_size > 8 * 1024 * 1024 or events_path.stat().st_size > 32 * 1024 * 1024:
                        raise ValueError("Test output exceeded its size limit")
                    if process.poll() is not None:
                        break
                    self._stop.wait(.25)
                if suite == "python":
                    self._read_events(events, record)
                else:
                    self._dashboard_cases(output_path.read_text(encoding="utf-8-sig"), record)
                record["output"] = output_path.read_bytes()[-64000:].decode("utf-8", errors="replace")
                if process.returncode not in {0, 1}:
                    raise ValueError(f"{suite} runner exited with code {process.returncode}")
                if process.returncode == 1 and not any(c["suite"] == suite and c["status"] in {"failed", "error"} for c in record["cases"]):
                    raise ValueError(f"{suite} runner failed without a test failure report")
                return process.returncode
            finally:
                self._terminate(process)

    def _run(self, record, requested, targets):
        started = time.monotonic()
        try:
            for suite in requested:
                record["active_suite"] = suite
                with tempfile.TemporaryDirectory(prefix="sgsc-test-execution-") as temporary:
                    self._run_suite(record, suite, targets[suite] if targets else None, Path(temporary))
            record["status"] = "failed" if record["counts"]["failed"] or record["counts"]["error"] else "passed"
        except InterruptedError as exc:
            record.update(status="interrupted", error=str(exc))
        except Exception as exc:
            record.update(status="error", error=str(exc) or type(exc).__name__)
        finally:
            record.update(finished=now(), active_suite=None, duration=time.monotonic() - started)
            try:
                self._save(record, final=True)
            except Exception:
                # Preserve an explicit terminal record if the audit mirror failed after a DB commit.
                with self.store.locked(), self.store.connect() as db:
                    db.execute("UPDATE test_runs SET status='error',payload=? WHERE id=? AND status='running'",
                               (canonical({**record, "status": "error", "error": "Could not record test completion in the audit log"}).decode(), record["id"]))

    def close(self):
        self._stop.set()
        for worker in self._workers:
            worker.join(timeout=15)
