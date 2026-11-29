"""Structured local progress for the dashboard's fixed pytest command."""
import json
import os


def emit(payload):
    destination = os.environ.get("SGSC_TEST_EVENTS")
    if destination:
        with open(destination, "a", encoding="utf-8") as stream:
            stream.write(json.dumps(payload) + "\n")


def pytest_collection_finish(session):
    emit({"event": "collected", "total": len(session.items)})


def pytest_collectreport(report):
    if report.failed:
        emit({"event": "case", "id": report.nodeid, "status": "error", "duration": 0,
              "detail": str(report.longrepr)[:12000]})


def pytest_runtest_logreport(report):
    if report.when == "call" or report.failed or report.skipped:
        status = "error" if report.failed and report.when != "call" else report.outcome
        emit({"event": "case", "id": report.nodeid, "status": status,
              "duration": report.duration, "detail": str(report.longrepr)[:12000] if not report.passed else ""})
