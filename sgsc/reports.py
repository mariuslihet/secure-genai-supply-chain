"""Machine-readable reports generated from persisted verification evidence."""
import json
import re
import xml.etree.ElementTree as ET
from urllib.parse import quote

from .common import digest


def xml_text(value):
    return re.sub(r"[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]", "\ufffd", str(value))


def scan_sarif(run):
    rules = sorted({trace["rule"] for trace in run["traces"]})
    results = []
    for trace in run["traces"]:
        if trace["passed"]:
            continue
        result = {"ruleId": trace["rule"], "level": "warning" if trace["severity"] == "warning" else "error",
                  "message": {"text": trace["reason"]},
                  "partialFingerprints": {"sgsc/v1": digest({"path": trace["path"], "rule": trace["rule"], "digest": trace.get("digest")})},
                  "properties": {"runId": run["id"], "waived": bool(trace.get("waived"))}}
        if trace["path"] != ".":
            result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": quote(trace["path"], safe="/")}}}]
        if trace.get("waived"):
            result["suppressions"] = [{"kind": "external", "status": "accepted", "justification": "Local waiver " + str(trace.get("waiver"))}]
        results.append(result)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "secure-genai-supply-chain", "rules": [{"id": rule} for rule in rules]}},
        "invocations": [{"executionSuccessful": True, "properties": {"gateStatus": run["status"], "stage": run["stage"]}}],
        "results": results, "properties": {"runId": run["id"], "scanTime": run["time"]}}]}


def junit_document(name, cases, properties=None):
    counts = {status: sum(case["status"] == status for case in cases) for status in ("failed", "error", "skipped")}
    suite = ET.Element("testsuite", name=xml_text(name), tests=str(len(cases)), failures=str(counts["failed"]),
                       errors=str(counts["error"]), skipped=str(counts["skipped"]),
                       time=str(sum(max(0, case.get("duration", 0)) for case in cases)))
    if properties:
        entries = ET.SubElement(suite, "properties")
        for key, value in properties.items():
            ET.SubElement(entries, "property", name=xml_text(key), value=xml_text(value))
    for case in cases:
        item = ET.SubElement(suite, "testcase", name=xml_text(case["id"]), classname=xml_text(case.get("suite", name)),
                             time=str(max(0, case.get("duration", 0))))
        tag = {"failed": "failure", "error": "error", "skipped": "skipped"}.get(case["status"])
        if tag:
            child = ET.SubElement(item, tag, message=xml_text(case.get("reason", case["status"])))
            child.text = xml_text(case.get("detail", case.get("reason", "")))
    return ET.tostring(suite, encoding="utf-8", xml_declaration=True)


def scan_junit(run):
    cases = []
    for trace in run["traces"]:
        advisory = trace.get("waived") or (not trace["passed"] and trace["severity"] == "warning")
        status = "passed" if trace["passed"] else "skipped" if advisory else "failed"
        cases.append({"id": trace["path"] + " :: " + trace["rule"], "suite": run["stage"], "status": status,
                      "reason": trace["reason"], "detail": json.dumps(trace, ensure_ascii=False)})
    return junit_document("sgsc-verification", cases, {"run_id": run["id"], "gate_status": run["status"], "scan_time": run["time"]})


def test_junit(record):
    cases = list(record["cases"])
    if record["status"] in {"running", "error", "interrupted"}:
        cases.append({"id": "test-runner", "suite": "infrastructure", "status": "error",
                      "reason": record.get("error") or "Test run is incomplete"})
    return junit_document("sgsc-tests", cases, {"run_id": record["id"], "status": record["status"]})
