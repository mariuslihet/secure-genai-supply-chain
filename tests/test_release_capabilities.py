import copy
import json
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

import pytest

from sgsc.common import write
from sgsc.engine import Engine
from sgsc.health import health_check
from sgsc.reports import scan_sarif, scan_junit, test_junit as export_test_junit
from sgsc.store import Store
from test_contracts import cli, dashboard


def test_scan_reports_encode_failures_warnings_waivers_and_uri(dashboard):
    root, store, request = dashboard
    path = root / 'script space#name.py'
    path.write_text('print("local script")\n')
    run = Engine(store).scan(root)
    sarif = scan_sarif(run)
    assert sarif['version'] == '2.1.0'
    results = sarif['runs'][0]['results']
    failure = next(result for result in results if result['ruleId'] == 'executable')
    assert failure['locations'][0]['physicalLocation']['artifactLocation']['uri'] == 'script%20space%23name.py'
    assert failure['level'] == 'error'
    assert failure['partialFingerprints']
    assert scan_sarif(copy.deepcopy(run)) == sarif
    modified = copy.deepcopy(run)
    trace = next(trace for trace in modified['traces'] if trace['rule'] == 'executable' and not trace['passed'])
    trace.update(waived=True, waiver=str(uuid.uuid4()), severity='warning')
    suppressed = next(result for result in scan_sarif(modified)['runs'][0]['results'] if result['ruleId'] == 'executable')
    assert suppressed['suppressions'][0]['status'] == 'accepted'
    assert suppressed['level'] == 'warning'
    report = ET.fromstring(scan_junit(run))
    assert int(report.attrib['failures']) >= 1
    assert int(report.attrib['tests']) == len(run['traces'])
    waived = ET.fromstring(scan_junit(modified))
    assert int(waived.attrib['skipped']) >= 1


def test_junit_escapes_xml_and_invalid_characters(dashboard):
    root, store, request = dashboard
    run = Engine(store).scan(root)
    run['traces'][0].update(passed=False, reason='Bad <value> & "quote"\x00\x1f', waived=False)
    report = ET.fromstring(scan_junit(run))
    failure = report.find('testcase/failure')
    assert failure is not None
    assert 'Bad <value>' in failure.attrib['message']
    assert '\ufffd' in failure.attrib['message']


@pytest.mark.parametrize('status', ['running', 'error', 'interrupted'])
def test_test_report_never_marks_incomplete_run_as_passed(status):
    record = {'id': str(uuid.uuid4()), 'status': status, 'cases': [], 'error': 'Runner stopped'}
    report = ET.fromstring(export_test_junit(record))
    assert report.attrib['errors'] == '1'
    assert report.find('testcase/error') is not None


def test_scan_report_http_and_cli_contracts(dashboard, tmp_path):
    root, store, request = dashboard
    run = Engine(store).scan(root)
    for name in ('sarif', 'junit'):
        response = request('GET', f'/api/runs/{run["id"]}/{name}')
        assert response[0] == 200
        assert 'attachment' in response[2]['Content-Disposition']
        if name == 'sarif':
            assert json.loads(response[1]) == scan_sarif(run)
        else:
            assert ET.fromstring(response[1]).attrib['failures'] == '0'
        destination = tmp_path / ('report.' + name)
        result = cli(store.directory, 'report', run['id'], '--format', name, '--out', destination)
        assert result.returncode == 0, result.stderr
        assert destination.read_bytes()


def test_test_report_download_and_cli(dashboard, tmp_path):
    root, store, request = dashboard
    identifier = str(uuid.uuid4())
    record = {'id': identifier, 'created': datetime.now(timezone.utc).isoformat(), 'status': 'failed',
              'cases': [{'id': 'test_actual', 'suite': 'python', 'status': 'failed', 'duration': .1, 'detail': 'Assertion failed'}]}
    with store.connect() as db:
        db.execute('INSERT INTO test_runs VALUES (?,?,?,?)', (identifier, record['created'], record['status'], json.dumps(record)))
    response = request('GET', f'/api/tests/{identifier}/junit')
    assert response[0] == 200
    assert ET.fromstring(response[1]).attrib['failures'] == '1'
    assert json.loads(request('GET', f'/api/tests/{identifier}/report')[1]) == record
    destination = tmp_path / 'tests.xml'
    result = cli(store.directory, 'test-report', identifier, '--out', destination)
    assert result.returncode == 0, result.stderr
    assert ET.fromstring(destination.read_bytes()).attrib['failures'] == '1'


def test_policy_preview_uses_saved_inventory_without_changing_scan(dashboard, tmp_path):
    root, store, request = dashboard
    original = Engine(store).scan(root)
    (root / 'weights.bin').unlink()
    policy = {'rules': [{'id': 'small', 'field': 'size', 'op': 'max', 'value': 1}]}
    result = Engine(store).preview_policy(original['id'], policy)
    assert result['mode'] == 'saved_inventory'
    assert result['source_time'] == original['time']
    assert result['status'] == 'blocked'
    assert store.run(original['id']) == original
    assert len(store.runs()) == 1
    assert store.audit_valid()
    path = tmp_path / 'policy.yaml'
    write(path, policy)
    command = cli(store.directory, 'policy-preview', original['id'], '--policy', path)
    assert command.returncode == 1
    assert json.loads(command.stdout)['source_run'] == original['id']


def test_policy_preview_http_csrf_stage_and_invalid_rules(dashboard):
    import re
    root, store, request = dashboard
    original = Engine(store).scan(root)
    token = re.search(rb'name="sgsc-token" content="([^"]+)"', request('GET', '/')[1])[1].decode()
    headers = {'Content-Type': 'application/json', 'X-SGSC-Token': token}
    payload = {'run': original['id'], 'policy': {}, 'stage': 'release'}
    assert request('POST', '/api/policy-preview', json.dumps(payload))[0] == 403
    response = request('POST', '/api/policy-preview', json.dumps(payload), headers)
    assert response[0] == 200
    assert json.loads(response[1])['stage'] == 'release'
    invalid = {**payload, 'policy': {'rules': [{'id': 'bad', 'field': 'size', 'op': 'execute'}]}}
    assert request('POST', '/api/policy-preview', json.dumps(invalid), headers)[0] == 400
    assert request('POST', '/api/policy-preview', json.dumps({**payload, 'path': '/private'}), headers)[0] == 400


def test_health_http_cli_and_audit_failure(dashboard):
    root, store, request = dashboard
    result = health_check(store)
    assert result['status'] == 'passed'
    assert {'python', 'database', 'audit'} <= {check['id'] for check in result['checks']}
    assert json.loads(request('GET', '/api/health')[1])['status'] == 'passed'
    assert cli(store.directory, 'doctor', '--require-tests').returncode == 0
    store.mutate('local_check', {'reference': uuid.uuid4().hex})
    store.log.write_text('modified audit mirror\n')
    result = health_check(store)
    assert result['status'] == 'blocked'
    assert next(check for check in result['checks'] if check['id'] == 'audit')['passed'] is False
    assert cli(store.directory, 'doctor').returncode == 1


def test_health_missing_optional_tools_can_be_enforced(dashboard, monkeypatch):
    root, store, request = dashboard
    monkeypatch.setattr('sgsc.health.TestRunner.availability', lambda self: {'python': False, 'dashboard': False})
    assert health_check(store)['status'] == 'passed'
    assert health_check(store, require_tests=True)['status'] == 'blocked'
