import csv
import io
import json
import re
import uuid

import pytest

from sgsc.engine import Engine
from sgsc.findings import FindingService, run_findings, findings_csv
from sgsc.store import Store
from test_contracts import dashboard, cli


@pytest.fixture
def review_workspace(tmp_path):
    root = tmp_path / 'artifacts'
    root.mkdir()
    for name in ('a.py', 'b.py', 'stable.py'):
        (root / name).write_text('print("static inspection only")')
    (root / 'weights.bin').write_bytes(b'local artifact data')
    store = Store(tmp_path / 'state')
    run = Engine(store).scan(root)
    return root, store, run, FindingService(store)


def test_priorities_and_exact_fingerprint_identity():
    run = {'id': 'first', 'root': '/artifacts', 'artifacts': [{'path': 'a.py', 'sha256': 'a' * 64}], 'traces': []}
    for rule, severity, waived, path in [('signature', 'error', False, '*'), ('executable', 'error', False, 'a.py'),
                                         ('advisory', 'warning', False, 'a.py'), ('waiver', 'error', True, 'a.py')]:
        run['traces'].append({'path': path, 'rule': rule, 'severity': severity, 'waived': waived, 'passed': False, 'reason': rule})
    findings = run_findings(run)
    assert [r['priority'] for r in findings] == [0, 1, 2, 3]
    run['id'] = 'second'
    updated = run_findings(run)
    assert findings[0]['fingerprint'] != updated[0]['fingerprint']
    assert findings[1]['fingerprint'] == updated[1]['fingerprint']
    run['traces'][1]['waived'] = True
    waived = next(row for row in run_findings(run) if row['rule'] == 'executable')
    assert waived['fingerprint'] != updated[1]['fingerprint']
    run['traces'][1]['waived'] = False
    run['artifacts'][0]['sha256'] = 'b' * 64
    assert updated[1]['fingerprint'] != run_findings(run)[1]['fingerprint']


def test_review_persistence_carry_forward_and_changed_bytes_reset(review_workspace, tmp_path):
    root, store, run, service = review_workspace
    original = store.run(run['id'])
    finding = next(r for r in service.queue(run['id'])['findings'] if r['path'] == 'a.py' and r['rule'] == 'executable')
    result = service.update(run['id'], [finding['fingerprint']], 'reviewed', 'Reviewer', 'Static source review completed')
    assert result['verdict'] == 'blocked'
    assert store.run(run['id']) == original
    reloaded = FindingService(Store(store.directory))
    same = Engine(store).scan(root)
    retained = next(r for r in reloaded.queue(same['id'])['findings'] if r['fingerprint'] == finding['fingerprint'])
    assert retained['review']['status'] == 'reviewed' and retained['review']['owner'] == 'Reviewer'
    (root / 'a.py').write_text('print("changed bytes")')
    changed = Engine(store).scan(root)
    reset = next(r for r in service.queue(changed['id'])['findings'] if r['path'] == 'a.py' and r['rule'] == 'executable')
    assert reset['review']['status'] == 'open'
    other_root = tmp_path / 'other-artifacts'
    other_root.mkdir()
    (other_root / 'a.py').write_text('print("static inspection only")')
    other = Engine(store).scan(other_root)
    assert all(r['review']['status'] == 'open' for r in service.queue(other['id'])['findings'])
    assert store.audit_valid()


def test_baseline_new_changed_persistent_and_resolved(review_workspace):
    root, store, before, service = review_workspace
    (root / 'a.py').unlink()
    (root / 'b.py').write_text('print("modified script")')
    (root / 'new.py').write_text('print("new script")')
    current = Engine(store).scan(root)
    queue = service.queue(current['id'], before['id'])
    changes = {r['path']: r['change'] for r in queue['findings'] if r['rule'] == 'executable'}
    assert changes == {'b.py': 'changed', 'stable.py': 'persistent', 'new.py': 'new'}
    assert any(r['path'] == 'a.py' for r in queue['resolved'])
    assert queue['summary']['resolved'] >= 1 and queue['same_root']
    assert queue['same_policy'] is True and queue['baseline_stage'] == queue['stage']
    with pytest.raises(ValueError):
        service.queue(current['id'], current['id'])


def test_comparison_identifies_policy_changes(review_workspace):
    root, store, before, service = review_workspace
    original = service.queue(before['id'])['findings'][0]
    service.update(before['id'], [original['fingerprint']], 'reviewed', 'Reviewer')
    current = Engine(store).scan(root, policy={'rules': [{'id': 'small_files', 'field': 'size', 'op': 'max', 'value': 1}]})
    queue = service.queue(current['id'], before['id'])
    assert queue['same_policy'] is False
    assert any(r['rule'] == 'small_files' and r['change'] == 'new' for r in queue['findings'])
    assert all(r['review']['status'] == 'open' for r in queue['findings'])


def test_bulk_updates_filters_and_optional_fields(review_workspace):
    _, store, run, service = review_workspace
    rows = service.queue(run['id'])['findings']
    fingerprints = [r['fingerprint'] for r in rows[:2]]
    service.update(run['id'], fingerprints, 'in_progress', 'Alice', 'Needs static review')
    service.update(run['id'], fingerprints, 'reviewed')
    queue = service.queue(run['id'], review='reviewed', search='alice')
    assert len(queue['findings']) == 2
    assert all(r['review']['note'] == 'Needs static review' for r in queue['findings'])
    assert service.queue(run['id'], state='advisory')['findings'] == []
    assert service.queue(run['id'], search='does not exist')['findings'] == []
    for kwargs in ({'state': 'bad'}, {'review': 'bad'}, {'search': 'x' * 201}):
        with pytest.raises(ValueError):
            service.queue(run['id'], **kwargs)
    events = store.audit_events()['events']
    assert any(e['event'] == 'finding_review' and len(e['data']['reviews']) == 2 for e in events)


def test_invalid_bulk_updates_are_atomic(review_workspace):
    _, _, run, service = review_workspace
    fingerprint = service.queue(run['id'])['findings'][0]['fingerprint']
    for fingerprints in ([], [fingerprint] * 2, [fingerprint, 'unknown'], [str(i) for i in range(51)], [{'bad': 'type'}]):
        with pytest.raises(ValueError):
            service.update(run['id'], fingerprints, 'reviewed')
    for status in ('resolved', [], 123):
        with pytest.raises(ValueError):
            service.update(run['id'], [fingerprint], status)
    for kwargs in ({'owner': 'x' * 81}, {'note': 'x' * 2001}, {'owner': []}, {'note': 4}):
        with pytest.raises(ValueError):
            service.update(run['id'], [fingerprint], 'reviewed', **kwargs)
    assert service.queue(run['id'])['summary']['reviews'] == {'open': len(service.queue(run['id'])['findings'])}


def test_corrupt_audit_blocks_review_mutation(review_workspace):
    _, store, run, service = review_workspace
    fingerprint = service.queue(run['id'])['findings'][0]['fingerprint']
    with store.log.open('ab') as stream:
        stream.write(b'corrupted audit')
    with pytest.raises(ValueError, match='Audit integrity'):
        service.update(run['id'], [fingerprint], 'reviewed')
    with store.connect() as db:
        assert db.execute('SELECT COUNT(*) FROM finding_reviews').fetchone()[0] == 0


def test_csv_exports_escape_spreadsheet_formulas(review_workspace):
    root, store, _, service = review_workspace
    (root / '=formula.py').write_text('print("text")')
    run = Engine(store).scan(root)
    row = next(r for r in service.queue(run['id'])['findings'] if r['path'] == '=formula.py')
    service.update(run['id'], [row['fingerprint']], 'in_progress', '+Owner', '@formula')
    data = findings_csv(service.queue(run['id']))
    exported = list(csv.DictReader(io.StringIO(data.decode('utf-8-sig'))))
    target = next(r for r in exported if r['path'] == "'=formula.py")
    assert target['owner'] == "'+Owner" and target['note'] == "'@formula"
    assert target['sha256'] == row['sha256']


def test_schema_v3_upgrade_preserves_scan_and_audit(review_workspace):
    _, store, run, _ = review_workspace
    with store.connect() as db:
        db.execute('DROP TABLE finding_reviews')
        db.execute('PRAGMA user_version=3')
    upgraded = Store(store.directory)
    assert upgraded.run(run['id']) == run and upgraded.audit_valid()
    with upgraded.connect() as db:
        assert db.execute('PRAGMA user_version').fetchone()[0] == 4
        assert db.execute('SELECT COUNT(*) FROM finding_reviews').fetchone()[0] == 0


def test_cli_queue_review_and_filtered_csv(review_workspace, tmp_path):
    _, store, run, _ = review_workspace
    result = cli(store.directory, 'findings', run['id'])
    assert result.returncode == 0, result.stderr
    fingerprint = json.loads(result.stdout)['findings'][0]['fingerprint']
    result = cli(store.directory, 'review-findings', run['id'], '--finding', fingerprint, '--status', 'reviewed', '--owner', 'CLI reviewer')
    assert result.returncode == 0, result.stderr
    destination = tmp_path / 'reports' / 'findings.csv'
    result = cli(store.directory, 'findings', run['id'], '--review', 'reviewed', '--csv', destination)
    assert result.returncode == 0 and destination.exists()
    rows = list(csv.DictReader(io.StringIO(destination.read_text(encoding='utf-8-sig'))))
    assert len(rows) == 1 and rows[0]['owner'] == 'CLI reviewer'


def test_http_findings_security_and_exports(dashboard):
    root, store, request = dashboard
    before = Engine(store).scan(root)
    (root / 'review.py').write_text('print("static source")')
    run = Engine(store).scan(root)
    token = re.search(rb'name="sgsc-token" content="([^"]+)"', request('GET', '/')[1])[1].decode()
    headers = {'Content-Type': 'application/json', 'X-SGSC-Token': token}
    status, payload, _ = request('GET', '/api/findings?run=' + run['id'] + '&baseline=' + before['id'])
    assert status == 200
    row = next(r for r in json.loads(payload)['findings'] if r['rule'] == 'executable' and r['path'] == 'review.py')
    assert row['change'] == 'new'
    body = json.dumps({'run': run['id'], 'findings': [row['fingerprint']], 'status': 'reviewed', 'owner': 'Reviewer'})
    assert request('POST', '/api/findings/review', body)[0] == 403
    assert request('POST', '/api/findings/review', body, {**headers, 'Origin': 'http://external.test'})[0] == 403
    assert request('POST', '/api/findings/review', body, headers)[0] == 200
    status, payload, download = request('GET', '/api/findings.csv?run=' + run['id'] + '&review=reviewed')
    assert status == 200 and b'Reviewer' in payload and '.csv' in download['Content-Disposition']
    for url in ('/api/findings', '/api/findings?run=a&run=b', '/api/findings?run=' + run['id'] + '&review=invalid'):
        assert request('GET', url)[0] == 400
    assert request('POST', '/api/findings/review', json.dumps({'run': run['id'], 'command': 'bad'}), headers)[0] == 400
    assert store.run(run['id']) == run and store.audit_valid()
