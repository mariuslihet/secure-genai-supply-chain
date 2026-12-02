"""Deadline management, exact-owner queues, and auditable finding history."""
import csv
import io
import json
from datetime import date, timedelta

import pytest

from sgsc.findings import FindingService, findings_csv
from sgsc.engine import Engine
from test_findings import review_workspace
from test_contracts import dashboard, cli


def test_deadlines_preserve_clear_and_complete_without_changing_scan(review_workspace, monkeypatch):
    _, store, run, service = review_workspace
    monkeypatch.setattr('sgsc.findings.today_utc', lambda: date(2026, 12, 2))
    fingerprint = service.queue(run['id'])['findings'][0]['fingerprint']
    service.update(run['id'], [fingerprint], 'in_progress', due='2026-12-01')
    queued = service.queue(run['id'], due='overdue')
    assert len(queued['findings']) == 1
    assert queued['findings'][0]['review']['due'] == '2026-12-01'
    assert queued['summary']['deadlines']['overdue'] == 1
    service.update(run['id'], [fingerprint], 'reviewed')
    assert service.queue(run['id'], due='overdue')['findings'] == []
    row = service.queue(run['id'], due='completed')['findings'][0]
    assert row['review']['due'] == '2026-12-01'
    service.update(run['id'], [fingerprint], 'open', due='2026-12-02')
    assert service.queue(run['id'], due='scheduled')['findings'][0]['fingerprint'] == fingerprint
    service.update(run['id'], [fingerprint], 'open', due='')
    assert len(service.queue(run['id'], due='none')['findings']) == len(service.queue(run['id'])['findings'])
    assert store.run(run['id']) == run and store.audit_valid()


@pytest.mark.parametrize('bad', ['2026-02-30', '20261202', '2026-12-02T12:00:00Z', 'tomorrow', [], 123, True])
def test_invalid_deadline_updates_are_atomic(review_workspace, bad):
    _, store, run, service = review_workspace
    row = service.queue(run['id'])['findings'][0]
    before = store.audit_events()['total']
    with pytest.raises(ValueError):
        service.update(run['id'], [row['fingerprint']], 'reviewed', owner='Changed', due=bad)
    assert store.audit_events()['total'] == before
    assert service.queue(run['id'])['findings'][0]['review']['status'] == 'open'


def test_exact_owner_assignment_filters_and_csv(review_workspace):
    _, _, run, service = review_workspace
    rows = service.queue(run['id'])['findings']
    service.update(run['id'], [rows[0]['fingerprint']], 'in_progress', owner='Alice', due='2026-12-31')
    service.update(run['id'], [rows[1]['fingerprint']], 'in_progress', owner='Alice B')
    queue = service.queue(run['id'], owner='alice', assignment='assigned')
    assert len(queue['findings']) == 1 and queue['findings'][0]['review']['owner'] == 'Alice'
    assert len(service.queue(run['id'], assignment='unassigned')['findings']) == len(rows) - 2
    exported = list(csv.DictReader(io.StringIO(findings_csv(queue).decode('utf-8-sig'))))
    assert exported[0]['due'] == '2026-12-31' and exported[0]['deadline_state'] == queue['findings'][0]['deadline_state']
    service.update(run['id'], [rows[0]['fingerprint']], 'open', owner='')
    assert len(service.queue(run['id'], assignment='unassigned')['findings']) == len(rows) - 1
    for query in ({'assignment': 'mine'}, {'due': 'tomorrow'}, {'owner': 'x' * 81}, {'owner': []}, {'assignment': []}, {'due': []}):
        with pytest.raises(ValueError):
            service.queue(run['id'], **query)


def test_history_spans_unchanged_scans_and_is_paginated(review_workspace):
    root, store, run, service = review_workspace
    row = next(r for r in service.queue(run['id'])['findings'] if r['path'] == 'a.py')
    fingerprint = row['fingerprint']
    service.update(run['id'], [fingerprint], 'in_progress', 'Alice', 'Review started', due='2026-12-20')
    next_run = Engine(store).scan(root)
    assert next(r for r in service.queue(next_run['id'])['findings'] if r['fingerprint'] == fingerprint)['review']['due'] == '2026-12-20'
    service.update(next_run['id'], [fingerprint], 'reviewed', 'Bob', 'Review completed')
    history = service.history(next_run['id'], fingerprint, limit=1)
    assert history['total'] == 2 and history['audit_valid']
    assert history['events'][0]['review']['owner'] == 'Bob'
    assert history['events'][0]['review']['source_run'] == next_run['id']
    older = service.history(next_run['id'], fingerprint, limit=1, offset=1)
    assert older['events'][0]['review']['note'] == 'Review started'
    assert older['events'][0]['hash'] != history['events'][0]['hash']
    (root / 'a.py').write_text('changed artifact bytes')
    changed = Engine(store).scan(root)
    new_row = next(r for r in service.queue(changed['id'])['findings'] if r['path'] == 'a.py')
    assert service.history(changed['id'], new_row['fingerprint'])['events'] == []
    with pytest.raises(ValueError):
        service.history(changed['id'], fingerprint)
    assert store.audit_valid()


def test_history_validation_and_audit_damage(review_workspace):
    _, store, run, service = review_workspace
    fingerprint = service.queue(run['id'])['findings'][0]['fingerprint']
    for query in ({'limit': 0}, {'limit': 201}, {'offset': -1}, {'limit': True}, {'offset': '0'}):
        with pytest.raises(ValueError):
            service.history(run['id'], fingerprint, **query)
    with pytest.raises(ValueError):
        service.history(run['id'], 'f' * 64)
    with store.log.open('ab') as stream:
        stream.write(b'audit damage')
    with pytest.raises(ValueError, match='Audit integrity'):
        service.history(run['id'], fingerprint)


def test_cli_deadlines_filters_and_history(review_workspace):
    _, store, run, service = review_workspace
    fingerprint = service.queue(run['id'])['findings'][0]['fingerprint']
    future = (date.today() + timedelta(days=7)).isoformat()
    result = cli(store.directory, 'review-findings', run['id'], '--finding', fingerprint, '--status', 'in_progress', '--owner', 'CLI reviewer', '--due', future)
    assert result.returncode == 0, result.stderr
    result = cli(store.directory, 'findings', run['id'], '--owner', 'CLI reviewer', '--due', 'scheduled')
    assert result.returncode == 0, result.stderr
    assert len(json.loads(result.stdout)['findings']) == 1
    result = cli(store.directory, 'finding-history', run['id'], fingerprint, '--limit', '1')
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)['events'][0]['review']['due'] == future


def test_http_deadlines_history_and_authorization(dashboard):
    import re
    root, store, request = dashboard
    (root / 'review.py').write_text('static source')
    run = Engine(store).scan(root)
    row = FindingService(store).queue(run['id'])['findings'][0]
    token = re.search(rb'name="sgsc-token" content="([^"]+)"', request('GET', '/')[1])[1].decode()
    headers = {'Content-Type': 'application/json', 'X-SGSC-Token': token}
    future = (date.today() + timedelta(days=7)).isoformat()
    body = json.dumps({'run': run['id'], 'findings': [row['fingerprint']], 'status': 'in_progress', 'due': future})
    assert request('POST', '/api/findings/review', body)[0] == 403
    assert request('POST', '/api/findings/review', body, headers)[0] == 200
    assert request('POST', '/api/findings/review', json.dumps({'run': [], 'findings': [row['fingerprint']], 'status': 'open'}), headers)[0] == 400
    status, payload, _ = request('GET', '/api/findings?run=' + run['id'] + '&assignment=unassigned&due=scheduled')
    assert status == 200 and json.loads(payload)['findings']
    history_url = '/api/findings/history?run=' + run['id'] + '&finding=' + row['fingerprint']
    status, payload, _ = request('GET', history_url)
    assert status == 200 and json.loads(payload)['total'] == 1
    for suffix in ('&limit=0', '&offset=-1', '&limit=1&limit=2', '&command=bad'):
        assert request('GET', history_url + suffix)[0] == 400
    assert store.run(run['id']) == run


def test_history_selects_one_finding_from_bulk_reviews(review_workspace):
    _, store, run, service = review_workspace
    rows = service.queue(run['id'])['findings'][:2]
    fingerprints = [row['fingerprint'] for row in rows]
    service.update(run['id'], fingerprints, 'in_progress', 'Reviewer', 'Shared note')
    service.update(run['id'], [fingerprints[1]], 'reviewed', note='Other finding only')
    history = service.history(run['id'], fingerprints[0])
    assert history['total'] == 1
    assert history['events'][0]['review']['note'] == 'Shared note'
    assert history['events'][0]['review']['fingerprint'] == fingerprints[0]
    assert store.audit_valid()
