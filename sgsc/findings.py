"""Evidence-derived finding queues and audited human review workflows."""
import csv
import io
import json
from datetime import date, datetime, timezone
from collections import Counter

from .common import canonical, digest, now
from .engine import NONWAIVABLE

REVIEW_STATES = {'open', 'in_progress', 'reviewed'}
FINDING_STATES = {'blocking', 'advisory', 'waived'}
DEADLINE_STATES = {'all', 'overdue', 'scheduled', 'none', 'completed'}


def today_utc():
    return datetime.now(timezone.utc).date()


def deadline_state(review, today):
    if review['status'] == 'reviewed':
        return 'completed'
    if not review.get('due'):
        return 'none'
    return 'overdue' if review['due'] < today.isoformat() else 'scheduled'


def run_findings(run):
    artifacts = {a['path']: a for a in run.get('artifacts', [])}
    rows = []
    for trace in run['traces']:
        if trace['passed']:
            continue
        artifact = artifacts.get(trace['path'])
        state = 'waived' if trace.get('waived') else 'advisory' if trace['severity'] == 'warning' else 'blocking'
        identity = {'root': run['root'], 'path': trace['path'], 'rule': trace['rule'], 'severity': trace['severity'],
                    'state': state, 'policy': run.get('policy_digest'), 'sha256': artifact['sha256'] if artifact else None}
        if artifact is None:
            identity['run'] = run['id']
        priority = 3 if state == 'waived' else 2 if state == 'advisory' else 0 if trace['rule'] in NONWAIVABLE else 1
        rows.append({'fingerprint': digest(identity), 'path': trace['path'], 'rule': trace['rule'],
                     'sha256': artifact['sha256'] if artifact else None, 'severity': trace['severity'],
                     'state': state, 'priority': priority, 'reason': trace['reason'], 'waiver': trace.get('waiver')})
    return sorted(rows, key=lambda row: (row['priority'], row['path'], row['rule']))


def finding_changes(previous, current):
    before = {(r['path'], r['rule']): r for r in previous}
    after = {(r['path'], r['rule']): r for r in current}
    changes = {}
    for key, row in after.items():
        old = before.get(key)
        changes[row['fingerprint']] = 'new' if old is None else 'changed' if any(
            row[field] != old[field] for field in ('state', 'severity', 'sha256')) else 'persistent'
    resolved = [row for key, row in before.items() if key not in after]
    return changes, resolved


class FindingService:
    def __init__(self, store):
        self.store = store

    def queue(self, run_id, baseline_id=None, state='all', review='all', search='', owner=None, assignment='all', due='all'):
        if not isinstance(state, str) or not isinstance(review, str) or state not in FINDING_STATES | {'all'} or review not in REVIEW_STATES | {'all'}:
            raise ValueError('Unknown finding or review filter')
        if not isinstance(assignment, str) or assignment not in {'all', 'assigned', 'unassigned'}:
            raise ValueError('Assignment must be all, assigned, or unassigned')
        if not isinstance(due, str) or due not in DEADLINE_STATES:
            raise ValueError('Unknown deadline filter')
        if owner is not None and (not isinstance(owner, str) or len(owner) > 80):
            raise ValueError('Owner filter is limited to 80 characters')
        if not isinstance(search, str) or len(search) > 200:
            raise ValueError('Finding search is limited to 200 characters')
        run = self.store.run(run_id)
        rows = run_findings(run)
        with self.store.connect() as db:
            reviews = {r['fingerprint']: json.loads(r['payload']) for r in db.execute(
                'SELECT fingerprint,payload FROM finding_reviews WHERE root_digest=?', (digest(run['root']),))}
        resolved, changes, same_root, same_policy, baseline_stage = [], {}, None, None, None
        if baseline_id is not None:
            if baseline_id == run_id:
                raise ValueError('Select a different scan as the baseline')
            baseline = self.store.run(baseline_id)
            changes, resolved = finding_changes(run_findings(baseline), rows)
            same_root = baseline['root'] == run['root']
            same_policy = baseline.get('policy_digest') == run.get('policy_digest') if baseline.get('policy_digest') and run.get('policy_digest') else None
            baseline_stage = baseline.get('stage')
        today = today_utc()
        for row in rows:
            row['review'] = {'status': 'open', 'owner': '', 'note': '', 'updated': None, 'due': None} | reviews.get(row['fingerprint'], {})
            row['deadline_state'] = deadline_state(row['review'], today)
            row['change'] = changes.get(row['fingerprint'])
        summary = {'total': len(rows), 'states': dict(Counter(r['state'] for r in rows)),
                   'reviews': dict(Counter(r['review']['status'] for r in rows)),
                   'changes': dict(Counter(changes.values())), 'resolved': len(resolved),
                   'deadlines': dict(Counter(r['deadline_state'] for r in rows)),
                   'unassigned': sum(not r['review']['owner'] for r in rows)}
        query = search.casefold()
        filtered = [r for r in rows if (state == 'all' or r['state'] == state)
                    and (review == 'all' or r['review']['status'] == review)
                    and (owner is None or r['review']['owner'].casefold() == owner.strip().casefold())
                    and (assignment == 'all' or bool(r['review']['owner']) == (assignment == 'assigned'))
                    and (due == 'all' or r['deadline_state'] == due)
                    and (not query or query in ' '.join(str(r.get(k) or '') for k in ('path', 'rule', 'sha256', 'reason')).casefold()
                         or query in (r['review']['owner'] + ' ' + r['review']['note']).casefold())]
        return {'run': run_id, 'verdict': run['status'], 'baseline': baseline_id, 'same_root': same_root,
                'same_policy': same_policy, 'baseline_stage': baseline_stage, 'stage': run.get('stage'),
                'summary': summary, 'findings': filtered, 'resolved': resolved, 'deadline_date_utc': today.isoformat()}

    def update(self, run_id, fingerprints, status, owner=None, note=None, due=None):
        if not isinstance(status, str) or status not in REVIEW_STATES:
            raise ValueError('Review status must be open, in_progress, or reviewed')
        if (not isinstance(fingerprints, list) or not 1 <= len(fingerprints) <= 50
                or any(not isinstance(f, str) for f in fingerprints) or len(set(fingerprints)) != len(fingerprints)):
            raise ValueError('Select 1–50 unique finding fingerprints')
        if owner is not None and (not isinstance(owner, str) or len(owner) > 80):
            raise ValueError('Owner is limited to 80 characters')
        if note is not None and (not isinstance(note, str) or len(note) > 2000):
            raise ValueError('Review note is limited to 2000 characters')
        if due is not None:
            if not isinstance(due, str):
                raise ValueError('Deadline must be YYYY-MM-DD or empty to clear')
            try:
                if due and date.fromisoformat(due).isoformat() != due:
                    raise ValueError('Noncanonical date')
            except ValueError as exc:
                raise ValueError('Deadline must be a valid YYYY-MM-DD date') from exc
        run = self.store.run(run_id)
        valid = {row['fingerprint'] for row in run_findings(run)}
        if not set(fingerprints).issubset(valid):
            raise ValueError('Every finding must belong to the selected saved scan')
        records = []
        def operation(db):
            for fingerprint in fingerprints:
                old = db.execute('SELECT payload FROM finding_reviews WHERE fingerprint=?', (fingerprint,)).fetchone()
                previous = json.loads(old[0]) if old else {'owner': '', 'note': ''}
                record = {'fingerprint': fingerprint, 'status': status, 'source_run': run_id, 'updated': now(),
                          'owner': previous['owner'] if owner is None else owner.strip(),
                          'note': previous['note'] if note is None else note.strip(),
                          'due': previous.get('due') if due is None else due or None}
                db.execute('INSERT INTO finding_reviews VALUES (?,?,?) ON CONFLICT(fingerprint) DO UPDATE SET payload=excluded.payload',
                           (fingerprint, digest(run['root']), canonical(record).decode()))
                records.append(record)
        self.store.mutate('finding_review', {'run': run_id, 'reviews': records}, operation)
        return {'run': run_id, 'updated': records, 'verdict': run['status']}

    def history(self, run_id, fingerprint, limit=25, offset=0):
        if type(limit) is not int or type(offset) is not int or not 1 <= limit <= 200 or offset < 0:
            raise ValueError('History requires limit 1–200 and a nonnegative offset')
        run = self.store.run(run_id)
        if fingerprint not in {row['fingerprint'] for row in run_findings(run)}:
            raise ValueError('Choose an exact finding from this saved scan')
        if not self.store.audit_valid():
            raise ValueError('Audit integrity failure. Review history cannot be verified.')
        query = """FROM audit a JOIN json_each(a.payload, '$.data.reviews') r
                   WHERE json_extract(a.payload, '$.event')='finding_review'
                   AND json_extract(r.value, '$.fingerprint')=?"""
        with self.store.connect() as db:
            total = db.execute('SELECT COUNT(*) ' + query, (fingerprint,)).fetchone()[0]
            rows = db.execute('SELECT a.sequence,a.payload,a.hash,r.value ' + query + ' ORDER BY a.sequence DESC LIMIT ? OFFSET ?',
                              (fingerprint, limit, offset)).fetchall()
        return {'run': run_id, 'finding': fingerprint, 'total': total, 'limit': limit, 'offset': offset, 'audit_valid': True,
                'events': [{'sequence': row[0], 'time': json.loads(row[1])['time'], 'hash': row[2], 'review': json.loads(row[3])} for row in rows]}


def findings_csv(queue):
    def safe(value):
        value = str(value or '')
        return "'" + value if value.lstrip().startswith(('=', '+', '-', '@')) or value.startswith(('\t', '\r', '\n')) else value
    output = io.StringIO(newline='')
    writer = csv.writer(output)
    writer.writerow(['run_id', 'baseline_id', 'scan_verdict', 'fingerprint', 'path', 'rule', 'state', 'priority', 'sha256', 'change', 'review_status', 'owner', 'note', 'reason', 'due', 'deadline_state'])
    for r in queue['findings']:
        writer.writerow([safe(queue['run']), safe(queue['baseline']), queue['verdict'], safe(r['fingerprint']), safe(r['path']), safe(r['rule']), r['state'], r['priority'], safe(r['sha256']),
                         safe(r['change']), r['review']['status'], safe(r['review']['owner']), safe(r['review']['note']), safe(r['reason']), safe(r['review'].get('due')), r.get('deadline_state', '')])
    return output.getvalue().encode('utf-8-sig')
