"""Read-only comparison of saved inventories and their recorded gate outcomes."""
import csv
import html
import io
import re
from collections import Counter, defaultdict

from .engine import differences
from .findings import run_findings, finding_changes

KINDS = {'all', 'added', 'missing', 'modified', 'metadata'}


def compare_runs(store, baseline_id, current_id, kind='all', search=''):
    if not isinstance(kind, str) or kind not in KINDS:
        raise ValueError('Unknown comparison change kind')
    if not isinstance(search, str) or len(search) > 200:
        raise ValueError('Comparison search is limited to 200 characters')
    baseline, current = store.run(baseline_id), store.run(current_id)
    changes = differences(baseline['manifest'], current['manifest'])
    before = {a['path']: a for a in baseline['artifacts']}
    after = {a['path']: a for a in current['artifacts']}
    for change in changes:
        path = change['path']
        change['expected_size'] = before.get(path, {}).get('size')
        change['actual_size'] = after.get(path, {}).get('size')
        if change['kind'] == 'modified':
            if before[path]['details'].get('config_digest') is None or after[path]['details'].get('config_digest') is None:
                change['semantic_config_changed'] = None
            comparable = before[path].get('chunk_size') == after[path].get('chunk_size')
            change['chunk_maps_comparable'] = comparable
            if not comparable:
                change.pop('chunks', None)
    same_root = baseline['root'] == current['root']
    same_policy = baseline.get('policy_digest') == current.get('policy_digest') if baseline.get('policy_digest') and current.get('policy_digest') else None
    warnings = []
    if not same_root:
        warnings.append('Different roots may represent unrelated inventories; paths are compared relative to each root.')
    if same_policy is not True:
        warnings.append('Policies differ or cannot be compared. Finding differences may reflect changed rules.')
    if baseline['stage'] != current['stage']:
        warnings.append('Scan stages differ. Absent checks do not establish remediation.')
    previous_findings, current_findings = run_findings(baseline), run_findings(current)
    finding_states, absent = finding_changes(previous_findings, current_findings)
    # A unique digest at both ends is evidence of matching bytes, not rename intent.
    old_digests, new_digests = defaultdict(list), defaultdict(list)
    for artifact in before.values():
        old_digests[artifact['sha256']].append(artifact['path'])
    for artifact in after.values():
        new_digests[artifact['sha256']].append(artifact['path'])
    relocations = []
    if same_root:
        for sha in sorted(old_digests.keys() & new_digests.keys()):
            left, right = old_digests[sha], new_digests[sha]
            if len(left) == len(right) == 1 and left[0] not in after and right[0] not in before:
                relocations.append({'from': left[0], 'to': right[0], 'sha256': sha,
                                    'metadata_changed': before[left[0]].get('provenance') != after[right[0]].get('provenance')})
    previous_bytes = sum(a['size'] for a in before.values())
    current_bytes = sum(a['size'] for a in after.values())
    changed_paths = {row['path'] for row in changes}
    query = search.casefold()
    filtered = [row for row in changes if (kind == 'all' or row['kind'] == kind) and
                (not query or query in (row['path'] + ' ' + ' '.join(row.get(key) or '' for key in ('expected', 'actual')
                                                                  if row['kind'] != 'metadata')).casefold())]
    visible_paths = {row['path'] for row in filtered}
    return {'baseline': baseline_id, 'current': current_id, 'baseline_time': baseline['time'], 'current_time': current['time'],
            'baseline_stage': baseline['stage'], 'current_stage': current['stage'],
            'baseline_verdict': baseline['status'], 'current_verdict': current['status'],
            'same_root': same_root, 'same_policy': same_policy, 'warnings': warnings,
            'changes': filtered, 'summary': dict(Counter(row['kind'] for row in changes)),
            'total_changes': len(changes), 'filtered_count': len(filtered), 'filters': {'kind': kind, 'search': search},
            'inventory': {'baseline_artifacts': len(before), 'current_artifacts': len(after),
                          'baseline_bytes': previous_bytes, 'current_bytes': current_bytes, 'byte_delta': current_bytes - previous_bytes,
                          'changed_paths': len(changed_paths), 'unchanged_paths': len((before.keys() & after.keys()) - changed_paths)},
            'finding_summary': dict(Counter(finding_states.values())) | {'absent': len(absent)},
            'relocations': [move for move in relocations if move['from'] in visible_paths or move['to'] in visible_paths]}


def comparison_csv(result):
    def safe(value):
        text = '' if value is None else str(value)
        return "'" + text if text.lstrip().startswith(('=', '+', '-', '@')) or text.startswith(('\t', '\r', '\n')) else text
    output = io.StringIO(newline='')
    writer = csv.writer(output)
    writer.writerow(['baseline', 'current', 'path', 'kind', 'previous_sha256', 'current_sha256', 'previous_bytes', 'current_bytes'])
    for row in result['changes']:
        writer.writerow([safe(result['baseline']), safe(result['current']), safe(row['path']), row['kind'],
                         safe(row.get('expected')) if row['kind'] != 'metadata' else '',
                         safe(row.get('actual')) if row['kind'] != 'metadata' else '',
                         row.get('expected_size'), row.get('actual_size')])
    return output.getvalue().encode('utf-8-sig')


def comparison_markdown(result):
    def literal(value):
        return re.sub(r'([\\`*_{}\[\]()#+!|>])', r'\\\1', html.escape(str(value))).replace('\r', ' ').replace('\n', ' ')
    inventory = result['inventory']
    lines = ['# Scan comparison', '', 'Baseline: ' + literal(result['baseline']), 'Current: ' + literal(result['current']),
             'Scan times: ' + literal(result['baseline_time']) + ' → ' + literal(result['current_time']),
             'Recorded verdicts: ' + literal(result['baseline_verdict']) + ' → ' + literal(result['current_verdict']),
             'Stages: ' + literal(result['baseline_stage']) + ' → ' + literal(result['current_stage']), '',
             f"Inventory totals: {inventory['baseline_artifacts']} → {inventory['current_artifacts']} artifacts; {inventory['baseline_bytes']} → {inventory['current_bytes']} bytes.",
             f"Showing {result['filtered_count']} of {result['total_changes']} change records. Counts describe all changes unless marked as filtered.",
             'Filters: kind=' + literal(result['filters']['kind']) + '; search=' + literal(result['filters']['search']), '']
    lines += [literal(warning) for warning in result['warnings']]
    lines += ['', '## Recorded finding changes', '',
              ', '.join(key + ': ' + str(result['finding_summary'].get(key, 0)) for key in ('new', 'changed', 'persistent', 'absent')),
              'Absent findings are not proof of remediation; inventory, policy, and stage may differ.', '', '## Inventory changes', '']
    for row in result['changes']:
        lines += ['- ' + literal(row['kind']) + ': ' + literal(row['path']) +
                  ' · bytes ' + literal(row.get('expected_size')) + ' → ' + literal(row.get('actual_size'))]
        if row['kind'] != 'metadata':
            lines += ['  SHA-256: ' + literal(row.get('expected')) + ' → ' + literal(row.get('actual'))]
    if not result['changes']:
        lines += ['No changes match the active filters.']
    lines += ['', '## Same-content path move candidates', '', 'Matching unique bytes do not prove a rename. Added/missing records are retained.']
    for move in result['relocations']:
        lines += ['- ' + literal(move['from']) + ' → ' + literal(move['to']) + ' · SHA-256 ' + literal(move['sha256']) +
                  (' · metadata differs' if move['metadata_changed'] else '')]
    return ('\n'.join(lines) + '\n').encode('utf-8')
