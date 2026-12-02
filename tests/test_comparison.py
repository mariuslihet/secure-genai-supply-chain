import csv
import io
import json
import copy
import uuid

import pytest

from sgsc.engine import Engine
from sgsc.store import Store
from sgsc.web import compare_runs
from test_contracts import dashboard, cli


@pytest.fixture
def comparison_scans(tmp_path):
    root = tmp_path / 'artifacts'
    root.mkdir()
    (root / 'old.bin').write_bytes(b'preserved bytes')
    (root / 'changed.bin').write_bytes(b'old')
    (root / 'stable.bin').write_bytes(b'stable')
    (root / 'removed.py').write_text('static source')
    store = Store(tmp_path / 'state')
    before = Engine(store).scan(root)
    (root / 'old.bin').rename(root / 'new.bin')
    (root / 'changed.bin').write_bytes(b'new and larger bytes')
    (root / 'removed.py').unlink()
    after = Engine(store).scan(root)
    return root, store, before, after


def test_comparison_summaries_and_unique_path_move_candidates(comparison_scans):
    _, store, before, after = comparison_scans
    result = compare_runs(store, before['id'], after['id'])
    assert result['inventory']['baseline_bytes'] == sum(a['size'] for a in before['artifacts'])
    assert result['inventory']['byte_delta'] == sum(a['size'] for a in after['artifacts']) - result['inventory']['baseline_bytes']
    assert result['inventory']['unchanged_paths'] == 1
    assert result['inventory']['changed_paths'] == 4
    assert next(row for row in result['changes'] if row['kind'] == 'modified')['semantic_config_changed'] is None
    assert result['finding_summary']['absent'] == 1
    assert result['relocations'] == [{'from': 'old.bin', 'to': 'new.bin', 'sha256': before['artifacts'][next(i for i, a in enumerate(before['artifacts']) if a['path'] == 'old.bin')]['sha256'], 'metadata_changed': False}]
    assert result['same_policy'] is True and result['baseline_stage'] == result['current_stage']
    assert store.run(before['id']) == before and store.run(after['id']) == after


def test_ambiguous_duplicates_and_different_roots_are_not_move_candidates(comparison_scans, tmp_path):
    root, store, _, current = comparison_scans
    (root / 'duplicate.bin').write_bytes(b'preserved bytes')
    before = Engine(store).scan(root)
    (root / 'new.bin').rename(root / 'moved.bin')
    after = Engine(store).scan(root)
    assert compare_runs(store, before['id'], after['id'])['relocations'] == []
    other = tmp_path / 'other'
    other.mkdir()
    (other / 'elsewhere.bin').write_bytes(b'preserved bytes')
    unrelated = Engine(store).scan(other, stage='release')
    result = compare_runs(store, current['id'], unrelated['id'])
    assert not result['same_root'] and result['relocations'] == []
    assert result['warnings'] and result['baseline_stage'] != result['current_stage']


def test_comparison_filters_keep_global_totals_and_validate_inputs(comparison_scans):
    _, store, before, after = comparison_scans
    result = compare_runs(store, before['id'], after['id'], kind='modified', search='CHANGED')
    assert [r['path'] for r in result['changes']] == ['changed.bin']
    assert result['total_changes'] == 4 and result['filtered_count'] == 1
    assert result['summary']['missing'] == 2
    assert compare_runs(store, after['id'], after['id'])['total_changes'] == 0
    for query in ({'kind': 'bad'}, {'kind': []}, {'search': []}, {'search': 'x' * 201}):
        with pytest.raises(ValueError):
            compare_runs(store, before['id'], after['id'], **query)


def test_comparison_exports_escape_text_and_omit_provenance_values(comparison_scans):
    from sgsc.comparison import comparison_csv, comparison_markdown
    root, store, _, before = comparison_scans
    (root / '=formula.py').write_text('static source')
    (root / 'tag.bin').write_bytes(b'other bytes')
    after = Engine(store).scan(root)
    result = compare_runs(store, before['id'], after['id'])
    next(row for row in result['changes'] if row['path'] == 'tag.bin')['path'] = '<tag>.bin'
    rows = list(csv.DictReader(io.StringIO(comparison_csv(result).decode('utf-8-sig'))))
    assert any(r['path'] == "'=formula.py" for r in rows)
    markdown = comparison_markdown(result).decode('utf-8')
    assert '<tag>' not in markdown and '&lt;tag&gt;' in markdown
    result['changes'].append({'path': 'metadata', 'kind': 'metadata', 'expected': {'secret': 'private-value'}, 'actual': {}})
    assert b'private-value' not in comparison_csv(result)
    assert b'private-value' not in comparison_markdown(result)


def test_comparison_http_downloads_and_cli(dashboard, tmp_path):
    root, store, request = dashboard
    before = Engine(store).scan(root)
    (root / 'new.bin').write_bytes(b'fresh bytes')
    after = Engine(store).scan(root)
    query = '?baseline=' + before['id'] + '&current=' + after['id'] + '&kind=added&q=new'
    for suffix in ('', '.csv', '.md'):
        status, payload, headers = request('GET', '/api/compare' + suffix + query)
        assert status == 200 and b'new.bin' in payload
        if suffix:
            assert suffix in headers['Content-Disposition']
    for suffix in ('&kind=bad', '&q=a&q=b', '&command=bad'):
        assert request('GET', '/api/compare' + query + suffix)[0] == 400
    destination = tmp_path / 'comparison.md'
    result = cli(store.directory, 'compare', before['id'], after['id'], '--kind', 'added', '--markdown', destination)
    assert result.returncode == 0, result.stderr
    assert 'new.bin' in destination.read_text(encoding='utf-8')


def test_metadata_changes_do_not_double_count_paths_or_leak_into_exports(comparison_scans):
    from sgsc.comparison import comparison_csv, comparison_markdown
    _, store, before, current = comparison_scans
    changed = copy.deepcopy(current)
    changed['id'] = str(uuid.uuid4())
    changed['policy_digest'] = None
    for artifact in changed['artifacts']:
        if artifact['path'] in {'changed.bin', 'new.bin'}:
            artifact['provenance'] = {'secret': 'private-value'}
    changed['manifest']['artifacts'] = changed['artifacts']
    store.save_run(changed)
    result = compare_runs(store, before['id'], changed['id'])
    assert result['inventory']['changed_paths'] == 4 and result['total_changes'] == 5
    assert result['same_policy'] is None and result['warnings']
    assert result['relocations'][0]['metadata_changed'] is True
    assert b'metadata differs' in comparison_markdown(result)
    assert b'private-value' not in comparison_csv(result) + comparison_markdown(result)
    assert compare_runs(store, before['id'], changed['id'], search='private-value')['changes'] == []


def test_digest_search_empty_reports_and_filtered_candidates(comparison_scans):
    from sgsc.comparison import comparison_csv, comparison_markdown
    _, store, before, after = comparison_scans
    sha = next(a['sha256'] for a in after['artifacts'] if a['path'] == 'changed.bin')
    result = compare_runs(store, before['id'], after['id'], search=sha)
    assert [r['path'] for r in result['changes']] == ['changed.bin'] and result['relocations'] == []
    identical = compare_runs(store, after['id'], after['id'])
    assert len(list(csv.reader(io.StringIO(comparison_csv(identical).decode('utf-8-sig'))))) == 1
    assert b'No changes match' in comparison_markdown(identical)


def test_comparison_cli_json_csv_and_readonly_audit(comparison_scans, tmp_path):
    _, store, before, after = comparison_scans
    audit_before = store.audit_events()['total']
    result = cli(store.directory, 'compare', before['id'], after['id'])
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)['inventory']['changed_paths'] == 4
    destination = tmp_path / 'reports' / 'comparison.csv'
    result = cli(store.directory, 'compare', before['id'], after['id'], '--kind', 'modified', '--csv', destination)
    assert result.returncode == 0, result.stderr
    assert len(list(csv.DictReader(io.StringIO(destination.read_text(encoding='utf-8-sig'))))) == 1
    assert store.audit_events()['total'] == audit_before
