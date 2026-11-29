export function traceStatus(trace) {
  if (trace.passed) return 'passed';
  if (trace.waived) return 'waived';
  return trace.severity === 'warning' ? 'warning' : 'blocked';
}

export function artifactStatus(run, artifact) {
  const integrityFailed = run.traces.some(trace =>
    ['signature', 'audit', 'determinism'].includes(trace.rule) && !trace.passed
  );
  const artifactFailed = run.traces.some(trace =>
    trace.path === artifact.path && traceStatus(trace) === 'blocked'
  );
  const changed = run.changes.some(change => change.path === artifact.path);
  return integrityFailed || artifactFailed || changed ? 'blocked' : 'passed';
}

export function filterRuns(runs, query, status) {
  const term = query.trim().toLowerCase();
  return runs.filter(run =>
    (run.root + ' ' + run.id + ' ' + run.kind + ' ' + (run.stage || '')).toLowerCase().includes(term) &&
    (status === 'all' || run.status === status)
  );
}

export function filterArtifacts(run, query, status, format = 'all') {
  const term = query.trim().toLowerCase();
  return run.artifacts.filter(artifact =>
    (artifact.path + ' ' + artifact.sha256).toLowerCase().includes(term) &&
    (status === 'all' || artifactStatus(run, artifact) === status) &&
    (format === 'all' || artifact.format === format)
  );
}

export function sortArtifacts(artifacts, order) {
  const comparePath = (a, b) => a.path.localeCompare(b.path);
  const comparisons = {
    path: comparePath,
    'size-desc': (a, b) => b.size - a.size || comparePath(a, b),
    'size-asc': (a, b) => a.size - b.size || comparePath(a, b),
    format: (a, b) => a.format.localeCompare(b.format) || comparePath(a, b)
  };
  return [...artifacts].sort(Object.hasOwn(comparisons, order) ? comparisons[order] : comparePath);
}

export function routeHash(page, runId) {
  const query = new URLSearchParams();
  if (runId) query.set('run', runId);
  return '#' + page + (query.size ? '?' + query.toString() : '');
}

export function readRoute(fragment, allowedPages) {
  const [name, query] = fragment.replace(/^#/, '').split('?');
  const run = new URLSearchParams(query).get('run');
  return {
    page: allowedPages.includes(name) ? name : 'overview',
    run: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(run || '') ? run.toLowerCase() : null
  };
}

export async function copyText(value, clipboard = globalThis.navigator?.clipboard) {
  if (!clipboard?.writeText) throw new Error('Clipboard is unavailable. Select and copy the full value from the record.');
  await clipboard.writeText(value);
}

export function filterTraces(traces, query, failuresOnly) {
  const term = query.trim().toLowerCase();
  return traces.filter(trace =>
    (!failuresOnly || !trace.passed) &&
    (trace.path + ' ' + trace.rule + ' ' + trace.reason).toLowerCase().includes(term)
  );
}

export function summarizeTraces(traces) {
  const counts = {passed: 0, blocked: 0, waived: 0, warning: 0};
  for (const trace of traces) counts[traceStatus(trace)] += 1;
  return counts;
}

export function latencySummary(latencies) {
  const values = latencies.map(record => record.seconds).sort((a, b) => a - b);
  const middle = Math.floor(values.length / 2);
  const median = values.length ? (values[Math.floor((values.length - 1) / 2)] + values[middle]) / 2 : null;
  return {
    median,
    buckets: {
      '< 100 ms': values.filter(value => value < .1).length,
      '100–500 ms': values.filter(value => value >= .1 && value < .5).length,
      '500 ms–2 s': values.filter(value => value >= .5 && value < 2).length,
      '≥ 2 s': values.filter(value => value >= 2).length
    }
  };
}

export function shortDigest(value) {
  return value ? value.slice(0, 12) + '…' + value.slice(-8) : '—';
}

export function countLabel(count, singular) {
  return count.toLocaleString() + ' ' + singular + (count === 1 ? '' : 's');
}

export function formatBytes(bytes) {
  if (bytes === 0) return '0 B';
  if (bytes == null) return '—';
  const index = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), 4);
  return (bytes / 1024 ** index).toLocaleString(undefined, {maximumFractionDigits: index ? 1 : 0}) +
    ' ' + ['B', 'KiB', 'MiB', 'GiB', 'TiB'][index];
}
