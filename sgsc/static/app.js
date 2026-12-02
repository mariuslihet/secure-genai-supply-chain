import {
  artifactStatus, filterRuns, filterArtifacts, filterTraces, summarizeTraces,
  latencySummary, traceStatus, shortDigest, formatBytes, countLabel,
  sortArtifacts, routeHash, readRoute, copyText
} from './dashboard-model.mjs';

const $ = id => document.getElementById(id);
const token = document.querySelector('meta[name="sgsc-token"]').content;
const pages = {
  ai: ['AI workspace', 'Fresh model analysis and conversations grounded in the selected scan.'],
  overview: ['Overview', 'Verification activity across your local artifact supply chain.'],
  artifacts: ['Artifacts', 'Inspect file integrity, dataset structure, and provenance for the selected run.'],
  gates: ['Policy gates', 'Review evaluated rules, exceptions, and changes against the signed baseline.'],
  findings: ['Findings', 'Prioritize recorded findings, assign review work, and track changes between scans.'],
  'policy-lab': ['Policy lab', 'Preview policy changes against a saved inventory before applying them to a fresh scan.'],
  comparison: ['Run comparison', 'Track content and metadata changes between recorded inventories.'],
  lineage: ['Lineage', 'Explore the digest references connecting your models, adapters, and datasets.'],
  tests: ['Tests', 'Execute local test suites, inspect failures, and review saved results.'],
  waivers: ['Waivers', 'Review time-bound policy exceptions and their approver records.'],
  'audit-log': ['Audit log', 'Inspect the integrity chain and recorded actions in your local workspace.'],
  'trust-store': ['Trust store', 'Review signing key fingerprints, expiration, and revocation status.']
};
let selected = null;
let runs = [];
let waivers = [];
let edges = [];
let auditOffset = 0;
let selectionVersion = 0;
let refreshVersion = 0;
let auditVersion = 0;
let comparisonVersion = 0;
let comparisonPair = null;
let comparisonSearchTimer = null;
let artifactTrigger = null;
const initialRoute = readRoute(location.hash, Object.keys(pages));
let currentPage = initialRoute.page;
let selectedTestRun = null;
let activeTestId = null;
let testPollTimer = null;
let testSelectionVersion = 0;

async function api(path, body) {
  const options = body === undefined ? {} : {
    method: 'POST',
    headers: {'Content-Type': 'application/json', 'X-SGSC-Token': token},
    body: JSON.stringify(body)
  };
  const response = await fetch(path, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'Request failed');
  return data;
}

function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
}

function badge(status) {
  return node('span', status, 'badge ' + status);
}

function cell(row, value) {
  const element = node('td');
  element.append(value instanceof Node ? value : document.createTextNode(String(value)));
  row.append(element);
}

function hash(value, full = false) {
  const element = node('code', full ? value || 'Unavailable' : shortDigest(value), full ? '' : 'hash');
  element.title = value || 'Unavailable';
  element.setAttribute('aria-label', value || 'Unavailable');
  if (!value) return element;
  const group = node('span', undefined, 'copy-value');
  const button = node('button', 'Copy', 'text-button copy-button');
  button.type = 'button';
  button.setAttribute('aria-label', 'Copy hash ' + value);
  button.addEventListener('click', () => copyText(value).then(() => notify('Full hash copied.')).catch(handleError));
  group.append(element, button);
  return group;
}

function time(value) {
  const element = node('time', new Date(value).toLocaleString());
  element.dateTime = value;
  return element;
}

function property(target, label, value) {
  const pair = node('div');
  const detail = node('dd');
  detail.append(value instanceof Node ? value : document.createTextNode(String(value ?? '—')));
  pair.append(node('dt', label), detail);
  target.append(pair);
}

function notify(message, error = false) {
  $('notice').textContent = message;
  $('notice').dataset.error = String(error);
}

function handleError(error) {
  notify(error.message, true);
}

function view(name, focus = true) {
  const page = Object.hasOwn(pages, name) ? name : 'overview';
  currentPage = page;
  for (const section of document.querySelectorAll('.view')) section.hidden = section.id !== page;
  for (const button of document.querySelectorAll('nav button')) {
    if (button.dataset.view === page) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
  }
  $('title').textContent = pages[page][0];
  $('page-description').textContent = pages[page][1];
  $('run-context').hidden = !['overview', 'artifacts', 'gates', 'lineage', 'policy-lab', 'ai', 'findings'].includes(page);
  document.title = pages[page][0] + ' · Supply Chain Observatory';
  history.replaceState(null, '', routeHash(page, selected?.id || initialRoute.run));
  if (focus) $('title').focus();
  if (page === 'tests') loadTestHistory().catch(handleError);
  if (page === 'ai' && selected) loadAI(selected.id).catch(handleError);
  if (page === 'findings') loadFindingQueue().catch(handleError);
}

function renderTestResult(record) {
  selectedTestRun = record;
  for (const [id, resource] of [['test-export-junit', 'junit'], ['test-export-json', 'report']]) {
    $(id).href = '/api/tests/' + encodeURIComponent(record.id) + '/' + resource;
    $(id).setAttribute('download', '');
    $(id).removeAttribute('aria-disabled');
  }
  $('test-result-title').textContent = 'Run ' + record.id.slice(0, 8);
  const counts = record.counts;
  $('test-summary').replaceChildren(badge(record.status), document.createTextNode(
    countLabel(record.completed, 'completed case') + ' · ' + counts.passed + ' passed · ' +
    (counts.failed + counts.error) + ' failed / errors · ' + counts.skipped + ' skipped' +
    (record.status === 'running' ? ' · Running ' + (record.active_suite || record.suite) : ' · ' + record.duration.toFixed(2) + 's')
  ));
  const progress = $('test-progress');
  progress.max = Math.max(1, record.total, record.completed);
  if (record.status === 'running' && record.total === 0) progress.removeAttribute('value');
  else progress.value = record.completed;
  $('test-error').textContent = record.error || '';
  $('test-output').textContent = record.output;
  $('rerun-tests').disabled = !!activeTestId || record.status === 'running' || !record.cases.some(item => ['failed', 'error'].includes(item.status));
  $('test-case-rows').replaceChildren();
  const cases = record.cases.filter(item => !$('test-failures-only').checked || ['failed', 'error'].includes(item.status));
  $('empty-test-cases').hidden = cases.length > 0;
  $('empty-test-cases').textContent = record.cases.length
    ? 'No test cases match this filter.'
    : record.status === 'running' ? 'Test cases will appear as they finish.' : 'This run finished without a test-case report.';
  for (const item of cases) {
    const row = node('tr');
    const detail = node('details');
    if (item.detail) detail.append(node('summary', 'Inspect details'), node('pre', item.detail));
    for (const value of [item.id, item.suite, badge(item.status), item.duration.toFixed(3) + 's', item.detail ? detail : '—']) cell(row, value);
    $('test-case-rows').append(row);
  }
}

async function selectTestRun(id) {
  const version = ++testSelectionVersion;
  const record = await api('/api/tests/' + encodeURIComponent(id));
  if (version === testSelectionVersion) renderTestResult(record);
}

function scheduleTestPoll() {
  clearTimeout(testPollTimer);
  if (!activeTestId) return;
  testPollTimer = setTimeout(async () => {
    try {
      const record = await api('/api/tests/' + encodeURIComponent(activeTestId));
      if (record.status !== 'running') {
        activeTestId = null;
        await loadTestHistory();
      }
      if (!selectedTestRun || selectedTestRun.id === record.id) renderTestResult(record);
    } catch (error) {
      handleError(error);
    } finally {
      scheduleTestPoll();
    }
  }, 1000);
}

async function loadTestHistory() {
  const selectionAtStart = testSelectionVersion;
  const data = await api('/api/tests');
  const active = data.runs.find(run => run.status === 'running');
  activeTestId = active?.id || null;
  $('start-tests').disabled = !!activeTestId;
  for (const option of $('test-suite').options) {
    option.disabled = option.value === 'all' ? !data.available.python || !data.available.dashboard : !data.available[option.value];
  }
  if ($('test-suite').selectedOptions[0].disabled) {
    const available = [...$('test-suite').options].find(option => !option.disabled);
    if (available) $('test-suite').value = available.value;
    else $('start-tests').disabled = true;
  }
  $('test-history-count').textContent = countLabel(data.runs.length, 'run');
  $('empty-test-history').hidden = data.runs.length > 0;
  $('test-history-rows').replaceChildren();
  for (const run of data.runs) {
    const row = node('tr');
    const button = node('button', run.id.slice(0, 8), 'text-button');
    button.type = 'button';
    button.setAttribute('aria-label', 'Inspect test run ' + run.id);
    button.addEventListener('click', () => selectTestRun(run.id).catch(handleError));
    for (const value of [time(run.created), run.suite, badge(run.status), run.counts.passed, run.counts.failed + run.counts.error, button]) cell(row, value);
    $('test-history-rows').append(row);
  }
  if (selectionAtStart === testSelectionVersion && data.runs.length) {
    await selectTestRun(selectedTestRun?.id || data.runs[0].id);
  }
  if (selectedTestRun) $('rerun-tests').disabled = !!activeTestId || !selectedTestRun.cases.some(item => ['failed', 'error'].includes(item.status));
  scheduleTestPoll();
}

async function startTestRun(body) {
  $('start-tests').disabled = true;
  $('rerun-tests').disabled = true;
  try {
    const record = await api('/api/tests', body);
    activeTestId = record.status === 'running' ? record.id : null;
    testSelectionVersion += 1;
    renderTestResult(record);
    await loadTestHistory();
    notify('Test run started. Results are saved in this workspace.');
  } catch (error) {
    await loadTestHistory();
    throw error;
  }
}

function showScan(open) {
  $('scan-panel').hidden = !open;
  $('new-scan').setAttribute('aria-expanded', String(open));
  (open ? $('root') : $('new-scan')).focus();
}

function bars(target, values) {
  target.replaceChildren();
  const entries = Object.entries(values);
  const max = Math.max(1, ...Object.values(values));
  if (!entries.length) target.append(node('p', 'No recorded data yet.', 'empty'));
  for (const [label, value] of entries) {
    const row = node('div', undefined, 'bar-row');
    const meter = node('meter');
    meter.min = 0;
    meter.max = max;
    meter.value = value;
    meter.setAttribute('aria-label', label + ': ' + value);
    row.append(node('span', label), meter, node('span', value.toLocaleString()));
    target.append(row);
  }
}

function runLabel(run) {
  return new Date(run.time).toLocaleString() + ' · ' + run.status + ' · ' + run.id.slice(0, 8);
}

function fillRunOptions(element, preferred) {
  element.replaceChildren();
  if (!runs.length) element.append(new Option('No recorded runs', ''));
  for (const run of runs) element.append(new Option(runLabel(run), run.id));
  if (runs.some(run => run.id === preferred)) element.value = preferred;
  element.disabled = !runs.length;
}

function renderHistory() {
  const filtered = filterRuns(runs, $('history-search').value, $('history-status').value);
  $('runs').replaceChildren();
  $('history-count').textContent = filtered.length + ' of ' + runs.length + ' recorded runs';
  $('empty-runs').hidden = filtered.length > 0;
  $('empty-runs').textContent = runs.length ? 'No scans match these filters.' : 'Start a scan to build your local verification history.';
  for (const run of filtered) {
    const row = node('tr');
    const button = node('button', run.id.slice(0, 8), 'text-button');
    button.type = 'button';
    button.setAttribute('aria-label', 'Inspect run ' + run.id);
    button.addEventListener('click', () => selectRun(run.id).then(applied => {
      if (applied) view('artifacts');
    }).catch(handleError));
    for (const value of [
      time(run.time), run.root, run.kind + ' · ' + (run.stage || 'ingest'),
      badge(run.status), run.duration.toFixed(3) + 's', button
    ]) cell(row, value);
    $('runs').append(row);
  }
}

async function selectRun(id) {
  const version = ++selectionVersion;
  let record;
  try {
    record = await api('/api/runs/' + encodeURIComponent(id));
  } catch (error) {
    if (version === selectionVersion) $('run-select').value = selected?.id || '';
    throw error;
  }
  if (version !== selectionVersion) return false;
  selected = record;
  fillAIScope();
  fillFindingBaseline();
  if (currentPage === 'findings') loadFindingQueue().catch(handleError);
  loadAI(record.id).catch(handleError);
  history.replaceState(null, '', routeHash(currentPage, record.id));
  $('run-select').value = record.id;
  $('run-summary').replaceChildren(badge(record.status), document.createTextNode(
    record.stage + ' · ' + countLabel(record.artifacts.length, 'artifact') + ' · ' + record.duration.toFixed(3) + 's'
  ));
  for (const [elementId, resource] of [['export-manifest', 'manifest'], ['export-report', 'report'], ['export-csv', 'inventory.csv'], ['export-sarif', 'sarif'], ['export-junit', 'junit']]) {
    const link = $(elementId);
    link.href = '/api/runs/' + encodeURIComponent(record.id) + '/' + resource;
    link.setAttribute('download', '');
    link.removeAttribute('aria-disabled');
  }
  $('artifact-detail').hidden = true;
  $('preview-summary').textContent = 'Choose a policy for run ' + record.id.slice(0, 8) + ', recorded ' + new Date(record.time).toLocaleString() + '.';
  $('preview-rows').replaceChildren();
  const previousFormat = $('artifact-format').value;
  $('artifact-format').replaceChildren(new Option('All formats', 'all'));
  const formats = [...new Set(record.artifacts.map(artifact => artifact.format))].sort();
  for (const format of formats) $('artifact-format').append(new Option(format, format));
  $('artifact-format').value = formats.includes(previousFormat) ? previousFormat : 'all';
  renderArtifacts();
  renderGates();
  renderDuplicates();
  renderLineage();
  $('trace-json').textContent = JSON.stringify(record.traces, null, 2);
  return true;
}

function renderArtifactDetail(artifact, trigger) {
  artifactTrigger = trigger;
  $('artifact-detail').hidden = false;
  $('artifact-name').textContent = artifact.path;
  $('artifact-properties').replaceChildren();
  const properties = [
    ['Verification', badge(artifactStatus(selected, artifact))],
    ['Format', artifact.format],
    ['Size', formatBytes(artifact.size) + ' · ' + artifact.size.toLocaleString() + ' bytes'],
    ['SHA-256', hash(artifact.sha256, true)],
    ['BLAKE3', hash(artifact.blake3, true)],
    ['Chunk map', countLabel(artifact.chunks.length, 'chunk')],
    ['License', artifact.provenance?.license || 'Not recorded'],
    ['Source', artifact.provenance?.source || 'Not recorded']
  ];
  if (artifact.details.dataset) {
    properties.push(['Dataset rows', artifact.details.dataset.rows.toLocaleString()]);
    properties.push(['Duplicate rows', artifact.details.dataset.duplicate_rows.toLocaleString()]);
    properties.push(['Schema fingerprint', node('code', artifact.details.dataset.schema_hash)]);
  }
  if (artifact.details.tensors) properties.push(['Tensors', Object.keys(artifact.details.tensors).length]);
  for (const [label, value] of properties) property($('artifact-properties'), label, value);
  $('artifact-findings').replaceChildren();
  for (const finding of artifact.findings) {
    const item = node('div', undefined, 'finding');
    item.append(node('h3', finding.code), node('p', finding.reason));
    $('artifact-findings').append(item);
  }
  $('artifact-json').textContent = JSON.stringify(artifact, null, 2);
  $('artifact-name').focus();
  $('artifact-detail').scrollIntoView({block: 'nearest'});
}

function renderArtifacts() {
  $('artifact-rows').replaceChildren();
  if (!selected) return;
  const filtered = filterArtifacts(selected, $('artifact-search').value, $('artifact-status').value, $('artifact-format').value);
  const artifacts = sortArtifacts(filtered, $('artifact-sort').value);
  $('artifact-count').textContent = artifacts.length + ' of ' + selected.artifacts.length + ' artifacts';
  $('empty-artifacts').hidden = artifacts.length > 0;
  $('empty-artifacts').textContent = 'No artifacts match these filters.';
  for (const artifact of artifacts) {
    const row = node('tr');
    const button = node('button', artifact.path, 'text-button');
    button.type = 'button';
    button.addEventListener('click', () => renderArtifactDetail(artifact, button));
    for (const value of [
      button, artifact.format, formatBytes(artifact.size), hash(artifact.sha256),
      badge(artifactStatus(selected, artifact))
    ]) cell(row, value);
    $('artifact-rows').append(row);
  }
}

function renderDuplicates() {
  const target = $('duplicates');
  target.replaceChildren();
  if (!selected) return;
  for (const group of selected.manifest.duplicates) {
    const item = node('div', undefined, 'duplicate-group');
    item.append(node('strong', 'Exact content match'));
    const list = node('ul');
    for (const path of group) list.append(node('li', path));
    item.append(list);
    target.append(item);
  }
  for (const pair of selected.manifest.near_duplicates) {
    const item = node('div', undefined, 'duplicate-group');
    item.append(node('strong', Math.round(pair.shared_chunk_ratio * 100) + '% shared chunks'));
    const list = node('ul');
    list.append(node('li', pair.left), node('li', pair.right));
    item.append(list);
    target.append(item);
  }
  if (!target.children.length) target.append(node('p', 'No duplicate or similar artifacts detected in this run.', 'empty'));
}

function renderChanges(target, changes, emptyMessage) {
  target.replaceChildren();
  if (!changes.length) target.append(node('p', emptyMessage, 'empty'));
  for (const change of changes) {
    const item = node('article', undefined, 'change');
    const heading = node('div', undefined, 'section-heading');
    heading.append(node('h3', change.path), badge(change.kind));
    item.append(heading);
    const properties = node('dl', undefined, 'property-grid');
    if (change.kind === 'metadata') {
      property(properties, 'Expected metadata', node('pre', JSON.stringify(change.expected, null, 2)));
      property(properties, 'Actual metadata', node('pre', JSON.stringify(change.actual, null, 2)));
    } else {
      property(properties, 'Expected SHA-256', node('code', change.expected || 'File absent'));
      property(properties, 'Actual SHA-256', node('code', change.actual || 'File absent'));
    }
    if ('expected_size' in change) {
      property(properties, 'Previous size', formatBytes(change.expected_size));
      property(properties, 'Current size', formatBytes(change.actual_size));
    }
    item.append(properties);
    if (change.config_fields?.length) item.append(node('p', 'Changed configuration fields: ' + change.config_fields.join(', ')));
    if (change.kind === 'modified' && change.semantic_config_changed === false) item.append(node('p', 'Configuration values are unchanged. File bytes differ.'));
    if (change.chunk_maps_comparable === false) item.append(node('p', 'Scans used different chunk sizes. Compare the file digests and sizes.'));
    if (change.chunks?.length) {
      const details = node('details');
      const list = node('ul');
      details.append(node('summary', countLabel(change.chunks.length, 'changed chunk')));
      for (const chunk of change.chunks) list.append(node('li',
        'Chunk ' + chunk.index + ' · byte offset ' + chunk.offset + ' · ' + formatBytes(chunk.size)
      ));
      details.append(list);
      item.append(details);
    }
    target.append(item);
  }
}

function renderGates() {
  $('gate-rows').replaceChildren();
  if (!selected) return;
  const counts = summarizeTraces(selected.traces);
  $('gate-summary').replaceChildren(badge(selected.status), document.createTextNode(
    counts.passed + ' passed · ' + counts.blocked + ' blocked · ' + counts.waived + ' waived · ' + counts.warning + ' warnings'
  ));
  const traces = filterTraces(selected.traces, $('gate-search').value, $('only-failures').checked);
  $('empty-gates').hidden = traces.length > 0;
  $('empty-gates').textContent = 'No checks match these filters.';
  for (const trace of traces) {
    const row = node('tr');
    for (const value of [trace.path, trace.rule, trace.severity, badge(traceStatus(trace)), trace.reason]) cell(row, value);
    $('gate-rows').append(row);
  }
  $('change-count').textContent = countLabel(selected.changes.length, 'change');
  renderChanges($('changes'), selected.changes, 'No changes against a signed baseline were recorded for this run.');
}

function renderLineage() {
  const target = $('lineage-graph');
  target.replaceChildren();
  const names = new Map();
  for (const artifact of selected?.artifacts || []) {
    const paths = names.get(artifact.sha256) || [];
    paths.push(artifact.path);
    names.set(artifact.sha256, paths);
  }
  const query = $('lineage-search').value.trim().toLowerCase();
  const filtered = edges.filter(edge =>
    [edge.parent, edge.child, ...(names.get(edge.parent) || []), ...(names.get(edge.child) || [])].join(' ').toLowerCase().includes(query)
  );
  for (const edge of filtered) {
    const item = node('div', undefined, 'lineage-edge');
    for (const digest of [edge.parent, edge.child]) {
      const part = node('div');
      part.append(node('strong', names.get(digest)?.join(', ') || 'External artifact'), node('code', digest));
      item.append(part);
      if (digest === edge.parent) item.append(node('span', 'Parent of', 'relationship'));
    }
    target.append(item);
  }
  if (!filtered.length) target.append(node('p', edges.length ? 'No lineage references match this search.' : 'No parent references have been recorded.', 'empty'));
}

function renderWaivers() {
  const status = $('waiver-status').value;
  const filtered = waivers.filter(waiver => status === 'all' || status === (waiver.active ? 'active' : 'expired'));
  $('waiver-rows').replaceChildren();
  for (const waiver of filtered) {
    const row = node('tr');
    for (const value of [
      hash(waiver.digest), waiver.rule, waiver.approver, waiver.justification,
      time(waiver.expires), badge(waiver.active ? 'active' : 'expired')
    ]) cell(row, value);
    $('waiver-rows').append(row);
  }
  $('empty-waivers').hidden = filtered.length > 0;
  $('empty-waivers').textContent = waivers.length ? 'No exceptions match this status.' : 'No exceptions recorded.';
}

function renderIntegrity(integrity) {
  $('audit').textContent = integrity.valid ? 'Audit chain verified' : 'Audit integrity failure';
  $('audit-result').textContent = integrity.valid
    ? 'Verified. The SQLite audit chain and JSONL mirror agree.'
    : 'Integrity failure. The audit chain or its JSONL mirror differs. Inspect the local records before recovery.';
}

async function loadAudit(offset = auditOffset) {
  const version = ++auditVersion;
  $('audit-prev').disabled = true;
  $('audit-next').disabled = true;
  const data = await api('/api/audit/events?limit=25&offset=' + offset);
  if (version !== auditVersion) return;
  auditOffset = offset;
  $('audit-rows').replaceChildren();
  for (const event of data.events) {
    const row = node('tr');
    const details = node('details');
    details.append(node('summary', 'Inspect event'), node('pre', JSON.stringify({
      data: event.data, previous: event.previous, hash: event.hash
    }, null, 2)));
    for (const value of [event.sequence, time(event.time), event.event, details, hash(event.hash)]) cell(row, value);
    $('audit-rows').append(row);
  }
  $('audit-count').textContent = data.total ? (offset + 1) + '–' + (offset + data.events.length) + ' of ' + data.total : '0 events';
  $('empty-audit').hidden = data.events.length > 0;
  $('audit-prev').disabled = offset === 0;
  $('audit-next').disabled = offset + data.events.length >= data.total;
}

function renderKeys(keys) {
  $('key-rows').replaceChildren();
  $('key-count').textContent = countLabel(keys.length, 'key');
  $('empty-keys').hidden = keys.length > 0;
  for (const key of keys) {
    const row = node('tr');
    for (const value of [
      hash(key.fingerprint), time(key.created), key.expires ? time(key.expires) : 'No expiry', badge(key.status)
    ]) cell(row, value);
    $('key-rows').append(row);
  }
}

function renderMetrics(metrics) {
  $('run-count').textContent = metrics.runs;
  const passed = metrics.statuses.passed || 0;
  $('pass-rate').textContent = metrics.runs ? Math.round(100 * passed / metrics.runs) + '%' : '—';
  $('pass-count').textContent = passed + ' passed of ' + metrics.runs + ' runs';
  $('block-count').textContent = metrics.statuses.blocked || 0;
  const latency = latencySummary(metrics.latencies);
  $('latency').textContent = latency.median === null ? '—' : latency.median.toFixed(3) + 's';
  $('trend-count').textContent = countLabel(metrics.trend.length, 'run');
  $('trend').replaceChildren();
  if (!metrics.trend.length) $('trend').append(node('p', 'Recorded scans will appear here.', 'empty'));
  for (const run of metrics.trend) {
    const bar = node('button', undefined, run.status);
    bar.type = 'button';
    bar.title = new Date(run.time).toLocaleString() + ' · ' + run.status;
    bar.setAttribute('aria-label', 'Inspect ' + run.status + ' run from ' + new Date(run.time).toLocaleString() + ' · ' + run.id.slice(0, 8));
    bar.addEventListener('click', () => selectRun(run.id).then(applied => {
      if (applied) view('gates');
    }).catch(handleError));
    $('trend').append(bar);
  }
  bars($('risks'), metrics.risks);
  bars($('latency-chart'), latency.buckets);
}

async function refresh() {
  const version = ++refreshVersion;
  $('refresh').disabled = true;
  try {
    const [history, metrics, exceptions, lineage, integrity, keys] = await Promise.all(
      ['/api/runs', '/api/metrics', '/api/waivers', '/api/lineage', '/api/audit', '/api/keys'].map(path => api(path))
    );
    if (version !== refreshVersion) return;
    runs = history;
    waivers = exceptions;
    edges = lineage;
    fillRunOptions($('run-select'), selected?.id);
    fillRunOptions($('compare-baseline'), $('compare-baseline').value || runs[1]?.id);
    fillRunOptions($('compare-current'), $('compare-current').value || runs[0]?.id);
    if (selected) fillAIScope();
    fillFindingBaseline();
    $('compare-button').disabled = !runs.length;
    renderMetrics(metrics);
    renderHistory();
    renderWaivers();
    renderLineage();
    renderIntegrity(integrity);
    renderKeys(keys);
    const operations = [loadAudit()];
    if (selected && currentPage === 'findings') operations.push(loadFindingQueue());
    if (selected) operations.push(loadAI(selected.id));
    if (!selected && runs.length) {
      const preferred = runs.find(run => run.id === initialRoute.run) || runs[0];
      operations.push(selectRun(preferred.id));
    }
    await Promise.all(operations);
  } finally {
    if (version === refreshVersion) $('refresh').disabled = false;
  }
}

let findingVersion = 0;
let findingSearchTimer = null;
function fillFindingBaseline() {
  const previous = $('finding-baseline').value;
  $('finding-baseline').replaceChildren(new Option('No comparison', ''));
  for (const run of runs.filter(run => run.id !== selected?.id)) $('finding-baseline').append(new Option(runLabel(run), run.id));
  if ([...$('finding-baseline').options].some(o => o.value === previous)) $('finding-baseline').value = previous;
}
function findingQuery() {
  const query = {run: selected.id, state: $('finding-state').value, review: $('finding-review').value, q: $('finding-search').value};
  query.assignment = $('finding-assignment').value;
  query.due = $('finding-deadline-filter').value;
  if ($('finding-filter-owner').value.trim()) query.owner = $('finding-filter-owner').value.trim();
  if ($('finding-baseline').value) query.baseline = $('finding-baseline').value;
  return new URLSearchParams(query);
}
async function loadFindingQueue() {
  const version = ++findingVersion;
  if (!selected) return;
  const sourceId = selected.id;
  const query = findingQuery();
  const queue = await api('/api/findings?' + query);
  if (version !== findingVersion || selected?.id !== sourceId) return;
  $('finding-rows').replaceChildren();
  $('finding-summary').textContent = 'Showing ' + queue.findings.length + ' of ' + queue.summary.total +
    ' findings · ' + (queue.summary.states.blocking || 0) + ' blocking · ' + (queue.summary.reviews.reviewed || 0) + ' reviewed' +
    ' · ' + (queue.summary.deadlines.overdue || 0) + ' overdue · ' + queue.summary.unassigned + ' unassigned' +
    (queue.baseline ? ' · ' + (queue.summary.changes.new || 0) + ' new · ' + (queue.summary.changes.changed || 0) + ' changed · ' + queue.summary.resolved + ' resolved' : '') +
    (queue.baseline && (queue.same_policy === false || queue.baseline_stage !== queue.stage) ? ' · Policies or stages differ; absent checks may reflect different rules.' : '') +
    (queue.same_root === false ? ' · Baseline and current scan have different roots.' : '');
  for (const finding of queue.findings) {
    const row = node('tr');
    const checkbox = node('input');
    checkbox.type = 'checkbox';
    checkbox.value = finding.fingerprint;
    checkbox.setAttribute('aria-label', 'Select ' + finding.path + ' · ' + finding.rule);
    const identity = node('div');
    identity.append(node('strong', finding.path), node('p', finding.rule, 'help'));
    const review = node('div');
    review.append(node('strong', finding.review.status.replace('_', ' ')), node('p', finding.review.owner || 'Unassigned', 'help'));
    if (finding.review.due) review.append(node('p', 'Due ' + finding.review.due + ' UTC · ' + finding.deadline_state, finding.deadline_state === 'overdue' ? 'finding-overdue' : 'help'));
    if (finding.review.note) review.append(node('p', finding.review.note, 'help'));
    const details = node('details');
    details.append(node('summary', 'Inspect finding'), node('p', finding.reason));
    if (finding.sha256) details.append(node('code', finding.sha256));
    const ask = node('button', 'Ask AI', 'text-button');
    ask.type = 'button';
    ask.addEventListener('click', () => {
      $('ai-objective').value = 'security';
      $('ai-structured').disabled = false;
      $('ai-artifact').value = (selected?.artifacts || []).some(a => a.path === finding.path) ? finding.path : '';
      $('ai-baseline').value = $('finding-baseline').value;
      $('ai-question').value = 'Explain the ' + finding.rule + ' finding for ' + finding.path + ' and suggest review steps based on the scan evidence.';
      view('ai');
      $('ai-question').focus();
    });
    details.append(ask);
    const historyPanel = node('details', undefined, 'finding-history');
    historyPanel.append(node('summary', 'Review history'));
    const historyContent = node('div');
    const historyControls = node('div', undefined, 'ai-actions');
    const historyPrevious = node('button', 'Previous reviews', 'text-button');
    const historyNext = node('button', 'Older reviews', 'text-button');
    historyPrevious.type = historyNext.type = 'button';
    historyControls.append(historyPrevious, historyNext);
    historyPanel.append(historyContent, historyControls);
    let historyOffset = 0;
    let historyLoaded = false;
    let historyLoading = false;
    async function loadHistory(offset = 0) {
      if (historyLoading) return;
      historyLoading = true;
      historyPrevious.disabled = historyNext.disabled = true;
      historyContent.replaceChildren(node('p', 'Loading verified review history…', 'help'));
      try {
        const history = await api('/api/findings/history?' + new URLSearchParams({run: sourceId, finding: finding.fingerprint, limit: 10, offset}));
        historyOffset = offset;
        historyContent.replaceChildren(node('p', history.total ? (offset + 1) + '–' + (offset + history.events.length) + ' of ' + history.total + ' reviews · audit verified' : 'No review updates recorded for this finding.', 'help'));
        for (const event of history.events) {
          const entry = node('div', undefined, 'finding-history-entry');
          const metadata = node('p', undefined, 'help');
          metadata.append(time(event.time), document.createTextNode(' · Due: ' + (event.review.due || 'None') + ' · Run ' + event.review.source_run));
          entry.append(node('strong', event.review.status.replace('_', ' ') + ' · ' + (event.review.owner || 'Unassigned')),
            metadata);
          if (event.review.note) entry.append(node('p', event.review.note));
          historyContent.append(entry);
        }
        historyPrevious.disabled = offset === 0;
        historyNext.disabled = offset + history.events.length >= history.total;
        historyLoaded = true;
      } catch (error) {
        historyContent.replaceChildren(node('p', error.message));
        historyLoaded = false;
      } finally { historyLoading = false; }
    }
    historyPrevious.addEventListener('click', () => loadHistory(Math.max(0, historyOffset - 10)));
    historyNext.addEventListener('click', () => loadHistory(historyOffset + 10));
    historyPanel.addEventListener('toggle', () => { if (historyPanel.open && !historyLoaded) loadHistory(); });
    details.append(historyPanel);
    for (const value of [checkbox, 'P' + finding.priority, identity, finding.state, finding.change || '—', review, details]) cell(row, value);
    $('finding-rows').append(row);
  }
  if (!queue.findings.length) {
    const row = node('tr');
    const message = node('td', 'No findings match these filters.');
    message.colSpan = 7;
    row.append(message);
    $('finding-rows').append(row);
  }
  $('finding-apply').disabled = !queue.findings.length;
  $('finding-export').href = '/api/findings.csv?' + query;
  $('finding-export').setAttribute('download', '');
  $('finding-export').removeAttribute('aria-disabled');
  $('finding-resolved').replaceChildren();
  for (const finding of queue.resolved) $('finding-resolved').append(node('li', finding.path + ' · ' + finding.rule));
  $('finding-resolved-title').textContent = queue.resolved.length + ' findings absent from the current scan';
  $('finding-resolved-panel').hidden = !queue.resolved.length;
}
for (const id of ['finding-baseline', 'finding-state', 'finding-review', 'finding-assignment', 'finding-deadline-filter']) $(id).addEventListener('change', () => loadFindingQueue().catch(handleError));
for (const id of ['finding-search', 'finding-filter-owner']) $(id).addEventListener('input', () => {
  ++findingVersion;
  clearTimeout(findingSearchTimer);
  findingSearchTimer = setTimeout(() => loadFindingQueue().catch(handleError), 200);
});
$('finding-due-action').addEventListener('change', () => {
  $('finding-due').disabled = $('finding-due-action').value !== 'set';
  $('finding-due').required = !$('finding-due').disabled;
});
$('finding-clear-owner').addEventListener('change', () => { $('finding-owner').disabled = $('finding-clear-owner').checked; });
$('finding-select-all').addEventListener('click', () => {
  const boxes = [...$('finding-rows').querySelectorAll('input[type="checkbox"]')];
  const select = boxes.some(box => !box.checked);
  boxes.forEach((box, index) => { box.checked = select && index < 50; });
});
$('finding-review-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (!selected) return notify('Select a scan first.', true);
  const fingerprints = [...$('finding-rows').querySelectorAll('input:checked')].map(box => box.value);
  if (!fingerprints.length || fingerprints.length > 50) return notify('Select 1–50 findings to update.', true);
  $('finding-apply').disabled = true;
  try {
    await api('/api/findings/review', {run: selected.id, findings: fingerprints, status: $('finding-new-status').value,
      owner: $('finding-clear-owner').checked ? '' : $('finding-owner').value.trim() || undefined, note: $('finding-note').value.trim() || undefined,
      due: $('finding-due-action').value === 'clear' ? '' : $('finding-due-action').value === 'set' ? $('finding-due').value : undefined});
    await loadFindingQueue();
    notify('Review work saved. The recorded security verdict is unchanged.');
  } catch (error) { handleError(error); }
  finally { $('finding-apply').disabled = false; }
});

let aiBusy = false;
let aiLoadVersion = 0;
function fillAIScope() {
  const baseline = $('ai-baseline').value;
  const artifact = $('ai-artifact').value;
  $('ai-baseline').replaceChildren(new Option('No comparison', ''));
  for (const run of runs.filter(run => run.id !== selected?.id)) $('ai-baseline').append(new Option(runLabel(run), run.id));
  if ([...$('ai-baseline').options].some(o => o.value === baseline)) $('ai-baseline').value = baseline;
  $('ai-artifact').replaceChildren(new Option('Whole scan', ''));
  for (const item of selected?.artifacts || []) $('ai-artifact').append(new Option(item.path, item.path));
  if ((selected?.artifacts || []).some(a => a.path === artifact)) $('ai-artifact').value = artifact;
  $('ai-evidence-panel').hidden = true;
  $('ai-evidence-content').textContent = '';
  if (selected) {
    $('ai-export').href = '/api/runs/' + encodeURIComponent(selected.id) + '/ai/report.md';
    $('ai-export').setAttribute('download', '');
    $('ai-export').removeAttribute('aria-disabled');
  }
}
function aiScope() {
  const scope = {};
  if ($('ai-baseline').value) scope.baseline = $('ai-baseline').value;
  if ($('ai-artifact').value) scope.artifact = $('ai-artifact').value;
  scope.objective = $('ai-objective').value;
  return scope;
}
const conversationMemory = new Map();
function conversationKey() {
  return 'sgsc.ai.conversation.' + JSON.stringify([selected?.id, aiScope().baseline || '', aiScope().artifact || '', aiScope().objective]);
}
function currentConversation() {
  const key = conversationKey();
  try { return localStorage.getItem(key) || conversationMemory.get(key) || 'default'; }
  catch { return conversationMemory.get(key) || 'default'; }
}
function chooseConversation(value) {
  const key = conversationKey();
  conversationMemory.set(key, value);
  try { localStorage.setItem(key, value); } catch { /* The in-memory selection still works. */ }
}
async function loadAI(runId) {
  const version = ++aiLoadVersion;
  $('ai-analyses').replaceChildren(node('p', 'Loading saved analyses…', 'help'));
  $('ai-chat').replaceChildren();
  const [records, status, feedback] = await Promise.all([api('/api/runs/' + encodeURIComponent(runId) + '/ai'), api('/api/ai/status'), api('/api/runs/' + encodeURIComponent(runId) + '/ai/feedback')]);
  if (version !== aiLoadVersion || selected?.id !== runId) return;
  $('ai-status').textContent = status.model + ' · ' + status.message +
    (status.loaded === true ? ' Model loaded.' : status.loaded === false ? ' Model not loaded yet; warm it or start a request.' : '') +
    (status.model_vram_bytes !== null && status.model_vram_bytes !== undefined ? ' Model VRAM: ' + formatBytes(status.model_vram_bytes) + '.' : '') +
    (status.busy ? ' Another request is running; refresh when it finishes.' : '');
  $('ai-analyze').disabled = aiBusy || status.busy || !status.ready;
  $('ai-send').disabled = aiBusy || status.busy || !status.ready;
  $('ai-warmup').disabled = aiBusy || status.busy;
  $('ai-analyses').replaceChildren();
  const scope = aiScope();
  const scoped = records.filter(record => (record.baseline || '') === (scope.baseline || '') && (record.artifact || '') === (scope.artifact || '')
    && (record.objective || 'security') === scope.objective);
  const conversation = currentConversation();
  const conversations = new Set(['default', conversation, ...scoped.filter(r => r.kind === 'chat').map(r => r.conversation || 'default')]);
  $('ai-conversation').replaceChildren();
  for (const id of conversations) $('ai-conversation').append(new Option(id === 'default' ? 'Original conversation' : 'Conversation ' + id.slice(0, 8), id));
  $('ai-conversation').value = conversation;
  const visible = scoped.filter(record => record.kind === 'analysis' || (record.conversation || 'default') === conversation);
  for (const record of visible) {
    const article = node('article', undefined, 'ai-message');
    article.append(node('h3', record.kind === 'analysis' ? 'Generated analysis' : 'You asked'),
      node('p', record.model + ' · ' + new Date(record.created).toLocaleString(), 'help'));
    if (record.quality?.warnings?.length) {
      const warning = node('div', undefined, 'ai-quality-warning');
      warning.append(node('strong', 'Review these model claims'));
      for (const text of record.quality.warnings) warning.append(node('p', text));
      article.append(warning);
    }
    if (record.question) article.append(node('p', record.question, 'ai-question'));
    if (record.reply_to) article.append(node('p', 'Follow-up to saved answer ' + record.reply_to.slice(0, 8), 'help'));
    const coverage = record.evidence?.coverage;
    if (coverage) article.append(node('p', 'Model evidence: ' + coverage.artifacts_included + '/' + coverage.artifacts_total +
      ' artifacts · ' + coverage.failed_checks_included + '/' + coverage.failed_checks_total + ' failed checks in this scope.' +
      (coverage.artifacts_omitted || coverage.failed_checks_omitted ? ' Some evidence was omitted to fit the context limit.' : ''), 'ai-coverage'));
    if (record.memory_excluded) article.append(node('p', record.memory_excluded + ' prior answers excluded from memory because of review warnings or incorrect feedback.', 'help'));
    if (record.insights) {
      for (const [section, title] of [['observations', 'Observations'], ['recommendations', 'Recommendations']]) {
        article.append(node('h4', section === 'recommendations' && record.objective === 'remediation' ? 'Remediation steps' : title));
        const list = node('ul', undefined, 'ai-answer');
        for (const claim of record.insights[section]) {
          const item = node('li', claim.text + ' ' + claim.sources.map(ref => '[' + ref + ']').join(' '));
          if (claim.verification) item.append(node('p', 'Verify after remediation: ' + claim.verification, 'help'));
          list.append(item);
        }
        article.append(list);
      }
      article.append(node('h4', 'Limitations'));
      const limits = node('ul');
      for (const text of record.insights.limitations) limits.append(node('li', text));
      article.append(limits);
    } else article.append(node('p', record.answer, 'ai-answer'));
    if (record.quality) article.append(node('p', record.quality.has_references
      ? record.quality.references_valid ? 'Source references match saved evidence. Review the interpretation before acting.' : 'Some source references do not match saved evidence.'
      : 'This response does not cite evidence references.', 'help'));
    if (record.performance) article.append(node('p', record.performance.seconds + 's' +
      (record.performance.output_tokens === null ? '' : ' · ' + record.performance.output_tokens + ' output tokens'), 'help'));
    if (record.references && Object.keys(record.references).length) {
      const citations = node('details');
      citations.append(node('summary', 'Referenced evidence'), node('pre', JSON.stringify(record.references, null, 2)));
      article.append(citations);
    }
    const actions = node('div', undefined, 'ai-actions');
    const copy = node('button', 'Copy answer', 'text-button');
    copy.type = 'button';
    copy.addEventListener('click', () => copyText(record.answer).then(() => notify('AI answer copied.')).catch(handleError));
    const regenerate = node('button', 'Regenerate answer', 'secondary ai-regenerate');
    regenerate.type = 'button';
    regenerate.disabled = aiBusy || status.busy;
    regenerate.addEventListener('click', () => generateAI(record.kind === 'chat', record.id));
    actions.append(copy, regenerate);
    article.append(actions);
    const followup = node('details', undefined, 'ai-followup');
    followup.append(node('summary', 'Ask about this answer'));
    const followupForm = node('form');
    const followupLabel = node('label', 'Follow-up question');
    const followupQuestion = node('textarea');
    followupQuestion.id = 'followup-' + record.id;
    followupLabel.htmlFor = followupQuestion.id;
    followupQuestion.maxLength = 2000;
    followupQuestion.rows = 2;
    followupQuestion.required = true;
    const followupSend = node('button', 'Ask follow-up', 'secondary ai-regenerate');
    followupSend.type = 'submit';
    followupSend.disabled = aiBusy || status.busy || !status.ready || feedback[record.id]?.rating === 'incorrect';
    followupForm.append(followupLabel, followupQuestion, followupSend,
      node('p', feedback[record.id]?.rating === 'incorrect' ? 'This answer is marked incorrect. Generate a new analysis to continue.' : 'Uses this saved answer and its scan scope. The model reassesses its claims against scan evidence.', 'help'));
    followupForm.addEventListener('submit', event => {
      event.preventDefault();
      generateAI(true, null, record.id, followupQuestion.value.trim());
    });
    followup.append(followupForm);
    article.append(followup);
    const verify = node('button', 'Verify saved response', 'secondary');
    verify.type = 'button';
    verify.addEventListener('click', async () => {
      verify.disabled = true;
      try {
        const result = await api('/api/ai/verify?' + new URLSearchParams({run: runId, response: record.id}));
        verify.textContent = result.status === 'verified' ? 'Integrity verified' : result.status === 'legacy_unbound' ? 'Older response: content was not audit-bound' : 'Integrity mismatch';
      } catch (error) { handleError(error); }
      finally { verify.disabled = false; }
    });
    article.append(verify);
    if (record.evidence) {
      const details = node('details');
      details.append(node('summary', 'Recorded model evidence'), node('pre', JSON.stringify(record.evidence, null, 2)));
      article.append(details);
    }
    const feedbackPanel = node('details');
    feedbackPanel.append(node('summary', 'Answer feedback' + (feedback[record.id] ? ' · ' + feedback[record.id].rating.replace('_', ' ') : '')));
    const form = node('form', undefined, 'ai-feedback-form');
    const ratingLabel = node('label', 'Rating');
    const rating = node('select');
    for (const [value, label] of [['', 'Choose feedback'], ['helpful', 'Helpful'], ['needs_review', 'Needs review'], ['incorrect', 'Incorrect']]) rating.append(new Option(label, value));
    rating.value = feedback[record.id]?.rating || '';
    rating.required = true;
    ratingLabel.append(rating);
    const noteLabel = node('label', 'Optional feedback note');
    const note = node('textarea');
    note.maxLength = 1000;
    note.rows = 2;
    note.value = feedback[record.id]?.note || '';
    noteLabel.append(note);
    const saveFeedback = node('button', 'Save feedback', 'secondary');
    saveFeedback.type = 'submit';
    form.append(ratingLabel, noteLabel, saveFeedback, node('p', 'Responses marked incorrect are excluded from future conversation context. The original remains in history.', 'help'));
    form.addEventListener('submit', async event => {
      event.preventDefault();
      saveFeedback.disabled = true;
      try {
        await api('/api/ai/feedback', {run: runId, response: record.id, rating: rating.value, note: note.value});
        if (selected?.id === runId) await loadAI(runId);
        notify('Feedback saved. Historical AI answers are preserved.');
      } catch (error) { handleError(error); }
      finally { saveFeedback.disabled = false; }
    });
    feedbackPanel.append(form);
    article.append(feedbackPanel);
    if (record.finish_reason === 'length') article.append(node('p', 'Response reached the generation limit. Ask a focused follow-up.', 'help'));
    (record.kind === 'analysis' ? $('ai-analyses') : $('ai-chat')).append(article);
  }
  if (!$('ai-analyses').children.length) $('ai-analyses').append(node('p', 'No generated analysis for the selected scope and objective yet.', 'help'));
}

async function generateAI(chat, regenerationId = null, replyTo = null, followupQuestion = null) {
  if (!selected || aiBusy) return notify('Select a scan and wait for any active answer.', true);
  const runId = selected.id;
  const question = followupQuestion ?? $('ai-question').value.trim();
  const conversation = currentConversation();
  const scope = aiScope();
  if (chat && !question && !regenerationId) return;
  aiBusy = true;
  $('ai-analyze').disabled = true;
  $('ai-send').disabled = true;
  document.querySelectorAll('.ai-regenerate').forEach(button => { button.disabled = true; });
  $('ai-progress').textContent = 'The local model is reading scan evidence and generating an answer…';
  try {
    await api(replyTo ? '/api/ai/followup' : regenerationId ? '/api/ai/regenerate' : chat ? '/api/ai/chat' : '/api/ai/analyze', replyTo
      ? {run: runId, response: replyTo, question} : regenerationId
      ? {run: runId, response: regenerationId}
      : {...(chat ? {run: runId, question} : {run: runId}), ...scope, conversation, structured: $('ai-structured').checked});
    if (selected?.id === runId && chat && !regenerationId && !replyTo && conversation === currentConversation()
        && JSON.stringify(scope) === JSON.stringify(aiScope()) && $('ai-question').value.trim() === question) $('ai-question').value = '';
    notify('AI response saved for scan ' + runId.slice(0, 8) + '.');
  } catch (error) { handleError(error); }
  finally {
    aiBusy = false;
    $('ai-progress').textContent = '';
    if (selected) await loadAI(selected.id).catch(handleError);
  }
}
$('ai-analyze').addEventListener('click', () => generateAI(false));
$('ai-warmup').addEventListener('click', async () => {
  if (aiBusy) return;
  aiBusy = true;
  $('ai-warmup').disabled = true;
  $('ai-analyze').disabled = true;
  $('ai-send').disabled = true;
  $('ai-progress').textContent = 'Loading the local model into memory…';
  try {
    const result = await api('/api/ai/warmup', {});
    notify('Model warm-up finished in ' + result.seconds + 's.');
  } catch (error) { handleError(error); }
  finally {
    aiBusy = false;
    $('ai-progress').textContent = '';
    if (selected) await loadAI(selected.id).catch(handleError);
    else $('ai-warmup').disabled = false;
  }
});
$('ai-chat-form').addEventListener('submit', event => { event.preventDefault(); generateAI(true); });
$('ai-new-conversation').addEventListener('click', () => {
  if (!selected) return notify('Select a scan first.', true);
  chooseConversation(crypto.randomUUID());
  $('ai-question').value = '';
  loadAI(selected.id).catch(handleError);
});
$('ai-conversation').addEventListener('change', () => {
  chooseConversation($('ai-conversation').value);
  $('ai-question').value = '';
  if (selected) loadAI(selected.id).catch(handleError);
});
for (const id of ['ai-baseline', 'ai-artifact', 'ai-objective']) $(id).addEventListener('change', () => {
  $('ai-structured').disabled = $('ai-objective').value === 'remediation';
  if ($('ai-structured').disabled) $('ai-structured').checked = true;
  $('ai-evidence-panel').hidden = true;
  if (selected) loadAI(selected.id).catch(handleError);
});
$('ai-evidence-button').addEventListener('click', async () => {
  if (!selected) return notify('Select a saved scan first.', true);
  const sourceId = selected.id;
  const scope = aiScope();
  const question = $('ai-question').value.trim();
  try {
    const context = await api('/api/runs/' + encodeURIComponent(sourceId) + '/ai/evidence?' + new URLSearchParams({...scope, ...(question ? {q: question} : {})}));
    if (selected?.id !== sourceId || JSON.stringify(scope) !== JSON.stringify(aiScope()) || question !== $('ai-question').value.trim()) return;
    $('ai-evidence-content').textContent = JSON.stringify(context, null, 2);
    $('ai-evidence-panel').hidden = false;
    $('ai-evidence-panel').open = true;
  } catch (error) { handleError(error); }
});

document.querySelectorAll('nav button').forEach(button => {
  button.addEventListener('click', () => view(button.dataset.view));
});
document.querySelector('.skip-link').addEventListener('click', event => {
  event.preventDefault();
  $('main').focus();
});
$('new-scan').addEventListener('click', () => showScan($('scan-panel').hidden));
$('close-scan').addEventListener('click', () => showScan(false));
$('refresh').addEventListener('click', () => refresh().then(() => notify('Local records refreshed.')).catch(handleError));
$('run-select').addEventListener('change', event => selectRun(event.target.value).catch(handleError));
$('history-search').addEventListener('input', renderHistory);
$('history-status').addEventListener('change', renderHistory);
$('artifact-search').addEventListener('input', renderArtifacts);
$('artifact-status').addEventListener('change', renderArtifacts);
$('artifact-format').addEventListener('change', renderArtifacts);
$('artifact-sort').addEventListener('change', renderArtifacts);
$('copy-run-link').addEventListener('click', () => copyText(location.href).then(() => notify('Page and selected-run link copied.')).catch(handleError));
$('policy-preview-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (!selected) return notify('Select a saved scan first.', true);
  $('preview-button').disabled = true;
  const sourceId = selected.id;
  try {
    const result = await api('/api/policy-preview', {run: sourceId, stage: $('preview-stage').value, policy: JSON.parse($('preview-policy').value)});
    if (selected?.id !== sourceId) return;
    $('preview-summary').replaceChildren(badge(result.status), document.createTextNode('Saved inventory from ' + new Date(result.source_time).toLocaleString() + ' · ' + result.stage));
    $('preview-rows').replaceChildren();
    for (const trace of result.traces.filter(trace => !trace.passed)) {
      const row = node('tr');
      for (const value of [trace.path, trace.rule, badge(traceStatus(trace)), trace.reason]) cell(row, value);
      $('preview-rows').append(row);
    }
    if (!$('preview-rows').children.length) {
      const row = node('tr');
      const message = node('td', 'All policy checks passed for the saved inventory.');
      message.colSpan = 4;
      row.append(message);
      $('preview-rows').append(row);
    }
  } catch (error) { handleError(error); }
  finally { $('preview-button').disabled = false; }
});
$('check-health').addEventListener('click', async () => {
  $('check-health').disabled = true;
  try {
    const result = await api('/api/health');
    $('health-summary').textContent = 'Environment check ' + result.status + ' · ' + new Date(result.time).toLocaleString();
    $('health-checks').replaceChildren();
    for (const check of result.checks) {
      const item = node('div', undefined, 'finding');
      item.append(badge(check.passed ? 'passed' : check.severity === 'warning' ? 'warning' : 'blocked'), node('h3', check.id), node('p', check.detail));
      $('health-checks').append(item);
    }
  } catch (error) { handleError(error); }
  finally { $('check-health').disabled = false; }
});
$('test-form').addEventListener('submit', event => {
  event.preventDefault();
  startTestRun({suite: $('test-suite').value}).catch(handleError);
});
$('rerun-tests').addEventListener('click', () => {
  if (selectedTestRun) startTestRun({rerun: selectedTestRun.id}).catch(handleError);
});
$('refresh-tests').addEventListener('click', () => loadTestHistory().catch(handleError));
$('test-failures-only').addEventListener('change', () => {
  if (selectedTestRun) renderTestResult(selectedTestRun);
});
window.addEventListener('pagehide', () => clearTimeout(testPollTimer));
$('gate-search').addEventListener('input', renderGates);
$('only-failures').addEventListener('change', renderGates);
$('lineage-search').addEventListener('input', renderLineage);
$('waiver-status').addEventListener('change', renderWaivers);
$('close-artifact').addEventListener('click', () => {
  $('artifact-detail').hidden = true;
  if (artifactTrigger?.isConnected) artifactTrigger.focus();
  else $('artifact-search').focus();
});
$('verify-audit').addEventListener('click', async () => {
  $('verify-audit').disabled = true;
  try {
    const integrity = await api('/api/audit');
    renderIntegrity(integrity);
    notify(integrity.valid ? 'Audit chain and mirror verified.' : 'Audit integrity check failed.', !integrity.valid);
  } catch (error) {
    handleError(error);
  } finally {
    $('verify-audit').disabled = false;
  }
});
$('audit-prev').addEventListener('click', () => loadAudit(Math.max(0, auditOffset - 25)).catch(handleError));
$('audit-next').addEventListener('click', () => loadAudit(auditOffset + 25).catch(handleError));
function disableComparisonExports() {
  for (const id of ['comparison-csv', 'comparison-markdown']) {
    $(id).removeAttribute('href');
    $(id).setAttribute('aria-disabled', 'true');
  }
  $('comparison-ai').disabled = true;
}
async function loadComparison() {
  const version = ++comparisonVersion;
  $('compare-button').disabled = true;
  disableComparisonExports();
  $('comparison-summary').textContent = 'Loading comparison…';
  try {
    const baseline = $('compare-baseline').value;
    const current = $('compare-current').value;
    const query = new URLSearchParams({baseline, current, kind: $('comparison-kind').value, q: $('comparison-search').value});
    const data = await api('/api/compare?' + query);
    if (version !== comparisonVersion) return;
    comparisonPair = {baseline, current};
    $('comparison-kind').disabled = $('comparison-search').disabled = false;
    $('comparison-summary').textContent = 'Showing ' + data.filtered_count + ' of ' + data.total_changes + ' change records';
    $('comparison-context').textContent = (data.same_root ? 'Both runs scanned the same artifact directory. ' : '') + data.warnings.join(' ');
    const inventory = data.inventory;
    $('comparison-inventory').textContent = inventory.baseline_artifacts + ' → ' + inventory.current_artifacts + ' artifacts · ' +
      formatBytes(inventory.baseline_bytes) + ' → ' + formatBytes(inventory.current_bytes) + ' · ' +
      (inventory.byte_delta < 0 ? '−' : '+') + formatBytes(Math.abs(inventory.byte_delta)) + ' · ' +
      countLabel(inventory.changed_paths, 'changed path') + ' · ' + countLabel(inventory.unchanged_paths, 'unchanged path');
    $('comparison-findings').textContent = 'Recorded findings: ' + (data.finding_summary.new || 0) + ' new · ' +
      (data.finding_summary.changed || 0) + ' changed · ' + (data.finding_summary.persistent || 0) + ' persistent · ' +
      data.finding_summary.absent + ' absent. Absence does not prove remediation. Totals cover the whole comparison.';
    $('comparison-move-list').replaceChildren();
    for (const move of data.relocations) $('comparison-move-list').append(node('li', move.from + ' → ' + move.to +
      (move.metadata_changed ? ' · metadata differs' : '') + ' · SHA-256 ' + move.sha256));
    $('comparison-moves').hidden = !data.relocations.length;
    for (const [id, suffix] of [['comparison-csv', '.csv'], ['comparison-markdown', '.md']]) {
      $(id).href = '/api/compare' + suffix + '?' + query;
      $(id).setAttribute('download', '');
      $(id).removeAttribute('aria-disabled');
    }
    $('comparison-ai').disabled = baseline === current;
    renderChanges($('comparison-changes'), data.changes, data.total_changes ? 'No changes match these filters.' : 'The recorded inventories have identical content and metadata.');
  } catch (error) {
    if (version === comparisonVersion) {
      comparisonPair = null;
      $('comparison-summary').textContent = 'Comparison unavailable';
      $('comparison-changes').replaceChildren(node('p', error.message, 'empty'));
      handleError(error);
    }
  } finally {
    if (version === comparisonVersion) $('compare-button').disabled = !runs.length;
  }
}
$('compare-form').addEventListener('submit', event => { event.preventDefault(); loadComparison(); });
$('comparison-kind').addEventListener('change', () => { if (comparisonPair) loadComparison(); });
$('comparison-search').addEventListener('input', () => {
  ++comparisonVersion;
  disableComparisonExports();
  clearTimeout(comparisonSearchTimer);
  comparisonSearchTimer = setTimeout(() => { if (comparisonPair) loadComparison(); }, 200);
});
$('comparison-ai').addEventListener('click', async () => {
  const pair = comparisonPair;
  if (!pair || pair.baseline === pair.current) return;
  try {
    if (!await selectRun(pair.current) || selected?.id !== pair.current || pair !== comparisonPair) return;
    $('ai-baseline').value = pair.baseline;
    $('ai-artifact').value = '';
    $('ai-objective').value = 'security';
    $('ai-structured').disabled = false;
    $('ai-question').value = 'Compare this scan with its selected baseline. Explain the recorded changes, new and absent blockers, and evidence limits. Distinguish an absent finding from verified remediation.';
    view('ai');
    $('ai-question').focus();
  } catch (error) { handleError(error); }
});
for (const id of ['compare-baseline', 'compare-current']) {
  $(id).addEventListener('change', () => {
    comparisonVersion += 1;
    comparisonPair = null;
    clearTimeout(comparisonSearchTimer);
    disableComparisonExports();
    $('comparison-kind').disabled = $('comparison-search').disabled = true;
    $('compare-button').disabled = !runs.length;
    $('comparison-summary').textContent = '';
    $('comparison-context').textContent = '';
    $('comparison-inventory').textContent = '';
    $('comparison-findings').textContent = '';
    $('comparison-moves').hidden = true;
    $('comparison-changes').replaceChildren(node('p', 'Run the comparison to inspect these selections.', 'empty'));
  });
}
$('scan').addEventListener('submit', async event => {
  event.preventDefault();
  $('scan-button').disabled = true;
  $('scan').setAttribute('aria-busy', 'true');
  notify('Scanning local artifacts…');
  try {
    const result = await api('/api/scan', {
      root: $('root').value, stage: $('stage').value, deterministic: $('deterministic').checked
    });
    await refresh();
    await selectRun(result.id);
    notify('Scan ' + result.status + ' · ' + result.artifacts.length + ' artifacts · ' + result.duration.toFixed(3) + 's');
  } catch (error) {
    handleError(error);
  } finally {
    $('scan-button').disabled = false;
    $('scan').removeAttribute('aria-busy');
  }
});
$('waiver-form').addEventListener('submit', async event => {
  event.preventDefault();
  $('waiver-button').disabled = true;
  try {
    await api('/api/waivers', Object.fromEntries(new FormData(event.target)));
    await refresh();
    notify('Waiver recorded. Run a fresh scan to evaluate the exception.');
    event.target.reset();
  } catch (error) {
    handleError(error);
  } finally {
    $('waiver-button').disabled = false;
  }
});

view(initialRoute.page, false);
window.addEventListener('hashchange', () => {
  const route = readRoute(location.hash, Object.keys(pages));
  view(route.page);
  if (route.run && route.run !== selected?.id) selectRun(route.run).catch(handleError);
});
(async () => {
  try {
    const info = await api('/api/info');
    $('root').value = info.root;
    $('baseline-info').textContent = info.signed_baseline
      ? 'A signed baseline is configured for this workspace.'
      : 'Ingest and training scans are available. Configure a signed baseline through the CLI for package and release verification.';
    await refresh();
  } catch (error) {
    handleError(error);
  }
})();
