import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {
  artifactStatus, filterRuns, filterArtifacts, filterTraces, summarizeTraces,
  latencySummary, traceStatus, shortDigest, formatBytes, countLabel,
  sortArtifacts, routeHash, readRoute, copyText
} from '../sgsc/static/dashboard-model.mjs';

function inventory() {
  const artifact = {path: 'models/' + randomUUID() + '.bin', sha256: randomUUID().replaceAll('-', '')};
  return {artifact, run: {artifacts: [artifact], traces: [], changes: []}};
}

test('warnings and active waivers preserve artifact pass status', () => {
  const {artifact, run} = inventory();
  run.traces.push({path: artifact.path, rule: 'executable', severity: 'warning', passed: false, waived: false});
  run.traces.push({path: artifact.path, rule: 'size', severity: 'error', passed: false, waived: true});
  assert.equal(artifactStatus(run, artifact), 'passed');
  assert.deepEqual(run.traces.map(traceStatus), ['warning', 'waived']);
});

for (const rule of ['signature', 'audit', 'determinism']) {
  test(rule + ' failure blocks every artifact in the selected run', () => {
    const {artifact, run} = inventory();
    run.traces.push({path: '.', rule, passed: false, severity: 'error'});
    assert.equal(artifactStatus(run, artifact), 'blocked');
  });
}

test('a changed artifact is blocked while an unchanged peer passes', () => {
  const {artifact, run} = inventory();
  const peer = {path: randomUUID(), sha256: randomUUID()};
  run.artifacts.push(peer);
  run.changes.push({path: artifact.path, kind: 'modified'});
  assert.equal(artifactStatus(run, artifact), 'blocked');
  assert.equal(artifactStatus(run, peer), 'passed');
});

test('artifact filters combine digest and path search with verification status', () => {
  const {artifact, run} = inventory();
  run.changes.push({path: artifact.path});
  assert.deepEqual(filterArtifacts(run, '  MODELS/ ', 'blocked'), [artifact]);
  assert.deepEqual(filterArtifacts(run, artifact.sha256.slice(0, 8), 'passed'), []);
  assert.deepEqual(filterArtifacts(run, 'missing', 'all'), []);
});

test('run search combines root, UUID, stage, and outcome without mutating history', () => {
  const runs = [
    {id: randomUUID(), root: 'C:/models/Release', kind: 'verify', stage: 'release', status: 'blocked'},
    {id: randomUUID(), root: 'C:/models/train', kind: 'scan', stage: 'train', status: 'passed'}
  ];
  assert.deepEqual(filterRuns(runs, ' RELEASE ', 'blocked'), [runs[0]]);
  assert.deepEqual(filterRuns(runs, runs[1].id, 'all'), [runs[1]]);
  assert.deepEqual(filterRuns(runs, 'train', 'blocked'), []);
  assert.equal(runs.length, 2);
});

test('trace filters retain waivers and warnings and search remediation text', () => {
  const traces = [
    {path: randomUUID(), rule: 'size', reason: 'Within limit', passed: true},
    {path: randomUUID(), rule: 'executable', reason: 'Reviewed script', passed: false, waived: true},
    {path: randomUUID(), rule: 'schema', reason: 'Inspect record structure', passed: false, severity: 'warning'}
  ];
  assert.equal(filterTraces(traces, '', true).length, 2);
  assert.deepEqual(filterTraces(traces, 'STRUCTURE', true), [traces[2]]);
  assert.deepEqual(summarizeTraces(traces), {passed: 1, blocked: 0, waived: 1, warning: 1});
});

test('latency median handles empty, even, and odd samples with exclusive buckets', () => {
  assert.equal(latencySummary([]).median, null);
  assert.equal(latencySummary([{seconds: 2}, {seconds: .1}]).median, 1.05);
  const data = [{seconds: 2}, {seconds: .1}, {seconds: .5}, {seconds: .099}, {seconds: 3}];
  const result = latencySummary(data);
  assert.equal(result.median, .5);
  assert.deepEqual(Object.values(result.buckets), [1, 1, 1, 2]);
  assert.equal(data[0].seconds, 2);
});

test('digest and size presentation handles missing values and byte boundaries', () => {
  const digest = randomUUID().replaceAll('-', '') + randomUUID().replaceAll('-', '');
  assert.equal(shortDigest(digest), digest.slice(0, 12) + '…' + digest.slice(-8));
  assert.equal(shortDigest(null), '—');
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(1024), '1 KiB');
  assert.equal(formatBytes(undefined), '—');
});

test('record counts use singular and plural labels', () => {
  assert.equal(countLabel(1, 'key'), '1 key');
  assert.equal(countLabel(2, 'changed chunk'), '2 changed chunks');
  assert.equal(countLabel(0, 'change'), '0 changes');
});

test('format filters combine with status and search', () => {
  const {artifact, run} = inventory();
  artifact.format = 'binary';
  run.artifacts.push({path: randomUUID() + '.json', sha256: randomUUID(), format: 'json'});
  assert.deepEqual(filterArtifacts(run, '', 'passed', 'binary'), [artifact]);
  assert.deepEqual(filterArtifacts(run, 'models', 'all', 'json'), []);
});

test('artifact sorting handles size ties, formats, and unknown orders without mutation', () => {
  const artifacts = [
    {path:'b.bin', size:20, format:'binary'},
    {path:'c.json', size:2, format:'json'},
    {path:'a.bin', size:20, format:'binary'}
  ];
  assert.deepEqual(sortArtifacts(artifacts, 'size-desc').map(a => a.path), ['a.bin', 'b.bin', 'c.json']);
  assert.deepEqual(sortArtifacts(artifacts, 'size-asc').map(a => a.path), ['c.json', 'a.bin', 'b.bin']);
  assert.deepEqual(sortArtifacts(artifacts, 'format').map(a => a.path), ['a.bin', 'b.bin', 'c.json']);
  assert.equal(sortArtifacts(artifacts, 'toString')[0].path, 'a.bin');
  assert.equal(artifacts[0].path, 'b.bin');
});

test('shareable links round-trip page and selected run and accept legacy page links', () => {
  const id = randomUUID();
  const allowed = ['overview', 'artifacts'];
  assert.deepEqual(readRoute(routeHash('artifacts', id), allowed), {page:'artifacts', run:id});
  assert.deepEqual(readRoute('#artifacts', allowed), {page:'artifacts', run:null});
  assert.deepEqual(readRoute('#toString?run=invalid', allowed), {page:'overview', run:null});
  assert.equal(readRoute('#artifacts?run=' + id.toUpperCase(), allowed).run, id);
});

test('copy uses the complete value and propagates clipboard failures', async () => {
  const digest = randomUUID() + randomUUID();
  let copied;
  await copyText(digest, {writeText: async value => {copied = value;}});
  assert.equal(copied, digest);
  await assert.rejects(copyText(digest, {}), /Clipboard is unavailable/);
  await assert.rejects(copyText(digest, {writeText: async () => {throw new Error('Permission denied');}}), /Permission denied/);
});

test('trace classification exhaustively accounts for pass, waiver, and severity combinations', () => {
  const traces = [];
  for (const passed of [false, true]) for (const waived of [false, true]) for (const severity of ['error', 'warning']) {
    const trace = {passed, waived, severity};
    const expected = passed ? 'passed' : waived ? 'waived' : severity === 'warning' ? 'warning' : 'blocked';
    assert.equal(traceStatus(trace), expected);
    traces.push(trace);
  }
  const original = structuredClone(traces);
  assert.deepEqual(summarizeTraces(traces), {passed:4, blocked:1, waived:2, warning:1});
  assert.deepEqual(traces, original);
});

test('artifact filter and sort composition preserves input and status isolation', () => {
  const run = {artifacts:[
    {path:'a.bin', sha256:'aaa', size:3, format:'binary'},
    {path:'b.bin', sha256:'bbb', size:9, format:'binary'},
    {path:'c.json', sha256:'ccc', size:1, format:'json'},
    {path:'d.bin', sha256:'ddd', size:5, format:'binary'}
  ], traces:[
    {path:'a.bin', rule:'review', passed:false, waived:false, severity:'warning'},
    {path:'b.bin', rule:'review', passed:false, waived:false, severity:'error'},
    {path:'c.json', rule:'review', passed:false, waived:true, severity:'error'}
  ], changes:[{path:'d.bin', kind:'modified'}]};
  const original = structuredClone(run);
  assert.deepEqual(filterArtifacts(run, '  BIN  ', 'passed', 'binary').map(a => a.path), ['a.bin']);
  assert.deepEqual(sortArtifacts(filterArtifacts(run, '', 'blocked'), 'size-desc').map(a => a.path), ['b.bin', 'd.bin']);
  assert.deepEqual(filterArtifacts({...run, artifacts:sortArtifacts(run.artifacts, 'size-desc')}, '', 'blocked').map(a => a.path), ['b.bin', 'd.bin']);
  assert.deepEqual(run, original);
  assert.deepEqual(filterArtifacts(run, 'missing digest', 'all'), []);
});

test('sort fallback resists prototype property names and retains tied entries', () => {
  const artifacts = Array.from({length:24}, (_, index) => ({path:'asset-' + String(index).padStart(2, '0'), size:index % 4, format:'binary'})).reverse();
  const original = structuredClone(artifacts);
  for (const order of ['__proto__', 'constructor', 'hasOwnProperty']) {
    const sorted = sortArtifacts(artifacts, order);
    assert.equal(sorted[0].path, 'asset-00');
    assert.equal(sorted.at(-1).path, 'asset-23');
    assert.equal(new Set(sorted.map(a => a.path)).size, artifacts.length);
  }
  assert.deepEqual(artifacts, original);
});

test('route parsing rejects malformed IDs and unknown pages without interpreting markup', () => {
  const allowed = ['overview', 'artifacts'];
  for (const fragment of ['#<script>?run=../../state', '#constructor?run=not-a-uuid', '#__proto__?run=%00']) {
    assert.deepEqual(readRoute(fragment, allowed), {page:'overview', run:null});
  }
  const id = 'a1234567-1234-1234-1234-123456789abc';
  assert.deepEqual(readRoute('#artifacts?run=' + encodeURIComponent(id.toUpperCase()), allowed), {page:'artifacts', run:id});
  assert.deepEqual(readRoute(routeHash('artifacts', null), allowed), {page:'artifacts', run:null});
});

test('latency buckets form a partition across a deterministic sample and preserve ordering', () => {
  let seed = 1729;
  const latencies = Array.from({length:101}, () => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return {seconds:(seed % 8000) / 1000};
  });
  const original = structuredClone(latencies);
  const result = latencySummary(latencies);
  assert.equal(Object.values(result.buckets).reduce((a, b) => a + b, 0), latencies.length);
  const expectedMedian = latencies.map(r => r.seconds).sort((a, b) => a - b)[50];
  assert.equal(result.median, expectedMedian);
  assert.deepEqual(latencies, original);
  assert.equal(latencySummary([...latencies].reverse()).median, result.median);
});
