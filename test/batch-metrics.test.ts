import assert from 'node:assert/strict';
import test from 'node:test';
import { summarize, compare, type Observation } from '../src/batch/metrics.js';

function rows(matrix: number[][], version: string): Observation[] {
  return matrix.flatMap((task, i) => task.map((won, j) => ({
    trialId: [version, i, j].join('-'), fingerprint: String.fromCharCode(65 + i), ordinal: j + 1,
    repetitions: task.length, family: 'group-' + i, qualification: 'fresh' as const, started: true,
    outcome: won ? 'solved' as const : 'unsolved' as const, reason: won ? 'accepted' : 'completed',
    conditions: 'same', interventions: [], knownMicros: j === 0 ? 1_000_000 : 500_000, pending: 0,
  })));
}

test('T27 §10.3 independent first tries, stable repetitions, all-cost denominators', () => {
  const a = rows([[1, 0, 0], [0, 1, 0], [0, 1, 0]], 'base');
  const b = rows([[1, 1, 1], [1, 1, 1], [0, 0, 0]], 'candidate');
  for (const [group, first, solved, passes, stable, dollars] of [[a, 1, 3, 3, 0, 2], [b, 2, 2, 6, 2, 3]] as const) {
    const r = summarize(group);
    assert.equal(r.passAt1.value, first / 3);
    assert.equal(r.solved, solved);
    assert.equal(r.coverage.value, solved / 3);
    assert.equal(r.successes, passes);
    assert.equal(r.endToEnd.value, passes / 9);
    assert.equal(r.stability[0]?.allPassed, stable);
    assert.equal(r.stability[0]?.rate.value, stable / 3);
    assert.equal(r.cost.perSolveUsd, dollars);
  }
  assert.equal(compare(a, b, 'passAt1').first.delta, 1 / 3);
  assert.equal(compare(a, b, 'solved').deltaSolved, -1);
  assert.equal(summarize(a.map(r => ({ ...r, ordinal: null }))).passAt1.status, 'unknown');
  assert.equal(summarize(a.map(r => ({ ...r, pending: 1 }))).cost.perSolveUsd, null);
  assert.equal(summarize([]).passAt1.status, 'empty');
});

test('T09 T11 interventions, cancelled and missing first tries all retain denominator', () => {
  const data = rows([[0, 1, 0], [1, 1, 1]], 'v');
  for (const [i, r] of data.entries()) {
    if (i === 1) continue;
    r.outcome = 'not_started';
    r.reason = 'cancelled';
    r.started = false;
    r.knownMicros = 0;
  }
  const r = summarize(data);
  assert.equal(r.planned, 6);
  assert.equal(r.started, 1);
  assert.equal(r.successes, 1);
  assert.equal(r.solved, 1);
  assert.equal(r.passAt1.value, 0);
  assert.equal(r.validPassAt1.status, 'empty');
  assert.equal(r.cancelled, 5);
  assert.equal(r.stability[0]?.incomplete, 2);
  data[1]!.interventions = ['hint'];
  assert.equal(summarize(data).successes, 0);
  assert.equal(summarize(data).assisted.successes, 1);
});

test('T10 T16 unpaired tasks and changed conditions do not count as wins', () => {
  const a = rows([[1], [0]], 'a');
  const b = rows([[1], [1]], 'b');
  b[1]!.fingerprint = 'C';
  const c = compare(a, b, 'passAt1');
  assert.equal(c.first.delta, 0);
  assert.deepEqual(c.leftOnly, ['B']);
  assert.deepEqual(c.rightOnly, ['C']);
  b[0]!.conditions = 'drift';
  assert.equal(compare(a, b, 'passAt1').first.delta, null);
  assert.throws(() => summarize([a[0]!, a[0]!]));
});

test('T16 more solved and more spent, cheaper and fewer, zero solved', () => {
  const a = rows([[1], [0]], 'a');
  const b = rows([[1], [1]], 'b');
  b[1]!.knownMicros += 50;
  const better = compare(a, b, 'solved');
  assert.equal(better.deltaSolved, 1);
  assert.equal(better.deltaMicros, 50);
  const cheaper = compare(b, a, 'solved');
  assert.equal(cheaper.deltaSolved, -1);
  assert.equal(cheaper.deltaMicros, -50);
  assert.equal(summarize(rows([[0], [0]], 'x')).cost.status, 'not_applicable');
});

test('T11 T27 group assisted expenses separately while keeping every original denominator', () => {
  const data = rows([[1], [1], [0]], 'base');
  data[0]!.interventions.push('hint');
  data[1]!.frozenQualification = 'fresh';
  data[1]!.qualification = 'regression';
  data[2]!.qualification = 'unknown';
  const report = summarize(data);
  assert.equal(report.planned, 3);
  assert.equal(report.passAt1.value, 1 / 3);
  assert.equal(report.validPassAt1.value, 1 / 2);
  assert.equal(report.assisted.cost.perSolveUsd, 1);
  assert.equal(report.cost.perSolveUsd, 2);
  assert.equal(report.allKnownMicros, 3_000_000);
  assert.deepEqual(report.fresh.lost, ['group-1']);
  assert.deepEqual(report.fresh.unknown, ['group-2']);
  assert.equal(report.byTask[0]?.status, 'single');
  assert.equal(report.byTask[0]?.first, 'missing');
  assert.equal(report.byTask[1]?.first, 'solved');
});

test('T27 sparse repeat summaries do not pair unknown order or infer first from successes', () => {
  const left = rows([[1]], 'a');
  const right = rows([[1]], 'b');
  for (const r of [...left, ...right]) {
    r.ordinal = null;
    r.repetitions = Number.MAX_SAFE_INTEGER;
  }
  const comparison = compare(left, right, 'passAt1');
  assert.equal(comparison.pairs.length, 0);
  assert.equal(comparison.first.delta, null);
  assert.deepEqual(comparison.missing, ['A/unknown']);
  assert.equal(summarize(left).passAt1.status, 'unknown');
});
