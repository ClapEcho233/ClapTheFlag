import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { requirements } from '../src/runtime/policy.js';
import { pilotAdmission, pilotFingerprint } from '../src/runtime/pilot.js';
import { previewPilot, rehearsePilot } from '../src/offline/pilot.js';
import { tool } from '../src/offline/fixtures.js';

function file(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'ctf-pilot-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, 'evaluation.sqlite');
}

test('T21 pilot previews are free and incomplete, stale or mismatched evidence never admits a live adapter', async () => {
  const result = await previewPilot();
  assert.equal(result.admission.allowed, false);
  assert.equal(result.requests, 0);
  assert.equal(result.realPasses, 0);
  assert.deepEqual(result.admission.reasons, [...requirements, 'no_live_adapter']);
  await assert.rejects(previewPilot(0));
  await assert.rejects(previewPilot(3));
  const scope = { version: 'v1', model: 'fixture', adapter: 'live' as const, tariff: 'fixture',
    authorization: 'operator-reviewed', isolation: 'test', judge: 'independent', tasks: ['a','b'], maxMicros: 1 };
  const fingerprint = pilotFingerprint(scope);
  const proofs = Object.fromEntries(requirements.map(name => [name, { verified: true, fingerprint, expires: 200 }]));
  assert.ok(pilotAdmission(scope, proofs, 199).allowed);
  assert.equal(pilotAdmission(scope, proofs, 200).allowed, false);
  for (const item of requirements) {
    const missing = { ...proofs };
    delete missing[item];
    assert.deepEqual(pilotAdmission(scope, missing, 199).reasons, [item]);
  }
  for (const change of [{ maxMicros: 2 }, { tasks: ['b','a'] }, { authorization: 'other' }, { model: 'other' }]) {
    assert.equal(pilotAdmission({ ...scope, ...change }, proofs, 199).allowed, false);
  }
  assert.throws(() => pilotFingerprint({ ...scope, tasks: ['a','a'] }));
});

for (const count of [1,2]) {
  test('P1 T01 T08 synthetic pilot reconciles every invoice, receipt, terminal and release / ' + count, async t => {
    const result = await rehearsePilot(file(t), count);
    assert.equal(result.completed, true, JSON.stringify(result));
    assert.equal(result.checks.length, count);
    assert.ok(result.checks.every(c => c.outcome === 'solved' && c.ok && c.requests === 1));
    assert.equal(result.progress.finished, count);
    assert.equal(result.admission.allowed, false);
    assert.equal(result.realPasses, 0);
  });
}

test('P1 T09 T28 a pending bill stops the rehearsal and preserves the rest of the plan', async t => {
  let sends = 0;
  const result = await rehearsePilot(file(t), 2, () => () => {
    sends++;
    return { ...tool('ctf_submit', { candidate: 'B 室' }), usage: null };
  });
  assert.equal(sends, 1);
  assert.equal(result.completed, false);
  assert.equal(result.checks[0]?.outcome, 'solved');
  assert.ok(result.checks[0]?.issues.includes('metering'));
  assert.equal(result.progress.planned, 2);
  assert.equal(result.progress.notStarted, 1);
});
