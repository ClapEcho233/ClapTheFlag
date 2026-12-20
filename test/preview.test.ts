import assert from 'node:assert/strict';
import { test } from 'node:test';
import { preview, resolveOptions } from '../src/preview.js';
import { assessRealRun, requirements } from '../src/runtime/policy.js';
import { freezeOfflineVariant } from '../src/batch/variant.js';

test('T01 T12 T21 preview defaults to on-demand review and local intents with no grants or hard round limit', () => {
  const plan = preview();
  assert.deepEqual(plan, preview({}));
  const explicit = preview({ autoSwarm: false, memoryAgent: true, semantic: false, organize: false, intentView: true });
  assert.deepEqual({ ...explicit, source: plan.source }, plan);
  assert.equal(plan.memoryAgent, true);
  assert.deepEqual(plan.experiments, { intentView: true, organize: false, semantic: false });
  const local = preview({ memoryAgent: false });
  assert.deepEqual(local.experiments, plan.experiments);
  assert.deepEqual(local.requests.filter(r => r.enabled).map(r => r.purpose), ['main']);
  const reviewOnly = preview({ intentView: false });
  assert.equal(reviewOnly.memoryAgent, true);
  assert.deepEqual(reviewOnly.experiments, { intentView: false, organize: false, semantic: false });
  assert.deepEqual(reviewOnly.requests, plan.requests);
  assert.deepEqual(plan.hardLimits, {});
  assert.deepEqual(plan.defaults, { maxCostUsd: 3.5, solveSeconds: 900, judgeWaitSeconds: 0, roundReminder: 60,
    memoryShareReminder: 0.15, briefTokens: 1200, cleanRoomRetries: 1 });
  assert.deepEqual(plan.requests.filter(r => r.enabled).map(r => r.purpose), ['main', 'review']);
  assert.ok(plan.requests.every(r => !r.authorized));
  assert.equal(plan.plannedPermissions.swarm, false);
  assert.equal(plan.realRunAllowed, false);
  assert.deepEqual(JSON.parse(JSON.stringify(plan)), plan);
  const conflict = preview({ memoryAgent: false, organize: true, semantic: true, autoSwarm: true,
    intentView: true, maxTokens: 123, maxRounds: 60, cleanRoomRetries: 0 });
  assert.deepEqual(conflict.experiments, { intentView: true, organize: false, semantic: false });
  assert.ok(!conflict.plannedPermissions.tools.includes('request_clean_room'));
  for (const name of ['semantic', 'organize', 'autoSwarm', 'maxTokens', 'maxRounds']) {
    assert.ok(conflict.blockers.some(s => s.includes(name)));
  }
});

test('T21 strict fields and intersected ceilings', () => {
  for (const input of [null, 0, true, [], 'option']) assert.throws(() => preview(input));
  for (const key of ['memoryAgent', 'intentView', 'autoSwarm', 'realRunAllowed', '__proto__', 'maxCostUsd', 'offlineSubmission']) {
    assert.throws(() => preview({ [key]: 'synthetic-value' }), error =>
      error instanceof Error && error.message.includes(key) && !error.message.includes('synthetic-value'));
  }
  for (const key of ['maxTokens', 'maxRounds']) {
    for (const value of [0, -1, 0.5, Infinity, NaN, 2 ** 53, '1', null, true]) {
      assert.throws(() => preview({ [key]: value }), new RegExp(key));
    }
  }
  assert.equal(resolveOptions({ maxTokens: 100 }, { maxTokens: 1000 }).maxTokens, 100);
  assert.equal(resolveOptions({ judgeWaitSec: 3 }, { judgeWaitSec: 8 }).judgeWaitSec, 3);
  assert.equal(resolveOptions({}, { judgeWaitSec: 8 }).judgeWaitSec, 8);
});

test('T21 policy identity ignores JSON field order and freezing never evaluates a getter', async () => {
  const a = { maxTokens: 98765, maxRounds: 8, intentView: true, judgeWaitSec: 2 };
  const b = { intentView: true, judgeWaitSec: 2, maxRounds: 8, maxTokens: 98765 };
  assert.equal(JSON.stringify(resolveOptions(a)), JSON.stringify(resolveOptions(b)));
  const variant = await freezeOfflineVariant('A', b);
  assert.equal(JSON.stringify(variant.contract!.config), JSON.stringify(resolveOptions(a)));
  let read = false;
  await assert.rejects(freezeOfflineVariant('B', { get maxRounds() { read = true; return 1; } }), /maxRounds/);
  assert.equal(read, false);
});

test('P3 T19 any missing, stale or failed prerequisite blocks real admission', () => {
  const proof = { fingerprint: 'test', verified: true, expires: 2 };
  const proofs = Object.fromEntries(requirements.map(k => [k, proof]));
  assert.ok(assessRealRun('test', 1, proofs).allowed);
  for (const k of requirements) {
    assert.deepEqual(assessRealRun('test', 1, { ...proofs, [k]: { ...proof, verified: false } }).reasons, [k]);
  }
  assert.ok(!assessRealRun('test', 2, proofs).allowed);
  assert.ok(!assessRealRun('drift', 1, proofs).allowed);
});

test('submission budget is optional, permits zero and merges the tightest scope',()=>{
  assert.equal(preview().hardLimits.maxSubmissions,undefined);
  assert.equal(preview({maxSubmissions:0}).limits.maxSubmissions,0);
  assert.equal(resolveOptions({maxSubmissions:1},{maxSubmissions:5}).hardLimits.maxSubmissions,1);
  assert.equal(resolveOptions({maxSubmissions:5},{maxSubmissions:0}).hardLimits.maxSubmissions,0);
  for(const maxSubmissions of [-1,NaN,Infinity,0.5,'0',false,Number.MAX_SAFE_INTEGER+1])
    assert.throws(()=>resolveOptions({maxSubmissions}));
});
