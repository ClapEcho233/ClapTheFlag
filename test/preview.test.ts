import assert from 'node:assert/strict';
import { test } from 'node:test';
import { preview } from '../src/preview.js';

const EXPECTED_DEFAULTS = {
  maxCostUsd: 3.5,
  solveSeconds: 900,
  judgeWaitSeconds: 0,
  roundReminder: 60,
  memoryShareReminder: 0.15,
  briefTokens: 1200,
  cleanRoomRetries: 1,
} as const;

test('T21 omitted options use preview defaults without grants or hard round limits', () => {
  const plan = preview();
  assert.deepEqual(plan, preview({}));
  const explicit = preview({ autoSwarm: false, memoryAgent: true });
  assert.deepEqual(explicit.source.explicit, ['autoSwarm', 'memoryAgent']);
  assert.deepEqual({ ...explicit, source: plan.source }, plan);
  assert.equal(plan.plannedPermissions.swarm, false);
  assert.deepEqual(plan.plannedPermissions.tools, ['ctf_status']);
  assert.equal(plan.mode, 'claptheflag@1');
  assert.deepEqual(plan.defaults, EXPECTED_DEFAULTS);
  assert.deepEqual(plan.hardLimits, {});
  assert.equal(plan.memoryAgent, true);
  assert.equal(plan.realRunAllowed, false);
  assert.equal(preview({ memoryAgent: false }).memoryAgent, false);
  assert.ok(plan.blockers.some(b => b.includes('maxCostUsd')));
  assert.deepEqual(JSON.parse(JSON.stringify(plan)), plan);
});

test('T12 / T21 Swarm and unenforceable hard limits are individually blocked', () => {
  for (const value of [1, Number.MAX_SAFE_INTEGER]) {
    const limits = { maxTokens: value, maxRounds: value };
    const plan = preview(Object.freeze({ ...limits, autoSwarm: true }));
    assert.deepEqual(plan.hardLimits, limits);
    assert.equal(plan.realRunAllowed, false);
    assert.deepEqual(plan.defaults, EXPECTED_DEFAULTS);
    for (const key of ['autoSwarm', 'maxTokens', 'maxRounds']) {
      assert.ok(plan.blockers.some(b => b.includes(key)));
      assert.ok(!preview().blockers.some(b => b.includes(key)));
    }
    for (const blocker of preview().blockers) assert.ok(plan.blockers.includes(blocker));
  }
});

test('only the isolated profile can preview the offline submission tool', () => {
  assert.throws(() => preview({ offlineSubmission: true }));
  const plan = preview({}, true);
  assert.deepEqual(plan.plannedPermissions, {
    ...preview().plannedPermissions, mode: 'default', tools: ['ctf_submit'],
  });
  assert.equal(plan.realRunAllowed, false);
  assert.deepEqual(plan.defaults, EXPECTED_DEFAULTS);
});

test('invalid options fail by field without displaying the value', () => {
  for (const input of [null, 0, true, [], 'option']) assert.throws(() => preview(input));
  for (const key of ['memoryAgent', 'autoSwarm', 'realRunAllowed', '__proto__', 'maxCostUsd']) {
    assert.throws(() => preview({ [key]: 'synthetic-value' }), error =>
      error instanceof Error && error.message.includes(key) && !error.message.includes('synthetic-value'));
  }
  for (const key of ['maxTokens', 'maxRounds']) {
    for (const value of [0, -1, 0.5, Infinity, NaN, 2 ** 53, '1', null, true]) {
      assert.throws(() => preview({ [key]: value }), new RegExp(key));
    }
  }
});

test('review status: no authorized independent reviewer by default; the offline memory profile is simulated only', () => {
  assert.match(preview().reviewStatus, /普通配置下没有获准的独立审校，推论保持未审/);
  assert.equal(preview({ memoryAgent: false }).reviewStatus, '已关闭，推论保持未审');
  const offline = preview({}, true, true);
  assert.match(offline.reviewStatus, /只使用模拟审校器/);
  assert.equal(offline.plannedPermissions.mode, 'default');
  assert.equal(offline.realRunAllowed, false);
  assert.deepEqual(preview({}, false, false).plannedPermissions, preview().plannedPermissions);
});
