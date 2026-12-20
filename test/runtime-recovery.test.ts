import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, chmodSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { fauxAssistantMessage } from '@earendil-works/pi-ai';
import { check, lab, scope, usage } from './runtime-lab.js';
import { auxiliaries, auxiliaryAction, crashLoop, crashMemory, crashPlan, memoryAction } from './runtime-crash.js';
import { Calls } from '../src/runtime/calls.js';
import { Ledger } from '../src/runtime/ledger.js';
import { inspectWorkspace, prepareWorkspace, releaseWorkspace } from '../src/runtime/workspace.js';

function crash(db: string, phase: string, job: string, purpose = 'main') {
  const result = spawnSync(process.execPath, [fileURLToPath(new URL('./runtime-crash.js', import.meta.url)),
    db, phase, job, purpose], { timeout: 7000, encoding: 'utf8' });
  assert.ifError(result.error);
  assert.equal(result.signal, 'SIGKILL', result.stderr);
}

test('P2 T44 Pi subprocess SIGKILL after a retry is scheduled, before its wait expires', async t => {
  const plan = scope();
  plan.retry = { max: 1, waitMs: 500, faults: ['busy'] };
  const { db, binding } = lab(t, plan);
  crash(db, 'retry-wait', plan.job, 'retry');
  let now = 600;
  const book = new Ledger(db, () => now);
  t.after(() => book.close());
  const restart = book.resume(plan.job, binding.epoch, check);
  assert.equal(restart.decision, 'resume');
  const [first] = book.attempts(plan.job);
  assert.ok(first);
  assert.equal(first.retryAt, 601);
  assert.deepEqual(book.reserve(restart.binding, first), { ok: false, reason: 'waiting', id: first.id });
  assert.equal(readFileSync(db + '.receipts', 'utf8'), first.id + '\n');
  const ids: string[] = [];
  const calls = new Calls(book, restart.binding, ({ request }) => {
    ids.push(request.id);
    return { reply: fauxAssistantMessage('done'), usage: usage(17) };
  }, () => now);
  now = first.retryAt;
  await crashLoop(db, calls);
  assert.equal(calls.lastFailure, undefined);
  assert.deepEqual(book.reserve(restart.binding, first), { ok: false, reason: 'replay' });
  assert.equal(ids.length, 1);
  assert.notEqual(ids[0], first.id);
  assert.deepEqual(book.attempts(plan.job).map(a => [a.id, a.previous, a.index, a.at, a.actual?.micros]),
    [[first.id, undefined, 0, 101, 2], [ids[0], first.id, 1, now, 17]]);
  assert.equal(book.state(plan.job).rounds, 1);
  assert.equal(book.balance(plan.job).micros.available, plan.limits.job.micros! - 19);
});

const loopPhases = ['reserved', 'permitted', 'streaming', 'reply', 'settled', 'effect', 'committed', 'cancelled'];
for (const retry of [false, true]) for (const phase of loopPhases) {
  test('P2 Pi subprocess ' + (retry ? 'T44 retry ' : '') + 'SIGKILL at ' + phase, t => {
    const plan = scope();
    if (retry) plan.retry = { max: 1, waitMs: 0, faults: ['busy'] };
    const { db, binding } = lab(t, plan);
    crash(db, phase, plan.job, retry ? 'retry' : 'main');
    const recovered = new Ledger(db, () => 102);
    t.after(() => recovered.close());
    const { decision, binding: next } = recovered.resume(plan.job, binding.epoch, check);
    const rows = recovered.attempts(plan.job);
    assert.equal(rows.length, retry ? 2 : 1);
    const request = rows.at(-1)!;
    const available = plan.limits.job.micros! - (retry ? 2 : 0);
    if (retry) {
      const first = rows[0]!;
      assert.equal(request.previous, first.id);
      assert.notEqual(request.id, first.id);
      assert.equal(request.index, 1);
      assert.equal(request.retryAt, undefined);
      assert.equal(first.fault, 'busy');
      assert.equal(first.actual?.micros, 2);
      assert.equal(first.action, request.action);
    }
    assert.equal(recovered.state(plan.job).rounds, 1);
    assert.equal(recovered.state(plan.job).plan.solveAt, plan.solveAt);
    assert.equal(recovered.active(binding).ok, false);
    assert.equal(recovered.deliver(binding, request.id, 'discarded'), false);
    if (phase === 'reserved') {
      assert.equal(request.stage, 'released');
      assert.equal(decision, 'resume');
      assert.equal(recovered.balance(plan.job).micros.available, available);
    } else {
      const uncertain = ['permitted', 'streaming', 'reply', 'cancelled'].includes(phase);
      assert.equal(request.stage, uncertain ? 'pending_reconciliation' : 'settled');
      if (uncertain) assert.equal(recovered.balance(plan.job).micros.available, available - request.upper.micros);
      assert.equal(decision, phase === 'cancelled' ? 'blocked' : phase === 'committed' ? 'resume' : 'reverify');
      if (phase === 'permitted') recovered.cancel(plan.job, request.id, true);
      else {
        recovered.settle(plan.job, request.id, usage(17));
        recovered.settle(plan.job, request.id, usage(17));
      }
      assert.deepEqual(recovered.reserve(next, request), { ok: false, reason: decision === 'resume' ? 'replay' : 'inactive' });
    }
    const sent = phase !== 'permitted' && phase !== 'reserved';
    const receipts = (sent ? rows : rows.slice(0, -1)).map(a => a.id + '\n').join('');
    if (receipts) assert.equal(readFileSync(db + '.receipts', 'utf8'), receipts);
    else assert.equal(existsSync(db + '.receipts'), false);
    assert.equal(recovered.balance(plan.job).micros.available, available - (sent ? 17 : 0));
    if (phase === 'cancelled') assert.equal(recovered.state(plan.job).phase, 'cancelled');
    if (phase === 'committed' || phase === 'effect') {
      if (phase === 'committed') assert.equal(recovered.beginEffect(next, 'tool1', 'note', {}), 'committed');
      else assert.throws(() => recovered.beginEffect(next, 'tool1', 'note', {}));
      assert.equal(readFileSync(db + '.effect', 'utf8'), 'once');
    }
  });
}

async function replayMemory(db: string, calls: Calls, purpose: 'organize' | 'semantic', now: () => number,
  phase: string, applied: boolean) {
  let callsMade = 0;
  const memory = crashMemory(db, calls, purpose, now, () => { ++callsMade; });
  try {
    const history = memory.store.history(memory.reader, { name: 'memo', version: 'v1' });
    const { traceId } = history.attempts[0]!;
    const replay = memoryAction(memory, purpose, traceId);
    if (phase === 'settled') await assert.rejects(replay, /Inactive memory binding/);
    else if (purpose === 'semantic' && !applied) await assert.rejects(replay, /Unresolved memory action/);
    else if (purpose === 'semantic') {
      const local = JSON.parse((await replay).text);
      assert.equal(local.limitation, 'local_only');
      assert.equal(local.answers, undefined);
    } else {
      assert.equal((await replay).text.includes('final plan'), applied);
      await memory.handoff('overlapping-handoff', 'compaction', [traceId]);
    }
    assert.equal(memory.store.facts(memory.reader, 'query').length, purpose === 'organize' && applied ? 2 : 1);
    assert.equal(callsMade, 0);
  } finally {
    memory.close();
    memory.store.close();
  }
}

const phases = ['reserved', 'permitted', 'received', 'sent', 'streaming', 'reply', 'settled', 'delivered', 'applied', 'unknown'];
for (const purpose of ['organize', 'semantic', ...auxiliaries] as const) {
  const memoryExperiment = purpose === 'organize' || purpose === 'semantic';
  const tags = memoryExperiment ? 'T47 T48 T50' : { question: 'T32 T43', review: 'T07', compression: 'T42', completion: 'T18' }[purpose];
  for (const phase of memoryExperiment ? phases : [...phases, 'partial', 'cancelled']) {
    test('P2 ' + tags + ' ' + purpose + ' SIGKILL at ' + phase + ' and replay after restart', async t => {
      const { db, plan, binding } = lab(t, crashPlan(purpose));
      const { job } = plan;
      crash(db, phase, job, purpose);
      const now = () => 102;
      const book = new Ledger(db, now);
      try {
        const initial = book.resume(job, binding.epoch, check);
        const [request] = book.attempts(job);
        assert.ok(request);
        assert.equal(request.purpose, purpose);
        // The SDK has recorded submission at "received", but the fake
        // supplier itself has not yet acknowledged the request at "sent".
        const submitted = !['reserved', 'permitted'].includes(phase);
        const sent = submitted && phase !== 'received';
        const applied = ['applied', 'unknown'].includes(phase);
        const delivered = phase === 'delivered' || applied;
        const pending = ['permitted', 'received', 'sent', 'streaming', 'reply', 'unknown', 'partial', 'cancelled'].includes(phase);
        const blocked = purpose === 'completion' || phase === 'cancelled';
        assert.equal(Boolean(request.submitted), submitted);
        assert.equal(Boolean(request.delivered), delivered);
        assert.equal(request.stage, pending ? 'pending_reconciliation' : sent ? 'settled' : 'released');
        assert.equal(initial.decision, blocked ? 'blocked' : phase === 'reserved' || delivered ? 'resume' : 'reverify');
        if (purpose === 'completion') assert.ok(initial.reasons.includes('loop_ended'));
        if (phase === 'cancelled') assert.ok(initial.reasons.includes('cancelled'));
        assert.equal(book.active(binding).ok, false);
        assert.equal(book.deliver(binding, request.id, 'stale'), false);
        assert.deepEqual(book.reserve(initial.binding, request), {
          ok: false, reason: initial.decision === 'resume' ? 'replay' : 'inactive',
        });
        const maximum = phase === 'partial' ? request.input + 3 : pending ? request.upper.micros : sent ? 17 : 0;
        const minimum = phase === 'partial' ? 10 : pending ? 0 : maximum;
        if (phase === 'partial') assert.deepEqual(request.partial, { input: 7, output: 3 });
        const balance = book.balance(job);
        for (const key of ['tokens', 'micros'] as const) {
          const cap = plan.limits.job[key]!;
          assert.deepEqual(balance[key], { available: cap - maximum, reconciled: cap - maximum, settled: cap - minimum });
        }
        for (const [extension, expected] of [['.receipts', sent], ['.replies', sent && phase !== 'sent']] as const) {
          if (expected) assert.equal(readFileSync(db + extension, 'utf8'), request.id + '\n');
          else assert.equal(existsSync(db + extension), false);
        }
        if (phase === 'permitted') book.cancel(job, request.id, true);
        if (submitted) {
          if (pending) assert.throws(() => book.cancel(job, request.id, true), /Already submitted/);
          const bill = phase === 'partial' ? { cacheRead: 7, cacheWrite: 0 } : usage(sent ? 17 : 0);
          if (pending && !delivered) book.lateUsage(job, request.id, bill);
          else book.settle(job, request.id, bill);
          book.settle(job, request.id, bill);
          assert.equal(book.events(job).filter(e => e.name === 'settled').length, 1);
        }
        // A settled but undelivered result still needs verification. A late
        // bill alone cannot authorize its delivery in the new generation.
        const restart = book.resume(job, initial.binding.epoch, check);
        assert.equal(restart.decision, blocked ? 'blocked' : phase === 'settled' ? 'reverify' : 'resume');
        assert.equal(book.deliver(restart.binding, request.id, 'late'), false);
        const denial = restart.decision === 'resume' ? 'replay' : 'inactive';
        assert.deepEqual(book.reserve(restart.binding, request), { ok: false, reason: denial });
        let receipts = 0;
        const calls = new Calls(book, restart.binding, () => { ++receipts; throw new Error('Duplicate send'); }, now);
        if (memoryExperiment) await replayMemory(db, calls, purpose, now, phase, applied);
        else {
          const replay = auxiliaryAction(db, calls, purpose, now, true);
          if (purpose === 'question') {
            assert.deepEqual(await replay, { decision: applied ? 'done' : 'accepted', replayed: true });
          } else if (purpose === 'completion') assert.equal(await replay, 'skipped');
          else await assert.rejects(replay, new RegExp(denial));
        }
        assert.equal(receipts, 0);
        assert.deepEqual(book.attempts(job).map(a => [a.id, a.actual?.micros, a.retryAt]),
          [[request.id, submitted ? sent ? 17 : 0 : undefined, undefined]]);
        assert.equal(book.balance(job).micros.available, plan.limits.job.micros! - (sent ? 17 : 0));
        const state = book.state(job);
        if (phase === 'cancelled') assert.equal(state.phase, 'cancelled');
        assert.deepEqual(state.plan, plan);
        assert.equal(state.rounds, 0);
        assert.equal(state.rooms, 0);
        assert.equal(state.reminded, false);
        assert.equal(state.reviewReminded, false);
        assert.equal(state.plan.solveAt, plan.solveAt);
      } finally { book.close(); }
    });
  }
}

test('P2 T06 T14 workspace generation and owner before recovery and idempotent cleanup', t => {
  const { book, dir, plan } = lab(t);
  const ws = prepareWorkspace(book, plan.job, dir, ['alpha']);
  assert.ok(inspectWorkspace(ws));
  assert.equal(inspectWorkspace({ ...ws, generation: 'forged' }), '');
  chmodSync(ws.root + '/0', 0o600);
  assert.equal(inspectWorkspace(ws), '');
  assert.equal(book.resume(plan.job, 1, { ...check, workspace: inspectWorkspace(ws) }).decision, 'reverify');
  assert.equal(releaseWorkspace(book, ws), true);
  assert.equal(releaseWorkspace(book, ws), true);
  assert.equal(existsSync(ws.root), false);
});
