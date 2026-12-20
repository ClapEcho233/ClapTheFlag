import assert from 'node:assert/strict';
import { chmodSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { fauxAssistantMessage } from '@earendil-works/pi-ai';
import { Calls, inputSize, type Invoice } from '../src/runtime/calls.js';
import { Ledger, type Request } from '../src/runtime/ledger.js';
import { micros } from '../src/runtime/policy.js';
import { inspectWorkspace, prepareWorkspace, releaseWorkspace } from '../src/runtime/workspace.js';
import { check, lab, packet, scope, usage } from './runtime-lab.js';

const reply = (input: number, output = 0): Invoice => ({
  reply: fauxAssistantMessage('ok'), usage: { ...usage(input), output },
});
const busy = (): Invoice => ({
  reply: fauxAssistantMessage([], { stopReason: 'error' }), usage: usage(2), transient: 'busy',
});

test('P1 T25 an empty or metadata-only manifest cannot carry a revoked body', async t => {
  const { book, reader, plan, binding } = lab(t);
  const received: string[] = [];
  const calls = new Calls(book, binding, ({ request }) => {
    received.push(request.action);
    return { reply: fauxAssistantMessage('ok'), usage: usage() };
  });
  await calls.call(packet('main', 'allowed'));
  book.revoke(plan.job, 'main', 'v1');
  await assert.rejects(calls.call(packet('main', 'revoked')));
  await assert.rejects(calls.call({ ...packet('main', 'missing'), manifest: [] }));
  await assert.rejects(calls.call({ ...packet('main', 'metadata'), manifest: [{ category: 'metadata', versions: [] }] }));
  assert.deepEqual(received, ['allowed']);
  assert.equal(reader.state(plan.job).rounds, 1);
});

test('P1 T07 reordered invoice fields are idempotent, contradictory counts still freeze the account', async t => {
  const { book, reader, plan, binding } = lab(t);
  const calls = new Calls(book, binding, () => ({ reply: fauxAssistantMessage('ok'), usage: usage(12) }));
  await calls.call(packet('main'));
  const row = reader.attempts(plan.job)[0]!;
  const before = reader.balance(plan.job);
  book.settle(plan.job, row.id, { cacheWrite: 0, cacheRead: 0, output: 0, input: 12 });
  assert.equal(reader.active(binding).ok, true);
  assert.deepEqual(reader.balance(plan.job), before);
  book.settle(plan.job, row.id, usage(13));
  assert.equal(reader.active(binding).ok, false);
  assert.deepEqual(reader.balance(plan.job), before);
});

test('P1 T21 unused input reservation does not buy extra output tokens', async t => {
  const plan = scope();
  plan.limits.maxOutputTokens = 1;
  const { book, reader, binding } = lab(t, plan);
  const calls = new Calls(book, binding, () => ({ reply: fauxAssistantMessage('a long response from the fake system') }));
  await assert.rejects(calls.call(packet('main')));
  const row = reader.attempts(plan.job)[0]!;
  assert.equal(!!row.delivered, false);
  assert.ok(row.actual && row.actual.tokens <= row.upper.tokens);
  assert.ok(row.usage && row.usage.output > row.output);
});

test('P2 T06 a late close from the previous generation cannot close its successor', async t => {
  const { book, reader, binding, plan } = lab(t);
  const old = new Calls(book, binding, () => ({ reply: fauxAssistantMessage('ok') }));
  await old.stop('pausing');
  const next = book.resume(plan.job, binding.epoch, check);
  assert.equal(next.decision, 'resume');
  await old.stop('closed').catch(error => assert.match(String(error), /stale|inactive|binding/i));
  assert.equal(reader.active(next.binding).ok, true);
  assert.equal(reader.active(binding).ok, false);
  const current = new Calls(book, next.binding, () => ({ reply: fauxAssistantMessage('ok') }));
  await current.stop('closed');
  assert.equal(reader.active(next.binding).ok, false);
});

test('P2 T07 an aborted predecessor cannot release a new binding’s waiting action', async t => {
  const plan = scope();
  plan.limits.batch = { micros: 1000 };
  const { book, reader, binding } = lab(t, plan);
  const old = new Calls(book, binding, () => assert.fail('stale dispatch'));
  await old.stop('pausing');
  const next = book.resume(plan.job, binding.epoch, check);
  assert.equal(next.decision, 'resume');
  const received: string[] = [];
  const release = Promise.withResolvers<void>();
  const current = new Calls(book, next.binding, async ({ request }) => {
    received.push(request.purpose);
    if (request.purpose === 'review') await release.promise;
    return { reply: fauxAssistantMessage('done'), usage: usage() };
  });
  const review = current.call(packet('review'));
  const main = current.call(packet('main'));
  const before = reader.attempts(plan.job).at(-1)!;
  await assert.rejects(old.call(packet('main')));
  const after = reader.attempts(plan.job).at(-1)!;
  release.resolve();
  const results = await Promise.allSettled([review, main]);
  assert.equal(before.stage, 'accepted');
  assert.deepEqual(after, before);
  assert.deepEqual(results.map(r => r.status), ['fulfilled', 'fulfilled']);
  assert.deepEqual(received, ['review', 'main']);
});

test('P2 a supplier rejection simultaneous with cancellation is consumed and kept for reconciliation', async t => {
  const { book, reader, plan, binding } = lab(t);
  const controller = new AbortController();
  const calls = new Calls(book, binding, async () => {
    controller.abort();
    throw new Error('simulated transport stopped');
  });
  await assert.rejects(calls.call(packet('main'), controller.signal), /aborted/);
  // Keep this test active while Node reports any unhandled supplier rejection.
  await new Promise<void>(resolve => setImmediate(resolve));
  const row = reader.attempts(plan.job)[0]!;
  assert.equal(row.stage, 'pending_reconciliation');
  assert.equal(row.delivered, undefined);
  assert.equal(reader.balance(plan.job).micros.available, micros(3.5) - row.upper.micros);
});

test('P2 a failed in-flight clock check closes delivery and preserves the outstanding charge', async t => {
  const { db, reader, plan, binding, clock } = lab(t);
  let regressOnce = false;
  const worker = new Ledger(db, () => {
    if (!regressOnce) return clock.now;
    regressOnce = false;
    return clock.now - 1;
  });
  try {
    const calls = new Calls(worker, binding, async ({ signal }) => {
      regressOnce = true;
      await delay(1000, undefined, { signal });
      return reply(2);
    });
    await assert.rejects(calls.call(packet('main')), /aborted/);
    const row = reader.attempts(plan.job)[0]!;
    assert.equal(row.delivered, undefined);
    assert.equal(row.stage, 'pending_reconciliation');
    assert.equal(reader.balance(plan.job).micros.available, micros(3.5) - row.upper.micros);
  } finally { worker.close(); }
});

test('P2 T34 clean-room authorization is checked against current grants at transfer', t => {
  const { book, reader, binding, plan } = lab(t);
  const handoff = { ...check, unsafe: true, workspace: 'replacement', handoff: 'verified' };
  book.revoke(plan.job, 'main');
  const result = book.cleanRoom(binding, 'switch', 'forced', handoff);
  assert.equal(result.accepted, false);
  assert.equal(reader.state(plan.job).rooms, 0);
  assert.equal(reader.active(binding).ok, false);
});

test('P2 T06 changes to read-only material permissions invalidate a workspace', t => {
  const { book, dir, plan } = lab(t);
  const ws = prepareWorkspace(book, plan.job, dir, ['note']);
  const original = inspectWorkspace(ws);
  assert.ok(original);
  chmodSync(join(ws.root, '0'), 0o600);
  assert.equal(inspectWorkspace(ws), '');
  chmodSync(join(ws.root, '0'), 0o400);
  assert.equal(inspectWorkspace(ws), original);
  assert.equal(releaseWorkspace(book, ws), true);
  assert.equal(existsSync(ws.root), false);
});

test('P2 T14 restart only releases a workspace after revalidating its saved ownership proof', t => {
  const { book, reader, db, dir, plan, clock } = lab(t);
  const ws = prepareWorkspace(book, plan.job, dir, ['note']);
  const marker = join(ws.root, 'generation');
  chmodSync(marker, 0o600);
  assert.equal(releaseWorkspace(book, ws), false);
  assert.equal(reader.resources(plan.job)[0]?.state, 'outstanding');
  assert.equal(existsSync(ws.root), true);
  const recovered = new Ledger(db, () => clock.now);
  try {
    const proof = JSON.parse(recovered.resources(plan.job)[0]!.proof!);
    assert.deepEqual(proof, ws);
    assert.throws(() => releaseWorkspace(recovered, { ...proof, generation: 'changed' }));
    chmodSync(marker, 0o400);
    assert.ok(releaseWorkspace(recovered, proof));
    assert.ok(releaseWorkspace(recovered, proof));
    assert.equal(reader.resources(plan.job)[0]?.state, 'released');
    assert.equal(existsSync(ws.root), false);
  } finally { recovered.close(); }
});

test('T07 T44 retrying from a stored attempt cannot carry its old debit or authorization', t => {
  const plan = scope();
  plan.limits.batch = { micros: 1000 };
  plan.retry = { max: 1, waitMs: 0, faults: ['busy'] };
  const { book, reader, binding } = lab(t, plan);
  const part = { category: 'prompt' as const, versions: ['v1'], text: 'must not be archived' };
  const req: Request = { purpose: 'main', action: 'r', manifest: [part], payload: 'fingerprint', input: 100, output: 500 };
  const initial = book.reserve(binding, req);
  assert.ok(initial.ok);
  const first = initial.request;
  assert.equal(book.markSent(binding, first.id, req.payload).ok, true);
  book.submitted(plan.job, first.id);
  const settled = book.settle(plan.job, first.id, usage(20), 'busy');
  const retry = book.reserve(binding, settled);
  assert.ok(retry.ok);
  assert.equal(retry.request.previous, first.id);
  assert.equal(retry.request.submitted, undefined);
  assert.equal(retry.request.actual, undefined);
  assert.equal(retry.request.retryAt, undefined);
  assert.equal(reader.balance(plan.job).micros.available, 380);
  assert.doesNotMatch(JSON.stringify(reader.attempts(plan.job)), /must not be archived/);
  const extra = book.reserve(binding, { ...req, purpose: 'review', action: 'another' });
  assert.ok(!extra.ok && extra.reason === 'contended');
  book.cancel(plan.job, retry.request.id, true);
  assert.equal(reader.balance(plan.job).micros.available, 980);
});

for (const [amount, remaining] of [[1, 3], [0.25, 3.5]] as const) {
  test('T15 shared budget after spending USD ' + amount, async t => {
    const plan = scope();
    plan.price!.input = 25000;
    const { book, reader, binding } = lab(t, plan);
    const second = scope();
    second.price!.input = plan.price!.input;
    book.open(second, 'workspace-2');
    const calls = new Calls(book, binding, () => reply(micros(amount) / 25000));
    await calls.call(packet('main'));
    const debit = reader.attempts(plan.job)[0]!.actual!;
    assert.equal(debit.micros, micros(amount));
    assert.equal(debit.tokens, micros(amount) / 25000);
    assert.equal(reader.balance(second.job).micros.available, micros(remaining));
    assert.equal(reader.attempts(second.job).length, 0);
  });
}

test('T15 review reminder counts only settled reviews and does not stop later work', async t => {
  const plan = scope();
  plan.limits.job = { micros: 1000 };
  const { book, reader, binding } = lab(t, plan);
  const calls = new Calls(book, binding, ({ request }) => request.action === 'first' ? reply(40, 109) : reply(1));
  const count = () => reader.events(plan.job).filter(event => event.name === 'review_reminder').length;
  await calls.call(packet('review', 'first'));
  await calls.call(packet('organize'));
  await calls.call(packet('semantic'));
  assert.equal(count(), 0);
  await calls.call(packet('review', 'at-threshold'));
  assert.equal(count(), 1);
  await calls.call(packet('review', 'after'));
  await calls.call(packet('main'));
  assert.equal(count(), 1);
  assert.equal(reader.state(plan.job).rounds, 1);
  assert.equal(reader.attempts(plan.job).length, 6);
  assert.equal(reader.balance(plan.job).micros.available, 846);
});

for (const limiting of ['micros', 'tokens', 'neither'] as const) {
  test('T07 T15 independent token and cost ceilings with cache and fractional prices / ' + limiting, async t => {
    const plan = scope();
    const inputs = inputSize(packet('main').context);
    const outputs = plan.limits.maxOutputTokens;
    plan.price = { input: 2, output: 1, cacheRead: 7, cacheWrite: 5, unit: 3 };
    const upper = Math.ceil((inputs * 7 + outputs) / 3);
    plan.limits.global = { micros: upper - Number(limiting === 'micros') };
    plan.limits.batch = { tokens: inputs + outputs - Number(limiting === 'tokens') };
    const { book, reader, binding } = lab(t, plan);
    let received = 0;
    const calls = new Calls(book, binding, () => {
      ++received;
      return { reply: fauxAssistantMessage('ok'), usage: { input: 8, output: 2, cacheRead: 2, cacheWrite: 1 } };
    });
    const result = calls.call(packet('main'));
    if (limiting === 'neither') {
      await result;
      assert.equal(received, 1);
      assert.deepEqual(reader.attempts(plan.job)[0]?.actual, { micros: 13, tokens: 13 });
      assert.equal(reader.balance(plan.job).micros.available, upper - 13);
      assert.equal(reader.balance(plan.job).tokens.available, inputs + outputs - 13);
    } else {
      await assert.rejects(result, /exhausted/);
      assert.equal(received, 0);
      assert.equal(reader.state(plan.job).rounds, 0);
      assert.equal(reader.balance(plan.job).micros.available, plan.limits.global.micros);
      assert.equal(reader.balance(plan.job).tokens.available, plan.limits.batch.tokens);
    }
  });
}

for (const hard of [false, true]) {
  test('T22 T24 round 60 survives clean-room transfer, replay and recovery / ' + (hard ? 'cap' : 'reminder'), async t => {
    const plan = scope();
    if (hard) plan.limits.maxRounds = 60;
    const { book, reader, binding, clock, db } = lab(t, plan);
    let sent = 0;
    const supplier = () => { ++sent; return reply(2); };
    const first = new Calls(book, binding, supplier, () => clock.now);
    const reminders = () => reader.events(plan.job).filter(e => e.name === 'round_reminder');
    for (let i = 1; i < 60; i++) {
      await first.call(packet('main', String(i)));
      assert.ok(book.finishRound(binding, String(i), 'ok'));
    }
    assert.equal(reminders().length, 0);
    const handoff = { ...check, unsafe: false, workspace: 'clean', handoff: 'verified' };
    const changed = book.cleanRoom(binding, 'transfer', 'solver', handoff);
    assert.ok(changed.accepted);
    assert.equal(changed.binding.worker, binding.worker);
    assert.notEqual(changed.binding.branch, binding.branch);
    assert.equal(book.cleanRoom(binding, 'transfer', 'solver', handoff).accepted, false);
    const next = new Calls(book, changed.binding, supplier, () => clock.now);
    await next.call(packet('main', '60'));
    assert.equal(reminders().length, 1);
    assert.equal(book.finishRound(changed.binding, '60', 'ok'), true);
    assert.equal(book.finishRound(changed.binding, '60', 'ok'), false);
    await assert.rejects(next.call(packet('main', '60')), /replay/);
    await next.stop('pausing');
    const restored = new Ledger(db, () => clock.now);
    try {
      const resume = restored.resume(plan.job, changed.binding.epoch, handoff);
      assert.equal(resume.decision, 'resume');
      const third = new Calls(restored, resume.binding, supplier, () => clock.now);
      const pending = third.call(packet('main', '61'));
      if (hard) await assert.rejects(pending, /round_limit/);
      else {
        await pending;
        assert.ok(restored.finishRound(resume.binding, '61', 'ok'));
      }
      assert.equal(restored.cleanRoom(resume.binding, 'again', 'solver', { ...handoff, workspace: 'third' }).accepted, false);
      const state = reader.state(plan.job);
      assert.equal(state.rooms, 1);
      assert.equal(state.plan.solveAt, plan.solveAt);
      assert.equal(state.rounds, hard ? 60 : 61);
      assert.equal(reminders().length, 1);
      assert.equal(sent, state.rounds);
      assert.equal(reader.balance(plan.job).micros.available, micros(3.5) - 2 * sent);
    } finally { restored.close(); }
  });
}

test('T34 forced isolation must have a confirmed unsafe context and a usable replacement', t => {
  const { book, binding, plan, reader } = lab(t);
  const proposal = { ...check, unsafe: false, workspace: 'clean', handoff: 'filtered' };
  assert.equal(book.cleanRoom(binding, 'premature', 'forced', proposal).accepted, false);
  assert.equal(reader.active(binding).ok, true);
  assert.equal(book.cleanRoom(binding, 'forced', 'forced', { ...proposal, unsafe: true }).accepted, true);
  const replacement = reader.state(plan.job).active;
  assert.equal(reader.active(binding).ok, false);
  assert.equal(reader.active(replacement).ok, true);
  assert.equal(book.cleanRoom(replacement, 'used', 'forced', { ...proposal, unsafe: true, workspace: 'third' }).accepted, false);
  assert.equal(reader.active(replacement).ok, false);
  assert.equal(reader.state(plan.job).rooms, 1);
  assert.equal(reader.attempts(plan.job).length, 0);
});

for (const reason of ['expired', 'recipient', 'metadata', 'isolation'] as const) {
  test('T34 unsafe context stops on unusable ' + reason + ' without consuming a transfer', t => {
    const plan = scope();
    const grant = plan.grants.find(g => g.purpose === 'main')!;
    if (reason === 'expired') grant.expires = 100;
    if (reason === 'recipient') grant.recipient = 'other';
    if (reason === 'metadata') grant.categories = ['prompt'];
    const { book, reader, binding } = lab(t, plan);
    const result = book.cleanRoom(binding, 'forced', 'forced', {
      ...check, unsafe: true, isolated: reason !== 'isolation', workspace: 'new', handoff: 'filtered',
    });
    assert.equal(result.accepted, false);
    assert.equal(reader.active(binding).ok, false);
    assert.equal(reader.state(plan.job).rooms, 0);
  });
}

for (const mode of ['resume', 'cancel-after-resume', 'cancel-in-wait'] as const) {
  test('T44 one authorized retry preserves its original delay, cancellation and count / ' + mode, async t => {
    const plan = scope();
    plan.retry = { max: 1, waitMs: 60000, faults: ['busy'] };
    const { book, reader, binding, clock, db } = lab(t, plan);
    const seen: string[] = [];
    const settled = Promise.withResolvers<void>();
    const stop = new AbortController();
    const first = new Calls(book, binding, ({ request }) => {
      seen.push(request.id);
      return busy();
    }, () => clock.now, phase => {
      if (phase !== 'settled') return;
      settled.resolve();
      if (mode !== 'cancel-in-wait') throw new Error('synthetic disconnect after settlement');
    });
    const attempt = first.call(packet('main'), stop.signal);
    const interrupted = assert.rejects(attempt, mode === 'cancel-in-wait' ? /aborted/ : /provider/);
    await settled.promise;
    const due = clock.now + plan.retry.waitMs;
    assert.equal(reader.attempts(plan.job)[0]?.retryAt, due);
    if (mode === 'cancel-in-wait') stop.abort();
    await interrupted;
    clock.now = due - 1;
    const restored = new Ledger(db, () => clock.now);
    try {
      const next = restored.resume(plan.job, binding.epoch, check);
      assert.equal(next.decision, 'resume');
      const calls = new Calls(restored, next.binding, ({ request }) => {
        seen.push(request.id);
        return busy();
      }, () => clock.now);
      if (mode === 'cancel-after-resume') {
        const waiting = calls.call(packet('main'), stop.signal);
        stop.abort();
        await assert.rejects(waiting, /aborted/);
      }
      if (mode === 'resume') {
        const waiting = calls.call(packet('main'));
        assert.equal(reader.attempts(plan.job).length, 1);
        clock.now = due;
        await assert.rejects(waiting, /provider/);
        const second = reader.attempts(plan.job)[1]!;
        assert.equal(second.at, due);
        assert.equal(second.index, 1);
        assert.equal(second.previous, seen[0]);
        assert.equal(second.retryAt, undefined);
      } else clock.now = due;
      const again = restored.resume(plan.job, next.binding.epoch, check);
      assert.equal(again.decision, 'resume');
      const replay = new Calls(restored, again.binding, ({ request }) => {
        seen.push(request.id);
        return reply(3);
      }, () => clock.now);
      await assert.rejects(replay.call(packet('main')), /replay|aborted/);
      assert.equal(seen.length, mode === 'resume' ? 2 : 1);
      assert.equal(reader.attempts(plan.job).length, seen.length);
      assert.equal(reader.balance(plan.job).micros.available, micros(3.5) - 2 * seen.length);
      assert.equal(reader.state(plan.job).rounds, 1);
    } finally { restored.close(); }
  });
}

for (const reason of ['undeclared', 'different-fault', 'unknown-usage', 'deadline'] as const) {
  test('T44 no retry for ' + reason, async t => {
    const plan = scope();
    if (reason !== 'undeclared') plan.retry = { max: 1, waitMs: 0, faults: [reason === 'different-fault' ? 'unavailable' : 'busy'] };
    if (reason === 'deadline') {
      plan.solveAt = 200;
      plan.retry!.waitMs = 100;
    }
    const { book, reader, binding, clock } = lab(t, plan);
    let seen = 0;
    const calls = new Calls(book, binding, () => {
      ++seen;
      return reason === 'unknown-usage' ? { ...busy(), usage: null } : busy();
    }, () => clock.now);
    await assert.rejects(calls.call(packet('main')), /provider/);
    const row = reader.attempts(plan.job)[0]!;
    assert.equal(row.retryAt, undefined);
    if (reason === 'unknown-usage') {
      assert.equal(row.stage, 'pending_reconciliation');
      assert.equal(reader.balance(plan.job).micros.available, micros(3.5) - row.upper.micros);
      book.settle(plan.job, row.id, usage(2));
    }
    clock.now += 100;
    await assert.rejects(calls.call(packet('main')), /replay|deadline/);
    assert.equal(reader.balance(plan.job).micros.available, micros(3.5) - 2);
    assert.equal(seen, 1);
  });
}

test('T44 a pre-cancelled conflicting request cannot erase an existing retry', async t => {
  const plan = scope();
  plan.retry = { max: 1, waitMs: 10, faults: ['busy'] };
  const { book, reader, binding, clock } = lab(t, plan);
  const settled = Promise.withResolvers<void>();
  let seen = 0;
  const calls = new Calls(book, binding, () => ++seen === 1 ? busy() : reply(2),
    () => clock.now, phase => { if (phase === 'settled') settled.resolve(); });
  const first = calls.call(packet('review'));
  await settled.promise;
  const conflict = packet('review');
  conflict.context.messages = [{ role: 'user', content: 'different', timestamp: 0 }];
  await assert.rejects(calls.call(conflict, AbortSignal.abort()), /aborted|conflict/);
  clock.now += plan.retry.waitMs;
  await first;
  assert.equal(seen, 2);
  assert.equal(reader.attempts(plan.job).length, 2);
  assert.equal(reader.balance(plan.job).micros.available, micros(3.5) - 4);
});
