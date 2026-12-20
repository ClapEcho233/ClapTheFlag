import { convertToLlm } from '@earendil-works/pi-coding-agent';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { runAgentLoop, type AgentTool } from '@earendil-works/pi-agent-core';
import { fauxAssistantMessage, fauxToolCall } from '@earendil-works/pi-ai';
import { obj, str } from '@earendil-works/pi-schema';
import { Calls, inputSize, model, type Invoice } from '../src/runtime/calls.js';
import { composeFirstTurn, derived, digest, parseEgressGrant, purposes } from '../src/runtime/policy.js';
import { Ledger } from '../src/runtime/ledger.js';
import { check, lab, packet, scope, usage } from './runtime-lab.js';

const ok = (n = 20): Invoice => ({ reply: fauxAssistantMessage('ok'), usage: usage(n) });
const busy = (): Invoice => ({ reply: fauxAssistantMessage([], { stopReason: 'error' }), transient: 'busy', usage: usage(2) });

test('P1 T01 Pi runs the sole loop, commits before receipt and delivery before executing a tool', async t => {
  const plan = scope();
  plan.grants = plan.grants.filter(g => ['main', 'review'].includes(g.purpose));
  const { book, reader, binding } = lab(t, plan);
  const order: string[] = [];
  const calls = new Calls(book, binding, ({ request, context }) => {
    assert.equal(request.payload, digest(context));
    const row = reader.attempts(plan.job).find(r => r.id === request.id)!;
    assert.equal(row.stage, 'sent');
    assert.equal(row.upper.micros, request.input + request.output);
    order.push('receipt');
    return order.length === 1 ? { reply: fauxAssistantMessage(fauxToolCall('copy', { text: 'note' }),
      { stopReason: 'toolUse' }), usage: usage() } : ok();
  });
  const parameters = obj({ text: str() });
  const copy: AgentTool<typeof parameters> = { name: 'copy', label: 'copy', description: 'copy note', parameters,
    execute: async (id, args) => {
      assert.ok(reader.attempts(plan.job)[0]?.delivered);
      assert.equal(book.beginEffect(binding, id, 'copy', args), 'execute');
      order.push('effect');
      assert.ok(book.endEffect(binding, id, digest(args)));
      return { content: [{ type: 'text', text: args.text }], details: {} };
    } };
  let turn = 0;
  await runAgentLoop([{ role: 'user', content: 'note', timestamp: 0 }], { messages: [], tools: [copy] },
    { model, convertToLlm, toolExecution: 'sequential',
      finishTurn: () => { book.finishRound(binding, String(turn), 'ok'); } }, () => {}, calls.signal,
    calls.stream(context => ({ ...packet('main', String(++turn)), context })));
  assert.deepEqual(order, ['receipt', 'effect', 'receipt']);
  assert.equal(reader.state(plan.job).rounds, 2);
  assert.equal(reader.attempts(plan.job).length, 2);
  assert.equal(reader.balance(plan.job).micros.available, 3499960);
});

for (const purpose of purposes) {
  test('P1 T44 T50 authorized once, isolated and metered / ' + purpose, async t => {
    const plan = scope();
    plan.retry = { max: 1, waitMs: 0, faults: ['busy'] };
    const { book, reader, binding, clock } = lab(t, plan);
    const ids: string[] = [];
    const calls = new Calls(book, binding, ({ request, context }) => {
      if (purpose !== 'main') assert.deepEqual(context.messages.map(m => m.role), ['user']);
      const events = reader.events(plan.job).filter(e => 'id' in e.details && e.details.id === request.id);
      assert.deepEqual(events.map(e => e.name), ['authorized', 'reserved', 'permit', 'submitted']);
      assert.equal(reader.attempts(plan.job).at(-1)?.stage, 'sent');
      ids.push(request.id);
      return ids.length === 1 ? busy() : ok();
    }, () => clock.now);
    const once = purpose === 'compression' || purpose === 'organize' || purpose === 'semantic';
    if (once) await assert.rejects(calls.call(packet(purpose)), /provider/);
    else await calls.call(packet(purpose));
    assert.equal(ids.length, once ? 1 : 2);
    assert.equal(new Set(ids).size, ids.length);
    const rows = reader.attempts(plan.job);
    assert.equal(rows.length, ids.length);
    if (!once) assert.equal(rows[1]!.previous, ids[0]);
    assert.equal(reader.state(plan.job).rounds, purpose === 'main' ? 1 : 0);
    book.settle(plan.job, ids[0]!, usage(2));
    assert.equal(reader.balance(plan.job).micros.available, once ? 3499998 : 3499978);
    await assert.rejects(calls.call(packet(purpose)), /replay/);
    assert.equal(ids.length, rows.length);
  });

  test('P2 cancellation from independent connection propagates without delivery / ' + purpose, async t => {
    const { book, binding, db, clock, plan } = lab(t);
    const controller = new Ledger(db, () => clock.now);
    t.after(() => controller.close());
    let count = 0;
    const calls = new Calls(book, binding, async ({ signal }) => {
      ++count;
      controller.stop(plan.job, 'cancelled');
      await delay(1000, undefined, { signal });
      return ok();
    });
    await assert.rejects(calls.call(packet(purpose)), /aborted/);
    await assert.rejects(calls.call(packet(purpose, 'next')), /inactive/);
    assert.equal(count, 1);
    const row = book.attempts(plan.job)[0]!;
    assert.equal(row.stage, 'pending_reconciliation');
    assert.equal(row.delivered, undefined);
    assert.equal(book.balance(plan.job).micros.available, 3500000 - row.upper.micros);
    book.settle(plan.job, row.id, usage());
    book.settle(plan.job, row.id, usage());
    assert.equal(book.balance(plan.job).micros.available, 3499980);
  });

  test('P1 T25 T50 missing grant and revoke between reserve and permit / ' + purpose, async t => {
    const { book, binding, plan } = lab(t);
    let receipts = 0;
    const calls = new Calls(book, binding, () => { receipts++; return ok(); }, Date.now, phase => {
      if (phase === 'reserved') book.revoke(plan.job, purpose);
    });
    await assert.rejects(calls.call(packet(purpose)), /authorization/);
    await assert.rejects(calls.call(packet(purpose, 'denied')), /authorization/);
    assert.equal(receipts, 0);
    assert.equal(book.balance(plan.job).micros.available, 3500000);
  });
}

for (const charge of [20, 600, null, 'cancel', 'revoke', 'deadline', 'main-first'] as const) {
  test('P1 T07 shared batch reservation / ' + charge, async t => {
    const plan = scope();
    plan.limits.batch = { micros: 1000 };
    plan.limits.maxOutputTokens = 600 - inputSize(packet('main').context);
    const { book, reader, binding, clock } = lab(t, plan);
    const gate = Promise.withResolvers<void>();
    const started = Promise.withResolvers<void>();
    const receipts: string[] = [];
    const calls = new Calls(book, binding, async ({ request }) => {
      assert.equal(request.upper.micros, 600);
      receipts.push(request.purpose);
      if (receipts.length === 1) {
        started.resolve();
        await gate.promise;
        return charge === null ? { ...ok(), usage: null } : charge === 600 ? { ...ok(), usage: { ...usage(request.input), output: request.output } } : ok();
      }
      return ok();
    });
    const reverse = charge === 'main-first';
    const first = calls.call(packet(reverse ? 'main' : 'review')).catch(e => e);
    await started.promise;
    const other = calls.call(packet(reverse ? 'review' : 'main')).then(() => 'sent', e => String(e));
    await delay(15);
    assert.equal(reader.state(plan.job).rounds, reverse ? 1 : 0);
    assert.equal(reader.balance(plan.job).micros.available, 400);
    assert.equal(receipts.length, 1);
    const waiting = reader.attempts(plan.job)[1]!;
    if (charge === 'cancel') book.stop(plan.job, 'cancelled');
    if (charge === 'revoke') book.revoke(plan.job, 'main');
    if (charge === 'deadline') clock.now = plan.solveAt;
    gate.resolve();
    await first;
    const result = await other;
    if (charge === 20) {
      assert.equal(result, 'sent');
      assert.equal(reader.state(plan.job).rounds, 1);
      assert.equal(reader.balance(plan.job).micros.available, 960);
      assert.equal(reader.attempts(plan.job)[1]!.id, waiting.id);
      assert.deepEqual(receipts, ['review', 'main']);
    } else {
      assert.equal(receipts.length, 1);
      assert.match(result, reverse ? /contended/ : charge === null ? /pending_reconciliation/ :
        charge === 600 ? /exhausted/ : /deadline|aborted|inactive|authorization/);
    }
    assert.equal(reader.attempts(plan.job).length, 2);
  });
}

test('T25 final manifest preserves readable versions, omitted files, no authority by rewrite', async t => {
  const plan = scope();
  const grant = plan.grants[0]!;
  const note = { id: 'note', source: 'local', prompt: 'prompt', materials: [{ name: 'a', text: 'first' }, { name: 'b', text: 'other' }] };
  const a = digest(['a', 'first']), b = digest(['b', 'other']);
  grant.versions = [digest('prompt')];
  assert.equal(composeFirstTurn(note, undefined, plan.recipient, 100).ok, false);
  assert.equal(composeFirstTurn(note, grant, plan.recipient, 100).allowed.length, 1);
  grant.versions.push(a);
  const sent = composeFirstTurn(note, parseEgressGrant(grant), plan.recipient, 100);
  assert.deepEqual(sent.manifest.map(f => f.field), ['prompt', 'a']);
  const { book, binding } = lab(t, plan);
  let received = 0;
  const calls = new Calls(book, binding, () => { ++received; return ok(); });
  for (const [i, versions] of [[a, b], [b, a], null, [a]].entries()) {
    const work = calls.call({ ...packet('main', 'p' + i), manifest: [derived('output', versions)] });
    if (i !== 3) await assert.rejects(work, /authorization/);
    else await work;
  }
  book.revoke(plan.job, 'main', a);
  await assert.rejects(calls.call({ ...packet('main', 'last'), manifest: [derived('history', [a])] }), /authorization/);
  assert.equal(received, 1);
});

test('T07 absent price and unverified adapter never dispatch', async t => {
  for (const mode of ['price', 'unverified_adapter']) {
    const plan = scope();
    if (mode === 'price') delete plan.price;
    else plan.recipient = 'unverified';
    const { book, binding } = lab(t, plan);
    const calls = new Calls(book, binding, () => assert.fail());
    await assert.rejects(calls.call(packet('main')), new RegExp(mode));
    assert.equal(book.state(plan.job).rounds, 0);
  }
});

test('P2 T06 pause, generation check, expiry and old binding', async t => {
  const { book, binding, plan, clock } = lab(t);
  const calls = new Calls(book, binding, () => ok());
  await calls.call(packet('main'));
  await calls.stop('pausing');
  assert.equal(book.state(plan.job).phase, 'paused');
  assert.equal(book.resume(plan.job, 1, { ...check, workspace: 'changed' }).decision, 'reverify');
  assert.equal(book.active(binding).ok, false);
  assert.equal(book.resume(plan.job, 2, check).decision, 'resume');
  assert.equal(book.state(plan.job).rounds, 1);
  book.stop(plan.job, 'pausing');
  assert.throws(() => book.paused(plan.job, false));
  book.paused(plan.job, true);
  clock.now = plan.solveAt;
  assert.equal(book.resume(plan.job, 3, check).decision, 'blocked');
});
