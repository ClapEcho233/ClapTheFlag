import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fauxAssistantMessage } from '@earendil-works/pi-ai';
import { Calls } from '../src/runtime/calls.js';
import { lab, packet, scope } from './runtime-lab.js';

test('P1 T07 T15 partially known token buckets release only the proven difference and merge late usage', async t => {
  const plan = scope();
  plan.limits.job.tokens = 1000;
  plan.price = { unit: 1, input: 2, output: 3, cacheRead: 1, cacheWrite: 4 };
  const { book, binding } = lab(t, plan);
  const calls = new Calls(book, binding, () => ({ reply: fauxAssistantMessage('ok'),
    usage: { output: 8, input: 4, cacheRead: null } }));
  await calls.call(packet('main'));
  const [row] = book.attempts(plan.job);
  assert.ok(row && row.stage === 'pending_reconciliation' && row.delivered);
  assert.equal(row.actual, undefined);
  assert.equal(book.balance(plan.job).tokens.settled, 1000 - 12);
  assert.equal(book.balance(plan.job).tokens.available, 1000 - row.input - 8);
  assert.equal(book.balance(plan.job).micros.available, 3500000 - 32 - 4 * (row.input - 4));
  book.settle(plan.job, row.id, { cacheWrite: 0, output: 8 });
  assert.equal(book.balance(plan.job).micros.available, 3500000 - 32 - (row.input - 4));
  book.settle(plan.job, row.id, { cacheRead: 2 });
  book.settle(plan.job, row.id, { cacheRead: 2 });
  assert.equal(book.attempts(plan.job)[0]!.stage, 'settled');
  assert.equal(book.balance(plan.job).micros.available, 3500000 - 34);
  assert.equal(book.balance(plan.job).tokens.available, 1000 - 14);
  assert.equal(book.events(plan.job).filter(e => e.name === 'settled').length, 1);
  assert.ok(book.active(binding).ok);
});

test('P1 T07 contradictory partial usage fences all shared accounts and preserves the first observation', async t => {
  const { plan, binding, book } = lab(t);
  const calls = new Calls(book, binding, () => ({ reply: fauxAssistantMessage('ok'), usage: { input: 3 } }));
  await calls.call(packet('main'));
  const [row] = book.attempts(plan.job);
  book.settle(plan.job, row!.id, { input: 4, output: 0 });
  assert.deepEqual(book.active(binding), { ok: false, reason: 'conflict' });
  assert.deepEqual(book.attempts(plan.job)[0]!.partial, { input: 3 });
});
