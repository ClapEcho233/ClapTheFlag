import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fauxAssistantMessage, normalizeContext, type Message } from '@earendil-works/pi-ai';
import { preview, requestsFor, resolveOptions, toolsFor } from '../src/preview.js';
import { completionCheck, fits, operatorAnswer, questionVersion } from '../src/runtime/auxiliary.js';
import { Calls, inputSize, type Invoice } from '../src/runtime/calls.js';
import { digest } from '../src/runtime/policy.js';
import { References, type ReferenceSnapshot } from '../src/runtime/reference.js';
import { check, lab, packet, scope, usage } from './runtime-lab.js';

const message = (content:string):Message=>({role:'user',content,timestamp:0});
const answer = (value: unknown): Invoice => ({ reply: fauxAssistantMessage(JSON.stringify(value)), usage: usage(5) });
test('T42 an optional oversized request leaves the original main call available', async t => {
  const plan = scope();
  plan.limits.contextWindow = inputSize(packet('main').context) + plan.limits.maxOutputTokens;
  const { book, reader, binding } = lab(t, plan);
  const received: string[] = [];
  const calls = new Calls(book, binding, ({ request }) => {
    received.push(request.purpose);
    return answer('ok');
  });
  assert.equal(await completionCheck(calls, true, ['v1'], 'status'.repeat(50)), 'unavailable');
  await calls.call(packet('main'));
  assert.deepEqual(received, ['main']);
  assert.equal(reader.state(plan.job).rounds, 1);
});

test('T18 completion is opt-in, advisory and never grants a continuation', async t => {
  const { book, reader, binding, plan } = lab(t);
  const calls = new Calls(book, binding, () => answer('continue'));
  assert.equal(await completionCheck(calls, false, ['v1'], 'done'), 'disabled');
  assert.equal(reader.attempts(plan.job).length, 0);
  assert.equal(await completionCheck(calls, true, ['v1'], 'done'), 'warning');
  await completionCheck(calls, true, ['v1'], 'done');
  await calls.stop('closed');
  assert.equal(await completionCheck(calls, true, ['v1'], 'done'), 'skipped');
  assert.equal(reader.attempts(plan.job).length, 1);
  assert.equal(reader.state(plan.job).rounds, 0);
  assert.equal(reader.state(plan.job).phase, 'closed');
  assert.ok(reader.events(plan.job).filter(e => e.name === 'completion_check')
    .every(e => 'autoContinue' in e.details && e.details.autoContinue === false));
});

const question = {
  operator: 'operator-local', authorized: true, blind: false, action: 'q1',
  question: 'What phase?', status: 'running' as const,
};

const approvedQuestion = questionVersion(question.operator,question.action,question.question);
function questionScope() {
  const plan = scope();
  plan.grants.find(g => g.purpose === 'question')!.versions = [approvedQuestion];
  return plan;
}

test('T43 status, denied, blind and missing-purpose cases never send a question', async t => {
  const plan = questionScope();
  const { book, reader, binding } = lab(t, plan);
  const calls = new Calls(book, binding, () => assert.fail('denied question dispatched'));
  assert.equal(reader.state(plan.job).phase, 'running');
  assert.equal(requestsFor(resolveOptions()).question, false);
  assert.equal(requestsFor(resolveOptions({ questions: true })).question, true);
  for (const patch of [{ authorized: false }, { blind: true }, { operator: '' }, { action: '' },
    { question: ' ' }, { versions: [] }, { versions: ['other'] }]) {
    await assert.rejects(operatorAnswer(calls, { ...question, ...patch }), /authorization/);
  }
  book.revoke(plan.job, 'question');
  await assert.rejects(operatorAnswer(calls, question), /authorization/);
  assert.equal(reader.attempts(plan.job).length, 0);
  assert.equal(reader.state(plan.job).rounds, 0);
});

test('T43 a question has a minimal context, independent debit, no solver feedback and no replay after resume', async t => {
  const { book, reader, binding, plan } = lab(t, questionScope());
  const answerText = 'operator-only answer';
  const requests: string[] = [];
  const calls = new Calls(book, binding, ({ context, request }) => {
    requests.push(request.purpose);
    if (request.purpose === 'question') {
      assert.deepEqual(context.messages, [message(JSON.stringify({ question: question.question, phase: question.status }))]);
      return answer(answerText);
    }
    assert.doesNotMatch(JSON.stringify(context), /operator-only answer|What phase/);
    return answer('done');
  });
  assert.equal(await operatorAnswer(calls, question), answerText);
  await assert.rejects(operatorAnswer(calls, question), /replay/);
  await assert.rejects(operatorAnswer(calls, { ...question, question: 'changed' }), /conflict/);
  await calls.call(packet('main'));
  await calls.stop('pausing');
  const resumed = book.resume(plan.job, binding.epoch, check);
  assert.equal(resumed.decision, 'resume');
  const next = new Calls(book, resumed.binding, () => assert.fail('question replay was sent'));
  await assert.rejects(operatorAnswer(next, question), /replay/);
  assert.deepEqual(requests, ['question', 'main']);
  const rows = reader.attempts(plan.job);
  assert.deepEqual(rows.map(r => [r.purpose, r.actual?.micros]), [['question', 5], ['main', 5]]);
  assert.equal(reader.state(plan.job).rounds, 1);
  assert.doesNotMatch(JSON.stringify([rows, reader.events(plan.job)]), /operator-only answer|What phase|operator-local/);
});

test('T43 a cancelled question is not delivered and a later charge reconciles once', async t => {
  const { book, reader, binding, plan } = lab(t, questionScope());
  const controller = new AbortController();
  const started = Promise.withResolvers<void>();
  const supplier = Promise.withResolvers<Invoice>();
  const calls = new Calls(book, binding, () => { started.resolve(); return supplier.promise; });
  const work = operatorAnswer(calls, { ...question, signal: controller.signal });
  await started.promise;
  controller.abort();
  await assert.rejects(work, /aborted/);
  supplier.resolve(answer('too late'));
  const row = reader.attempts(plan.job)[0]!;
  assert.equal(row.stage, 'pending_reconciliation');
  assert.equal(row.delivered, undefined);
  assert.equal(reader.balance(plan.job).micros.available, plan.limits.job.micros! - row.upper.micros);
  book.settle(plan.job, row.id, usage(9));
  book.settle(plan.job, row.id, usage(9));
  assert.equal(reader.balance(plan.job).micros.available, plan.limits.job.micros! - 9);
  assert.equal(reader.active(binding).ok, true);
  assert.equal(reader.state(plan.job).rounds, 0);
});

test('T43 stale question responses are discarded on revocation and branch change', async t => {
  for (const change of ['revoke', 'handoff']) {
    const { book, reader, binding, plan } = lab(t, questionScope());
    const calls = new Calls(book, binding, () => {
      if (change === 'revoke') book.revoke(plan.job, 'question', approvedQuestion);
      else {
        const result = book.cleanRoom(binding, 'handoff', 'solver', {
          ...check, workspace: 'replacement', handoff: 'verified', unsafe: false,
        });
        assert.equal(result.accepted, true);
      }
      return answer('discard');
    });
    await assert.rejects(operatorAnswer(calls, question));
    const rows = reader.attempts(plan.job);
    assert.equal(rows.length, 1);
    assert.equal(rows[0]!.delivered, undefined);
    assert.equal(rows[0]!.actual?.micros, 5);
    assert.equal(reader.state(plan.job).rooms, Number(change === 'handoff'));
  }
});

const source = { id: 'doc', version: 'r1', source: 'offline-notes', text: 'reference example' };
function references(sources: ReferenceSnapshot['sources'] = [{ ...source }], revision = 'snapshot') {
  return { sources, revision, hash: digest([revision, sources]) };
}

test('§9 the reference tool exists only on explicit opt-in and requires a matching approved snapshot', () => {
  for (const options of [{}, { references: false }]) {
    assert.ok(!toolsFor(resolveOptions(options)).includes('reference_lookup'));
    assert.equal(preview(options).plannedPermissions.references, false);
  }
  assert.ok(toolsFor(resolveOptions({ references: true })).includes('reference_lookup'));
  assert.equal(preview({ references: true }).plannedPermissions.workspaceNetwork, false);
  const original = references();
  const other = references([{ ...source, text: 'changed' }], 'new revision');
  assert.throws(() => new References(original, ''));
  assert.throws(() => new References(other, original.hash));
  assert.throws(() => new References({ ...original, sources: other.sources }, original.hash));
  const extra = { ...source, privateNote: 'not a reference field' };
  const malformed = references([extra]);
  assert.throws(() => new References(malformed, malformed.hash));
  const missing = references([{ ...source, source: '' }]);
  assert.throws(() => new References(missing, missing.hash));
});

test('§9 reference results are immutable snapshots with attribution and no verified facts', () => {
  const original = references();
  const ref = new References(original, original.hash);
  original.sources[0]!.text = 'caller changed the snapshot';
  const first = ref.lookup('example');
  assert.deepEqual(first, {
    revision: original.revision, hash: original.hash, external: true, status: 'unverified',
    results: [{ ...source, digest: digest(source) }],
  });
  first.results[0]!.text = 'caller changed the result';
  assert.equal(ref.lookup('example').results[0]?.text, source.text);
  assert.deepEqual(ref.lookup('caller').results, []);
  assert.deepEqual(ref.lookup(' ').results, []);
});

test('§9 strict reference snapshots reject duplicate identities, undeclared fields and untrusted getters', () => {
  const old = references();
  for (const invalid of [
    references([source, { ...source, text: 'different' }]), references([], 'empty'),
    { ...old, target: 'undeclared' }, references([source], '   '),
  ]) assert.throws(() => new References(invalid, invalid.hash));
  let reads = 0;
  const accessor = Object.defineProperty({ ...source }, 'text', { get: () => { ++reads; return source.text; } });
  assert.throws(() => new References({ ...old, sources: [accessor] }, old.hash));
  assert.equal(reads, 0);
});
