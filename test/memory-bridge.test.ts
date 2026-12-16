import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { test } from 'node:test';
import { MAX_FRAME_BYTES, memorySocket, readFrame } from '../src/memory-channel.js';
import { noteReviewer } from '../src/offline/evidence-scenario.js';
import { OFFLINE_REVIEW } from '../src/offline/memory-bridge.js';
import { mockReviewer } from '../src/offline/reviewer.js';
import { NOTE } from './evidence-lab.js';
import { HOST, memoryLab, text } from './memory-lab.js';

type Lab = Awaited<ReturnType<typeof memoryLab>>;
const refusals = (l: Lab) => l.audit().events.filter(e => e.name === 'channel_refused').map(e => (e.details as { cause: string }).cause);
const failure = (result: Awaited<ReturnType<Lab['host']['invoke']>>) =>
  result.outcome.status === 'error' ? [result.outcome.error.code, result.outcome.error.message] : null;

async function raw(root: string, line: string) {
  const socket = connect({ path: memorySocket(root) });
  socket.on('error', () => {});
  try {
    socket.write(line);
    return await readFrame(socket) as { ok: boolean; error?: { code: string } };
  } finally {
    socket.destroy();
  }
}

// Record the synthetic note as a settled Host call and return a pointer to one of its lines.
async function recordNote(l: Lab, quote: string) {
  l.host.add('c-note', 'ctf_material', { name: 'note.txt' }, NOTE);
  await l.host.within(HOST.runId, () => l.host.collect());
  const found = JSON.parse(text(await l.host.within(HOST.runId, () => l.host.invoke('ask_memory', { query: quote })))!);
  const { before: _b, after: _a, ...pointer } = found.slices[0];
  return pointer;
}

const claim = (pointer: unknown, verify = true) =>
  ({ kind: 'fact', topic: 'meeting-room', assertion: '最后确认的是 B 室', citations: [pointer], verify });

test('requests before the Host binding are refused and audited; the brief stays empty without error', async t => {
  const l = await memoryLab(t);
  l.host.add('c-note', 'ctf_material', { name: 'note.txt' }, NOTE);
  const early = await l.host.within(HOST.runId, () => l.host.collect());
  assert.deepEqual(early.background, []);
  assert.deepEqual(failure(await l.host.invoke('ctf_material', { name: 'note.txt' })), ['unbound', 'unbound']);
  assert.ok(refusals(l).every(cause => cause === 'unbound') && refusals(l).length >= 2);
  l.bind();
  // The unbound capture was not marked as sent, so the first bound callback archives it.
  await l.host.within(HOST.runId, () => l.host.collect());
  assert.equal(l.evidence.search(l.bridge.reader, '确认改用 B 室').slices.length, 1);
});

test('T04 T13 tool arguments cannot name a reader, trial or branch; other Runs are refused; only public material is served', async t => {
  const l = await memoryLab(t);
  l.bind();
  assert.equal(text(await l.host.invoke('ctf_material', { name: 'note.txt' })), NOTE);
  assert.deepEqual(failure(await l.host.invoke('ctf_material', { name: 'report.txt' })), ['material_not_found', '文件不存在']);
  for (const [tool, input] of [
    ['ask_memory', { query: 'B 室', reader: 'auditor' }],
    ['read_trace', { traceId: 't', version: 1, field: 'result', branchId: 'other' }],
    ['propose_note', { kind: 'fact', topic: 't', assertion: 'a', trialId: 'other-trial' }],
    ['ctf_material', { name: 'note.txt', endpoint: '/tmp/x.sock' }],
  ] as const) {
    assert.equal(failure(await l.host.invoke(tool, input))?.[0], 'invalid_input', tool);
  }
  const before = refusals(l).length;
  for (const override of [{ runId: 'run-2' }, { sessionId: 'session-2' }, { agentSessionId: 'agent-2' }]) {
    assert.equal(failure(await l.host.invoke('ask_memory', { query: 'B 室' }, override))?.[0], 'binding_mismatch');
  }
  assert.deepEqual(refusals(l).slice(before), ['binding_mismatch', 'binding_mismatch', 'binding_mismatch']);
  const envelope = { op: 'ask', origin: HOST, payload: { query: 'B 室' } };
  assert.equal((await raw(l.root, JSON.stringify({ ...envelope, reader: 'auditor' }) + '\n')).error?.code, 'invalid_envelope');
  assert.equal((await raw(l.root, JSON.stringify({ ...envelope, op: 'grant' }) + '\n')).error?.code, 'unknown_op');
  assert.equal((await raw(l.root, 'x'.repeat(MAX_FRAME_BYTES + 16) + '\n')).error?.code, 'invalid_frame');
  assert.ok(refusals(l).includes('invalid_frame') && refusals(l).includes('invalid_envelope'));
  assert.equal(l.bridge.failed, false);
});

test('T03 T23 observations, one review per verify request, merged repeats and review usage in the evaluation ledger', async t => {
  const reviewer = noteReviewer();
  const l = await memoryLab(t, { reviewer });
  l.bind();
  const pointer = await recordNote(l, '确认改用 B 室');
  assert.equal(reviewer.calls, 0, 'recording an observation starts no review');
  const plain = JSON.parse(text(await l.host.invoke('propose_note', claim(pointer, false)))!);
  assert.equal(plain.review, null);
  assert.equal(reviewer.calls, 0, 'a note without verify is not reviewed');
  const firstCall = await l.host.invoke('propose_note', claim(pointer));
  assert.equal(firstCall.effect, 'applied', 'opening a review counts as a write');
  const first = JSON.parse(text(firstCall)!);
  assert.equal(first.entryId, plain.entryId, 'identical proposals merge');
  assert.deepEqual(first.review, { state: 'reviewing', reason: null });
  await l.bridge.settled();
  const again = await l.host.invoke('propose_note', claim(pointer));
  assert.equal(again.effect, 'none');
  assert.deepEqual(JSON.parse(text(again)!), { entryId: first.entryId, review: { state: 'reviewed', reason: null } });
  await l.bridge.settled();
  assert.equal(reviewer.calls, 1);
  const entries = l.evidence.entries(l.bridge.reader, 'query');
  assert.equal(entries.find(e => e.id === first.entryId)?.status, 'verified');
  assert.equal(entries.find(e => e.id === first.entryId)?.verification?.method, 'simulated_review');
  assert.equal(entries.filter(e => e.author === 'program' && e.status === 'observed').length, 1);
  const report = l.evaluation.report(l.trialId);
  assert.ok(!report.blind);
  assert.deepEqual([report.usage.requests, report.usage.memoryReviews, report.usage.pending, report.usage.reviewCostShare],
    [1, 1, 0, 'not_applicable']);
});

test('T23 unknown review usage stays pending; disabled or unsupported conditions make zero reviewer calls', async t => {
  const unknown = mockReviewer({ usage: null, rules: [{ when: () => true, verdict: 'supported', basis: 'synthetic' }] });
  const l = await memoryLab(t, { reviewer: unknown });
  l.bind();
  JSON.parse(text(await l.host.invoke('propose_note', claim(await recordNote(l, '确认改用 B 室'))))!);
  await l.bridge.settled();
  const report = l.evaluation.report(l.trialId);
  assert.ok(!report.blind);
  assert.deepEqual([report.usage.memoryReviews, report.usage.pending], [1, 1]);

  for (const [review, reason] of [
    [{ ...OFFLINE_REVIEW, memoryAgent: false }, 'memory_agent_disabled'],
    [{ ...OFFLINE_REVIEW, isolation: false }, 'isolation_unavailable'],
    [{ ...OFFLINE_REVIEW, authorized: { review: true, dataUse: false } }, 'data_use_not_authorized'],
  ] as const) {
    const reviewer = noteReviewer();
    const off = await memoryLab(t, { review, reviewer });
    off.bind();
    const pointer = await recordNote(off, '确认改用 B 室');
    for (let i = 0; i < 2; i++) {
      const result = JSON.parse(text(await off.host.invoke('propose_note', claim(pointer)))!);
      assert.deepEqual(result.review, { state: 'skipped', reason });
    }
    await off.bridge.settled();
    assert.equal(reviewer.calls, 0, reason);
    assert.ok(off.evidence.entries(off.bridge.reader, 'query').some(e => e.author.startsWith('worker:') && e.status === 'inferred'));
    const offReport = off.evaluation.report(off.trialId);
    assert.ok(!offReport.blind);
    assert.equal(offReport.usage.memoryReviews, 0);
  }
});
