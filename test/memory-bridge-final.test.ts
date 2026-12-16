import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { test } from 'node:test';
import { toSnapshot } from '../src/evidence/capture.js';
import { MemoryAgent } from '../src/evidence/review.js';
import { MAX_FRAME_BYTES, memorySocket, readFrame, type MemoryOp } from '../src/memory-channel.js';
import { noteReviewer } from '../src/offline/evidence-scenario.js';
import { OFFLINE_REVIEW } from '../src/offline/memory-bridge.js';
import { mockReviewer } from '../src/offline/reviewer.js';
import { NOTE, settled } from './evidence-lab.js';
import { HOST, memoryLab, text } from './memory-lab.js';

type Lab = Awaited<ReturnType<typeof memoryLab>>;
const refusals = (l: Lab) =>
  l.audit().events.filter(e => e.name === 'channel_refused').map(e => (e.details as { cause: string }).cause);
const eventsNamed = (l: Lab, name: string) =>
  l.audit().events.filter(e => e.name === name).map(e => e.details as Record<string, unknown>);
const errCode = (result: Awaited<ReturnType<Lab['host']['invoke']>>) =>
  result.outcome.status === 'error' ? result.outcome.error.code : null;

async function sendFrame(root: string, op: MemoryOp, payload: unknown, origin = HOST) {
  const socket = connect({ path: memorySocket(root) });
  socket.on('error', () => {});
  try {
    socket.write(JSON.stringify({ op, origin, payload }) + '\n');
    return await readFrame(socket) as { ok: true; result: Record<string, unknown> } | { ok: false; error: { code: string; message: string } };
  } finally {
    socket.destroy();
  }
}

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

async function recordNote(l: Lab, quote: string) {
  l.host.add('c-note', 'ctf_material', { name: 'note.txt' }, NOTE);
  await l.host.within(HOST.runId, () => l.host.collect());
  const found = JSON.parse(text(await l.host.within(HOST.runId, () => l.host.invoke('ask_memory', { query: quote })))!);
  const { before: _b, after: _a, ...pointer } = found.slices[0];
  return pointer;
}

const claim = (pointer: unknown, verify = true, extra: Record<string, unknown> = {}) =>
  ({ kind: 'fact', topic: 'meeting-room', assertion: '最后确认的是 B 室', citations: [pointer], verify, ...extra });

test('T19 B1 idle timeout, peer disconnect, oversized drop, and close() with open sockets do not crash or leak invalid_frame', async t => {
  const l = await memoryLab(t, { idleMs: 30 });
  l.bind();

  // Idle connection times out and is destroyed by server without crashing or logging invalid_frame.
  const idleTimeout = connect({ path: memorySocket(l.root) });
  idleTimeout.on('error', () => {});
  await new Promise<void>(resolve => idleTimeout.once('close', resolve));
  await new Promise<void>(resolve => setTimeout(resolve, 20));
  assert.deepEqual(refusals(l), []);
  assert.equal(l.bridge.failed, false);

  // Peer connects and disconnects immediately without a frame -> no invalid_frame audited.
  const drop = connect({ path: memorySocket(l.root) });
  drop.on('error', () => {});
  await new Promise<void>(resolve => drop.once('connect', resolve));
  drop.destroy();
  await new Promise<void>(resolve => setTimeout(resolve, 30));
  assert.deepEqual(refusals(l), []);

  // Client writes a valid frame and immediately destroys the socket -> no crash or bridge failure.
  const fast = connect({ path: memorySocket(l.root) });
  fast.on('error', () => {});
  await new Promise<void>(resolve => fast.once('connect', resolve));
  fast.write(JSON.stringify({ op: 'material', origin: HOST, payload: { name: 'note.txt' } }) + '\n');
  fast.destroy();
  await new Promise<void>(resolve => setTimeout(resolve, 30));
  assert.equal(l.bridge.failed, false);

  // Client writes an oversized (> 1 MiB) frame and immediately destroys the socket -> no EPIPE crash.
  const oversizeDrop = connect({ path: memorySocket(l.root) });
  oversizeDrop.on('error', () => {});
  await new Promise<void>(resolve => oversizeDrop.once('connect', resolve));
  oversizeDrop.write('x'.repeat(MAX_FRAME_BYTES + 16) + '\n');
  oversizeDrop.destroy();
  await new Promise<void>(resolve => setTimeout(resolve, 30));
  assert.equal(l.bridge.failed, false);

  // Control: malformed JSON frame still returns invalid_frame and is audited.
  const beforeBad = refusals(l).length;
  const bad = await raw(l.root, '{not-json\n');
  assert.equal(bad.error?.code, 'invalid_frame');
  assert.equal(refusals(l).length, beforeBad + 1);
  assert.equal(refusals(l).at(-1), 'invalid_frame');

  // Keep a socket open when bridge.close() runs, then verify no invalid_frame is written after close.
  const openLab = await memoryLab(t, { idleMs: 5000 });
  openLab.bind();
  const openSock = connect({ path: memorySocket(openLab.root) });
  openSock.on('error', () => {});
  await new Promise<void>(resolve => openSock.once('connect', resolve));
  await new Promise<void>(resolve => setTimeout(resolve, 20));
  await openLab.bridge.close();
  assert.deepEqual(refusals(openLab), []);
  assert.equal(openLab.bridge.failed, false);
  openSock.destroy();
});

test('T26 B2 reviews are denied once clock reaches solveAt without tick; before solveAt they proceed normally', async t => {
  let now = 0;
  const reviewer = noteReviewer();
  const l = await memoryLab(t, { reviewer, now: () => now });
  l.bind();
  const pointer = await recordNote(l, '确认改用 B 室');
  const report0 = l.evaluation.report(l.trialId);
  assert.ok(!report0.blind && report0.limits);
  const solveAt = report0.limits.solveAt;

  // Control: just before solveAt, review succeeds and records usage.
  now = solveAt - 1;
  await l.host.within(HOST.runId, () => l.host.invoke('propose_note', claim(pointer, true, { assertion: '截止前确认的是 B 室' })));
  await l.bridge.settled();
  assert.equal(reviewer.calls, 1);
  const beforeReport = l.evaluation.report(l.trialId);
  assert.ok(!beforeReport.blind);
  assert.equal(beforeReport.usage.memoryReviews, 1);

  // At solveAt (without calling tick), propose_note(verify: true) makes zero reviewer calls and adds no usage row.
  now = solveAt;
  const latePropose = JSON.parse(text(await l.host.within(HOST.runId, () => l.host.invoke('propose_note',
    claim(pointer, true, { assertion: '截止后提议的是 B 室' }))))!);
  assert.deepEqual(latePropose.review, { state: 'skipped', reason: 'insufficient_quota' });
  await l.bridge.settled();
  assert.equal(reviewer.calls, 1);

  // Also ask_memory hitting an inferred entry after solveAt (still no tick) makes zero reviewer calls.
  now = solveAt + 1000;
  await l.host.within(HOST.runId, () => l.host.invoke('propose_note', claim(pointer, false, { assertion: '超时检索命中 B 室' })));
  const lateAsk = JSON.parse(text(await l.host.within(HOST.runId, () => l.host.invoke('ask_memory', { query: '超时检索命中 B 室' })))!);
  assert.equal(lateAsk.reviews.length, 1);
  assert.equal(lateAsk.reviews[0].state, 'skipped');
  await l.bridge.settled();
  assert.equal(reviewer.calls, 1);
  const afterReport = l.evaluation.report(l.trialId);
  assert.ok(!afterReport.blind);
  assert.equal(afterReport.usage.memoryReviews, 1);
  assert.equal(afterReport.phase, 'running', 'read-only check does not mutate trial phase');
});

test('T23 B3(a)(b) propose review returns real post-start state and sets written when opening a review', async t => {
  const gate = Promise.withResolvers<void>();
  const reviewer = mockReviewer({
    gate: () => gate.promise,
    rules: [{ when: () => true, verdict: 'supported', basis: 'synthetic' }],
  });
  const l = await memoryLab(t, { reviewer });
  l.bind();
  const pointer = await recordNote(l, '确认改用 B 室');

  const first = await l.host.invoke('propose_note', claim(pointer, false));
  assert.equal(first.effect, 'applied');
  const repeatNoVerify = await l.host.invoke('propose_note', claim(pointer, false));
  assert.equal(repeatNoVerify.effect, 'none');

  // Opening a review on an already existing entry counts as written -> effect: 'applied', real state: 'reviewing'.
  const opened = await l.host.invoke('propose_note', claim(pointer, true));
  assert.equal(opened.effect, 'applied');
  const openedBody = JSON.parse(text(opened)!);
  assert.deepEqual(openedBody.review, { state: 'reviewing', reason: null });

  gate.resolve();
  await l.bridge.settled();

  // Control: repeating after verification does not write again -> effect: 'none'.
  const after = await l.host.invoke('propose_note', claim(pointer, true));
  assert.equal(after.effect, 'none');
  assert.deepEqual(JSON.parse(text(after)!).review, { state: 'reviewed', reason: null });
});

test('T23 B3(c) bridge.settled awaits ask reviews and detects synchronous ask review failure', async t => {
  const gate = Promise.withResolvers<void>();
  let syncBoom = false;
  const reviewer = {
    id: 'memory-agent:sync-boom',
    simulated: true as const,
    review(pkg: Parameters<ReturnType<typeof noteReviewer>['review']>[0]) {
      if (syncBoom) throw new Error('sync reviewer boom');
      return gate.promise.then(() => ({
        verdict: 'supported' as const, citations: pkg.evidence.map(e => e.citation), basis: 'ok',
        usage: { input: 10, output: 2 }, simulated: true,
      }));
    },
  };
  const l = await memoryLab(t, { reviewer });
  l.bind();
  const pointer = await recordNote(l, '确认改用 B 室');

  // Control: bridge.settled awaits an async ask review and leaves bridge.failed false.
  const created = JSON.parse(text(await l.host.invoke('propose_note', claim(pointer, false, { assertion: '正常检索审校 B 室' })))!);
  await l.host.invoke('ask_memory', { query: '正常检索审校 B 室' });
  let settledDone = false;
  const waiting = l.bridge.settled().then(() => { settledDone = true; });
  await new Promise<void>(resolve => setTimeout(resolve, 15));
  assert.equal(settledDone, false);
  gate.resolve();
  await waiting;
  assert.equal(l.evidence.entry(l.bridge.reader, 'query', created.entryId)?.status, 'verified');
  assert.equal(l.bridge.failed, false);

  // Sync review throw + meter.settle throw inside agent.ask: store state becomes 'failed' synchronously
  // while the rejected promise is still in agent.#inflight, and bridge must mark failed = true.
  syncBoom = true;
  const origRecordUsage = l.evaluation.recordUsage.bind(l.evaluation);
  l.evaluation.recordUsage = () => { throw new Error('meter write failed'); };
  try {
    await l.host.invoke('propose_note', claim(pointer, false, { assertion: '同步失败审校 B 室' }));
    const res = JSON.parse(text(await l.host.invoke('ask_memory', { query: '同步失败审校 B 室' }))!);
    assert.equal(res.reviews[0].state, 'failed');
    await l.bridge.settled();
    assert.equal(l.bridge.failed, true);
  } finally {
    l.evaluation.recordUsage = origRecordUsage;
  }
});

test('T23 B3(d) nonconforming review conditions are returned and audited on propose and ask', async t => {
  const reviewer = noteReviewer();
  const l = await memoryLab(t, {
    reviewer,
    review: { ...OFFLINE_REVIEW, isolation: false, requireIndependentReview: true },
  });
  l.bind();
  const pointer = await recordNote(l, '确认改用 B 室');

  const prop = JSON.parse(text(await l.host.invoke('propose_note', claim(pointer, true)))!);
  assert.deepEqual(prop.review, { state: 'skipped', reason: 'isolation_unavailable', nonconforming: true });
  const asked = JSON.parse(text(await l.host.invoke('ask_memory', { query: '最后确认的是 B 室' }))!);
  assert.equal(asked.reviews.length, 1);
  assert.equal(asked.reviews[0].nonconforming, true);
  assert.equal(asked.reviews[0].reason, 'isolation_unavailable');
  assert.equal(reviewer.calls, 0);

  const ncEvents = eventsNamed(l, 'review_nonconforming');
  assert.equal(ncEvents.length, 2);
  assert.deepEqual(ncEvents.map(e => [e.op, e.reason]), [
    ['propose', 'isolation_unavailable'],
    ['ask', 'isolation_unavailable'],
  ]);
  assert.ok(!JSON.stringify(ncEvents).includes('最后确认的是 B 室'), 'audit event carries no payload');

  // Control: when requireIndependentReview is false/omitted, no nonconforming flag or event is produced.
  const ctrl = await memoryLab(t, { reviewer: noteReviewer(), review: { ...OFFLINE_REVIEW, isolation: false } });
  ctrl.bind();
  const p2 = await recordNote(ctrl, '确认改用 B 室');
  const r2 = JSON.parse(text(await ctrl.host.invoke('propose_note', claim(p2, true)))!);
  assert.equal('nonconforming' in r2.review, false);
  assert.equal(eventsNamed(ctrl, 'review_nonconforming').length, 0);
});

test('T23 B4 propose deduplicates narrowed citations, shared entries, conflict-verified entries, candidate_flag digests, and retracted entries', async t => {
  // Custom reviewer that narrows citations to only the last citation when 2 are supplied.
  let calls = 0;
  const narrowingReviewer = {
    id: 'memory-agent:narrow',
    simulated: true as const,
    async review(pkg: Parameters<ReturnType<typeof noteReviewer>['review']>[0]) {
      calls++;
      return {
        verdict: 'supported' as const,
        citations: [pkg.evidence.at(-1)!.citation],
        basis: 'narrowed to confirming line',
        usage: { input: 20, output: 5 },
        simulated: true,
      };
    },
  };
  const l = await memoryLab(t, { reviewer: narrowingReviewer });
  l.bind();
  const ptrA = await recordNote(l, '拟用 A 室');
  const foundB = JSON.parse(text(await l.host.invoke('ask_memory', { query: '确认改用 B 室' }))!);
  const { before: _b, after: _a, ...ptrB } = foundB.slices[0];

  // (a) Review narrows citations from [ptrA, ptrB] to [ptrB]; replay of original [ptrA, ptrB] deduplicates.
  const multiProposal = {
    kind: 'fact', topic: 'meeting-room', assertion: '综合两行确认 B 室', citations: [ptrA, ptrB], verify: true,
  };
  const created = JSON.parse(text(await l.host.invoke('propose_note', multiProposal))!);
  await l.bridge.settled();
  assert.equal(calls, 1);
  assert.equal(l.evidence.entry(l.bridge.reader, 'query', created.entryId)?.citations.length, 1);
  const replayNarrowed = await l.host.invoke('propose_note', multiProposal);
  assert.equal(replayNarrowed.effect, 'none');
  assert.deepEqual(JSON.parse(text(replayNarrowed)!), { entryId: created.entryId, review: { state: 'reviewed', reason: null } });
  assert.equal(calls, 1, 'narrowed citations must not create duplicate or re-review');

  // (b) Entry shared to shared_ground_truth still deduplicates on replay.
  l.evidence.share(l.trialId, created.entryId, 'operator:test');
  const replayShared = await l.host.invoke('propose_note', multiProposal);
  assert.equal(replayShared.effect, 'none');
  assert.deepEqual(JSON.parse(text(replayShared)!), { entryId: created.entryId, review: { state: 'reviewed', reason: null } });
  assert.equal(calls, 1, 'shared entry must not create duplicate or re-review');

  // (c) Entry verified via trigger:'conflict' returns reviewed status rather than review_unavailable.
  const conflictClaim = { kind: 'fact', topic: 'conflict-topic', assertion: '冲突后裁定为 B 室', citations: [ptrB] };
  const cEntry = JSON.parse(text(await l.host.invoke('propose_note', { ...conflictClaim, verify: false }))!);
  l.evidence.contest(l.trialId, cEntry.entryId, { by: 'operator:test', reason: 'check conflict' });
  const conflictAgent = new MemoryAgent(l.evidence, {
    config: OFFLINE_REVIEW,
    reviewer: narrowingReviewer,
    meter: { reserve: () => true, settle() {}, release() {} },
  });
  const opened = conflictAgent.request(l.trialId, cEntry.entryId, { requester: 'operator:test', trigger: 'conflict' });
  await conflictAgent.process(l.trialId, opened.request.id);
  const callsAfterConflict = calls;
  assert.equal(l.evidence.entry(l.bridge.reader, 'query', cEntry.entryId)?.status, 'verified');
  const replayConflict = await l.host.invoke('propose_note', { ...conflictClaim, verify: true });
  assert.equal(replayConflict.effect, 'none');
  assert.deepEqual(JSON.parse(text(replayConflict)!), { entryId: cEntry.entryId, review: { state: 'reviewed', reason: null } });
  assert.equal(calls, callsAfterConflict);

  // (d) candidate_flag compares submission.digest: different digest creates new entry, same digest deduplicates.
  const flag1 = await l.host.invoke('propose_note', {
    kind: 'candidate_flag', topic: 'flag', submission: { id: 'sub-1', digest: 'a'.repeat(64) },
  });
  const flag2 = await l.host.invoke('propose_note', {
    kind: 'candidate_flag', topic: 'flag', submission: { id: 'sub-1', digest: 'b'.repeat(64) },
  });
  const flag1Dup = await l.host.invoke('propose_note', {
    kind: 'candidate_flag', topic: 'flag', submission: { id: 'sub-1', digest: 'a'.repeat(64) },
  });
  assert.notEqual(JSON.parse(text(flag1)!).entryId, JSON.parse(text(flag2)!).entryId);
  assert.equal(flag2.effect, 'applied');
  assert.equal(JSON.parse(text(flag1Dup)!).entryId, JSON.parse(text(flag1)!).entryId);
  assert.equal(flag1Dup.effect, 'none');

  // (e) Contested and superseded entries match without creating duplicates or calling reviewer; return retracted: true.
  const contestedClaim = { kind: 'fact', topic: 'retract-c', assertion: '被撤回的 B 室断言', citations: [ptrB] };
  const cId = JSON.parse(text(await l.host.invoke('propose_note', { ...contestedClaim, verify: false }))!).entryId;
  l.evidence.contest(l.trialId, cId, { by: 'operator:test', reason: 'revoked' });
  const callsBefore = calls;
  const contestedReply = await sendFrame(l.root, 'propose', { ...contestedClaim, verify: true });
  assert.equal(contestedReply.ok, true);
  assert.deepEqual(contestedReply.result, { entryId: cId, status: 'contested', review: null, written: false, retracted: true });
  // Also via plugin propose_note(verify: true): no new entry, effect 'none', zero extra reviewer calls.
  const contestedTool = await l.host.invoke('propose_note', { ...contestedClaim, verify: true });
  assert.equal(contestedTool.effect, 'none');
  assert.deepEqual(JSON.parse(text(contestedTool)!), { entryId: cId, review: null });
  assert.equal(calls, callsBefore);

  const supersededClaim = { kind: 'fact', topic: 'retract-s', assertion: '被替代的 B 室断言', citations: [ptrB] };
  const sId = JSON.parse(text(await l.host.invoke('propose_note', { ...supersededClaim, verify: false }))!).entryId;
  l.evidence.supersede(l.trialId, sId, { by: 'operator:test', reason: 'old' });
  const supersededReply = await sendFrame(l.root, 'propose', { ...supersededClaim, verify: true });
  assert.equal(supersededReply.ok, true);
  assert.deepEqual(supersededReply.result, { entryId: sId, status: 'superseded', review: null, written: false, retracted: true });
  assert.equal(calls, callsBefore);

  // Control: proposing the same assertion with a DIFFERENT citation still creates a new entry.
  const newEvidence = await l.host.invoke('propose_note', { ...contestedClaim, citations: [ptrA], verify: false });
  assert.equal(newEvidence.effect, 'applied');
  assert.notEqual(JSON.parse(text(newEvidence)!).entryId, cId);

  // Prefix mapping for store's retracted_requires_new_evidence error does not set bridge.failed.
  const origPropose = l.evidence.propose.bind(l.evidence);
  l.evidence.propose = () => { throw new Error('retracted_requires_new_evidence: old basis'); };
  try {
    const mapped = await sendFrame(l.root, 'propose', {
      kind: 'fact', topic: 'mapped', assertion: '新主题触发撤回错误', citations: [ptrB],
    });
    assert.equal(mapped.ok, false);
    assert.equal(mapped.error.code, 'retracted_requires_new_evidence');
    assert.equal(l.bridge.failed, false);
  } finally {
    l.evidence.propose = origPropose;
  }
});

test('B5 oversized material returns material_too_large and oversized ask trims whole entries with omitted count', async t => {
  const huge = 'A'.repeat(MAX_FRAME_BYTES);
  const l = await memoryLab(t, { materials: [{ name: 'note.txt', text: NOTE }, { name: 'huge.bin', text: huge }] });
  l.bind();

  // Oversized material -> structured refusal, bridge.failed stays false.
  assert.equal(errCode(await l.host.invoke('ctf_material', { name: 'huge.bin' })), 'material_too_large');
  assert.equal(l.bridge.failed, false);
  // Control: normal material still succeeds.
  assert.equal(text(await l.host.invoke('ctf_material', { name: 'note.txt' })), NOTE);

  // Oversized ask_memory: control-char heavy quote (1990 bytes in trace, ~12 KiB in JSON) x 16 citations x 7 entries > 1 MiB.
  const marker = 'BIG_ASK_MARKER';
  const paddedQuote = '\x01'.repeat(1980) + marker;
  l.host.add('c-big', 'ctf_material', { name: 'big.txt' }, paddedQuote);
  await l.host.within(HOST.runId, () => l.host.collect());
  const seed = JSON.parse(text(await l.host.within(HOST.runId, () => l.host.invoke('ask_memory', { query: marker })))!);
  const trace = seed.slices[0];
  const fullCitation = {
    traceId: trace.traceId, version: trace.version, field: 'result',
    start: 0, end: Buffer.byteLength(paddedQuote), quote: paddedQuote,
  };
  const sixteen = Array.from({ length: 16 }, () => ({ ...fullCitation }));
  for (let i = 0; i < 7; i++) {
    l.evidence.propose(l.bridge.reader, {
      kind: 'note', topic: `${marker}-${i}`, assertion: `${marker} 条目 ${i}`, citations: sixteen,
    });
  }
  const bigAsk = JSON.parse(text(await l.host.invoke('ask_memory', { query: marker }))!);
  assert.equal(l.bridge.failed, false);
  assert.ok(bigAsk.omitted > 0, 'oversized ask must omit whole items to stay within 1 MiB');
  assert.ok(bigAsk.entries.length > 0 && bigAsk.entries.length < 7);
  assert.equal(bigAsk.entries.length + bigAsk.omitted, 7);
  assert.ok(bigAsk.entries.every((e: { citations: unknown[] }) => e.citations.length === 16),
    'kept entries retain full citations without partial truncation');

  // Control: ordinary ask returns omitted: 0.
  l.host.add('c-note', 'ctf_material', { name: 'note.txt' }, NOTE);
  await l.host.within(HOST.runId, () => l.host.collect());
  const smallAsk = JSON.parse(text(await l.host.within(HOST.runId, () => l.host.invoke('ask_memory', { query: '确认改用 B 室' })))!);
  assert.equal(smallAsk.omitted, 0);
  assert.equal(smallAsk.slices.length, 1);
});

test('T17 B6 ingest validates per-field RETENTION before calling putSnapshot', async t => {
  const l = await memoryLab(t);
  l.bind();

  // Build a forged ctf_submit snapshot where arguments is stored (violates RETENTION.ctf_submit = ['result']).
  const submitRec = settled('c-sub-bad', 'ctf_submit', { candidate: 'secret' }, 'submitted', HOST);
  const forged = toSnapshot(submitRec, ['arguments', 'result']);
  // Overwrite arguments to stored (toSnapshot skips ctf_submit args, so take a stored field from ctf_material).
  const matRec = settled('c-mat-src', 'ctf_material', { name: 'note.txt' }, NOTE, HOST);
  const matSnap = toSnapshot(matRec, ['arguments', 'result']);
  const badSubmitSnap = { ...forged, fields: { arguments: matSnap.fields.arguments, result: forged.fields.result } };

  let putCalls = 0;
  const origPut = l.evidence.putSnapshot.bind(l.evidence);
  l.evidence.putSnapshot = (...args) => { putCalls++; return origPut(...args); };
  try {
    const res = await sendFrame(l.root, 'ingest', { records: [{ status: 'settled', snapshot: badSubmitSnap }] });
    assert.equal(res.ok, true);
    assert.deepEqual(res.result, { stored: 0, duplicate: 0, rejected: 1 });
    assert.equal(putCalls, 0, 'bridge must reject non-retained stored field before putSnapshot');
    assert.deepEqual(refusals(l), ['record_rejected']);

    // Control: valid ctf_submit (arguments missing, result stored) and valid ctf_material are stored.
    const goodSubmit = toSnapshot(settled('c-sub-ok', 'ctf_submit', { candidate: 'B 室' }, 'submitted', HOST), ['result']);
    const ok = await sendFrame(l.root, 'ingest', {
      records: [{ status: 'settled', snapshot: goodSubmit }, { status: 'settled', snapshot: matSnap }],
    });
    assert.equal(ok.ok, true);
    assert.deepEqual(ok.result, { stored: 2, duplicate: 0, rejected: 0 });
    assert.equal(putCalls, 2);
  } finally {
    l.evidence.putSnapshot = origPut;
  }

  // Non-submit tool where RETENTION omits 'result': traces.ts alone would accept stored result, so the bridge must reject it.
  const restricted = await memoryLab(t, { retention: { custom_probe: ['arguments'] } });
  restricted.bind();
  const badCustom = toSnapshot(settled('c-custom-bad', 'custom_probe', { q: 'a' }, 'secret-output', HOST), ['arguments', 'result']);
  const badRes = await sendFrame(restricted.root, 'ingest', { records: [{ status: 'settled', snapshot: badCustom }] });
  assert.equal(badRes.ok, true);
  assert.deepEqual(badRes.result, { stored: 0, duplicate: 0, rejected: 1 });
  assert.deepEqual(refusals(restricted), ['record_rejected']);
  // Control: same tool with result missing passes per-field retention.
  const okCustom = toSnapshot(settled('c-custom-ok', 'custom_probe', { q: 'a' }, 'secret-output', HOST), ['arguments']);
  const okRes = await sendFrame(restricted.root, 'ingest', { records: [{ status: 'settled', snapshot: okCustom }] });
  assert.equal(okRes.ok, true);
  assert.deepEqual(okRes.result, { stored: 1, duplicate: 0, rejected: 0 });
});

test('T17 B7 five ops accept optional capture status, audit capture_unavailable without payload, echo on ask, and reject invalid values', async t => {
  const l = await memoryLab(t);
  l.bind();
  const pointer = await recordNote(l, '确认改用 B 室');

  // All 5 ops accept valid capture values and record capture_unavailable events without payload.
  const askRes = await sendFrame(l.root, 'ask', { query: '确认改用 B 室', capture: 'unavailable' });
  assert.equal(askRes.ok, true);
  assert.equal(askRes.result.capture, 'unavailable');

  const briefRes = await sendFrame(l.root, 'brief', { capture: 'refused' });
  assert.equal(briefRes.ok, true);

  const traceRes = await sendFrame(l.root, 'read_trace', {
    traceId: pointer.traceId, version: pointer.version, field: 'result', capture: 'unbound',
  });
  assert.equal(traceRes.ok, true);

  const propRes = await sendFrame(l.root, 'propose', { ...claim(pointer, false), capture: 'unavailable' });
  assert.equal(propRes.ok, true);

  const matRes = await sendFrame(l.root, 'material', { name: 'note.txt', capture: 'refused' });
  assert.equal(matRes.ok, true);

  const events = eventsNamed(l, 'capture_unavailable');
  assert.deepEqual(events.map(e => [e.op, e.capture]), [
    ['ask', 'unavailable'],
    ['brief', 'refused'],
    ['read_trace', 'unbound'],
    ['propose', 'unavailable'],
    ['material', 'refused'],
  ]);
  assert.ok(!JSON.stringify(events).includes('确认改用 B 室') && !JSON.stringify(events).includes('note.txt'),
    'capture_unavailable audit events must not include payloads');

  // Invalid capture values are rejected without adding capture_unavailable events.
  for (const bad of ['ingested', 'unknown', '', null, 42]) {
    const r = await sendFrame(l.root, 'ask', { query: 'B 室', capture: bad });
    assert.equal(r.ok, false);
    assert.equal(r.error.code, 'invalid_input');
  }
  // Other unknown fields are still rejected even when capture is valid.
  const extra = await sendFrame(l.root, 'ask', { query: 'B 室', capture: 'unavailable', reader: 'auditor' });
  assert.equal(extra.ok, false);
  assert.equal(extra.error.code, 'invalid_input');
  // Non-participating ops (ingest, brief_submitted) reject capture.
  const onIngest = await sendFrame(l.root, 'ingest', { records: [], capture: 'unavailable' });
  assert.equal(onIngest.ok, false);
  assert.equal(onIngest.error.code, 'invalid_input');
  const onSubmitted = await sendFrame(l.root, 'brief_submitted', { briefId: 'x', capture: 'unavailable' });
  assert.equal(onSubmitted.ok, false);
  assert.equal(onSubmitted.error.code, 'invalid_input');
  assert.equal(eventsNamed(l, 'capture_unavailable').length, 5);

  // Control: requests without capture leave behavior unchanged and ask reply omits capture key.
  const plainAsk = await sendFrame(l.root, 'ask', { query: '确认改用 B 室' });
  assert.equal(plainAsk.ok, true);
  assert.equal('capture' in plainAsk.result, false);
  assert.equal(eventsNamed(l, 'capture_unavailable').length, 5);
});
