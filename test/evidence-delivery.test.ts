import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { toSnapshot } from '../src/evidence/capture.js';
import type { Reader } from '../src/evidence/ledger.js';
import { MemoryAgent, type ReviewPackage, type Reviewer } from '../src/evidence/review.js';
import { EvidenceStore } from '../src/evidence/store.js';
import { sha256, type FieldName } from '../src/evidence/traces.js';
import { memorySocket, readFrame } from '../src/memory-channel.js';
import { inspectEvidence } from '../src/offline/inspect.js';
import { mockReviewer } from '../src/offline/reviewer.js';
import { AUDITOR } from '../src/offline/run.js';
import { fullConfig, lab, meter, NOTE, settled, TRIAL } from './evidence-lab.js';
import { fakeHost, HOST, memoryLab, text } from './memory-lab.js';

type BridgeLab = Awaited<ReturnType<typeof memoryLab>>;

const supportsAll = [{ when: () => true, verdict: 'supported' as const, basis: 'synthetic rule' }];
const producerHost = { runId: 'run-prod', agentSessionId: 'session-prod' };
const peerHost = { runId: 'run-2', agentSessionId: 'session-2' };
const cleanHost = { runId: 'run-c', agentSessionId: 'session-c' };

// Sibling branch of the same worker that produces traces so the bridge branch can test
// delivery-only isolation (trimming, denied/missing/restricted reads) without being the producer.
function addProducer(l: BridgeLab) {
  const branchId = 'b-prod';
  l.evidence.registerBranch({ trialId: l.trialId, workerId: l.bridge.reader.workerId!, branchId, workspace: 'offline-g1' });
  l.evidence.bindRun({ trialId: l.trialId, branchId, ...producerHost });
  const record = (callId: string, tool: string, args: unknown, body: string, allowed: FieldName[] = ['arguments', 'result']) =>
    l.evidence.putSnapshot({ trialId: l.trialId, branchId }, toSnapshot(settled(callId, tool, args, body, producerHost), allowed)).traceId;
  return { branchId, record };
}

const auditorOf = (store: EvidenceStore, trialId: string): Reader =>
  ({ trialId, id: 'auditor', grantId: store.grantAccess(trialId, { readerId: 'auditor', audit: true }) });

function scanEvTables(filename: string, needle: string) {
  const db = new DatabaseSync(filename, { readOnly: true });
  const needleBytes = Buffer.from(needle, 'utf8');
  try {
    const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'ev_%' ORDER BY name")
      .all().map(r => String(r.name));
    const hits: { table: string; rowid: number; column: string }[] = [];
    for (const table of tables) {
      for (const row of db.prepare(`SELECT rowid, * FROM "${table}"`).all()) {
        for (const [column, value] of Object.entries(row)) {
          if (column === 'rowid') continue;
          const matched = typeof value === 'string'
            ? value.includes(needle)
            : value instanceof Uint8Array
              ? Buffer.from(value.buffer, value.byteOffset, value.byteLength).includes(needleBytes)
              : false;
          if (matched) hits.push({ table, rowid: Number(row.rowid), column });
        }
      }
    }
    return hits;
  } finally {
    db.close();
  }
}

async function ingestCall(l: BridgeLab, callId: string, name: string, body: string) {
  l.host.add(callId, 'ctf_material', { name }, body);
  await l.host.within(HOST.runId, () => l.host.collect());
  const trace = l.evidence.search(l.bridge.reader, name).slices.find(s => s.citation.field === 'arguments')?.citation;
  assert.ok(trace, 'expected trace for ' + name);
  return trace.traceId;
}

test('T05 T34 ask_memory trimming only registers returned entries: omitted trace does not isolate, returned trace does', async t => {
  const reviewer = mockReviewer({ rules: supportsAll });
  // Disable MemoryAgent on the bridge so ask_memory makes zero model calls when hitting inferred entries.
  const quiet = await memoryLab(t, { review: { ...fullConfig, memoryAgent: false }, reviewer });
  quiet.bind();

  // Two distinct traces on a sibling producer branch whose text does NOT contain the query token,
  // so ask_memory hits entries only (zero slices) and bridge.branchId is tested purely as a reader.
  const prod = addProducer(quiet);
  const paddedA = '\x01'.repeat(1980) + 'TRACE_ALPHA';
  const paddedB = '\x01'.repeat(1980) + 'TRACE_BRAVO';
  const qTraceKept = prod.record('c-alpha', 'ctf_material', { name: 'alpha.txt' }, paddedA);
  const qTraceOmitted = prod.record('c-bravo', 'ctf_material', { name: 'bravo.txt' }, paddedB);
  const qCiteA = { traceId: qTraceKept, version: 1, field: 'result' as const, start: 0, end: Buffer.byteLength(paddedA), quote: paddedA };
  const qCiteB = { traceId: qTraceOmitted, version: 1, field: 'result' as const, start: 0, end: Buffer.byteLength(paddedB), quote: paddedB };
  const sixteen = (c: typeof qCiteA) => Array.from({ length: 16 }, () => ({ ...c }));

  // Create 6 verified facts on qTraceKept and 2 inferred notes on qTraceOmitted (8 total = search limit).
  // 6 verified entries alone exceed 1 MiB, so fitAsk drops both inferred entries (all of qTraceOmitted) first.
  const marker = 'TRIM_ENTRY_KEY';
  const qKept: string[] = [];
  for (let i = 0; i < 6; i++) {
    const e = quiet.evidence.propose(quiet.bridge.reader, {
      kind: 'fact', topic: `${marker}-kept-${i}`, assertion: `${marker} 已核验 ${i}`, citations: sixteen(qCiteA),
    });
    const agent = new MemoryAgent(quiet.evidence, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });
    await agent.process(quiet.trialId, agent.request(quiet.trialId, e.id, { requester: `worker:${quiet.bridge.reader.workerId}` }).request.id);
    qKept.push(e.id);
  }
  const qOmitted: string[] = [];
  for (let i = 0; i < 2; i++) {
    const e = quiet.evidence.propose(quiet.bridge.reader, {
      kind: 'note', topic: `${marker}-drop-${i}`, assertion: `${marker} 被省略 ${i}`, citations: sixteen(qCiteB),
    });
    qOmitted.push(e.id);
  }

  const reply = JSON.parse(text(await quiet.host.invoke('ask_memory', { query: marker }))!) as {
    entries: { id: string; rev: number }[]; slices: unknown[]; omitted: number;
  };
  assert.equal(quiet.bridge.failed, false);
  assert.equal(reply.slices.length, 0);
  assert.ok(reply.omitted >= 2, 'both inferred entries must be trimmed to fit 1 MiB');
  const returnedIds = new Set(reply.entries.map(e => e.id));
  assert.ok(qKept.some(id => returnedIds.has(id)), 'at least one traceKept entry is returned');
  assert.ok(qOmitted.every(id => !returnedIds.has(id)), 'every traceOmitted entry was trimmed');

  // Tainting the trace cited ONLY by omitted entries isolates its producer, NOT the reading branch.
  quiet.evidence.taintTrace(quiet.trialId, qTraceOmitted, 'omitted trace tainted');
  assert.equal(quiet.evidence.isolationPending(quiet.trialId, quiet.bridge.branchId), false);
  assert.equal(quiet.evidence.isolationPending(quiet.trialId, prod.branchId), true);
  assert.deepEqual(quiet.evidence.notices(quiet.bridge.reader), []);
  assert.equal(reviewer.calls, 0);

  // Tainting the trace cited by returned entries MUST isolate the reading branch, with zero model calls.
  quiet.evidence.taintTrace(quiet.trialId, qTraceKept, 'returned trace tainted');
  assert.equal(quiet.evidence.isolationPending(quiet.trialId, quiet.bridge.branchId), true);
  assert.equal(reviewer.calls, 0);
  assert.equal(
    quiet.evidence.isolation(quiet.trialId).filter(r => r.branchId === quiet.bridge.branchId && r.confirmedAt === null).length,
    returnedIds.size,
  );
  assert.equal(quiet.evidence.confirmIsolation(quiet.trialId, quiet.bridge.branchId, 'operator:test'), returnedIds.size);
  assert.equal(quiet.evidence.isolationPending(quiet.trialId, quiet.bridge.branchId), false);

  // Withdrawing the trace cited ONLY by omitted entries still does not isolate the reader; withdrawing the returned trace does.
  quiet.evidence.withdrawTrace(quiet.trialId, qTraceOmitted, 'omitted trace withdrawn');
  assert.equal(quiet.evidence.isolationPending(quiet.trialId, quiet.bridge.branchId), false);
  quiet.evidence.withdrawTrace(quiet.trialId, qTraceKept, 'returned trace withdrawn');
  assert.equal(quiet.evidence.isolationPending(quiet.trialId, quiet.bridge.branchId), true);
  assert.equal(quiet.evidence.confirmIsolation(quiet.trialId, quiet.bridge.branchId, 'operator:test'), returnedIds.size);
  assert.equal(quiet.evidence.isolationPending(quiet.trialId, quiet.bridge.branchId), false);
  assert.equal(reviewer.calls, 0);
});

test('T05 T34 raw slices returned by ask_memory (with no entries) isolate on taint and withdraw; trimmed slices do not', async t => {
  // 4 large whitespace-collapsed traces (~360 KiB JSON each -> 2 kept, 2 trimmed).
  const reviewer = mockReviewer({ rules: supportsAll });
  const l = await memoryLab(t, { reviewer });
  l.bind();
  const prod = addProducer(l);
  const payload = 'SLICE_HEAD' + '\x0b'.repeat(60_000) + 'SLICE_TAIL';
  const t1 = prod.record('c-s1', 'ctf_material', { name: 's1.txt' }, payload);
  const t2 = prod.record('c-s2', 'ctf_material', { name: 's2.txt' }, payload);
  const t3 = prod.record('c-s3', 'ctf_material', { name: 's3.txt' }, payload);
  const t4 = prod.record('c-s4', 'ctf_material', { name: 's4.txt' }, payload);

  const reply = JSON.parse(text(await l.host.invoke('ask_memory', { query: 'SLICE_HEAD SLICE_TAIL' }))!) as {
    entries: unknown[]; slices: { traceId: string; version: number; field: string }[]; omitted: number;
  };
  assert.equal(l.bridge.failed, false);
  assert.equal(reply.entries.length, 0);
  assert.equal(reply.slices.length, 2);
  assert.equal(reply.omitted, 2);
  const keptTraces = new Set(reply.slices.map(s => s.traceId));
  const [omittedTaint, omittedWithdraw] = [t1, t2, t3, t4].filter(id => !keptTraces.has(id));
  assert.ok(omittedTaint && omittedWithdraw);

  // Omitted slices isolate their producer branch, NOT the reading branch that never received them.
  l.evidence.taintTrace(l.trialId, omittedTaint, 'omitted slice tainted');
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), false);
  assert.equal(l.evidence.isolationPending(l.trialId, prod.branchId), true);
  l.evidence.withdrawTrace(l.trialId, omittedWithdraw, 'omitted slice withdrawn');
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), false);
  l.evidence.withdrawTrace(l.trialId, omittedTaint, 'omitted tainted slice also withdrawn');
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), false);
  assert.deepEqual(l.evidence.isolation(l.trialId).filter(r => r.branchId === l.bridge.branchId), []);

  // Returned slice's trace triggers isolation on withdraw (and has zero entries in the ledger).
  const [keptA, keptB] = [...keptTraces];
  l.evidence.withdrawTrace(l.trialId, keptA!, 'kept slice withdrawn');
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), true);
  assert.equal(reviewer.calls, 0);
  assert.equal(l.evidence.confirmIsolation(l.trialId, l.bridge.branchId, 'operator:test'), 1);
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), false);

  // Returned slice's trace triggers isolation on taint too.
  l.evidence.taintTrace(l.trialId, keptB!, 'kept slice tainted');
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), true);
  assert.equal(l.evidence.confirmIsolation(l.trialId, l.bridge.branchId, 'operator:test'), 1);
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), false);
  assert.equal(reviewer.calls, 0);
});

test('T05 T34 read_trace ok isolates on taint and withdraw; denied, missing, restricted and audit reads do not', async t => {
  let now = 0;
  const reviewer = mockReviewer({ rules: supportsAll });
  const l = await memoryLab(t, { reviewer, now: () => now });
  l.bind();

  const prod = addProducer(l);
  const traceOkTaint = prod.record('c-ok1', 'ctf_material', { name: 'ok1.txt' }, '可读内容甲');
  const traceOkWithdraw = prod.record('c-ok2', 'ctf_material', { name: 'ok2.txt' }, '可读内容乙');
  const traceDenied = prod.record('c-denied', 'ctf_material', { name: 'denied.txt' }, '越界范围');
  // Put an expiring trace directly to test restricted read.
  const traceExpiring = prod.record('c-exp', 'ctf_material', { name: 'exp.txt' }, '即将到期');
  const db = new DatabaseSync(l.root.replace(/\/work$/, '/evidence.sqlite'));
  db.prepare('UPDATE ev_traces SET retain_until=? WHERE id=?').run(100, traceExpiring);
  db.close();

  // Denied read (bad byte range) -> error, not registered.
  const badRange = await l.host.invoke('read_trace', { traceId: traceDenied, version: 1, field: 'result', start: 0, end: 9999 });
  assert.equal(badRange.outcome.status, 'error');
  assert.equal(badRange.outcome.error.code, 'trace_denied');

  // Restricted read (retention expired) -> error, not registered.
  now = 100;
  const restricted = await l.host.invoke('read_trace', { traceId: traceExpiring, version: 1, field: 'result' });
  assert.equal(restricted.outcome.status, 'error');
  assert.equal(restricted.outcome.error.code, 'trace_restricted');

  // Missing field read (ctf_submit arguments) -> error, not registered.
  const subTraceId = prod.record('c-sub', 'ctf_submit', { candidate: 'secret' }, 'submitted', ['result']);
  const missing = await l.host.invoke('read_trace', { traceId: subTraceId, version: 1, field: 'arguments' });
  assert.equal(missing.outcome.status, 'error');
  assert.equal(missing.outcome.error.code, 'trace_missing');

  // Audit read of denied trace -> never registered.
  const auditor = auditorOf(l.evidence, l.trialId);
  assert.equal(l.evidence.readTrace(auditor, 'audit', { traceId: traceDenied, version: 1, field: 'result' }).status, 'ok');

  // None of those failed/audit reads isolate the reading branch (only the producing branch isolates).
  l.evidence.taintTrace(l.trialId, traceDenied, 'taint denied');
  l.evidence.withdrawTrace(l.trialId, traceExpiring, 'withdraw expired');
  l.evidence.taintTrace(l.trialId, subTraceId, 'taint submit');
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), false);
  assert.equal(l.evidence.isolationPending(l.trialId, prod.branchId), true);

  // Successful read_trace -> taint triggers isolation.
  const ok1 = await l.host.invoke('read_trace', { traceId: traceOkTaint, version: 1, field: 'result' });
  assert.equal(ok1.outcome.status, 'success');
  l.evidence.taintTrace(l.trialId, traceOkTaint, 'taint read_trace');
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), true);
  assert.equal(l.evidence.confirmIsolation(l.trialId, l.bridge.branchId, 'operator:test'), 1);
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), false);

  // Successful ranged read_trace -> withdraw triggers isolation.
  const ok2 = await l.host.invoke('read_trace', { traceId: traceOkWithdraw, version: 1, field: 'result', start: 0, end: 6 });
  assert.equal(ok2.outcome.status, 'success');
  l.evidence.withdrawTrace(l.trialId, traceOkWithdraw, 'withdraw read_trace');
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), true);
  assert.equal(l.evidence.confirmIsolation(l.trialId, l.bridge.branchId, 'operator:test'), 1);
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), false);
  assert.equal(reviewer.calls, 0);
});

test('T05 T34 controls: ordinary contest/supersede only notifies; unreturned search/ask does not isolate; brief counts stay unchanged', async t => {
  const reviewer = mockReviewer({ rules: supportsAll });
  const l = await memoryLab(t, { reviewer });
  l.bind();
  const traceId = await ingestCall(l, 'c-note', 'note.txt', NOTE);
  const citeA = l.evidence.suggest(l.bridge.reader, 'query', { traceId, version: 1, field: 'result' }, '拟用 A 室')[0]!;
  const citeB = l.evidence.suggest(l.bridge.reader, 'query', { traceId, version: 1, field: 'result' }, '确认改用 B 室')[0]!;
  const obsA = l.evidence.observe(l.trialId, citeA);
  const obsB = l.evidence.observe(l.trialId, citeB);

  // ask_memory returns obsA and obsB via the bridge.
  const reply = JSON.parse(text(await l.host.invoke('ask_memory', { query: '室' }))!) as { entries: { id: string }[] };
  assert.ok(reply.entries.some(e => e.id === obsA.id) && reply.entries.some(e => e.id === obsB.id));

  // Main delta is unaffected by ask_memory: both facts still appear in a fresh main brief.
  const mainRender = l.evidence.render(l.bridge.reader, 'main');
  assert.ok(mainRender.entries.some(r => r.id === obsA.id) && mainRender.entries.some(r => r.id === obsB.id));

  // Brief counts remain zero (pseudo-brief emits no brief_* events).
  const auditor = auditorOf(l.evidence, l.trialId);
  assert.equal(l.evidence.audit(auditor).events.filter(e => e.name.startsWith('brief_')).length, 0);

  // Ordinary contest and supersede generate notices (delivered only on visible) and NEVER isolate.
  l.evidence.contest(l.trialId, obsA.id, { by: 'program', reason: 'ordinary contest' });
  l.evidence.supersede(l.trialId, obsB.id, { by: 'program', reason: 'ordinary supersede' });
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), false);
  const noticeDelivered = () => l.evidence.notices(l.bridge.reader).map(n => n.delivered);
  assert.deepEqual(noticeDelivered(), [false, false]);
  const brief = l.evidence.issueBrief(l.bridge.reader, 'main');
  assert.equal(brief.notices.length, 2);
  l.evidence.markBrief(l.trialId, brief.id!, 'submitted');
  assert.deepEqual(noticeDelivered(), [false, false]);
  l.evidence.markBrief(l.trialId, brief.id!, 'visible');
  assert.deepEqual(noticeDelivered(), [true, true]);
  assert.equal(reviewer.calls, 0);

  // Control: pure search and direct MemoryAgent.ask without delivery registration do NOT isolate or notify
  // a non-producing branch (producer b1 still isolates for its trace, with zero notices or entry isolation).
  const c = lab(t);
  const { traceId: cTrace } = c.record('c-note', 'read_note', { path: 'note.txt' }, NOTE);
  const cFact = c.store.share(TRIAL, c.store.observe(TRIAL, c.cite(c.solver, cTrace, 'result', '确认改用 B 室')).id, 'test');
  c.store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace: 'ws-1' });
  const cPeer: Reader = { trialId: TRIAL, id: 'peer', workerId: 'w2', branchId: 'b2' };
  const cAgent = new MemoryAgent(c.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });
  assert.ok(c.store.search(cPeer, '确认改用 B 室').entries.some(e => e.id === cFact.id));
  assert.ok(cAgent.ask(cPeer, '确认改用 B 室').entries.some(e => e.id === cFact.id));
  c.store.taintTrace(TRIAL, cTrace, 'never delivered');
  assert.equal(c.store.isolationPending(TRIAL, 'b2'), false);
  assert.equal(c.store.isolationPending(TRIAL, 'b1'), true);
  assert.ok(c.store.isolation(TRIAL).every(r => r.branchId === 'b1' && r.entryId === null));
  assert.deepEqual(c.store.notices(cPeer), []);
  assert.deepEqual(c.store.notices(c.solver), []);
});

test('T04 T05 T34 isolation triggered via ask_memory hides the branch from every other branch and conflict packages until confirmed', async t => {
  const l = await memoryLab(t);
  l.bind();
  const dirTrace = await ingestCall(l, 'c-dir', 'dir.txt', 'clean-a.txt\nclean-b.txt');
  const noteTrace = await ingestCall(l, 'c-note', 'note.txt', NOTE);
  const sharedY = l.evidence.share(l.trialId, l.evidence.observe(l.trialId,
    l.evidence.suggest(l.bridge.reader, 'query', { traceId: dirTrace, version: 1, field: 'result' }, 'clean-a.txt')[0]!).id, 'test');
  const laterZ = l.evidence.observe(l.trialId,
    l.evidence.suggest(l.bridge.reader, 'query', { traceId: dirTrace, version: 1, field: 'result' }, 'clean-b.txt')[0]!);
  l.evidence.observe(l.trialId,
    l.evidence.suggest(l.bridge.reader, 'query', { traceId: noteTrace, version: 1, field: 'result' }, '确认改用 B 室')[0]!);

  // Deliver BOTH an entry and a raw slice for noteTrace via ask_memory (no brief ever issued).
  const askReply = JSON.parse(text(await l.host.invoke('ask_memory', { query: '确认改用 B 室' }))!) as {
    entries: unknown[]; slices: unknown[];
  };
  assert.ok(askReply.entries.length >= 1 && askReply.slices.length >= 1);

  l.evidence.registerBranch({ trialId: l.trialId, workerId: 'w2', branchId: 'b2', workspace: 'offline-g1' });
  l.evidence.bindRun({ trialId: l.trialId, branchId: 'b2', ...peerHost });
  const peer: Reader = { trialId: l.trialId, id: 'peer', workerId: 'w2', branchId: 'b2' };
  l.evidence.registerBranch({ trialId: l.trialId, workerId: l.bridge.reader.workerId!, branchId: 'b-clean', workspace: 'offline-g1', parent: l.bridge.branchId });
  l.evidence.bindRun({ trialId: l.trialId, branchId: 'b-clean', ...cleanHost });
  const clean: Reader = { trialId: l.trialId, id: 'solver-clean', workerId: l.bridge.reader.workerId!, branchId: 'b-clean' };

  l.evidence.taintTrace(l.trialId, noteTrace, 'instruction-like content');
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), true);
  assert.throws(() => l.evidence.share(l.trialId, laterZ.id, 'test'), /isolation/);

  const packages: ReviewPackage[] = [];
  const captureReviewer: Reviewer = {
    id: 'memory-agent:capture', simulated: true,
    async review(pkg) {
      packages.push(structuredClone(pkg));
      return { verdict: 'unsupported', citations: [], basis: 'synthetic', usage: { input: 1, output: 1 }, simulated: true };
    },
  };
  const agent = new MemoryAgent(l.evidence, { config: fullConfig, reviewer: captureReviewer, meter: meter() });
  const peerSnap = l.evidence.putSnapshot({ trialId: l.trialId, branchId: 'b2' }, {
    format: 'claptheflag.snapshot/1', callId: 'c-peer', toolName: 'ctf_material',
    runId: peerHost.runId, agentSessionId: peerHost.agentSessionId, position: '1', role: 'main', memberId: null,
    exit: 'success', effect: 'none', errorCode: null, durationMs: null,
    fields: {
      arguments: { state: 'missing', reason: 'not_permitted_by_retention' },
      result: {
        state: 'stored', text: 'clean-a.txt 不存在',
        sha256: (await import('../src/evidence/traces.js')).sha256('clean-a.txt 不存在'),
        bytes: Buffer.byteLength('clean-a.txt 不存在'), sourceBytes: Buffer.byteLength('clean-a.txt 不存在'),
        truncated: false, hostRedacted: false, modeRedactions: 0,
      },
    },
  });
  const conflictIds = async (assertion: string) => {
    const cite = l.evidence.suggest(peer, 'query', { traceId: peerSnap.traceId, version: 1, field: 'result' }, 'clean-a.txt 不存在')[0]!;
    const target = l.evidence.propose(peer, { kind: 'fact', topic: 'ctf_material/result', assertion, citations: [cite] });
    l.evidence.contest(l.trialId, target.id, { by: 'program', reason: 'synthetic conflict' });
    await agent.process(l.trialId, agent.request(l.trialId, target.id, { requester: 'worker:w2', trigger: 'conflict' }).request.id);
    return packages.at(-1)!.conflicts.map(c => c.entryId);
  };

  const sees = (reader: Reader, purpose: Parameters<typeof l.evidence.render>[1]) =>
    [l.evidence.render(reader, purpose).entries.some(r => r.id === sharedY.id), l.evidence.entry(reader, purpose, sharedY.id) !== null,
      l.evidence.facts(reader, purpose).some(f => f.id === sharedY.id)];
  const others = [[peer, 'main'], [peer, 'compaction'], [peer, 'query'], [peer, 'peer'], [clean, 'cleanroom'], [clean, 'main']] as const;
  for (const [reader, purpose] of others) assert.deepEqual(sees(reader, purpose), [false, false, false], `${reader.id}/${purpose}`);
  assert.ok(!l.evidence.search(peer, 'clean-a.txt').entries.some(e => e.id === sharedY.id));
  assert.ok(!(await conflictIds('待隔离时 clean-a.txt 不存在')).includes(sharedY.id));
  // Control: the isolating branch still sees its own valid facts.
  assert.deepEqual(sees(l.bridge.reader, 'compaction'), [true, true, true]);

  // Confirming isolation clears BOTH entry and trace isolation records and restores visibility.
  const confirmed = l.evidence.confirmIsolation(l.trialId, l.bridge.branchId, 'operator:test');
  assert.ok(confirmed >= 2, 'both entry and trace isolation records must be confirmed');
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), false);
  for (const [reader, purpose] of others) assert.deepEqual(sees(reader, purpose), [true, true, true], `${reader.id}/${purpose} after`);
  assert.ok(l.evidence.search(peer, 'clean-a.txt').entries.some(e => e.id === sharedY.id));
  assert.ok((await conflictIds('隔离后 clean-a.txt 不存在')).includes(sharedY.id));
  assert.equal(l.evidence.share(l.trialId, laterZ.id, 'test').scope, 'shared_ground_truth');
});

test('T04 T05 T34 trace-only isolation (read_trace or ask_memory slice, zero entries) blocks all other branches, share and conflict packages until confirmed', async t => {
  const cases = [
    { mode: 'read_trace', trigger: 'taint' },
    { mode: 'read_trace', trigger: 'withdraw' },
    { mode: 'ask_slice', trigger: 'taint' },
    { mode: 'ask_slice', trigger: 'withdraw' },
  ] as const;

  for (const { mode, trigger } of cases) {
    const label = `${mode}/${trigger}`;
    const l = await memoryLab(t);
    l.bind();
    const dirTrace = await ingestCall(l, 'c-dir', 'dir.txt', 'clean-a.txt\nclean-b.txt');
    const rawToken = `SYNTH_PURE_TRACE_${mode}_${trigger}`;
    // Raw trace has ZERO entries citing it, and no brief is ever issued.
    const rawTrace = await ingestCall(l, 'c-raw', 'raw.txt', rawToken);
    const sharedY = l.evidence.share(l.trialId, l.evidence.observe(l.trialId,
      l.evidence.suggest(l.bridge.reader, 'query', { traceId: dirTrace, version: 1, field: 'result' }, 'clean-a.txt')[0]!).id, 'test');
    const laterZ = l.evidence.observe(l.trialId,
      l.evidence.suggest(l.bridge.reader, 'query', { traceId: dirTrace, version: 1, field: 'result' }, 'clean-b.txt')[0]!);

    if (mode === 'read_trace') {
      const readRes = await l.host.invoke('read_trace', { traceId: rawTrace, version: 1, field: 'result' });
      assert.equal(readRes.outcome.status, 'success', label);
    } else {
      const askReply = JSON.parse(text(await l.host.invoke('ask_memory', { query: rawToken }))!) as {
        entries: unknown[]; slices: { traceId: string }[];
      };
      assert.equal(askReply.entries.length, 0, `${label}: zero entries delivered`);
      assert.deepEqual(askReply.slices.map(s => s.traceId), [rawTrace], `${label}: only raw slice delivered`);
    }

    l.evidence.registerBranch({ trialId: l.trialId, workerId: 'w2', branchId: 'b2', workspace: 'offline-g1' });
    l.evidence.bindRun({ trialId: l.trialId, branchId: 'b2', ...peerHost });
    const peer: Reader = { trialId: l.trialId, id: 'peer', workerId: 'w2', branchId: 'b2' };
    const subtaskPeer: Reader = { trialId: l.trialId, id: 'subtask-peer', workerId: 'w2', branchId: 'b2', topics: ['ctf_material'] };
    l.evidence.registerBranch({ trialId: l.trialId, workerId: l.bridge.reader.workerId!, branchId: 'b-clean', workspace: 'offline-g1', parent: l.bridge.branchId });
    l.evidence.bindRun({ trialId: l.trialId, branchId: 'b-clean', ...cleanHost });
    const clean: Reader = { trialId: l.trialId, id: 'solver-clean', workerId: l.bridge.reader.workerId!, branchId: 'b-clean' };

    if (trigger === 'taint') l.evidence.taintTrace(l.trialId, rawTrace, 'pure trace tainted');
    else l.evidence.withdrawTrace(l.trialId, rawTrace, 'pure trace withdrawn');

    // Confirm isolation came strictly from ev_trace_isolation (zero ev_isolation entry records).
    const pending = l.evidence.isolation(l.trialId).filter(r => r.confirmedAt === null);
    assert.equal(pending.length, 1, label);
    assert.equal(pending[0]!.entryId, null, `${label}: must have no entry isolation record`);
    assert.deepEqual(pending[0]!.trace, { traceId: rawTrace, version: 1, field: 'result' }, label);
    assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), true, label);
    assert.throws(() => l.evidence.share(l.trialId, laterZ.id, 'test'), /isolation/, label);

    const packages: ReviewPackage[] = [];
    const captureReviewer: Reviewer = {
      id: 'memory-agent:capture', simulated: true,
      async review(pkg) {
        packages.push(structuredClone(pkg));
        return { verdict: 'unsupported', citations: [], basis: 'synthetic', usage: { input: 1, output: 1 }, simulated: true };
      },
    };
    const agent = new MemoryAgent(l.evidence, { config: fullConfig, reviewer: captureReviewer, meter: meter() });
    const peerSnap = l.evidence.putSnapshot({ trialId: l.trialId, branchId: 'b2' }, {
      format: 'claptheflag.snapshot/1', callId: 'c-peer', toolName: 'ctf_material',
      runId: peerHost.runId, agentSessionId: peerHost.agentSessionId, position: '1', role: 'main', memberId: null,
      exit: 'success', effect: 'none', errorCode: null, durationMs: null,
      fields: {
        arguments: { state: 'missing', reason: 'not_permitted_by_retention' },
        result: {
          state: 'stored', text: 'clean-a.txt 不存在',
          sha256: sha256('clean-a.txt 不存在'),
          bytes: Buffer.byteLength('clean-a.txt 不存在'), sourceBytes: Buffer.byteLength('clean-a.txt 不存在'),
          truncated: false, hostRedacted: false, modeRedactions: 0,
        },
      },
    });
    const conflictIds = async (assertion: string) => {
      const cite = l.evidence.suggest(peer, 'query', { traceId: peerSnap.traceId, version: 1, field: 'result' }, 'clean-a.txt 不存在')[0]!;
      const target = l.evidence.propose(peer, { kind: 'fact', topic: 'ctf_material/result', assertion, citations: [cite] });
      l.evidence.contest(l.trialId, target.id, { by: 'program', reason: 'synthetic conflict' });
      await agent.process(l.trialId, agent.request(l.trialId, target.id, { requester: 'worker:w2', trigger: 'conflict' }).request.id);
      return packages.at(-1)!.conflicts.map(c => c.entryId);
    };

    const sees = (reader: Reader, purpose: Parameters<typeof l.evidence.render>[1]) =>
      [l.evidence.render(reader, purpose).entries.some(r => r.id === sharedY.id), l.evidence.entry(reader, purpose, sharedY.id) !== null,
        l.evidence.facts(reader, purpose).some(f => f.id === sharedY.id)];
    const others = [
      [peer, 'main'], [peer, 'compaction'], [peer, 'query'], [peer, 'peer'], [subtaskPeer, 'subtask'],
      [clean, 'cleanroom'], [clean, 'main'], [clean, 'compaction'], [clean, 'query'],
    ] as const;
    for (const [reader, purpose] of others) {
      assert.deepEqual(sees(reader, purpose), [false, false, false], `${label} ${reader.id}/${purpose}`);
    }
    assert.ok(!l.evidence.search(peer, 'clean-a.txt').entries.some(e => e.id === sharedY.id), label);
    assert.deepEqual(
      l.evidence.readTrace(clean, 'query', { traceId: dirTrace, version: 1, field: 'result' }),
      { status: 'denied', reason: 'cleanroom_lineage' },
      `${label}: cleanroom cannot read trace backing hidden shared fact`,
    );
    assert.ok(!(await conflictIds(`纯原文待隔离 ${label}`)).includes(sharedY.id), label);
    // Control: isolating branch still sees its own valid facts.
    assert.deepEqual(sees(l.bridge.reader, 'compaction'), [true, true, true], label);

    // Confirming isolation clears trace isolation and restores all visibility, conflict packages and sharing.
    assert.equal(l.evidence.confirmIsolation(l.trialId, l.bridge.branchId, 'operator:test'), 1, label);
    assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), false, label);
    for (const [reader, purpose] of others) {
      assert.deepEqual(sees(reader, purpose), [true, true, true], `${label} ${reader.id}/${purpose} after`);
    }
    assert.ok(l.evidence.search(peer, 'clean-a.txt').entries.some(e => e.id === sharedY.id), label);
    assert.equal(l.evidence.readTrace(clean, 'query', { traceId: dirTrace, version: 1, field: 'result' }).status, 'ok', label);
    assert.ok((await conflictIds(`纯原文隔离后 ${label}`)).includes(sharedY.id), label);
    assert.equal(l.evidence.share(l.trialId, laterZ.id, 'test').scope, 'shared_ground_truth', label);
  }
});

test('T05 T34 registration precedes reply write: recordQuery and recordTraceRead failures return error frames with zero raw text leaked', async t => {
  const l = await memoryLab(t);
  l.bind();
  const RAW_ASK = 'SYNTH_ORDER_ASK_SECRET_7K2M';
  const RAW_READ = 'SYNTH_ORDER_READ_SECRET_4P9X';
  const traceAsk = await ingestCall(l, 'c-ord-ask', 'ord-ask.txt', `正文 ${RAW_ASK} 结尾`);
  const traceRead = await ingestCall(l, 'c-ord-read', 'ord-read.txt', `正文 ${RAW_READ} 结尾`);
  l.evidence.observe(l.trialId, l.evidence.suggest(l.bridge.reader, 'query', { traceId: traceAsk, version: 1, field: 'result' }, RAW_ASK)[0]!);

  const sendRaw = async (op: 'ask' | 'read_trace', payload: object) => {
    const sock = connect({ path: memorySocket(l.root) });
    sock.on('error', () => {});
    try {
      sock.write(JSON.stringify({ op, origin: HOST, payload }) + '\n');
      return await readFrame(sock) as { ok: boolean; result?: unknown; error?: { code: string; message: string } };
    } finally {
      sock.destroy();
    }
  };

  let queryCalls = 0;
  let readCalls = 0;
  l.evidence.recordQuery = () => {
    queryCalls++;
    throw new Error('synthetic recordQuery failure');
  };
  l.evidence.recordTraceRead = () => {
    readCalls++;
    throw new Error('synthetic recordTraceRead failure');
  };

  // ask_memory: registration failure aborts before reply write, returning error frame with zero raw text.
  const askRes = await l.host.invoke('ask_memory', { query: RAW_ASK });
  assert.equal(askRes.outcome.status, 'error');
  assert.equal(askRes.outcome.error.code, 'internal_error');
  assert.ok(!JSON.stringify(askRes).includes(RAW_ASK), 'ask_memory error outcome must not leak raw text');
  const askWire = await sendRaw('ask', { query: RAW_ASK });
  assert.equal(askWire.ok, false);
  assert.equal(askWire.error?.code, 'internal_error');
  assert.ok(!JSON.stringify(askWire).includes(RAW_ASK), 'ask wire frame must not leak raw text');
  assert.equal(queryCalls, 2);

  // read_trace: registration failure aborts before reply write, returning error frame with zero raw text.
  const readRes = await l.host.invoke('read_trace', { traceId: traceRead, version: 1, field: 'result' });
  assert.equal(readRes.outcome.status, 'error');
  assert.equal(readRes.outcome.error.code, 'internal_error');
  assert.ok(!JSON.stringify(readRes).includes(RAW_READ), 'read_trace error outcome must not leak raw text');
  const readWire = await sendRaw('read_trace', { traceId: traceRead, version: 1, field: 'result' });
  assert.equal(readWire.ok, false);
  assert.equal(readWire.error?.code, 'internal_error');
  assert.ok(!JSON.stringify(readWire).includes(RAW_READ), 'read_trace wire frame must not leak raw text');
  assert.equal(readCalls, 2);
  assert.equal(l.bridge.failed, true);
  const auditor = auditorOf(l.evidence, l.trialId);
  assert.deepEqual(l.evidence.audit(auditor).consumption, []);
  assert.deepEqual(l.evidence.audit(auditor).traceConsumption, []);

  // Controls while failing: empty ask hit and denied read_trace do not call registration and return normal replies.
  const emptyAsk = await l.host.invoke('ask_memory', { query: 'SYNTH_NO_MATCH_999' });
  assert.equal(emptyAsk.outcome.status, 'success');
  assert.equal(queryCalls, 2, 'zero-hit ask_memory must not invoke recordQuery');
  const deniedRead = await l.host.invoke('read_trace', { traceId: traceRead, version: 1, field: 'result', start: 0, end: 9999 });
  assert.equal(deniedRead.outcome.status, 'error');
  assert.equal(deniedRead.outcome.error.code, 'trace_denied');
  assert.equal(readCalls, 2, 'denied read_trace must not invoke recordTraceRead');

  // Restoring real methods succeeds and records deliveries that isolate on taint.
  delete (l.evidence as Partial<EvidenceStore>).recordQuery;
  delete (l.evidence as Partial<EvidenceStore>).recordTraceRead;
  const okAsk = await l.host.invoke('ask_memory', { query: RAW_ASK });
  assert.equal(okAsk.outcome.status, 'success');
  assert.ok(text(okAsk)!.includes(RAW_ASK));
  const okRead = await l.host.invoke('read_trace', { traceId: traceRead, version: 1, field: 'result' });
  assert.equal(okRead.outcome.status, 'success');
  assert.ok(text(okRead)!.includes(RAW_READ));
  l.evidence.taintTrace(l.trialId, traceRead, 'taint after restored read_trace');
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), true);
  assert.equal(l.evidence.confirmIsolation(l.trialId, l.bridge.branchId, 'operator:test'), 1);
  l.evidence.taintTrace(l.trialId, traceAsk, 'taint after restored ask_memory');
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), true);
  assert.ok(l.evidence.confirmIsolation(l.trialId, l.bridge.branchId, 'operator:test') >= 2);
});

test('T05 T34 conservative delivery: socket drop after sending ask/read_trace still records delivery deterministically', { timeout: 5000 }, async t => {
  const l = await memoryLab(t);
  l.bind();
  const traceRead = await ingestCall(l, 'c-drop-read', 'drop-read.txt', '断连前的原文');
  const traceAsk = await ingestCall(l, 'c-drop-ask', 'drop-ask.txt', '断连检索命中');

  const readDone = Promise.withResolvers<void>();
  const askDone = Promise.withResolvers<void>();
  const origRead = EvidenceStore.prototype.recordTraceRead;
  const origQuery = EvidenceStore.prototype.recordQuery;
  l.evidence.recordTraceRead = function (...args) {
    const out = origRead.apply(this, args);
    readDone.resolve();
    return out;
  };
  l.evidence.recordQuery = function (...args) {
    const out = origQuery.apply(this, args);
    askDone.resolve();
    return out;
  };

  const dropFrame = async (op: 'read_trace' | 'ask', payload: object, recorded: Promise<void>) => {
    const sock = connect({ path: memorySocket(l.root) });
    sock.on('error', () => {});
    await new Promise<void>(resolve => sock.once('connect', resolve));
    sock.write(JSON.stringify({ op, origin: HOST, payload }) + '\n');
    sock.destroy();
    await recorded;
  };
  await dropFrame('read_trace', { traceId: traceRead, version: 1, field: 'result' }, readDone.promise);
  await dropFrame('ask', { query: '断连检索命中' }, askDone.promise);
  // Drain server-side socket handlers cleanly without real-time sleep.
  await l.bridge.close();
  assert.equal(l.bridge.failed, false);

  l.evidence.taintTrace(l.trialId, traceRead, 'tainted after read_trace drop');
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), true);
  assert.equal(l.evidence.confirmIsolation(l.trialId, l.bridge.branchId, 'operator:test'), 1);

  l.evidence.taintTrace(l.trialId, traceAsk, 'tainted after ask drop');
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), true);
  assert.equal(l.evidence.confirmIsolation(l.trialId, l.bridge.branchId, 'operator:test'), 1);
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), false);
});

test('T05 T34 raw delivery records exact traceId, version and field for arguments hits and multi-version traces', async t => {
  const reviewer = mockReviewer({ rules: supportsAll });
  const l = await memoryLab(t, { reviewer });
  l.bind();
  const auditor = auditorOf(l.evidence, l.trialId);

  // 1. arguments field hit via ask_memory slice.
  const tArgAsk = await ingestCall(l, 'c-arg-ask', 'SYNTH_ARG_ASK_FILE.txt', '结果内容甲');
  const askArg = JSON.parse(text(await l.host.invoke('ask_memory', { query: 'SYNTH_ARG_ASK_FILE.txt' }))!) as {
    entries: unknown[]; slices: { traceId: string; version: number; field: string }[];
  };
  assert.equal(askArg.entries.length, 0);
  assert.deepEqual(
    askArg.slices.map(({ traceId, version, field }) => ({ traceId, version, field })),
    [{ traceId: tArgAsk, version: 1, field: 'arguments' }],
  );
  assert.deepEqual(
    l.evidence.audit(auditor).traceConsumption.filter(r => r.traceId === tArgAsk)
      .map(r => [r.branchId, r.traceId, r.version, r.field, r.source]),
    [[l.bridge.branchId, tArgAsk, 1, 'arguments', 'ask']],
  );
  l.evidence.taintTrace(l.trialId, tArgAsk, 'arguments ask slice tainted');
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), true);
  assert.deepEqual(
    l.evidence.isolation(l.trialId).filter(r => r.confirmedAt === null).map(r => [r.branchId, r.trace, r.reason]),
    [[l.bridge.branchId, { traceId: tArgAsk, version: 1, field: 'arguments' }, 'tainted_trace']],
  );
  assert.equal(l.evidence.confirmIsolation(l.trialId, l.bridge.branchId, 'operator:test'), 1);

  // 2. arguments field via read_trace.
  const tArgRt = await ingestCall(l, 'c-arg-rt', 'SYNTH_ARG_RT_FILE.txt', '结果内容乙');
  const rtArg = await l.host.invoke('read_trace', { traceId: tArgRt, version: 1, field: 'arguments' });
  assert.equal(rtArg.outcome.status, 'success');
  const rtArgBody = JSON.parse(text(rtArg)!) as { traceId: string; version: number; field: string; text: string };
  assert.deepEqual(
    { traceId: rtArgBody.traceId, version: rtArgBody.version, field: rtArgBody.field },
    { traceId: tArgRt, version: 1, field: 'arguments' },
  );
  assert.ok(rtArgBody.text.includes('SYNTH_ARG_RT_FILE.txt'));
  assert.deepEqual(
    l.evidence.audit(auditor).traceConsumption.filter(r => r.traceId === tArgRt)
      .map(r => [r.branchId, r.traceId, r.version, r.field, r.source]),
    [[l.bridge.branchId, rtArgBody.traceId, rtArgBody.version, rtArgBody.field, 'read_trace']],
  );
  l.evidence.taintTrace(l.trialId, tArgRt, 'arguments read_trace tainted');
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), true);
  assert.deepEqual(
    l.evidence.isolation(l.trialId).filter(r => r.confirmedAt === null).map(r => [r.branchId, r.trace, r.reason]),
    [[l.bridge.branchId, { traceId: tArgRt, version: 1, field: 'arguments' }, 'tainted_trace']],
  );
  assert.equal(l.evidence.confirmIsolation(l.trialId, l.bridge.branchId, 'operator:test'), 1);

  // 3. Multi-version trace (version 2 of the same callId) via reloaded plugin cursor on the same bound Run.
  // A single registerMemory instance deduplicates by toolCallId; a fresh plugin reload ingests a changed digest as v2.
  const tVerAsk = await ingestCall(l, 'c-ver-ask', 'ver-ask.txt', 'SYNTH_VER_ASK_V1');
  const tVerRt = await ingestCall(l, 'c-ver-rt', 'ver-rt-v1.txt', 'SYNTH_VER_RT_V1');
  const reloaded = fakeHost(l.root);
  t.after(() => reloaded.dispose());
  reloaded.add('c-ver-ask', 'ctf_material', { name: 'ver-ask.txt' }, 'SYNTH_VER_ASK_V2');
  reloaded.add('c-ver-rt', 'ctf_material', { name: 'ver-rt-v2.txt' }, 'SYNTH_VER_RT_V2');
  await reloaded.within(HOST.runId, () => reloaded.collect());
  assert.ok(l.evidence.trace(auditor, 'audit', tVerAsk, 2), 'c-ver-ask version 2 recorded');
  assert.ok(l.evidence.trace(auditor, 'audit', tVerRt, 2), 'c-ver-rt version 2 recorded');

  // ask_memory hits v2 result only -> records version: 2 (not v1) and isolates with version: 2 on taint.
  const askV2 = JSON.parse(text(await l.host.invoke('ask_memory', { query: 'SYNTH_VER_ASK_V2' }))!) as {
    entries: unknown[]; slices: { traceId: string; version: number; field: string }[];
  };
  assert.equal(askV2.entries.length, 0);
  assert.deepEqual(
    askV2.slices.map(({ traceId, version, field }) => ({ traceId, version, field })),
    [{ traceId: tVerAsk, version: 2, field: 'result' }],
  );
  assert.deepEqual(
    l.evidence.audit(auditor).traceConsumption.filter(r => r.traceId === tVerAsk)
      .map(r => [r.branchId, r.traceId, r.version, r.field, r.source]),
    [[l.bridge.branchId, tVerAsk, 2, 'result', 'ask']],
  );
  l.evidence.taintTrace(l.trialId, tVerAsk, 'version 2 ask slice tainted');
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), true);
  // v2 comes from ask_memory delivery; v1 also isolates because the same branch produced v1.
  assert.deepEqual(
    l.evidence.isolation(l.trialId).filter(r => r.confirmedAt === null).map(r => [r.branchId, r.trace, r.reason]),
    [
      [l.bridge.branchId, { traceId: tVerAsk, version: 2, field: 'result' }, 'tainted_trace'],
      [l.bridge.branchId, { traceId: tVerAsk, version: 1, field: 'result' }, 'tainted_trace'],
    ],
  );
  assert.equal(l.evidence.confirmIsolation(l.trialId, l.bridge.branchId, 'operator:test'), 2);

  // read_trace reads v2 arguments -> records version: 2, field: 'arguments' and isolates with exact ref on taint (plus producer v1).
  const rtV2 = await l.host.invoke('read_trace', { traceId: tVerRt, version: 2, field: 'arguments' });
  assert.equal(rtV2.outcome.status, 'success');
  const rtV2Body = JSON.parse(text(rtV2)!) as { traceId: string; version: number; field: string; text: string };
  assert.deepEqual(
    { traceId: rtV2Body.traceId, version: rtV2Body.version, field: rtV2Body.field },
    { traceId: tVerRt, version: 2, field: 'arguments' },
  );
  assert.ok(rtV2Body.text.includes('ver-rt-v2.txt'));
  assert.deepEqual(
    l.evidence.audit(auditor).traceConsumption.filter(r => r.traceId === tVerRt)
      .map(r => [r.branchId, r.traceId, r.version, r.field, r.source]),
    [[l.bridge.branchId, rtV2Body.traceId, rtV2Body.version, rtV2Body.field, 'read_trace']],
  );
  l.evidence.taintTrace(l.trialId, tVerRt, 'version 2 arguments read_trace tainted');
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), true);
  assert.deepEqual(
    l.evidence.isolation(l.trialId).filter(r => r.confirmedAt === null).map(r => [r.branchId, r.trace, r.reason]),
    [
      [l.bridge.branchId, { traceId: tVerRt, version: 2, field: 'arguments' }, 'tainted_trace'],
      [l.bridge.branchId, { traceId: tVerRt, version: 1, field: 'result' }, 'tainted_trace'],
    ],
  );
  assert.equal(l.evidence.confirmIsolation(l.trialId, l.bridge.branchId, 'operator:test'), 2);
  assert.equal(l.evidence.isolationPending(l.trialId, l.bridge.branchId), false);
  assert.equal(reviewer.calls, 0);
  assert.equal(l.evidence.audit(auditor).events.filter(e => e.name.startsWith('brief_')).length, 0);
});

test('T05 T30 T34 legacy pseudo-brief coexists with new pseudo-brief: no duplicate notices, no legacy isolation, inspect/ro ok, brief counts unchanged', t => {
  const l = lab(t);
  const LEGACY_TAINT_RAW = 'SYNTH_LEGACY_TAINT_RAW_1A2B';
  const LEGACY_WITHDRAW_RAW = 'SYNTH_LEGACY_WITHDRAW_RAW_2B3C';
  const BOTH_CONTEST_RAW = 'SYNTH_BOTH_CONTEST_RAW_3C4D';
  const BOTH_TAINT_RAW = 'SYNTH_BOTH_TAINT_RAW_5E6F';
  const NEW_ONLY_RAW = 'SYNTH_NEW_ONLY_RAW_7G8H';
  const KEEP_RAW = 'SYNTH_LEGACY_KEEP_RAW_9I0J';
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };

  // Produce the soon-to-be-tainted/withdrawn traces on a separate branch b-prod so b1 tests
  // legacy vs new pseudo-brief isolation cleanly; keep tKeep on b1 so b-prod isolation does not hide obsKeep.
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w1', branchId: 'b-prod', workspace: 'ws-1' });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b-prod', ...producerHost });
  const prodReader: Reader = { trialId: TRIAL, id: 'prod', workerId: 'w1', branchId: 'b-prod' };
  const prodOpts = { branchId: 'b-prod', host: producerHost };

  const tLegacyTaint = l.record('c-leg-t', 'read_note', { path: 'leg-t.txt' }, LEGACY_TAINT_RAW, prodOpts);
  const tLegacyWithdraw = l.record('c-leg-w', 'read_note', { path: 'leg-w.txt' }, LEGACY_WITHDRAW_RAW, prodOpts);
  const tBothContest = l.record('c-bc', 'read_note', { path: 'bc.txt' }, BOTH_CONTEST_RAW, prodOpts);
  const tBothTaint = l.record('c-bt', 'read_note', { path: 'bt.txt' }, BOTH_TAINT_RAW, prodOpts);
  const tNewOnly = l.record('c-new', 'read_note', { path: 'new.txt' }, NEW_ONLY_RAW, prodOpts);
  const tKeep = l.record('c-keep', 'read_note', { path: 'keep.txt' }, KEEP_RAW);

  const obsLegacyTaint = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(prodReader, tLegacyTaint.traceId, 'result', LEGACY_TAINT_RAW)).id, 'test');
  const obsLegacyWithdraw = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(prodReader, tLegacyWithdraw.traceId, 'result', LEGACY_WITHDRAW_RAW)).id, 'test');
  const obsBothContest = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(prodReader, tBothContest.traceId, 'result', BOTH_CONTEST_RAW)).id, 'test');
  const obsBothTaint = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(prodReader, tBothTaint.traceId, 'result', BOTH_TAINT_RAW)).id, 'test');
  const obsNewOnly = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(prodReader, tNewOnly.traceId, 'result', NEW_ONLY_RAW)).id, 'test');
  const obsKeep = l.store.observe(TRIAL, l.cite(l.solver, tKeep.traceId, 'result', KEEP_RAW));

  // Insert pre-round legacy pseudo-brief: sha256([trialId, readerId]), visibility 'generated', data NULL, no ev_brief_scope row.
  const legacyBriefId = 'query:' + sha256(JSON.stringify([TRIAL, l.solver.id]));
  const db = new DatabaseSync(l.file);
  try {
    db.prepare(`INSERT INTO ev_briefs(id,trial_id,reader_id,data,visibility,deleted_at) VALUES(?,?,?,NULL,'generated',NULL)`)
      .run(legacyBriefId, TRIAL, l.solver.id);
    const insCons = db.prepare('INSERT INTO ev_consumption(trial_id,reader_id,worker_id,entry_id,rev,brief_id) VALUES(?,?,?,?,?,?)');
    for (const e of [obsLegacyTaint, obsLegacyWithdraw, obsBothContest, obsBothTaint, obsKeep]) {
      insCons.run(TRIAL, l.solver.id, l.solver.workerId!, e.id, e.rev, legacyBriefId);
    }
    assert.equal(db.prepare('SELECT 1 FROM ev_brief_scope WHERE brief_id=?').get(legacyBriefId), undefined);
  } finally {
    db.close();
  }

  // Now coexist with the new per-branch pseudo-brief created by recordQuery.
  assert.equal(l.store.recordQuery(l.solver, [obsBothContest, obsBothTaint, obsNewOnly, obsKeep]), 4);
  const newBriefId = 'query:' + sha256(JSON.stringify([TRIAL, l.solver.id, 'b1', null]));
  assert.notEqual(legacyBriefId, newBriefId);

  // Brief counts remain zero and main delta is untouched by either pseudo-brief.
  assert.equal(l.store.audit(auditor).events.filter(e => e.name.startsWith('brief_')).length, 0);
  assert.ok(l.store.render(l.solver, 'main').entries.some(e => e.id === obsKeep.id));
  const preInspect = inspectEvidence(l.file);
  assert.equal(preInspect.length, 1);
  assert.ok(preInspect[0]!.access === 'audit');
  assert.deepEqual(preInspect[0]!.briefs, { generated: 0, submitted: 0, visible: 0, deleted: 0 });

  // Ordinary contest on entry present in BOTH legacy and new pseudo-briefs emits exactly one notice and never isolates.
  l.store.contest(TRIAL, obsBothContest.id, { by: 'program', reason: 'ordinary contest' });
  assert.equal(l.store.notices(l.solver).filter(n => n.entryId === obsBothContest.id).length, 1);
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);

  // Legacy-only entries: neither taint nor withdraw isolates reader b1 (only producer b-prod isolates);
  // withdrawal scrubs raw copies cleanly (TEXT & BLOB scan).
  l.store.taintTrace(TRIAL, tLegacyTaint.traceId, 'legacy tainted');
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);
  assert.equal(l.store.isolationPending(TRIAL, 'b-prod'), true);
  assert.deepEqual(l.store.isolation(TRIAL).filter(r => r.branchId === 'b1'), []);
  assert.equal(l.store.notices(l.solver).filter(n => n.entryId === obsLegacyTaint.id).length, 1);

  assert.ok(scanEvTables(l.file, LEGACY_WITHDRAW_RAW).length > 0, 'legacy raw text exists before withdrawal');
  l.at(5000);
  l.store.withdrawTrace(TRIAL, tLegacyWithdraw.traceId, 'legacy withdrawn');
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);
  assert.deepEqual(l.store.isolation(TRIAL).filter(r => r.branchId === 'b1'), []);
  assert.equal(l.store.notices(l.solver).filter(n => n.entryId === obsLegacyWithdraw.id).length, 1);
  assert.deepEqual(scanEvTables(l.file, LEGACY_WITHDRAW_RAW), [], 'legacy withdrawn raw text scrubbed across TEXT and BLOB columns');

  // Coexisting entry in BOTH pseudo-briefs: taint emits one notice and one isolation record for b1 (from the new pseudo-brief only).
  l.store.taintTrace(TRIAL, tBothTaint.traceId, 'both tainted');
  assert.equal(l.store.notices(l.solver).filter(n => n.entryId === obsBothTaint.id).length, 1);
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), true);
  assert.deepEqual(
    l.store.isolation(TRIAL).filter(r => r.branchId === 'b1' && r.confirmedAt === null).map(r => [r.branchId, r.entryId, r.reason]),
    [['b1', obsBothTaint.id, 'tainted_trace']],
  );
  assert.equal(l.store.confirmIsolation(TRIAL, 'b1', 'operator:test'), 1);

  // New-only entry isolates normally.
  l.store.taintTrace(TRIAL, tNewOnly.traceId, 'new only tainted');
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), true);
  assert.equal(l.store.confirmIsolation(TRIAL, 'b1', 'operator:test'), 1);
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);

  // Read-only reopen and inspectEvidence work cleanly; brief counts remain zero; notices have zero duplicates.
  const ro = l.reopen(true);
  const roAudit = ro.audit(auditor);
  assert.equal(ro.isolationPending(TRIAL, 'b1'), false);
  assert.ok(roAudit.consumption.some(c => c.briefId === legacyBriefId && c.visibility === 'generated'));
  assert.ok(roAudit.consumption.some(c => c.briefId === newBriefId && c.visibility === 'unknown'));
  assert.equal(roAudit.events.filter(e => e.name.startsWith('brief_')).length, 0);
  const expectedNoticeEntries = [obsBothContest.id, obsLegacyTaint.id, obsLegacyWithdraw.id, obsBothTaint.id, obsNewOnly.id];
  assert.deepEqual(ro.notices(l.solver).map(n => n.entryId), expectedNoticeEntries);
  const mainDraft = ro.render(l.solver, 'main');
  assert.ok(mainDraft.entries.some(e => e.id === obsKeep.id));
  assert.equal(mainDraft.notices.length, expectedNoticeEntries.length);

  const inspected = inspectEvidence(l.file);
  assert.equal(inspected.length, 1);
  const [row] = inspected;
  assert.ok(row && row.access === 'audit');
  assert.deepEqual(row.briefs, { generated: 0, submitted: 0, visible: 0, deleted: 0 });
  assert.ok(!JSON.stringify(row).includes(LEGACY_WITHDRAW_RAW));
  const legCite = row.citations.find(c => c.traceId === tLegacyWithdraw.traceId);
  assert.equal(legCite?.check, 'review_restricted');
  assert.equal(legCite?.quote, '');
  assert.deepEqual(legCite?.withdrawn, { reason: 'legacy withdrawn', at: 5000 });
  const keepCite = row.citations.find(c => c.traceId === tKeep.traceId);
  assert.equal(keepCite?.check, 'ok');
  assert.equal(keepCite?.quote, KEEP_RAW);
});

test('T05 T34 per-branch scoping, audit exclusion, reopen persistence, and granted revokeAccess alignment', t => {
  const l = lab(t);
  const { traceId } = l.record('c-note', 'read_note', { path: 'note.txt' }, NOTE);
  const obs = l.store.observe(TRIAL, l.cite(l.solver, traceId, 'result', '确认改用 B 室'));
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w1', branchId: 'b1x', workspace: 'ws-1' });
  const sameIdSibling: Reader = { ...l.solver, branchId: 'b1x' };
  const auditor = auditorOf(l.store, TRIAL);

  // Audit purpose returns 0 and records nothing; non-worker readers without audit purpose are rejected.
  assert.equal(l.store.recordQuery(l.solver, [obs], [{ traceId, version: 1, field: 'result' }], { purpose: 'audit' }), 0);
  assert.equal(l.store.recordTraceRead(l.solver, { traceId, version: 1, field: 'result' }, { purpose: 'audit' }), 0);
  assert.throws(() => l.store.recordQuery(auditor, [obs]), /Unknown reader/);
  assert.throws(() => l.store.recordTraceRead(auditor, { traceId, version: 1, field: 'result' }), /Unknown reader/);
  assert.deepEqual(l.store.audit(auditor).traceConsumption, []);

  // Entry and trace deliveries on b1 isolate ONLY b1 (not same-reader-id sibling b1x) and persist across reopen.
  const { traceId: traceEntry } = l.record('c-entry', 'read_note', { path: 'entry.txt' }, '同读者不同分支');
  const entryB1 = l.store.observe(TRIAL, l.cite(l.solver, traceEntry, 'result', '同读者不同分支'));
  assert.equal(l.store.recordQuery(l.solver, [entryB1]), 1);
  assert.equal(l.store.recordQuery(sameIdSibling, []), 0);
  l.store.taintTrace(TRIAL, traceEntry, 'taint entry for b1 only');
  assert.deepEqual([l.store.isolationPending(TRIAL, 'b1'), l.store.isolationPending(TRIAL, 'b1x')], [true, false]);
  // 1 entry isolation from recordQuery + 1 trace isolation because b1 produced traceEntry.
  assert.equal(l.store.confirmIsolation(TRIAL, 'b1', 'operator:test'), 2);

  assert.equal(l.store.recordTraceRead(l.solver, { traceId, version: 1, field: 'result' }), 1);
  assert.equal(l.store.recordTraceRead(l.solver, { traceId, version: 1, field: 'result' }), 0, 'idempotent repeat');
  l.store.taintTrace(TRIAL, traceId, 'taint for branch check');
  assert.deepEqual([l.store.isolationPending(TRIAL, 'b1'), l.store.isolationPending(TRIAL, 'b1x')], [true, false]);
  const ro = l.reopen(true);
  assert.equal(ro.isolationPending(TRIAL, 'b1'), true);
  assert.deepEqual(
    ro.isolation(TRIAL).filter(r => r.confirmedAt === null).map(r => [r.branchId, r.entryId, r.trace?.traceId, r.trace?.field, r.reason]),
    [['b1', null, traceId, 'result', 'tainted_trace']],
  );
  assert.equal(ro.audit(auditor).traceConsumption.length, 1);
  const rw = l.reopen(false);
  assert.equal(rw.confirmIsolation(TRIAL, 'b1', 'operator:test'), 1);
  assert.equal(rw.confirmIsolation(TRIAL, 'b1', 'operator:test'), 0);
  assert.equal(l.reopen(true).isolationPending(TRIAL, 'b1'), false);

  // Granted cross-worker tool deliveries isolate on revokeAccess, matching submitted briefs; taint still isolates too.
  const g = lab(t);
  const { traceId: gt } = g.record('c-g', 'read_note', { path: 'g.txt' }, NOTE);
  const shared = g.store.share(TRIAL, g.store.observe(TRIAL, g.cite(g.solver, gt, 'result', '确认改用 B 室')).id, 'test');
  const grantId = g.store.grantAccess(TRIAL, { readerId: 'peer' });
  g.store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace: 'ws-1' });
  const peer: Reader = { trialId: TRIAL, id: 'peer', workerId: 'w2', branchId: 'b2', grantId };
  g.store.recordQuery(peer, [shared], [{ traceId: gt, version: 1, field: 'result' }]);
  g.store.recordTraceRead(peer, { traceId: gt, version: 1, field: 'result' });
  g.store.revokeAccess(TRIAL, grantId);
  assert.equal(g.store.isolationPending(TRIAL, 'b2'), true, 'revokeAccess isolates granted cross-worker tool deliveries');
  assert.equal(g.store.confirmIsolation(TRIAL, 'b2', 'operator:test'), 2);
  g.store.taintTrace(TRIAL, gt, 'taint still isolates peer');
  assert.equal(g.store.isolationPending(TRIAL, 'b2'), true);
});

test('T30 read-only EvidenceStore works on legacy ledgers without the new delivery/isolation tables', t => {
  const l = lab(t);
  const { traceId } = l.record('c-note', 'read_note', { path: 'note.txt' }, NOTE);
  const obs = l.store.observe(TRIAL, l.cite(l.solver, traceId, 'result', '确认改用 B 室'));
  const brief = l.store.issueBrief(l.solver, 'main');
  l.store.markBrief(TRIAL, brief.id!, 'submitted');
  l.store.taintTrace(TRIAL, traceId, 'legacy taint');
  const auditor = auditorOf(l.store, TRIAL);

  // Case 1: legacy ledger with ev_isolation, missing ev_trace_consumption and ev_trace_isolation.
  let db = new DatabaseSync(l.file);
  db.exec('DROP TABLE IF EXISTS ev_trace_consumption; DROP TABLE IF EXISTS ev_trace_isolation;');
  db.close();

  const ro1 = l.reopen(true);
  assert.equal(ro1.isolationPending(TRIAL, 'b1'), true, 'legacy ev_isolation still works');
  assert.equal(ro1.isolation(TRIAL).length, 1);
  assert.equal(ro1.entry(auditor, 'audit', obs.id)?.status, 'contested');
  assert.equal(ro1.render(auditor, 'audit').entries.length, 1);
  assert.ok(ro1.audit(auditor).events.some(e => e.name === 'isolation_required'));
  assert.deepEqual(ro1.audit(auditor).traceConsumption, []);
  assert.equal(ro1.readTrace(auditor, 'audit', { traceId, version: 1, field: 'result' }).status, 'ok');

  // Case 2: even older ledger missing ev_isolation too.
  db = new DatabaseSync(l.file);
  db.exec('DROP TABLE IF EXISTS ev_isolation;');
  db.close();

  const ro2 = l.reopen(true);
  assert.equal(ro2.isolationPending(TRIAL, 'b1'), false);
  assert.deepEqual(ro2.isolation(TRIAL), []);
  assert.deepEqual(ro2.audit(auditor).traceConsumption, []);
  assert.equal(ro2.readTrace(auditor, 'audit', { traceId, version: 1, field: 'result' }).status, 'ok');

  // Case 3: reopening in write mode creates missing tables via CREATE TABLE IF NOT EXISTS without ALTER.
  const rw = l.reopen(false);
  const { traceId: t2 } = l.record('c-new', 'read_note', { path: 'new.txt' }, '升级后的新原文');
  assert.equal(rw.recordTraceRead(l.solver, { traceId: t2, version: 1, field: 'result' }), 1);
  rw.taintTrace(TRIAL, t2, 'post-upgrade taint');
  assert.equal(rw.isolationPending(TRIAL, 'b1'), true);
  assert.equal(rw.confirmIsolation(TRIAL, 'b1', 'operator:test'), 1);
  assert.equal(rw.isolationPending(TRIAL, 'b1'), false);
});
