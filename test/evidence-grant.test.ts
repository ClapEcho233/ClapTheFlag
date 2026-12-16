import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { toSnapshot } from '../src/evidence/capture.js';
import type { Reader } from '../src/evidence/ledger.js';
import { MemoryAgent, type ReviewPackage, type Reviewer } from '../src/evidence/review.js';
import { EvidenceStore } from '../src/evidence/store.js';
import { mockReviewer } from '../src/offline/reviewer.js';
import { fullConfig, lab, meter, NOTE, settled, TRIAL } from './evidence-lab.js';

const supportsAll = [{ when: () => true, verdict: 'supported' as const, basis: 'synthetic rule' }];
const peerHost = { runId: 'run-2', agentSessionId: 'session-2' };
const peerSiblingHost = { runId: 'run-2x', agentSessionId: 'session-2x' };
const thirdHost = { runId: 'run-3', agentSessionId: 'session-3' };

type Lab = ReturnType<typeof lab>;

const auditorOf = (store: EvidenceStore, trialId = TRIAL): Reader =>
  ({ trialId, id: 'auditor', grantId: store.grantAccess(trialId, { readerId: 'auditor', audit: true }) });

function addPeer(l: Lab, options: { branchId?: string; workerId?: string; id?: string; workspace?: string; grantId?: string } = {}): Reader {
  const branchId = options.branchId ?? 'b2';
  const workerId = options.workerId ?? 'w2';
  const host = branchId === 'b2' ? peerHost : branchId === 'b2x' ? peerSiblingHost : thirdHost;
  l.store.registerBranch({ trialId: TRIAL, workerId, branchId, workspace: options.workspace ?? 'ws-1' });
  l.store.bindRun({ trialId: TRIAL, branchId, ...host });
  return {
    trialId: TRIAL, id: options.id ?? 'peer', workerId, branchId,
    ...(options.grantId !== undefined ? { grantId: options.grantId } : {}),
  };
}

test('T05 T34 revokeAccess isolates branches that read another worker via ask_memory entries, slices or read_trace under that grant', async t => {
  // 1. Entry-only delivery via ask_memory under a raw grant.
  {
    const l = lab(t);
    const { traceId } = l.record('c-w1', 'read_note', { path: 'note.txt' }, NOTE);
    const shared = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(l.solver, traceId, 'result', '确认改用 B 室')).id, 'test');
    const grantId = l.store.grantAccess(TRIAL, { readerId: 'peer' });
    const peer = addPeer(l, { grantId });
    const third = addPeer(l, { branchId: 'b3', workerId: 'w3', id: 'third' });
    const peerTrace = l.record('c-w2', 'read_note', { path: 'p.txt' }, '同伴记录甲\n同伴记录乙', { branchId: 'b2', host: peerHost });
    const peerShared = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(peer, peerTrace.traceId, 'result', '同伴记录甲')).id, 'test');
    const peerLater = l.store.observe(TRIAL, l.cite(peer, peerTrace.traceId, 'result', '同伴记录乙'));

    assert.equal(l.store.recordQuery(peer, [shared], []), 1);
    const auditor = auditorOf(l.store);
    assert.equal(l.store.audit(auditor).events.filter(e => e.name.startsWith('brief_')).length, 0);
    // Main-brief delta stays unaffected by pseudo-briefs.
    assert.ok(l.store.render(peer, 'main').entries.some(e => e.id === shared.id));

    l.store.revokeAccess(TRIAL, grantId);
    assert.equal(l.store.isolationPending(TRIAL, 'b2'), true);
    assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);
    assert.deepEqual(
      l.store.isolation(TRIAL).map(r => [r.branchId, r.entryId, r.trace, r.reason, r.confirmedAt]),
      [['b2', shared.id, null, 'access_revoked', null]],
    );
    assert.ok(!l.store.render(third, 'peer').entries.some(e => e.id === peerShared.id));
    assert.ok(!l.store.render(l.solver, 'main').entries.some(e => e.id === peerShared.id));
    assert.throws(() => l.store.share(TRIAL, peerLater.id, 'test'), /isolation/);
    assert.equal(l.store.reviews(TRIAL).length, 0);

    // Persists across read-only reopen and clears on confirmIsolation.
    assert.equal(l.reopen(true).isolationPending(TRIAL, 'b2'), true);
    const rw = l.reopen(false);
    assert.equal(rw.confirmIsolation(TRIAL, 'b2', 'operator:test'), 1);
    assert.equal(rw.isolationPending(TRIAL, 'b2'), false);
    assert.ok(rw.render(third, 'peer').entries.some(e => e.id === peerShared.id));
    assert.equal(rw.share(TRIAL, peerLater.id, 'test').scope, 'shared_ground_truth');
  }

  // 2. Raw-slice-only delivery via ask_memory (zero entries) under a raw grant.
  {
    const l = lab(t);
    const { traceId } = l.record('c-slice', 'read_note', { path: 's.txt' }, '切片原文内容');
    const grantId = l.store.grantAccess(TRIAL, { readerId: 'peer' });
    const peer = addPeer(l, { grantId });
    assert.equal(l.store.search(peer, '切片原文内容').slices.length, 1);
    assert.equal(l.store.recordQuery(peer, [], [{ traceId, version: 1, field: 'result' }]), 1);
    assert.equal(l.store.recordQuery(peer, [], [{ traceId, version: 1, field: 'result' }]), 0, 'idempotent per grant');

    l.store.revokeAccess(TRIAL, grantId);
    assert.equal(l.store.isolationPending(TRIAL, 'b2'), true);
    assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);
    assert.deepEqual(
      l.store.isolation(TRIAL).map(r => [r.branchId, r.entryId, r.trace, r.reason, r.confirmedAt]),
      [['b2', null, { traceId, version: 1, field: 'result' }, 'access_revoked', null]],
    );
    assert.equal(l.store.confirmIsolation(TRIAL, 'b2', 'operator:test'), 1);
    assert.equal(l.store.isolationPending(TRIAL, 'b2'), false);
  }

  // 3. read_trace delivery under a raw grant, plus deduplication across ask_memory slice and read_trace.
  {
    const l = lab(t);
    const { traceId } = l.record('c-raw', 'read_note', { path: 'r.txt' }, '直读原文内容');
    const shared = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(l.solver, traceId, 'result', '直读原文内容')).id, 'test');
    const grantId = l.store.grantAccess(TRIAL, { readerId: 'peer' });
    const peer = addPeer(l, { grantId });
    assert.equal(l.store.readTrace(peer, 'query', { traceId, version: 1, field: 'result' }).status, 'ok');
    assert.equal(l.store.recordTraceRead(peer, { traceId, version: 1, field: 'result' }), 1);
    assert.equal(l.store.recordTraceRead(peer, { traceId, version: 1, field: 'result' }), 0, 'idempotent repeat');

    l.store.revokeAccess(TRIAL, grantId);
    assert.equal(l.store.isolationPending(TRIAL, 'b2'), true);
    assert.deepEqual(
      l.store.isolation(TRIAL).map(r => [r.branchId, r.entryId, r.trace, r.reason]),
      [['b2', null, { traceId, version: 1, field: 'result' }, 'access_revoked']],
    );
    assert.equal(l.store.confirmIsolation(TRIAL, 'b2', 'operator:test'), 1);

    // Combined entry + ask slice + read_trace on a second grant deduplicates trace isolation to one record.
    const grant2 = l.store.grantAccess(TRIAL, { readerId: 'peer' });
    const peer2: Reader = { ...peer, grantId: grant2 };
    assert.equal(l.store.recordQuery(peer2, [shared], [{ traceId, version: 1, field: 'result' }]), 2);
    assert.equal(l.store.recordTraceRead(peer2, { traceId, version: 1, field: 'result' }), 1);
    l.store.revokeAccess(TRIAL, grant2);
    assert.equal(l.store.isolationPending(TRIAL, 'b2'), true);
    assert.equal(l.store.isolation(TRIAL).filter(r => r.confirmedAt === null).length, 2, '1 entry + 1 deduped trace');
    assert.equal(l.store.confirmIsolation(TRIAL, 'b2', 'operator:test'), 2);
    assert.equal(l.store.isolationPending(TRIAL, 'b2'), false);
    // Revoking an already-revoked grant is a no-op.
    l.store.revokeAccess(TRIAL, grant2);
    assert.equal(l.store.isolationPending(TRIAL, 'b2'), false);
  }

  // 4. Per-grant and per-branch bucketing, plus hiding from review conflict packages while isolating.
  {
    const l = lab(t);
    const { traceId } = l.record('c-bucket', 'read_note', { path: 'b.txt' }, '分桶核验原文');
    const shared = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(l.solver, traceId, 'result', '分桶核验原文')).id, 'test');
    const g1 = l.store.grantAccess(TRIAL, { readerId: 'peer' });
    const g2 = l.store.grantAccess(TRIAL, { readerId: 'peer' });
    const b2NoGrant = addPeer(l, { branchId: 'b2', workerId: 'w2', id: 'peer' });
    const b2G1: Reader = { ...b2NoGrant, grantId: g1 };
    const b2xG2 = addPeer(l, { branchId: 'b2x', workerId: 'w2', id: 'peer', grantId: g2 });

    // b2 reads without grant first, then with g1; b2x reads with g2.
    assert.equal(l.store.recordQuery(b2NoGrant, [shared], []), 1);
    assert.equal(l.store.recordQuery(b2G1, [shared], []), 1, 'separate pseudo-brief bucket per grantId');
    assert.equal(l.store.recordTraceRead(b2xG2, { traceId, version: 1, field: 'result' }), 1);

    const b2Trace = l.record('c-b2-fact', 'read_note', { path: 'f.txt' }, '待隔离共享事实', { branchId: 'b2', host: peerHost });
    const b2Shared = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(b2NoGrant, b2Trace.traceId, 'result', '待隔离共享事实')).id, 'test');

    // Revoking g1 isolates ONLY b2, NOT b2x (which used g2).
    l.store.revokeAccess(TRIAL, g1);
    assert.deepEqual([l.store.isolationPending(TRIAL, 'b2'), l.store.isolationPending(TRIAL, 'b2x')], [true, false]);

    // While b2 awaits isolation, its shared facts stay hidden from review conflict packages.
    const packages: ReviewPackage[] = [];
    const captureReviewer: Reviewer = {
      id: 'memory-agent:capture', simulated: true,
      async review(pkg) {
        packages.push(structuredClone(pkg));
        return { verdict: 'unsupported', citations: [], basis: 'synthetic', usage: { input: 1, output: 1 }, simulated: true };
      },
    };
    const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: captureReviewer, meter: meter() });
    const c1 = l.record('c-conf', 'read_note', { path: 'c.txt' }, '反证：无共享事实');
    const target = l.store.propose(l.solver, {
      kind: 'fact', topic: 'read_note/result', assertion: '不存在待隔离共享事实',
      citations: [l.cite(l.solver, c1.traceId, 'result', '反证：无共享事实')],
    });
    l.store.contest(TRIAL, target.id, { by: 'program', reason: 'synthetic conflict' });
    await agent.process(TRIAL, agent.request(TRIAL, target.id, { requester: 'worker:w1', trigger: 'conflict' }).request.id);
    assert.ok(!packages.at(-1)!.conflicts.some(c => c.entryId === b2Shared.id));

    // Revoking g2 then isolates b2x.
    l.store.revokeAccess(TRIAL, g2);
    assert.equal(l.store.isolationPending(TRIAL, 'b2x'), true);
  }
});

test('T05 T34 controls: ungranted reads, own-worker reads under a grant, and taint/withdraw semantics stay unchanged', t => {
  const l = lab(t);
  const { traceId: w1Trace } = l.record('c-w1', 'read_note', { path: 'w1.txt' }, '工作者一原文');
  const w1Shared = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(l.solver, w1Trace, 'result', '工作者一原文')).id, 'test');

  const gOwn = l.store.grantAccess(TRIAL, { readerId: 'peer' });
  const gUnused = l.store.grantAccess(TRIAL, { readerId: 'peer' });
  const gForeignReader = l.store.grantAccess(TRIAL, { readerId: 'someone-else' });
  const peerNoGrant = addPeer(l, { branchId: 'b2', workerId: 'w2', id: 'peer' });
  const peerGranted: Reader = { ...peerNoGrant, grantId: gOwn };
  const peerSibling = addPeer(l, { branchId: 'b2x', workerId: 'w2', id: 'peer' });

  const { traceId: w2Trace } = l.record('c-w2', 'read_note', { path: 'w2.txt' }, '工作者二自有原文', { branchId: 'b2', host: peerHost });
  const { traceId: w2SibTrace } = l.record('c-w2x', 'read_note', { path: 'w2x.txt' }, '同工作者他分支原文', { branchId: 'b2x', host: peerSiblingHost });
  const w2Entry = l.store.observe(TRIAL, l.cite(peerNoGrant, w2Trace, 'result', '工作者二自有原文'));
  const w2SibShared = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(peerSibling, w2SibTrace, 'result', '同工作者他分支原文')).id, 'test');

  // 1. Ungranted tool reads (and idempotent repeat with empty grant) never isolate when any grant is revoked.
  assert.equal(l.store.recordQuery(peerNoGrant, [w1Shared], []), 1);
  assert.equal(l.store.recordQuery(peerNoGrant, [w1Shared], []), 0, 'ungranted pseudo-brief deduplicates');
  assert.equal(l.store.recordTraceRead(peerNoGrant, { traceId: w2Trace, version: 1, field: 'result' }), 1);
  assert.equal(l.store.recordTraceRead(peerNoGrant, { traceId: w2Trace, version: 1, field: 'result' }), 0, 'ungranted trace read deduplicates');
  // Passing another reader's grant has access.raw === false, so it records without grant.
  assert.equal(l.store.recordQuery({ ...peerNoGrant, grantId: gForeignReader }, [w1Shared], []), 0, 'invalid grant falls into ungranted bucket');

  // 2. Own-worker entries, uncited entries, slices and read_trace under an active grant do NOT isolate on revokeAccess.
  const opNote = l.store.addOperatorNote(TRIAL, { branchId: 'b2', operator: 'alice', topic: 'room', text: '无引文人工说明', authorization: 'p-1' });
  assert.equal(l.store.recordQuery(peerGranted, [w2Entry, w2SibShared, opNote], [
    { traceId: w2Trace, version: 1, field: 'result' },
    { traceId: w2SibTrace, version: 1, field: 'result' },
  ]), 5);
  assert.equal(l.store.recordTraceRead(peerGranted, { traceId: w2Trace, version: 1, field: 'result' }), 1);
  assert.equal(l.store.recordTraceRead(peerGranted, { traceId: w2SibTrace, version: 1, field: 'result' }), 1);

  l.store.revokeAccess(TRIAL, gOwn);
  l.store.revokeAccess(TRIAL, gUnused);
  l.store.revokeAccess(TRIAL, gForeignReader);
  assert.equal(l.store.isolationPending(TRIAL, 'b2'), false);
  assert.equal(l.store.isolationPending(TRIAL, 'b2x'), false);
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);

  // 3. Mixed own-worker + cross-worker reads under one grant isolate ONLY for the cross-worker trace.
  const gMixed = l.store.grantAccess(TRIAL, { readerId: 'peer' });
  const peerMixed: Reader = { ...peerNoGrant, grantId: gMixed };
  l.store.recordTraceRead(peerMixed, { traceId: w2Trace, version: 1, field: 'result' });
  l.store.recordTraceRead(peerMixed, { traceId: w1Trace, version: 1, field: 'result' });
  l.store.revokeAccess(TRIAL, gMixed);
  assert.equal(l.store.isolationPending(TRIAL, 'b2'), true);
  assert.deepEqual(
    l.store.isolation(TRIAL).map(r => [r.branchId, r.trace?.traceId, r.reason]),
    [['b2', w1Trace, 'access_revoked']],
  );
  assert.equal(l.store.confirmIsolation(TRIAL, 'b2', 'operator:test'), 1);

  // 4. Taint and withdraw still isolate across granted and ungranted deliveries without duplication.
  l.store.taintTrace(TRIAL, w2Trace, 'own trace tainted');
  assert.equal(l.store.isolationPending(TRIAL, 'b2'), true);
  const taintPending = l.store.isolation(TRIAL).filter(r => r.confirmedAt === null);
  assert.equal(taintPending.filter(r => r.trace?.traceId === w2Trace).length, 1, 'deduped across grant_id and source');
  assert.equal(l.store.confirmIsolation(TRIAL, 'b2', 'operator:test'), taintPending.length);

  l.store.withdrawTrace(TRIAL, w1Trace, 'cross-worker trace withdrawn');
  assert.equal(l.store.isolationPending(TRIAL, 'b2'), true);
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), true, 'producer b1 also isolates on withdrawal');
  const withdrawPending = l.store.isolation(TRIAL).filter(r => r.confirmedAt === null);
  assert.equal(withdrawPending.filter(r => r.branchId === 'b2' && r.entryId === w1Shared.id).length, 1);
  assert.equal(withdrawPending.filter(r => r.branchId === 'b2' && r.trace?.traceId === w1Trace).length, 1);
  assert.equal(withdrawPending.filter(r => r.branchId === 'b1' && r.trace?.traceId === w1Trace).length, 1);

  // 5. Legacy read-only DB whose ev_trace_consumption lacks grant_id still opens and audits cleanly.
  const auditor = auditorOf(l.store);
  const db = new DatabaseSync(l.file);
  db.exec(`
    DROP TABLE ev_trace_consumption;
    CREATE TABLE ev_trace_consumption(trial_id TEXT NOT NULL REFERENCES ev_trials, reader_id TEXT NOT NULL,
      worker_id TEXT, branch_id TEXT NOT NULL REFERENCES ev_branches, trace_id TEXT NOT NULL, version INTEGER NOT NULL,
      field TEXT NOT NULL, source TEXT NOT NULL, PRIMARY KEY(branch_id, trace_id, version, field, source),
      FOREIGN KEY(trace_id, version) REFERENCES ev_traces(id, version));
    INSERT INTO ev_trace_consumption VALUES('${TRIAL}','peer','w2','b2','${w2Trace}',1,'result','read_trace');
  `);
  db.close();
  const ro = l.reopen(true);
  assert.equal(ro.isolationPending(TRIAL, 'b2'), true);
  assert.equal(ro.audit(auditor).traceConsumption.length, 1);
  assert.equal(ro.audit(auditor).traceConsumption[0]?.grantId, null);
});

test('T30 locate returns review_restricted for scrubbed empty-quote citations of withdrawn traces without relaxing other validation', t => {
  const l = lab(t);
  const SECRET = 'SYNTH_LOCATE_SECRET_4X7P';
  const KEEP = 'SYNTH_LOCATE_KEEP_9M2K';
  const EXPIRED = 'SYNTH_LOCATE_EXPIRED_5R1Q';
  const TAINTED = 'SYNTH_LOCATE_TAINTED_8D3L';

  const auditorGrant = l.store.grantAccess(TRIAL, { readerId: 'auditor', audit: true });
  const auditor: Reader = { trialId: TRIAL, id: 'auditor', grantId: auditorGrant };
  const peer = addPeer(l);

  const w1 = l.record('c-w', 'read_note', { path: SECRET }, `前缀 ${SECRET} 后缀`);
  const w2 = l.record('c-w', 'read_note', { path: SECRET }, `第二版 ${SECRET} 结尾`);
  const keep = l.record('c-keep', 'read_note', { path: 'keep.txt' }, KEEP);
  const exp = l.record('c-exp', 'read_note', { path: 'exp.txt' }, EXPIRED, { retainUntil: 100 });
  const tnt = l.record('c-tnt', 'read_note', { path: 'tnt.txt' }, TAINTED);
  const sub = l.record('c-sub', 'ctf_submit', { candidate: 'secret-cand' }, 'submitted', { allowed: ['result'] });

  const w1Cite = l.cite(l.solver, w1.traceId, 'result', SECRET, 1);
  const w2Cite = l.cite(l.solver, w2.traceId, 'result', SECRET, 2);
  const keepCite = l.cite(l.solver, keep.traceId, 'result', KEEP);
  const expCite = l.cite(l.solver, exp.traceId, 'result', EXPIRED);
  const tntCite = l.cite(l.solver, tnt.traceId, 'result', TAINTED);

  const obs = l.store.observe(TRIAL, w1Cite);
  const multi = l.store.propose(l.solver, {
    kind: 'fact', topic: 'mixed', assertion: '混合引用', citations: [w2Cite, keepCite],
  });

  l.store.taintTrace(TRIAL, tnt.traceId, 'tainted only');
  l.at(100);
  assert.equal(l.store.purgeExpired(TRIAL), 1);
  l.store.withdrawTrace(TRIAL, w1.traceId, 'withdrawn for locate test');
  l.store.withdrawTrace(TRIAL, sub.traceId, 'withdrawn submit trace');

  // Scrubbed citations taken directly from store entries have empty quotes.
  const scrubbedObsCite = l.store.entry(auditor, 'audit', obs.id)!.citations[0]!;
  const [scrubbedMultiW, keptMultiCite] = l.store.entry(auditor, 'audit', multi.id)!.citations;
  assert.equal(scrubbedObsCite.quote, '');
  assert.equal(scrubbedMultiW!.quote, '');
  assert.equal(keptMultiCite!.quote, KEEP);

  // Passing scrubbed withdrawn citations verbatim to locate returns review_restricted (never throws).
  assert.deepEqual(l.store.locate(auditor, 'audit', scrubbedObsCite), { ok: false, reason: 'review_restricted' });
  assert.deepEqual(l.store.locate(auditor, 'audit', scrubbedMultiW!), { ok: false, reason: 'review_restricted' });
  assert.deepEqual(l.store.locate(l.solver, 'query', scrubbedObsCite), { ok: false, reason: 'review_restricted' });
  assert.equal(l.store.locate(auditor, 'audit', keptMultiCite!).ok, true);

  // Permission and risk checks still run on scrubbed withdrawn citations.
  assert.deepEqual(l.store.locate({ trialId: TRIAL, id: 'auditor' }, 'audit', scrubbedObsCite), { ok: false, reason: 'not_visible' });
  assert.deepEqual(l.store.locate(peer, 'query', scrubbedObsCite), { ok: false, reason: 'not_visible' });
  assert.deepEqual(
    l.store.locate(auditor, 'audit', { traceId: sub.traceId, version: 1, field: 'arguments', start: 0, end: 2, quote: '' }),
    { ok: false, reason: 'field_missing' },
  );

  // Read-only reopen behaves identically.
  const ro = l.reopen(true);
  assert.deepEqual(ro.locate(auditor, 'audit', scrubbedObsCite), { ok: false, reason: 'review_restricted' });
  assert.deepEqual(ro.locate(l.solver, 'query', scrubbedObsCite), { ok: false, reason: 'review_restricted' });

  // Expired citations with scrubbed empty quotes also return review_restricted (subject to permission checks).
  assert.deepEqual(l.store.locate(auditor, 'audit', { ...expCite, quote: '' }), { ok: false, reason: 'review_restricted' });
  assert.deepEqual(l.store.locate(l.solver, 'query', { ...expCite, quote: '' }), { ok: false, reason: 'review_restricted' });
  assert.deepEqual(l.store.locate(peer, 'query', { ...expCite, quote: '' }), { ok: false, reason: 'not_visible' });

  // Controls: empty quote is STILL rejected for every non-withdrawn/non-expired trace and malformed input.
  const rw = l.reopen(false);
  assert.throws(() => rw.locate(auditor, 'audit', { ...keepCite, quote: '' }), /Invalid citation/);
  assert.throws(() => rw.locate(l.solver, 'query', { ...keepCite, quote: '' }), /Invalid citation/);
  assert.throws(() => rw.locate(auditor, 'audit', { ...tntCite, quote: '' }), /Invalid citation/);
  assert.throws(() => rw.locate(auditor, 'audit', { ...w1Cite, version: 99, quote: '' }), /Invalid citation/);
  assert.throws(() => rw.locate(auditor, 'audit', { ...w1Cite, traceId: 'no-such-trace', quote: '' }), /Invalid citation/);
  assert.throws(() => rw.locate(auditor, 'audit', { ...scrubbedObsCite, extra: 1 }), /Invalid citation/);
  assert.throws(() => rw.locate(auditor, 'audit', { ...scrubbedObsCite, version: 0 }), /Invalid citation/);
  assert.throws(() => rw.locate(auditor, 'audit', { ...scrubbedObsCite, start: 1.5 }), /Invalid citation/);

  // Controls: foreign-trial withdrawn trace still rejects empty quote (no cross-trial probe).
  rw.registerTrial({ trialId: 'trial-other', jobId: 'job-other' });
  rw.registerBranch({ trialId: 'trial-other', workerId: 'w9', branchId: 'b9', workspace: 'ws-9' });
  rw.bindRun({ trialId: 'trial-other', branchId: 'b9', runId: 'run-9', agentSessionId: 'session-9' });
  const foreign = l.record('c-foreign', 'read_note', { path: 'f.txt' }, '外试验原文',
    { trialId: 'trial-other', branchId: 'b9', host: { runId: 'run-9', agentSessionId: 'session-9' } });
  rw.withdrawTrace('trial-other', foreign.traceId, 'foreign withdrawn');
  assert.throws(
    () => rw.locate(auditor, 'audit', { traceId: foreign.traceId, version: 1, field: 'result', start: 0, end: 6, quote: '' }),
    /Invalid citation/,
  );

  // Controls: observe, propose and restore still reject empty-quote scrubbed citations.
  assert.throws(() => rw.observe(TRIAL, scrubbedObsCite), /Invalid citation/);
  assert.throws(
    () => rw.propose(l.solver, { kind: 'note', topic: 't', assertion: '重提', citations: [scrubbedObsCite] }),
    /Invalid citation/,
  );
  const sup = rw.observe(TRIAL, keepCite);
  rw.supersede(TRIAL, sup.id, { by: 'program', reason: 'test' });
  assert.throws(() => rw.restore(TRIAL, sup.id, { by: 'w1', citations: [scrubbedObsCite] }), /Invalid citation/);

  // Withdrawn + stale workspace / tainted still report stale_workspace / tainted for solver.
  rw.setWorkspace(TRIAL, 'b1', 'ws-2');
  assert.deepEqual(rw.locate(l.solver, 'query', scrubbedObsCite), { ok: false, reason: 'stale_workspace' });
  assert.deepEqual(rw.locate(auditor, 'audit', scrubbedObsCite), { ok: false, reason: 'review_restricted' });
  rw.taintTrace(TRIAL, w1.traceId, 'also tainted');
  assert.deepEqual(rw.locate(l.solver, 'query', scrubbedObsCite), { ok: false, reason: 'tainted' });
  assert.deepEqual(rw.locate(auditor, 'audit', scrubbedObsCite), { ok: false, reason: 'review_restricted' });
});

test('T30 secure_delete zeroes freed pages so withdrawn raw text disappears from SQLite file bytes while kept text remains', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'evidence-secure-'));
  const file = join(dir, 'evidence.sqlite');
  let now = 0;
  const clock = () => now;
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const INLINE_ARG = 'SYNTH_SECURE_INLINE_ARG_9K4M2P7X';
  const INLINE_RES = 'SYNTH_SECURE_INLINE_RES_7H6C1F8D';
  const OVERFLOW_RES = 'SYNTH_SECURE_OVERFLOW_3Q8W5R1Z';
  const KEEP_TEXT = 'SYNTH_SECURE_KEEP_6N2V8B4T';

  const solver: Reader = { trialId: TRIAL, id: 'solver-1', workerId: 'w1', branchId: 'b1' };
  const record = (store: EvidenceStore, callId: string, args: unknown, text: string) =>
    store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, toSnapshot(settled(callId, 'read_note', args, text), ['arguments', 'result']));
  const cite = (store: EvidenceStore, traceId: string, field: 'arguments' | 'result', quote: string) => {
    const [found] = store.suggest(solver, 'query', { traceId, version: 1, field }, quote);
    assert.ok(found, 'quote not found: ' + quote);
    return found;
  };

  let store = new EvidenceStore(file, { now: clock });
  store.registerTrial({ trialId: TRIAL, jobId: 'job-secure' });
  store.registerBranch({ trialId: TRIAL, workerId: 'w1', branchId: 'b1', workspace: 'ws-1' });
  store.bindRun({ trialId: TRIAL, branchId: 'b1', runId: 'run-1', agentSessionId: 'session-1' });
  const auditor = auditorOf(store);

  const largeBody = 'PADDING_HEAD_'.repeat(300) + OVERFLOW_RES + '_PADDING_TAIL_'.repeat(300);
  const inlineTrace = record(store, 'c-inline', { path: INLINE_ARG }, `行内 ${INLINE_RES} 内容`);
  const overflowTrace = record(store, 'c-overflow', { path: 'big.txt' }, largeBody);
  const keepTrace = record(store, 'c-keep', { path: 'keep.txt' }, `保留 ${KEEP_TEXT} 内容`);

  const argCite = cite(store, inlineTrace.traceId, 'arguments', INLINE_ARG);
  const resCite = cite(store, inlineTrace.traceId, 'result', INLINE_RES);
  const ovfCite = cite(store, overflowTrace.traceId, 'result', OVERFLOW_RES);
  const keepCite = cite(store, keepTrace.traceId, 'result', KEEP_TEXT);

  store.observe(TRIAL, argCite);
  store.observe(TRIAL, resCite);
  store.observe(TRIAL, ovfCite);
  store.observe(TRIAL, keepCite);

  const claim = store.propose(solver, { kind: 'fact', topic: 'sec', assertion: '模型结论：核对完成', citations: [resCite, ovfCite] });
  const agent = new MemoryAgent(store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });
  await agent.process(TRIAL, agent.request(TRIAL, claim.id, { requester: 'worker:w1' }).request.id);

  // Materialize text into stored briefs as well (including one deleted before withdrawal).
  store.issueBrief(solver, 'main');
  const deletedBrief = store.issueBrief(solver, 'compaction');
  store.deleteBrief(TRIAL, deletedBrief.id!);
  store.issueBrief(solver, 'compaction');
  store.issueBrief(auditor, 'audit');
  store.close();

  // Sanity check: all four synthetic markers exist on disk before withdrawal.
  const before = readFileSync(file);
  for (const marker of [INLINE_ARG, INLINE_RES, OVERFLOW_RES, KEEP_TEXT]) {
    assert.equal(before.includes(Buffer.from(marker, 'utf8')), true, `${marker} should be persisted before withdrawal`);
  }

  // Reopen writable, withdraw both traces, and close cleanly before byte-scanning disk files.
  now = 5000;
  store = new EvidenceStore(file, { now: clock });
  store.withdrawTrace(TRIAL, inlineTrace.traceId, 'consent withdrawn inline');
  store.withdrawTrace(TRIAL, overflowTrace.traceId, 'consent withdrawn overflow');
  store.close();

  // Scan raw bytes of the database file plus any -wal / -journal sidecars.
  const files = [file, `${file}-wal`, `${file}-journal`].filter(p => existsSync(p));
  assert.ok(files.includes(file), 'main sqlite file exists');
  for (const path of files) {
    const raw = readFileSync(path);
    for (const secret of [INLINE_ARG, INLINE_RES, OVERFLOW_RES]) {
      assert.equal(raw.includes(Buffer.from(secret, 'utf8')), false, `${secret} leaked in raw bytes of ${path}`);
    }
  }

  // Control: unrelated kept text still exists on disk and stays readable on read-only reopen.
  assert.equal(readFileSync(file).includes(Buffer.from(KEEP_TEXT, 'utf8')), true, 'kept text remains in sqlite file');
  const ro = new EvidenceStore(file, { now: clock, readOnly: true });
  try {
    const read = ro.readTrace(auditor, 'audit', { traceId: keepTrace.traceId, version: 1, field: 'result' });
    assert.ok(read.status === 'ok' && read.text.includes(KEEP_TEXT));
    assert.equal(ro.locate(auditor, 'audit', keepCite).ok, true);
  } finally {
    ro.close();
  }
});
