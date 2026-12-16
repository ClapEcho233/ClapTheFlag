import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import type { Reader } from '../src/evidence/ledger.js';
import { MemoryAgent } from '../src/evidence/review.js';
import { mockReviewer } from '../src/offline/reviewer.js';
import { fullConfig, lab, meter, TRIAL } from './evidence-lab.js';

const supportsAll = [{ when: () => true, verdict: 'supported' as const, basis: 'synthetic rule' }];
const peerHost = { runId: 'run-2', agentSessionId: 'session-2' };
const cleanHost = { runId: 'run-c', agentSessionId: 'session-c' };

type Lab = ReturnType<typeof lab>;

const auditorOf = (l: Lab): Reader =>
  ({ trialId: TRIAL, id: 'auditor', grantId: l.store.grantAccess(TRIAL, { readerId: 'auditor', audit: true }) });

function addPeer(l: Lab, workspace = 'ws-1', grantId?: string): Reader {
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b2', ...peerHost });
  return { trialId: TRIAL, id: 'peer', workerId: 'w2', branchId: 'b2', ...(grantId ? { grantId } : {}) };
}

function addClean(l: Lab): Reader {
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w1', branchId: 'b1-clean', workspace: 'ws-1', parent: 'b1' });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b1-clean', ...cleanHost });
  return { trialId: TRIAL, id: 'solver-clean', workerId: 'w1', branchId: 'b1-clean' };
}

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

test('T05 T34 producer branch isolates on taint and withdraw without any brief or memory-tool read; untouched branch stays clear', t => {
  const l = lab(t);
  const peer = addPeer(l);
  const clean = addClean(l);
  const auditor = auditorOf(l);

  const SECRET_TAINT = 'SYNTH_PROD_TAINT_7A1B';
  const SECRET_WITHDRAW = 'SYNTH_PROD_WITHDRAW_8C2D';
  const SECRET_ARGS = 'SYNTH_PROD_ARGS_ONLY_9E3F';

  const tClean = l.record('c-clean', 'list_dir', { path: '.' }, 'clean-a.txt\nclean-b.txt');
  const sharedY = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(l.solver, tClean.traceId, 'result', 'clean-a.txt')).id, 'test');
  const laterZ = l.store.observe(TRIAL, l.cite(l.solver, tClean.traceId, 'result', 'clean-b.txt'));

  // Traces produced by b1 that are NEVER read via any brief, ask_memory or read_trace.
  const tTaint = l.record('c-taint', 'read_note', { path: 'taint.txt' }, `结果 ${SECRET_TAINT}`);
  const tWithdraw = l.record('c-withdraw', 'read_note', { path: 'withdraw.txt' }, `结果 ${SECRET_WITHDRAW}`);
  const tArgsOnly = l.record('c-args', 'read_note', { path: SECRET_ARGS }, 'unretained output', { allowed: ['arguments'] });
  const tNoneStored = l.record('c-none', 'read_note', { path: 'none.txt' }, 'unretained output', { allowed: [] });

  assert.equal(l.store.audit(auditor).consumption.length, 0);
  assert.equal(l.store.audit(auditor).traceConsumption.length, 0);
  assert.ok(l.store.facts(peer, 'peer').some(e => e.id === sharedY.id));
  assert.ok(l.store.facts(clean, 'cleanroom').some(e => e.id === sharedY.id));

  // 1. Tainting tTaint isolates producer b1 only; untouched b2 and b1-clean stay un-isolated.
  l.store.taintTrace(TRIAL, tTaint.traceId, 'producer trace tainted');
  assert.deepEqual(
    [l.store.isolationPending(TRIAL, 'b1'), l.store.isolationPending(TRIAL, 'b2'), l.store.isolationPending(TRIAL, 'b1-clean')],
    [true, false, false],
  );
  assert.deepEqual(
    l.store.isolation(TRIAL).filter(r => r.confirmedAt === null).map(r => [r.branchId, r.entryId, r.trace, r.reason]),
    [['b1', null, { traceId: tTaint.traceId, version: 1, field: 'result' }, 'tainted_trace']],
  );
  assert.ok(!l.store.facts(peer, 'peer').some(e => e.id === sharedY.id), 'isolating producer is hidden from peer');
  assert.ok(!l.store.facts(clean, 'cleanroom').some(e => e.id === sharedY.id), 'isolating producer is hidden from cleanroom');
  assert.throws(() => l.store.share(TRIAL, laterZ.id, 'test'), /isolation/);
  assert.equal(l.store.reviews(TRIAL).length, 0);
  const taintEvent = l.store.audit(auditor).events.filter(e => e.name === 'isolation_required').at(-1);
  assert.deepEqual(taintEvent?.details, {
    branchId: 'b1', reason: 'tainted_trace', entries: [],
    traces: [{ traceId: tTaint.traceId, version: 1, field: 'result' }],
  });
  assert.ok(!JSON.stringify(taintEvent).includes(SECRET_TAINT));

  assert.equal(l.store.confirmIsolation(TRIAL, 'b1', 'operator:test'), 1);
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);
  assert.ok(l.store.facts(peer, 'peer').some(e => e.id === sharedY.id));
  assert.ok(l.store.facts(clean, 'cleanroom').some(e => e.id === sharedY.id));

  // 2. Withdrawing tWithdraw isolates producer b1 only, scrubs raw text, and leaves zero raw text in events.
  l.store.withdrawTrace(TRIAL, tWithdraw.traceId, 'producer trace withdrawn');
  assert.deepEqual(
    [l.store.isolationPending(TRIAL, 'b1'), l.store.isolationPending(TRIAL, 'b2'), l.store.isolationPending(TRIAL, 'b1-clean')],
    [true, false, false],
  );
  assert.deepEqual(
    l.store.isolation(TRIAL).filter(r => r.confirmedAt === null).map(r => [r.branchId, r.entryId, r.trace, r.reason]),
    [['b1', null, { traceId: tWithdraw.traceId, version: 1, field: 'result' }, 'basis_withdrawn']],
  );
  assert.deepEqual(scanEvTables(l.file, SECRET_WITHDRAW), []);
  assert.ok(!l.store.facts(peer, 'peer').some(e => e.id === sharedY.id));
  assert.equal(l.store.confirmIsolation(TRIAL, 'b1', 'operator:test'), 1);
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);
  assert.equal(l.store.share(TRIAL, laterZ.id, 'test').scope, 'shared_ground_truth');

  // 3. Arguments-only trace uses the actually archived 'arguments' field.
  l.store.taintTrace(TRIAL, tArgsOnly.traceId, 'args-only trace tainted');
  assert.deepEqual(
    l.store.isolation(TRIAL).filter(r => r.confirmedAt === null).map(r => [r.branchId, r.trace, r.reason]),
    [['b1', { traceId: tArgsOnly.traceId, version: 1, field: 'arguments' }, 'tainted_trace']],
  );
  assert.equal(l.store.isolationPending(TRIAL, 'b2'), false);
  assert.equal(l.store.confirmIsolation(TRIAL, 'b1', 'operator:test'), 1);

  // 4. Trace with neither field retained still isolates producer b1 (fallback 'result' represents the whole call).
  l.store.withdrawTrace(TRIAL, tNoneStored.traceId, 'unretained trace withdrawn');
  assert.deepEqual(
    l.store.isolation(TRIAL).filter(r => r.confirmedAt === null).map(r => [r.branchId, r.trace, r.reason]),
    [['b1', { traceId: tNoneStored.traceId, version: 1, field: 'result' }, 'basis_withdrawn']],
  );
  assert.equal(l.store.isolationPending(TRIAL, 'b2'), false);
  assert.equal(l.store.confirmIsolation(TRIAL, 'b1', 'operator:test'), 1);
  assert.equal(l.store.reviews(TRIAL).length, 0);
});

test('T05 T34 non-producing branch consuming only a restored revision on clean evidence does not isolate for model entries; program observations still depend on origin', async t => {
  // Model-authored entry moved via restore onto clean t2: b1 (producer of t1) isolates, b2 (consumer of rev 5 only) does NOT.
  for (const op of ['taint', 'withdraw'] as const) {
    const l = lab(t);
    const peer = addPeer(l);
    const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });

    const t1 = l.record('c-t1', 'read_note', { path: 'a.txt' }, 'SYNTH_MOVED_SRC_1');
    const t2 = l.record('c-t2', 'read_note', { path: 'b.txt' }, 'SYNTH_MOVED_CLEAN_2');
    const claim = l.store.propose(l.solver, {
      kind: 'fact', topic: 'room', assertion: '模型结论：改挂干净轨迹',
      citations: [l.cite(l.solver, t1.traceId, 'result', 'SYNTH_MOVED_SRC_1')],
    });
    l.store.supersede(TRIAL, claim.id, { by: 'program', reason: 'switch basis' });
    l.store.restore(TRIAL, claim.id, { by: 'w1', citations: [l.cite(l.solver, t2.traceId, 'result', 'SYNTH_MOVED_CLEAN_2')] });
    await agent.process(TRIAL, agent.request(TRIAL, claim.id, { requester: 'worker:w1' }).request.id);
    const shared = l.store.share(TRIAL, claim.id, 'test');

    // b2 consumes ONLY rev 5 (citing t2) via both submitted brief and ask_memory.
    const peerBrief = l.store.issueBrief(peer, 'peer');
    assert.deepEqual(peerBrief.entries, [{ id: claim.id, rev: shared.rev }]);
    l.store.markBrief(TRIAL, peerBrief.id!, 'submitted');
    assert.equal(l.store.recordQuery(peer, [{ id: claim.id, rev: shared.rev }], []), 1);

    if (op === 'taint') l.store.taintTrace(TRIAL, t1.traceId, 'taint old source');
    else l.store.withdrawTrace(TRIAL, t1.traceId, 'withdraw old source');

    assert.equal(l.store.isolationPending(TRIAL, 'b1'), true, `${op}: producer b1 must isolate`);
    assert.equal(l.store.isolationPending(TRIAL, 'b2'), false, `${op}: non-producing b2 consuming moved model entry must NOT isolate`);
    assert.deepEqual(
      l.store.isolation(TRIAL).map(r => [r.branchId, r.entryId, r.trace?.traceId, r.reason]),
      [['b1', null, t1.traceId, op === 'taint' ? 'tainted_trace' : 'basis_withdrawn']],
    );
    assert.deepEqual(l.store.notices(peer), []);
    assert.equal(l.store.confirmIsolation(TRIAL, 'b1', 'operator:test'), 1);
    assert.deepEqual(l.store.facts(peer, 'peer').map(e => e.id), [claim.id]);
  }

  // Program observation moved onto clean t2: §5.2 origin dependency still requires b2 to isolate too.
  for (const op of ['taint', 'withdraw'] as const) {
    const l = lab(t);
    const peer = addPeer(l);
    const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });

    const t1 = l.record('c-t1', 'read_note', { path: 'a.txt' }, 'SYNTH_PROG_SRC_1');
    const t2 = l.record('c-t2', 'read_note', { path: 'b.txt' }, 'SYNTH_PROG_CLEAN_2');
    const obs = l.store.observe(TRIAL, l.cite(l.solver, t1.traceId, 'result', 'SYNTH_PROG_SRC_1'));
    l.store.supersede(TRIAL, obs.id, { by: 'program', reason: 'switch basis' });
    l.store.restore(TRIAL, obs.id, { by: 'w1', citations: [l.cite(l.solver, t2.traceId, 'result', 'SYNTH_PROG_CLEAN_2')] });
    await agent.process(TRIAL, agent.request(TRIAL, obs.id, { requester: 'worker:w1' }).request.id);
    const shared = l.store.share(TRIAL, obs.id, 'test');

    assert.equal(l.store.recordQuery(peer, [{ id: obs.id, rev: shared.rev }], []), 1);
    if (op === 'taint') l.store.taintTrace(TRIAL, t1.traceId, 'taint program origin');
    else l.store.withdrawTrace(TRIAL, t1.traceId, 'withdraw program origin');

    assert.equal(l.store.isolationPending(TRIAL, 'b1'), true, `${op}: producer b1 isolates`);
    assert.equal(l.store.isolationPending(TRIAL, 'b2'), true, `${op}: program observation origin rule still isolates b2`);
  }
});

test('T05 T34 controls: ordinary contest/supersede and revokeAccess never isolate the producing branch', async t => {
  const l = lab(t);
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });

  const t1 = l.record('c-ord', 'read_note', { path: 'ord.txt' }, 'SYNTH_ORD_A\nSYNTH_ORD_B');
  const obs = l.store.observe(TRIAL, l.cite(l.solver, t1.traceId, 'result', 'SYNTH_ORD_A'));
  const claim = l.store.propose(l.solver, {
    kind: 'fact', topic: 'room', assertion: '普通核验结论',
    citations: [l.cite(l.solver, t1.traceId, 'result', 'SYNTH_ORD_B')],
  });
  await agent.process(TRIAL, agent.request(TRIAL, claim.id, { requester: 'worker:w1' }).request.id);
  const shared = l.store.share(TRIAL, claim.id, 'test');

  const brief = l.store.issueBrief(l.solver, 'main');
  l.store.markBrief(TRIAL, brief.id!, 'submitted');
  l.store.recordQuery(l.solver, [obs, shared], [{ traceId: t1.traceId, version: 1, field: 'result' }]);
  l.store.recordTraceRead(l.solver, { traceId: t1.traceId, version: 1, field: 'result' });

  // Ordinary contest and supersede notify, never isolate the producer.
  l.store.contest(TRIAL, obs.id, { by: 'program', reason: 'ordinary contest' });
  l.store.supersede(TRIAL, obs.id, { by: 'program', reason: 'ordinary supersede' });
  l.store.supersede(TRIAL, shared.id, { by: 'program', reason: 'ordinary replace' });
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);
  assert.deepEqual(l.store.isolation(TRIAL), []);
  assert.equal(l.store.notices(l.solver).length, 3);

  // revokeAccess on a cross-worker reader isolates only that reader (b2), never producer b1.
  const t2 = l.record('c-grant', 'read_note', { path: 'grant.txt' }, 'SYNTH_GRANT_RAW');
  const obs2 = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(l.solver, t2.traceId, 'result', 'SYNTH_GRANT_RAW')).id, 'test');
  const peerGrant = l.store.grantAccess(TRIAL, { readerId: 'peer' });
  const peer = addPeer(l, 'ws-1', peerGrant);
  const peerBrief = l.store.issueBrief(peer, 'peer');
  l.store.markBrief(TRIAL, peerBrief.id!, 'submitted');
  l.store.recordQuery(peer, [obs2], [{ traceId: t2.traceId, version: 1, field: 'result' }]);
  l.store.recordTraceRead(peer, { traceId: t2.traceId, version: 1, field: 'result' });

  l.store.revokeAccess(TRIAL, peerGrant);
  assert.deepEqual([l.store.isolationPending(TRIAL, 'b1'), l.store.isolationPending(TRIAL, 'b2')], [false, true]);

  // Revoking a grant held by b1 itself for its own traces does not isolate b1 either.
  const ownGrant = l.store.grantAccess(TRIAL, { readerId: l.solver.id });
  const solverGranted: Reader = { ...l.solver, grantId: ownGrant };
  l.store.recordTraceRead(solverGranted, { traceId: t2.traceId, version: 1, field: 'result' });
  l.store.revokeAccess(TRIAL, ownGrant);
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);
});

test('T05 T30 T34 repeated taint/withdraw and legacy backfill do not duplicate producer isolation or reopen confirmed isolation', async t => {
  // 1. Multi-version trace: repeated taint and withdraw before/after confirmation never duplicate or reopen.
  {
    const l = lab(t);
    const auditor = auditorOf(l);
    const v1 = l.record('c-multi', 'read_note', { path: 'm.txt' }, 'SYNTH_MULTI_V1');
    const v2 = l.record('c-multi', 'read_note', { path: 'm.txt' }, 'SYNTH_MULTI_V2');
    assert.equal(v1.traceId, v2.traceId);
    assert.deepEqual([v1.version, v2.version], [1, 2]);

    l.at(100);
    l.store.taintTrace(TRIAL, v1.traceId, 'first taint');
    assert.equal(l.store.isolationPending(TRIAL, 'b1'), true);
    assert.deepEqual(
      l.store.isolation(TRIAL).map(r => [r.branchId, r.trace?.version, r.trace?.field, r.reason]),
      [
        ['b1', 1, 'result', 'tainted_trace'],
        ['b1', 2, 'result', 'tainted_trace'],
      ],
    );
    assert.equal(l.store.audit(auditor).events.filter(e => e.name === 'isolation_required').length, 1);

    // Repeat taint while pending: no-op.
    const auditBeforeRepeatTaint = l.store.audit(auditor);
    l.at(200);
    l.store.taintTrace(TRIAL, v1.traceId, 'second taint');
    assert.equal(l.store.isolation(TRIAL).length, 2);
    assert.equal(l.store.audit(auditor).events.length, auditBeforeRepeatTaint.events.length);

    // Confirm and repeat taint: must NOT reopen.
    assert.equal(l.store.confirmIsolation(TRIAL, 'b1', 'operator:test'), 2);
    assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);
    l.at(300);
    l.store.taintTrace(TRIAL, v1.traceId, 'third taint after confirm');
    assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);
    assert.equal(l.store.isolation(TRIAL).length, 2);

    // Withdraw on the same trace uses a distinct reason ('basis_withdrawn'), isolating both versions once.
    l.at(400);
    l.store.withdrawTrace(TRIAL, v1.traceId, 'first withdraw');
    assert.equal(l.store.isolationPending(TRIAL, 'b1'), true);
    assert.equal(l.store.isolation(TRIAL).filter(r => r.confirmedAt === null).length, 2);

    const observer = new DatabaseSync(l.file, { readOnly: true });
    t.after(() => observer.close());
    const dvPending = Number(observer.prepare('PRAGMA data_version').get()!.data_version);
    const trialPending = observer.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL)!;

    // Repeat withdraw while pending: true zero-write no-op.
    l.at(500);
    l.store.withdrawTrace(TRIAL, v1.traceId, 'repeat withdraw pending');
    assert.equal(Number(observer.prepare('PRAGMA data_version').get()!.data_version), dvPending);
    assert.deepEqual(observer.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL), trialPending);

    // Confirm and repeat withdraw: stays confirmed and true zero-write no-op.
    assert.equal(l.store.confirmIsolation(TRIAL, 'b1', 'operator:test'), 2);
    assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);
    const dvConfirmed = Number(observer.prepare('PRAGMA data_version').get()!.data_version);
    const trialConfirmed = observer.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL)!;
    l.at(600);
    l.store.withdrawTrace(TRIAL, v1.traceId, 'repeat withdraw after confirm');
    assert.equal(Number(observer.prepare('PRAGMA data_version').get()!.data_version), dvConfirmed);
    assert.deepEqual(observer.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL), trialConfirmed);
    assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);
    assert.equal(l.store.isolation(TRIAL).length, 4);
  }

  // 2. Producer that also consumed the same trace via read_trace gets ONE deduped ev_trace_isolation record, not two.
  {
    const l = lab(t);
    const auditor = auditorOf(l);
    const t1 = l.record('c-both', 'read_note', { path: 'both.txt' }, 'SYNTH_BOTH_PATH');
    assert.equal(l.store.recordTraceRead(l.solver, { traceId: t1.traceId, version: 1, field: 'result' }), 1);
    l.store.taintTrace(TRIAL, t1.traceId, 'taint both');
    assert.equal(l.store.isolation(TRIAL).length, 1);
    assert.equal(l.store.audit(auditor).events.filter(e => e.name === 'isolation_required').length, 1);
    assert.equal(l.store.confirmIsolation(TRIAL, 'b1', 'operator:test'), 1);

    l.store.withdrawTrace(TRIAL, t1.traceId, 'withdraw both');
    assert.equal(l.store.isolation(TRIAL).filter(r => r.confirmedAt === null).length, 1);
    assert.equal(l.store.audit(auditor).events.filter(e => e.name === 'isolation_required').length, 2);
    assert.equal(l.store.confirmIsolation(TRIAL, 'b1', 'operator:test'), 1);
  }

  // 3. Legacy already-withdrawn, already-scrubbed ledger with zero active entries still backfills missing producer isolation once, then zero-writes.
  {
    const l = lab(t);
    const auditor = auditorOf(l);
    const v1 = l.record('c-leg-only', 'read_note', { path: 'leg.txt' }, 'SYNTH_LEG_V1');
    const v2 = l.record('c-leg-only', 'read_note', { path: 'leg.txt' }, 'SYNTH_LEG_V2');
    // Simulate a legacy already-withdrawn, already-scrubbed ledger with no ev_trace_isolation rows.
    const rawDb = new DatabaseSync(l.file);
    try {
      rawDb.prepare('UPDATE ev_traces SET withdrawn=? WHERE id=?').run('legacy withdraw', v1.traceId);
      rawDb.prepare('UPDATE ev_fields SET text=NULL, purged_at=? WHERE trace_id=?').run(1000, v1.traceId);
    } finally {
      rawDb.close();
    }

    const rw = l.reopen(false);
    assert.equal(rw.isolationPending(TRIAL, 'b1'), false);
    l.at(2000);
    rw.withdrawTrace(TRIAL, v1.traceId, 'backfill missing producer isolation');
    assert.equal(rw.isolationPending(TRIAL, 'b1'), true, 'legacy backfill must not skip missing producer isolation');
    assert.deepEqual(
      rw.isolation(TRIAL).map(r => [r.branchId, r.entryId, r.trace, r.reason, r.confirmedAt]),
      [
        ['b1', null, { traceId: v1.traceId, version: 1, field: 'result' }, 'basis_withdrawn', null],
        ['b1', null, { traceId: v2.traceId, version: 2, field: 'result' }, 'basis_withdrawn', null],
      ],
    );
    assert.equal(rw.audit(auditor).events.filter(e => e.name === 'trace_scrubbed').length, 0, 'no empty trace_scrubbed emitted');
    assert.equal(rw.audit(auditor).events.filter(e => e.name === 'isolation_required').length, 1);

    const observer = new DatabaseSync(l.file, { readOnly: true });
    t.after(() => observer.close());
    const dvAfterBackfill = Number(observer.prepare('PRAGMA data_version').get()!.data_version);
    const trialAfterBackfill = observer.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL)!;

    // Repeat before confirming -> true zero write.
    l.at(3000);
    rw.withdrawTrace(TRIAL, v1.traceId, 'repeat pending backfill');
    assert.equal(Number(observer.prepare('PRAGMA data_version').get()!.data_version), dvAfterBackfill);
    assert.deepEqual(observer.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL), trialAfterBackfill);

    // Confirm and repeat -> true zero write and confirmed isolation stays closed.
    assert.equal(rw.confirmIsolation(TRIAL, 'b1', 'operator:test'), 2);
    assert.equal(rw.isolationPending(TRIAL, 'b1'), false);
    const dvConfirmed = Number(observer.prepare('PRAGMA data_version').get()!.data_version);
    const trialConfirmed = observer.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL)!;
    l.at(4000);
    rw.withdrawTrace(TRIAL, v1.traceId, 'repeat confirmed backfill');
    assert.equal(Number(observer.prepare('PRAGMA data_version').get()!.data_version), dvConfirmed);
    assert.deepEqual(observer.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL), trialConfirmed);
    assert.equal(rw.isolationPending(TRIAL, 'b1'), false);
  }

  // 4. Legacy backfill where producer isolation is ALREADY confirmed does not reopen b1 while still isolating b2's newly invalidated entry.
  {
    const l = lab(t);
    const peer = addPeer(l);
    const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });

    const t1 = l.record('c-t1', 'read_note', { path: 'a.txt' }, 'SYNTH_CONFIRMED_PROD_1');
    const t2 = l.record('c-t2', 'read_note', { path: 'b.txt' }, 'SYNTH_CONFIRMED_PROD_2');
    const obs = l.store.observe(TRIAL, l.cite(l.solver, t1.traceId, 'result', 'SYNTH_CONFIRMED_PROD_1'));
    l.store.supersede(TRIAL, obs.id, { by: 'program', reason: 'replaced' });
    l.store.restore(TRIAL, obs.id, { by: 'w1', citations: [l.cite(l.solver, t2.traceId, 'result', 'SYNTH_CONFIRMED_PROD_2')] });
    await agent.process(TRIAL, agent.request(TRIAL, obs.id, { requester: 'worker:w1' }).request.id);
    const shared = l.store.share(TRIAL, obs.id, 'test');
    assert.equal(l.store.recordQuery(peer, [{ id: obs.id, rev: shared.rev }], []), 1);

    const scrubbed = '调用 read_note（c-t1）以 success 结束，返回含原文（已因撤回留存授权清除）';
    const rawDb = new DatabaseSync(l.file);
    try {
      rawDb.prepare('UPDATE ev_traces SET withdrawn=? WHERE id=?').run('legacy reason', t1.traceId);
      rawDb.prepare('UPDATE ev_fields SET text=NULL, purged_at=? WHERE trace_id=?').run(1000, t1.traceId);
      for (const r of rawDb.prepare('SELECT id,rev,data FROM ev_entries WHERE trial_id=?').all(TRIAL)) {
        const e = JSON.parse(String(r.data)) as { assertion: string; citations: { traceId: string; quote: string }[] };
        e.assertion = scrubbed;
        e.citations = e.citations.map(c => c.traceId === t1.traceId ? { ...c, quote: '' } : c);
        rawDb.prepare('UPDATE ev_entries SET data=? WHERE id=? AND rev=?').run(JSON.stringify(e), String(r.id), Number(r.rev));
      }
      rawDb.prepare(`INSERT INTO ev_trace_isolation(trial_id,branch_id,trace_id,version,field,reason,required_at,confirmed_at,confirmed_by)
        VALUES(?,?,?,?,?,?,?,?,?)`).run(TRIAL, 'b1', t1.traceId, 1, 'result', 'basis_withdrawn', 1000, 1500, 'operator:legacy');
    } finally {
      rawDb.close();
    }

    const rw = l.reopen(false);
    l.at(3000);
    rw.withdrawTrace(TRIAL, t1.traceId, 'backfill with confirmed producer');
    assert.equal(rw.isolationPending(TRIAL, 'b1'), false, 'confirmed producer isolation must not be reopened');
    assert.equal(rw.isolationPending(TRIAL, 'b2'), true, 'b2 consuming active restored obs must still be isolated');
    assert.equal(rw.confirmIsolation(TRIAL, 'b2', 'operator:test'), 1);

    const observer = new DatabaseSync(l.file, { readOnly: true });
    t.after(() => observer.close());
    const dv = Number(observer.prepare('PRAGMA data_version').get()!.data_version);
    l.at(4000);
    rw.withdrawTrace(TRIAL, t1.traceId, 'repeat after clean');
    assert.equal(Number(observer.prepare('PRAGMA data_version').get()!.data_version), dv);
  }
});
