import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import type { Reader } from '../src/evidence/ledger.js';
import { EvidenceStore } from '../src/evidence/store.js';
import { sha256 } from '../src/evidence/traces.js';
import { inspectEvidence } from '../src/offline/inspect.js';
import { AUDITOR } from '../src/offline/run.js';
import { lab, NOTE, TRIAL } from './evidence-lab.js';

const producerHost = { runId: 'run-prod', agentSessionId: 'session-prod' };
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
