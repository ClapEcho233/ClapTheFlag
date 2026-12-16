import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { toSnapshot } from '../src/evidence/capture.js';
import { admit, type Branch, type GateContext, type Reader, type TraceStatus } from '../src/evidence/ledger.js';
import { MemoryAgent, type ReviewPackage, type Reviewer } from '../src/evidence/review.js';
import { sha256 } from '../src/evidence/traces.js';
import { entryBlock } from '../src/evidence/views.js';
import { inspectEvidence } from '../src/offline/inspect.js';
import { mockReviewer } from '../src/offline/reviewer.js';
import { AUDITOR } from '../src/offline/run.js';
import { fullConfig, lab, meter, settled, TRIAL } from './evidence-lab.js';

const supportsAll = [{ when: () => true, verdict: 'supported' as const, basis: 'synthetic rule' }];
const peerHost = { runId: 'run-2', agentSessionId: 'session-2' };
const b3Host = { runId: 'run-3', agentSessionId: 'session-3' };
const b4Host = { runId: 'run-4', agentSessionId: 'session-4' };
const b5Host = { runId: 'run-5', agentSessionId: 'session-5' };
const cleanHost = { runId: 'run-c', agentSessionId: 'session-c' };

function scanEvTables(filename: string, needle: string) {
  const db = new DatabaseSync(filename, { readOnly: true });
  try {
    const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'ev_%' ORDER BY name")
      .all().map(r => String(r.name));
    const needleBytes = Buffer.from(needle, 'utf8');
    const hits: { table: string; rowid: number; column: string }[] = [];
    for (const table of tables) {
      for (const row of db.prepare(`SELECT rowid, * FROM "${table}"`).all()) {
        for (const [column, value] of Object.entries(row)) {
          if (column === 'rowid') continue;
          if (typeof value === 'string' && value.includes(needle)) {
            hits.push({ table, rowid: Number(row.rowid), column });
          } else if (value instanceof Uint8Array &&
              Buffer.from(value.buffer, value.byteOffset, value.byteLength).includes(needleBytes)) {
            hits.push({ table, rowid: Number(row.rowid), column });
          }
        }
      }
    }
    return hits;
  } finally {
    db.close();
  }
}

function readStoredBrief(filename: string, briefId: string) {
  const db = new DatabaseSync(filename, { readOnly: true });
  try {
    const row = db.prepare('SELECT id,reader_id,data,visibility,deleted_at FROM ev_briefs WHERE id=?').get(briefId);
    return row ? {
      id: String(row.id), readerId: String(row.reader_id), visibility: String(row.visibility),
      deletedAt: row.deleted_at === null ? null : Number(row.deleted_at),
      data: row.data === null ? null : JSON.parse(String(row.data)) as Record<string, unknown>,
    } : null;
  } finally {
    db.close();
  }
}

test('T30 T04 T05 expiry immediately blocks raw excerpts and purgeExpired scrubs per-version while keeping unexpired versions intact', async t => {
  const l = lab(t);
  const V1_ARG = 'SYNTH_EXP_V1_ARG_11AA';
  const V1_RES = 'SYNTH_EXP_V1_RES_22BB';
  const V1_OVF = 'SYNTH_EXP_V1_OVF_99ZZ';
  const V2_ARG = 'SYNTH_EXP_V2_ARG_33CC';
  const V2_RES = 'SYNTH_EXP_V2_RES_44DD';
  const KEEP_RES = 'SYNTH_EXP_KEEP_55EE';
  const V1_BODY = `前缀 ${V1_RES} ` + 'PAD_'.repeat(400) + V1_OVF;

  l.store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace: 'ws-1' });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b2', ...peerHost });
  const peer: Reader = { trialId: TRIAL, id: 'peer', workerId: 'w2', branchId: 'b2' };
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };

  const v1 = l.record('c-ver', 'read_note', { path: V1_ARG }, V1_BODY, { retainUntil: 1000 });
  const v2 = l.record('c-ver', 'read_note', { path: V2_ARG }, `更新 ${V2_RES} 结尾`, { retainUntil: 5000 });
  assert.equal(v1.traceId, v2.traceId);
  const keep = l.record('c-keep', 'read_note', { path: 'keep.txt' }, `${KEEP_RES}\nRESTORE_TARGET`);

  const v1ArgCite = l.cite(l.solver, v1.traceId, 'arguments', V1_ARG, 1);
  const v1ResCite = l.cite(l.solver, v1.traceId, 'result', V1_RES, 1);
  const v1OvfCite = l.cite(l.solver, v1.traceId, 'result', V1_OVF, 1);
  const v2ResCite = l.cite(l.solver, v2.traceId, 'result', V2_RES, 2);
  const keepCite = l.cite(l.solver, keep.traceId, 'result', KEEP_RES, 1);
  const restoreCite = l.cite(l.solver, keep.traceId, 'result', 'RESTORE_TARGET', 1);

  const obsV1Arg = l.store.observe(TRIAL, v1ArgCite);
  const obsV1Res = l.store.share(TRIAL, l.store.observe(TRIAL, v1ResCite).id, 'test');
  const obsV2Res = l.store.share(TRIAL, l.store.observe(TRIAL, v2ResCite).id, 'test');
  const obsKeep = l.store.share(TRIAL, l.store.observe(TRIAL, keepCite).id, 'test');

  const obsV1Restored = l.store.observe(TRIAL, v1OvfCite);
  l.store.supersede(TRIAL, obsV1Restored.id, { by: 'program', reason: 'switch' });
  l.store.restore(TRIAL, obsV1Restored.id, { by: 'w1', citations: [restoreCite] });

  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });
  const claimMixed = l.store.propose(l.solver, {
    kind: 'fact', topic: 'room', assertion: '模型判断：跨版本联合结论', citations: [v1ResCite, v2ResCite],
  });
  await agent.process(TRIAL, agent.request(TRIAL, claimMixed.id, { requester: 'worker:w1' }).request.id);
  const claimV2 = l.store.propose(l.solver, {
    kind: 'fact', topic: 'room-v2', assertion: '模型判断：第二版结论', citations: [v2ResCite],
  });
  await agent.process(TRIAL, agent.request(TRIAL, claimV2.id, { requester: 'worker:w1' }).request.id);
  const opNote = l.store.addOperatorNote(TRIAL, {
    branchId: 'b1', operator: 'alice', topic: 'room', text: '人工提示：勿改写模型与人工断言', authorization: 'plan-1',
  });

  // Briefs holding v1 text + a keep-only brief + a deleted brief.
  const mainBrief = l.store.issueBrief(l.solver, 'main');
  l.store.markBrief(TRIAL, mainBrief.id!, 'submitted');
  const compBrief = l.store.issueBrief(l.solver, 'compaction');
  const peerBrief = l.store.issueBrief(peer, 'peer');
  l.store.markBrief(TRIAL, peerBrief.id!, 'submitted');
  const auditBrief = l.store.issueBrief(auditor, 'audit');
  const keepSubBrief = l.store.issueBrief(
    { trialId: TRIAL, id: 'sub-keep', workerId: 'w2', branchId: 'b2', topics: ['read_note/result'] },
    'subtask',
  );
  // keepSubBrief holds obsV1Res, obsV2Res, obsKeep; also issue a v2-only brief on topic 'room-v2' after sharing claimV2.
  l.store.share(TRIAL, claimV2.id, 'test');
  const v2Grant = l.store.grantAccess(TRIAL, { readerId: 'sub-v2' });
  const v2OnlyBrief = l.store.issueBrief(
    { trialId: TRIAL, id: 'sub-v2', workerId: 'w2', branchId: 'b2', topics: ['room-v2'], grantId: v2Grant },
    'subtask',
  );
  assert.deepEqual(v2OnlyBrief.entries.map(r => r.id), [claimV2.id]);
  const deletedBrief = l.store.issueBrief(l.solver, 'compaction');
  l.store.deleteBrief(TRIAL, deletedBrief.id!);
  assert.ok(compBrief.text.includes(V1_RES) && compBrief.text.includes(V2_RES) && keepSubBrief.text.includes(V1_RES));

  // Expire v1 only (t = 1000 < 5000); WITHOUT calling purgeExpired yet, v1 text must be completely unreadable.
  l.at(1000);
  const roBeforePurge = l.reopen(true);
  const roDumpBeforePurge = JSON.stringify([
    roBeforePurge.entries(auditor, 'audit'),
    roBeforePurge.entry(auditor, 'audit', obsV1Arg.id),
    roBeforePurge.facts(auditor, 'audit'),
    roBeforePurge.audit(auditor),
    roBeforePurge.render(auditor, 'audit'),
    roBeforePurge.render(l.solver, 'compaction'),
    roBeforePurge.rerender(auditor, auditBrief.id!),
    roBeforePurge.rerender(l.solver, compBrief.id!),
    roBeforePurge.revisionsBy(TRIAL, 'program'),
    roBeforePurge.revisionsBy(TRIAL, 'worker:w1'),
    inspectEvidence(l.file, { now: () => 1000 }),
  ]);
  for (const secret of [V1_ARG, V1_RES, V1_OVF]) {
    assert.ok(!roDumpBeforePurge.includes(secret), `unpurged expired read path leaked ${secret}`);
    assert.deepEqual(roBeforePurge.search(auditor, secret, { purpose: 'audit' }), { entries: [], slices: [] });
  }
  assert.equal(roBeforePurge.cachedBrief(auditor, 'audit'), null);
  assert.equal(roBeforePurge.cachedBrief(l.solver, 'compaction'), null);
  assert.match(roBeforePurge.render(auditor, 'audit').text, /复核受限（原文已到期）$/m);
  assert.doesNotMatch(roBeforePurge.render(auditor, 'audit').text, /「」/);
  assert.deepEqual(roBeforePurge.readTrace(auditor, 'audit', { traceId: v1.traceId, version: 1, field: 'result' }),
    { status: 'restricted', reason: 'retention_expired' });
  assert.deepEqual(roBeforePurge.suggest(auditor, 'audit', { traceId: v1.traceId, version: 1, field: 'result' }, V1_RES), []);
  assert.deepEqual(roBeforePurge.locate(auditor, 'audit', v1ResCite), { ok: false, reason: 'review_restricted' });
  assert.deepEqual(roBeforePurge.locate(auditor, 'audit', { ...v1ResCite, quote: '' }), { ok: false, reason: 'review_restricted' });
  assert.equal(roBeforePurge.entry(auditor, 'audit', obsV1Arg.id)?.assertion,
    '调用 read_note（c-ver）的请求参数含原文（已因留存到期清除）');
  assert.equal(roBeforePurge.entry(auditor, 'audit', obsV1Restored.id)?.assertion,
    '调用 read_note（c-ver）以 success 结束，返回含原文（已因留存到期清除）');
  assert.equal(roBeforePurge.trace(auditor, 'audit', v1.traceId, 1)?.retainUntil, 1000);
  const inspectedBefore = inspectEvidence(l.file, { now: () => 1000 });
  assert.equal(inspectedBefore[0]?.access, 'audit');
  if (inspectedBefore[0]?.access === 'audit') {
    const v1Checks = inspectedBefore[0].citations.filter(c => c.traceId === v1.traceId && c.version === 1);
    const v2Checks = inspectedBefore[0].citations.filter(c => c.traceId === v2.traceId && c.version === 2);
    assert.ok(v1Checks.length > 0 && v1Checks.every(c =>
      c.check === 'review_restricted' && c.quote === '' &&
      'expired' in c && (c.expired as { retainUntil: number }).retainUntil === 1000));
    assert.ok(v2Checks.length > 0 && v2Checks.every(c =>
      c.check === 'ok' && c.quote === V2_RES && !('expired' in c)));
  }

  // Unexpired v2 and keep stay fully readable.
  assert.equal(roBeforePurge.entry(auditor, 'audit', obsV2Res.id)?.citations[0]?.quote, V2_RES);
  assert.equal(roBeforePurge.locate(auditor, 'audit', v2ResCite).ok, true);
  assert.equal(roBeforePurge.readTrace(auditor, 'audit', { traceId: v2.traceId, version: 2, field: 'result' }).status, 'ok');

  // Run purgeExpired on writable store and close to verify raw SQLite file bytes (secure_delete=ON) too.
  let rw = l.reopen(false);
  const reviewsBefore = rw.reviews(TRIAL).length;
  assert.equal(rw.purgeExpired(TRIAL), 1);
  assert.equal(rw.reviews(TRIAL).length, reviewsBefore, 'expiry triggers zero review calls');
  assert.equal(rw.isolationPending(TRIAL, 'b1'), false, 'default without useUntil triggers zero isolation');
  assert.equal(rw.isolationPending(TRIAL, 'b2'), false);
  assert.deepEqual(rw.isolation(TRIAL), []);

  l.reopen(true); // closes writable connection so secure_delete writes are flushed to disk
  const files = [l.file, `${l.file}-wal`, `${l.file}-journal`].filter(p => existsSync(p));
  for (const path of files) {
    const raw = readFileSync(path);
    for (const secret of [V1_ARG, V1_RES, V1_OVF]) {
      assert.equal(raw.includes(Buffer.from(secret, 'utf8')), false, `${secret} leaked in raw bytes of ${path}`);
    }
  }
  assert.equal(readFileSync(l.file).includes(Buffer.from(V2_RES, 'utf8')), true, 'unexpired v2 remains on disk');
  assert.equal(readFileSync(l.file).includes(Buffer.from(KEEP_RES, 'utf8')), true, 'unrelated trace remains on disk');
  for (const secret of [V1_ARG, V1_RES, V1_OVF]) {
    assert.deepEqual(scanEvTables(l.file, secret), [], `post-purge sqlite leaked ${secret}`);
  }

  rw = l.reopen(false);
  // Check status, assertions, citations, metadata, notices, briefs and events.
  assert.equal(rw.entry(auditor, 'audit', obsV1Res.id)?.status, 'contested');
  assert.equal(rw.entry(auditor, 'audit', obsV1Res.id)?.relations.reason, 'basis_expired');
  assert.equal(rw.entry(auditor, 'audit', obsV1Restored.id)?.status, 'contested');
  assert.equal(rw.entry(auditor, 'audit', obsV1Restored.id)?.relations.reason, 'basis_expired');
  assert.equal(rw.entry(auditor, 'audit', obsV2Res.id)?.status, 'observed');
  assert.equal(rw.entry(auditor, 'audit', obsV2Res.id)?.citations[0]?.quote, V2_RES);
  assert.equal(rw.entry(auditor, 'audit', claimV2.id)?.status, 'verified');
  assert.equal(rw.entry(auditor, 'audit', opNote.id)?.assertion, '人工提示：勿改写模型与人工断言');

  const mixedAfter = rw.entry(auditor, 'audit', claimMixed.id)!;
  assert.equal(mixedAfter.status, 'contested');
  assert.equal(mixedAfter.relations.reason, 'basis_expired');
  assert.equal(mixedAfter.assertion, '模型判断：跨版本联合结论');
  assert.deepEqual(mixedAfter.citations, [{ ...v1ResCite, quote: '' }, v2ResCite]);

  const v1Meta = rw.trace(auditor, 'audit', v1.traceId, 1)!;
  assert.ok(v1Meta.fields.arguments.purged && v1Meta.fields.result.purged);
  assert.equal(v1Meta.fields.result.sha256, sha256(V1_BODY));
  assert.equal(v1Meta.retainUntil, 1000);

  // Briefs containing v1 revisions were scrubbed; v2-only brief and deleted brief remain untouched.
  for (const id of [mainBrief.id!, compBrief.id!, peerBrief.id!, auditBrief.id!, keepSubBrief.id!]) {
    assert.equal(readStoredBrief(l.file, id)?.data?.text, '');
  }
  assert.ok(String(readStoredBrief(l.file, v2OnlyBrief.id!)?.data?.text).includes(V2_RES));
  assert.equal(readStoredBrief(l.file, deletedBrief.id!)?.data, null);

  // Notices generated for consumers of contested entries.
  assert.ok(rw.notices(l.solver).some(n => n.entryId === obsV1Res.id && n.reason === 'basis_expired'));
  assert.ok(rw.notices(peer).some(n => n.entryId === obsV1Res.id && n.reason === 'basis_expired'));

  const events = rw.audit(auditor).events;
  const purgedEvt = events.find(e => e.name === 'retention_purged');
  assert.deepEqual(purgedEvt?.details, { traces: [`${v1.traceId}@1`] });
  const scrubEvt = events.find(e => e.name === 'trace_scrubbed');
  assert.deepEqual(scrubEvt?.details.versions, [1]);
  assert.equal(scrubEvt?.details.reason, 'retention_expired');
  assert.equal(scrubEvt?.details.briefs, 5);

  // Repeat purgeExpired at t = 1500 is a zero-write no-op.
  l.at(1500);
  const observerDb = new DatabaseSync(l.file, { readOnly: true });
  t.after(() => observerDb.close());
  const dvBefore = Number(observerDb.prepare('PRAGMA data_version').get()!.data_version);
  const trialBefore = observerDb.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL)!;
  const eventsBefore = events.length;
  assert.equal(rw.purgeExpired(TRIAL), 0);
  assert.equal(Number(observerDb.prepare('PRAGMA data_version').get()!.data_version), dvBefore);
  assert.deepEqual(observerDb.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL)!, trialBefore);
  assert.equal(rw.audit(auditor).events.length, eventsBefore);

  // At t = 5000, v2 expires and is scrubbed cleanly without touching keep.
  l.at(5000);
  assert.equal(rw.purgeExpired(TRIAL), 1);
  for (const secret of [V2_ARG, V2_RES]) {
    assert.deepEqual(scanEvTables(l.file, secret), []);
  }
  assert.equal(rw.entry(l.solver, 'main', obsKeep.id)?.citations[0]?.quote, KEEP_RES);
  assert.equal(rw.readTrace(l.solver, 'query', { traceId: keep.traceId, version: 1, field: 'result' }).status, 'ok');
});

test('T04 T05 expired origin blocks restore, share, conflict packages and cleanroom backsShared before purgeExpired', async t => {
  const l = lab(t);
  const EXP = 'SYNTH_EXPIRED_ORIGIN_9A1B';
  const CLEAN = 'SYNTH_CLEAN_BASIS_2C3D';
  const tExp = l.record('c-exp', 'read_note', { path: 'exp.txt' }, `${EXP}_ONE\n${EXP}_TWO`, { retainUntil: 1000 });
  const tClean = l.record('c-clean', 'read_note', { path: 'clean.txt' }, CLEAN);
  const cleanCite = l.cite(l.solver, tClean.traceId, 'result', CLEAN);

  const obsRestored = l.store.observe(TRIAL, l.cite(l.solver, tExp.traceId, 'result', `${EXP}_ONE`));
  l.store.supersede(TRIAL, obsRestored.id, { by: 'program', reason: 'switch' });
  l.store.restore(TRIAL, obsRestored.id, { by: 'w1', citations: [cleanCite] });
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });
  await agent.process(TRIAL, agent.request(TRIAL, obsRestored.id, { requester: 'worker:w1' }).request.id);

  // Also share a second restored observation before expiry to verify cleanroom backsShared rejects it on expiry.
  const obsShared = l.store.observe(TRIAL, l.cite(l.solver, tExp.traceId, 'result', `${EXP}_TWO`));
  l.store.supersede(TRIAL, obsShared.id, { by: 'program', reason: 'switch shared' });
  l.store.restore(TRIAL, obsShared.id, { by: 'w1', citations: [cleanCite] });
  await agent.process(TRIAL, agent.request(TRIAL, obsShared.id, { requester: 'worker:w1' }).request.id);
  l.store.share(TRIAL, obsShared.id, 'test');

  l.store.registerBranch({ trialId: TRIAL, workerId: 'w1', branchId: 'b1-clean', workspace: 'ws-1', parent: 'b1' });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b1-clean', ...cleanHost });
  const clean: Reader = { trialId: TRIAL, id: 'solver-clean', workerId: 'w1', branchId: 'b1-clean' };
  assert.equal(l.store.readTrace(clean, 'query', { traceId: tClean.traceId, version: 1, field: 'result' }).status, 'ok');

  // Expire tExp without calling purgeExpired.
  l.at(1000);
  assert.throws(() => l.store.share(TRIAL, obsRestored.id, 'test'), /Only applicable/);
  l.store.supersede(TRIAL, obsRestored.id, { by: 'program', reason: 'superseded on expiry' });
  assert.throws(() => l.store.restore(TRIAL, obsRestored.id, { by: 'w1', citations: [cleanCite] }), /expired|tainted|withdrawn/);
  assert.deepEqual(
    l.store.readTrace(clean, 'query', { traceId: tClean.traceId, version: 1, field: 'result' }),
    { status: 'denied', reason: 'cleanroom_lineage' },
  );

  const packages: ReviewPackage[] = [];
  const captureReviewer: Reviewer = {
    id: 'memory-agent:capture', simulated: true,
    async review(pkg) {
      packages.push(structuredClone(pkg));
      return { verdict: 'unsupported', citations: [], basis: 'synthetic', usage: { input: 1, output: 1 }, simulated: true };
    },
  };
  const capAgent = new MemoryAgent(l.store, { config: fullConfig, reviewer: captureReviewer, meter: meter() });
  const other = l.store.propose(l.solver, { kind: 'fact', topic: 'read_note/result', assertion: '另一条结论', citations: [cleanCite] });
  l.store.contest(TRIAL, other.id, { by: 'program', reason: 'check conflicts' });
  await capAgent.process(TRIAL, capAgent.request(TRIAL, other.id, { requester: 'worker:w1', trigger: 'conflict' }).request.id);
  assert.ok(!packages.at(-1)!.conflicts.some(c => c.entryId === obsShared.id || c.entryId === obsRestored.id),
    'expired-origin observation excluded from conflicts');
});

test('T05 T34 useUntil triggers usage_expired isolation across brief, ask_memory, read_trace and producer, with dedupe and zero-write repeat', t => {
  const l = lab(t);
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };
  // Validation on useUntil matches retainUntil.
  const badSnap = toSnapshot(settled('c-bad', 'read_note', { path: 'x.txt' }, 'bad'), ['arguments', 'result']);
  for (const bad of [-1, 0, 1.5, Number.NaN]) {
    assert.throws(() => l.store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, badSnap, { useUntil: bad }), /Invalid usage deadline/);
  }

  l.store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace: 'ws-1' });
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w3', branchId: 'b3', workspace: 'ws-1' });
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w4', branchId: 'b4', workspace: 'ws-1' });
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w5', branchId: 'b5', workspace: 'ws-1' });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b2', ...peerHost });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b3', ...b3Host });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b4', ...b4Host });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b5', ...b5Host });

  const b2: Reader = { trialId: TRIAL, id: 'r2', workerId: 'w2', branchId: 'b2' };
  const b3: Reader = { trialId: TRIAL, id: 'r3', workerId: 'w3', branchId: 'b3' };
  const b4: Reader = {
    trialId: TRIAL, id: 'r4', workerId: 'w4', branchId: 'b4',
    grantId: l.store.grantAccess(TRIAL, { readerId: 'r4' }),
  };
  const b5: Reader = { trialId: TRIAL, id: 'r5', workerId: 'w5', branchId: 'b5' };

  const tUse = l.record('c-use', 'read_note', { path: 'SYNTH_USE_ARG' }, 'SYNTH_USE_RES', { retainUntil: 1000, useUntil: 1000 });
  const tNoUse = l.record('c-nouse', 'read_note', { path: 'nouse.txt' }, 'SYNTH_NO_USE_RES', { retainUntil: 1000 });
  // Producer b5 ALSO consumes its own trace via read_trace to verify producer+consumer dedupe.
  const tSelfRead = l.record('c-self', 'read_note', { path: 'self.txt' }, 'SYNTH_SELF_RES',
    { branchId: 'b5', host: b5Host, retainUntil: 1000, useUntil: 1000 });
  const obsUse = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(l.solver, tUse.traceId, 'result', 'SYNTH_USE_RES')).id, 'test');
  const obsNoUse = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(l.solver, tNoUse.traceId, 'result', 'SYNTH_NO_USE_RES')).id, 'test');

  // b2 via submitted brief; b3 via ask_memory entry + slice; b4 via read_trace; b5 via self read_trace only.
  const b2Brief = l.store.issueBrief(b2, 'peer');
  assert.ok(b2Brief.entries.some(e => e.id === obsUse.id));
  l.store.markBrief(TRIAL, b2Brief.id!, 'submitted');
  l.store.recordQuery(b3, [{ id: obsUse.id, rev: obsUse.rev }, { id: obsNoUse.id, rev: obsNoUse.rev }],
    [{ traceId: tUse.traceId, version: 1, field: 'arguments' }]);
  l.store.recordTraceRead(b4, { traceId: tUse.traceId, version: 1, field: 'result' });
  l.store.recordTraceRead(b5, { traceId: tSelfRead.traceId, version: 1, field: 'result' });

  // Generated-only brief on b1 for obsNoUse does not isolate anyone.
  const b1Keep = l.record('c-b1keep', 'read_note', { path: 'k.txt' }, 'SYNTH_B1_KEEP');
  const b1KeepShared = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(l.solver, b1Keep.traceId, 'result', 'SYNTH_B1_KEEP')).id, 'test');

  l.at(1000);
  assert.equal(l.store.purgeExpired(TRIAL), 3);

  for (const branch of ['b1', 'b2', 'b3', 'b4', 'b5']) {
    assert.equal(l.store.isolationPending(TRIAL, branch), true, `${branch} pending isolation`);
  }
  const iso = l.store.isolation(TRIAL);
  assert.equal(iso.filter(r => r.branchId === 'b1' && r.trace?.traceId === tUse.traceId && r.trace.field === 'result' && r.reason === 'usage_expired').length, 1);
  assert.equal(iso.filter(r => r.branchId === 'b2' && r.entryId === obsUse.id && r.reason === 'usage_expired').length, 1);
  assert.equal(iso.filter(r => r.branchId === 'b3' && r.entryId === obsUse.id && r.reason === 'usage_expired').length, 1);
  assert.equal(iso.filter(r => r.branchId === 'b3' && r.trace?.traceId === tUse.traceId && r.trace.field === 'arguments' && r.reason === 'usage_expired').length, 1);
  assert.equal(iso.filter(r => r.branchId === 'b4' && r.trace?.traceId === tUse.traceId && r.trace.field === 'result' && r.reason === 'usage_expired').length, 1);
  assert.equal(iso.filter(r => r.branchId === 'b5' && r.trace?.traceId === tSelfRead.traceId).length, 1, 'producer+consumer deduped to 1 record');
  assert.ok(!iso.some(r => r.entryId === obsNoUse.id || r.trace?.traceId === tNoUse.traceId), 'trace without useUntil never isolates');

  // While b1 is isolating, its other valid shared facts are hidden from peers and sharing is blocked.
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w6', branchId: 'b6', workspace: 'ws-1' });
  const outsider: Reader = { trialId: TRIAL, id: 'r6', workerId: 'w6', branchId: 'b6' };
  assert.ok(!l.store.facts(outsider, 'peer').some(e => e.id === b1KeepShared.id));
  const b1New = l.store.observe(TRIAL, l.cite(l.solver, b1Keep.traceId, 'result', 'SYNTH_B1_KEEP'));
  assert.ok(b1New.id);

  // Confirm isolation on all affected branches and verify visibility returns.
  for (const branch of ['b1', 'b2', 'b3', 'b4', 'b5']) {
    assert.ok(l.store.confirmIsolation(TRIAL, branch, 'operator:test') >= 1);
    assert.equal(l.store.isolationPending(TRIAL, branch), false);
  }
  assert.ok(l.store.facts(outsider, 'peer').some(e => e.id === b1KeepShared.id));

  // Repeat purgeExpired does NOT re-open confirmed isolations and writes nothing.
  l.at(1200);
  const observerDb = new DatabaseSync(l.file, { readOnly: true });
  t.after(() => observerDb.close());
  const dvBefore = Number(observerDb.prepare('PRAGMA data_version').get()!.data_version);
  const eventsBefore = l.store.audit(auditor).events.length;
  assert.equal(l.store.purgeExpired(TRIAL), 0);
  assert.equal(Number(observerDb.prepare('PRAGMA data_version').get()!.data_version), dvBefore);
  assert.equal(l.store.audit(auditor).events.length, eventsBefore);
  assert.equal(l.store.isolation(TRIAL).filter(r => r.confirmedAt === null).length, 0);
});

test('T05 T34 useUntil later than retainUntil triggers in two phases and isolates per version', t => {
  const l = lab(t);
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace: 'ws-1' });
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w3', branchId: 'b3', workspace: 'ws-1' });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b2', ...peerHost });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b3', ...b3Host });
  const b2: Reader = { trialId: TRIAL, id: 'r2', workerId: 'w2', branchId: 'b2', grantId: l.store.grantAccess(TRIAL, { readerId: 'r2' }) };
  const b3: Reader = { trialId: TRIAL, id: 'r3', workerId: 'w3', branchId: 'b3', grantId: l.store.grantAccess(TRIAL, { readerId: 'r3' }) };

  const v1 = l.record('c-two', 'read_note', { path: 'v1.txt' }, 'SYNTH_TWO_V1', { retainUntil: 1000, useUntil: 3000 });
  const v2 = l.record('c-two', 'read_note', { path: 'v2.txt' }, 'SYNTH_TWO_V2', { retainUntil: 1000, useUntil: 5000 });
  const obs1 = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(l.solver, v1.traceId, 'result', 'SYNTH_TWO_V1')).id, 'test');
  const b2Brief = l.store.issueBrief(b2, 'peer');
  l.store.markBrief(TRIAL, b2Brief.id!, 'submitted');
  l.store.recordTraceRead(b2, { traceId: v1.traceId, version: 1, field: 'result' });
  l.store.recordTraceRead(b3, { traceId: v2.traceId, version: 2, field: 'result' });

  // Phase 1 (t = 1000): retention expired, usage NOT yet expired -> cleans/contests with zero isolation.
  l.at(1000);
  assert.equal(l.store.purgeExpired(TRIAL), 2);
  assert.deepEqual(scanEvTables(l.file, 'SYNTH_TWO_V1'), []);
  assert.deepEqual(scanEvTables(l.file, 'SYNTH_TWO_V2'), []);
  assert.equal(l.store.entry(auditor, 'audit', obs1.id)?.status, 'contested');
  assert.deepEqual([l.store.isolationPending(TRIAL, 'b1'), l.store.isolationPending(TRIAL, 'b2'), l.store.isolationPending(TRIAL, 'b3')],
    [false, false, false]);

  // Between retainUntil and useUntil (t = 2000): no-op, zero writes.
  l.at(2000);
  assert.equal(l.store.purgeExpired(TRIAL), 0);

  // Phase 2a (t = 3000): v1 useUntil arrives -> isolates b1 (v1 only) and b2, NOT b3; zero duplicate scrub events.
  l.at(3000);
  const eventsBeforeUse1 = l.store.audit(auditor).events.length;
  assert.equal(l.store.purgeExpired(TRIAL), 1);
  assert.deepEqual([l.store.isolationPending(TRIAL, 'b1'), l.store.isolationPending(TRIAL, 'b2'), l.store.isolationPending(TRIAL, 'b3')],
    [true, true, false]);
  const newEvents = l.store.audit(auditor).events.slice(eventsBeforeUse1);
  assert.ok(newEvents.every(e => e.name === 'isolation_required'));
  assert.equal(l.store.confirmIsolation(TRIAL, 'b1', 'operator:test'), 1);
  assert.equal(l.store.confirmIsolation(TRIAL, 'b2', 'operator:test'), 2);
  assert.equal(l.store.purgeExpired(TRIAL), 0);

  // Phase 2b (t = 5000): v2 useUntil arrives -> isolates b1 (v2 only) and b3, NOT b2.
  l.at(5000);
  assert.equal(l.store.purgeExpired(TRIAL), 1);
  assert.deepEqual([l.store.isolationPending(TRIAL, 'b1'), l.store.isolationPending(TRIAL, 'b2'), l.store.isolationPending(TRIAL, 'b3')],
    [true, false, true]);
  assert.equal(l.store.confirmIsolation(TRIAL, 'b1', 'operator:test'), 1);
  assert.equal(l.store.confirmIsolation(TRIAL, 'b3', 'operator:test'), 1);
  assert.equal(l.store.purgeExpired(TRIAL), 0);
});

test('T30 legacy DB without ev_trace_usage and pre-scrub retention_purged hides raw text on read-only open and backfills idempotently', t => {
  const l = lab(t);
  const EXP_RAW = 'SYNTH_LEGACY_EXP_7A2F';
  const KEEP_RAW = 'SYNTH_LEGACY_EXP_KEEP_4B8C';
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };
  const tExp = l.record('c-leg-exp', 'read_note', { path: 'exp.txt' }, EXP_RAW, { retainUntil: 1000 });
  const tKeep = l.record('c-leg-keep', 'read_note', { path: 'keep.txt' }, KEEP_RAW);
  const expCite = l.cite(l.solver, tExp.traceId, 'result', EXP_RAW);
  const keepCite = l.cite(l.solver, tKeep.traceId, 'result', KEEP_RAW);
  const obs = l.store.observe(TRIAL, expCite);
  const claim = l.store.propose(l.solver, { kind: 'fact', topic: 'room', assertion: '模型：旧到期库', citations: [expCite] });
  const keepObs = l.store.observe(TRIAL, keepCite);

  const mainBrief = l.store.issueBrief(l.solver, 'main');
  l.store.markBrief(TRIAL, mainBrief.id!, 'submitted');
  const compBrief = l.store.issueBrief(l.solver, 'compaction');
  const auditBrief = l.store.issueBrief(auditor, 'audit');
  const keepBrief = l.store.issueBrief(l.solver, 'compaction');

  // Simulate old schema & old purgeExpired (ev_fields cleared, no ev_trace_usage table, unscrubbed quotes/assertions/briefs/active entries).
  const rawDb = new DatabaseSync(l.file);
  try {
    rawDb.exec('DROP TABLE ev_trace_usage');
    rawDb.prepare('UPDATE ev_fields SET text=NULL, purged_at=? WHERE trace_id=?').run(1000, tExp.traceId);
    rawDb.prepare('INSERT INTO ev_events(trial_id,at,name,details) VALUES(?,?,?,?)')
      .run(TRIAL, 1000, 'retention_purged', JSON.stringify({ traces: [`${tExp.traceId}@1`] }));
  } finally {
    rawDb.close();
  }
  assert.ok(scanEvTables(l.file, EXP_RAW).length > 0);

  // Read-only open on old schema works and leaks zero expired raw text.
  l.at(1500);
  const ro = l.reopen(true);
  const roDump = JSON.stringify([
    ro.entries(auditor, 'audit'),
    ro.audit(auditor),
    ro.render(auditor, 'audit'),
    ro.rerender(auditor, auditBrief.id!),
    ro.revisionsBy(TRIAL, 'program'),
    inspectEvidence(l.file),
  ]);
  assert.ok(!roDump.includes(EXP_RAW));
  assert.equal(ro.cachedBrief(auditor, 'audit'), null);
  assert.equal(ro.cachedBrief(l.solver, 'compaction'), null);
  assert.deepEqual(ro.locate(auditor, 'audit', { ...expCite, quote: '' }), { ok: false, reason: 'review_restricted' });

  // Writable backfill cleans remaining quotes/assertions/briefs and contests active entries.
  l.at(2000);
  const rw = l.reopen(false);
  assert.equal(rw.purgeExpired(TRIAL), 1);
  assert.deepEqual(scanEvTables(l.file, EXP_RAW), []);
  assert.equal(rw.isolationPending(TRIAL, 'b1'), false);
  assert.equal(rw.entry(auditor, 'audit', obs.id)?.status, 'contested');
  assert.equal(rw.entry(auditor, 'audit', obs.id)?.relations.reason, 'basis_expired');
  assert.equal(rw.entry(auditor, 'audit', claim.id)?.status, 'contested');
  assert.equal(rw.entry(auditor, 'audit', claim.id)?.assertion, '模型：旧到期库');
  assert.equal(rw.entry(l.solver, 'main', keepObs.id)?.citations[0]?.quote, KEEP_RAW);
  assert.equal(readStoredBrief(l.file, compBrief.id!)?.data?.text, '');
  assert.equal(readStoredBrief(l.file, auditBrief.id!)?.data?.text, '');
  assert.equal(readStoredBrief(l.file, keepBrief.id!)?.data?.text, '');
  assert.ok(rw.notices(l.solver).some(n => n.entryId === obs.id && n.reason === 'basis_expired'));
  const events = rw.audit(auditor).events;
  assert.equal(events.filter(e => e.name === 'retention_purged').length, 1, 'no duplicate retention_purged when ev_fields already null');
  assert.equal(events.filter(e => e.name === 'trace_scrubbed' && e.details.reason === 'retention_expired').length, 1);

  // Subsequent purgeExpired does zero writes.
  l.at(3000);
  const obsDb = new DatabaseSync(l.file, { readOnly: true });
  t.after(() => obsDb.close());
  const dvBefore = Number(obsDb.prepare('PRAGMA data_version').get()!.data_version);
  assert.equal(rw.purgeExpired(TRIAL), 0);
  assert.equal(Number(obsDb.prepare('PRAGMA data_version').get()!.data_version), dvBefore);
});

test('T30 views.ts expired flag, truncated+expired inspectEvidence, and non-expiry controls', t => {
  const l = lab(t);
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };
  const TRUNC = 'SYNTH_TRUNC_EXP_1234';
  const truncSnap = toSnapshot(settled('c-trunc', 'read_note', { path: 't.txt' }, TRUNC + '_TAIL'), ['arguments', 'result'], TRUNC.length);
  const tTrunc = l.store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, truncSnap, { retainUntil: 1000 });
  const truncCite = l.cite(l.solver, tTrunc.traceId, 'result', TRUNC);
  const obsTrunc = l.store.observe(TRIAL, truncCite);

  const KEEP = 'SYNTH_CTRL_KEEP_5678';
  const tKeep = l.record('c-keep', 'read_note', { path: 'k.txt' }, KEEP);
  const keepCite = l.cite(l.solver, tKeep.traceId, 'result', KEEP);
  const obsKeep = l.store.observe(TRIAL, keepCite);

  const WITHDRAW = 'SYNTH_CTRL_WITHDRAW_9012';
  const tWith = l.record('c-with', 'read_note', { path: 'w.txt' }, WITHDRAW);
  const obsWith = l.store.observe(TRIAL, l.cite(l.solver, tWith.traceId, 'result', WITHDRAW));

  l.at(1000);
  l.store.withdrawTrace(TRIAL, tWith.traceId, 'withdrawn control');
  const ro = l.reopen(true);
  const briefText = ro.render(auditor, 'audit').text;
  assert.match(briefText, new RegExp(`引文 ${tTrunc.traceId}@v1 result\\[${truncCite.start},${truncCite.end}\\) 复核受限（原文已截断；原文已到期）$` , 'm'));
  assert.match(briefText, new RegExp(`引文 ${tWith.traceId}@v1 result\\[.*\\) 复核受限（原文已撤回）$` , 'm'));
  assert.match(briefText, new RegExp(`引文 ${tKeep.traceId}@v1 result\\[${keepCite.start},${keepCite.end}\\) 「${KEEP}」$` , 'm'));
  assert.equal(ro.entry(auditor, 'audit', obsWith.id)?.assertion,
    '调用 read_note（c-with）以 success 结束，返回含原文（已因撤回留存授权清除）');
  assert.equal(ro.entry(auditor, 'audit', obsTrunc.id)?.assertion,
    '调用 read_note（c-trunc）以 success 结束，返回含原文（已因留存到期清除）');

  // Explicit expired flag in CitationView: never leaks quote even if quote:true, and never guesses from restricted && !quote.
  const expView = entryBlock({ ...ro.entry(auditor, 'audit', obsKeep.id)!, assertion: '模型判断：已核对' }, [{
    citation: keepCite, quote: true, restricted: true, truncated: false, withdrawn: false, expired: true,
  }], false);
  assert.ok(!expView.includes(KEEP));
  assert.doesNotMatch(expView, /「」/);
  assert.match(expView, /复核受限（原文已到期）$/m);

  const restrictedNotExpired = entryBlock(ro.entry(auditor, 'audit', obsKeep.id)!, [{
    citation: { ...keepCite, quote: '' }, quote: false, restricted: true, truncated: false, withdrawn: false,
  }], false);
  assert.match(restrictedNotExpired, /\) 复核受限 原文未授权$/m);
  assert.doesNotMatch(restrictedNotExpired, /原文已到期|原文已撤回/);

  // inspectEvidence with explicit clock option reports future retainUntil as ok, past as review_restricted + retainUntil.
  const futureInspect = inspectEvidence(l.file, { now: () => 500 });
  assert.equal(futureInspect[0]?.access, 'audit');
  if (futureInspect[0]?.access === 'audit') {
    const truncCheck = futureInspect[0].citations.find(c => c.traceId === tTrunc.traceId);
    assert.equal(truncCheck?.check, 'ok');
    assert.equal(truncCheck?.quote, TRUNC);
    assert.equal('expired' in truncCheck!, false);
  }
  const pastInspect = inspectEvidence(l.file, { now: () => 1000 });
  assert.equal(pastInspect[0]?.access, 'audit');
  if (pastInspect[0]?.access === 'audit') {
    const truncCheck = pastInspect[0].citations.find(c => c.traceId === tTrunc.traceId);
    assert.equal(truncCheck?.check, 'review_restricted');
    assert.equal(truncCheck?.quote, '');
    assert.deepEqual((truncCheck as { expired?: unknown }).expired, { retainUntil: 1000, purgedAt: null });
  }
});

test('T30 T04 counterexample 6: before purgeExpired, contest, supersede, restore and setWorkspace never leak or copy expired text into new revisions', t => {
  const l = lab(t);
  const SECRET_OBS = 'SYNTH_CE6_OBS_1111';
  const SECRET_CLAIM = 'SYNTH_CE6_CLAIM_2222';
  const SECRET_WS = 'SYNTH_CE6_WS_3333';
  const FRESH_TEXT = 'SYNTH_CE6_FRESH_4444';
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };

  const tExp = l.record('c-exp', 'read_note', { path: 'exp.txt' }, `${SECRET_OBS}\n${SECRET_CLAIM}\n${SECRET_WS}`, { retainUntil: 1000 });
  const tFresh = l.record('c-fresh', 'read_note', { path: 'fresh.txt' }, FRESH_TEXT);
  const obsCite = l.cite(l.solver, tExp.traceId, 'result', SECRET_OBS);
  const claimCite = l.cite(l.solver, tExp.traceId, 'result', SECRET_CLAIM);
  const wsCite = l.cite(l.solver, tExp.traceId, 'result', SECRET_WS);
  const freshCite = l.cite(l.solver, tFresh.traceId, 'result', FRESH_TEXT);

  const obs = l.store.observe(TRIAL, obsCite);
  const claim = l.store.propose(l.solver, { kind: 'fact', topic: 'room', assertion: '模型：待替代断言', citations: [claimCite] });
  const wsObs = l.store.observe(TRIAL, wsCite);
  const preContested = l.store.observe(TRIAL, l.cite(l.solver, tExp.traceId, 'result', `${SECRET_OBS}\n${SECRET_CLAIM}`));
  l.store.contest(TRIAL, preContested.id, { by: 'program', reason: 'pre-expiry contest' });
  const preSup = l.store.propose(l.solver, { kind: 'note', topic: 'room', assertion: '模型：提前替代', citations: [claimCite] });
  l.store.supersede(TRIAL, preSup.id, { by: 'program', reason: 'pre-expiry supersede' });

  // Expire tExp WITHOUT calling purgeExpired.
  l.at(1000);

  // 1. contest & supersede return scrubbed Entry and write scrubbed new revisions to ev_entries.
  const contestedObs = l.store.contest(TRIAL, obs.id, { by: 'program', reason: 'late contest' });
  assert.equal(contestedObs.citations[0]?.quote, '');
  assert.equal(contestedObs.assertion, '调用 read_note（c-exp）以 success 结束，返回含原文（已因留存到期清除）');
  assert.equal(l.store.contest(TRIAL, preContested.id, { by: 'program', reason: 'repeat' }).citations[0]?.quote, '');

  const supClaim = l.store.supersede(TRIAL, claim.id, { by: 'program', reason: 'late supersede' });
  assert.equal(supClaim.citations[0]?.quote, '');
  assert.equal(supClaim.assertion, '模型：待替代断言');
  assert.equal(l.store.supersede(TRIAL, preSup.id, { by: 'program', reason: 'repeat' }).citations[0]?.quote, '');

  // 2. restore on a model-authored entry whose rev 1 cited expired trace returns fresh entry without expired text,
  // while restore on an expired-origin program obs is rejected.
  const restoredClaim = l.store.restore(TRIAL, claim.id, { by: 'w1', citations: [freshCite] });
  assert.deepEqual(restoredClaim.citations, [freshCite]);
  assert.throws(() => l.store.restore(TRIAL, preContested.id, { by: 'w1', citations: [freshCite] }), /Only superseded/);
  l.store.supersede(TRIAL, preContested.id, { by: 'program', reason: 'superseded after contest' });
  assert.throws(() => l.store.restore(TRIAL, preContested.id, { by: 'w1', citations: [freshCite] }), /expired|tainted|withdrawn/);

  // 3. setWorkspace writes scrubbed superseded revision for entries citing expired trace.
  l.store.setWorkspace(TRIAL, 'b1', 'ws-2');

  // Inspect raw ev_entries JSON for all newly written revisions (rev > 1 created at t = 1000).
  const db = new DatabaseSync(l.file, { readOnly: true });
  try {
    const newRevs = db.prepare('SELECT id,rev,data FROM ev_entries WHERE trial_id=? AND rev>1').all(TRIAL)
      .filter(r => {
        const e = JSON.parse(String(r.data)) as { at: number };
        return e.at === 1000;
      });
    assert.ok(newRevs.length >= 3);
    const dump = JSON.stringify(newRevs.map(r => JSON.parse(String(r.data))));
    for (const secret of [SECRET_OBS, SECRET_CLAIM, SECRET_WS]) {
      assert.ok(!dump.includes(secret), `new revision written at t=1000 leaked ${secret}`);
    }
  } finally {
    db.close();
  }

  // revisionsBy also masks expired quotes and observation assertions across all revisions (even rev 1 before purge).
  const byProg = l.store.revisionsBy(TRIAL, 'program');
  const byWorker = l.store.revisionsBy(TRIAL, 'worker:w1');
  const revDump = JSON.stringify([byProg, byWorker]);
  for (const secret of [SECRET_OBS, SECRET_CLAIM, SECRET_WS]) {
    assert.ok(!revDump.includes(secret), `revisionsBy leaked ${secret}`);
  }
  assert.ok(l.store.audit(auditor).revisions.some(r => r.id === wsObs.id && r.status === 'superseded' && r.citations[0]?.quote === ''));
});

test('T30 T04 counterexamples 1, 2, 3, 4(A/B), 5 and section 2.3/2.5: issueBrief/handoff, search/ask by topic, named conflicts, cachedBrief variants, post-purge RO & v2 after v1 expiry', async t => {
  // Part A: Counterexample 1 (issueBrief & handoff after expiry before purge), Counterexample 2 (search & ask by topic),
  // Counterexample 3 (conflictsWith named + topic conflicts, beginReview skipped), Counterexample 5 (post-purge RO reopen).
  {
    const l = lab(t);
    const SECRET_1 = 'SYNTH_CE123_EXP_A';
    const SECRET_2 = 'SYNTH_CE123_EXP_B';
    const FRESH = 'SYNTH_CE123_FRESH_OK';
    l.store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace: 'ws-1' });
    l.store.bindRun({ trialId: TRIAL, branchId: 'b2', ...peerHost });
    const peer: Reader = { trialId: TRIAL, id: 'peer', workerId: 'w2', branchId: 'b2' };
    const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };

    const tExp = l.record('c-exp', 'read_note', { path: 'exp.txt' }, `${SECRET_1}\n${SECRET_2}`, { retainUntil: 1000 });
    const tFresh = l.record('c-ok', 'read_note', { path: 'ok.txt' }, FRESH);
    const expCite1 = l.cite(l.solver, tExp.traceId, 'result', SECRET_1);
    const expCite2 = l.cite(l.solver, tExp.traceId, 'result', SECRET_2);
    const freshCite = l.cite(l.solver, tFresh.traceId, 'result', FRESH);

    const obsExp = l.store.share(TRIAL, l.store.observe(TRIAL, expCite1).id, 'test');
    const modelConflict = l.store.propose(l.solver, {
      kind: 'fact', topic: 'other-topic', assertion: '模型冲突条目（不同主题，显式点名）', citations: [expCite2],
    });
    const claimExp = l.store.propose(l.solver, {
      kind: 'fact', topic: 'ce2-topic', assertion: '模型引用到期轨迹', citations: [expCite1],
    });
    // Target to be reviewed (backed by fresh trace, conflicts with obsExp by topic & modelConflict by conflictsWith).
    const target = l.store.propose(l.solver, {
      kind: 'fact', topic: 'read_note/result', assertion: '模型待核验结论（新鲜证据）', citations: [freshCite],
    });
    l.store.contest(TRIAL, target.id, { by: 'program', reason: 'check named and topic conflicts', conflictsWith: [obsExp.id, modelConflict.id] });

    // Queue a review on an expired-target entry BEFORE expiry so beginReview runs after expiry.
    const claimQueued = l.store.propose(l.solver, {
      kind: 'fact', topic: 'ce3-queued', assertion: '模型：排队中依据将到期', citations: [expCite2],
    });
    const packages: ReviewPackage[] = [];
    const capReviewer: Reviewer = {
      id: 'memory-agent:cap', simulated: true,
      async review(pkg) {
        packages.push(structuredClone(pkg));
        return { verdict: 'unsupported', citations: [], basis: 'synthetic', usage: { input: 1, output: 1 }, simulated: true };
      },
    };
    const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: capReviewer, meter: meter() });
    const queuedBeforeExpiry = agent.request(TRIAL, claimQueued.id, { requester: 'worker:w1' });
    assert.equal(queuedBeforeExpiry.request.state, 'pending');

    // Expire tExp WITHOUT calling purgeExpired.
    l.at(1000);

    // Counterexample 1: issueBrief & handoff issued AFTER expiry never contain expired text in return value or ev_briefs.data.
    const bMain = l.store.issueBrief(l.solver, 'main');
    const bComp = l.store.issueBrief(l.solver, 'compaction');
    const bPeer = l.store.issueBrief(peer, 'peer');
    const bAudit = l.store.issueBrief(auditor, 'audit');
    const handed = await agent.handoff(l.solver, 'cleanroom', { requests: [], deadline: AbortSignal.timeout(5000) });
    for (const brief of [bMain, bComp, bPeer, bAudit, handed.brief]) {
      assert.ok(!brief.text.includes(SECRET_1) && !brief.text.includes(SECRET_2));
      const persisted = readStoredBrief(l.file, brief.id!);
      assert.ok(!JSON.stringify(persisted).includes(SECRET_1) && !JSON.stringify(persisted).includes(SECRET_2));
    }
    assert.match(bAudit.text, /复核受限（原文已到期）$/m);

    // Counterexample 2: search & MemoryAgent.ask omit expired-source entries for non-audit readers;
    // audit search still returns them with scrubbed assertions & empty quotes, while by secret hits nothing.
    assert.deepEqual(l.store.search(l.solver, SECRET_1), { entries: [], slices: [] });
    assert.deepEqual(agent.ask(l.solver, SECRET_1).slices, []);
    assert.deepEqual(l.store.search(l.solver, 'ce2-topic'), { entries: [], slices: [] });
    const askByTopic = agent.ask(l.solver, 'ce2-topic');
    assert.deepEqual([askByTopic.entries, askByTopic.slices, askByTopic.reviews], [[], [], []]);
    const askObs = agent.ask(l.solver, 'read_note/result');
    assert.ok(!askObs.entries.some(e => e.id === obsExp.id));
    assert.deepEqual(askObs.reviews, []);
    const auditByTopic = l.store.search(auditor, 'ce2-topic', { purpose: 'audit' });
    assert.equal(auditByTopic.entries.length, 1);
    assert.equal(auditByTopic.entries[0]!.id, claimExp.id);
    assert.equal(auditByTopic.entries[0]!.citations[0]?.quote, '');
    const auditObs = l.store.search(auditor, 'read_note/result', { purpose: 'audit' });
    assert.ok(auditObs.entries.some(e => e.id === obsExp.id && !e.assertion.includes(SECRET_1) && e.citations[0]?.quote === ''));

    // Counterexample 3: ReviewPackage.conflicts excludes both topic-matched obsExp and named modelConflict;
    // openReview/beginReview on expired target skips with basis_restricted and zero reviewer calls.
    const conflictReq = agent.request(TRIAL, target.id, { requester: 'worker:w1', trigger: 'conflict' });
    await agent.process(TRIAL, conflictReq.request.id);
    const pkg = packages.at(-1)!;
    assert.ok(!pkg.conflicts.some(c => c.entryId === obsExp.id || c.entryId === modelConflict.id));
    assert.ok(!JSON.stringify(pkg).includes(SECRET_1) && !JSON.stringify(pkg).includes(SECRET_2));

    const callsBefore = packages.length;
    const expAssess = agent.request(TRIAL, claimExp.id, { requester: 'worker:w1' });
    assert.deepEqual([expAssess.request.state, expAssess.request.reason, packages.length], ['skipped', 'basis_restricted', callsBefore]);
    const lateBegin = await agent.process(TRIAL, queuedBeforeExpiry.request.id);
    assert.deepEqual([lateBegin.state, lateBegin.reason, packages.length], ['skipped', 'basis_restricted', callsBefore]);

    // Counterexample 5 (post-purge read-only reopen): audit().revisions, entries, render, inspectEvidence all clean.
    assert.equal(l.store.purgeExpired(TRIAL), 1);
    const roAfterPurge = l.reopen(true);
    const postDump = JSON.stringify([
      roAfterPurge.audit(auditor).revisions,
      roAfterPurge.entries(auditor, 'audit'),
      roAfterPurge.render(auditor, 'audit'),
      inspectEvidence(l.file, { now: () => 1000 }),
    ]);
    assert.ok(!postDump.includes(SECRET_1) && !postDump.includes(SECRET_2));
    assert.match(roAfterPurge.render(auditor, 'audit').text, /复核受限（原文已到期）$/m);
  }

  // Part B: Counterexample 4 Variant A (truncated + retainUntil cachedBrief) and Variant B (restored origin-expired cachedBrief).
  for (const variant of ['truncated', 'restored'] as const) {
    const l = lab(t);
    const SECRET = `SYNTH_CE4_${variant.toUpperCase()}`;
    const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };
    if (variant === 'truncated') {
      const snap = toSnapshot(settled('c-trunc', 'read_note', { path: 't.txt' }, SECRET + '_CUT_TAIL'), ['arguments', 'result'], SECRET.length);
      const tTrunc = l.store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, snap, { retainUntil: 1000 });
      l.store.observe(TRIAL, l.cite(l.solver, tTrunc.traceId, 'result', SECRET));
    } else {
      const t1 = l.record('c-t1', 'read_note', { path: 'a.txt' }, SECRET, { retainUntil: 1000 });
      const t2 = l.record('c-t2', 'read_note', { path: 'b.txt' }, 'SYNTH_CE4_FRESH_T2');
      const obs = l.store.observe(TRIAL, l.cite(l.solver, t1.traceId, 'result', SECRET));
      l.store.supersede(TRIAL, obs.id, { by: 'program', reason: 'switch' });
      l.store.restore(TRIAL, obs.id, { by: 'w1', citations: [l.cite(l.solver, t2.traceId, 'result', 'SYNTH_CE4_FRESH_T2')] });
    }
    const comp = l.store.issueBrief(l.solver, 'compaction');
    const aud = l.store.issueBrief(auditor, 'audit');
    assert.ok(comp.text.includes(SECRET) && aud.text.includes(SECRET));
    assert.ok(l.store.cachedBrief(l.solver, 'compaction'));
    assert.ok(l.store.cachedBrief(auditor, 'audit'));

    // Expire WITHOUT calling purgeExpired: cachedBrief must return null for both solver and auditor.
    l.at(1000);
    assert.equal(l.store.cachedBrief(l.solver, 'compaction'), null, `${variant}: solver cachedBrief must miss`);
    assert.equal(l.store.cachedBrief(auditor, 'audit'), null, `${variant}: auditor cachedBrief must miss`);
    assert.ok(!l.store.render(l.solver, 'compaction').text.includes(SECRET));
    assert.ok(!l.store.render(auditor, 'audit').text.includes(SECRET));
  }

  // Part C: Section 2.3 & 2.5 — after v1 expires & purges, writing v2 of the SAME callId retains v2 intact
  // and inspectEvidence keeps v1 expired metadata isolated from v2; control: writing v2 after v1 withdrawTrace inherits withdrawn.
  {
    const l = lab(t);
    const V1 = 'SYNTH_S23_V1_EXP';
    const V2 = 'SYNTH_S23_V2_FRESH';
    const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };
    const v1 = l.record('c-same', 'read_note', { path: 'v1.txt' }, V1, { retainUntil: 1000 });
    l.store.observe(TRIAL, l.cite(l.solver, v1.traceId, 'result', V1));
    l.at(1000);
    assert.equal(l.store.purgeExpired(TRIAL), 1);

    // Record v2 of the SAME callId after v1 expired & purged.
    const v2 = l.record('c-same', 'read_note', { path: 'v2.txt' }, V2, { retainUntil: 5000 });
    assert.equal(v2.traceId, v1.traceId);
    assert.equal(v2.version, 2);
    const v2Meta = l.store.trace(auditor, 'audit', v2.traceId, 2)!;
    assert.equal(v2Meta.risk.withdrawn, null);
    assert.equal(v2Meta.fields.result.purged, false);
    assert.equal(l.store.readTrace(l.solver, 'query', { traceId: v2.traceId, version: 2, field: 'result' }).status, 'ok');
    const v2Cite = l.cite(l.solver, v2.traceId, 'result', V2, 2);
    l.store.observe(TRIAL, v2Cite);

    const inspected = inspectEvidence(l.file, { now: () => 1000 });
    assert.equal(inspected[0]?.access, 'audit');
    if (inspected[0]?.access === 'audit') {
      const c1 = inspected[0].citations.find(c => c.traceId === v1.traceId && c.version === 1)!;
      const c2 = inspected[0].citations.find(c => c.traceId === v2.traceId && c.version === 2)!;
      assert.equal(c1.check, 'review_restricted');
      assert.equal(c1.quote, '');
      assert.deepEqual((c1 as { expired?: unknown }).expired, { retainUntil: 1000, purgedAt: 1000 });
      assert.equal(c2.check, 'ok');
      assert.equal(c2.quote, V2);
      assert.equal('expired' in c2, false);
    }

    // Control: withdrawTrace on another callId causes subsequent v2 of that callId to inherit withdrawn.
    const w1 = l.record('c-w', 'read_note', { path: 'w1.txt' }, 'SYNTH_W1');
    l.store.withdrawTrace(TRIAL, w1.traceId, 'withdrawn control');
    const w2 = l.record('c-w', 'read_note', { path: 'w2.txt' }, 'SYNTH_W2');
    assert.equal(w2.traceId, w1.traceId);
    assert.equal(l.store.trace(auditor, 'audit', w2.traceId, 2)?.risk.withdrawn, 'withdrawn control');
    assert.equal(l.store.readTrace(auditor, 'audit', { traceId: w2.traceId, version: 2, field: 'result' }).status, 'restricted');
  }
});

test('T04 T30 before purgeExpired, expired citation or expired-origin entry is immediately hidden from all non-audit readers while staying uncontested in audit', async t => {
  const l = lab(t);
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace: 'ws-1' });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b2', ...peerHost });
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w1', branchId: 'b1-clean', workspace: 'ws-1', parent: 'b1' });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b1-clean', ...cleanHost });
  const peer: Reader = { trialId: TRIAL, id: 'peer', workerId: 'w2', branchId: 'b2' };
  const sub: Reader = { trialId: TRIAL, id: 'sub', workerId: 'w2', branchId: 'b2', topics: ['room'] };
  const clean: Reader = { trialId: TRIAL, id: 'clean', workerId: 'w1', branchId: 'b1-clean' };
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };

  const EXP_RAW = 'SYNTH_ADMIT_EXP_11AA';
  const CLEAN_RAW = 'SYNTH_ADMIT_CLEAN_22BB';
  const RESTORE_RAW = 'SYNTH_ADMIT_RESTORE_33CC';
  const tExp = l.record('c-exp', 'read_note', { path: 'exp.txt' }, EXP_RAW, { retainUntil: 1000 });
  const tClean = l.record('c-clean', 'read_note', { path: 'clean.txt' }, CLEAN_RAW);
  const tRestoreOnly = l.record('c-rest', 'read_note', { path: 'rest.txt' }, RESTORE_RAW);

  const expCite = l.cite(l.solver, tExp.traceId, 'result', EXP_RAW);
  const cleanCite = l.cite(l.solver, tClean.traceId, 'result', CLEAN_RAW);
  const restCite = l.cite(l.solver, tRestoreOnly.traceId, 'result', RESTORE_RAW);

  const obsPrivate = l.store.observe(TRIAL, expCite);
  const obsShared = l.store.share(TRIAL, l.store.observe(TRIAL, expCite).id, 'test');
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });
  const claimVerified = l.store.propose(l.solver, {
    kind: 'fact', topic: 'room', assertion: '模型结论：B室待确认', citations: [expCite],
  });
  await agent.process(TRIAL, agent.request(TRIAL, claimVerified.id, { requester: 'worker:w1' }).request.id);
  l.store.share(TRIAL, claimVerified.id, 'test');

  const obsRestored = l.store.observe(TRIAL, expCite);
  l.store.supersede(TRIAL, obsRestored.id, { by: 'program', reason: 'switch' });
  l.store.restore(TRIAL, obsRestored.id, { by: 'w1', citations: [restCite] });
  await agent.process(TRIAL, agent.request(TRIAL, obsRestored.id, { requester: 'worker:w1' }).request.id);
  l.store.share(TRIAL, obsRestored.id, 'test');

  const cleanShared = l.store.share(TRIAL, l.store.observe(TRIAL, cleanCite).id, 'test');
  const opNote = l.store.addOperatorNote(TRIAL, {
    branchId: 'b1', operator: 'alice', topic: 'room', text: '人工指令：对照保留', authorization: 'auth-1',
  });

  // Sanity before expiry: non-audit readers see all of them; record query delivery for revocation notice verification.
  const verifiedBefore = l.store.entry(l.solver, 'main', claimVerified.id)!;
  assert.ok(verifiedBefore && l.store.entry(l.solver, 'main', obsPrivate.id));
  assert.equal(l.store.recordQuery(l.solver, [{ id: verifiedBefore.id, rev: verifiedBefore.rev }], []), 1);
  assert.ok(l.store.facts(peer, 'peer').some(f => f.id === claimVerified.id));
  assert.ok(l.store.facts(clean, 'cleanroom').some(f => f.id === obsRestored.id));
  assert.equal(l.store.readTrace(clean, 'query', { traceId: tRestoreOnly.traceId, version: 1, field: 'result' }).status, 'ok');

  // Expire tExp WITHOUT calling purgeExpired.
  l.at(1000);

  // Direct admit() denies expired citation and expired-origin restored entry with tainted_source for non-audit readers.
  const b1Branch: Branch = { id: 'b1', trialId: TRIAL, workerId: 'w1', parent: null, workspace: 'ws-1' };
  const b1CleanBranch: Branch = { id: 'b1-clean', trialId: TRIAL, workerId: 'w1', parent: 'b1', workspace: 'ws-1' };
  const toField = (f: { state: string; purged: boolean; truncated: boolean; hostRedacted: boolean }) =>
    ({ stored: f.state === 'stored', purged: f.purged, truncated: f.truncated, hostRedacted: f.hostRedacted });
  const traceStatusOf = (tRef: { traceId: string; version: number }): TraceStatus => {
    const s = l.store.trace(auditor, 'audit', tRef.traceId, tRef.version)!;
    return {
      id: s.id, version: s.version, trialId: TRIAL, workerId: s.workerId, branchId: s.branchId, workspace: s.workspace,
      tool: s.tool, callId: s.callId, exit: s.exit, tainted: s.risk.tainted !== null, withdrawn: s.risk.withdrawn !== null,
      expired: s.retainUntil !== null && 1000 >= s.retainUntil,
      fields: { arguments: toField(s.fields.arguments), result: toField(s.fields.result) },
    };
  };
  const verifiedLatest = l.store.entry(auditor, 'audit', claimVerified.id)!;
  const restoredLatest = l.store.entry(auditor, 'audit', obsRestored.id)!;
  const unitCtx: GateContext = {
    trialId: TRIAL,
    branches: new Map([['b1', b1Branch], ['b1-clean', b1CleanBranch]]),
    traces: new Map([
      [`${tExp.traceId}@1`, traceStatusOf(tExp)],
      [`${tRestoreOnly.traceId}@1`, traceStatusOf(tRestoreOnly)],
    ]),
    access: { identity: 'worker', raw: true },
    origins: new Map([[obsRestored.id, expCite]]),
  };
  assert.deepEqual(admit(l.solver, 'main', { type: 'entry', entry: verifiedLatest }, unitCtx),
    { ok: false, reason: 'tainted_source' });
  assert.deepEqual(admit(clean, 'cleanroom', { type: 'entry', entry: restoredLatest }, unitCtx),
    { ok: false, reason: 'tainted_source' });

  // Non-audit read paths hide expired-citation & expired-origin entries immediately, keeping unrelated controls.
  const expiredIds = [obsPrivate.id, obsShared.id, claimVerified.id, obsRestored.id];
  for (const [reader, purpose] of [
    [l.solver, 'main'], [l.solver, 'compaction'], [l.solver, 'query'],
    [peer, 'peer'], [sub, 'subtask'], [clean, 'cleanroom'],
  ] as const) {
    for (const id of expiredIds) assert.equal(l.store.entry(reader, purpose, id), null, `${reader.id}/${purpose} ${id}`);
    const entries = l.store.entries(reader, purpose);
    assert.ok(!entries.some(e => expiredIds.includes(e.id)), `${reader.id}/${purpose} entries`);
    const brief = l.store.issueBrief(reader, purpose);
    assert.ok(!brief.entries.some(r => expiredIds.includes(r.id)), `${reader.id}/${purpose} issueBrief`);
    assert.ok(!brief.text.includes('模型结论'), `${reader.id}/${purpose} text`);
  }
  const handoff = await agent.handoff(l.solver, 'cleanroom', { requests: [], deadline: AbortSignal.timeout(5000) });
  assert.ok(!handoff.brief.entries.some(r => expiredIds.includes(r.id)));
  assert.ok(handoff.brief.entries.some(r => r.id === cleanShared.id));
  assert.ok(l.store.facts(l.solver, 'main').some(f => f.id === cleanShared.id));
  assert.ok(l.store.render(l.solver, 'main').entries.some(r => r.id === opNote.id));
  assert.equal(l.store.search(l.solver, '模型结论').entries.length, 0);
  assert.deepEqual(
    l.store.readTrace(clean, 'query', { traceId: tRestoreOnly.traceId, version: 1, field: 'result' }),
    { status: 'denied', reason: 'cleanroom_lineage' },
  );
  assert.equal(l.store.readTrace(clean, 'query', { traceId: tClean.traceId, version: 1, field: 'result' }).status, 'ok');

  // Audit reader STILL sees all expired-backed entries (uncontested until purgeExpired, with redacted excerpts).
  for (const id of expiredIds) {
    const e = l.store.entry(auditor, 'audit', id);
    assert.ok(e && e.status !== 'contested', `audit keeps ${id} uncontested before purgeExpired`);
  }
  assert.equal(l.store.entry(auditor, 'audit', obsRestored.id)?.assertion,
    '调用 read_note（c-exp）以 success 结束，返回含原文（已因留存到期清除）');
  const auditSearch = l.store.search(auditor, '模型结论', { purpose: 'audit' });
  assert.equal(auditSearch.entries.length, 1);
  assert.equal(auditSearch.entries[0]!.citations[0]?.quote, '');
  assert.match(l.store.render(auditor, 'audit').text, /复核受限（原文已到期）$/m);

  // purgeExpired still permanently contests and emits notices.
  assert.equal(l.store.purgeExpired(TRIAL), 1);
  for (const id of expiredIds) {
    assert.equal(l.store.entry(auditor, 'audit', id)?.status, 'contested');
    assert.equal(l.store.entry(auditor, 'audit', id)?.relations.reason, 'basis_expired');
  }
  assert.ok(l.store.notices(l.solver).some(n => n.entryId === claimVerified.id && n.reason === 'basis_expired'));
});

test('T30 clean audit brief issued after purgeExpired is preserved with zero writes on repeat purgeExpired', t => {
  const l = lab(t);
  const SECRET = 'SYNTH_POST_PURGE_BRIEF_11AA';
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };
  const tr = l.record('c-post', 'read_note', { path: 'p.txt' }, SECRET, { retainUntil: 1000 });
  const cite = l.cite(l.solver, tr.traceId, 'result', SECRET);
  const obs = l.store.observe(TRIAL, cite);
  const claim = l.store.propose(l.solver, { kind: 'fact', topic: 'room', assertion: '模型：清理后简报保留测试', citations: [cite] });

  l.at(1000);
  assert.equal(l.store.purgeExpired(TRIAL), 1);

  const auditBriefAfter = l.store.issueBrief(auditor, 'audit');
  assert.ok(auditBriefAfter.entries.some(r => r.id === obs.id) && auditBriefAfter.entries.some(r => r.id === claim.id));
  assert.match(auditBriefAfter.text, /复核受限（原文已到期）$/m);
  assert.ok(!auditBriefAfter.text.includes(SECRET));

  l.at(1200);
  const observerDb = new DatabaseSync(l.file, { readOnly: true });
  t.after(() => observerDb.close());
  const dvBefore = Number(observerDb.prepare('PRAGMA data_version').get()!.data_version);
  const trialBefore = observerDb.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL)!;
  const eventsBefore = l.store.audit(auditor).events.length;

  assert.equal(l.store.purgeExpired(TRIAL), 0);
  assert.equal(Number(observerDb.prepare('PRAGMA data_version').get()!.data_version), dvBefore);
  assert.deepEqual(observerDb.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL)!, trialBefore);
  assert.equal(l.store.audit(auditor).events.length, eventsBefore);
  assert.equal(readStoredBrief(l.file, auditBriefAfter.id!)?.data?.text, auditBriefAfter.text);
});

test('T30 T34 trace_scrubbed.details.versions excludes versions processed only for usage_expired', t => {
  const l = lab(t);
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };
  const V1 = 'SYNTH_VER_U1_AAAA';
  const V2 = 'SYNTH_VER_E2_BBBB';
  const V3 = 'SYNTH_VER_U3_CCCC';
  const v1 = l.record('c-ver-mix', 'read_note', { path: 'v1.txt' }, V1, { retainUntil: 1000, useUntil: 2000 });
  const v2 = l.record('c-ver-mix', 'read_note', { path: 'v2.txt' }, V2, { retainUntil: 2000 });
  assert.equal(v1.traceId, v2.traceId);
  l.store.observe(TRIAL, l.cite(l.solver, v1.traceId, 'result', V1, 1));
  l.store.observe(TRIAL, l.cite(l.solver, v2.traceId, 'result', V2, 2));

  // t = 1000: v1 expiry scrub only; usage_expired is still in the future.
  l.at(1000);
  assert.equal(l.store.purgeExpired(TRIAL), 1);
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);
  const scrubAt1000 = l.store.audit(auditor).events.filter(e => e.name === 'trace_scrubbed');
  assert.equal(scrubAt1000.length, 1);
  assert.deepEqual(scrubAt1000[0]!.details.versions, [1]);

  // t = 2000: v1 has ONLY usage_expired pending, while v2 expires for scrub; versions must list ONLY [2].
  l.at(2000);
  assert.equal(l.store.purgeExpired(TRIAL), 2);
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), true);
  assert.equal(l.store.confirmIsolation(TRIAL, 'b1', 'operator:test'), 1);
  const scrubAt2000 = l.store.audit(auditor).events.filter(e => e.name === 'trace_scrubbed');
  assert.equal(scrubAt2000.length, 2);
  assert.deepEqual(scrubAt2000[1]!.details.versions, [2]);

  // Pure usage_expired pass on another version emits zero trace_scrubbed events.
  const v3 = l.record('c-ver-pure-use', 'read_note', { path: 'v3.txt' }, V3, { retainUntil: 2500, useUntil: 3000 });
  l.store.observe(TRIAL, l.cite(l.solver, v3.traceId, 'result', V3, 1));
  l.at(2500);
  assert.equal(l.store.purgeExpired(TRIAL), 1);
  const scrubCountBeforeUsageOnly = l.store.audit(auditor).events.filter(e => e.name === 'trace_scrubbed').length;
  l.at(3000);
  assert.equal(l.store.purgeExpired(TRIAL), 1);
  assert.equal(l.store.audit(auditor).events.filter(e => e.name === 'trace_scrubbed').length, scrubCountBeforeUsageOnly);
});

test('T05 T30 putSnapshot rejects useUntil without retainUntil and allows useUntil earlier than retainUntil', t => {
  const l = lab(t);
  const snap = toSnapshot(settled('c-only-use', 'read_note', { path: 'u.txt' }, 'SYNTH_ONLY_USE'), ['arguments', 'result']);
  assert.throws(() => l.store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, snap, { useUntil: 1000 }), /Invalid usage deadline/);

  // useUntil < retainUntil is valid: nothing isolates before retainUntil, then retention expiry isolates immediately.
  const EARLY_RAW = 'SYNTH_USE_BEFORE_RET_11XX';
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace: 'ws-1' });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b2', ...peerHost });
  const peer: Reader = { trialId: TRIAL, id: 'peer', workerId: 'w2', branchId: 'b2' };
  const tEarly = l.record('c-early-use', 'read_note', { path: 'e.txt' }, EARLY_RAW, { useUntil: 1000, retainUntil: 2000 });
  const obsEarly = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(l.solver, tEarly.traceId, 'result', EARLY_RAW)).id, 'test');
  const peerBrief = l.store.issueBrief(peer, 'peer');
  l.store.markBrief(TRIAL, peerBrief.id!, 'submitted');

  l.at(1000);
  assert.equal(l.store.purgeExpired(TRIAL), 0, 'useUntil before retainUntil does not purge or isolate before retainUntil');
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);
  assert.equal(l.store.isolationPending(TRIAL, 'b2'), false);

  l.at(2000);
  assert.equal(l.store.purgeExpired(TRIAL), 1);
  assert.deepEqual(scanEvTables(l.file, EARLY_RAW), []);
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), true);
  assert.equal(l.store.isolationPending(TRIAL, 'b2'), true);
  assert.ok(l.store.isolation(TRIAL).some(r => r.branchId === 'b2' && r.entryId === obsEarly.id && r.reason === 'usage_expired'));
});

test('T30 already-purged fields stay non-quotable and locatable as review_restricted even if opened with clock earlier than retainUntil', t => {
  const l = lab(t);
  const SECRET = 'SYNTH_EARLY_CLK_PURGED_77K';
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };
  const t1 = l.record('c-early', 'read_note', { path: 'p.txt' }, SECRET, { retainUntil: 1000 });
  const cite = l.cite(l.solver, t1.traceId, 'result', SECRET);
  l.store.observe(TRIAL, cite);
  l.at(1000);
  assert.equal(l.store.purgeExpired(TRIAL), 1);

  // Open read-only with a clock BEFORE retainUntil (500 < 1000): field is still purged in ev_fields.
  l.at(500);
  const roEarly = l.reopen(true);
  assert.deepEqual(roEarly.locate(auditor, 'audit', { ...cite, quote: '' }), { ok: false, reason: 'review_restricted' });
  const auditText = roEarly.render(auditor, 'audit').text;
  assert.doesNotMatch(auditText, /「」/);
  assert.match(auditText, /复核受限 原文未授权$/m);

  const inspected = inspectEvidence(l.file, { now: () => 500 });
  assert.equal(inspected[0]?.access, 'audit');
  if (inspected[0]?.access === 'audit') {
    const c = inspected[0].citations[0]!;
    assert.equal(c.check, 'review_restricted');
    assert.deepEqual((c as { expired?: unknown }).expired, { retainUntil: 1000, purgedAt: 1000 });
  }
});

test('T30 inspectEvidence includes per-version purgedAt on expired citations (null before purgeExpired, purge time after)', t => {
  const l = lab(t);
  l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true });
  const V1 = 'SYNTH_INSP_V1_1111';
  const V2 = 'SYNTH_INSP_V2_2222';
  const v1 = l.record('c-insp', 'read_note', { path: 'v1.txt' }, V1, { retainUntil: 1000 });
  const v2 = l.record('c-insp', 'read_note', { path: 'v2.txt' }, V2, { retainUntil: 2000 });
  l.store.observe(TRIAL, l.cite(l.solver, v1.traceId, 'result', V1, 1));
  l.store.observe(TRIAL, l.cite(l.solver, v2.traceId, 'result', V2, 2));

  // Unpurged expired v1 -> purgedAt is null; v2 unexpired.
  l.at(1000);
  const before = inspectEvidence(l.file, { now: () => 1000 });
  assert.equal(before[0]?.access, 'audit');
  if (before[0]?.access === 'audit') {
    const c1 = before[0].citations.find(c => c.version === 1)!;
    const c2 = before[0].citations.find(c => c.version === 2)!;
    assert.deepEqual((c1 as { expired?: unknown }).expired, { retainUntil: 1000, purgedAt: null });
    assert.equal(c2.check, 'ok');
    assert.equal('expired' in c2, false);
  }

  // Purge v1 at t = 1200 -> v1 has purgedAt: 1200, v2 still ok.
  l.at(1200);
  assert.equal(l.store.purgeExpired(TRIAL), 1);
  const mid = inspectEvidence(l.file, { now: () => 1200 });
  assert.equal(mid[0]?.access, 'audit');
  if (mid[0]?.access === 'audit') {
    const c1 = mid[0].citations.find(c => c.version === 1)!;
    const c2 = mid[0].citations.find(c => c.version === 2)!;
    assert.deepEqual((c1 as { expired?: unknown }).expired, { retainUntil: 1000, purgedAt: 1200 });
    assert.equal(c2.check, 'ok');
  }

  // Purge v2 at t = 2500 -> each version retains its own purgedAt.
  l.at(2500);
  assert.equal(l.store.purgeExpired(TRIAL), 1);
  const after = inspectEvidence(l.file, { now: () => 2500 });
  assert.equal(after[0]?.access, 'audit');
  if (after[0]?.access === 'audit') {
    const c1 = after[0].citations.find(c => c.version === 1)!;
    const c2 = after[0].citations.find(c => c.version === 2)!;
    assert.deepEqual((c1 as { expired?: unknown }).expired, { retainUntil: 1000, purgedAt: 1200 });
    assert.deepEqual((c2 as { expired?: unknown }).expired, { retainUntil: 2000, purgedAt: 2500 });
  }
});

test('T05 T34 usage_expired skips non-producing branch consuming only a moved model entry while isolating one consuming a restored program observation', async t => {
  const l = lab(t);
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace: 'ws-1' });
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w3', branchId: 'b3', workspace: 'ws-1' });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b2', ...peerHost });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b3', ...b3Host });
  const b2: Reader = { trialId: TRIAL, id: 'r2', workerId: 'w2', branchId: 'b2' };
  const b3: Reader = { trialId: TRIAL, id: 'r3', workerId: 'w3', branchId: 'b3' };
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };

  const EXP_M = 'SYNTH_COMBO_MODEL_EXP';
  const EXP_O = 'SYNTH_COMBO_OBS_EXP';
  const CLEAN = 'SYNTH_COMBO_CLEAN';
  const tExp = l.record('c-combo-exp', 'read_note', { path: 'exp.txt' }, `${EXP_M}\n${EXP_O}`, { retainUntil: 1000, useUntil: 1000 });
  const tClean = l.record('c-combo-clean', 'read_note', { path: 'clean.txt' }, CLEAN);
  const cleanCite = l.cite(l.solver, tClean.traceId, 'result', CLEAN);
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });

  // Model entry originally cited tExp, moved cleanly via restore onto tClean, verified & shared BEFORE b2 reads it.
  const modelMoved = l.store.propose(l.solver, {
    kind: 'fact', topic: 'model-moved', assertion: '模型结论：已改用干净依据',
    citations: [l.cite(l.solver, tExp.traceId, 'result', EXP_M)],
  });
  l.store.supersede(TRIAL, modelMoved.id, { by: 'program', reason: 'switch model basis' });
  l.store.restore(TRIAL, modelMoved.id, { by: 'w1', citations: [cleanCite] });
  await agent.process(TRIAL, agent.request(TRIAL, modelMoved.id, { requester: 'worker:w1' }).request.id);
  l.store.share(TRIAL, modelMoved.id, 'test');

  // Program observation originally cited tExp, restored onto tClean (still retains rev-1 tExp origin), verified & shared.
  const obsRestored = l.store.observe(TRIAL, l.cite(l.solver, tExp.traceId, 'result', EXP_O));
  l.store.supersede(TRIAL, obsRestored.id, { by: 'program', reason: 'switch obs basis' });
  l.store.restore(TRIAL, obsRestored.id, { by: 'w1', citations: [cleanCite] });
  await agent.process(TRIAL, agent.request(TRIAL, obsRestored.id, { requester: 'worker:w1' }).request.id);
  const obsShared = l.store.share(TRIAL, obsRestored.id, 'test');

  // b2 consumes ONLY modelMoved (rev 4 on cleanCite) via submitted peer brief; b3 consumes obsRestored via ask_memory.
  const b2Brief = l.store.issueBrief({ ...b2, topics: ['model-moved'] }, 'peer');
  assert.deepEqual(b2Brief.entries.map(e => e.id), [modelMoved.id]);
  l.store.markBrief(TRIAL, b2Brief.id!, 'submitted');
  assert.equal(l.store.recordQuery(b3, [{ id: obsRestored.id, rev: obsShared.rev }], []), 1);

  l.at(1000);
  assert.equal(l.store.purgeExpired(TRIAL), 1);
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), true, 'producer isolates');
  assert.equal(l.store.isolationPending(TRIAL, 'b2'), false, 'consumer of only moved model entry does not isolate');
  assert.equal(l.store.isolationPending(TRIAL, 'b3'), true, 'consumer of restored program obs isolates');
  assert.equal(l.store.entry(auditor, 'audit', modelMoved.id)?.status, 'verified');
  assert.equal(l.store.entry(auditor, 'audit', obsRestored.id)?.status, 'contested');
  assert.ok(l.store.isolation(TRIAL).some(r => r.branchId === 'b3' && r.entryId === obsRestored.id && r.reason === 'usage_expired'));
});

test('T30 partial-scrub legacy ledger (entries scrubbed, ev_brief_raw absent, brief still holds raw text) is scrubbed by purgeExpired with zero-write repeat', t => {
  const l = lab(t);
  const SECRET = 'SYNTH_PARTIAL_LEGACY_EXP_55MM';
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };
  const tr = l.record('c-part-exp', 'read_note', { path: 'part.txt' }, SECRET, { retainUntil: 1000 });
  const cite = l.cite(l.solver, tr.traceId, 'result', SECRET);
  const claim = l.store.propose(l.solver, { kind: 'fact', topic: 'room', assertion: '模型：旧简报漏清反例', citations: [cite] });
  const brief = l.store.issueBrief(l.solver, 'compaction');
  assert.ok(brief.text.includes(SECRET));
  assert.deepEqual(brief.entries, [{ id: claim.id, rev: 1 }]);

  // Simulate older/partial migration: ev_fields cleared, claim#1 scrubbed + claim#2 contested,
  // no ev_brief_raw row for brief, while brief.data.text STILL retains SECRET.
  const rawDb = new DatabaseSync(l.file);
  try {
    rawDb.prepare('UPDATE ev_fields SET text=NULL, purged_at=? WHERE trace_id=?').run(1000, tr.traceId);
    const rev1 = { ...claim, citations: [{ ...cite, quote: '' }] };
    const rev2 = { ...rev1, rev: 2, ledgerRev: claim.ledgerRev + 1, at: 1000, status: 'contested', relations: { ...rev1.relations, reason: 'basis_expired' } };
    rawDb.prepare('UPDATE ev_entries SET data=? WHERE id=? AND rev=1').run(JSON.stringify(rev1), claim.id);
    rawDb.prepare('INSERT INTO ev_entries(id,rev,trial_id,ledger_rev,data) VALUES(?,?,?,?,?)')
      .run(claim.id, 2, TRIAL, rev2.ledgerRev, JSON.stringify(rev2));
    rawDb.prepare('INSERT INTO ev_events(trial_id,at,name,details) VALUES(?,?,?,?)')
      .run(TRIAL, 1000, 'retention_purged', JSON.stringify({ traces: [`${tr.traceId}@1`] }));
    rawDb.prepare('DELETE FROM ev_brief_raw WHERE brief_id=?').run(brief.id);
  } finally {
    rawDb.close();
  }
  assert.ok(scanEvTables(l.file, SECRET).length > 0);

  l.at(1500);
  const rw = l.reopen(false);
  assert.equal(rw.purgeExpired(TRIAL), 1);
  assert.deepEqual(scanEvTables(l.file, SECRET), []);
  assert.equal(readStoredBrief(l.file, brief.id!)?.data?.text, '');
  const scrubEvents = rw.audit(auditor).events.filter(e => e.name === 'trace_scrubbed' && e.details.reason === 'retention_expired');
  assert.equal(scrubEvents.length, 1);
  assert.equal(scrubEvents[0]!.details.briefs, 1);

  // A new clean audit brief issued afterwards (with ev_brief_raw row = []) stays intact on repeat purgeExpired.
  const cleanAfter = rw.issueBrief(auditor, 'audit');
  assert.match(cleanAfter.text, /复核受限（原文已到期）$/m);

  // Repeat purgeExpired performs zero writes.
  l.at(2000);
  const observerDb = new DatabaseSync(l.file, { readOnly: true });
  t.after(() => observerDb.close());
  const dvBefore = Number(observerDb.prepare('PRAGMA data_version').get()!.data_version);
  const trialBefore = observerDb.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL)!;
  const eventsBefore = rw.audit(auditor).events.length;
  assert.equal(rw.purgeExpired(TRIAL), 0);
  assert.equal(Number(observerDb.prepare('PRAGMA data_version').get()!.data_version), dvBefore);
  assert.deepEqual(observerDb.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL)!, trialBefore);
  assert.equal(rw.audit(auditor).events.length, eventsBefore);
  assert.equal(readStoredBrief(l.file, cleanAfter.id!)?.data?.text, cleanAfter.text);
});

test('T30 clean v1 audit brief issued after v1 purge stays intact with zero writes when v2 of same trace later expires', t => {
  const l = lab(t);
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };
  const V1 = 'SYNTH_MV_BRIEF_V1_11AA';
  const V2 = 'SYNTH_MV_BRIEF_V2_22BB';
  const KEEP = 'SYNTH_MV_BRIEF_KEEP_33CC';

  const v1 = l.record('c-mv-brief', 'read_note', { path: 'v1.txt' }, V1, { retainUntil: 1000 });
  const v2 = l.record('c-mv-brief', 'read_note', { path: 'v2.txt' }, V2, { retainUntil: 2000 });
  const keep = l.record('c-mv-keep', 'read_note', { path: 'keep.txt' }, KEEP);
  assert.equal(v1.traceId, v2.traceId);

  const obs1 = l.store.observe(TRIAL, l.cite(l.solver, v1.traceId, 'result', V1, 1));
  const claim1 = l.store.propose(l.solver, { kind: 'fact', topic: 'mv-v1', assertion: '模型：v1 结论', citations: [l.cite(l.solver, v1.traceId, 'result', V1, 1)] });
  l.store.observe(TRIAL, l.cite(l.solver, keep.traceId, 'result', KEEP, 1));

  l.at(1000);
  assert.equal(l.store.purgeExpired(TRIAL), 1);

  // Clean audit brief issued AFTER v1 purge includes scrubbed v1 revisions (obs1 & claim1) plus KEEP.
  const auditAfterV1 = l.store.issueBrief(auditor, 'audit');
  assert.ok(auditAfterV1.entries.some(r => r.id === obs1.id) && auditAfterV1.entries.some(r => r.id === claim1.id));
  assert.match(auditAfterV1.text, /复核受限（原文已到期）$/m);
  assert.ok(auditAfterV1.text.includes(KEEP) && !auditAfterV1.text.includes(V1));

  // Later at t = 1200, observe v2 and issue a brief that actually renders V2 raw excerpt.
  l.at(1200);
  l.store.observe(TRIAL, l.cite(l.solver, v2.traceId, 'result', V2, 2));
  const compWithV2 = l.store.issueBrief(l.solver, 'compaction');
  assert.ok(compWithV2.text.includes(V2));

  // At t = 2000, v2 expires: compWithV2 is scrubbed, while clean auditAfterV1 stays intact!
  l.at(2000);
  assert.equal(l.store.purgeExpired(TRIAL), 1);
  assert.deepEqual(scanEvTables(l.file, V2), []);
  assert.equal(readStoredBrief(l.file, compWithV2.id!)?.data?.text, '');
  assert.equal(readStoredBrief(l.file, auditAfterV1.id!)?.data?.text, auditAfterV1.text);
  const scrubs = l.store.audit(auditor).events.filter(e => e.name === 'trace_scrubbed');
  assert.deepEqual(scrubs.at(-1)?.details.versions, [2]);

  // Subsequent purgeExpired does zero writes and keeps auditAfterV1 intact.
  l.at(2500);
  const observerDb = new DatabaseSync(l.file, { readOnly: true });
  t.after(() => observerDb.close());
  const dvBefore = Number(observerDb.prepare('PRAGMA data_version').get()!.data_version);
  assert.equal(l.store.purgeExpired(TRIAL), 0);
  assert.equal(Number(observerDb.prepare('PRAGMA data_version').get()!.data_version), dvBefore);
  assert.equal(readStoredBrief(l.file, auditAfterV1.id!)?.data?.text, auditAfterV1.text);
});

test('T30 new brief citing expired/withdrawn entry without rendered raw text (原文未授权) is preserved on purgeExpired and withdrawTrace', async t => {
  const l = lab(t);
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace: 'ws-1' });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b2', ...peerHost });
  const peer: Reader = { trialId: TRIAL, id: 'peer', workerId: 'w2', branchId: 'b2' };
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });

  const EXP_RAW = 'SYNTH_NO_RAW_RENDER_EXP_11X';
  const WITH_RAW = 'SYNTH_NO_RAW_RENDER_WITH_22Y';
  const OBS_RAW = 'SYNTH_WITH_RAW_ASSERTION_33Z';

  const tExp = l.record('c-nre', 'read_note', { path: 'e.txt' }, EXP_RAW, { retainUntil: 1000 });
  const tWith = l.record('c-nrw', 'read_note', { path: 'w.txt' }, WITH_RAW);
  const tObs = l.record('c-obs', 'read_note', { path: 'o.txt' }, OBS_RAW);

  const claimExp = l.store.propose(l.solver, {
    kind: 'fact', topic: 'topic-exp', assertion: '模型结论：无需摘录甲',
    citations: [l.cite(l.solver, tExp.traceId, 'result', EXP_RAW)],
  });
  await agent.process(TRIAL, agent.request(TRIAL, claimExp.id, { requester: 'worker:w1' }).request.id);
  l.store.share(TRIAL, claimExp.id, 'test');

  const claimWith = l.store.propose(l.solver, {
    kind: 'fact', topic: 'topic-with', assertion: '模型结论：无需摘录乙',
    citations: [l.cite(l.solver, tWith.traceId, 'result', WITH_RAW)],
  });
  await agent.process(TRIAL, agent.request(TRIAL, claimWith.id, { requester: 'worker:w1' }).request.id);
  l.store.share(TRIAL, claimWith.id, 'test');

  const obsShared = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(l.solver, tObs.traceId, 'result', OBS_RAW)).id, 'test');

  // Peer has NO raw grant: model claims render only "原文未授权" (zero raw text); shared obs still embeds OBS_RAW in assertion.
  const peerBriefExp = l.store.issueBrief({ ...peer, topics: ['topic-exp'] }, 'peer');
  assert.match(peerBriefExp.text, /原文未授权$/m);
  assert.ok(!peerBriefExp.text.includes(EXP_RAW));

  const peerBriefWith = l.store.issueBrief({ ...peer, topics: ['topic-with'] }, 'peer');
  assert.match(peerBriefWith.text, /原文未授权$/m);
  assert.ok(!peerBriefWith.text.includes(WITH_RAW));

  const peerBriefObs = l.store.issueBrief({ ...peer, topics: [obsShared.topic] }, 'peer');
  assert.match(peerBriefObs.text, /原文未授权$/m);
  assert.ok(peerBriefObs.text.includes(OBS_RAW));

  // Solver's compaction brief DOES render the raw quotes; LivingBrief shape is unchanged.
  const solverBrief = l.store.issueBrief(l.solver, 'compaction');
  assert.equal('rawSources' in solverBrief, false);
  assert.ok(solverBrief.text.includes(EXP_RAW) && solverBrief.text.includes(WITH_RAW));

  // Solver's budget-capped compaction brief that keeps obsKeep but omits inferred note on tWith is also preserved on withdrawTrace.
  const KEEP_BUD = 'SYNTH_BUDGET_KEEP_44Q';
  const tBudgetKeep = l.record('c-bkeep', 'list_dir', { path: 'bk.txt' }, KEEP_BUD);
  const obsBudgetKeep = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(l.solver, tBudgetKeep.traceId, 'result', KEEP_BUD)).id, 'test');
  const tBudgetOmit = l.record('c-bomit', 'read_note', { path: 'bo.txt' }, 'SYNTH_BUDGET_OMIT_55R');
  l.store.propose(l.solver, {
    kind: 'note', topic: 'long-note', assertion: '推测：'.padEnd(220, '长'),
    citations: [l.cite(l.solver, tBudgetOmit.traceId, 'result', 'SYNTH_BUDGET_OMIT_55R')],
  });
  const keepOnlyBrief = l.store.issueBrief({ ...l.solver, topics: [obsBudgetKeep.topic] }, 'compaction', { budget: 180 });
  const budgeted = l.store.issueBrief({ ...l.solver, topics: [obsBudgetKeep.topic, 'long-note'] }, 'compaction',
    { budget: keepOnlyBrief.tokens + 30 });
  assert.deepEqual(budgeted.entries.map(e => e.id), [obsBudgetKeep.id]);
  assert.equal(budgeted.omitted, 1);
  assert.ok(!budgeted.text.includes('SYNTH_BUDGET_OMIT_55R'));

  // Expire tExp -> solverBrief cleared, while peerBriefExp (which rendered only 原文未授权) is preserved!
  l.at(1000);
  assert.equal(l.store.purgeExpired(TRIAL), 1);
  assert.deepEqual(scanEvTables(l.file, EXP_RAW), []);
  assert.equal(readStoredBrief(l.file, solverBrief.id!)?.data?.text, '');
  assert.equal(readStoredBrief(l.file, peerBriefExp.id!)?.data?.text, peerBriefExp.text);

  // Withdraw tWith, tObs, tBudgetOmit -> peerBriefWith and budgeted (omitted tBudgetOmit) preserved; peerBriefObs cleared!
  l.store.withdrawTrace(TRIAL, tWith.traceId, 'withdraw model trace');
  l.store.withdrawTrace(TRIAL, tObs.traceId, 'withdraw obs trace');
  l.store.withdrawTrace(TRIAL, tBudgetOmit.traceId, 'withdraw omitted trace');
  assert.deepEqual(scanEvTables(l.file, WITH_RAW), []);
  assert.deepEqual(scanEvTables(l.file, OBS_RAW), []);
  assert.equal(readStoredBrief(l.file, peerBriefWith.id!)?.data?.text, peerBriefWith.text);
  assert.equal(readStoredBrief(l.file, budgeted.id!)?.data?.text, budgeted.text);
  assert.equal(readStoredBrief(l.file, peerBriefObs.id!)?.data?.text, '');

  // Subsequent purgeExpired and withdrawTrace perform zero writes.
  l.at(1500);
  const observerDb = new DatabaseSync(l.file, { readOnly: true });
  t.after(() => observerDb.close());
  const dvBefore = Number(observerDb.prepare('PRAGMA data_version').get()!.data_version);
  const eventsBefore = l.store.audit(auditor).events.length;
  assert.equal(l.store.purgeExpired(TRIAL), 0);
  l.store.withdrawTrace(TRIAL, tWith.traceId, 'repeat');
  assert.equal(Number(observerDb.prepare('PRAGMA data_version').get()!.data_version), dvBefore);
  assert.equal(l.store.audit(auditor).events.length, eventsBefore);
});

test('T30 read-only reopen works normally on legacy SQLite lacking ev_brief_raw table', t => {
  const l = lab(t);
  const RAW = 'SYNTH_RO_NO_BRIEF_RAW_77N';
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };
  const tr = l.record('c-ro-no-raw', 'read_note', { path: 'ro.txt' }, RAW, { retainUntil: 1000 });
  const cite = l.cite(l.solver, tr.traceId, 'result', RAW);
  const obs = l.store.observe(TRIAL, cite);
  l.store.propose(l.solver, { kind: 'fact', topic: 'room', assertion: '模型：旧表缺省验证', citations: [cite] });
  const auditBrief = l.store.issueBrief(auditor, 'audit');
  const compBrief = l.store.issueBrief(l.solver, 'compaction');

  const rawDb = new DatabaseSync(l.file);
  try {
    rawDb.exec('DROP TABLE IF EXISTS ev_brief_raw');
  } finally {
    rawDb.close();
  }

  // Before expiry: read-only open works across all read paths.
  const roPre = l.reopen(true);
  assert.equal(roPre.entries(auditor, 'audit').length, 2);
  assert.equal(roPre.render(auditor, 'audit').text, auditBrief.text);
  assert.equal(roPre.cachedBrief(l.solver, 'compaction')?.id, compBrief.id);
  assert.equal(roPre.rerender(auditor, auditBrief.id!).entries.length, 2);
  assert.equal(roPre.search(l.solver, '旧表缺省验证').entries.length, 1);
  assert.equal(roPre.locate(auditor, 'audit', cite).ok, true);
  assert.equal(roPre.readTrace(auditor, 'audit', { traceId: tr.traceId, version: 1, field: 'result' }).status, 'ok');
  assert.equal(roPre.audit(auditor).events.some(e => e.name === 'brief_generated'), true);
  assert.equal(inspectEvidence(l.file, { now: () => 500 })[0]?.access, 'audit');

  // After expiry without purgeExpired: read-only open still masks expired content without ev_brief_raw.
  l.at(1000);
  const roExp = l.reopen(true);
  assert.equal(roExp.entries(l.solver, 'main').length, 0);
  assert.equal(roExp.entry(auditor, 'audit', obs.id)?.citations[0]?.quote, '');
  assert.match(roExp.render(auditor, 'audit').text, /复核受限（原文已到期）$/m);
  assert.equal(roExp.cachedBrief(auditor, 'audit'), null);
  assert.equal(inspectEvidence(l.file, { now: () => 1000 })[0]?.access, 'audit');
});


