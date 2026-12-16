import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { toSnapshot } from '../src/evidence/capture.js';
import type { Reader } from '../src/evidence/ledger.js';
import { MemoryAgent, type ReviewPackage, type Reviewer } from '../src/evidence/review.js';
import { sha256 } from '../src/evidence/traces.js';
import { entryBlock } from '../src/evidence/views.js';
import { inspectEvidence } from '../src/offline/inspect.js';
import { mockReviewer } from '../src/offline/reviewer.js';
import { AUDITOR } from '../src/offline/run.js';
import { fullConfig, lab, meter, settled, TRIAL } from './evidence-lab.js';

const supportsAll = [{ when: () => true, verdict: 'supported' as const, basis: 'synthetic rule' }];
const peerHost = { runId: 'run-2', agentSessionId: 'session-2' };
const cliPath = fileURLToPath(new URL('../src/offline/cli.js', import.meta.url));
const sortRefs = (refs: readonly { id: string; rev: number }[]) =>
  [...refs].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : a.rev - b.rev));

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

test('T30 T04 T05 withdrawTrace scrubs all raw copies across revisions, versions and briefs while keeping metadata', async t => {
  const l = lab(t);
  const ARG_SECRET = 'SYNTH_ARG_SECRET_9F3C1A';
  const RES_V1 = 'SYNTH_RES_V1_BODY_7B4D2E';
  const RES_V2 = 'SYNTH_RES_V2_BODY_5E8A6C';
  const KEEP_TEXT = 'SYNTH_UNRELATED_KEEP_1C2D';
  const REASON = 'retention consent withdrawn';

  l.store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace: 'ws-1' });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b2', ...peerHost });
  const peer: Reader = { trialId: TRIAL, id: 'peer', workerId: 'w2', branchId: 'b2' };
  const auditGrant = l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true });
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: auditGrant };

  // Two versions of one trace (same callId, different digests) plus one unrelated trace.
  const v1 = l.record('c-secret', 'read_note', { path: ARG_SECRET }, `前缀 ${RES_V1} 后缀`);
  const v2 = l.record('c-secret', 'read_note', { path: ARG_SECRET }, `更新 ${RES_V2} 结尾`);
  assert.equal(v1.traceId, v2.traceId);
  assert.deepEqual([v1.version, v2.version], [1, 2]);
  const keep = l.record('c-keep', 'list_dir', { path: 'public.txt' }, `${KEEP_TEXT}\nSYNTH_RESTORE_REF_3E4F`);

  const argCite = l.cite(l.solver, v1.traceId, 'arguments', ARG_SECRET, 1);
  const resV1Cite = l.cite(l.solver, v1.traceId, 'result', RES_V1, 1);
  const resV2Cite = l.cite(l.solver, v2.traceId, 'result', RES_V2, 2);
  const keepCite = l.cite(l.solver, keep.traceId, 'result', KEEP_TEXT, 1);
  const restoreCite = l.cite(l.solver, keep.traceId, 'result', 'SYNTH_RESTORE_REF_3E4F', 1);

  // Program observation superseded and restored onto keepTrace FIRST, so we can store a brief
  // containing ONLY its rev 3 (which cites keepTrace, not v1) and verify its text is scrubbed too.
  const obsRestored = l.store.observe(TRIAL, l.cite(l.solver, v1.traceId, 'result', `前缀 ${RES_V1}`, 1));
  l.store.supersede(TRIAL, obsRestored.id, { by: 'program', reason: 'replaced' });
  l.store.restore(TRIAL, obsRestored.id, { by: 'w1', citations: [restoreCite] });
  const restoredOnlyBrief = l.store.issueBrief(l.solver, 'compaction');
  assert.deepEqual(restoredOnlyBrief.entries, [{ id: obsRestored.id, rev: 3 }]);
  assert.ok(restoredOnlyBrief.text.includes(RES_V1));

  // Remaining program observations: arguments and shared result.
  const obsArg = l.store.observe(TRIAL, argCite);
  const obsRes = l.store.share(TRIAL, l.store.observe(TRIAL, resV1Cite).id, 'test');

  // Model-authored proposals: verified+shared v1, multi-citation verified v2+keep, and already-contested v1.
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });
  const claimV1 = l.store.propose(l.solver, { kind: 'fact', topic: 'room', assertion: '模型判断：记录已核对', citations: [resV1Cite] });
  await agent.process(TRIAL, agent.request(TRIAL, claimV1.id, { requester: 'worker:w1' }).request.id);
  l.store.share(TRIAL, claimV1.id, 'test');

  const claimV2 = l.store.propose(l.solver, { kind: 'fact', topic: 'room', assertion: '模型判断：综合两份记录', citations: [resV2Cite, keepCite] });
  await agent.process(TRIAL, agent.request(TRIAL, claimV2.id, { requester: 'worker:w1' }).request.id);

  const preContested = l.store.propose(l.solver, { kind: 'note', topic: 'room', assertion: '模型推测：此前已质疑', citations: [resV1Cite] });
  l.store.contest(TRIAL, preContested.id, { by: 'program', reason: 'earlier conflict' });

  // Keep-only entry and brief to verify unrelated data stays intact.
  const keepShared = l.store.share(TRIAL, l.store.observe(TRIAL, keepCite).id, 'test');
  const keepBrief = l.store.issueBrief(
    { trialId: TRIAL, id: 'sub-keep', workerId: 'w2', branchId: 'b2', topics: ['list_dir'] },
    'subtask',
  );
  assert.deepEqual(keepBrief.entries.map(r => r.id), [keepShared.id]);

  // Briefs carrying raw text of the soon-to-be-withdrawn trace (including peer without raw grant and deleted brief).
  const mainBrief = l.store.issueBrief(l.solver, 'main');
  l.store.markBrief(TRIAL, mainBrief.id!, 'submitted');
  const compBrief = l.store.issueBrief(l.solver, 'compaction');
  const peerBrief = l.store.issueBrief(peer, 'peer');
  l.store.markBrief(TRIAL, peerBrief.id!, 'submitted');
  l.store.markBrief(TRIAL, peerBrief.id!, 'unknown');
  const auditBrief = l.store.issueBrief(auditor, 'audit');
  const deletedBrief = l.store.issueBrief(l.solver, 'compaction');
  l.store.deleteBrief(TRIAL, deletedBrief.id!);
  assert.ok(mainBrief.text.includes(ARG_SECRET) && mainBrief.text.includes(RES_V1) && mainBrief.text.includes(RES_V2));
  assert.ok(peerBrief.text.includes(RES_V1), 'peer brief embedded the shared observation assertion');
  assert.ok(auditBrief.text.includes(ARG_SECRET) && auditBrief.text.includes(RES_V1) && auditBrief.text.includes(RES_V2));

  // Withdraw at t = 4200.
  l.at(4200);
  const reviewsBefore = l.store.reviews(TRIAL).length;
  l.store.withdrawTrace(TRIAL, v1.traceId, REASON);
  assert.equal(l.store.reviews(TRIAL).length, reviewsBefore, 'withdrawal triggers zero review calls');

  // 1. Direct full-SQLite scan across all ev_* tables and all string columns.
  for (const secret of [ARG_SECRET, RES_V1, RES_V2]) {
    assert.deepEqual(scanEvTables(l.file, secret), [], `raw text leaked in sqlite: ${secret}`);
  }

  // 2. All auditor read paths return zero occurrences of any withdrawn raw text.
  const allEntries = l.store.entries(auditor, 'audit');
  const auditData = l.store.audit(auditor);
  const rebuiltAudit = l.store.render(auditor, 'audit');
  const rerenderedAudit = l.store.rerender(auditor, auditBrief.id!);
  const rerenderedComp = l.store.rerender(l.solver, compBrief.id!);
  const allEntryReads = allEntries.map(e => l.store.entry(auditor, 'audit', e.id));
  const auditFacts = l.store.facts(auditor, 'audit');
  const dumps = JSON.stringify([allEntries, allEntryReads, auditFacts, auditData, rebuiltAudit, rerenderedAudit, rerenderedComp]);
  for (const secret of [ARG_SECRET, RES_V1, RES_V2]) {
    assert.ok(!dumps.includes(secret), `auditor read path leaked ${secret}`);
    assert.deepEqual(l.store.search(auditor, secret, { purpose: 'audit' }), { entries: [], slices: [] });
  }
  for (const ver of [1, 2] as const) {
    for (const field of ['arguments', 'result'] as const) {
      assert.deepEqual(l.store.readTrace(auditor, 'audit', { traceId: v1.traceId, version: ver, field }),
        { status: 'restricted', reason: 'access_withdrawn' });
      assert.deepEqual(l.store.suggest(auditor, 'audit', { traceId: v1.traceId, version: ver, field }, ARG_SECRET), []);
    }
  }
  for (const orig of [argCite, resV1Cite, resV2Cite]) {
    assert.deepEqual(l.store.locate(auditor, 'audit', orig), { ok: false, reason: 'review_restricted' });
  }

  // 3. Metadata preserved: entry IDs, rev numbers, citation pointers, digests, withdrawal time & reason, audit event.
  const t1 = l.store.trace(auditor, 'audit', v1.traceId, 1)!;
  const t2 = l.store.trace(auditor, 'audit', v1.traceId, 2)!;
  assert.equal(t1.risk.withdrawn, REASON);
  assert.equal(t2.risk.withdrawn, REASON);
  assert.ok(t1.fields.arguments.purged && t1.fields.arguments.sha256 === sha256(JSON.stringify({ path: ARG_SECRET })));
  assert.ok(t1.fields.result.purged && t1.fields.result.sha256 === sha256(`前缀 ${RES_V1} 后缀`));
  assert.ok(t2.fields.result.purged && t2.fields.result.sha256 === sha256(`更新 ${RES_V2} 结尾`));
  assert.equal(t1.fields.result.bytes, new TextEncoder().encode(`前缀 ${RES_V1} 后缀`).byteLength);

  const withdrawnEvent = auditData.events.find(e => e.name === 'trace_withdrawn' && e.details.traceId === v1.traceId);
  assert.deepEqual(withdrawnEvent, { at: 4200, name: 'trace_withdrawn', details: { traceId: v1.traceId, reason: REASON } });
  const scrubEvent = auditData.events.find(e => e.name === 'trace_scrubbed' && e.details.traceId === v1.traceId);
  assert.ok(scrubEvent && scrubEvent.at === 4200);
  assert.equal(scrubEvent.details.reason, REASON);
  const expectedScrubbed = sortRefs([
    { id: obsArg.id, rev: 1 },
    { id: obsRes.id, rev: 1 }, { id: obsRes.id, rev: 2 },
    { id: obsRestored.id, rev: 1 }, { id: obsRestored.id, rev: 2 }, { id: obsRestored.id, rev: 3 },
    { id: claimV1.id, rev: 1 }, { id: claimV1.id, rev: 2 }, { id: claimV1.id, rev: 3 },
    { id: claimV2.id, rev: 1 }, { id: claimV2.id, rev: 2 },
    { id: preContested.id, rev: 1 }, { id: preContested.id, rev: 2 },
  ]);
  assert.deepEqual(scrubEvent.details.entries, expectedScrubbed);
  // restoredOnlyBrief, mainBrief, compBrief, peerBrief, auditBrief; excludes keepBrief and deletedBrief.
  assert.equal(scrubEvent.details.briefs, 5);

  // Citation pointers and exact TraceCitation key shape stay intact; quotes for withdrawn trace are empty.
  const v1Revs = auditData.revisions.filter(e => e.id === claimV1.id);
  assert.deepEqual(v1Revs.map(e => [e.rev, e.status]), [[1, 'inferred'], [2, 'verified'], [3, 'verified'], [4, 'contested']]);
  for (const rev of v1Revs) {
    assert.equal(rev.assertion, '模型判断：记录已核对', 'model-authored assertion stays unchanged');
    assert.deepEqual(rev.citations, [{ ...resV1Cite, quote: '' }]);
    assert.deepEqual(Object.keys(rev.citations[0]!).sort(), ['end', 'field', 'quote', 'start', 'traceId', 'version']);
  }
  const v2Latest = l.store.entry(auditor, 'audit', claimV2.id)!;
  assert.equal(v2Latest.assertion, '模型判断：综合两份记录');
  assert.deepEqual(v2Latest.citations, [{ ...resV2Cite, quote: '' }, keepCite]);

  // Program-generated observation assertions rewritten across all revisions, including restored rev 3.
  const expectedArgAssertion = '调用 read_note（c-secret）的请求参数含原文（已因撤回留存授权清除）';
  const expectedResAssertion = '调用 read_note（c-secret）以 success 结束，返回含原文（已因撤回留存授权清除）';
  for (const rev of auditData.revisions.filter(e => e.id === obsArg.id)) {
    assert.equal(rev.assertion, expectedArgAssertion);
    assert.deepEqual(rev.citations, [{ ...argCite, quote: '' }]);
  }
  for (const rev of auditData.revisions.filter(e => e.id === obsRes.id)) {
    assert.equal(rev.assertion, expectedResAssertion);
    assert.deepEqual(rev.citations, [{ ...resV1Cite, quote: '' }]);
  }
  const restoredRevs = auditData.revisions.filter(e => e.id === obsRestored.id);
  assert.deepEqual(restoredRevs.map(e => [e.rev, e.status]), [[1, 'observed'], [2, 'superseded'], [3, 'inferred'], [4, 'contested']]);
  assert.equal(restoredRevs[3]!.relations.reason, 'basis_withdrawn');
  for (const rev of restoredRevs) assert.equal(rev.assertion, expectedResAssertion);
  assert.deepEqual(restoredRevs[2]!.citations, [restoreCite], 'restored rev keeps citation to unrelated trace');
  assert.deepEqual(restoredRevs[3]!.citations, [restoreCite], 'contested rev keeps citation to unrelated trace');

  // Brief containing ONLY the restored program observation rev 3 was scrubbed too.
  const scrubbedRestoredOnly = readStoredBrief(l.file, restoredOnlyBrief.id!)!;
  assert.equal(scrubbedRestoredOnly.data?.text, '');
  assert.deepEqual(scrubbedRestoredOnly.data?.entries, [{ id: obsRestored.id, rev: 3 }]);
  assert.equal(readStoredBrief(l.file, deletedBrief.id!)?.data, null);

  // Scrubbed briefs keep metadata and empty text; isolation and markBrief still work; unrelated brief kept.
  const scrubbedMain = readStoredBrief(l.file, mainBrief.id!)!;
  assert.equal(scrubbedMain.visibility, 'submitted');
  assert.equal(scrubbedMain.data?.text, '');
  assert.equal(scrubbedMain.data?.id, mainBrief.id);
  assert.equal(scrubbedMain.data?.readerId, l.solver.id);
  assert.equal(scrubbedMain.data?.purpose, 'main');
  assert.deepEqual(scrubbedMain.data?.entries, mainBrief.entries);
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), true);
  l.store.markBrief(TRIAL, mainBrief.id!, 'visible');
  assert.equal(readStoredBrief(l.file, mainBrief.id!)?.visibility, 'visible');

  // Unrelated trace, entry and brief stay intact.
  assert.equal(l.store.entry(l.solver, 'main', keepShared.id)?.citations[0]?.quote, KEEP_TEXT);
  assert.equal(l.store.readTrace(l.solver, 'query', { traceId: keep.traceId, version: 1, field: 'result' }).status, 'ok');
  assert.ok(String(readStoredBrief(l.file, keepBrief.id!)?.data?.text).includes(KEEP_TEXT));
});

test('T30 views, read-only reopen and inspectEvidence report withdrawn citations as restricted with reason and time', async t => {
  const l = lab(t);
  const SECRET = 'SYNTH_INSPECT_SECRET_8A1B';
  const TRUNC_SECRET = 'SYNTH_TRUNC_SECRET_6C3D';
  const KEEP_TEXT = 'SYNTH_KEEP_OK_2E4F';
  const REASON_NORMAL = 'owner revoked retention';
  const REASON_TRUNC = 'truncated excerpt withdrawn';

  const grantId = l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true });
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId };

  const normal = l.record('c-normal', 'read_note', { path: 'a.txt' }, SECRET);
  const truncSnap = toSnapshot(settled('c-trunc', 'read_note', { path: 'b.txt' }, TRUNC_SECRET + '_EXTRA_TAIL'), ['arguments', 'result'], TRUNC_SECRET.length);
  const trunc = l.store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, truncSnap);
  const keep = l.record('c-keep', 'read_note', { path: 'c.txt' }, KEEP_TEXT);

  const normalCite = l.cite(l.solver, normal.traceId, 'result', SECRET);
  const truncCite = l.cite(l.solver, trunc.traceId, 'result', TRUNC_SECRET);
  const keepCite = l.cite(l.solver, keep.traceId, 'result', KEEP_TEXT);

  l.store.observe(TRIAL, normalCite);
  l.store.observe(TRIAL, truncCite);
  l.store.observe(TRIAL, keepCite);
  const auditBrief = l.store.issueBrief(auditor, 'audit');

  l.at(9500);
  l.store.withdrawTrace(TRIAL, normal.traceId, REASON_NORMAL);
  l.at(10250);
  l.store.withdrawTrace(TRIAL, trunc.traceId, REASON_TRUNC);

  // Reopen read-only and check rendering and inspection.
  const ro = l.reopen(true);
  const rendered = ro.render(auditor, 'audit');
  assert.doesNotMatch(rendered.text, /「」/, 'must never render empty quotes');
  assert.ok(!rendered.text.includes(SECRET) && !rendered.text.includes(TRUNC_SECRET));
  assert.match(rendered.text, new RegExp(`引文 ${normal.traceId}@v1 result\\[${normalCite.start},${normalCite.end}\\) 复核受限（原文已撤回）`));
  assert.match(rendered.text, new RegExp(`引文 ${trunc.traceId}@v1 result\\[${truncCite.start},${truncCite.end}\\) 复核受限（原文已截断；原文已撤回）`));
  assert.match(rendered.text, new RegExp(`引文 ${keep.traceId}@v1 result\\[${keepCite.start},${keepCite.end}\\) 「${KEEP_TEXT}」`));
  const rerendered = ro.rerender(auditor, auditBrief.id!);
  assert.ok(!rerendered.text.includes(SECRET) && !rerendered.text.includes(TRUNC_SECRET));

  const inspected = inspectEvidence(l.file);
  assert.equal(inspected.length, 1);
  const [row] = inspected;
  assert.ok(row && row.access === 'audit');
  assert.ok(!JSON.stringify(row).includes(SECRET) && !JSON.stringify(row).includes(TRUNC_SECRET));
  const normalCheck = row.citations.find(c => c.traceId === normal.traceId);
  const truncCheck = row.citations.find(c => c.traceId === trunc.traceId);
  const keepCheck = row.citations.find(c => c.traceId === keep.traceId);
  assert.equal(normalCheck?.check, 'review_restricted');
  assert.equal(normalCheck?.quote, '');
  assert.deepEqual(normalCheck?.withdrawn, { reason: REASON_NORMAL, at: 9500 });
  assert.equal(truncCheck?.check, 'review_restricted');
  assert.deepEqual(truncCheck?.withdrawn, { reason: REASON_TRUNC, at: 10250 });
  assert.equal(keepCheck?.check, 'ok');
  assert.equal(keepCheck?.quote, KEEP_TEXT);
  assert.doesNotMatch(row.rebuiltBrief.text, /「」/);
  assert.match(row.rebuiltBrief.text, /复核受限（原文已撤回）/);

  // CLI evidence command locates cli.js via import.meta.url (independent of cwd) and emits the same report.
  const cliOut = execFileSync(process.execPath, [cliPath, 'evidence', l.file], { encoding: 'utf8', cwd: tmpdir() });
  const parsed = JSON.parse(cliOut) as { evidence: typeof inspected };
  assert.deepEqual(parsed.evidence, inspected);
  assert.ok(!cliOut.includes(SECRET) && !cliOut.includes(TRUNC_SECRET));

  // Explicit withdrawn flag on entryBlock hides quote text and keeps pointer even if quote was non-empty.
  const sampleEntry = ro.entries(auditor, 'audit').find(e => e.citations[0]?.traceId === keep.traceId)!;
  const renderedWithdrawn = entryBlock({ ...sampleEntry, assertion: '模型判断：已核对' }, [{
    citation: sampleEntry.citations[0]!, quote: true, restricted: true, truncated: false, withdrawn: true,
  }], false);
  assert.ok(!renderedWithdrawn.includes(KEEP_TEXT));
  assert.doesNotMatch(renderedWithdrawn, /「」/);
  assert.match(renderedWithdrawn, new RegExp(`引文 ${keep.traceId}@v1 result\\[${keepCite.start},${keepCite.end}\\) 复核受限（原文已撤回）`));
  // Control: an expired citation whose quote was blanked for a reader without raw access is not "withdrawn".
  const expiredUnreadable = entryBlock(sampleEntry, [{
    citation: { ...sampleEntry.citations[0]!, quote: '' }, quote: false, restricted: true, truncated: false, withdrawn: false,
  }], false);
  assert.match(expiredUnreadable, /\) 复核受限 原文未授权$/m);
  assert.doesNotMatch(expiredUnreadable, /原文已撤回/);
});

test('withdrawTrace is idempotent and scoped to its own trial', t => {
  const l = lab(t);
  const SECRET_1 = 'SYNTH_TRIAL1_SECRET_AA11';
  const SECRET_2 = 'SYNTH_TRIAL2_SECRET_BB22';
  l.store.registerTrial({ trialId: 'trial-2', jobId: 'job-2' });
  l.store.registerBranch({ trialId: 'trial-2', workerId: 'w2', branchId: 'b2', workspace: 'ws-2' });
  l.store.bindRun({ trialId: 'trial-2', branchId: 'b2', runId: 'run-2', agentSessionId: 'session-2' });
  const solver2: Reader = { trialId: 'trial-2', id: 'solver-2', workerId: 'w2', branchId: 'b2' };
  const auditor1: Reader = { trialId: TRIAL, id: 'auditor-1', grantId: l.store.grantAccess(TRIAL, { readerId: 'auditor-1', audit: true }) };

  const t1 = l.record('c-t1', 'read_note', { path: '1.txt' }, SECRET_1);
  const t2 = l.record('c-t2', 'read_note', { path: '2.txt' }, SECRET_2,
    { trialId: 'trial-2', branchId: 'b2', host: { runId: 'run-2', agentSessionId: 'session-2' } });
  const obs1 = l.store.observe(TRIAL, l.cite(l.solver, t1.traceId, 'result', SECRET_1));
  const obs2 = l.store.observe('trial-2', l.cite(solver2, t2.traceId, 'result', SECRET_2));
  l.store.issueBrief(l.solver, 'compaction');
  const brief2 = l.store.issueBrief(solver2, 'compaction');

  l.at(1234);
  l.store.withdrawTrace(TRIAL, t1.traceId, 'withdrawn once');
  const auditAfterFirst = l.store.audit(auditor1);
  l.at(2000);
  l.store.withdrawTrace(TRIAL, t1.traceId, 'withdrawn again');
  const auditAfterSecond = l.store.audit(auditor1);
  assert.equal(auditAfterSecond.events.length, auditAfterFirst.events.length, 'second withdraw is a no-op');
  assert.equal(auditAfterSecond.ledgerRev, auditAfterFirst.ledgerRev, 'second withdraw does not bump ledgerRev');
  assert.equal(auditAfterSecond.events.filter(e => e.name === 'trace_scrubbed').length, 1);
  assert.deepEqual(scanEvTables(l.file, SECRET_1), []);
  assert.equal(l.store.entry(auditor1, 'audit', obs1.id)?.citations[0]?.quote, '');

  // Trial 2 stays completely untouched.
  assert.equal(l.store.entry(solver2, 'compaction', obs2.id)?.citations[0]?.quote, SECRET_2);
  assert.ok(String(readStoredBrief(l.file, brief2.id!)?.data?.text).includes(SECRET_2));
});

test('controls: revokeAccess, taintTrace, contest/supersede and purgeExpired keep their existing semantics', async t => {
  // 1. revokeAccess: raw text & quotes stay in store for other authorized readers.
  {
    const l = lab(t);
    const TEXT = 'SYNTH_REVOKE_CONTROL_111';
    const { traceId } = l.record('c-1', 'read_note', { path: 'x.txt' }, TEXT);
    const cite = l.cite(l.solver, traceId, 'result', TEXT);
    const obs = l.store.share(TRIAL, l.store.observe(TRIAL, cite).id, 'test');
    const grant1 = l.store.grantAccess(TRIAL, { readerId: 'auditor-1', audit: true });
    const grant2 = l.store.grantAccess(TRIAL, { readerId: 'auditor-2', audit: true });
    const auditor1: Reader = { trialId: TRIAL, id: 'auditor-1', grantId: grant1 };
    const auditor2: Reader = { trialId: TRIAL, id: 'auditor-2', grantId: grant2 };
    const brief = l.store.issueBrief(auditor1, 'audit');
    l.store.revokeAccess(TRIAL, grant1);
    assert.deepEqual(l.store.readTrace(auditor1, 'audit', { traceId, version: 1, field: 'result' }),
      { status: 'denied', reason: 'audit_grant_required' });
    const raw = l.store.readTrace(auditor2, 'audit', { traceId, version: 1, field: 'result' });
    assert.ok(raw.status === 'ok' && raw.text === TEXT);
    assert.equal(l.store.entry(auditor2, 'audit', obs.id)?.citations[0]?.quote, TEXT);
    assert.equal(l.store.entry(l.solver, 'main', obs.id)?.citations[0]?.quote, TEXT);
    assert.ok(String(readStoredBrief(l.file, brief.id!)?.data?.text).includes(TEXT));
  }

  // 2. taintTrace: raw text & quotes stay isolated with taint marker; auditor can still read and locate.
  {
    const l = lab(t);
    const TEXT = 'SYNTH_TAINT_CONTROL_222';
    const { traceId } = l.record('c-2', 'read_note', { path: 'x.txt' }, TEXT);
    const cite = l.cite(l.solver, traceId, 'result', TEXT);
    const obs = l.store.observe(TRIAL, cite);
    const auditor: Reader = { trialId: TRIAL, id: 'auditor', grantId: l.store.grantAccess(TRIAL, { readerId: 'auditor', audit: true }) };
    l.store.taintTrace(TRIAL, traceId, 'prompt-like text');
    assert.deepEqual(l.store.readTrace(l.solver, 'query', { traceId, version: 1, field: 'result' }),
      { status: 'denied', reason: 'tainted' });
    const raw = l.store.readTrace(auditor, 'audit', { traceId, version: 1, field: 'result' });
    assert.ok(raw.status === 'ok' && raw.text === TEXT);
    assert.equal(l.store.trace(auditor, 'audit', traceId, 1)?.risk.tainted, 'prompt-like text');
    assert.equal(l.store.entry(auditor, 'audit', obs.id)?.citations[0]?.quote, TEXT);
    assert.equal(l.store.locate(auditor, 'audit', cite).ok, true);
  }

  // 3. Ordinary contest / supersede: full historical revisions and raw text preserved.
  {
    const l = lab(t);
    const TEXT = 'SYNTH_CONTEST_CONTROL_333';
    const { traceId } = l.record('c-3', 'read_note', { path: 'x.txt' }, TEXT);
    const cite = l.cite(l.solver, traceId, 'result', TEXT);
    const obs = l.store.observe(TRIAL, cite);
    const auditor: Reader = { trialId: TRIAL, id: 'auditor', grantId: l.store.grantAccess(TRIAL, { readerId: 'auditor', audit: true }) };
    l.store.contest(TRIAL, obs.id, { by: 'program', reason: 'ordinary conflict' });
    l.store.supersede(TRIAL, obs.id, { by: 'program', reason: 'ordinary supersede' });
    const revs = l.store.audit(auditor).revisions.filter(e => e.id === obs.id);
    assert.equal(revs.length, 3);
    assert.ok(revs.every(r => r.citations[0]?.quote === TEXT && r.assertion.includes(TEXT)));
    assert.equal(l.store.readTrace(auditor, 'audit', { traceId, version: 1, field: 'result' }).status, 'ok');
    assert.equal(l.store.locate(auditor, 'audit', cite).ok, true);
  }

  // 4. purgeExpired: clears fields, scrubs quotes/assertions/briefs, contests dependents, never isolates by default.
  {
    const l = lab(t);
    const TEXT = 'SYNTH_EXPIRE_CONTROL_444';
    const { traceId } = l.record('c-4', 'read_note', { path: 'x.txt' }, TEXT, { retainUntil: 1000 });
    const cite = l.cite(l.solver, traceId, 'result', TEXT);
    const obs = l.store.observe(TRIAL, cite);
    const auditor: Reader = { trialId: TRIAL, id: 'auditor', grantId: l.store.grantAccess(TRIAL, { readerId: 'auditor', audit: true }) };
    l.at(1000);
    assert.equal(l.store.purgeExpired(TRIAL), 1);
    assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);
    assert.equal(l.store.entry(auditor, 'audit', obs.id)?.status, 'contested');
    assert.equal(l.store.entry(auditor, 'audit', obs.id)?.citations[0]?.quote, '');
    assert.match(l.store.render(auditor, 'audit').text, /复核受限（原文已到期）$/m);
    assert.doesNotMatch(l.store.render(auditor, 'audit').text, new RegExp(TEXT));
  }
});

test('T04 T05 T30 restored program observation still depends on origin trace for taint, withdrawal, sharing and review', async t => {
  // 1. withdrawTrace on origin trace isolates consumers of restored rev (brief & recordQuery), retracts & notifies, blocks review/share.
  {
    const l = lab(t);
    const S1 = 'SYNTH_ORIGIN_WITHDRAW_S1_9A2B';
    const S2 = 'SYNTH_ORIGIN_RESTORE_S2_4C6D';
    l.store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace: 'ws-1' });
    l.store.bindRun({ trialId: TRIAL, branchId: 'b2', ...peerHost });
    const peer: Reader = { trialId: TRIAL, id: 'peer', workerId: 'w2', branchId: 'b2' };
    const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });

    const t1 = l.record('c-t1', 'read_note', { path: 'a.txt' }, S1);
    const t2 = l.record('c-t2', 'read_note', { path: 'b.txt' }, S2);
    const obs = l.store.observe(TRIAL, l.cite(l.solver, t1.traceId, 'result', S1));
    l.store.supersede(TRIAL, obs.id, { by: 'program', reason: 'superseded once' });
    const restored = l.store.restore(TRIAL, obs.id, { by: 'w1', citations: [l.cite(l.solver, t2.traceId, 'result', S2)] });
    await agent.process(TRIAL, agent.request(TRIAL, restored.id, { requester: 'worker:w1' }).request.id);
    const shared = l.store.share(TRIAL, obs.id, 'test');
    assert.equal(shared.rev, 5);
    assert.deepEqual(shared.citations.map(c => c.traceId), [t2.traceId]);

    // b1 consumes rev 5 via submitted brief; b2 consumes rev 5 via recordQuery.
    const handed = l.store.issueBrief(l.solver, 'main');
    assert.deepEqual(handed.entries, [{ id: obs.id, rev: 5 }]);
    l.store.markBrief(TRIAL, handed.id!, 'submitted');
    assert.equal(l.store.recordQuery(peer, [{ id: obs.id, rev: 5 }], []), 1);

    const reviewsBefore = l.store.reviews(TRIAL).length;
    l.store.withdrawTrace(TRIAL, t1.traceId, 'origin withdrawn');

    assert.equal(l.store.isolationPending(TRIAL, 'b1'), true);
    assert.equal(l.store.isolationPending(TRIAL, 'b2'), true);
    assert.deepEqual(scanEvTables(l.file, S1), []);
    assert.deepEqual(l.store.facts(l.solver, 'main'), []);
    assert.deepEqual(l.store.facts(peer, 'peer'), []);
    assert.ok(l.store.notices(l.solver).some(n => n.entryId === obs.id && n.reason === 'basis_withdrawn'));
    assert.ok(l.store.notices(peer).some(n => n.entryId === obs.id && n.reason === 'basis_withdrawn'));

    // Conflict review on the contested observation is skipped (basis_restricted) with zero reviewer calls, and share refuses.
    const conflictReq = agent.request(TRIAL, obs.id, { requester: 'worker:w1', trigger: 'conflict' });
    assert.equal(conflictReq.request.state, 'skipped');
    assert.equal(conflictReq.request.reason, 'basis_restricted');
    assert.equal(l.store.reviews(TRIAL).length, reviewsBefore + 1);
    assert.throws(() => l.store.share(TRIAL, obs.id, 'test'), /untainted|applicable/);
  }

  // 2. taintTrace on origin trace retracts shared restored observation, isolates query & brief consumers, blocks conflict review & restore.
  {
    const l = lab(t);
    const S1 = 'SYNTH_ORIGIN_TAINT_S1_7E8F';
    const S2 = 'SYNTH_ORIGIN_RESTORE_S2_1B3C';
    l.store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace: 'ws-1' });
    l.store.bindRun({ trialId: TRIAL, branchId: 'b2', ...peerHost });
    const peer: Reader = { trialId: TRIAL, id: 'peer', workerId: 'w2', branchId: 'b2' };
    const packages: ReviewPackage[] = [];
    const captureReviewer: Reviewer = {
      id: 'memory-agent:capture', simulated: true,
      async review(pkg) {
        packages.push(structuredClone(pkg));
        return { verdict: 'supported', citations: pkg.evidence.map(e => e.citation), basis: 'synthetic', usage: { input: 1, output: 1 }, simulated: true };
      },
    };
    const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: captureReviewer, meter: meter() });

    const t1 = l.record('c-t1', 'read_note', { path: 'a.txt' }, `${S1}\n${S1}_B\n${S1}_C`);
    const t2 = l.record('c-t2', 'read_note', { path: 'b.txt' }, S2);
    const obsShared = l.store.observe(TRIAL, l.cite(l.solver, t1.traceId, 'result', S1));
    l.store.supersede(TRIAL, obsShared.id, { by: 'program', reason: 'superseded' });
    l.store.restore(TRIAL, obsShared.id, { by: 'w1', citations: [l.cite(l.solver, t2.traceId, 'result', S2)] });
    await agent.process(TRIAL, agent.request(TRIAL, obsShared.id, { requester: 'worker:w1' }).request.id);
    const sharedRev = l.store.share(TRIAL, obsShared.id, 'test');

    // Second restored observation stays inferred and is consumed by b1 ONLY via recordQuery.
    const obsQuery = l.store.observe(TRIAL, l.cite(l.solver, t1.traceId, 'result', `${S1}_B`));
    l.store.supersede(TRIAL, obsQuery.id, { by: 'program', reason: 'superseded' });
    const obsQueryRev = l.store.restore(TRIAL, obsQuery.id, { by: 'w1', citations: [l.cite(l.solver, t2.traceId, 'result', S2)] });
    assert.equal(l.store.recordQuery(l.solver, [{ id: obsQuery.id, rev: obsQueryRev.rev }], []), 1);

    // Third observation stays superseded when t1 is tainted, to verify restore afterwards is refused.
    const obsSup = l.store.observe(TRIAL, l.cite(l.solver, t1.traceId, 'result', `${S1}_C`));
    l.store.supersede(TRIAL, obsSup.id, { by: 'program', reason: 'superseded before taint' });

    // Peer consumes sharedRev via submitted brief.
    const peerBrief = l.store.issueBrief(peer, 'peer');
    assert.deepEqual(peerBrief.entries, [{ id: obsShared.id, rev: sharedRev.rev }]);
    l.store.markBrief(TRIAL, peerBrief.id!, 'submitted');

    const callsBefore = packages.length;
    l.store.taintTrace(TRIAL, t1.traceId, 'tainted origin');

    assert.equal(l.store.isolationPending(TRIAL, 'b1'), true);
    assert.equal(l.store.isolationPending(TRIAL, 'b2'), true);
    assert.deepEqual(l.store.facts(l.solver, 'main'), []);
    assert.deepEqual(l.store.facts(peer, 'peer'), []);
    assert.equal(l.store.entry(l.solver, 'compaction', obsQuery.id), null);
    assert.ok(l.store.notices(l.solver).some(n => n.entryId === obsQuery.id && n.reason === 'tainted_trace'));
    assert.ok(l.store.notices(peer).some(n => n.entryId === obsShared.id && n.reason === 'tainted_trace'));

    // Conflict review cannot revive obsShared (skipped with basis_tainted, zero reviewer calls).
    const conflictReq = agent.request(TRIAL, obsShared.id, { requester: 'worker:w1', trigger: 'conflict' });
    assert.equal(conflictReq.request.state, 'skipped');
    assert.equal(conflictReq.request.reason, 'basis_tainted');
    assert.equal(packages.length, callsBefore);

    // A superseded program observation whose origin is tainted cannot be restored onto clean trace2.
    assert.throws(
      () => l.store.restore(TRIAL, obsSup.id, { by: 'w1', citations: [l.cite(l.solver, t2.traceId, 'result', S2)] }),
      /tainted|withdrawn/,
    );

    // Neither tainted observation enters another entry's review conflict package.
    const other = l.store.propose(l.solver, {
      kind: 'fact', topic: 'read_note/result', assertion: '另一条结论',
      citations: [l.cite(l.solver, t2.traceId, 'result', S2)],
    });
    l.store.contest(TRIAL, other.id, { by: 'program', reason: 'check conflicts' });
    await agent.process(TRIAL, agent.request(TRIAL, other.id, { requester: 'worker:w1', trigger: 'conflict' }).request.id);
    assert.ok(!packages.at(-1)!.conflicts.some(c => c.entryId === obsShared.id || c.entryId === obsQuery.id));
  }

  // 3. Controls: model-authored entry moved to trace2 is untouched by taint/withdraw of trace1;
  // ordinary contest/supersede on a restored observation does not isolate.
  for (const op of ['taint', 'withdraw'] as const) {
    const l = lab(t);
    const S1 = 'SYNTH_CTRL_S1_5D7A';
    const S2 = 'SYNTH_CTRL_S2_8F2E';
    l.store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace: 'ws-1' });
    l.store.bindRun({ trialId: TRIAL, branchId: 'b2', ...peerHost });
    const peer: Reader = { trialId: TRIAL, id: 'peer', workerId: 'w2', branchId: 'b2' };
    const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };
    const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });

    const t1 = l.record('c-t1', 'read_note', { path: 'a.txt' }, S1);
    const t2 = l.record('c-t2', 'read_note', { path: 'b.txt' }, S2);
    const claim = l.store.propose(l.solver, {
      kind: 'fact', topic: 'room', assertion: '模型结论：会议在 B 室',
      citations: [l.cite(l.solver, t1.traceId, 'result', S1)],
    });
    l.store.supersede(TRIAL, claim.id, { by: 'program', reason: 'switch basis' });
    l.store.restore(TRIAL, claim.id, { by: 'w1', citations: [l.cite(l.solver, t2.traceId, 'result', S2)] });
    await agent.process(TRIAL, agent.request(TRIAL, claim.id, { requester: 'worker:w1' }).request.id);
    const shared = l.store.share(TRIAL, claim.id, 'test');

    // Also test a superseded model-authored entry that will be restored AFTER t1 is tainted/withdrawn.
    const claimLater = l.store.propose(l.solver, {
      kind: 'fact', topic: 'room', assertion: '模型结论：稍后恢复',
      citations: [l.cite(l.solver, t1.traceId, 'result', S1)],
    });
    l.store.supersede(TRIAL, claimLater.id, { by: 'program', reason: 'wait for new evidence' });

    // Consume ONLY the moved rev 5 (never rev 1/2).
    const handed = l.store.issueBrief(l.solver, 'main');
    assert.deepEqual(handed.entries, [{ id: claim.id, rev: shared.rev }]);
    l.store.markBrief(TRIAL, handed.id!, 'submitted');
    assert.equal(l.store.recordQuery(peer, [{ id: claim.id, rev: shared.rev }], []), 1);

    if (op === 'taint') l.store.taintTrace(TRIAL, t1.traceId, 'taint trace1');
    else l.store.withdrawTrace(TRIAL, t1.traceId, 'withdraw trace1');

    // Producer b1 isolates for trace1 itself (no entry isolation for claim); non-producing b2 consuming moved rev 5 does not.
    assert.equal(l.store.isolationPending(TRIAL, 'b1'), true, `${op}: producer b1 isolates for trace1`);
    assert.deepEqual(
      l.store.isolation(TRIAL).map(r => [r.branchId, r.entryId, r.trace?.traceId, r.reason]),
      [['b1', null, t1.traceId, op === 'taint' ? 'tainted_trace' : 'basis_withdrawn']],
    );
    assert.equal(l.store.isolationPending(TRIAL, 'b2'), false, `${op}: model entry moved off trace1 must not isolate b2`);
    assert.deepEqual(l.store.facts(l.solver, 'main').map(e => e.id), [claim.id]);
    assert.equal(l.store.confirmIsolation(TRIAL, 'b1', 'operator:test'), 1);
    assert.deepEqual(l.store.facts(peer, 'peer').map(e => e.id), [claim.id]);
    assert.deepEqual(l.store.notices(l.solver), []);
    assert.deepEqual(l.store.notices(peer), []);
    if (op === 'withdraw') {
      assert.deepEqual(scanEvTables(l.file, S1), []);
      const revs = l.store.audit(auditor).revisions.filter(e => e.id === claim.id);
      assert.equal(revs[0]!.citations[0]?.quote, '');
      assert.equal(revs.at(-1)!.citations[0]?.quote, S2);
    }
    // Model-authored entry whose earlier citation was tainted/withdrawn can still be restored onto clean t2.
    const restoredLater = l.store.restore(TRIAL, claimLater.id, { by: 'w1', citations: [l.cite(l.solver, t2.traceId, 'result', S2)] });
    assert.equal(restoredLater.status, 'inferred');
  }

  // Ordinary contest/supersede on a restored program observation only retracts & notifies, never isolates.
  {
    const l = lab(t);
    const t1 = l.record('c-t1', 'read_note', { path: 'a.txt' }, 'SYNTH_ORD_1');
    const t2 = l.record('c-t2', 'read_note', { path: 'b.txt' }, 'SYNTH_ORD_2');
    const obs = l.store.observe(TRIAL, l.cite(l.solver, t1.traceId, 'result', 'SYNTH_ORD_1'));
    l.store.supersede(TRIAL, obs.id, { by: 'program', reason: 'r1' });
    const rev3 = l.store.restore(TRIAL, obs.id, { by: 'w1', citations: [l.cite(l.solver, t2.traceId, 'result', 'SYNTH_ORD_2')] });
    assert.equal(l.store.recordQuery(l.solver, [{ id: obs.id, rev: rev3.rev }], []), 1);
    l.store.contest(TRIAL, obs.id, { by: 'program', reason: 'ordinary conflict' });
    assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);
    assert.ok(l.store.notices(l.solver).some(n => n.entryId === obs.id && n.reason === 'ordinary conflict'));
  }
});

test('T30 legacy withdrawn ledger hides raw text on read-only open and backfills idempotently on withdrawTrace', async t => {
  const l = lab(t);
  const ARG_LEGACY = 'SYNTH_LEGACY_ARG_4E9B2A';
  const RES_LEGACY = 'SYNTH_LEGACY_RES_8C1D5F';
  const KEEP_LEGACY = 'SYNTH_LEGACY_KEEP_3A7E9C';
  const LEGACY_REASON = 'legacy consent withdrawal';
  const BACKFILL_REASON = 'backfill scrub of legacy withdrawal';

  const auditGrant = l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true });
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: auditGrant };
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace: 'ws-1' });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b2', ...peerHost });
  const peer: Reader = { trialId: TRIAL, id: 'peer', workerId: 'w2', branchId: 'b2' };
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });

  const t1 = l.record('c-legacy', 'read_note', { path: ARG_LEGACY }, `头 ${RES_LEGACY} 尾\n共享_${RES_LEGACY}`);
  const tKeep = l.record('c-keep', 'list_dir', { path: 'pub.txt' }, `${KEEP_LEGACY}\nRESTORE_OK`);
  const argCite = l.cite(l.solver, t1.traceId, 'arguments', ARG_LEGACY);
  const resCite = l.cite(l.solver, t1.traceId, 'result', RES_LEGACY);
  const keepCite = l.cite(l.solver, tKeep.traceId, 'result', KEEP_LEGACY);
  const restoreCite = l.cite(l.solver, tKeep.traceId, 'result', 'RESTORE_OK');

  // Create restored observation first so restoredOnlyBrief contains ONLY obsRestored#3.
  const obsRestored = l.store.observe(TRIAL, l.cite(l.solver, t1.traceId, 'result', `头 ${RES_LEGACY}`));
  l.store.supersede(TRIAL, obsRestored.id, { by: 'program', reason: 'replaced' });
  l.store.restore(TRIAL, obsRestored.id, { by: 'w1', citations: [restoreCite] });
  const restoredOnlyBrief = l.store.issueBrief(l.solver, 'compaction');
  assert.deepEqual(restoredOnlyBrief.entries, [{ id: obsRestored.id, rev: 3 }]);

  // Second restored observation is verified & shared and consumed by peer (b2) before legacy withdrawal.
  const obsSharedLegacy = l.store.observe(TRIAL, l.cite(l.solver, t1.traceId, 'result', `共享_${RES_LEGACY}`));
  l.store.supersede(TRIAL, obsSharedLegacy.id, { by: 'program', reason: 'replaced shared' });
  l.store.restore(TRIAL, obsSharedLegacy.id, { by: 'w1', citations: [restoreCite] });
  await agent.process(TRIAL, agent.request(TRIAL, obsSharedLegacy.id, { requester: 'worker:w1' }).request.id);
  const sharedLegacyRev = l.store.share(TRIAL, obsSharedLegacy.id, 'test');
  const peerBrief = l.store.issueBrief(peer, 'peer');
  assert.deepEqual(peerBrief.entries, [{ id: obsSharedLegacy.id, rev: sharedLegacyRev.rev }]);
  l.store.markBrief(TRIAL, peerBrief.id!, 'submitted');

  const obsArg = l.store.observe(TRIAL, argCite);
  const obsRes = l.store.share(TRIAL, l.store.observe(TRIAL, resCite).id, 'test');
  const claim = l.store.propose(l.solver, { kind: 'fact', topic: 'room', assertion: '模型判断：旧账本记录', citations: [resCite] });
  await agent.process(TRIAL, agent.request(TRIAL, claim.id, { requester: 'worker:w1' }).request.id);
  const keepObs = l.store.share(TRIAL, l.store.observe(TRIAL, keepCite).id, 'test');

  // b1 consumed obsArg#1 in a submitted brief whose isolation was already confirmed before backfill.
  const mainBrief = l.store.issueBrief(l.solver, 'main');
  l.store.markBrief(TRIAL, mainBrief.id!, 'submitted');

  // Simulate what the old baseline withdrawTrace did: contest citing entries (missing restored origin deps),
  // record & confirm b1's isolation for obsArg#1, and leave quotes, assertions & briefs unscrubbed.
  l.at(2000);
  l.store.contest(TRIAL, obsArg.id, { by: 'program', reason: 'basis_withdrawn' });
  l.store.contest(TRIAL, obsRes.id, { by: 'program', reason: 'basis_withdrawn' });
  l.store.contest(TRIAL, claim.id, { by: 'program', reason: 'basis_withdrawn' });

  const compBrief = l.store.issueBrief(l.solver, 'compaction');
  const auditBrief = l.store.issueBrief(auditor, 'audit');
  const keepBrief = l.store.issueBrief(
    { trialId: TRIAL, id: 'sub-keep', workerId: 'w1', branchId: 'b1', topics: ['list_dir'] },
    'subtask',
  );
  assert.deepEqual(keepBrief.entries.map(r => r.id), [keepObs.id]);

  // Write legacy pre-scrub withdrawn state directly via SQL: ev_traces.withdrawn set, ev_fields.text cleared,
  // b1's old isolation already confirmed, quotes/assertions/briefs left unscrubbed.
  {
    const rawDb = new DatabaseSync(l.file);
    try {
      rawDb.prepare('UPDATE ev_traces SET withdrawn=? WHERE id=?').run(LEGACY_REASON, t1.traceId);
      rawDb.prepare('UPDATE ev_fields SET text=NULL, purged_at=? WHERE trace_id=?').run(2000, t1.traceId);
      rawDb.prepare('INSERT INTO ev_events(trial_id,at,name,details) VALUES(?,?,?,?)')
        .run(TRIAL, 2000, 'trace_withdrawn', JSON.stringify({ traceId: t1.traceId, reason: LEGACY_REASON }));
      rawDb.prepare(`INSERT INTO ev_isolation(trial_id,branch_id,entry_id,rev,reason,required_at,confirmed_at,confirmed_by)
        VALUES(?,?,?,?,?,?,?,?)`).run(TRIAL, 'b1', obsArg.id, 1, 'basis_withdrawn', 2000, 2500, 'operator:legacy');
    } finally {
      rawDb.close();
    }
  }
  // Confirm legacy raw text is indeed still present in SQLite before backfill.
  assert.ok(scanEvTables(l.file, ARG_LEGACY).length > 0);
  assert.ok(scanEvTables(l.file, RES_LEGACY).length > 0);

  // 1. Read-only reopen must not reveal any withdrawn raw text on any read path (including auditor & inspectEvidence).
  const ro = l.reopen(true);
  const expectedArgAssertion = '调用 read_note（c-legacy）的请求参数含原文（已因撤回留存授权清除）';
  const expectedResAssertion = '调用 read_note（c-legacy）以 success 结束，返回含原文（已因撤回留存授权清除）';

  const roEntries = ro.entries(auditor, 'audit');
  const roEntryReads = roEntries.map(e => ro.entry(auditor, 'audit', e.id));
  const roFacts = ro.facts(auditor, 'audit');
  const roAudit = ro.audit(auditor);
  const roRendered = ro.render(auditor, 'audit');
  const roRerendered = ro.rerender(auditor, auditBrief.id!);
  const roSolverEntries = ro.entries(l.solver, 'compaction');
  const roSolverBrief = ro.render(l.solver, 'compaction');
  const roRevsByProg = ro.revisionsBy(TRIAL, 'program');
  const roInspected = inspectEvidence(l.file);

  const roDump = JSON.stringify([
    roEntries, roEntryReads, roFacts, roAudit, roRendered, roRerendered,
    roSolverEntries, roSolverBrief, roRevsByProg, roInspected,
  ]);
  for (const secret of [ARG_LEGACY, RES_LEGACY]) {
    assert.ok(!roDump.includes(secret), `read-only legacy ledger leaked ${secret}`);
    assert.deepEqual(ro.search(auditor, secret, { purpose: 'audit' }), { entries: [], slices: [] });
  }
  assert.equal(ro.cachedBrief(auditor, 'audit'), null, 'stale unscrubbed cached brief must not be served');
  assert.doesNotMatch(roRendered.text, /「」/);
  assert.match(roRendered.text, /复核受限（原文已撤回）/);

  // Program observations (including restored rev 3) show the exact scrubbed assertion across all revisions.
  for (const rev of roAudit.revisions.filter(e => e.id === obsArg.id)) {
    assert.equal(rev.assertion, expectedArgAssertion);
    assert.deepEqual(rev.citations, [{ ...argCite, quote: '' }]);
  }
  for (const rev of roAudit.revisions.filter(e => e.id === obsRes.id)) {
    assert.equal(rev.assertion, expectedResAssertion);
    assert.deepEqual(rev.citations, [{ ...resCite, quote: '' }]);
  }
  for (const rev of roAudit.revisions.filter(e => e.id === obsRestored.id)) {
    assert.equal(rev.assertion, expectedResAssertion);
  }
  // Model-authored claim keeps its own assertion while blanking withdrawn quote.
  for (const rev of roAudit.revisions.filter(e => e.id === claim.id)) {
    assert.equal(rev.assertion, '模型判断：旧账本记录');
    assert.deepEqual(rev.citations, [{ ...resCite, quote: '' }]);
  }
  // Unrelated trace and entry stay intact; restored observations with withdrawn origin are hidden from non-audit readers.
  assert.equal(ro.entry(l.solver, 'compaction', obsRestored.id), null);
  assert.equal(ro.entry(peer, 'peer', obsSharedLegacy.id), null);
  assert.equal(ro.entry(l.solver, 'main', keepObs.id)?.citations[0]?.quote, KEEP_LEGACY);
  assert.equal(roInspected[0]?.access, 'audit');
  assert.throws(() => ro.withdrawTrace(TRIAL, t1.traceId, BACKFILL_REASON), /readonly|read-only/i);

  // 2. Writable reopen + withdrawTrace backfills leftover copies, contests still-active origin-dependent entries,
  // notifies & isolates their consumers (b2) without re-isolating already-confirmed b1.
  const rw = l.reopen(false);
  const revCountBefore = rw.audit(auditor).revisions.length;
  assert.equal(rw.isolationPending(TRIAL, 'b1'), false);
  assert.equal(rw.isolationPending(TRIAL, 'b2'), false);
  l.at(5000);
  rw.withdrawTrace(TRIAL, t1.traceId, BACKFILL_REASON);

  assert.deepEqual(scanEvTables(l.file, ARG_LEGACY), []);
  assert.deepEqual(scanEvTables(l.file, RES_LEGACY), []);
  const afterBackfill = rw.audit(auditor);
  // Only the two un-contested restored observations gain a contested revision (obsRestored#4, obsSharedLegacy#6).
  assert.equal(afterBackfill.revisions.length, revCountBefore + 2);
  const obsRestoredLatest = rw.entry(auditor, 'audit', obsRestored.id)!;
  assert.deepEqual([obsRestoredLatest.rev, obsRestoredLatest.status, obsRestoredLatest.relations.reason],
    [4, 'contested', 'basis_withdrawn']);
  assert.equal(obsRestoredLatest.assertion, expectedResAssertion);
  const obsSharedLatest = rw.entry(auditor, 'audit', obsSharedLegacy.id)!;
  assert.deepEqual([obsSharedLatest.rev, obsSharedLatest.status, obsSharedLatest.relations.reason],
    [6, 'contested', 'basis_withdrawn']);
  assert.equal(obsSharedLatest.assertion, expectedResAssertion);
  // Both b1 (via mainBrief) and b2 (via peerBrief) consumed obsSharedLegacy#5, and producer b1 lacked a trace
  // isolation record on the legacy ledger (already-confirmed obsArg#1 on b1 is NOT re-isolated).
  assert.deepEqual(rw.facts(l.solver, 'main').map(e => e.id), [keepObs.id]);
  assert.deepEqual(rw.facts(peer, 'peer'), []);
  assert.ok(rw.notices(peer).some(n => n.entryId === obsSharedLegacy.id && n.reason === 'basis_withdrawn'));
  assert.equal(rw.isolationPending(TRIAL, 'b1'), true);
  assert.equal(rw.isolationPending(TRIAL, 'b2'), true, 'peer that consumed obsSharedLegacy#5 must be isolated');
  assert.deepEqual(
    rw.isolation(TRIAL).filter(r => r.confirmedAt === null)
      .map(r => [r.branchId, r.entryId, r.rev, r.trace?.traceId ?? null, r.reason])
      .sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b))),
    [
      ['b1', obsSharedLegacy.id, 5, null, 'basis_withdrawn'],
      ['b1', null, null, t1.traceId, 'basis_withdrawn'],
      ['b2', obsSharedLegacy.id, 5, null, 'basis_withdrawn'],
    ].sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b))),
  );
  assert.equal(afterBackfill.events.filter(e => e.name === 'trace_withdrawn').length, 1);
  const scrubEvents = afterBackfill.events.filter(e => e.name === 'trace_scrubbed');
  assert.equal(scrubEvents.length, 1);
  assert.equal(scrubEvents[0]!.at, 5000);
  assert.equal(scrubEvents[0]!.details.reason, BACKFILL_REASON);
  const expectedBackfillEntries = sortRefs([
    { id: obsArg.id, rev: 1 }, { id: obsArg.id, rev: 2 },
    { id: obsRes.id, rev: 1 }, { id: obsRes.id, rev: 2 }, { id: obsRes.id, rev: 3 },
    { id: obsRestored.id, rev: 1 }, { id: obsRestored.id, rev: 2 }, { id: obsRestored.id, rev: 3 },
    { id: obsSharedLegacy.id, rev: 1 }, { id: obsSharedLegacy.id, rev: 2 },
    { id: obsSharedLegacy.id, rev: 3 }, { id: obsSharedLegacy.id, rev: 4 }, { id: obsSharedLegacy.id, rev: 5 },
    { id: claim.id, rev: 1 }, { id: claim.id, rev: 2 }, { id: claim.id, rev: 3 },
  ]);
  assert.deepEqual(scrubEvents[0]!.details.entries, expectedBackfillEntries);
  // restoredOnlyBrief, peerBrief, mainBrief, compBrief, auditBrief; excludes keepBrief.
  assert.equal(scrubEvents[0]!.details.briefs, 5);
  assert.equal(rw.trace(auditor, 'audit', t1.traceId, 1)?.risk.withdrawn, LEGACY_REASON, 'original withdrawal reason preserved');
  assert.equal(readStoredBrief(l.file, restoredOnlyBrief.id!)?.data?.text, '');
  assert.equal(readStoredBrief(l.file, peerBrief.id!)?.data?.text, '');
  assert.equal(readStoredBrief(l.file, mainBrief.id!)?.data?.text, '');
  assert.equal(readStoredBrief(l.file, compBrief.id!)?.data?.text, '');
  assert.equal(readStoredBrief(l.file, auditBrief.id!)?.data?.text, '');
  assert.ok(String(readStoredBrief(l.file, keepBrief.id!)?.data?.text).includes(KEEP_LEGACY));

  // 3. After confirming isolation, keepObs is visible to peer again while obsSharedLegacy stays retracted;
  // repeating withdrawTrace once clean performs zero DB writes, zero events, and does not advance ledgerRev.
  assert.equal(rw.confirmIsolation(TRIAL, 'b1', 'operator:test'), 2);
  assert.equal(rw.confirmIsolation(TRIAL, 'b2', 'operator:test'), 1);
  assert.deepEqual(rw.facts(peer, 'peer').map(e => e.id), [keepObs.id]);
  const observerDb = new DatabaseSync(l.file, { readOnly: true });
  t.after(() => observerDb.close());
  const dvBefore = Number(observerDb.prepare('PRAGMA data_version').get()!.data_version);
  const trialBefore = observerDb.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL)!;
  const eventsBefore = rw.audit(auditor).events.length;
  const revsBeforeRepeat = rw.audit(auditor).revisions.length;

  l.at(8000);
  rw.withdrawTrace(TRIAL, t1.traceId, 'redundant call');

  const dvAfter = Number(observerDb.prepare('PRAGMA data_version').get()!.data_version);
  const trialAfter = observerDb.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL)!;
  assert.equal(dvAfter, dvBefore, 'clean repeat must not write to SQLite');
  assert.deepEqual(trialAfter, trialBefore, 'ledger_rev and last_at stay untouched');
  assert.equal(rw.audit(auditor).events.length, eventsBefore);
  assert.equal(rw.audit(auditor).revisions.length, revsBeforeRepeat);
  assert.equal(rw.isolationPending(TRIAL, 'b1'), false);
  assert.equal(rw.isolationPending(TRIAL, 'b2'), false);

  // 4. Verify scanEvTables inspects BLOB (Uint8Array) columns as well as TEXT columns.
  const blobDir = mkdtempSync(join(tmpdir(), 'evidence-blob-'));
  t.after(() => rmSync(blobDir, { recursive: true, force: true }));
  const blobFile = join(blobDir, 'blob.sqlite');
  const blobDb = new DatabaseSync(blobFile);
  blobDb.exec('CREATE TABLE ev_blob_test(payload BLOB)');
  blobDb.prepare('INSERT INTO ev_blob_test VALUES(?)').run(new Uint8Array(Buffer.from('prefix ' + RES_LEGACY + ' suffix', 'utf8')));
  blobDb.close();
  assert.deepEqual(scanEvTables(blobFile, RES_LEGACY), [{ table: 'ev_blob_test', rowid: 1, column: 'payload' }]);
});

test('T30 backfill still invalidates and isolates an already-scrubbed ledger with an active restored observation without duplicating scrub or confirmed isolation', async t => {
  const l = lab(t);
  const S1 = 'SYNTH_PRESCRUB_ORIGIN_1A2B';
  const S2 = 'SYNTH_PRESCRUB_TARGET_3C4D';
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace: 'ws-1' });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b2', ...peerHost });
  const peer: Reader = { trialId: TRIAL, id: 'peer', workerId: 'w2', branchId: 'b2' };
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });

  const t1 = l.record('c-t1', 'read_note', { path: 'a.txt' }, `${S1}\n${S1}_OTHER`);
  const t2 = l.record('c-t2', 'read_note', { path: 'b.txt' }, S2);
  const obsAlready = l.store.observe(TRIAL, l.cite(l.solver, t1.traceId, 'result', `${S1}_OTHER`));
  const b1Brief = l.store.issueBrief(l.solver, 'main');
  l.store.markBrief(TRIAL, b1Brief.id!, 'submitted');
  l.store.contest(TRIAL, obsAlready.id, { by: 'program', reason: 'basis_withdrawn' });

  // Restored shared observation consumed ONLY by peer (b2), never by b1.
  const obsRestored = l.store.observe(TRIAL, l.cite(l.solver, t1.traceId, 'result', S1));
  l.store.supersede(TRIAL, obsRestored.id, { by: 'program', reason: 'replaced' });
  l.store.restore(TRIAL, obsRestored.id, { by: 'w1', citations: [l.cite(l.solver, t2.traceId, 'result', S2)] });
  await agent.process(TRIAL, agent.request(TRIAL, obsRestored.id, { requester: 'worker:w1' }).request.id);
  const shared = l.store.share(TRIAL, obsRestored.id, 'test');
  assert.equal(l.store.recordQuery(peer, [{ id: obsRestored.id, rev: shared.rev }], []), 1);

  // Simulate a ledger already scrubbed by an older backfill (no raw text anywhere, b1 isolation confirmed),
  // but with obsRestored still active at rev 5.
  {
    const scrubbedText = '调用 read_note（c-t1）以 success 结束，返回含原文（已因撤回留存授权清除）';
    const rawDb = new DatabaseSync(l.file);
    try {
      rawDb.prepare('UPDATE ev_traces SET withdrawn=? WHERE id=?').run('legacy reason', t1.traceId);
      rawDb.prepare('UPDATE ev_fields SET text=NULL, purged_at=? WHERE trace_id=?').run(1000, t1.traceId);
      for (const r of rawDb.prepare('SELECT id,rev,data FROM ev_entries WHERE trial_id=?').all(TRIAL)) {
        const e = JSON.parse(String(r.data)) as { assertion: string; citations: { traceId: string; quote: string }[] };
        e.assertion = scrubbedText;
        e.citations = e.citations.map(c => c.traceId === t1.traceId ? { ...c, quote: '' } : c);
        rawDb.prepare('UPDATE ev_entries SET data=? WHERE id=? AND rev=?').run(JSON.stringify(e), String(r.id), Number(r.rev));
      }
      for (const r of rawDb.prepare('SELECT id,data FROM ev_briefs WHERE trial_id=? AND data IS NOT NULL').all(TRIAL)) {
        const b = JSON.parse(String(r.data)) as { text: string };
        b.text = '';
        rawDb.prepare('UPDATE ev_briefs SET data=? WHERE id=?').run(JSON.stringify(b), String(r.id));
      }
      rawDb.prepare(`INSERT INTO ev_isolation(trial_id,branch_id,entry_id,rev,reason,required_at,confirmed_at,confirmed_by)
        VALUES(?,?,?,?,?,?,?,?)`).run(TRIAL, 'b1', obsAlready.id, 1, 'basis_withdrawn', 1000, 1500, 'operator:legacy');
    } finally {
      rawDb.close();
    }
  }

  const rw = l.reopen(false);
  l.at(3000);
  rw.withdrawTrace(TRIAL, t1.traceId, 'recheck pending dependents');

  // obsRestored is invalidated and peer (b2) is notified & isolated; legacy producer b1 gets its missing
  // trace-level isolation backfilled once without duplicating already-confirmed obsAlready#1 or emitting trace_scrubbed.
  assert.equal(rw.entry(auditor, 'audit', obsRestored.id)?.status, 'contested');
  assert.equal(rw.isolationPending(TRIAL, 'b1'), true, 'legacy producer without ev_trace_isolation is backfilled once');
  assert.deepEqual(
    rw.isolation(TRIAL).filter(r => r.confirmedAt === null)
      .map(r => [r.branchId, r.entryId, r.trace?.traceId ?? null, r.reason]),
    [
      ['b2', obsRestored.id, null, 'basis_withdrawn'],
      ['b1', null, t1.traceId, 'basis_withdrawn'],
    ],
  );
  assert.equal(rw.isolationPending(TRIAL, 'b2'), true, 'b2 consuming restored rev must be isolated');
  assert.ok(rw.notices(peer).some(n => n.entryId === obsRestored.id && n.reason === 'basis_withdrawn'));
  assert.equal(rw.audit(auditor).events.filter(e => e.name === 'trace_scrubbed').length, 0);
  assert.equal(rw.confirmIsolation(TRIAL, 'b1', 'operator:test'), 1);
  assert.equal(rw.isolationPending(TRIAL, 'b1'), false);

  // Subsequent repeat is a true zero-write no-op and does not reopen confirmed producer isolation.
  const observerDb = new DatabaseSync(l.file, { readOnly: true });
  t.after(() => observerDb.close());
  const dvBefore = Number(observerDb.prepare('PRAGMA data_version').get()!.data_version);
  l.at(4000);
  rw.withdrawTrace(TRIAL, t1.traceId, 'repeat after clean');
  assert.equal(Number(observerDb.prepare('PRAGMA data_version').get()!.data_version), dvBefore);
  assert.equal(rw.isolationPending(TRIAL, 'b1'), false);
});

test('T04 T22 T30 cleanroom backsShared rejects trace backed only by restored program observation whose origin is withdrawn or tainted', async t => {
  const setup = async (legacyState: 'withdrawn' | 'tainted' | 'clean') => {
    const l = lab(t);
    const ORIGIN_TEXT = `SYNTH_CLEANROOM_ORIGIN_${legacyState}`;
    const TARGET_TEXT = `SYNTH_CLEANROOM_TARGET_${legacyState}`;
    const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };
    const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });

    const t1 = l.record('c-t1', 'read_note', { path: 'origin.txt' }, ORIGIN_TEXT);
    const t2 = l.record('c-t2', 'read_note', { path: 'target.txt' }, TARGET_TEXT);
    const t2Cite = l.cite(l.solver, t2.traceId, 'result', TARGET_TEXT);

    const obs = l.store.observe(TRIAL, l.cite(l.solver, t1.traceId, 'result', ORIGIN_TEXT));
    l.store.supersede(TRIAL, obs.id, { by: 'program', reason: 'switch to t2' });
    l.store.restore(TRIAL, obs.id, { by: 'w1', citations: [t2Cite] });
    await agent.process(TRIAL, agent.request(TRIAL, obs.id, { requester: 'worker:w1' }).request.id);
    l.store.share(TRIAL, obs.id, 'test');

    l.store.registerBranch({ trialId: TRIAL, workerId: 'w1', branchId: 'b1-clean', workspace: 'ws-1', parent: 'b1' });
    l.store.bindRun({ trialId: TRIAL, branchId: 'b1-clean', runId: 'run-clean', agentSessionId: 'session-clean' });
    const clean: Reader = { trialId: TRIAL, id: 'solver-clean', workerId: 'w1', branchId: 'b1-clean' };

    if (legacyState !== 'clean') {
      const rawDb = new DatabaseSync(l.file);
      try {
        if (legacyState === 'withdrawn') {
          rawDb.prepare('UPDATE ev_traces SET withdrawn=? WHERE id=?').run('legacy withdraw', t1.traceId);
          rawDb.prepare('UPDATE ev_fields SET text=NULL, purged_at=? WHERE trace_id=?').run(1000, t1.traceId);
        } else {
          rawDb.prepare('UPDATE ev_traces SET tainted=? WHERE id=?').run('legacy taint', t1.traceId);
        }
      } finally {
        rawDb.close();
      }
    }
    return { ro: l.reopen(true), t1, t2, t2Cite, obs, clean, auditor, ORIGIN_TEXT, TARGET_TEXT };
  };

  // Legacy withdrawn or tainted origin: cleanroom cannot read t2 through backsShared, while auditor visibility stays intact.
  for (const state of ['withdrawn', 'tainted'] as const) {
    const { ro, t1, t2, t2Cite, obs, clean, auditor, ORIGIN_TEXT, TARGET_TEXT } = await setup(state);
    assert.equal(ro.entry(clean, 'cleanroom', obs.id), null);
    assert.equal(ro.entry(clean, 'query', obs.id), null);
    assert.deepEqual(
      ro.readTrace(clean, 'query', { traceId: t2.traceId, version: 1, field: 'result' }),
      { status: 'denied', reason: 'cleanroom_lineage' },
    );
    assert.equal(ro.trace(clean, 'query', t2.traceId, 1), null);
    assert.deepEqual(ro.locate(clean, 'query', t2Cite), { ok: false, reason: 'not_visible' });
    assert.deepEqual(ro.suggest(clean, 'query', { traceId: t2.traceId, version: 1, field: 'result' }, TARGET_TEXT), []);
    assert.deepEqual(ro.search(clean, TARGET_TEXT), { entries: [], slices: [] });

    // Audit visibility is unchanged (auditor still sees entry and t2; withdrawn raw excerpt remains redacted).
    const auditEntry = ro.entry(auditor, 'audit', obs.id);
    assert.ok(auditEntry !== null);
    assert.equal(ro.readTrace(auditor, 'audit', { traceId: t2.traceId, version: 1, field: 'result' }).status, 'ok');
    if (state === 'withdrawn') {
      assert.ok(!auditEntry.assertion.includes(ORIGIN_TEXT));
    } else {
      assert.equal(ro.readTrace(auditor, 'audit', { traceId: t1.traceId, version: 1, field: 'result' }).status, 'ok');
    }
  }

  // Control: restored shared program observation with a clean origin still backs cleanroom access to t2 (not t1).
  {
    const { ro, t1, t2, t2Cite, obs, clean, TARGET_TEXT } = await setup('clean');
    assert.equal(ro.entry(clean, 'cleanroom', obs.id)?.id, obs.id);
    const read = ro.readTrace(clean, 'query', { traceId: t2.traceId, version: 1, field: 'result' });
    assert.ok(read.status === 'ok' && read.text === TARGET_TEXT);
    assert.equal(ro.trace(clean, 'query', t2.traceId, 1)?.id, t2.traceId);
    assert.equal(ro.locate(clean, 'query', t2Cite).ok, true);
    assert.equal(ro.search(clean, TARGET_TEXT).slices.length, 1);
    assert.deepEqual(
      ro.readTrace(clean, 'query', { traceId: t1.traceId, version: 1, field: 'result' }),
      { status: 'denied', reason: 'cleanroom_lineage' },
    );
  }
});

test('T30 clean audit brief issued after withdrawTrace is preserved with zero writes on repeat withdrawTrace', t => {
  const l = lab(t);
  const SECRET = 'SYNTH_POST_WITHDRAW_BRIEF_99ZZ';
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };
  const tr = l.record('c-pw', 'read_note', { path: 'pw.txt' }, SECRET);
  const cite = l.cite(l.solver, tr.traceId, 'result', SECRET);
  const obs = l.store.observe(TRIAL, cite);
  const claim = l.store.propose(l.solver, { kind: 'fact', topic: 'room', assertion: '模型：撤回后简报保留测试', citations: [cite] });

  l.store.withdrawTrace(TRIAL, tr.traceId, 'withdrawn before audit brief');
  const auditBriefAfter = l.store.issueBrief(auditor, 'audit');
  assert.ok(auditBriefAfter.entries.some(r => r.id === obs.id) && auditBriefAfter.entries.some(r => r.id === claim.id));
  assert.match(auditBriefAfter.text, /复核受限（原文已撤回）$/m);
  assert.ok(!auditBriefAfter.text.includes(SECRET));

  l.at(1200);
  const observerDb = new DatabaseSync(l.file, { readOnly: true });
  t.after(() => observerDb.close());
  const dvBefore = Number(observerDb.prepare('PRAGMA data_version').get()!.data_version);
  const trialBefore = observerDb.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL)!;
  const eventsBefore = l.store.audit(auditor).events.length;

  l.store.withdrawTrace(TRIAL, tr.traceId, 'repeat after audit brief');
  assert.equal(Number(observerDb.prepare('PRAGMA data_version').get()!.data_version), dvBefore);
  assert.deepEqual(observerDb.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL)!, trialBefore);
  assert.equal(l.store.audit(auditor).events.length, eventsBefore);
  assert.equal(readStoredBrief(l.file, auditBriefAfter.id!)?.data?.text, auditBriefAfter.text);
});

test('T30 partial-scrub legacy withdrawn ledger (entries scrubbed, ev_brief_raw absent, brief still holds raw text) is scrubbed by withdrawTrace with zero-write repeat', t => {
  const l = lab(t);
  const SECRET = 'SYNTH_PARTIAL_LEGACY_WITH_88KK';
  const auditor: Reader = { trialId: TRIAL, id: AUDITOR, grantId: l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true }) };
  const tr = l.record('c-part-with', 'read_note', { path: 'part-w.txt' }, SECRET);
  const cite = l.cite(l.solver, tr.traceId, 'result', SECRET);
  const claim = l.store.propose(l.solver, { kind: 'fact', topic: 'room', assertion: '模型：撤回旧简报漏清反例', citations: [cite] });
  const brief = l.store.issueBrief(l.solver, 'compaction');
  assert.ok(brief.text.includes(SECRET));
  assert.deepEqual(brief.entries, [{ id: claim.id, rev: 1 }]);

  // Simulate older/partial withdrawal cleanup: withdrawn set, ev_fields cleared, claim#1 scrubbed + claim#2 contested,
  // producer isolated, ev_brief_raw missing, while brief.data.text still retains SECRET.
  const rawDb = new DatabaseSync(l.file);
  try {
    rawDb.prepare('UPDATE ev_traces SET withdrawn=? WHERE id=?').run('legacy partial withdraw', tr.traceId);
    rawDb.prepare('UPDATE ev_fields SET text=NULL, purged_at=? WHERE trace_id=?').run(1000, tr.traceId);
    const rev1 = { ...claim, citations: [{ ...cite, quote: '' }] };
    const rev2 = { ...rev1, rev: 2, ledgerRev: claim.ledgerRev + 1, at: 1000, status: 'contested', relations: { ...rev1.relations, reason: 'basis_withdrawn' } };
    rawDb.prepare('UPDATE ev_entries SET data=? WHERE id=? AND rev=1').run(JSON.stringify(rev1), claim.id);
    rawDb.prepare('INSERT INTO ev_entries(id,rev,trial_id,ledger_rev,data) VALUES(?,?,?,?,?)')
      .run(claim.id, 2, TRIAL, rev2.ledgerRev, JSON.stringify(rev2));
    rawDb.prepare('INSERT INTO ev_events(trial_id,at,name,details) VALUES(?,?,?,?)')
      .run(TRIAL, 1000, 'trace_withdrawn', JSON.stringify({ traceId: tr.traceId, reason: 'legacy partial withdraw' }));
    rawDb.prepare(`INSERT INTO ev_trace_isolation(trial_id,branch_id,trace_id,version,field,reason,required_at,confirmed_at,confirmed_by)
      VALUES(?,?,?,?,?,?,?,?,?)`).run(TRIAL, 'b1', tr.traceId, 1, 'result', 'basis_withdrawn', 1000, 1200, 'operator:legacy');
    rawDb.prepare('DELETE FROM ev_brief_raw WHERE brief_id=?').run(brief.id);
  } finally {
    rawDb.close();
  }
  assert.ok(scanEvTables(l.file, SECRET).length > 0);

  l.at(1500);
  const rw = l.reopen(false);
  rw.withdrawTrace(TRIAL, tr.traceId, 'backfill leftover brief');
  assert.deepEqual(scanEvTables(l.file, SECRET), []);
  assert.equal(readStoredBrief(l.file, brief.id!)?.data?.text, '');
  const scrubEvents = rw.audit(auditor).events.filter(e => e.name === 'trace_scrubbed');
  assert.equal(scrubEvents.length, 1);
  assert.equal(scrubEvents[0]!.details.briefs, 1);

  const cleanAfter = rw.issueBrief(auditor, 'audit');
  assert.match(cleanAfter.text, /复核受限（原文已撤回）$/m);

  // Repeat withdrawTrace performs zero writes.
  l.at(2000);
  const observerDb = new DatabaseSync(l.file, { readOnly: true });
  t.after(() => observerDb.close());
  const dvBefore = Number(observerDb.prepare('PRAGMA data_version').get()!.data_version);
  const trialBefore = observerDb.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL)!;
  const eventsBefore = rw.audit(auditor).events.length;
  rw.withdrawTrace(TRIAL, tr.traceId, 'repeat backfill');
  assert.equal(Number(observerDb.prepare('PRAGMA data_version').get()!.data_version), dvBefore);
  assert.deepEqual(observerDb.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(TRIAL)!, trialBefore);
  assert.equal(rw.audit(auditor).events.length, eventsBefore);
  assert.equal(readStoredBrief(l.file, cleanAfter.id!)?.data?.text, cleanAfter.text);
});
