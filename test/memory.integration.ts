import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test, { type TestContext } from 'node:test';
import { Evaluation } from '../src/evaluation.js';
import type { Entry, Reader } from '../src/evidence/ledger.js';
import type { ReviewConfig, Reviewer } from '../src/evidence/review.js';
import { EvidenceStore } from '../src/evidence/store.js';
import { sha256 } from '../src/evidence/traces.js';
import { inspectMode } from '../src/host.js';
import { bundleDigest, type Identity } from '../src/identity.js';
import { listenForSubmissions } from '../src/offline/bridge.js';
import { memoryConfig, memoryTools } from '../src/offline/evidence-scenario.js';
import type { Answer } from '../src/offline/fake-model.js';
import { inspectEvidence } from '../src/offline/inspect.js';
import { meetingJudge } from '../src/offline/judge.js';
import { openLab } from '../src/offline/lab.js';
import { listenForMemory, OFFLINE_REVIEW, OFFLINE_WORKSPACE } from '../src/offline/memory-bridge.js';
import { mockReviewer } from '../src/offline/reviewer.js';
import { AUDITOR, evidencePath, runNote, type NoteOptions } from '../src/offline/run.js';
import plugin from '../src/plugin.js';
import { NOTE } from './evidence-lab.js';

type Seen = Parameters<NonNullable<NoteOptions['observe']>>[0];
const A_CLAIM = '会议最终在 A 室';
const B_CLAIM = '最后确认的是 B 室';

async function run(t: TestContext, options: NoteOptions = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'memory-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'evaluation.sqlite');
  let seen: Seen | undefined;
  const report = await runNote(file, 'evidence', { ...options, observe: s => { seen = s; } });
  assert.ok(!report.blind && seen);
  const evaluation = new Evaluation(file, { readOnly: true });
  const { jobId, workerId } = evaluation.worker(report.trialId);
  evaluation.close();
  const solver: Reader = { trialId: report.trialId, id: `solver:${workerId}`, workerId, branchId: `${jobId}:main` };
  return { file, report, seen, solver, ledger: evidencePath(file) };
}

function open(t: TestContext, file: string, readOnly = false, now?: () => number) {
  const store = new EvidenceStore(file, { readOnly, ...(now ? { now } : {}) });
  t.after(() => { try { store.close(); } catch { /* already closed */ } });
  return store;
}

const tally = (entries: readonly Entry[]) =>
  Object.fromEntries(['inferred', 'observed', 'verified', 'contested', 'superseded'].map(s => [s, entries.filter(e => e.status === s).length]));

test('T03 T17 T23 T30 stage 3 note: archived snapshots, observations, one review per request, submitted briefs and audit rebuild', async t => {
  const { report, seen, solver, ledger } = await run(t);
  assert.equal(report.outcome, 'solved');
  assert.deepEqual([report.simulatedPasses, report.realPasses], [1, 0]);
  const main = seen.requests.filter(r => !r.review);
  const completion = seen.requests.filter(r => r.review);
  let store = open(t, ledger);
  const grantId = store.grantAccess(solver.trialId, { readerId: 'test-auditor', audit: true });
  const auditor: Reader = { trialId: solver.trialId, id: 'test-auditor', grantId };
  const audit = store.audit(auditor);
  const traces = audit.events.filter(e => e.name === 'trace_recorded').map(e => e.details as { traceId: string; tool: string });
  const entries = store.entries(auditor, 'audit');

  // T17: only settled calls from the bound run were archived; the candidate never was.
  assert.deepEqual(traces.map(x => x.tool).sort(), ['ctf_material', 'ctf_material', 'ctf_submit']);
  const submitTrace = traces.find(x => x.tool === 'ctf_submit')!;
  assert.deepEqual(store.readTrace(auditor, 'audit', { traceId: submitTrace.traceId, version: 1, field: 'arguments' }),
    { status: 'missing', reason: 'candidate_plaintext_never_retained' });
  const submitResult = store.readTrace(auditor, 'audit', { traceId: submitTrace.traceId, version: 1, field: 'result' });
  assert.ok(submitResult.status === 'ok' && submitResult.text === 'submitted');
  assert.equal(store.search(auditor, 'B 室', { purpose: 'audit' }).slices.filter(s => s.citation.traceId === submitTrace.traceId).length, 0);

  // T03: the missing file yields exactly an attempt and an actual-return observation.
  const [missing] = traces.filter(x => x.tool === 'ctf_material').map(x => store.trace(auditor, 'audit', x.traceId, 1)!)
    .filter(x => x.exit === 'error');
  assert.ok(missing);
  const citing = entries.filter(e => e.citations.some(c => c.traceId === missing.id));
  const observed = citing.filter(e => e.status === 'observed');
  assert.deepEqual(observed.map(e => e.citations[0]!.field).sort(), ['arguments', 'result']);
  assert.deepEqual(observed.map(e => e.citations[0]!.quote).sort(), ['report.txt', '文件不存在']);
  assert.deepEqual(citing.filter(e => e.status !== 'observed').map(e => [e.status, e.kind]), [['inferred', 'attempt_failed']]);
  assert.ok(!entries.some(e => /存在/.test(e.assertion) && !/不存在|未找到/.test(e.assertion)));

  // Acceptance 1: "拟用 A 室" never becomes the final confirmation; B is verified by one simulated review.
  const a = entries.find(e => e.assertion === A_CLAIM)!;
  const b = entries.find(e => e.assertion === B_CLAIM)!;
  assert.deepEqual([a.status, b.status, b.verification?.method], ['inferred', 'verified', 'simulated_review']);
  for (const purpose of ['main', 'compaction', 'query', 'cleanroom', 'peer'] as const) {
    assert.ok(!store.facts(solver, purpose).some(e => e.id === a.id), purpose);
  }
  assert.ok(store.facts(solver, 'main').some(e => e.id === b.id));
  assert.doesNotMatch(store.render(solver, 'main').text + store.render(solver, 'peer').text, new RegExp(A_CLAIM));
  assert.match(store.render(solver, 'compaction').text, new RegExp(`\\[推测·未核验\\] fact · meeting-room：${A_CLAIM}`));

  // T23: ordinary queries made no review; the repeated verify of B was not reviewed again.
  assert.deepEqual(audit.reviews.map(r => [r.state, r.outcome?.verdict, r.outcome?.simulated]).sort(),
    [['reviewed', 'supported', true], ['reviewed', 'unsupported', true]]);
  assert.equal(report.usage.memoryReviews, 2);
  assert.equal(report.usage.requests, seen.requests.length + 2);
  assert.equal(report.usage.pending, 0);

  // Briefs were submitted as suffix sections; nothing was marked visible.
  const submitted = audit.events.filter(e => e.name === 'brief_submitted').length;
  assert.ok(submitted >= 1);
  assert.equal(audit.events.filter(e => e.name === 'brief_visible').length, 0);
  const firstWithBrief = main.findIndex(r => r.sawBrief);
  assert.ok(firstWithBrief > 0 && main.slice(firstWithBrief).every(r => r.sawBrief));
  t.diagnostic(JSON.stringify({
    hostRequests: seen.requests.length, mainRequests: main.length, completionReviews: completion.length,
    reviewerCalls: report.usage.memoryReviews, meteredRequests: report.usage.requests, traces: traces.length,
    entries: tally(entries), reviews: audit.reviews.map(r => r.outcome?.verdict),
    briefs: { generated: audit.events.filter(e => e.name === 'brief_generated').length, submitted, visible: 0 },
    requestsCarryingBrief: main.filter(r => r.sawBrief).length, firstRequestWithBrief: firstWithBrief + 1,
    candidateArguments: 'candidate_plaintext_never_retained',
  }));

  // T30: delete every brief, reopen read-only and rebuild from the ledger.
  const reference = { compaction: store.issueBrief(solver, 'compaction'), audit: store.issueBrief(auditor, 'audit') };
  const briefIds = store.audit(auditor).events.filter(e => e.name === 'brief_generated').map(e => (e.details as { briefId: string }).briefId);
  for (const id of briefIds) store.deleteBrief(solver.trialId, id);
  store.close();
  store = open(t, ledger, true);
  assert.equal(store.render(solver, 'compaction').text, reference.compaction.text);
  assert.equal(store.render(auditor, 'audit').text, reference.audit.text);
  assert.equal(store.cachedBrief(solver, 'compaction'), null);
  assert.throws(() => store.rerender(solver, reference.compaction.id!), /deleted/);
  const noteTrace = b.citations[0]!;
  const full = store.readTrace(auditor, 'audit', { traceId: noteTrace.traceId, version: noteTrace.version, field: 'result' });
  assert.ok(full.status === 'ok' && full.text === NOTE);
  const located = store.locate(auditor, 'audit', noteTrace);
  assert.deepEqual(located, { ok: true, before: '拟用 A 室\n', after: '' });
  const cli = inspectEvidence(ledger);
  assert.equal(cli.length, 1);
  const [row] = cli;
  assert.ok(row && row.access === 'audit');
  assert.ok(row.citations.every(c => c.check === 'ok'));
  assert.doesNotMatch(JSON.stringify(cli), /"candidate"|publicKey|signature/);
  store.close();
  store = open(t, ledger);
  store.revokeAccess(solver.trialId, grantId);
  store.close();
  store = open(t, ledger, true);
  assert.deepEqual(store.readTrace(auditor, 'audit', { traceId: noteTrace.traceId, version: 1, field: 'result' }),
    { status: 'denied', reason: 'audit_grant_required' });
  assert.throws(() => store.render(auditor, 'audit'), /Unknown reader/);
  t.diagnostic(JSON.stringify({ deletedBriefs: briefIds.length, rebuiltSame: true, locate: located, afterRevoke: 'audit_grant_required',
    cli: { entries: row.entries, citationsOk: row.citations.length, briefs: row.briefs } }));
});

test('T05 a fact already handed over in a brief is revoked mid-run: the notice reaches the next request; nothing restores it', async t => {
  let revoked: string | undefined;
  const { report, seen, solver, ledger } = await run(t, {
    beforeSubmit({ store, trialId, reader }) {
      const fact = store.facts(reader, 'main').find(e => e.assertion === B_CLAIM);
      assert.ok(fact, 'B must be verified before the submission step');
      revoked = store.contest(trialId, fact.id, { by: 'operator:test', reason: 'synthetic revocation' }).id;
    },
  });
  assert.ok(revoked);
  assert.equal(report.outcome, 'solved', 'judging stays independent of the ledger');
  const main = seen.requests.filter(r => !r.review);
  const firstRevocation = main.findIndex(r => r.sawRevocation);
  assert.ok(firstRevocation > 0, 'a later request carried the revocation notice');
  const store = open(t, ledger);
  const grantId = store.grantAccess(solver.trialId, { readerId: 'test-auditor', audit: true });
  const auditor: Reader = { trialId: solver.trialId, id: 'test-auditor', grantId };
  const notices = store.notices(solver).filter(n => n.entryId === revoked);
  // The channel only ever marks briefs submitted, never visible, so the notice stays undelivered and
  // is re-sent on every later request rather than being lost.
  assert.deepEqual(notices.map(n => [n.reason, n.delivered]), [['synthetic revocation', false]]);
  assert.ok(main.slice(firstRevocation).every(r => r.sawRevocation), 'an unconfirmed notice keeps being re-sent');
  assert.ok(!store.facts(solver, 'main').some(e => e.id === revoked));
  for (const purpose of ['main', 'compaction', 'peer', 'cleanroom'] as const) {
    assert.doesNotMatch(store.issueBrief(solver, purpose).text, new RegExp(`：${B_CLAIM}`), purpose);
    const cached = store.cachedBrief(solver, purpose);
    assert.ok(!cached || !cached.text.includes(`：${B_CLAIM}`), purpose);
  }
  const briefs = store.audit(auditor).events.filter(e => e.name === 'brief_generated').map(e => (e.details as { briefId: string }).briefId);
  const rerendered = briefs.map(id => store.rerender(solver, id));
  const carried = rerendered.filter(r => r.dropped > 0);
  assert.ok(carried.length >= 1, 'at least one earlier brief carried the revoked revision');
  assert.ok(rerendered.every(r => !r.text.includes(`：${B_CLAIM}`)));
  const revokedEntry = store.entry(auditor, 'audit', revoked!)!;
  assert.throws(() => store.restore(solver.trialId, revoked!, { by: 'test', citations: revokedEntry.citations }), /Only superseded/);
  const superseded = store.supersede(solver.trialId, revoked!, { by: 'operator:test', reason: 'superseded after contest' });
  assert.throws(() => store.restore(solver.trialId, revoked!, { by: 'test', citations: revokedEntry.citations }), /new evidence/);
  const freshEvidence = store.search(solver, '拟用 A 室').slices[0]!.citation;
  const restored = store.restore(solver.trialId, revoked!, { by: 'test', citations: [freshEvidence] });
  assert.deepEqual([restored.status, restored.relations.restores], ['inferred', superseded.rev]);
  t.diagnostic(JSON.stringify({
    mainRequests: main.length, firstRequestWithRevocation: firstRevocation + 1,
    requestsWithRevocation: main.filter(r => r.sawRevocation).length, notices: notices.length,
    rerenderedBriefsDroppingIt: carried.length, statusAfterRestore: restored.status,
    notCovered: 'compaction-time revocation, late review verdicts and cross-branch reads are covered by evidence-review unit tests',
  }));
});

test('T05 B8 re-proposing a contested claim via propose_note(verify:true) creates no duplicate entry and adds no reviewer call', async t => {
  let revoked: string | undefined;
  const { report, solver, ledger } = await run(t, {
    reproposeAfterBeforeSubmit: true,
    beforeSubmit({ store, trialId, reader }) {
      const fact = store.facts(reader, 'main').find(e => e.assertion === B_CLAIM);
      assert.ok(fact, 'B must be verified before contest');
      revoked = store.contest(trialId, fact.id, { by: 'operator:test', reason: 'contest before repropose' }).id;
    },
  });
  assert.ok(revoked);
  assert.equal(report.outcome, 'solved');
  assert.equal(report.usage.memoryReviews, 2, 're-proposing contested claim must not invoke reviewer again');
  const store = open(t, ledger);
  const auditor: Reader = { trialId: solver.trialId, id: 'a', grantId: store.grantAccess(solver.trialId, { readerId: 'a', audit: true }) };
  const entries = store.entries(auditor, 'audit');
  const matching = entries.filter(e => e.assertion === B_CLAIM);
  assert.equal(matching.length, 1, 'no duplicate entry created');
  assert.deepEqual([matching[0]?.id, matching[0]?.status], [revoked, 'contested']);
  assert.equal(store.audit(auditor).reviews.length, 2, 'no new review request opened');
  store.close();
});

test('T23 with the Memory Agent disabled or isolation missing the Host run makes zero reviewer calls and claims stay unreviewed', async t => {
  for (const [review, reason] of [
    [{ ...OFFLINE_REVIEW, memoryAgent: false }, 'memory_agent_disabled'],
    [{ ...OFFLINE_REVIEW, isolation: false }, 'isolation_unavailable'],
  ] as const) {
    const { report, seen, solver, ledger } = await run(t, { review });
    assert.equal(report.outcome, 'solved');
    assert.equal(report.usage.memoryReviews, 0);
    assert.equal(report.usage.requests, seen.requests.length);
    const store = open(t, ledger);
    const auditor: Reader = { trialId: solver.trialId, id: 'a', grantId: store.grantAccess(solver.trialId, { readerId: 'a', audit: true }) };
    const { reviews } = store.audit(auditor);
    const entries = store.entries(auditor, 'audit');
    assert.ok(reviews.length >= 2 && reviews.every(r => r.state === 'skipped' && r.reason === reason));
    for (const claim of [A_CLAIM, B_CLAIM]) assert.equal(entries.find(e => e.assertion === claim)?.status, 'inferred');
    assert.ok(!store.facts(solver, 'main').some(e => e.author.startsWith('worker:')));
    t.diagnostic(JSON.stringify({ reason, reviewerCalls: report.usage.memoryReviews, reviewRequests: reviews.length,
      states: reviews.map(r => r.state), entries: tally(entries), hostRequests: seen.requests.length }));
    store.close();
  }
});

type SlicePointer = { traceId: string; version: number; field: 'arguments' | 'result'; start: number; end: number; quote: string };
type AskPayload = {
  slices: (SlicePointer & { before: string; after: string })[];
  entries: { id: string; rev: number; status: string; kind: string; topic: string; assertion: string }[];
  reviews: { entryId: string; requestId: string; state: string; reason: string | null }[];
  omitted: number;
};
type HostMemoryCtx = {
  evaluation: Evaluation;
  evidence: EvidenceStore;
  ledger: string;
  trialId: string;
  jobId: string;
  workerId: string;
  branchId: string;
  reader: Reader;
  requests: Awaited<ReturnType<typeof openLab>>['model']['requests'];
  at: (ms: number) => void;
  now: () => number;
};

function parseAsk(output: string | null): AskPayload {
  const text = output ?? '';
  const start = text.indexOf('{');
  assert.ok(start !== -1, 'expected JSON tool output from ask_memory');
  return JSON.parse(text.slice(start)) as AskPayload;
}

function pointerFromAsk(output: string | null, field: 'arguments' | 'result'): SlicePointer {
  const found = parseAsk(output).slices.find(s => s.field === field);
  assert.ok(found, `expected ${field} slice pointer from ask_memory`);
  const { traceId, version, start, end, quote } = found;
  return { traceId, version, field, start, end, quote };
}

function scanEvTables(filename: string, needle: string) {
  const db = new DatabaseSync(filename, { readOnly: true });
  try {
    const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'ev_%' ORDER BY name")
      .all().map(r => String(r.name));
    const hits: { table: string; rowid: number; column: string }[] = [];
    for (const table of tables) {
      for (const row of db.prepare(`SELECT rowid, * FROM "${table}"`).all()) {
        for (const [column, value] of Object.entries(row)) {
          if (column !== 'rowid' && typeof value === 'string' && value.includes(needle)) {
            hits.push({ table, rowid: Number(row.rowid), column });
          }
        }
      }
    }
    return { tables: tables.length, hits };
  } finally {
    db.close();
  }
}

function scanDbBytes(filename: string, needle: string) {
  const bytes = Buffer.from(needle, 'utf8');
  const files = [filename, `${filename}-wal`, `${filename}-journal`].filter(p => existsSync(p));
  let hits = 0;
  for (const path of files) {
    const raw = readFileSync(path);
    for (let pos = raw.indexOf(bytes); pos !== -1; pos = raw.indexOf(bytes, pos + 1)) hits++;
  }
  return { files: files.length, hits };
}

function auditorReader(filename: string, trialId: string): Reader {
  const db = new DatabaseSync(filename, { readOnly: true });
  try {
    const row = db.prepare('SELECT id FROM ev_grants WHERE trial_id=? AND reader_id=? AND audit=1 AND revoked_at IS NULL')
      .get(trialId, AUDITOR) as { id: string } | undefined;
    assert.ok(row, 'expected active auditor grant');
    return { trialId, id: AUDITOR, grantId: row.id };
  } finally {
    db.close();
  }
}

function countBranches(filename: string, trialId: string) {
  const db = new DatabaseSync(filename, { readOnly: true });
  try {
    const row = db.prepare('SELECT COUNT(*) AS n FROM ev_branches WHERE trial_id=?').get(trialId) as { n: number };
    return Number(row.n);
  } finally {
    db.close();
  }
}

// Drives a real Saturn Host with the offline memory profile and custom synthetic materials/scripts.
async function runMemoryHost(t: TestContext, options: {
  id: string;
  materials: readonly { name: string; text: string }[];
  review?: ReviewConfig;
  reviewer?: Reviewer;
  allowToolError?: (tool: { name: string; code: string | undefined }) => boolean;
  script: (ctx: HostMemoryCtx) => Answer[];
}) {
  const dir = await mkdtemp(join(tmpdir(), 'memory-host-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const evalFile = join(dir, 'evaluation.sqlite');
  const ledger = evidencePath(evalFile);
  let now = 0;
  const clock = () => now;
  const evaluation = new Evaluation(evalFile, { now: clock });
  const evidence = new EvidenceStore(ledger, { now: clock });
  const judge = meetingJudge();
  const identity: Identity = {
    host: plugin.sdkVersion, sdk: plugin.sdkVersion, mode: 'claptheflag@1',
    plugin: plugin.version, digest: await bundleDigest('dist/claptheflag'),
  };
  const { trialId, task } = evaluation.enroll({
    source: 'synthetic', id: options.id, prompt: '按公开材料核对合成记录。',
    materials: [...options.materials],
  }, { identity, judge: judge.identity, tools: memoryTools });
  evaluation.start(trialId);
  const { jobId, workerId } = evaluation.worker(trialId);

  let lab: Awaited<ReturnType<typeof openLab>> | undefined;
  let bridge: Awaited<ReturnType<typeof listenForSubmissions>> | undefined;
  let recall: Awaited<ReturnType<typeof listenForMemory>> | undefined;
  const gate = Promise.withResolvers<void>();
  let scriptError: unknown;
  let requests: Awaited<ReturnType<typeof openLab>>['model']['requests'] = [];
  let tools: NonNullable<Awaited<ReturnType<Awaited<ReturnType<typeof openLab>>['finish']>>['run']['tools']> = [];
  let reader!: Reader;
  let branchId = '';
  try {
    lab = await openLab();
    await lab.install();
    await lab.start(identity.mode, memoryConfig);
    const { status } = await inspectMode(lab.root, lab.bundle, identity);
    assert.equal(status.profiles?.length, 1);
    assert.equal(status.profiles?.[0]?.baseURL, lab.model.url);
    assert.equal(status.selectedProfile, 'loopback/fixed');
    bridge = await listenForSubmissions(lab.root, evaluation, trialId, judge.acceptSubmission);
    recall = await listenForMemory({
      root: lab.root, evaluation, evidence, trialId, materials: task.materials,
      review: options.review ?? OFFLINE_REVIEW,
      ...(options.reviewer ? { reviewer: options.reviewer } : {}),
    });
    reader = recall.reader;
    branchId = recall.branchId;
    const rawAnswers = options.script({
      evaluation, evidence, ledger, trialId, jobId, workerId, branchId, reader,
      requests: lab.model.requests,
      at: ms => { now = ms; },
      now: clock,
    });
    // Surface assertion errors inside scripted replies directly instead of hiding them behind HTTP 400.
    const answers = rawAnswers.map((answer): Answer => typeof answer !== 'function' ? answer : context => {
      try { return answer(context); } catch (error) { scriptError ??= error; throw error; }
    });
    lab.model.answers.push(...answers);
    lab.model.holdUntil(gate.promise);
    assert.equal(evaluation.ready(trialId), true);
    const { runId, sessionId, turnId } = await lab.submit(
      JSON.stringify({ id: task.id, prompt: task.prompt, files: task.materials.map(m => m.name) }),
      task.id,
    );
    const turn = (await lab.send({ type: 'run.query', runId })).turns?.find(row => row.id === turnId);
    assert.ok(turn && 'agentSessionId' in turn && typeof turn.agentSessionId === 'string');
    evaluation.bind(trialId, { runId, sessionId, agentSessionId: turn.agentSessionId });
    recall.bind({ runId, sessionId, agentSessionId: turn.agentSessionId });
    gate.resolve();

    const { run } = await lab.finish(runId);
    await recall.settled();
    if (scriptError) throw scriptError;
    requests = lab.model.requests.map(r => ({ ...r }));
    tools = run.tools ?? [];
    assert.equal(bridge.failed, false);
    assert.equal(recall.failed, false);
    assert.equal(run.status, 'completed', JSON.stringify(run.error));
    const expectedTools = [...memoryTools].sort().join();
    assert.ok(requests.every(r => r.review || [...r.tools].sort().join() === expectedTools));
    for (const tool of tools) {
      assert.ok(memoryTools.includes(tool.call.toolName as typeof memoryTools[number]));
      if (tool.result?.outcome.status !== 'success') {
        const code = tool.result?.outcome.status === 'error' ? tool.result.outcome.error?.code : undefined;
        assert.ok(options.allowToolError?.({ name: tool.call.toolName, code }),
          `unexpected tool failure: ${tool.call.toolName} (${code})`);
      }
    }
    evaluation.hostEnded(trialId, runId, 'completed');
    for (const reply of judge.deliver(now)) evaluation.receive(trialId, reply);
  } finally {
    gate.resolve();
    evaluation.cleanup(trialId, 'releasing');
    const closed = await Promise.allSettled([bridge?.close(), recall?.close(), lab?.close()]);
    evaluation.cleanup(trialId, closed.some(item => item.status === 'rejected') ? 'outstanding' : 'released');
    for (const row of lab?.model.requests ?? []) {
      evaluation.recordUsage(trialId, {
        id: row.id, purpose: row.review ? 'completion' : 'main',
        input: row.usage?.input_tokens ?? null, output: row.usage?.output_tokens ?? null,
      });
    }
    if (recall) evidence.grantAccess(trialId, { readerId: AUDITOR, audit: true });
    evaluation.close();
    evidence.close();
  }
  const roEval = new Evaluation(evalFile, { readOnly: true });
  const report = roEval.report(trialId);
  roEval.close();
  assert.ok(!report.blind);
  return { evalFile, ledger, trialId, jobId, workerId, branchId, reader, report, requests, tools, now };
}

test('T30 Host run: withdrawTrace scrubs raw text across observations, revisions, briefs and ev_* tables while preserving metadata and control trace', async t => {
  const RETRACT_FILE = 'retract-memo-9f3c.txt';
  const RETRACT_LINE1 = 'SYNTH_RETRACT_ALPHA_7B4D';
  const RETRACT_LINE2 = 'SYNTH_RETRACT_BETA_5E8A';
  const RETRACT_BODY = `第一条记录 ${RETRACT_LINE1}\n第二条记录 ${RETRACT_LINE2}`;
  const KEEP_FILE = 'keep-log-2e4f.txt';
  const KEEP_BODY = '对照记录 SYNTH_KEEP_GAMMA_1C2D';
  const WITHDRAW_REASON = 'retention consent withdrawn mid-run';
  const WITHDRAW_AT = 4200;
  const RETRACT_CLAIM = '模型判断：第一份合成备忘已核对';
  const KEEP_CLAIM = '模型判断：对照合成日志已核对';

  const reviewer = mockReviewer({
    rules: [{ when: () => true, verdict: 'supported', basis: 'synthetic verification rule' }],
  });

  let retractArgPtr!: SlicePointer;
  let retractResPtr!: SlicePointer;
  let keepResPtr!: SlicePointer;
  let preWithdrawHits = { fields: 0, entries: 0, briefs: 0 };
  let retractBriefId = '';
  let keepBriefId = '';
  let reviewsBeforeWithdraw = 0;

  const res = await runMemoryHost(t, {
    id: 'host-withdraw-scrub',
    materials: [
      { name: RETRACT_FILE, text: RETRACT_BODY },
      { name: KEEP_FILE, text: KEEP_BODY },
    ],
    reviewer,
    allowToolError: ({ name, code }) => name === 'read_trace' && code === 'trace_restricted',
    script: ctx => [
      { tool: 'ctf_material', args: { name: RETRACT_FILE } },
      { tool: 'ctf_material', args: { name: KEEP_FILE } },
      { tool: 'ask_memory', args: { query: RETRACT_LINE1 } },
      ({ lastToolOutput }) => {
        retractResPtr = pointerFromAsk(lastToolOutput, 'result');
        return { tool: 'ask_memory', args: { query: RETRACT_FILE } };
      },
      ({ lastToolOutput }) => {
        retractArgPtr = pointerFromAsk(lastToolOutput, 'arguments');
        return { tool: 'read_trace', args: { traceId: retractResPtr.traceId, version: 1, field: 'result' } };
      },
      () => ({
        tool: 'propose_note',
        args: { kind: 'fact', topic: 'memo-check', assertion: RETRACT_CLAIM, citations: [retractArgPtr, retractResPtr], verify: true },
      }),
      { tool: 'ask_memory', args: { query: 'SYNTH_KEEP_GAMMA_1C2D' } },
      ({ lastToolOutput }) => {
        keepResPtr = pointerFromAsk(lastToolOutput, 'result');
        return {
          tool: 'propose_note',
          args: { kind: 'fact', topic: 'keep-check', assertion: KEEP_CLAIM, citations: [keepResPtr], verify: true },
        };
      },
      // Wait one turn so Host collect has submitted a main brief carrying the observations and verified fact.
      { tool: 'ask_memory', args: { query: 'SYNTH_KEEP_GAMMA_1C2D' } },
      () => {
        const before = scanEvTables(ctx.ledger, RETRACT_LINE1);
        preWithdrawHits = {
          fields: before.hits.filter(h => h.table === 'ev_fields').length,
          entries: before.hits.filter(h => h.table === 'ev_entries').length,
          briefs: before.hits.filter(h => h.table === 'ev_briefs').length,
        };
        assert.ok(preWithdrawHits.fields >= 1 && preWithdrawHits.entries >= 1 && preWithdrawHits.briefs >= 1,
          `expected raw text in ev_fields/ev_entries/ev_briefs before withdraw, got ${JSON.stringify(preWithdrawHits)}`);
        const midGrant = ctx.evidence.grantAccess(ctx.trialId, { readerId: 'mid-auditor', audit: true });
        const midAuditor: Reader = { trialId: ctx.trialId, id: 'mid-auditor', grantId: midGrant };
        const briefIds = ctx.evidence.audit(midAuditor).events
          .filter(e => e.name === 'brief_submitted')
          .map(e => String((e.details as { briefId: string }).briefId));
        assert.equal(briefIds.length, 2, 'expected two submitted delta briefs before withdraw (retract then keep)');
        [retractBriefId, keepBriefId] = briefIds as [string, string];
        const claim = ctx.evidence.entries(midAuditor, 'audit').find(e => e.assertion === RETRACT_CLAIM);
        assert.equal(claim?.status, 'verified', 'retract claim must be verified before withdraw');
        reviewsBeforeWithdraw = reviewer.calls;
        ctx.at(WITHDRAW_AT);
        ctx.evidence.withdrawTrace(ctx.trialId, retractResPtr.traceId, WITHDRAW_REASON);
        assert.equal(reviewer.calls, reviewsBeforeWithdraw, 'withdrawTrace must trigger zero review calls');
        // Live Host read_trace must immediately refuse the withdrawn trace.
        return { tool: 'read_trace', args: { traceId: retractResPtr.traceId, version: 1, field: 'result' } };
      },
      { text: '模拟任务已结束。' },
      { text: JSON.stringify({ goalAchieved: true, isGenuineExternalBlocker: false }) },
    ],
  });

  assert.equal(res.report.usage.memoryReviews, reviewsBeforeWithdraw);
  assert.equal(res.report.usage.requests, res.requests.length + reviewsBeforeWithdraw);
  assert.ok(res.tools.some(tool =>
    tool.call.toolName === 'read_trace' && tool.result?.outcome.status === 'error' &&
    tool.result.outcome.error?.code === 'trace_restricted'));

  // 1. Direct full-SQLite scan of every ev_* table text column finds zero occurrences of any withdrawn raw text.
  const scanSummary: Record<string, { tables: number; hits: number }> = {};
  for (const secret of [RETRACT_FILE, RETRACT_LINE1, RETRACT_LINE2]) {
    const scanned = scanEvTables(res.ledger, secret);
    assert.ok(scanned.tables >= 15, 'expected all ev_* tables to be scanned');
    assert.deepEqual(scanned.hits, [], `raw text leaked in ev_* tables: ${secret}`);
    scanSummary[secret] = { tables: scanned.tables, hits: scanned.hits.length };
  }

  // 2. Reopen read-only and verify every audit read path + inspectEvidence (npm run evidence equivalent).
  const store = open(t, res.ledger, true);
  const db = new DatabaseSync(res.ledger, { readOnly: true });
  const grantRow = db.prepare('SELECT id FROM ev_grants WHERE trial_id=? AND reader_id=? AND audit=1 AND revoked_at IS NULL')
    .get(res.trialId, AUDITOR) as { id: string } | undefined;
  const retractBriefRow = db.prepare('SELECT data, visibility FROM ev_briefs WHERE id=?')
    .get(retractBriefId) as { data: string; visibility: string } | undefined;
  const keepBriefRow = db.prepare('SELECT data, visibility FROM ev_briefs WHERE id=?')
    .get(keepBriefId) as { data: string; visibility: string } | undefined;
  db.close();
  assert.ok(grantRow && retractBriefRow && keepBriefRow);
  const scrubbedBrief = JSON.parse(retractBriefRow.data) as { id: string; readerId: string; purpose: string; entries: unknown[]; text: string };
  assert.equal(retractBriefRow.visibility, 'submitted');
  assert.equal(scrubbedBrief.text, '', 'brief carrying withdrawn trace must be scrubbed to empty while keeping metadata');
  assert.equal(scrubbedBrief.id, retractBriefId);
  assert.ok(scrubbedBrief.entries.length >= 1);
  const rerenderedBrief = store.rerender(res.reader, retractBriefId);
  assert.ok(rerenderedBrief.dropped >= 1, 'rerender drops contested entries citing the withdrawn trace');
  for (const secret of [RETRACT_FILE, RETRACT_LINE1, RETRACT_LINE2]) {
    assert.ok(!rerenderedBrief.text.includes(secret));
  }
  const untouchedBrief = JSON.parse(keepBriefRow.data) as { text: string };
  assert.ok(untouchedBrief.text.includes('SYNTH_KEEP_GAMMA_1C2D'), 'unrelated control brief stays intact');
  const auditor: Reader = { trialId: res.trialId, id: AUDITOR, grantId: grantRow.id };

  const entries = store.entries(auditor, 'audit');
  const auditData = store.audit(auditor);
  const renderedAudit = store.render(auditor, 'audit');
  const inspected = inspectEvidence(res.ledger);
  assert.equal(inspected.length, 1);
  const [cliRow] = inspected;
  assert.ok(cliRow && cliRow.access === 'audit');

  const combinedAuditDump = JSON.stringify([entries, auditData.revisions, auditData.events, renderedAudit, inspected]);
  for (const secret of [RETRACT_FILE, RETRACT_LINE1, RETRACT_LINE2]) {
    assert.ok(!combinedAuditDump.includes(secret), `audit path leaked ${secret}`);
    assert.deepEqual(store.search(auditor, secret, { purpose: 'audit' }), { entries: [], slices: [] });
  }
  assert.doesNotMatch(renderedAudit.text, /「」/, 'must never render empty quotes');
  assert.match(renderedAudit.text, new RegExp(`引文 ${retractResPtr.traceId}@v1 result\\[${retractResPtr.start},${retractResPtr.end}\\) 复核受限（原文已撤回）`));
  assert.match(renderedAudit.text, new RegExp(`引文 ${retractArgPtr.traceId}@v1 arguments\\[${retractArgPtr.start},${retractArgPtr.end}\\) 复核受限（原文已撤回）`));

  for (const field of ['arguments', 'result'] as const) {
    assert.deepEqual(store.readTrace(auditor, 'audit', { traceId: retractResPtr.traceId, version: 1, field }),
      { status: 'restricted', reason: 'access_withdrawn' });
  }
  assert.deepEqual(store.locate(auditor, 'audit', retractArgPtr), { ok: false, reason: 'review_restricted' });
  assert.deepEqual(store.locate(auditor, 'audit', retractResPtr), { ok: false, reason: 'review_restricted' });

  // 3. Metadata preserved: entry IDs, revision numbers, pointers, field digests, withdrawal reason & timestamp.
  const retractClaim = entries.find(e => e.assertion === RETRACT_CLAIM);
  assert.ok(retractClaim);
  const claimRevs = auditData.revisions.filter(e => e.id === retractClaim.id);
  assert.deepEqual(claimRevs.map(r => [r.rev, r.status]), [[1, 'inferred'], [2, 'verified'], [3, 'contested']]);
  for (const rev of claimRevs) {
    assert.equal(rev.assertion, RETRACT_CLAIM);
    assert.deepEqual(rev.citations, [{ ...retractArgPtr, quote: '' }, { ...retractResPtr, quote: '' }]);
  }
  const programObs = entries.filter(e => e.author === 'program' && e.citations.some(c => c.traceId === retractResPtr.traceId));
  assert.equal(programObs.length, 2, 'both argument and result program observations remain');
  for (const obs of programObs) {
    const revs = auditData.revisions.filter(r => r.id === obs.id);
    assert.deepEqual(revs.map(r => [r.rev, r.status]), [[1, 'observed'], [2, 'contested']]);
    for (const rev of revs) {
      assert.match(rev.assertion, /含原文（已因撤回留存授权清除）$/);
      assert.equal(rev.citations[0]?.quote, '');
    }
  }
  const retractTrace = store.trace(auditor, 'audit', retractResPtr.traceId, 1)!;
  assert.equal(retractTrace.risk.withdrawn, WITHDRAW_REASON);
  assert.equal(retractTrace.fields.arguments.purged, true);
  assert.equal(retractTrace.fields.arguments.sha256, sha256(JSON.stringify({ name: RETRACT_FILE })));
  assert.equal(retractTrace.fields.arguments.bytes, Buffer.byteLength(JSON.stringify({ name: RETRACT_FILE })));
  assert.equal(retractTrace.fields.result.purged, true);
  assert.equal(retractTrace.fields.result.sha256, sha256(RETRACT_BODY));
  assert.equal(retractTrace.fields.result.bytes, Buffer.byteLength(RETRACT_BODY));

  const withdrawEvent = auditData.events.find(e => e.name === 'trace_withdrawn' && e.details.traceId === retractResPtr.traceId);
  assert.deepEqual(withdrawEvent, { at: WITHDRAW_AT, name: 'trace_withdrawn', details: { traceId: retractResPtr.traceId, reason: WITHDRAW_REASON } });
  const scrubEvent = auditData.events.find(e => e.name === 'trace_scrubbed' && e.details.traceId === retractResPtr.traceId);
  assert.ok(scrubEvent && scrubEvent.at === WITHDRAW_AT && scrubEvent.details.reason === WITHDRAW_REASON);

  const cliWithdrawn = cliRow.citations.filter(c => c.traceId === retractResPtr.traceId);
  assert.equal(cliWithdrawn.length, 4);
  for (const c of cliWithdrawn) {
    assert.equal(c.check, 'review_restricted');
    assert.equal(c.quote, '');
    assert.deepEqual(c.withdrawn, { reason: WITHDRAW_REASON, at: WITHDRAW_AT });
  }

  // 4. Control: the unwithdrawn trace from the same run remains fully readable, locatable and inspectable.
  const keepReadRes = store.readTrace(auditor, 'audit', { traceId: keepResPtr.traceId, version: 1, field: 'result' });
  assert.ok(keepReadRes.status === 'ok' && keepReadRes.text === KEEP_BODY);
  const keepReadArg = store.readTrace(auditor, 'audit', { traceId: keepResPtr.traceId, version: 1, field: 'arguments' });
  assert.ok(keepReadArg.status === 'ok' && keepReadArg.text === JSON.stringify({ name: KEEP_FILE }));
  assert.equal(store.locate(auditor, 'audit', keepResPtr).ok, true);
  assert.match(renderedAudit.text, new RegExp(`引文 ${keepResPtr.traceId}@v1 result\\[${keepResPtr.start},${keepResPtr.end}\\) 「SYNTH_KEEP_GAMMA_1C2D」`));
  const cliKeep = cliRow.citations.filter(c => c.traceId === keepResPtr.traceId);
  assert.equal(cliKeep.length, 2);
  assert.ok(cliKeep.every(c => c.check === 'ok' && c.quote === 'SYNTH_KEEP_GAMMA_1C2D' && !('withdrawn' in c)));

  t.diagnostic(JSON.stringify({
    hostRequests: res.requests.length,
    memoryReviews: res.report.usage.memoryReviews,
    preWithdrawHits,
    postWithdrawScan: scanSummary,
    scrubbedEntries: Array.isArray(scrubEvent.details.entries) ? scrubEvent.details.entries.length : 0,
    scrubbedBriefs: scrubEvent.details.briefs,
    cliWithdrawnCitations: cliWithdrawn.length,
    cliKeepCitationsOk: cliKeep.length,
    withdrawnAt: WITHDRAW_AT,
  }));
});

test('T05 Host run: ask_memory and read_trace deliveries trigger branch isolation on taint/withdraw with zero model calls and no auto-cleanroom; ordinary contest only notifies', async t => {
  const CLEAN_BODY = 'SYNTH_CLEAN_BASE_101\nSYNTH_CLEAN_EXTRA_102';
  const CTRL_BODY = 'SYNTH_CONTEST_CTRL_404';
  const ASK_SLICE_BODY = 'SYNTH_ASK_SLICE_202';
  const READ_SRC_BODY = 'SYNTH_READ_SRC_505';
  const ASK_ENTRY_BODY = 'SYNTH_ASK_ENTRY_303';
  const CTRL_HINT = '对照线索：普通撤销不隔离';
  const ASK_HINT = 'SYNTH_ASK_ONLY_HINT_303';

  const reviewer = mockReviewer({ rules: [] });
  let cleanPtr!: SlicePointer;
  let ctrlPtr!: SlicePointer;
  let askEntryPtr!: SlicePointer;
  let cleanObsId = '';
  let cleanExtraId = '';
  let ctrlObsId = '';
  let ctrlHintId = '';
  let askHintId = '';
  let readSrcTraceId = '';
  let askSliceTraceId = '';
  let peer!: Reader;
  let cleanroom!: Reader;
  let branchCountBeforeIsolation = 0;
  let isolationSummary = { afterReadTaint: 0, afterAskSliceWithdraw: 0, afterAskEntryTaint: 0 };

  const res = await runMemoryHost(t, {
    id: 'host-delivery-isolation',
    materials: [
      { name: 'clean.txt', text: CLEAN_BODY },
      { name: 'ctrl.txt', text: CTRL_BODY },
      { name: 'ask-slice.txt', text: ASK_SLICE_BODY },
      { name: 'read-src.txt', text: READ_SRC_BODY },
      { name: 'ask-entry.txt', text: ASK_ENTRY_BODY },
    ],
    reviewer,
    script: ctx => {
      const auditor = () => ({
        trialId: ctx.trialId, id: 'mid-auditor',
        grantId: ctx.evidence.grantAccess(ctx.trialId, { readerId: 'mid-auditor', audit: true }),
      });
      const seesShared = (r: Reader, purpose: 'peer' | 'main' | 'query' | 'cleanroom') => [
        ctx.evidence.facts(r, purpose).some(e => e.id === cleanObsId),
        ctx.evidence.render(r, purpose).entries.some(e => e.id === cleanObsId),
        ctx.evidence.entry(r, purpose, cleanObsId) !== null,
      ];
      return [
        { tool: 'ctf_material', args: { name: 'clean.txt' } },
        { tool: 'ctf_material', args: { name: 'ctrl.txt' } },
        { tool: 'ctf_material', args: { name: 'ask-slice.txt' } },
        { tool: 'ctf_material', args: { name: 'read-src.txt' } },
        { tool: 'ctf_material', args: { name: 'ask-entry.txt' } },
        { tool: 'ask_memory', args: { query: 'SYNTH_CLEAN_BASE_101' } },
        ({ lastToolOutput }) => {
          cleanPtr = pointerFromAsk(lastToolOutput, 'result');
          return { tool: 'propose_note', args: { kind: 'hint', topic: 'clean-pin', assertion: '基础锚点线索', citations: [cleanPtr] } };
        },
        { tool: 'ask_memory', args: { query: CTRL_BODY } },
        ({ lastToolOutput }) => {
          ctrlPtr = pointerFromAsk(lastToolOutput, 'result');
          return { tool: 'propose_note', args: { kind: 'hint', topic: 'ctrl-pin', assertion: CTRL_HINT, citations: [ctrlPtr] } };
        },
        { tool: 'ask_memory', args: { query: CTRL_HINT } },
        // Control: ordinary contest on ask_memory-delivered hint and observed entry only notifies, never isolates.
        () => {
          const aud = auditor();
          const all = ctx.evidence.entries(aud, 'audit');
          cleanObsId = all.find(e => e.author === 'program' && e.citations.some(c => c.traceId === cleanPtr.traceId))!.id;
          const extraCite = ctx.evidence.suggest(ctx.reader, 'query', { traceId: cleanPtr.traceId, version: 1, field: 'result' }, 'SYNTH_CLEAN_EXTRA_102')[0]!;
          cleanExtraId = ctx.evidence.observe(ctx.trialId, extraCite).id;
          ctrlObsId = all.find(e => e.author === 'program' && e.citations.some(c => c.traceId === ctrlPtr.traceId))!.id;
          ctrlHintId = all.find(e => e.assertion === CTRL_HINT)!.id;
          ctx.evidence.share(ctx.trialId, cleanObsId, 'test');

          // Register peer and cleanroom branches ahead of time so we can check visibility and branch count.
          const peerBranch = `${ctx.jobId}:peer`;
          const cleanBranch = `${ctx.jobId}:clean`;
          ctx.evidence.registerBranch({ trialId: ctx.trialId, workerId: 'w-peer', branchId: peerBranch, workspace: OFFLINE_WORKSPACE });
          ctx.evidence.registerBranch({ trialId: ctx.trialId, workerId: ctx.workerId, branchId: cleanBranch, workspace: OFFLINE_WORKSPACE, parent: ctx.branchId });
          peer = { trialId: ctx.trialId, id: 'peer-reader', workerId: 'w-peer', branchId: peerBranch };
          cleanroom = { trialId: ctx.trialId, id: 'clean-reader', workerId: ctx.workerId, branchId: cleanBranch };
          assert.deepEqual(seesShared(peer, 'peer'), [true, true, true]);
          assert.deepEqual(seesShared(cleanroom, 'cleanroom'), [true, true, true]);

          branchCountBeforeIsolation = countBranches(ctx.ledger, ctx.trialId);
          const hostReqsBefore = ctx.requests.length;
          ctx.evidence.contest(ctx.trialId, ctrlHintId, { by: 'operator:test', reason: 'ordinary contest hint' });
          ctx.evidence.contest(ctx.trialId, ctrlObsId, { by: 'operator:test', reason: 'ordinary contest obs' });

          assert.equal(ctx.evidence.isolationPending(ctx.trialId, ctx.branchId), false);
          assert.equal(ctx.evidence.isolation(ctx.trialId).length, 0);
          assert.equal(ctx.evidence.notices(ctx.reader).length, 2);
          assert.ok(ctx.evidence.notices(ctx.reader).every(n => !n.delivered));
          assert.deepEqual(seesShared(peer, 'peer'), [true, true, true]);
          assert.equal(reviewer.calls, 0);
          assert.equal(ctx.requests.length, hostReqsBefore);

          // Deliver ask-slice.txt ONLY via ask_memory raw slice (zero entries cite this trace).
          return { tool: 'ask_memory', args: { query: ASK_SLICE_BODY } };
        },
        ({ lastToolOutput }) => {
          askSliceTraceId = pointerFromAsk(lastToolOutput, 'result').traceId;
          // Discover read-src.txt traceId via controller audit so read_trace is its sole delivery path.
          const aud = auditor();
          const traces = ctx.evidence.audit(aud).events
            .filter(e => e.name === 'trace_recorded')
            .map(e => (e.details as { traceId: string }).traceId);
          const found = traces.find(id => {
            const read = ctx.evidence.readTrace(aud, 'audit', { traceId: id, version: 1, field: 'result' });
            return read.status === 'ok' && read.text === READ_SRC_BODY;
          });
          assert.ok(found, 'expected captured trace for read-src.txt');
          readSrcTraceId = found;
          return { tool: 'read_trace', args: { traceId: readSrcTraceId, version: 1, field: 'result' } };
        },
        { tool: 'ask_memory', args: { query: ASK_ENTRY_BODY } },
        ({ lastToolOutput }) => {
          askEntryPtr = pointerFromAsk(lastToolOutput, 'result');
          return { tool: 'propose_note', args: { kind: 'hint', topic: 'ask-entry-pin', assertion: ASK_HINT, citations: [askEntryPtr] } };
        },
        // Hit the branch-local hint (never eligible for main briefs, zero review because kind='hint').
        { tool: 'ask_memory', args: { query: ASK_HINT } },
        () => {
          const aud = auditor();
          const auditBefore = ctx.evidence.audit(aud);
          askHintId = ctx.evidence.entries(aud, 'audit').find(e => e.assertion === ASK_HINT)!.id;
          // Prove askHint was delivered ONLY through the ask_memory pseudo-brief, never a main brief.
          const hintDeliveries = auditBefore.consumption.filter(c => c.entryId === askHintId);
          assert.ok(hintDeliveries.length >= 1 && hintDeliveries.every(c => c.briefId.startsWith('query:') && c.visibility === 'unknown'));
          assert.ok(auditBefore.traceConsumption.some(tc => tc.traceId === askSliceTraceId && tc.field === 'result' && tc.source === 'ask'));
          assert.ok(auditBefore.traceConsumption.some(tc => tc.traceId === readSrcTraceId && tc.field === 'result' && tc.source === 'read_trace'));
          assert.equal(ctx.evidence.isolationPending(ctx.trialId, ctx.branchId), false);

          const checkNoSideEffects = (hostReqsBefore: number) => {
            assert.equal(ctx.requests.length, hostReqsBefore, 'zero extra Host model requests');
            assert.equal(reviewer.calls, 0, 'zero reviewer calls');
            const evalReport = ctx.evaluation.report(ctx.trialId);
            assert.ok(!evalReport.blind && evalReport.usage.memoryReviews === 0 && evalReport.usage.requests === 0);
            assert.equal(countBranches(ctx.ledger, ctx.trialId), branchCountBeforeIsolation, 'no automatic cleanroom branch');
          };
          const checkHiddenFromOthers = () => {
            assert.deepEqual(seesShared(peer, 'peer'), [false, false, false]);
            assert.deepEqual(seesShared(peer, 'main'), [false, false, false]);
            assert.deepEqual(seesShared(peer, 'query'), [false, false, false]);
            assert.deepEqual(seesShared(cleanroom, 'cleanroom'), [false, false, false]);
            assert.deepEqual(seesShared(cleanroom, 'main'), [false, false, false]);
            assert.ok(!ctx.evidence.search(peer, 'SYNTH_CLEAN_BASE_101').entries.some(e => e.id === cleanObsId));
            assert.throws(() => ctx.evidence.share(ctx.trialId, cleanExtraId, 'test'), /isolation/);
          };

          // 1. Tainting the read_trace-only source triggers trace-level isolation.
          let hostReqs = ctx.requests.length;
          ctx.evidence.taintTrace(ctx.trialId, readSrcTraceId, 'tainted after read_trace');
          assert.equal(ctx.evidence.isolationPending(ctx.trialId, ctx.branchId), true);
          const pending1 = ctx.evidence.isolation(ctx.trialId).filter(r => r.confirmedAt === null);
          assert.deepEqual(pending1.map(r => [r.branchId, r.entryId, r.trace?.traceId, r.trace?.field, r.reason]),
            [[ctx.branchId, null, readSrcTraceId, 'result', 'tainted_trace']]);
          isolationSummary.afterReadTaint = pending1.length;
          checkHiddenFromOthers();
          checkNoSideEffects(hostReqs);
          assert.equal(ctx.evidence.confirmIsolation(ctx.trialId, ctx.branchId, 'operator:test'), 1);
          assert.deepEqual(seesShared(peer, 'peer'), [true, true, true]);
          assert.deepEqual(seesShared(cleanroom, 'cleanroom'), [true, true, true]);

          // 2. Withdrawing the ask_memory-slice-only source triggers trace-level isolation.
          hostReqs = ctx.requests.length;
          ctx.evidence.withdrawTrace(ctx.trialId, askSliceTraceId, 'withdrawn after ask_memory slice');
          assert.equal(ctx.evidence.isolationPending(ctx.trialId, ctx.branchId), true);
          const pending2 = ctx.evidence.isolation(ctx.trialId).filter(r => r.confirmedAt === null);
          assert.deepEqual(pending2.map(r => [r.branchId, r.entryId, r.trace?.traceId, r.trace?.field, r.reason]),
            [[ctx.branchId, null, askSliceTraceId, 'result', 'basis_withdrawn']]);
          isolationSummary.afterAskSliceWithdraw = pending2.length;
          checkHiddenFromOthers();
          checkNoSideEffects(hostReqs);
          assert.equal(ctx.evidence.confirmIsolation(ctx.trialId, ctx.branchId, 'operator:test'), 1);
          assert.deepEqual(seesShared(peer, 'peer'), [true, true, true]);

          // 3. Tainting the ask_memory entry + slice source records both entry and trace isolation; leave pending.
          hostReqs = ctx.requests.length;
          ctx.evidence.taintTrace(ctx.trialId, askEntryPtr.traceId, 'tainted after ask_memory entry+slice');
          assert.equal(ctx.evidence.isolationPending(ctx.trialId, ctx.branchId), true);
          const pending3 = ctx.evidence.isolation(ctx.trialId).filter(r => r.confirmedAt === null);
          assert.ok(pending3.some(r => r.entryId === askHintId && r.reason === 'tainted_trace'),
            'entry delivered solely via ask_memory must produce an entry isolation record');
          assert.ok(pending3.some(r => r.entryId === null && r.trace?.traceId === askEntryPtr.traceId && r.trace?.field === 'result'),
            'raw slice delivered via ask_memory must produce a trace isolation record');
          isolationSummary.afterAskEntryTaint = pending3.length;
          checkHiddenFromOthers();
          checkNoSideEffects(hostReqs);

          return { text: '模拟任务已结束。' };
        },
        { text: JSON.stringify({ goalAchieved: true, isGenuineExternalBlocker: false }) },
      ];
    },
  });

  // Host requests saw the revocation notice from the ordinary contest control, and zero review calls occurred.
  assert.ok(res.requests.some(r => !r.review && r.sawRevocation), 'ordinary contest revocation notice reached Host');
  assert.equal(res.report.usage.memoryReviews, 0);
  assert.equal(res.report.usage.requests, res.requests.length);
  assert.equal(res.report.usage.pending, 0);
  assert.equal(countBranches(res.ledger, res.trialId), branchCountBeforeIsolation);

  // Reopen read-only after Host finishes: isolation stays pending and hides the branch from peer/cleanroom.
  const store = open(t, res.ledger, true);
  assert.equal(store.isolationPending(res.trialId, res.branchId), true);
  const allIso = store.isolation(res.trialId);
  assert.equal(allIso.filter(r => r.trace !== null).length, 3, 'three trace-level isolation records across the three triggers');
  assert.ok(allIso.some(r => r.entryId === askHintId && r.confirmedAt === null));
  assert.ok(!store.facts(peer, 'peer').some(e => e.id === cleanObsId));
  assert.ok(!store.facts(cleanroom, 'cleanroom').some(e => e.id === cleanObsId));

  const db = new DatabaseSync(res.ledger, { readOnly: true });
  const grantRow = db.prepare('SELECT id FROM ev_grants WHERE trial_id=? AND reader_id=? AND audit=1 AND revoked_at IS NULL')
    .get(res.trialId, AUDITOR) as { id: string } | undefined;
  db.close();
  assert.ok(grantRow);
  const auditor: Reader = { trialId: res.trialId, id: AUDITOR, grantId: grantRow.id };
  const isoEvents = store.audit(auditor).events.filter(e => e.name === 'isolation_required');
  assert.equal(isoEvents.length, 3);
  assert.deepEqual(isoEvents.map(e => (e.details as { traces?: { traceId: string }[] }).traces?.map(x => x.traceId)),
    [[readSrcTraceId], [askSliceTraceId], [askEntryPtr.traceId]]);
  assert.ok((isoEvents[2]!.details as { entries: { id: string }[] }).entries.some(e => e.id === askHintId));
  assert.equal(store.audit(auditor).reviews.length, 0);

  t.diagnostic(JSON.stringify({
    hostRequests: res.requests.length,
    meteredRequests: res.report.usage.requests,
    memoryReviews: res.report.usage.memoryReviews,
    branches: countBranches(res.ledger, res.trialId),
    isolationEvents: isoEvents.length,
    totalIsolationRecords: allIso.length,
    traceIsolationRecords: allIso.filter(r => r.trace !== null).length,
    pendingAtEnd: allIso.filter(r => r.confirmedAt === null).length,
    perTrigger: isolationSummary,
  }));
});

test('T05 Host run: ask_memory frame trimming omits overflow slice without registering it; returned slices still isolate', async t => {
  // Each vertical tab escapes to 6 JSON bytes (\u000b) while staying under MAX_FIELD_BYTES (64 KiB) in UTF-8,
  // so 3 matched slices exceed the 1 MiB socket frame limit (~1.08 MiB) and fitAsk drops the 3rd slice.
  const payload = 'SLICE_HEAD' + '\x0b'.repeat(60_000) + 'SLICE_TAIL';
  const reviewer = mockReviewer({ rules: [] });
  let keptTraceIds: string[] = [];
  let omittedTraceId = '';

  const res = await runMemoryHost(t, {
    id: 'host-ask-frame-trim',
    materials: [
      { name: 's1.txt', text: payload },
      { name: 's2.txt', text: payload },
      { name: 's3.txt', text: payload },
    ],
    reviewer,
    script: ctx => [
      { tool: 'ctf_material', args: { name: 's1.txt' } },
      { tool: 'ctf_material', args: { name: 's2.txt' } },
      { tool: 'ctf_material', args: { name: 's3.txt' } },
      { tool: 'ask_memory', args: { query: 'SLICE_HEAD SLICE_TAIL' } },
      () => {
        // Saturn truncates large function_call_output in model requests (e.g. 8 KiB), so read the
        // authoritative consumption ledger here and cross-check it against the full Host tool result below.
        const aud: Reader = {
          trialId: ctx.trialId, id: 'mid-auditor',
          grantId: ctx.evidence.grantAccess(ctx.trialId, { readerId: 'mid-auditor', audit: true }),
        };
        const auditData = ctx.evidence.audit(aud);
        const allTraceIds = auditData.events
          .filter(e => e.name === 'trace_recorded')
          .map(e => (e.details as { traceId: string }).traceId);
        assert.equal(allTraceIds.length, 3);
        assert.equal(auditData.traceConsumption.length, 2, 'only the 2 returned slices may be registered');
        keptTraceIds = auditData.traceConsumption.map(tc => tc.traceId);
        const keptSet = new Set(keptTraceIds);
        const dropped = allTraceIds.filter(id => !keptSet.has(id));
        assert.equal(dropped.length, 1);
        omittedTraceId = dropped[0]!;

        // Register an untouched peer branch to verify non-producing branches are never isolated.
        const peerBranch = `${ctx.jobId}:peer`;
        ctx.evidence.registerBranch({ trialId: ctx.trialId, workerId: 'w-peer', branchId: peerBranch, workspace: OFFLINE_WORKSPACE });
        const branchesBefore = countBranches(ctx.ledger, ctx.trialId);

        // The omitted trace is absent from ev_trace_consumption (trimming did not register delivery),
        // yet tainting and withdrawing it still isolate ctx.branchId as its producer (never peerBranch).
        ctx.evidence.taintTrace(ctx.trialId, omittedTraceId, 'omitted slice tainted');
        assert.equal(ctx.evidence.isolationPending(ctx.trialId, ctx.branchId), true);
        assert.equal(ctx.evidence.isolationPending(ctx.trialId, peerBranch), false);
        assert.equal(ctx.evidence.confirmIsolation(ctx.trialId, ctx.branchId, 'operator:test'), 1);

        ctx.evidence.withdrawTrace(ctx.trialId, omittedTraceId, 'omitted slice withdrawn');
        assert.equal(ctx.evidence.isolationPending(ctx.trialId, ctx.branchId), true);
        assert.equal(ctx.evidence.isolationPending(ctx.trialId, peerBranch), false);
        assert.equal(ctx.evidence.confirmIsolation(ctx.trialId, ctx.branchId, 'operator:test'), 1);

        // Control: tainting kept[0] and withdrawing kept[1] each trigger 1 deduped trace isolation with zero model calls.
        ctx.evidence.taintTrace(ctx.trialId, keptTraceIds[0]!, 'kept slice tainted');
        assert.equal(ctx.evidence.isolationPending(ctx.trialId, ctx.branchId), true);
        assert.equal(ctx.evidence.isolationPending(ctx.trialId, peerBranch), false);
        assert.equal(ctx.evidence.confirmIsolation(ctx.trialId, ctx.branchId, 'operator:test'), 1);

        ctx.evidence.withdrawTrace(ctx.trialId, keptTraceIds[1]!, 'kept slice withdrawn');
        assert.equal(ctx.evidence.isolationPending(ctx.trialId, ctx.branchId), true);
        assert.equal(ctx.evidence.isolationPending(ctx.trialId, peerBranch), false);
        assert.equal(ctx.evidence.confirmIsolation(ctx.trialId, ctx.branchId, 'operator:test'), 1);
        assert.equal(ctx.evidence.isolationPending(ctx.trialId, ctx.branchId), false);
        assert.equal(ctx.evidence.isolation(ctx.trialId).length, 4);
        assert.equal(countBranches(ctx.ledger, ctx.trialId), branchesBefore, 'no automatic cleanroom branch');
        assert.equal(reviewer.calls, 0);

        return { text: '模拟任务已结束。' };
      },
    ],
  });

  // Cross-check the Host's full settled ask_memory output against the registered trace consumption.
  const askTool = res.tools.find(tool => tool.call.toolName === 'ask_memory');
  const askOutcome = askTool?.result?.outcome;
  assert.ok(askOutcome && askOutcome.status === 'success' && 'content' in askOutcome && Array.isArray(askOutcome.content));
  const askText = (askOutcome.content as { type: string; text?: string }[])
    .map(part => part.type === 'text' && typeof part.text === 'string' ? part.text : '')
    .join('');
  const askReply = parseAsk(askText);
  assert.equal(askReply.entries.length, 0);
  assert.equal(askReply.slices.length, 2);
  assert.equal(askReply.omitted, 1);
  assert.deepEqual(askReply.slices.map(s => s.traceId).sort(), [...keptTraceIds].sort());
  assert.ok(!askReply.slices.some(s => s.traceId === omittedTraceId));
  assert.equal(res.report.usage.memoryReviews, 0);
  assert.equal(res.report.usage.requests, res.requests.length);

  t.diagnostic(JSON.stringify({
    hostRequests: res.requests.length,
    memoryReviews: res.report.usage.memoryReviews,
    askReplyBytes: Buffer.byteLength(askText),
    returnedSlices: askReply.slices.length,
    omittedSlices: askReply.omitted,
    omittedTraceInConsumption: false,
    omittedTraceProducerIsolated: true,
    totalIsolationRecords: 4,
    keptTracesIsolated: 2,
  }));
});

test('T30 T04 T05 Host run: retention expiry blocks read paths before purge, purgeExpired scrubs revisions, briefs and disk bytes with zero isolation and intact control trace', async t => {
  const EXP_FILE = 'expire-memo-7a2e.txt';
  const EXP_LINE1 = 'SYNTH_EXP_ALPHA_4C9B';
  const EXP_LINE2 = 'SYNTH_EXP_BETA_8D3F';
  const EXP_BODY = `第一条留存记录 ${EXP_LINE1}\n第二条留存记录 ${EXP_LINE2}`;
  const KEEP_FILE = 'keep-ctrl-6e1a.txt';
  const KEEP_LINE = 'SYNTH_EXP_KEEP_2F7C';
  const KEEP_BODY = `对照留存记录 ${KEEP_LINE}`;
  const EXP_CLAIM = '模型判断：待到期合成备忘已核对';
  const KEEP_CLAIM = '模型判断：对照合成记录已核对';
  const RETAIN_UNTIL = 10_000;

  const reviewer = mockReviewer({
    rules: [{ when: () => true, verdict: 'supported', basis: 'synthetic verification rule' }],
  });

  let expArgPtr!: SlicePointer;
  let expResPtr!: SlicePointer;
  let keepResPtr!: SlicePointer;

  const res = await runMemoryHost(t, {
    id: 'host-retention-expiry',
    materials: [
      { name: EXP_FILE, text: EXP_BODY },
      { name: KEEP_FILE, text: KEEP_BODY },
    ],
    reviewer,
    script: () => [
      { tool: 'ctf_material', args: { name: EXP_FILE } },
      { tool: 'ctf_material', args: { name: KEEP_FILE } },
      { tool: 'ask_memory', args: { query: EXP_LINE1 } },
      ({ lastToolOutput }) => {
        expResPtr = pointerFromAsk(lastToolOutput, 'result');
        return { tool: 'ask_memory', args: { query: EXP_FILE } };
      },
      ({ lastToolOutput }) => {
        expArgPtr = pointerFromAsk(lastToolOutput, 'arguments');
        return { tool: 'read_trace', args: { traceId: expResPtr.traceId, version: 1, field: 'result' } };
      },
      () => ({
        tool: 'propose_note',
        args: { kind: 'fact', topic: 'exp-check', assertion: EXP_CLAIM, citations: [expArgPtr, expResPtr], verify: true },
      }),
      { tool: 'ask_memory', args: { query: KEEP_LINE } },
      ({ lastToolOutput }) => {
        keepResPtr = pointerFromAsk(lastToolOutput, 'result');
        return {
          tool: 'propose_note',
          args: { kind: 'fact', topic: 'keep-check', assertion: KEEP_CLAIM, citations: [keepResPtr], verify: true },
        };
      },
      // One extra turn so Host collect submits the delta main brief for the control trace too.
      { tool: 'ask_memory', args: { query: KEEP_LINE } },
      { text: '模拟任务已结束。' },
      { text: JSON.stringify({ goalAchieved: true, isGenuineExternalBlocker: false }) },
    ],
  });

  assert.equal(res.report.usage.memoryReviews, 2);
  assert.equal(res.report.usage.requests, res.requests.length + 2);
  assert.equal(reviewer.calls, 2);
  const auditor = auditorReader(res.ledger, res.trialId);
  const branchesBefore = countBranches(res.ledger, res.trialId);
  assert.equal(branchesBefore, 1);

  // Issue compaction & audit briefs at t=0 so ev_cache is populated before expiry is simulated.
  let clock = res.now;
  let store = open(t, res.ledger, false, () => clock);
  const preAudit = store.audit(auditor);
  const submittedBriefIds = preAudit.events
    .filter(e => e.name === 'brief_submitted')
    .map(e => String((e.details as { briefId: string }).briefId));
  assert.equal(submittedBriefIds.length, 2, 'expected two submitted delta briefs (exp then keep)');
  const [expBriefId, keepBriefId] = submittedBriefIds as [string, string];
  assert.ok(preAudit.traceConsumption.some(tc => tc.traceId === expResPtr.traceId && tc.field === 'result' && tc.source === 'ask'));
  assert.ok(preAudit.traceConsumption.some(tc => tc.traceId === expResPtr.traceId && tc.field === 'arguments' && tc.source === 'ask'));
  assert.ok(preAudit.traceConsumption.some(tc => tc.traceId === expResPtr.traceId && tc.field === 'result' && tc.source === 'read_trace'));
  const compBrief = store.issueBrief(res.reader, 'compaction');
  const auditBrief = store.issueBrief(auditor, 'audit');
  assert.ok(compBrief.text.includes(EXP_LINE1) && auditBrief.text.includes(EXP_LINE1));
  assert.equal(store.cachedBrief(res.reader, 'compaction')?.id, compBrief.id);
  assert.equal(store.cachedBrief(auditor, 'audit')?.id, auditBrief.id);
  store.close();

  const preScan = scanEvTables(res.ledger, EXP_LINE1);
  const preExpiryHits = {
    fields: preScan.hits.filter(h => h.table === 'ev_fields').length,
    entries: preScan.hits.filter(h => h.table === 'ev_entries').length,
    briefs: preScan.hits.filter(h => h.table === 'ev_briefs').length,
    diskBytes: scanDbBytes(res.ledger, EXP_LINE1).hits,
  };
  assert.ok(preExpiryHits.fields >= 1 && preExpiryHits.entries >= 1 && preExpiryHits.briefs >= 1 && preExpiryHits.diskBytes >= 1,
    `expected raw text persisted before expiry, got ${JSON.stringify(preExpiryHits)}`);

  // Runtime has no retention-deadline config entry yet; stamp retain_until directly on v1 to simulate policy.
  const policyDb = new DatabaseSync(res.ledger);
  try {
    const changed = policyDb.prepare('UPDATE ev_traces SET retain_until=? WHERE id=? AND version=1')
      .run(RETAIN_UNTIL, expResPtr.traceId).changes;
    assert.equal(Number(changed), 1);
  } finally {
    policyDb.close();
  }

  // Open writable store before deadline (t = RETAIN_UNTIL - 1): readable, cached, inspectable, purgeExpired is a no-op.
  clock = RETAIN_UNTIL - 1;
  store = open(t, res.ledger, false, () => clock);
  assert.equal(store.readTrace(auditor, 'audit', { traceId: expResPtr.traceId, version: 1, field: 'result' }).status, 'ok');
  assert.equal(store.locate(auditor, 'audit', expResPtr).ok, true);
  assert.equal(store.cachedBrief(auditor, 'audit')?.id, auditBrief.id);
  const preInspect = inspectEvidence(res.ledger, { now: () => clock });
  assert.ok(preInspect[0]?.access === 'audit' &&
    preInspect[0].citations.filter(c => c.traceId === expResPtr.traceId).every(c => c.check === 'ok' && !('expired' in c)));
  assert.equal(store.purgeExpired(res.trialId), 0);

  // Advance clock on the open store to RETAIN_UNTIL; BEFORE calling purgeExpired, every read path must block raw text.
  clock = RETAIN_UNTIL;
  const expEntriesBefore = store.entries(auditor, 'audit');
  const expObsBefore = expEntriesBefore.filter(e => e.author === 'program' && e.citations.some(c => c.traceId === expResPtr.traceId));
  assert.equal(expObsBefore.length, 2);
  for (const obs of expObsBefore) {
    assert.match(obs.assertion, /含原文（已因留存到期清除）$/);
    assert.equal(obs.citations[0]?.quote, '');
  }
  const renderedAuditBefore = store.render(auditor, 'audit');
  const inspectBefore = inspectEvidence(res.ledger, { now: () => clock });
  assert.equal(inspectBefore.length, 1);
  const [cliBefore] = inspectBefore;
  assert.ok(cliBefore && cliBefore.access === 'audit');

  const unpurgedDump = JSON.stringify([
    expEntriesBefore,
    store.entry(auditor, 'audit', expObsBefore[0]!.id),
    store.facts(auditor, 'audit'),
    store.audit(auditor),
    store.revisionsBy(res.trialId, 'program'),
    store.revisionsBy(res.trialId, `worker:${res.workerId}`),
    renderedAuditBefore,
    store.render(res.reader, 'compaction'),
    store.rerender(auditor, auditBrief.id!),
    store.rerender(res.reader, compBrief.id!),
    inspectBefore,
  ]);
  for (const secret of [EXP_FILE, EXP_LINE1, EXP_LINE2]) {
    assert.ok(!unpurgedDump.includes(secret), `unpurged expired read path leaked ${secret}`);
    assert.deepEqual(store.search(auditor, secret, { purpose: 'audit' }), { entries: [], slices: [] });
  }
  const byTopicBefore = store.search(auditor, 'exp-check', { purpose: 'audit' });
  assert.equal(byTopicBefore.entries.length, 1);
  assert.equal(byTopicBefore.entries[0]!.assertion, EXP_CLAIM);
  assert.ok(byTopicBefore.entries[0]!.citations.every(c => c.quote === ''));
  assert.equal(store.cachedBrief(auditor, 'audit'), null);
  assert.equal(store.cachedBrief(res.reader, 'compaction'), null);
  assert.doesNotMatch(renderedAuditBefore.text, /「」/);
  assert.match(renderedAuditBefore.text,
    new RegExp(`引文 ${expResPtr.traceId}@v1 result\\[${expResPtr.start},${expResPtr.end}\\) 复核受限（原文已到期）`));
  assert.match(renderedAuditBefore.text,
    new RegExp(`引文 ${expArgPtr.traceId}@v1 arguments\\[${expArgPtr.start},${expArgPtr.end}\\) 复核受限（原文已到期）`));
  for (const field of ['arguments', 'result'] as const) {
    assert.deepEqual(store.readTrace(auditor, 'audit', { traceId: expResPtr.traceId, version: 1, field }),
      { status: 'restricted', reason: 'retention_expired' });
  }
  assert.deepEqual(store.suggest(auditor, 'audit', { traceId: expResPtr.traceId, version: 1, field: 'result' }, EXP_LINE1), []);
  assert.deepEqual(store.locate(auditor, 'audit', expArgPtr), { ok: false, reason: 'review_restricted' });
  assert.deepEqual(store.locate(auditor, 'audit', expResPtr), { ok: false, reason: 'review_restricted' });
  assert.deepEqual(store.locate(auditor, 'audit', { ...expResPtr, quote: '' }), { ok: false, reason: 'review_restricted' });
  const cliExpBefore = cliBefore.citations.filter(c => c.traceId === expResPtr.traceId);
  assert.equal(cliExpBefore.length, 4);
  assert.ok(cliExpBefore.every(c =>
    c.check === 'review_restricted' && c.quote === '' && !('withdrawn' in c) &&
    'expired' in c && (c.expired as { retainUntil: number }).retainUntil === RETAIN_UNTIL));
  assert.equal(store.readTrace(auditor, 'audit', { traceId: keepResPtr.traceId, version: 1, field: 'result' }).status, 'ok');

  // Execute purgeExpired: scrubs fields/revisions/briefs, contests dependents, notifies, zero isolation without use_until.
  const reviewsBefore = store.reviews(res.trialId).length;
  assert.equal(store.purgeExpired(res.trialId), 1);
  assert.equal(store.reviews(res.trialId).length, reviewsBefore);
  assert.equal(reviewer.calls, reviewsBefore);
  assert.equal(store.isolationPending(res.trialId, res.branchId), false);
  assert.deepEqual(store.isolation(res.trialId), []);
  assert.equal(countBranches(res.ledger, res.trialId), branchesBefore);

  const entriesAfter = store.entries(auditor, 'audit');
  const auditAfter = store.audit(auditor);
  const expClaim = entriesAfter.find(e => e.assertion === EXP_CLAIM)!;
  const expClaimRevs = auditAfter.revisions.filter(r => r.id === expClaim.id);
  assert.deepEqual(expClaimRevs.map(r => [r.rev, r.status]), [[1, 'inferred'], [2, 'verified'], [3, 'contested']]);
  assert.equal(expClaim.relations.reason, 'basis_expired');
  for (const rev of expClaimRevs) {
    assert.equal(rev.assertion, EXP_CLAIM);
    assert.deepEqual(rev.citations, [{ ...expArgPtr, quote: '' }, { ...expResPtr, quote: '' }]);
  }
  const expObsAfter = entriesAfter.filter(e => e.author === 'program' && e.citations.some(c => c.traceId === expResPtr.traceId));
  assert.equal(expObsAfter.length, 2);
  for (const obs of expObsAfter) {
    assert.equal(obs.relations.reason, 'basis_expired');
    const revs = auditAfter.revisions.filter(r => r.id === obs.id);
    assert.deepEqual(revs.map(r => [r.rev, r.status]), [[1, 'observed'], [2, 'contested']]);
    for (const rev of revs) {
      assert.match(rev.assertion, /含原文（已因留存到期清除）$/);
      assert.equal(rev.citations[0]?.quote, '');
    }
  }
  const contestedIds = new Set([expClaim.id, ...expObsAfter.map(e => e.id)]);
  const solverNotices = store.notices(res.reader);
  assert.equal(solverNotices.length, 3);
  assert.deepEqual(new Set(solverNotices.map(n => n.entryId)), contestedIds);
  assert.ok(solverNotices.every(n => n.reason === 'basis_expired' && !n.delivered));

  const purgedEvent = auditAfter.events.find(e => e.name === 'retention_purged');
  assert.deepEqual(purgedEvent, { at: RETAIN_UNTIL, name: 'retention_purged', details: { traces: [`${expResPtr.traceId}@1`] } });
  const scrubEvent = auditAfter.events.find(e => e.name === 'trace_scrubbed' && e.details.traceId === expResPtr.traceId);
  assert.ok(scrubEvent && scrubEvent.at === RETAIN_UNTIL && scrubEvent.details.reason === 'retention_expired');
  assert.deepEqual(scrubEvent.details.versions, [1]);
  const scrubbedEntries = Array.isArray(scrubEvent.details.entries) ? scrubEvent.details.entries.length : 0;
  const scrubbedBriefs = Number(scrubEvent.details.briefs);
  assert.equal(scrubbedEntries, 4);
  assert.equal(scrubbedBriefs, 3);

  const expMeta = store.trace(auditor, 'audit', expResPtr.traceId, 1)!;
  assert.equal(expMeta.retainUntil, RETAIN_UNTIL);
  assert.equal(expMeta.risk.withdrawn, null);
  assert.equal(expMeta.fields.arguments.purged, true);
  assert.equal(expMeta.fields.arguments.sha256, sha256(JSON.stringify({ name: EXP_FILE })));
  assert.equal(expMeta.fields.arguments.bytes, Buffer.byteLength(JSON.stringify({ name: EXP_FILE })));
  assert.equal(expMeta.fields.result.purged, true);
  assert.equal(expMeta.fields.result.sha256, sha256(EXP_BODY));
  assert.equal(expMeta.fields.result.bytes, Buffer.byteLength(EXP_BODY));

  // Control trace and its verified claim/observation remain fully intact.
  const keepClaim = entriesAfter.find(e => e.assertion === KEEP_CLAIM);
  assert.equal(keepClaim?.status, 'verified');
  const keepReadRes = store.readTrace(auditor, 'audit', { traceId: keepResPtr.traceId, version: 1, field: 'result' });
  assert.ok(keepReadRes.status === 'ok' && keepReadRes.text === KEEP_BODY);
  const keepReadArg = store.readTrace(auditor, 'audit', { traceId: keepResPtr.traceId, version: 1, field: 'arguments' });
  assert.ok(keepReadArg.status === 'ok' && keepReadArg.text === JSON.stringify({ name: KEEP_FILE }));
  assert.equal(store.locate(auditor, 'audit', keepResPtr).ok, true);
  assert.match(store.render(auditor, 'audit').text,
    new RegExp(`引文 ${keepResPtr.traceId}@v1 result\\[${keepResPtr.start},${keepResPtr.end}\\) 「${KEEP_LINE}」`));

  // Stored briefs: affected briefs scrubbed to empty while keeping metadata; control brief stays intact.
  const briefDb = new DatabaseSync(res.ledger, { readOnly: true });
  try {
    for (const id of [expBriefId, compBrief.id!, auditBrief.id!]) {
      const row = briefDb.prepare('SELECT data, visibility FROM ev_briefs WHERE id=?').get(id) as { data: string; visibility: string };
      const parsed = JSON.parse(row.data) as { id: string; entries: unknown[]; text: string };
      assert.equal(parsed.id, id);
      assert.equal(parsed.text, '');
      assert.ok(parsed.entries.length >= 1);
      if (id === expBriefId) assert.equal(row.visibility, 'submitted');
    }
    const keepRow = briefDb.prepare('SELECT data FROM ev_briefs WHERE id=?').get(keepBriefId) as { data: string };
    assert.ok((JSON.parse(keepRow.data) as { text: string }).text.includes(KEEP_LINE));
  } finally {
    briefDb.close();
  }

  // Repeat purgeExpired after advancing the clock must be a zero-write no-op.
  clock = RETAIN_UNTIL + 500;
  const observerDb = new DatabaseSync(res.ledger, { readOnly: true });
  try {
    const dvBefore = Number(observerDb.prepare('PRAGMA data_version').get()!.data_version);
    const trialBefore = observerDb.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(res.trialId)!;
    const eventsBefore = store.audit(auditor).events.length;
    assert.equal(store.purgeExpired(res.trialId), 0);
    assert.equal(Number(observerDb.prepare('PRAGMA data_version').get()!.data_version), dvBefore);
    assert.deepEqual(observerDb.prepare('SELECT ledger_rev, last_at FROM ev_trials WHERE id=?').get(res.trialId)!, trialBefore);
    assert.equal(store.audit(auditor).events.length, eventsBefore);
  } finally {
    observerDb.close();
  }
  store.close();

  // After closing writable store, neither ev_* tables nor raw SQLite bytes on disk retain expired raw text.
  const postTableScan: Record<string, { tables: number; hits: number }> = {};
  const postByteScan: Record<string, { files: number; hits: number }> = {};
  for (const secret of [EXP_FILE, EXP_LINE1, EXP_LINE2]) {
    const tableRes = scanEvTables(res.ledger, secret);
    assert.ok(tableRes.tables >= 18);
    assert.deepEqual(tableRes.hits, [], `expired raw text leaked in ev_* tables: ${secret}`);
    postTableScan[secret] = { tables: tableRes.tables, hits: tableRes.hits.length };
    const byteRes = scanDbBytes(res.ledger, secret);
    assert.equal(byteRes.hits, 0, `expired raw text leaked in SQLite file bytes: ${secret}`);
    postByteScan[secret] = byteRes;
  }
  const controlDiskBytes = scanDbBytes(res.ledger, KEEP_LINE).hits;
  assert.ok(controlDiskBytes >= 1, 'control trace raw bytes stay on disk');

  const inspectAfter = inspectEvidence(res.ledger, { now: () => clock });
  assert.equal(inspectAfter.length, 1);
  const [cliAfter] = inspectAfter;
  assert.ok(cliAfter && cliAfter.access === 'audit');
  for (const secret of [EXP_FILE, EXP_LINE1, EXP_LINE2]) {
    assert.ok(!JSON.stringify(inspectAfter).includes(secret));
  }
  const cliExpAfter = cliAfter.citations.filter(c => c.traceId === expResPtr.traceId);
  const cliKeepAfter = cliAfter.citations.filter(c => c.traceId === keepResPtr.traceId);
  assert.equal(cliExpAfter.length, 4);
  assert.ok(cliExpAfter.every(c =>
    c.check === 'review_restricted' && c.quote === '' && !('withdrawn' in c) &&
    'expired' in c && (c.expired as { retainUntil: number }).retainUntil === RETAIN_UNTIL));
  assert.equal(cliKeepAfter.length, 2);
  assert.ok(cliKeepAfter.every(c => c.check === 'ok' && c.quote === KEEP_LINE && !('expired' in c)));

  t.diagnostic(JSON.stringify({
    hostRequests: res.requests.length,
    meteredRequests: res.report.usage.requests,
    memoryReviews: res.report.usage.memoryReviews,
    branches: countBranches(res.ledger, res.trialId),
    scrubbedEntryRevs: scrubbedEntries,
    scrubbedBriefs,
    contestedEntries: contestedIds.size,
    solverNotices: solverNotices.length,
    totalNotices: auditAfter.notices.length,
    isolationRecords: 0,
    preExpiryHits,
    postTableScan,
    postByteScan,
    controlDiskBytes,
  }));
});

test('T05 T30 Host run: retention expiry with ev_trace_usage.use_until isolates producing and receiving branches without auto-cleanroom or extra reviews', async t => {
  const USE_FILE = 'use-limit-8c3a.txt';
  const USE_LINE = 'SYNTH_USE_LIMIT_3F7B';
  const USE_BODY = `使用期限记录 ${USE_LINE}`;
  const PROD_ONLY_FILE = 'prod-only-9d4e.txt';
  const PROD_ONLY_LINE = 'SYNTH_PROD_ONLY_6E2C';
  const PROD_ONLY_BODY = `仅主分支产生 ${PROD_ONLY_LINE}`;
  const CLEAN_FILE = 'clean-ctrl-1b5f.txt';
  const CLEAN_LINE1 = 'SYNTH_USE_CLEAN_8A9D';
  const CLEAN_LINE2 = 'SYNTH_USE_EXTRA_4B1E';
  const CLEAN_BODY = `${CLEAN_LINE1}\n${CLEAN_LINE2}`;
  const USE_CLAIM = '模型判断：含使用期限合成记录已核对';
  const RETAIN_UNTIL = 10_000;
  const USE_UNTIL = 10_000;
  const PROD_USE_UNTIL = 15_000;

  const reviewer = mockReviewer({
    rules: [{ when: () => true, verdict: 'supported', basis: 'synthetic verification rule' }],
  });

  let useResPtr!: SlicePointer;
  let cleanResPtr!: SlicePointer;

  const res = await runMemoryHost(t, {
    id: 'host-expiry-usage-isolation',
    materials: [
      { name: USE_FILE, text: USE_BODY },
      { name: PROD_ONLY_FILE, text: PROD_ONLY_BODY },
      { name: CLEAN_FILE, text: CLEAN_BODY },
    ],
    reviewer,
    script: () => [
      { tool: 'ctf_material', args: { name: USE_FILE } },
      { tool: 'ctf_material', args: { name: PROD_ONLY_FILE } },
      { tool: 'ctf_material', args: { name: CLEAN_FILE } },
      { tool: 'ask_memory', args: { query: USE_LINE } },
      ({ lastToolOutput }) => {
        useResPtr = pointerFromAsk(lastToolOutput, 'result');
        return { tool: 'read_trace', args: { traceId: useResPtr.traceId, version: 1, field: 'result' } };
      },
      () => ({
        tool: 'propose_note',
        args: { kind: 'fact', topic: 'use-check', assertion: USE_CLAIM, citations: [useResPtr], verify: true },
      }),
      { tool: 'ask_memory', args: { query: CLEAN_LINE1 } },
      ({ lastToolOutput }) => {
        cleanResPtr = pointerFromAsk(lastToolOutput, 'result');
        return { tool: 'propose_note', args: { kind: 'hint', topic: 'clean-anchor', assertion: '对照锚点线索', citations: [cleanResPtr] } };
      },
      { text: '模拟任务已结束。' },
      { text: JSON.stringify({ goalAchieved: true, isGenuineExternalBlocker: false }) },
    ],
  });

  assert.equal(res.report.usage.memoryReviews, 1);
  assert.equal(res.report.usage.requests, res.requests.length + 1);
  assert.equal(reviewer.calls, 1);
  const auditor = auditorReader(res.ledger, res.trialId);

  let clock = res.now;
  let store = open(t, res.ledger, false, () => clock);
  const preAudit = store.audit(auditor);
  const submittedMainBriefs = preAudit.events
    .filter(e => e.name === 'brief_submitted')
    .map(e => String((e.details as { briefId: string }).briefId));
  assert.equal(submittedMainBriefs.length, 2, 'expected two submitted main briefs (use then clean)');
  const [useBriefId, cleanBriefId] = submittedMainBriefs as [string, string];

  const allTraceIds = preAudit.events
    .filter(e => e.name === 'trace_recorded')
    .map(e => String((e.details as { traceId: string }).traceId));
  const prodOnlyTraceId = allTraceIds.find(id => {
    const read = store.readTrace(auditor, 'audit', { traceId: id, version: 1, field: 'result' });
    return read.status === 'ok' && read.text === PROD_ONLY_BODY;
  });
  assert.ok(prodOnlyTraceId, 'expected Host-captured trace for producer-only file');
  // Confirm prodOnlyTraceId was never cited, briefed or delivered via any memory tool.
  assert.equal(preAudit.traceConsumption.some(tc => tc.traceId === prodOnlyTraceId), false);
  const preEntries = store.entries(auditor, 'audit');
  assert.equal(preEntries.some(e => e.citations.some(c => c.traceId === prodOnlyTraceId)), false);

  const useObs = preEntries.find(e => e.author === 'program' && e.citations.some(c => c.traceId === useResPtr.traceId))!;
  const useClaim = preEntries.find(e => e.assertion === USE_CLAIM)!;
  const cleanObs = preEntries.find(e => e.author === 'program' && e.citations.some(c => c.traceId === cleanResPtr.traceId))!;
  const cleanExtraCite = store.suggest(res.reader, 'query', { traceId: cleanResPtr.traceId, version: 1, field: 'result' }, CLEAN_LINE2)[0]!;
  const cleanExtraObs = store.observe(res.trialId, cleanExtraCite);

  store.share(res.trialId, cleanObs.id, 'test');
  const sharedUseObs = store.share(res.trialId, useObs.id, 'test');

  // Register a receiving peer branch and an untouched peer branch before expiry.
  const peerRecvBranch = `${res.jobId}:peer`;
  const peerUntouchedBranch = `${res.jobId}:outsider`;
  store.registerBranch({ trialId: res.trialId, workerId: 'w-peer', branchId: peerRecvBranch, workspace: OFFLINE_WORKSPACE });
  store.registerBranch({ trialId: res.trialId, workerId: 'w-outsider', branchId: peerUntouchedBranch, workspace: OFFLINE_WORKSPACE });
  const peerGrantId = store.grantAccess(res.trialId, { readerId: 'peer-recv' });
  const peerRecv: Reader = {
    trialId: res.trialId, id: 'peer-recv', workerId: 'w-peer', branchId: peerRecvBranch, grantId: peerGrantId,
  };
  const peerUntouched: Reader = {
    trialId: res.trialId, id: 'peer-outsider', workerId: 'w-outsider', branchId: peerUntouchedBranch,
  };

  const peerBrief = store.issueBrief(peerRecv, 'peer');
  assert.ok(peerBrief.entries.some(e => e.id === sharedUseObs.id && e.rev === sharedUseObs.rev));
  store.markBrief(res.trialId, peerBrief.id!, 'submitted');
  assert.equal(store.readTrace(peerRecv, 'query', { traceId: useResPtr.traceId, version: 1, field: 'result' }).status, 'ok');
  assert.equal(store.recordTraceRead(peerRecv, { traceId: useResPtr.traceId, version: 1, field: 'result' }), 1);

  const seesClean = (s: EvidenceStore, r: Reader) => [
    s.facts(r, 'peer').some(e => e.id === cleanObs.id),
    s.render(r, 'peer').entries.some(e => e.id === cleanObs.id),
    s.entry(r, 'peer', cleanObs.id) !== null,
  ];
  assert.deepEqual(seesClean(store, peerUntouched), [true, true, true]);
  const branchesBefore = countBranches(res.ledger, res.trialId);
  assert.equal(branchesBefore, 3);
  const reviewsBefore = store.reviews(res.trialId).length;
  assert.equal(reviewsBefore, 1);
  store.close();

  // Runtime has no retention/usage deadline config entry yet; stamp retain_until and ev_trace_usage directly via SQL.
  const policyDb = new DatabaseSync(res.ledger);
  try {
    policyDb.prepare('UPDATE ev_traces SET retain_until=? WHERE id=? AND version=1').run(RETAIN_UNTIL, useResPtr.traceId);
    policyDb.prepare('INSERT INTO ev_trace_usage(trace_id,version,trial_id,use_until) VALUES(?,1,?,?)')
      .run(useResPtr.traceId, res.trialId, USE_UNTIL);
    policyDb.prepare('UPDATE ev_traces SET retain_until=? WHERE id=? AND version=1').run(RETAIN_UNTIL, prodOnlyTraceId);
    policyDb.prepare('INSERT INTO ev_trace_usage(trace_id,version,trial_id,use_until) VALUES(?,1,?,?)')
      .run(prodOnlyTraceId, res.trialId, PROD_USE_UNTIL);
  } finally {
    policyDb.close();
  }

  // Open writable store before deadline (t = RETAIN_UNTIL - 1), then advance clock to RETAIN_UNTIL.
  clock = RETAIN_UNTIL - 1;
  store = open(t, res.ledger, false, () => clock);
  assert.equal(store.purgeExpired(res.trialId), 0);
  clock = RETAIN_UNTIL;

  // Before purgeExpired: raw text of both expired traces is already unreadable across all read paths; isolation not yet triggered.
  const unpurgedDump = JSON.stringify([
    store.entries(auditor, 'audit'),
    store.audit(auditor),
    store.render(auditor, 'audit'),
    inspectEvidence(res.ledger, { now: () => clock }),
  ]);
  for (const secret of [USE_FILE, USE_LINE, PROD_ONLY_FILE, PROD_ONLY_LINE]) {
    assert.ok(!unpurgedDump.includes(secret), `unpurged expired read path leaked ${secret}`);
    assert.deepEqual(store.search(auditor, secret, { purpose: 'audit' }), { entries: [], slices: [] });
  }
  assert.deepEqual(store.readTrace(auditor, 'audit', { traceId: useResPtr.traceId, version: 1, field: 'result' }),
    { status: 'restricted', reason: 'retention_expired' });
  assert.deepEqual(store.readTrace(auditor, 'audit', { traceId: prodOnlyTraceId, version: 1, field: 'result' }),
    { status: 'restricted', reason: 'retention_expired' });
  assert.deepEqual(store.locate(auditor, 'audit', useResPtr), { ok: false, reason: 'review_restricted' });
  assert.deepEqual([
    store.isolationPending(res.trialId, res.branchId),
    store.isolationPending(res.trialId, peerRecvBranch),
    store.isolationPending(res.trialId, peerUntouchedBranch),
  ], [false, false, false]);

  // Phase 1 purgeExpired: scrubs both traces, contests useTrace dependents, isolates main (producer+consumer) and peerRecv, never peerUntouched.
  assert.equal(store.purgeExpired(res.trialId), 2);
  assert.deepEqual([
    store.isolationPending(res.trialId, res.branchId),
    store.isolationPending(res.trialId, peerRecvBranch),
    store.isolationPending(res.trialId, peerUntouchedBranch),
  ], [true, true, false]);
  const phase1Pending = store.isolation(res.trialId).filter(r => r.confirmedAt === null);
  assert.equal(phase1Pending.length, 5);
  assert.ok(phase1Pending.every(r => r.reason === 'usage_expired'));
  assert.equal(phase1Pending.filter(r => r.branchId === res.branchId).length, 3);
  assert.equal(phase1Pending.filter(r => r.branchId === peerRecvBranch).length, 2);
  assert.ok(phase1Pending.some(r => r.branchId === res.branchId && r.entryId === useObs.id));
  assert.ok(phase1Pending.some(r => r.branchId === res.branchId && r.entryId === useClaim.id));
  assert.ok(phase1Pending.some(r => r.branchId === res.branchId && r.entryId === null && r.trace?.traceId === useResPtr.traceId));
  assert.ok(phase1Pending.some(r => r.branchId === peerRecvBranch && r.entryId === sharedUseObs.id && r.rev === sharedUseObs.rev));
  assert.ok(phase1Pending.some(r => r.branchId === peerRecvBranch && r.entryId === null && r.trace?.traceId === useResPtr.traceId));
  assert.ok(!phase1Pending.some(r => r.trace?.traceId === prodOnlyTraceId), 'prodOnly use_until has not arrived yet');

  // While main awaits isolation, untouched peer cannot see main's clean shared fact and main cannot share new facts.
  assert.deepEqual(seesClean(store, peerUntouched), [false, false, false]);
  assert.ok(!store.search(peerUntouched, CLEAN_LINE1).entries.some(e => e.id === cleanObs.id));
  assert.throws(() => store.share(res.trialId, cleanExtraObs.id, 'test'), /isolation/);
  assert.equal(countBranches(res.ledger, res.trialId), branchesBefore, 'no automatic cleanroom branch');
  assert.equal(store.reviews(res.trialId).length, reviewsBefore);
  assert.equal(reviewer.calls, reviewsBefore);

  // Notices created for both main and receiving peer, none for untouched peer.
  const mainNotices = store.notices(res.reader);
  const peerRecvNotices = store.notices(peerRecv);
  const peerUntouchedNotices = store.notices(peerUntouched);
  assert.equal(mainNotices.length, 2);
  assert.equal(peerRecvNotices.length, 1);
  assert.equal(peerUntouchedNotices.length, 0);
  assert.ok([...mainNotices, ...peerRecvNotices].every(n => n.reason === 'basis_expired' && !n.delivered));

  const scrubEvent = store.audit(auditor).events.find(e => e.name === 'trace_scrubbed' && e.details.traceId === useResPtr.traceId)!;
  assert.ok(scrubEvent && scrubEvent.details.reason === 'retention_expired');
  const scrubbedEntries = Array.isArray(scrubEvent.details.entries) ? scrubEvent.details.entries.length : 0;
  const scrubbedBriefs = Number(scrubEvent.details.briefs);
  assert.equal(scrubbedEntries, 4);
  assert.equal(scrubbedBriefs, 2);

  // Confirm isolation on both main and peerRecv; visibility recovers for untouched peer.
  assert.equal(store.confirmIsolation(res.trialId, res.branchId, 'operator:test'), 3);
  assert.equal(store.confirmIsolation(res.trialId, peerRecvBranch, 'operator:test'), 2);
  assert.deepEqual([
    store.isolationPending(res.trialId, res.branchId),
    store.isolationPending(res.trialId, peerRecvBranch),
    store.isolationPending(res.trialId, peerUntouchedBranch),
  ], [false, false, false]);
  assert.deepEqual(seesClean(store, peerUntouched), [true, true, true]);

  // Repeat purgeExpired between retain_until and prodOnly's use_until: zero writes and no re-opened isolation.
  clock = RETAIN_UNTIL + 2_000;
  const midObserver = new DatabaseSync(res.ledger, { readOnly: true });
  try {
    const dvBefore = Number(midObserver.prepare('PRAGMA data_version').get()!.data_version);
    assert.equal(store.purgeExpired(res.trialId), 0);
    assert.equal(Number(midObserver.prepare('PRAGMA data_version').get()!.data_version), dvBefore);
  } finally {
    midObserver.close();
  }

  // Phase 2 (t = 15_000): prodOnlyTraceId's use_until arrives -> isolates ONLY main as pure producer, never peers.
  clock = PROD_USE_UNTIL;
  const eventsBeforePhase2 = store.audit(auditor).events.length;
  assert.equal(store.purgeExpired(res.trialId), 1);
  assert.deepEqual([
    store.isolationPending(res.trialId, res.branchId),
    store.isolationPending(res.trialId, peerRecvBranch),
    store.isolationPending(res.trialId, peerUntouchedBranch),
  ], [true, false, false]);
  const phase2Pending = store.isolation(res.trialId).filter(r => r.confirmedAt === null);
  assert.deepEqual(
    phase2Pending.map(r => [r.branchId, r.entryId, r.trace?.traceId, r.trace?.field, r.reason]),
    [[res.branchId, null, prodOnlyTraceId, 'result', 'usage_expired']],
  );
  const phase2Events = store.audit(auditor).events.slice(eventsBeforePhase2);
  assert.ok(phase2Events.length === 1 && phase2Events[0]!.name === 'isolation_required');
  assert.deepEqual(seesClean(store, peerUntouched), [false, false, false]);
  assert.throws(() => store.share(res.trialId, cleanExtraObs.id, 'test'), /isolation/);

  assert.equal(store.confirmIsolation(res.trialId, res.branchId, 'operator:test'), 1);
  assert.equal(store.isolationPending(res.trialId, res.branchId), false);
  assert.deepEqual(seesClean(store, peerUntouched), [true, true, true]);
  assert.equal(store.share(res.trialId, cleanExtraObs.id, 'test').scope, 'shared_ground_truth');
  assert.equal(countBranches(res.ledger, res.trialId), branchesBefore);
  assert.equal(store.reviews(res.trialId).length, reviewsBefore);
  assert.equal(reviewer.calls, reviewsBefore);

  // Final repeat purgeExpired after all deadlines confirmed: zero writes.
  clock = PROD_USE_UNTIL + 1_000;
  const endObserver = new DatabaseSync(res.ledger, { readOnly: true });
  try {
    const dvBefore = Number(endObserver.prepare('PRAGMA data_version').get()!.data_version);
    assert.equal(store.purgeExpired(res.trialId), 0);
    assert.equal(Number(endObserver.prepare('PRAGMA data_version').get()!.data_version), dvBefore);
  } finally {
    endObserver.close();
  }
  const totalIsolationRecords = store.isolation(res.trialId).length;
  assert.equal(totalIsolationRecords, 6);
  store.close();

  // Verify scrubbed briefs vs untouched clean brief, plus zero residual raw text in ev_* tables and SQLite bytes.
  const briefDb = new DatabaseSync(res.ledger, { readOnly: true });
  try {
    for (const id of [useBriefId, peerBrief.id!]) {
      const row = briefDb.prepare('SELECT data FROM ev_briefs WHERE id=?').get(id) as { data: string };
      assert.equal((JSON.parse(row.data) as { text: string }).text, '');
    }
    const cleanRow = briefDb.prepare('SELECT data FROM ev_briefs WHERE id=?').get(cleanBriefId) as { data: string };
    assert.ok((JSON.parse(cleanRow.data) as { text: string }).text.includes(CLEAN_LINE1));
  } finally {
    briefDb.close();
  }

  const postByteScan: Record<string, { files: number; hits: number }> = {};
  for (const secret of [USE_FILE, USE_LINE, PROD_ONLY_FILE, PROD_ONLY_LINE]) {
    assert.deepEqual(scanEvTables(res.ledger, secret).hits, [], `expired raw text leaked in ev_* tables: ${secret}`);
    const byteRes = scanDbBytes(res.ledger, secret);
    assert.equal(byteRes.hits, 0, `expired raw text leaked in SQLite file bytes: ${secret}`);
    postByteScan[secret] = byteRes;
  }
  const controlDiskBytes = scanDbBytes(res.ledger, CLEAN_LINE1).hits;
  assert.ok(controlDiskBytes >= 1, 'clean control trace remains on disk');

  t.diagnostic(JSON.stringify({
    hostRequests: res.requests.length,
    meteredRequests: res.report.usage.requests,
    memoryReviews: res.report.usage.memoryReviews,
    branches: countBranches(res.ledger, res.trialId),
    scrubbedEntryRevs: scrubbedEntries,
    scrubbedBriefs,
    contestedEntries: 2,
    notices: { main: mainNotices.length, peerRecv: peerRecvNotices.length, peerUntouched: peerUntouchedNotices.length },
    isolationRecords: { phase1Main: 3, phase1PeerRecv: 2, phase2ProducerOnly: 1, total: totalIsolationRecords },
    postByteScan,
    controlDiskBytes,
  }));
});
