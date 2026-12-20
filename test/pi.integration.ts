import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { tmpdir } from 'node:os';
import { DatabaseSync } from 'node:sqlite';
import { Evaluation } from '../src/evaluation.js';
import { Batch } from '../src/batch/index.js';
import { runBatch } from '../src/offline/batch.js';
import { evidencePath, runNote, type NoteOptions, type Scenario } from '../src/offline/run.js';
import { answer, fixture, lastTool, note, tool } from '../src/offline/fixtures.js';
import { inspectEvidence } from '../src/offline/inspect.js';
import { Ledger } from '../src/runtime/ledger.js';
import { digest } from '../src/runtime/policy.js';
import { buildTools } from '../src/runtime/tools.js';
import { resolveOptions } from '../src/preview.js';
import { fauxAssistantMessage, fauxThinking, fauxToolCall, toToolDeclaration, validateToolCall } from '@earendil-works/pi-ai';
import { parseProposal } from '../src/evidence/ledger.js';

function database(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'pi-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, 'evaluation.sqlite');
}
async function demo(file: string, scenario: Scenario, options: NoteOptions = {}) {
  const result = await runNote(file, scenario, options);
  assert.equal(result.blind, false);
  assert.equal(result.cleanup, 'released');
  assert.equal(result.realPasses, 0);
  assert.ok(result.execution !== 'unknown');
  return { ...result, execution: result.execution };
}

test('T01 T02 T08 T13 T18 T20 T26 T33 Pi fixture results and read-only reconstruction', async t => {
  const file = database(t);
  for (const scenario of ['accepted', 'no-candidate', 'timeout', 'cancel', 'solve-deadline',
    'rejected', 'retry-candidate'] as const) {
    const report = await demo(file, scenario);
    const expected = { accepted: 'solved', 'no-candidate': 'unsolved', timeout: 'judge_error',
      cancel: 'cancelled', 'solve-deadline': 'unsolved', rejected: 'unsolved', 'retry-candidate': 'solved' };
    assert.equal(report.outcome, expected[scenario], scenario);
    assert.equal(report.usage.completionReviews, 0);
    assert.equal(report.usage.memoryReviews, 0);
    assert.equal(report.simulatedPasses, +(report.outcome === 'solved'));
    assert.equal(report.usage.requests, ['timeout', 'rejected', 'retry-candidate'].includes(scenario) ? 2 : 1);
    assert.equal(report.usage.requests, report.execution.rounds);
    assert.doesNotMatch(JSON.stringify(report), /B 室|A 室|privateKey|signature|candidateDigest/);
    const db = new Evaluation(file, { readOnly: true });
    try { assert.deepEqual(db.report(report.trialId), report); } finally { db.close(); }
  }
  const db = new DatabaseSync(file, { readOnly: true });
  try {
    assert.equal(db.prepare('SELECT count(*) n FROM outcomes').get()!.n, 7);
    assert.equal(db.prepare("SELECT count(*) n FROM events WHERE name='terminal'").get()!.n, 7);
    assert.equal(db.prepare("SELECT count(*) n FROM rt_resources WHERE json_extract(data,'$.state')<>'released'").get()!.n, 0);
  } finally { db.close(); }
});

test('T03 T33 Solver tools keep candidate submission separate from ledger references', () => {
  const proposal = { kind: 'candidate_flag', topic: 'candidate', assertion: 'synthetic' };
  assert.throws(() => parseProposal(proposal), /submission reference/);
  const submission = { id: 'receipt', digest: digest('synthetic') };
  assert.deepEqual(parseProposal({ kind: proposal.kind, topic: proposal.topic, submission }).submission, submission);
  for (const commands of [false, true]) {
    const tools = buildTools(resolveOptions({}), async () => assert.fail(), commands).map(toToolDeclaration);
    const validate = (name: string, args: Record<string, string>) => validateToolCall(tools, fauxToolCall(name, args));
    const note = { kind: 'note', topic: 'schedule', assertion: 'check again' };
    assert.deepEqual(validate('propose_note', note), note);
    assert.deepEqual(validate('ctf_submit', { candidate: 'synthetic' }), { candidate: 'synthetic' });
    assert.throws(() => validate('propose_note', proposal));
    assert.doesNotMatch(JSON.stringify(tools.find(t => t.name === 'propose_note')!.parameters), /candidate_flag/);
  }
});

test('T02 T12 T19 T21 T38 disabled options leave identical prompt, schema and requests', async t => {
  const schemas = (config: unknown) => JSON.stringify(buildTools(resolveOptions(config), async () => assert.fail()));
  assert.equal(schemas({}), schemas({ memoryAgent: true, intentView: true, organize: false, semantic: false }));
  assert.equal(schemas({}), schemas({ memoryAgent: false }));
  assert.match(schemas({}), /intent/);
  assert.doesNotMatch(schemas({}), /semantic|reference_lookup/);
  assert.equal(schemas({ intentView: false }), schemas({ memoryAgent: false, intentView: false, organize: false, semantic: false }));
  assert.doesNotMatch(schemas({ intentView: false }), /semantic|intent|reference_lookup/);
  assert.match(schemas({ semantic: true }), /semantic/);
  assert.match(schemas({ intentView: true }), /intent/);
  assert.doesNotMatch(schemas({ memoryAgent: false, semantic: true }), /semantic/);
  const file = database(t);
  for (const task of [note, { ...note, id: 'changed', prompt: '  自由文本  ' }]) {
    const report = await demo(file, 'accepted', { task });
    assert.equal(report.execution.rounds, 1);
    assert.equal(report.usage.requests, 1);
    assert.equal(report.execution.limits.job.micros, 3500000);
  }
});

test('T03 T17 T23 T30 inline archive and exact byte range, no fabricated tool trace', async t => {
  const file = database(t);
  const report = await demo(file, 'inline');
  assert.equal(report.outcome, 'solved');
  const [audit] = inspectEvidence(evidencePath(file));
  assert.ok(audit?.access === 'audit');
  assert.equal(audit.traces, 0);
  assert.equal(audit.entries.observed, 1);
  assert.ok(audit.citations.some(c => c.quote === '确认改用 B 室' && c.start === 13 && c.end === 31 && c.check === 'ok'));
  assert.equal(report.usage.memoryReviews, 0);
});

test('T03 T17 T23 T30 Pi invokes isolated material read and only on-demand independent review', async t => {
  for (const enabled of [true, false]) {
    const file = database(t);
    const fake = fixture('evidence');
    let reviewed = 0;
    const report = await demo(file, 'evidence', { config: { memoryAgent: enabled }, supplier: packet => {
      if (packet.request.purpose === 'review') {
        reviewed++;
        assert.deepEqual(packet.context.messages.map(m => m.role), ['user']);
        assert.doesNotMatch(JSON.stringify(packet.context), /ctf_submit|toolsAdded/);
      }
      return fake(packet);
    } });
    assert.equal(report.outcome, 'solved');
    assert.equal(report.usage.memoryReviews, +enabled);
    assert.equal(reviewed, +enabled);
    const [audit] = inspectEvidence(evidencePath(file));
    assert.ok(audit?.access === 'audit');
    assert.equal(audit.traces, 1);
    assert.equal(audit.entries.verified ?? 0, +enabled);
    assert.ok(audit.citations.length && audit.citations.every(c => c.check === 'ok'));
  }
});

test('T18 T22 T24 clean-room switch preserves worker, budget, deadlines and one capacity', async t => {
  const file = database(t);
  const contexts: string[] = [];
  const report = await demo(file, 'clean-room', { supplier: ({ context }) => {
    contexts.push(JSON.stringify(context));
    if (contexts.length === 1) return { reply: fauxAssistantMessage([
      fauxThinking('private reasoning fixture'), fauxToolCall('request_clean_room', {}),
    ], { stopReason: 'toolUse' }) };
    if (contexts.length === 2) return tool('request_clean_room', {});
    return tool('ctf_submit', { candidate: 'B 室' });
  } });
  assert.equal(report.outcome, 'solved');
  assert.equal(report.execution.epoch, 2);
  assert.equal(report.execution.cleanRooms, 1);
  assert.equal(report.execution.rounds, 3);
  assert.doesNotMatch(contexts[1]!, /private reasoning fixture|已登记申请/);
  assert.ok(!readFileSync(file).includes('private reasoning fixture'));
  const raw=readFileSync(join(dirname(file),report.trialId+'.trace.jsonl'),'utf8');
  assert.doesNotMatch(raw,/private reasoning fixture/);
  const events=raw.trimEnd().split('\n').map(line=>JSON.parse(line));
  const requests=events.filter(e=>e.type==='request');
  assert.deepEqual(requests.map(e=>e.body),contexts.map(s=>JSON.parse(s)));
  assert.equal(new Set(requests.map(e=>e.branchId)).size,2);
  assert.equal(events.filter(e=>e.type==='clean_room' && e.accepted).length,1);
  const book = new Ledger(file, Date.now, true);
  try {
    const rows = book.attempts(report.jobId!);
    assert.equal(new Set(rows.map(r => r.branch)).size, 2);
    assert.equal(new Set(rows.map(r => r.until)).size, 1);
    assert.equal(book.resources(report.jobId!).length, 2);
    assert.equal(book.events(report.jobId!).filter(e => e.name === 'clean_room').length, 1);
  } finally { book.close(); }
});

test('T18 T42 completion advisory cannot award or restart, optional denial does not close a healthy run', async t => {
  for (const completionReview of [false, true]) {
    const report = await demo(database(t), 'no-candidate', {
      config: { completionReview }, supplier: ({ request }) => answer(request.purpose === 'main' ? '完成' : '"continue"'),
    });
    assert.equal(report.outcome, 'unsolved');
    assert.equal(report.execution.rounds, 1);
    assert.equal(report.usage.completionReviews, +completionReview);
  }
  const denied = await demo(database(t), 'no-candidate', { config: { completionReview: true }, denied: ['completion'] });
  assert.equal(denied.outcome, 'unsolved');
  assert.equal(denied.usage.requests, 1);
});

test('T13 T29 no extra tools or hidden protocol data, duplicate candidate accepted once', async t => {
  let count = 0;
  const receipt = await demo(database(t), 'rejected', { supplier: ({ context }) => {
    count++;
    if (count === 1) return tool('other', { extra: 'invalid' });
    if (count > 2) assert.doesNotMatch(JSON.stringify(context), /candidate-sample|digest|signature/);
    if (count <= 3) return tool('ctf_submit', { candidate: 'candidate-sample' });
    assert.doesNotMatch(lastTool(context), /digest|candidate-sample/);
    return answer('end');
  } });
  assert.equal(receipt.outcome, 'unsolved');
  assert.equal(receipt.receipts.length, 1);
  assert.equal(receipt.submissions.length, 1);
});

test('T01 T09 T16 T31 batch execution and read-only reproduction share Pi and the independent judge', async t => {
  for (const shared of [false, true]) {
    const file = database(t);
    const { report, planId } = await runBatch(file, shared);
    assert.equal(report.blind, false);
    assert.equal(report.progress.finished, 8);
    assert.deepEqual(report.variants.map(v => [v.version, v.settings]), [
      ['baseline', { intentView: false }], ['intent', { intentView: true }],
    ]);
    for (const v of report.variants) {
      assert.ok(typeof v.contract !== 'string');
      assert.equal(v.contract.config.intentView, v.settings.intentView);
      assert.equal(v.contract.config.memoryAgent, true);
      assert.deepEqual(v.contract.purposes, ['main', 'review']);
      assert.equal(v.scores.solved, 2);
      assert.equal(v.scores.successes, 4);
      assert.equal(v.scores.realPasses, 0);
      assert.equal(v.scores.stability[0]!.allPassed, 2);
    }
    const before = digest(readFileSync(file));
    const copy = new Batch(file, { readOnly: true });
    try { assert.deepEqual(copy.report(planId), report); } finally { copy.close(); }
    assert.equal(digest(readFileSync(file)), before);
  }
});

test('T42 first turn, full tool output and window exhaustion without a removable prefix', async t => {
  const payload = 'X'.repeat(12000);
  const revision = 'v1', sources = [{ source: '合成资料', id: 'a', version: '1', text: payload }];
  const hash = digest([revision, sources]);
  const references = { snapshot: { revision, sources, hash }, approvedHash: hash };
  for (const size of [14500,48000]) {
    const received:string[]=[];
    const report=await demo(database(t),'no-candidate',{
      config:{references:true,allowCompaction:true,contextWindow:size,maxOutputTokens:1024},references,
      supplier({request,context}) {
        received.push(request.purpose);
        if(received.length===1)return tool('reference_lookup',{query:'X'});
        assert.ok(lastTool(context).includes(payload));
        return answer('done');
      }
    });
    assert.deepEqual(received,size===14500?['main']:['main','main']);
    assert.equal(report.reason,size===14500?'window_exhausted':'completed');
  }
  const invalid = await runNote(database(t), 'accepted', { config: { references: true },
    references: { ...references, approvedHash: digest('other') } });
  assert.ok(!invalid.blind && invalid.usage.requests === 0 && invalid.outcome === 'environment_error');
  const small = await demo(database(t), 'accepted', { config: { contextWindow: 10, maxOutputTokens: 1, allowCompaction: true } });
  assert.equal(small.reason, 'window_initial');
  assert.equal(small.usage.requests, 0);
});

test('T16 T42 missing initial budget never creates a valid failure but later exhaustion does', async t => {
  const { previewOffline } = await import('../src/preview.js');
  const plan = await previewOffline();
  assert.ok(plan.offline.installed);
  const { micros, tokens } = plan.offline.firstReservation;
  for (const config of [{ maxCostUsd: (micros - 1) / 1e6 }, { maxTokens: tokens - 1 }]) {
    const report = await demo(database(t), 'accepted', { config });
    assert.equal(report.reason, 'budget_unavailable');
    assert.equal(report.outcome, 'environment_error');
    assert.equal(report.valid, false);
    assert.equal(report.usage.requests, 0);
    assert.equal(report.execution.rounds, 0);
  }
  const report = await demo(database(t), 'retry-candidate', { config: { maxTokens: tokens } });
  assert.equal(report.reason, 'budget_exhausted');
  assert.equal(report.valid, true);
  assert.equal(report.usage.requests, 1);
  assert.equal(report.execution.rounds, 1);
  const { isolatedRequest } = await import('../src/runtime/auxiliary.js');
  const contended = await demo(database(t), 'accepted', {
    config: { maxTokens: tokens },
    onReady: async ({ calls }) => {
      await isolatedRequest(calls, 'review', 'first', { basis: 'synthetic' }, [digest(note.prompt)]);
    },
    supplier: () => ({ ...answer('"ok"'), usage: { input: 10, output: 10, cacheRead: 0, cacheWrite: 0 } }),
  });
  assert.equal(contended.usage.memoryReviews, 1);
  assert.equal(contended.execution.rounds, 0);
  assert.equal(contended.reason, 'budget_exhausted');
  assert.equal(contended.valid, true);
});

test('T32 T43 live approvals cannot authorize different questions or feed the solver', async t => {
  const { Controls, liveDispatcher } = await import('../src/batch/index.js');
  for (const granted of [true, false]) {
    const file = database(t);
    const questions = [{ operator: 'user', action: 'ask', question: '现在进度？' }];
    const packets: string[] = [];
    const report = await demo(file, 'accepted', {
      config: { questions: true }, questions: granted ? questions : [],
      supplier: ({ request, context }) => {
        packets.push(request.purpose);
        if (request.purpose === 'question') return answer(JSON.stringify('operator-private'));
        assert.doesNotMatch(JSON.stringify(context), /operator-private|现在进度/);
        return tool('ctf_submit', { candidate: 'B 室' });
      },
      onReady: async ready => {
        const { book, binding: { job: target } } = ready.calls;
        const version = book.state(target).plan.identity;
        const op = Symbol(), admin = Symbol();
        const controls = new Controls(file, { actors: new Map([
          [op, { id: 'user', role: 'operator', targets: [target] }],
          [admin, { id: 'admin', role: 'approver', targets: [target] }],
        ]), dispatcher: liveDispatcher(ready) });
        const command = { id: 'ask', target, version, operation: 'question' as const,
          parameter: questions[0]!.question, maxMicros: 3500000 };
        try {
          controls.approve(admin, { id: 'ok', requester: 'user', commandId: command.id, target, version,
            operation: 'question', parameterHash: digest(command.parameter), maxMicros: command.maxMicros, expires: Date.now()+60000 });
          const result = await controls.execute(op, command);
          assert.equal(result.decision, granted ? 'done' : 'denied');
          assert.equal(result.answer, granted ? 'operator-private' : undefined);
          assert.equal((await controls.execute(op, command)).replayed, true);
          assert.equal((await controls.execute(op, { ...command, id: 'other' })).decision, 'denied');
        } finally { controls.close(); }
      },
    });
    assert.equal(report.outcome, 'solved');
    assert.equal(report.usage.requests, granted ? 2 : 1);
    assert.deepEqual(packets, granted ? ['question', 'main'] : ['main']);
    assert.equal(report.execution.rounds, 1);
  }
});

test('T06 T13 workspace drift blocks the very first request and releases only owned resources', async t => {
  const { chmodSync } = await import('node:fs');
  const file = database(t);
  const report = await demo(file, 'accepted', {
    onReady: ({ workspace }) => chmodSync(join(workspace.root, '0'), 0o600),
  });
  assert.equal(report.outcome, 'safety_stop');
  assert.equal(report.usage.requests, 0);
  const ledger = new Ledger(file, Date.now, true);
  try {
    const names = ledger.events(report.jobId!).map(e => e.name);
    assert.ok(names.indexOf('resource') < names.indexOf('prepared'));
  } finally { ledger.close(); }
});

test('T03 T46 Pi forwards the precise missing material result and only archives a failed read', async t => {
  const file = database(t);
  let count = 0, actual = '';
  const report = await demo(file, 'no-candidate', {
    supplier: ({ context }) => {
      if (!count++) return tool('ctf_material', { name: 'absent.txt' });
      actual = lastTool(context);
      return answer('end');
    },
  });
  assert.equal(report.outcome, 'unsolved');
  assert.equal(actual, '文件不存在');
  const [audit] = inspectEvidence(evidencePath(file));
  assert.ok(audit?.access === 'audit' && audit.traces === 1);
  assert.ok(audit.citations.some(c => c.check === 'ok' && c.quote === actual));
});

test('P1 T01 T21 T49 the CLI preview and the first Pi dispatch resolve the same tools, bounds and policy', async t => {
  const { previewOffline } = await import('../src/preview.js');
  for (const config of [{}, { intentView: false }, { intentView: false, memoryAgent: false },
    { maxOutputTokens: 512, maxSubmissions: 0 }, { maxOutputTokens: 512, maxSubmissions: 1 },
    { maxRounds: 1, maxOutputTokens: 256, contextWindow: 999999, intentView: true },
    { cleanRoomRetries: 0, semantic: true, organize: true }, { maxOutputTokens: 999999, memoryAgent: false }]) {
    const plan = await previewOffline(config);
    assert.equal(plan.offline.installed, true);
    const p = plan.offline;
    assert.equal(p.features.intentView, config.intentView ?? true);
    assert.equal(p.features.memoryAgent, config.memoryAgent ?? true);
    assert.equal(p.simulated, true);
    assert.deepEqual(p.blockers, []);
    assert.ok(p.requests.every(r => !r.authorized));
    const received: object[] = [];
    const report = await demo(database(t), 'no-candidate', { config, supplier: ({ request }) => {
      received.push(request.upper);
      return answer('done');
    } });
    assert.deepEqual(report.identity, p.identity);
    assert.deepEqual(report.tools, plan.plannedPermissions.tools);
    assert.deepEqual(report.execution.policyHash, p.policyHash);
    assert.deepEqual(report.execution.features, p.features);
    assert.deepEqual(report.execution.purposes, p.requests.map(r => r.purpose));
    assert.deepEqual(received, [p.firstReservation]);
    assert.equal(report.execution.limits.contextWindow, p.effective.contextWindow);
    assert.equal(report.execution.limits.maxOutputTokens, p.effective.maxOutputTokens);
  }
});

test('§9 snapshot and source identities are auditable without retaining external text in the ledger', async t => {
  const file = database(t);
  const revision = 'index-2', sources = [{ source: 'notes', id: 'section', version: '6', text: 'a distinctive phrase' }];
  const hash = digest([revision, sources]);
  let count = 0;
  const report = await demo(file, 'no-candidate', { config: { references: true },
    references: { snapshot: { revision, sources, hash }, approvedHash: hash },
    supplier: () => count++ ? answer('stop') : tool('reference_lookup', { query: 'distinctive' }) });
  assert.equal(count, 2);
  const ledger = new Ledger(file, Date.now, true);
  try {
    const events = ledger.events(report.jobId!).filter(e => e.name === 'reference_lookup');
    assert.equal(events.length, 1);
    const { action, ...details } = events[0]!.details as { action: string };
    assert.ok(ledger.effects(report.jobId!).some(e => e.id === action && e.state === 'done'));
    assert.deepEqual(details, { hash, revision, results: [{ id: 'section', version: '6',
      source: digest('notes'), digest: digest(sources[0]) }] });
    assert.doesNotMatch(JSON.stringify(ledger.events(report.jobId!)), /distinctive/);
  } finally { ledger.close(); }
});

test('offline Pi reports independent submitted slots and retains pending charges',async t=>{
  for (const maxSubmissions of [0,1,2]) {
    const file=database(t);
    const r=await demo(file,'retry-candidate',{config:{maxSubmissions}});
    assert.equal(r.outcome,maxSubmissions===2?'solved':'unsolved');
    assert.deepEqual(r.submissionBudget,{limit:maxSubmissions,remaining:0,pending:0});
    assert.equal(r.submissions.length,maxSubmissions);
    assert.equal(r.blocked.filter(b=>b==='submission_limit').length,2-maxSubmissions);
    assert.equal(r.usage.memoryReviews,0);
    const reader=new Evaluation(file,{readOnly:true});
    try {assert.deepEqual(reader.report(r.trialId),r);}finally{reader.close();}
  }
  const r=await demo(database(t),'timeout',{config:{maxSubmissions:1}});
  assert.equal(r.outcome,'judge_error');
  assert.deepEqual(r.submissionBudget,{limit:1,remaining:0,pending:1});
});

test('local JSONL spans evidence expiry, keeps recall and review, is removed upon withdrawal',async t=>{
  const file=database(t);
  const report=await demo(file,'evidence');
  const path=join(dirname(file),report.trialId+'.trace.jsonl');
  const raw=readFileSync(path,'utf8');
  const rows=raw.trimEnd().split('\n').map(line=>JSON.parse(line));
  assert.equal(rows.at(-1).outcome,'solved');
  assert.ok(rows.some(e=>e.type==='request' && e.purpose==='review'));
  assert.ok(rows.some(e=>e.type==='tool_result' && e.tool==='ask_memory' && e.result.includes('确认改用')));
  const trace=rows.find(e=>e.type==='memory' && e.event==='trace_recorded');
  const {EvidenceStore}=await import('../src/evidence/store.js');
  const db=new EvidenceStore(evidencePath(file),{now:()=>Date.now()+86400000});
  try {
    db.purgeExpired(report.trialId);
    assert.equal(readFileSync(path,'utf8'),raw);
    db.withdrawTrace(report.trialId,trace.details.traceId,'fixture');
    assert.ok(!existsSync(path));
  } finally { db.close(); }
});

test('local JSONL records cancellation without inventing a delivered reply',async t=>{
  const file=database(t);
  const report=await demo(file,'cancel');
  const rows=readFileSync(join(dirname(file),report.trialId+'.trace.jsonl'),'utf8')
    .trimEnd().split('\n').map(line=>JSON.parse(line));
  assert.ok(rows.some(e=>e.type==='request_failed'));
  assert.ok(!rows.some(e=>e.type==='delivered'));
  assert.equal(rows.at(-1).outcome,'cancelled');
});
