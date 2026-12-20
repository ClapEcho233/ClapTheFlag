import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { setImmediate as nextTick } from 'node:timers/promises';
import { fauxAssistantMessage, fauxToolCall } from '@earendil-works/pi-ai';
import { SolverMemory } from '../src/evidence/session.js';
import { EvidenceStore } from '../src/evidence/store.js';
import { answer, lastTool, tool } from '../src/offline/fixtures.js';
import { resolveOptions } from '../src/preview.js';
import { completionCheck, isolatedRequest } from '../src/runtime/auxiliary.js';
import { Calls, type Probe, type Supplier } from '../src/runtime/calls.js';
import { Ledger } from '../src/runtime/ledger.js';
import { executeBranch, type MemoryPort } from '../src/runtime/loop.js';
import { digest, type Category, type Purpose } from '../src/runtime/policy.js';
import { resumeWorker } from '../src/runtime/recovery.js';
import { References } from '../src/runtime/reference.js';
import { inspectWorkspace, prepareWorkspace, releaseWorkspace } from '../src/runtime/workspace.js';
import { scope, usage } from './runtime-lab.js';

const task = { source: 'synthetic' as const, id: 'library', prompt: '核对资料', materials: [{ name: 'paper', text: '文字' }] };
const unit = '资料_';
const repeated = unit.repeat(800);
const sources = [{ id: 's', source: 'demo', text: repeated, version: 'v1' }];
const hash = digest(['r', sources]);
const references = new References({ revision: 'r', sources, hash }, hash);
const lookup = () => tool('reference_lookup', { query: '资料' });
type Delivery = Parameters<Supplier>[0];

// The real Pi loop uses only in-process tools here. Keep the evidence port
// empty so that an unrelated brief cannot affect the window boundary.
function branch(t: TestContext, options: {
  window?: number; compression?: boolean; deny?: [Purpose, Category];
  memory?: Partial<MemoryPort>; probe?: Probe; semantic?: boolean;
  respond: (packet: Delivery, index: number) => ReturnType<typeof answer>;
}) {
  const dir = mkdtempSync(join(tmpdir(), 'ctf-followup-'));
  const db = join(dir, 'ledger.sqlite');
  const book = new Ledger(db, () => 100);
  const plan = scope();
  plan.taskHash = digest(task);
  plan.limits.contextWindow = options.window ?? 100000;
  for (const grant of plan.grants) {
    grant.versions = [digest(task.prompt), digest(['paper', '文字']), hash];
    if (options.deny?.[0] === grant.purpose) grant.categories = grant.categories.filter(c => c !== options.deny![1]);
  }
  book.prepare(plan.job);
  const workspace = prepareWorkspace(book, plan.job, dir, ['文字']);
  t.after(() => {
    try { assert.equal(releaseWorkspace(book, workspace), true); }
    finally { book.close(); rmSync(dir, { recursive: true, force: true }); }
  });
  const binding = book.open(plan, inspectWorkspace(workspace));
  const sent: Delivery[] = [];
  const calls = new Calls(book, binding, packet => {
    sent.push(packet);
    return { ...options.respond(packet, sent.length), usage: usage(7) };
  }, () => 100, options.probe);
  const brief = () => ({ id: 'empty', text: '', versions: [] });
  const memory: MemoryPort = {
    isolated: () => false, inline() {}, markBrief() {}, brief, handoff: async () => brief(),
    capture: () => assert.fail(), tool: async () => assert.fail(), delivered: async () => assert.fail(),
    ...options.memory,
  };
  const submissions: string[] = [];
  const run = (overrides: Partial<Pick<Parameters<typeof executeBranch>[0], 'memory' | 'receive'>> = {}) => executeBranch({
    calls, workspace, task, memory, references, receive: () => false,
    config: resolveOptions({ references: true, allowCompaction: options.compression ?? false, semantic: options.semantic ?? false }),
    submit(candidate) { submissions.push(candidate); return 'pending'; },
    ...overrides,
  });
  return { run, sent, book, job: plan.job, submissions, db, calls, workspace, dir };
}

function realMemory({ calls, dir, job, workspace, book }: ReturnType<typeof branch>, semantic = false) {
  const store = new EvidenceStore(join(dir, 'evidence.sqlite'), { now: () => 100 });
  const { binding } = calls;
  const memory = new SolverMemory(store, {
    trialId: job, jobId: job, workerId: binding.worker, branchId: binding.branch, workspace: workspace.generation,
    runId: 'first', now: () => 100, active: () => book.active(binding).ok, retainUntil: 5000,
    memoryAgent: semantic, semantic, call: (purpose, action, value, refs, signal, limit) =>
      isolatedRequest(calls, purpose, action, value, refs, signal, [], limit),
  });
  return { store, memory };
}

for (const phase of ['before', 'reserved', 'permitted', 'unchanged'] as const) {
  test('T06 T25 Pi rechecks the workspace immediately before dispatch / ' + phase, async t => {
    const { run, sent, book, job, workspace } = branch(t, {
      respond: () => answer('end'),
      probe: stage => { if (stage === phase) chmodSync(join(workspace.root, '0'), 0o600); },
    });
    if (phase === 'before') chmodSync(join(workspace.root, '0'), 0o600);
    const outcome = await run();
    const unchanged = phase === 'unchanged';
    assert.equal(sent.length, +unchanged);
    assert.equal(outcome.cause, unchanged ? 'completed' : 'safety_stop');
    assert.equal(book.balance(job).micros.available, 3500000 - 7 * sent.length);
    if (!unchanged) assert.ok(book.attempts(job).every(r => r.stage === 'released' && !r.submitted));
  });
}

for (const mode of ['same', 'renamed', 'replaced', 'removed'] as const) {
  test('T06 resumed task must match the prepared material manifest / ' + mode, t => {
    const { book, job, calls, workspace } = branch(t, { respond: () => assert.fail('unexpected dispatch') });
    const input = structuredClone(task);
    if (mode === 'renamed') input.materials[0]!.name = 'renamed';
    if (mode === 'replaced') input.materials[0]!.text = '改动';
    if (mode === 'removed') input.materials.length = 0;
    const result = resumeWorker(book, calls.binding, {
      task: input, workspace, identity: book.state(job).plan.identity, now: 100,
      stopped: true, isolated: () => true,
    });
    assert.equal(result.decision === 'resume', mode === 'same');
    assert.equal(book.attempts(job).length, 0);
  });
}

for (const mode of ['completed', 'window_initial', 'safety_stop'] as const) {
  test('T18 T42 an enabled completion check requires a safe run / ' + mode, async t => {
    const { run, sent, workspace, calls } = branch(t, {
      window: mode === 'window_initial' ? 1600 : 100000,
      respond: () => answer('"ok"'),
    });
    if (mode === 'safety_stop') chmodSync(join(workspace.root, '0'), 0o600);
    const outcome = await run();
    assert.equal(outcome.cause, mode);
    const check = await completionCheck(calls, true, outcome.versions, outcome.cause);
    assert.equal(check, mode === 'completed' ? 'ok' : 'skipped');
    assert.deepEqual(sent.map(p => p.request.purpose), mode === 'completed' ? ['main', 'completion'] : []);
  });
}

for (const mode of ['reserved', 'permitted', 'unrelated'] as const) {
  test('T39 an issued Pi brief is checked again at dispatch / ' + mode, async t => {
    let update = () => {};
    const instance = branch(t, {
      respond: () => answer('end'),
      probe: phase => { if (phase === (mode === 'unrelated' ? 'reserved' : mode)) update(); },
    });
    const { store, memory } = realMemory(instance);
    try {
      memory.capture('sample', { name: 'paper', version: digest(['paper', '文字']), args: { name: 'paper' },
        result: '文字', exit: 'success' });
      const [note] = store.facts(memory.reader, 'query');
      assert.ok(note);
      let changed = false;
      update = () => {
        if (mode === 'unrelated') store.propose(memory.reader, {
          kind: 'note', topic: 'other', assertion: 'separate observation', citations: [],
        });
        else store.contest(instance.job, note.id, { by: 'test', reason: 'correction' });
        changed = true;
      };
      await instance.run({ memory });
      assert.ok(changed);
      assert.equal(instance.sent.some(p => JSON.stringify(p.context).includes('直接观察')), mode === 'unrelated');
      assert.equal(instance.book.balance(instance.job).micros.available, 3500000 - 7 * instance.sent.length);
    } finally { memory.close(); store.close(); }
  });
}

for (const phase of ['reserved', 'permitted', 'settled', 'delivered', 'unchanged'] as const) {
  for (const dependency of ['source', 'query', 'brief'] as const) {
    if (phase === 'unchanged' && dependency !== 'source') continue;
    test('T25 T39 Pi rechecks delivered dependencies through submission / ' + phase + ' / ' + dependency, async t => {
      let turn = 0;
      let revoke = () => {};
      const instance = branch(t, {
        respond: (_, i) => i === 1 ? tool('ask_memory', { topic: 'agenda' }) :
          i === 2 ? tool('ctf_submit', { candidate: 'fictional' }) : answer('end'),
        probe: event => {
          if (event === 'reserved') turn++;
          if (turn === 2 && event === phase) revoke();
        },
      });
      const { store, memory } = realMemory(instance);
      try {
        const check = t.mock.method(memory, 'validHistory');
        // An inferred note is queryable but does not enter the main brief.
        // Use independent dependencies so dropping either check fails this test.
        const trace = memory.capture('sample', { name: 'paper', version: digest(['paper', '文字']), args: { name: 'paper' },
          result: '文字', exit: 'success' });
        const [fact] = store.facts(memory.reader, 'main');
        assert.ok(fact);
        const note = store.propose(memory.reader, { kind: 'note', topic: 'agenda', assertion: 'query-value', citations: [] });
        let revoked = false;
        revoke = () => {
          revoked = true;
          if (dependency === 'source') store.withdrawTrace(instance.job, trace.traceId, 'withdrawn');
          else store.contest(instance.job, dependency === 'query' ? note.id : fact.id, { by: 'test', reason: 'withdrawn' });
        };
        await instance.run({ memory });
        assert.equal(revoked, phase !== 'unchanged');
        assert.match(JSON.stringify(instance.sent[0]!.context.messages), /\[直接观察\]/);
        assert.doesNotMatch(JSON.stringify(instance.sent[0]!.context.messages), /query-value/);
        assert.ok(check.mock.calls.some(({ arguments: [outputs, briefs] }) => outputs.length && briefs.length));
        assert.deepEqual(instance.submissions, phase === 'unchanged' ? ['fictional'] : []);
        const rebuild = phase === 'delivered' && dependency !== 'source';
        const sent = phase === 'unchanged' || rebuild ? 3 : phase === 'reserved' || phase === 'permitted' ? 1 : 2;
        assert.equal(instance.sent.length, sent);
        if (sent > 1) assert.match(JSON.stringify(instance.sent[1]!.context.messages), /query-value/);
        assert.equal(memory.isolated(), revoked && dependency === 'source');
        if (revoked && dependency !== 'source') {
          assert.ok(check.mock.calls.some(({ arguments: [outputs, briefs], result }) =>
            outputs.length && briefs.length && result === false));
        }
        // Ordinary retraction does not isolate the branch. Pi may continue
        // after rejecting the old tool call only with a rebuilt safe history.
        if (rebuild) {
          const next = instance.sent[2]!.context.messages;
          assert.ok(next.every(m => m.role !== 'toolResult' && m.role !== 'assistant'));
          assert.match(JSON.stringify(next), /撤销/);
          if (dependency === 'query') assert.doesNotMatch(JSON.stringify(next), /query-value/);
          else assert.doesNotMatch(JSON.stringify(next), /\[直接观察\]/);
        }
        assert.equal(instance.book.balance(instance.job).micros.available, 3500000 - 7 * sent);
      } finally { memory.close(); store.close(); }
    });
  }
}

for (const mode of ['distinct', 'duplicate', 'empty', 'cleanroom'] as const) {
  test('T22 T40 same-turn Pi tool IDs and memory delivery / ' + mode, async t => {
    const statuses: string[] = [];
    const { run, sent, book, job } = branch(t, {
      respond(_, i) {
        if (i > 1) return answer('end');
        const query = { ...fauxToolCall('ask_memory', { query: 'agenda' }), id: mode === 'empty' ? '' : 'query' };
        const unknown = { ...fauxToolCall('unregistered', {}), id: mode === 'duplicate' ? 'query' : 'other' };
        const tools = mode === 'cleanroom' ? [query, fauxToolCall('request_clean_room', {})] : [unknown, query];
        return { reply: fauxAssistantMessage(tools, { stopReason: 'toolUse' }) };
      },
      memory: {
        tool: async () => ({ text: 'query-reply', versions: [] }),
        async delivered(_action, status) { statuses.push(status); },
      },
    });
    const outcome = await run();
    const valid = mode === 'distinct' || mode === 'cleanroom';
    assert.equal(outcome.cause, valid ? 'completed' : 'provider_error');
    assert.equal(!!outcome.room, mode === 'cleanroom');
    assert.equal(book.effects(job).filter(e => e.kind === 'ask_memory').length, +valid);
    assert.deepEqual(statuses, valid ? ['delivered'] : []);
    assert.equal(sent.length, mode === 'distinct' ? 2 : 1);
    if (mode === 'distinct') assert.ok(JSON.stringify(sent[1]!.context).includes('query-reply'));
  });
}

for (const contest of [false, true]) {
  test('T04 T05 T39 Pi removes stale memory replies but keeps the withdrawal notice / ' + contest, async t => {
    const instance = branch(t, {
      respond: (_, i) => i === 1 ? tool('ask_memory', { topic: 'agenda' }) : answer('end'),
    });
    const { run, sent, job } = instance;
    const { store, memory } = realMemory(instance);
    try {
      const marker = 'note-before-correction';
      const note = store.propose(memory.reader, { kind: 'note', topic: 'agenda', assertion: marker, citations: [] });
      let first = true;
      await run({
        memory,
        receive() {
          if (contest && first) store.contest(job, note.id, { by: 'test', reason: 'superseded' });
          first = false;
          return false;
        },
      });
      assert.equal(!!store.entry(memory.reader, 'query', note.id), !contest);
      assert.equal(sent.length, 2);
      const next = sent[1]!.context.messages;
      assert.equal(JSON.stringify(next).includes(marker), !contest);
      assert.equal(next.some(m => m.role === 'user' && JSON.stringify(m.content).includes('撤销')), contest);
    } finally { memory.close(); store.close(); }
  });
}

for (const mode of ['allowed', 'no-attachment', 'no-brief', 'misquoted', 'revoked'] as const) {
  test('T25 T48 T50 Pi semantic lookup enforces original source grants / ' + mode, async t => {
    const version = digest(['paper', '文字']);
    const marker = 'model-interpretation';
    const denied = mode === 'no-attachment' || mode === 'no-brief';
    const instance = branch(t, {
      semantic: true,
      ...(denied && { deny: ['semantic', mode === 'no-attachment' ? 'attachment' : 'brief'] as [Purpose, Category] }),
      respond(packet, i) {
        if (i === 1) return tool('ask_memory', { query: '近义', name: 'paper', version, semantic: true });
        if (packet.request.purpose !== 'semantic') return answer('end');
        const { slices } = JSON.parse(String(packet.context.messages[0]!.content));
        if (mode === 'misquoted') slices[0].quote = '伪造摘录';
        if (mode === 'revoked') instance.book.revoke(instance.job, 'semantic', version);
        return answer(JSON.stringify({ answers: [{ text: marker, citations: slices }] }));
      },
    });
    const { run, sent, job, book } = instance;
    const { store, memory } = realMemory(instance, true);
    try {
      const outcome = await run({ memory });
      assert.equal(outcome.cause, 'completed');
      assert.deepEqual(sent.map(p => p.request.purpose), denied ? ['main', 'main'] : ['main', 'semantic', 'main']);
      assert.equal(book.state(job).rounds, 2);
      assert.equal(book.balance(job).micros.available, 3500000 - 7 * sent.length);
      if (!denied) {
        const { request, context } = sent[1]!;
        assert.deepEqual(context.messages.map(m => m.role), ['user']);
        assert.ok(request.manifest.some(m => m.category === 'attachment' && m.versions?.includes(version)));
        assert.ok(JSON.stringify(context).includes('文字'));
      }
      const result = JSON.parse(lastTool(sent.at(-1)!.context));
      assert.equal(result.slices[0].quote, '文字');
      assert.equal(JSON.stringify(result).includes(marker), mode === 'allowed');
      if (mode === 'allowed') assert.equal(result.answers[0].status, 'inferred');
      else assert.ok(result.limitation);
      assert.equal(store.facts(memory.reader, 'query').length, 0);
    } finally { memory.close(); store.close(); }
  });
}

for (const mode of ['pause', 'cancel'] as const) {
  test('P2 T14 Pi propagates ' + mode + ' and waits for the active tool to exit', async t => {
    const entered = Promise.withResolvers<void>();
    const aborted = Promise.withResolvers<boolean>();
    const release = Promise.withResolvers<void>();
    const deliveries: string[] = [];
    const { run, sent, book, job, db, calls } = branch(t, {
      respond: (_, i) => i === 1 ? tool('ask_memory', { query: 'sample' }) : answer('end'),
      memory: {
        async tool(_action, _name, _args, signal) {
          signal?.addEventListener('abort', () => aborted.resolve(true), { once: true });
          entered.resolve();
          await release.promise;
          return { text: 'never deliver', versions: [] };
        },
        async delivered(_action, status) { deliveries.push(status); },
      },
    });
    const running = run();
    await entered.promise;
    const controller = new Ledger(db, () => 100);
    const timeout = setTimeout(() => aborted.resolve(false), 2000);
    let stopped: Promise<void> | undefined;
    try {
      if (mode === 'pause') stopped = calls.stop('pausing');
      else controller.stop(job, 'cancelled');
      assert.equal(await aborted.promise, true, 'active tool never received an abort signal');
      await nextTick();
      assert.equal(book.effects(job)[0]?.state, 'started');
      assert.equal(book.state(job).phase, mode === 'pause' ? 'pausing' : 'cancelled');
    } finally {
      clearTimeout(timeout);
      release.resolve();
      controller.close();
      await Promise.all([running, stopped]);
    }
    assert.equal(book.state(job).phase, mode === 'pause' ? 'paused' : 'cancelled');
    assert.equal(sent.length, 1);
    assert.ok(!deliveries.includes('delivered'));
  });
}

for (const allowed of [true, false]) {
  test('T25 Pi checks the reference category as well as its approved version / ' + allowed, async t => {
    const { run, sent } = branch(t, {
      ...(!allowed && { deny: ['main', 'reference'] as [Purpose, Category] }),
      respond: (_, i) => i === 1 ? lookup() : answer('end'),
    });
    await run();
    assert.equal(sent[0]?.request.purpose, 'main');
    assert.equal(sent.some(p => JSON.stringify(p.context).includes(repeated)), allowed);
    if (allowed) {
      assert.equal(sent.length, 2);
      assert.ok(sent[1]!.request.manifest.some(m => m.category === 'reference' && m.versions?.includes(hash)));
    }
  });
}

for (const valid of [true, false]) {
  test('T13 T29 Pi history never echoes a candidate through tool validation / ' + valid, async t => {
    const marker = 'candidate-do-not-echo';
    const { run, sent, submissions } = branch(t, {
      respond: (_, i) => i === 1 ? tool('ctf_submit', { candidate: marker, ...(!valid && { extra: true }) }) : answer('end'),
    });
    await run();
    assert.deepEqual(submissions, valid ? [marker] : []);
    assert.equal(sent.length, 2);
    assert.equal(JSON.stringify(sent[1]!.context).includes(marker), false);
  });
}

for (const category of ['reference','output'] as const) {
  test('T25 T42 no summary without authorized '+category, async t=>{
    const instance=branch(t,{window:8000,compression:true,deny:['compression',category],
      respond:(_p,i)=>i===1?lookup():answer('end')});
    const {cause}=await instance.run();
    assert.equal(cause,'window_exhausted');
    assert.deepEqual(instance.sent.map(p=>p.request.purpose),['main']);
  });
}
