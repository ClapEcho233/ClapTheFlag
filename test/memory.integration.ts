import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fauxAssistantMessage, fauxToolCall, type TranscriptContext } from '@earendil-works/pi-ai';
import type { SolverMemory } from '../src/evidence/session.js';
import type { ReviewPackage } from '../src/evidence/review.js';
import type { TraceCitation } from '../src/evidence/traces.js';
import { estimateTokens } from '../src/evidence/views.js';
import { answer, lastTool, note, tool } from '../src/offline/fixtures.js';
import { inspectEvidence } from '../src/offline/inspect.js';
import { evidencePath, runNote, type NoteOptions } from '../src/offline/run.js';
import { resolveOptions } from '../src/preview.js';
import { inputSize, type Supplier } from '../src/runtime/calls.js';
import { initialInputSize } from '../src/runtime/initial.js';
import { Ledger } from '../src/runtime/ledger.js';
import { digest, type Purpose } from '../src/runtime/policy.js';

const material = note.materials[0]!;
const version = digest([material.name, material.text]);
const pointer = { name: material.name, version, field: 'result', start: 0, end: 12, quote: '拟用 A 室' };
const question = '来宾现在应去何处，先前如何约定？';
const idRev = ({ id, rev }: { id: string; rev: number }) => ({ id, rev });
const body = (context: TranscriptContext) => JSON.parse(lastTool(context));
const brief = (context: TranscriptContext) => context.messages.filter(m =>
  m.role === 'user' && String(m.content).includes('证据简报')).map(m => String(m.content)).join('\n');
const snapshot = (context: TranscriptContext) => {
  assert.deepEqual(context.messages.map(m => m.role), ['user']);
  return JSON.parse(String(context.messages[0]!.content));
};

// Only runNote drives Pi. The synthetic supplier has no transport or judge
// access. Unless specified by a fixture, invoices use the brief byte estimate.
async function run(t: TestContext, label: string, options: NoteOptions, supplier: Supplier) {
  const dir = mkdtempSync(join(tmpdir(), 'ctf-memory-pi-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'evaluation.sqlite');
  const received: Purpose[] = [];
  let failure: unknown;
  const report = await runNote(file, 'no-candidate', { ...options,
    supplier: async packet => {
      received.push(packet.request.purpose);
      try {
        const invoice = await supplier(packet);
        if (invoice.usage !== undefined) return invoice;
        return { ...invoice, usage: {
          input: Math.ceil(inputSize(packet.context) / 3), output: estimateTokens(JSON.stringify(invoice.reply.content)),
          cacheRead: 0, cacheWrite: 0,
        } };
      } catch (error) { failure = error; throw error; }
    },
  });
  if (failure) throw failure;
  assert.equal(report.blind, false);
  assert.notEqual(report.execution, 'unknown');
  assert.equal(report.cleanup, 'released');
  assert.equal(report.realPasses, 0);
  const book = new Ledger(file, Date.now, true);
  try {
    const attempts = book.attempts(report.jobId!);
    const rows = attempts.filter(a => a.submitted);
    const events = book.events(report.jobId!);
    const at = (name: string, id: string) =>
      events.find(e => e.name === name && 'id' in e.details && e.details.id === id)?.at;
    assert.deepEqual(rows.map(a => a.purpose), received);
    assert.equal(report.usage.requests, rows.length);
    const stats = report.usage.byPurpose.map(group => {
      const part = rows.filter(a => a.purpose === group.purpose);
      const tokens = part.reduce((n, a) => n + (a.usage?.input ?? 0) + (a.usage?.output ?? 0), 0);
      const waitMs = part.reduce((n, a) => n + (at('reserved', a.id)! - at('authorized', a.id)!), 0);
      const responseMs = part.reduce((n, a) => n + (a.usage ? at('settled', a.id)! - at('submitted', a.id)! : 0), 0);
      assert.equal(group.knownTokens, tokens);
      assert.equal(group.knownMicros, tokens);
      assert.equal(group.requests, part.length);
      assert.equal(group.pending, part.filter(a => !a.usage).length);
      assert.ok(waitMs >= 0 && responseMs >= 0);
      return { purpose: group.purpose, requests: part.length, tokens, pending: group.pending, waitMs, responseMs };
    });
    assert.equal(report.usage.knownMicros, stats.reduce((n, s) => n + s.tokens, 0));
    const [audit] = inspectEvidence(evidencePath(file));
    assert.ok(audit?.access === 'audit');
    t.diagnostic(JSON.stringify({ label, stats, observed: audit.entries.observed ?? 0, verified: audit.entries.verified ?? 0 }));
    return { report, received, rows, audit, events, attempts, balance: book.balance(report.jobId!) };
  } finally { book.close(); }
}

test('T03 T46 Pi can find and re-read the exact failed material result by its name', async t => {
  let turns = 0;
  let displayed = '';
  const name = 'missing-notice.txt';
  const result = await run(t, 'failed-read', {}, ({ request, context }) => {
    assert.equal(request.purpose, 'main');
    switch (++turns) {
      case 1: return tool('ctf_material', { name });
      case 2:
        displayed = lastTool(context);
        assert.equal(displayed, '文件不存在');
        return tool('ask_memory', { name, limit: 1 });
      case 3: {
        const { entries, slices, attempts } = body(context);
        assert.equal(entries[0].status, 'observed');
        assert.equal(attempts[0].name, name);
        assert.equal(attempts[0].exit, 'error');
        const [slice] = slices;
        assert.equal(slice.traceId, attempts[0].traceId);
        assert.deepEqual([slice.field, slice.start, slice.end, slice.quote], ['result', 0, Buffer.byteLength(displayed), displayed]);
        return tool('read_trace', slice);
      }
      case 4: {
        const read = body(context);
        assert.equal(read.status, 'ok');
        assert.equal(read.text, displayed);
        assert.equal(read.before, '');
        assert.equal(read.after, '');
        return answer('本次读取失败');
      }
      default: throw new Error('Unexpected failed-read turn');
    }
  });
  assert.equal(result.report.outcome, 'unsolved');
  assert.equal(result.report.usage.memoryReviews, 0);
  assert.equal(result.audit.traces, 1);
  assert.equal(result.audit.kinds['inferred:attempt_failed'], 1);
  assert.deepEqual(result.received, Array(4).fill('main'));
});

test('T21 T35 T38 T49 Pi local intents default on independently of the review role without extra sends', async t => {
  for (const config of [{}, { memoryAgent: false }, { intentView: false }, { memoryAgent: false, intentView: false }]) {
    const enabled = config.intentView ?? true;
    let turn = 0;
    const goal = '核对后续安排';
    const result = await run(t, 'switches/' + JSON.stringify(config), { config }, ({ request, context }) => {
      assert.equal(request.purpose, 'main');
      switch (++turn) {
        case 1:
          assert.equal(JSON.stringify(context).includes('intent'), enabled);
          return tool('propose_note', { kind: 'observe', citation: pointer });
        case 2:
          return tool('propose_note', { kind: 'intent', goal, basis: [idRev(body(context))] });
        case 3:
          assert.equal(brief(context).includes(goal), enabled);
          if (enabled) assert.equal(body(context).state, 'open');
          else assert.doesNotMatch(lastTool(context), /"open"|核对后续安排/);
          return tool('ask_memory', { version });
        case 4:
          if (enabled) assert.equal(body(context).intents[0].goal, goal);
          else assert.doesNotMatch(lastTool(context), /"intents"|核对后续安排/);
          return answer('完成');
        default: throw new Error('Unexpected Pi turn');
      }
    });
    assert.deepEqual(result.received, Array(4).fill('main'));
    assert.equal(result.report.usage.memoryReviews, 0);
  }
});

test('T35–T39 T49 Pi intent proposals keep exact fact IDs, advance one revision, notify on invalidation and stay branch-local', async t => {
  let memory!: SolverMemory;
  let turn = 0;
  let basis!: { id: string; rev: number };
  let intent!: { id: string; rev: number };
  const result = await run(t, 'intent', {
    config: { intentView: true }, onReady(instance) {
      memory = instance.memory;
      const deliver = memory.delivered.bind(memory);
      memory.delivered = async (...args) => {
        await deliver(...args);
        if (turn === 5) memory.store.contest(memory.reader.trialId, basis.id, { by: 'fixture', reason: '撤销旧依据' });
      };
    },
  }, ({ request, context }) => {
    assert.equal(request.purpose, 'main');
    switch (++turn) {
      case 1: return tool('propose_note', { kind: 'observe', citation: pointer });
      case 2: {
        basis = idRev(body(context));
        assert.match(brief(context), /直接观察/);
        return tool('propose_note', { kind: 'intent', goal: '私有目标', basis: [basis] });
      }
      case 3: {
        assert.equal(body(context).state, 'open');
        assert.equal(body(context).status, 'inferred');
        intent = idRev(body(context));
        assert.match(brief(context), /私有目标/);
        assert.doesNotMatch(brief(context), /直接观察/);
        return tool('propose_note', { kind: 'intent', ...intent, goal: '私有目标', basis: [basis], state: 'testing' });
      }
      case 4: {
        assert.equal(body(context).rev, intent.rev + 1);
        assert.match(brief(context), /testing/);
        return tool('ask_memory', { version });
      }
      case 5: {
        assert.equal(body(context).intents[0].state, 'testing');
        assert.equal(body(context).entries[0].id, basis.id);
        assert.equal(brief(context), '');
        return tool('propose_note', { kind: 'note', topic: 'unrelated', assertion: '继续核对' });
      }
      case 6: {
        assert.match(brief(context), /依据失效/);
        assert.doesNotMatch(JSON.stringify(context.messages.filter(m => m.role === 'toolResult')), /私有目标/);
        return tool('request_clean_room', {});
      }
      case 7:
        assert.doesNotMatch(JSON.stringify(context), /私有目标|撤销旧依据|继续核对/);
        return answer('完成');
      default: throw new Error('Unexpected Pi turn');
    }
  });
  assert.equal(result.report.outcome, 'unsolved');
  assert.deepEqual(result.received, Array(7).fill('main'));
  assert.equal(result.report.usage.memoryReviews, 0);
});

test('T39 T40 Pi delivers only one clipped inference for review and reviews the other after a later query', async t => {
  let turn = 0;
  const targets: string[] = [];
  let c!: TraceCitation;
  const result = await run(t, 'review-on-delivery', {}, ({ request, context }) => {
    if (request.purpose === 'review') {
      const pkg = snapshot(context) as ReviewPackage;
      targets.push(pkg.target.assertion);
      return answer(JSON.stringify({ verdict: 'supported', citations: pkg.evidence.map(e => e.citation), basis: '核对通知' }));
    }
    switch (++turn) {
      case 1: return tool('ask_memory', { version, query: '确认改用' });
      case 2:
        c = body(context).slices[0];
        return tool('propose_note', { kind: 'note', assertion: '判断甲', topic: 'inferences', citations: [c] });
      case 3: return tool('propose_note', { kind: 'note', assertion: '判断乙', topic: 'inferences', citations: [c] });
      case 4:
        assert.deepEqual(targets, []);
        return tool('ask_memory', { topic: 'inferences', limit: 1 });
      case 5:
        assert.deepEqual(targets, ['判断甲']);
        assert.match(brief(context), /已核验.*判断甲/);
        return tool('ask_memory', { topic: 'inferences' });
      case 6:
        assert.deepEqual(targets, ['判断甲', '判断乙']);
        assert.match(brief(context), /已核验.*判断乙/);
        assert.doesNotMatch(brief(context), /判断甲/);
        return answer('完成');
      default: throw new Error('Unexpected Pi turn');
    }
  });
  assert.equal(result.report.outcome, 'unsolved');
  assert.equal(result.report.usage.memoryReviews, 2);
  assert.equal(result.audit.entries.verified, 2);
  assert.equal(result.audit.briefs.submitted, 2);
});

const retry = { max: 2, waitMs: 1, faults: ['busy' as const] };
const modes = ['default', 'disabled', 'enabled', 'denied', 'wrong', 'busy', 'unknown', 'cancelled'] as const;

test('T22 T23 T38 T40 clean rooms verify a required inference once and never inherit private notes', async t => {
  for (const mode of ['default', 'disabled', 'required', 'no-reviewer'] as const) {
    let turns = 0;
    const needed = mode === 'required' || mode === 'no-reviewer';
    const result = await run(t, 'handoff/' + mode, {
      config: { ...(mode !== 'default' && { intentView: false }), ...(mode === 'no-reviewer' && { memoryAgent: false }) },
    }, ({ request, context }) => {
      if (request.purpose === 'review') {
        assert.equal(turns, 3);
        const pkg = snapshot(context) as ReviewPackage;
        assert.equal(pkg.target.assertion, '仅当前分支判断');
        return answer(JSON.stringify({ verdict: 'supported', citations: pkg.evidence.map(e => e.citation), basis: '核对交接依据' }));
      }
      assert.equal(request.purpose, 'main');
      assert.equal(JSON.stringify(context).includes('intent'), mode === 'default');
      assert.doesNotMatch(JSON.stringify(context), /semantic/);
      switch (++turns) {
        case 1: return tool('ask_memory', { version, query: '确认改用' });
        case 2: return tool('propose_note', {
          kind: 'note', assertion: '仅当前分支判断', topic: 'private-claim', citations: [body(context).slices[0]],
        });
        case 3: {
          const ref = idRev(body(context));
          return tool('request_clean_room', needed ? { evidence: [ref, ref] } : {});
        }
        case 4:
          assert.doesNotMatch(JSON.stringify(context), /仅当前分支判断|private-claim|核对交接依据/);
          assert.equal(context.messages.filter(m => m.role === 'toolResult').length, 0);
          return answer('完成');
        default: throw new Error('Unexpected clean-room turn');
      }
    });
    assert.equal(result.report.outcome, 'unsolved');
    assert.ok(result.report.execution !== 'unknown');
    assert.equal(result.report.execution.cleanRooms, 1);
    assert.equal(turns, 4);
    assert.equal(result.report.usage.memoryReviews, +(mode === 'required'));
    assert.equal(result.audit.entries.verified ?? 0, +(mode === 'required'));
  }
});

test('T38 T48–T50 Pi uses semantic recall only by request, checks every quote and meters once under real admission', async t => {
  for (const mode of modes) {
    const enabled = mode !== 'default' && mode !== 'disabled';
    const expected = enabled && mode !== 'denied';
    let turns = 0;
    const cancel = new AbortController();
    const result = await run(t, 'semantic/' + mode, {
      config: { intentView: false, ...(mode !== 'default' && { semantic: enabled }) },
      denied: mode === 'denied' ? ['semantic'] : [], retry, signal: cancel.signal,
    }, ({ request, context }) => {
      if (request.purpose === 'semantic') {
        const packet = snapshot(context);
        assert.equal(packet.question, question);
        const slices = packet.slices as TraceCitation[];
        assert.deepEqual(slices.map(c => c.quote), ['拟用 A 室', '确认改用 B 室']);
        assert.ok(request.manifest.some(item => item.versions?.includes(version)));
        assert.doesNotMatch(JSON.stringify(packet), /ctf_submit|仅使用获准材料|私有目标/);
        if (mode === 'cancelled') cancel.abort();
        if (mode === 'wrong') slices[0]!.quote = '错引';
        const payload = { answers: slices.map((c, i) => ({ text: i ? '最终地点' : '早期设想', citations: [c] })) };
        return { ...answer(JSON.stringify(payload)), ...(mode === 'unknown' && { usage: null }),
          ...(mode === 'busy' && { transient: 'busy' as const }) };
      }
      assert.equal(request.purpose, 'main');
      switch (++turns) {
        case 1: return tool('ask_memory', { version, query: '确认改用', ...(enabled && { semantic: true }) });
        case 2:
          assert.equal(body(context).slices.length, 1);
          return tool('ask_memory', { version, query: question, ...(enabled && { semantic: true }) });
        case 3: {
          const r = body(context);
          if (!enabled) {
            assert.equal(r.status, 'no_visible_match');
            assert.doesNotMatch(lastTool(context), /answers|semantic|intents/);
          } else if (mode === 'enabled' || mode === 'unknown') {
            assert.equal(r.answers.length, 2);
            assert.deepEqual(r.answers.map((a: { status: string }) => a.status), ['inferred', 'inferred']);
            assert.deepEqual(r.answers.flatMap((a: { citations: TraceCitation[] }) => a.citations.map(c => c.quote)),
              ['拟用 A 室', '确认改用 B 室']);
          } else {
            assert.ok(r.limitation);
            assert.equal(r.answers, undefined);
            assert.doesNotMatch(lastTool(context), /错引|最终地点|早期设想/);
          }
          return answer('核对完成');
        }
        default: throw new Error('Unexpected semantic turn');
      }
    });
    assert.equal(result.received.filter(p => p === 'semantic').length, +expected, mode);
    assert.equal(result.report.outcome, mode === 'cancelled' ? 'cancelled' : 'unsolved', mode);
    assert.equal(result.report.usage.memoryReviews, 0);
    assert.equal(result.report.usage.reviewCostShare, 0);
    assert.equal(result.audit.entries.observed ?? 0, 0);
    if (mode === 'unknown') assert.equal(result.report.usage.pending, 1);
    if (mode === 'cancelled') assert.equal(turns, 2);
    if (mode === 'enabled') t.diagnostic('semantic answers supported=2/2, uncited=0');
  }
});

// Keep a complete, sibling-heavy turn above Pi's 20k recent-token target.
// Only the first tool result can leave the history. The fixed task, four
// recent results, native summary and evidence brief fit in the next request.
const longTask = { ...note, id: 'synthetic-long-note',
  materials: [{ ...material, text: material.text + '\n' + 'x'.repeat(21100) }] };
// Keep the single-variable organization experiment on the same frozen baseline.
const compactWindow = { intentView: false, contextWindow: 128000, maxOutputTokens: 1024, allowCompaction: true };
function materialReads(turn: number) {
  return {reply: fauxAssistantMessage(Array.from({length:turn===1?1:4}, ()=>
    fauxToolCall('ctf_material',{name:material.name})), {stopReason:'toolUse'})};
}

test('T47 T49 T50 Pi compaction drops an old tool result and repairs only the one missing observation', async t => {
  for (const mode of modes) {
    const enabled = mode !== 'default' && mode !== 'disabled';
    const expected = enabled && mode !== 'denied';
    const cancel = new AbortController();
    let turns = 0;
    let recovered = false;
    const result = await run(t, 'organize/' + mode, {
      task: longTask, config: { ...compactWindow, ...(mode !== 'default' && { organize: enabled }) },
      denied: mode === 'denied' ? ['organize'] : [], signal: cancel.signal, retry,
    }, ({ request, context }) => {
      if (request.purpose === 'compression') return answer('A previous read is available by version.');
      if (request.purpose === 'organize') {
        const packet = snapshot(context);
        const slices = packet.slices as TraceCitation[];
        assert.ok(!slices.some(c => c.quote === '拟用 A 室'));
        const target = slices.find(c => c.quote === '确认改用 B 室');
        assert.ok(target);
        if (mode === 'cancelled') cancel.abort();
        const reply = answer(JSON.stringify({ observations: [{ ...target, ...(mode === 'wrong' && { quote: '错引' }) }],
          explanation: '仍需独立验证的解释' }));
        return { ...reply, ...(mode === 'unknown' && { usage: null }), ...(mode === 'busy' && { transient: 'busy' as const }) };
      }
      assert.equal(request.purpose, 'main');
      if (++turns <= 2) return materialReads(turns);
      if (turns === 3) {
        const summary = brief(context);
        assert.match(summary, /compaction/);
        assert.ok(estimateTokens(summary) <= 1200);
        assert.equal(context.messages.filter(m => m.role === 'toolResult').length, 4);
        assert.doesNotMatch(summary, /错引/);
        recovered = summary.includes('确认改用 B 室');
        if (mode === 'enabled' || mode === 'unknown') {
          assert.ok(recovered, JSON.stringify({ mode, summary }));
          assert.match(summary, /推测·未核验.*仍需独立验证的解释/);
        } else {
          assert.equal(recovered, false);
          if (enabled) assert.match(summary, /主动整理不可用/);
        }
        return answer('已整理');
      }
      throw new Error('Unexpected compaction turn');
    });
    assert.equal(result.report.outcome, mode === 'cancelled' ? 'cancelled' : 'unsolved', mode);
    assert.equal(result.audit.traces, 5);
    assert.equal(result.received.filter(p => p === 'organize').length, +expected, mode);
    assert.equal(result.report.usage.memoryReviews, 0);
    assert.equal(result.report.usage.reviewCostShare, 0);
    if (mode === 'unknown') assert.equal(result.report.usage.pending, 1);
    if (mode === 'cancelled') assert.equal(turns, 2);
    if (mode === 'enabled' || mode === 'default') t.diagnostic('organize/' + mode + ' omitted target lines=' + +!recovered + '/1');
  }
});

for (const purpose of ['semantic', 'organize'] as const) {
  for (const mode of ['micros', 'tokens', 'before', 'at', 'after'] as const) {
    test('T50 Pi enforces the original shared limit / ' + purpose + ' / ' + mode, async t => {
      const limited = mode === 'micros' || mode === 'tokens';
      const semantic = purpose === 'semantic';
      const task = semantic ? note : longTask;
      const base = { ...compactWindow, [purpose]: true, maxDurationSec: 1 };
      // The synthetic supplier bills the full reservation on the preceding
      // main turns. The second input adds a 21.1 kB material and its wrappers.
      // Leave less than the required next turn in the limited fixtures.
      const first = initialInputSize(resolveOptions(base), task) + base.maxOutputTokens;
      const cap = first + (semantic ? 0 : first + 23500);
      const config = { ...base, ...(mode === 'micros' && { maxCostUsd: cap / 1_000_000 }),
        ...(mode === 'tokens' && { maxTokens: cap }) };
      const until = Date.now() - 1;
      let clock = until - base.maxDurationSec * 1000;
      let applied: string | undefined, turns = 0;
      const marker = '第二行给出变更地点';
      const result = await run(t, purpose + '/' + mode, {
        task, config, retry, now: () => clock,
        probe(phase, request) {
          // Move time only once the invoice is available, before settlement
          // and the delivery gate. No sleeps or scheduler races are involved.
          if (phase === 'reply' && request.purpose === purpose && !limited) {
            clock = until + (mode === 'before' ? -1 : mode === 'at' ? 0 : 1);
          }
        },
        onReady({ memory }) {
          // Observe the actual local result even when there are insufficient
          // funds for a subsequent main turn. Forward it unchanged.
          const tool = memory.tool.bind(memory);
          const handoff = memory.handoff.bind(memory);
          memory.tool = async (...args) => {
            const reply = await tool(...args);
            if (args[1] === 'ask_memory') applied = reply.text;
            return reply;
          };
          memory.handoff = async (...args) => {
            const reply = await handoff(...args);
            if (args[1] === 'compaction') applied = reply.text;
            return reply;
          };
        },
      }, ({ request, context }) => {
        assert.equal(request.until, until);
        if (request.purpose === 'compression') return answer('A previous read is available by version.');
        if (request.purpose === purpose) {
          assert.ok(!limited);
          const { slices } = snapshot(context) as { slices: TraceCitation[] };
          const target = slices.find(c => c.quote === '确认改用 B 室');
          assert.ok(target);
          return answer(JSON.stringify(semantic ? { answers: [{ text: marker, citations: [target] }] }
            : { observations: [target], explanation: marker }));
        }
        assert.equal(request.purpose, 'main');
        if (++turns <= (semantic ? 1 : 2)) {
          const outgoing = semantic ? tool('ask_memory', { version, query: question, semantic: true })
            : materialReads(turns);
          return { ...outgoing, ...(limited && { usage: {
            input: request.input, output: request.output, cacheRead: 0, cacheWrite: 0,
          } }) };
        }
        assert.equal(mode, 'before');
        assert.ok((semantic ? lastTool(context) : brief(context)).includes(marker));
        return answer('完成');
      });
      const { attempts, report, audit, received } = result;
      assert.equal(report.outcome, 'unsolved');
      assert.ok(report.execution !== 'unknown');
      assert.equal(report.execution.rounds, (semantic ? 1 : 2) + +(mode === 'before'));
      assert.equal(report.usage.memoryReviews, 0);
      assert.equal(report.usage.reviewCostShare, 0);
      assert.equal(report.usage.pending, 0);
      assert.equal(audit.entries.observed ?? 0, semantic ? 0 : mode === 'before' ? 6 : 5);
      const aux = attempts.filter(a => a.purpose === purpose);
      assert.equal(aux.length, 1);
      const row = aux[0]!;
      assert.equal(row.until, until);
      assert.equal(row.retryAt, undefined);
      assert.equal(received.filter(p => p === purpose).length, +!limited);
      const log = result.events.filter(e => 'id' in e.details && e.details.id === row.id);
      if (limited) {
        assert.deepEqual(log.map(e => e.name), ['authorized', 'denied']);
        assert.equal(row.stage, 'released');
        assert.equal(row.fault, 'exhausted');
        assert.equal(row.submitted, undefined);
        assert.equal(row.actual, undefined);
        // No usable replacement was paid for. The complete old history is
        // still checked before the main reservation, and cannot fit here.
        assert.equal(report.reason, semantic?'budget_exhausted':'window_exhausted');
        if (!semantic) {
          assert.equal(received.includes('compression'),false);
          assert.ok(!attempts.some(a=>a.purpose==='compression' && a.submitted));
        }
        const remaining = result.balance[mode].available!;
        const spent = report.usage.byPurpose.reduce((n, group) =>
          n + (mode === 'tokens' ? group.knownTokens : group.knownMicros), 0);
        assert.equal(remaining, cap - spent);
        assert.ok(remaining >= 0 && remaining < row.upper[mode]);
        assert.ok(applied && !applied.includes(marker));
        assert.match(applied, /拟用 A 室/);
        if (semantic) assert.equal(JSON.parse(applied).limitation, 'unavailable');
        else assert.match(applied, /主动整理不可用/);
        t.diagnostic(JSON.stringify({ purpose, mode, cap, remaining, required: row.upper[mode] }));
      } else {
        const expected = mode === 'before' ? 999 : mode === 'at' ? 1000 : 1001;
        assert.deepEqual(log.filter(e => e.name === 'settled').map(e => e.at - row.at), [expected]);
        assert.equal(log.filter(e => e.name === 'delivered').length, +(mode === 'before'));
        assert.equal(row.stage, 'settled');
        assert.ok(row.actual && row.actual.tokens > 0);
        assert.equal(!!row.delivered, mode === 'before');
        assert.equal(report.reason, mode === 'before' ? 'completed' : 'solve_deadline');
        if (mode === 'before') assert.ok(applied?.includes(marker));
        else assert.equal(applied, undefined);
      }
    });
  }
}

test('T35 T39 T45 Pi can update a long goal in the same turn as an ID-only brief',async t=>{
  const goal='合成进度'.repeat(330);
  let basis!: {id:string;rev:number};
  let turn=0;
  const result=await run(t,'hint-turn',{config:{intentView:true}},({request,context})=>{
    assert.equal(request.purpose,'main');
    switch(++turn){
      case 1: return tool('propose_note',{kind:'observe',citation:pointer});
      case 2:
        basis=idRev(body(context));
        return tool('propose_note',{kind:'intent',goal,basis:[basis]});
      case 3: {
        const old=idRev(body(context));
        assert.ok(brief(context).includes(old.id) && !brief(context).includes(goal));
        return tool('propose_note',{kind:'intent',...old,goal,basis:[basis],state:'testing'});
      }
      case 4:
        assert.equal(body(context).state,'testing');
        assert.equal(body(context).rev,2);
        assert.ok(brief(context).includes(body(context).id));
        return answer('完成');
      default: throw new Error('Unexpected turn');
    }
  });
  assert.equal(result.report.outcome,'unsolved');
  assert.deepEqual(result.received,Array(4).fill('main'));
  assert.equal(result.report.usage.memoryReviews,0);
});
