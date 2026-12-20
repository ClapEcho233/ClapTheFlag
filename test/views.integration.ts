import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { Batch, commander, Controls, dashboard, freezeOfflineVariant, liveDispatcher, type BatchTrial } from '../src/batch/index.js';
import type { ReviewPackage } from '../src/evidence/review.js';
import { startSyntheticPlan } from '../src/offline/authorization.js';
import { answer, note, tool } from '../src/offline/fixtures.js';
import { runNote, type Ready } from '../src/offline/run.js';
import { inputSize, snapshot } from '../src/runtime/calls.js';
import { digest, upperBound } from '../src/runtime/policy.js';
import { usage } from './runtime-lab.js';

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'ctf-views-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, 'evaluation.sqlite');
}

function connect(file: string, ready: Ready, mode?: 'approval' | 'autonomous', now = Date.now) {
  const bot = Symbol(), approver = Symbol(), operator = Symbol();
  const target = ready.calls.binding.job;
  const targets = [target];
  const { identity: version, solveAt } = ready.calls.book.state(target).plan;
  const controls = new Controls(file, {
    ...(mode && { commander: mode }), dispatcher: liveDispatcher(ready), now,
    actors: new Map([
      [bot, { id: 'helper', role: 'commander', targets }],
      [approver, { id: 'approver', role: 'approver', targets }],
      [operator, { id: 'human', role: 'operator', targets }],
    ]),
  });
  const context = (id: string) => ({ target, version, id, maxMicros: 0 });
  const issue = (text: string, id: string) => commander(controls, bot, text, context(id));
  const approve = (operation: 'pause' | 'resume') => controls.approve(approver, {
    id: 'approve-' + operation, requester: 'helper', commandId: operation, operation,
    target, version, parameterHash: digest(''), maxMicros: 0, expires: solveAt,
  });
  const stop = () => controls.execute(operator, { ...context('human-stop'), operation: 'cancel', parameter: '' });
  return { bot, operator, approver, controls, context, issue, approve, stop,
    history: () => controls.history(operator, target), close: () => controls.close() };
}

function disputed({ memory: { store, reader }, trialId, calls }: Ready, withConflict = true) {
  const { name, text } = note.materials[0]!;
  const cite = (quote: string) => {
    const start = Buffer.byteLength(text.slice(0, text.indexOf(quote)));
    return store.inlineCitation(reader, name, digest([name, text]),
      { field: 'result', start, end: start + Buffer.byteLength(quote), quote });
  };
  const first = store.propose(reader, { kind: 'note', topic: 'room', assertion: '原计划仍有效',
    citations: [cite('拟用 A 室')] });
  const conflictsWith = withConflict ? [store.observe(trialId, cite('确认改用 B 室')).id] : [];
  const { id, rev } = store.contest(trialId, first.id, { by: 'fixture', reason: '计划变更', conflictsWith });
  return { id, rev, epoch: calls.binding.epoch };
}

for (const mode of ['approval', 'autonomous'] as const) {
  test('T23 T32 Commander charges one live conflict review without another main turn / ' + mode, async t => {
    const file = fixture(t);
    const purposes: string[] = [], packages: ReviewPackage[] = [];
    let checked = false;
    const report = await runNote(file, 'no-candidate', {
      config: { commander: true, maxRounds: 2 }, retry: { max: 1, waitMs: 0, faults: ['busy'] },
      async onBoundary(ready) {
        const c = connect(file, ready, mode);
        try {
          const review = disputed(ready);
          const { memory, calls } = ready;
          const preview = memory.store.previewConflict(memory.reader, review)!;
          const { plan } = calls.book.state(calls.binding.job);
          const bytes = inputSize(snapshot('review', 'estimate', preview.pkg, []).context);
          const maximum = upperBound(plan.price!, bytes, plan.limits.maxOutputTokens).micros * 2;
          const command = { ...c.context('verify'), maxMicros: maximum, review };
          const issue = () => commander(c.controls, c.bot, '请发起一次审校。', command);
          if (mode === 'approval') assert.deepEqual(await issue(), { decision: 'approval_required', replayed: false });
          const { target, version, id: commandId, maxMicros } = command;
          assert.ok(c.controls.approve(c.approver, {
            id: 'allow-review', requester: 'helper', operation: 'review', version,
            ...(mode === 'approval' ? { commandId, target } : { mode: 'scope', targets: [target], count: 1 }),
            parameterHash: digest(JSON.stringify(review)), maxMicros, expires: plan.solveAt,
          }));
          const denied = { decision: 'denied', replayed: false };
          const check = (parameter: string) => c.controls.execute(c.bot,
            { ...c.context('bad-' + digest(parameter)), operation: 'review', parameter, maxMicros });
          for (const parameter of ['', '请发起一次审校。', JSON.stringify({ ...review, rev: review.rev - 1 }),
            JSON.stringify({ ...review, epoch: review.epoch + 1 }), JSON.stringify({ ...review, quote: '注入' })]) {
            assert.deepEqual(await check(parameter), denied);
          }
          assert.deepEqual(await commander(c.controls, c.bot, '审校', {
            ...command, id: 'low', maxMicros: maximum - 1,
          }), denied);
          assert.deepEqual(await commander(c.controls, c.bot, '审校', {
            ...command, id: 'debit', maxMicros: plan.limits.job.micros!,
          }), denied);
          assert.throws(() => commander(c.controls, c.bot, '暂停', command), /review/i);
          assert.throws(() => commander(c.controls, c.operator, '审校', command), /denied/i);
          assert.equal(memory.store.reviews(ready.trialId).length, 0);
          assert.equal(calls.book.attempts(target).length, 1);
          assert.equal(c.history().filter(event => event.name === 'accepted').length, 0);
          const started = issue();
          const peer = connect(file, ready, mode);
          try {
            const replay = () => commander(peer.controls, peer.bot, '审校', command);
            assert.deepEqual(await replay(), { decision: 'accepted', replayed: true });
            assert.deepEqual(await started, { decision: 'done', replayed: false });
            assert.deepEqual(await replay(), { decision: 'done', replayed: true });
          } finally { peer.close(); }
          assert.deepEqual(await commander(c.controls, c.bot, '审校', { ...command, id: 'again' }), denied);
          assert.equal(calls.book.attempts(target).at(-1)?.upper.micros, maximum / 2);
          assert.equal(ready.memory.store.reviews(ready.trialId)[0]?.state, 'reviewed');
          assert.doesNotMatch(JSON.stringify(c.history()), /拟用|确认改用|原计划|发起一次审校/);
          checked = true;
        } finally { c.close(); }
      },
      supplier({ request, context }) {
        purposes.push(request.purpose);
        if (request.purpose === 'review') {
          const pkg = JSON.parse(String(context.messages[0]!.content)) as ReviewPackage;
          packages.push(pkg);
          return { ...answer(JSON.stringify({ verdict: 'unsupported', citations: [], basis: '合成复核' })), usage: usage(17),
            ...(mode === 'autonomous' && request.index === 0 && { transient: 'busy' as const }) };
        }
        return { ...(purposes.length === 1 ? tool('ask_memory', { query: '无匹配' }) : answer('停止')), usage: usage(5) };
      },
    });
    const retries = mode === 'autonomous' ? 1 : 0;
    assert.deepEqual(purposes, retries ? ['main', 'review', 'review', 'main'] : ['main', 'review', 'main']);
    assert.ok(checked && !report.blind && report.execution !== 'unknown');
    assert.deepEqual([report.execution.rounds, report.usage.requests, report.usage.knownMicros], [2, 3 + retries, 27 + retries * 17]);
    if (retries) assert.deepEqual(packages[0], packages[1]);
    assert.equal(packages[0]!.trigger, 'conflict');
    assert.equal(packages[0]!.conflicts[0]!.citations[0]!.quote, '确认改用 B 室');
    assert.doesNotMatch(JSON.stringify(packages), /请发起一次审校|allow-review|helper/);
  });
}

for (const reason of ['disabled', 'no-agent', 'no-conflict', 'no-grant', 'lost-source', 'blind'] as const) {
  test('T23 T25 T32 an approved command cannot add a live review / ' + reason, async t => {
    const file = fixture(t);
    const purposes: string[] = [];
    const config = { commander: reason !== 'disabled', memoryAgent: reason !== 'no-agent', maxRounds: 2 };
    let checked = false;
    const run = (batch?: BatchTrial) => runNote(file, 'no-candidate', {
      ...(batch ? { batch } : { config }), denied: reason === 'no-grant' ? ['review'] : [],
      async onBoundary(ready) {
        const c = connect(file, ready, config.commander ? 'approval' : undefined);
        try {
          const review = disputed(ready, reason !== 'no-conflict');
          const { target, version, id } = c.context('verify');
          const { calls, memory, trialId } = ready;
          const maxMicros = 100_000;
          c.controls.approve(c.approver, {
            id: 'allow-review', requester: 'helper', operation: 'review', target, version, commandId: id,
            parameterHash: digest(JSON.stringify(review)), maxMicros, expires: calls.book.state(target).plan.solveAt,
          });
          // This prompt was submitted to the Solver but does not occur in the citation.
          if (reason === 'lost-source') calls.book.revoke(target, 'review', digest(note.prompt));
          const issue = () => commander(c.controls, c.bot, '请审校。', { target, version, id, maxMicros, review });
          if (reason === 'disabled') assert.throws(issue, /denied/i);
          else assert.deepEqual(await issue(), { decision: 'denied', replayed: false });
          assert.equal(memory.store.reviews(trialId).length, 0);
          assert.equal(calls.book.attempts(target).length, 1);
          checked = true;
        } finally { c.close(); }
      },
      supplier({ request }) {
        purposes.push(request.purpose);
        return purposes.length === 1 ? tool('ask_memory', { query: '无匹配' }) : answer('停止');
      },
    });
    if (reason === 'blind') {
      const batch = new Batch(file);
      try {
        const variants = [await freezeOfflineVariant('fixture', config)];
        const id = batch.freeze({ tasks: [{ task: note, family: 'local' }], variants, variable: 'commander' });
        assert.equal((await startSyntheticPlan(file, id, 3_500_000, run)).decision, 'done');
      } finally { batch.close(); }
    } else await run();
    assert.deepEqual(purposes, ['main', 'main']);
    assert.ok(checked);
  });
}

for (const change of ['addition', 'before-send', 'before-delivery'] as const) {
  test('T23 T25 a live review binds its original counter-evidence / ' + change, async t => {
    const file = fixture(t);
    let amend!: () => void, stillContested = false, state = '', decision = '';
    const packages: ReviewPackage[] = [];
    const report = await runNote(file, 'no-candidate', {
      config: { maxRounds: 2 },
      async onBoundary(ready) {
        const c = connect(file, ready);
        try {
          const ref = disputed(ready);
          const { memory: { store, reader }, trialId } = ready;
          const original = store.previewConflict(reader, ref)!.pkg;
          amend = () => {
            const replacement = store.propose(reader, {
              kind: 'note', topic: 'room', assertion: '另一项观察', citations: [original.evidence[0]!.citation],
            });
            if (change !== 'addition') store.supersede(trialId, original.conflicts[0]!.entryId,
              { by: 'fixture', reason: '旧反证已撤回', replacement: replacement.id });
            stillContested = store.reviewableConflict(reader, ref);
          };
          const command = { ...c.context('check'), operation: 'review' as const,
            parameter: JSON.stringify(ref), maxMicros: 100_000 };
          const { target, version, id: commandId, maxMicros } = command;
          c.controls.approve(c.approver, {
            id: 'once', requester: 'human', operation: 'review', target, version, commandId, maxMicros,
            expires: ready.calls.book.state(target).plan.solveAt, parameterHash: digest(command.parameter),
          });
          decision = (await c.controls.execute(c.operator, command)).decision;
          state = store.reviews(trialId)[0]!.state;
        } finally { c.close(); }
      },
      probe(phase, request) {
        if (request.purpose === 'review' && phase === (change === 'before-delivery' ? 'reply' : 'permitted')) amend();
      },
      supplier({ request, context }) {
        if (request.purpose === 'review') {
          const pkg = JSON.parse(String(context.messages[0]!.content)) as ReviewPackage;
          packages.push(pkg);
          return { ...answer(JSON.stringify({ verdict: 'supported', citations: [pkg.evidence[0]!.citation], basis: '合成复核' })),
            usage: usage(17) };
        }
        return { ...(context.messages.some(m => m.role === 'toolResult')
          ? answer('停止') : tool('ask_memory', { query: '无匹配' })), usage: usage(5) };
      },
    });
    assert.ok(stillContested && !report.blind && report.execution !== 'unknown');
    assert.equal(packages.length, change === 'before-send' ? 0 : 1);
    assert.doesNotMatch(JSON.stringify(packages), /另一项观察/);
    assert.deepEqual([decision, state], change === 'addition' ? ['done', 'reviewed'] : ['unknown', 'failed']);
    assert.deepEqual([report.execution.rounds, report.usage.knownMicros], [2, change === 'before-send' ? 10 : 27]);
  });
}

for (const operation of ['review', 'question'] as const) {
  for (const stage of ['reserved', 'permitted', 'reply', 'settled', 'retry-expiry'] as const) {
    test('T32 T43 lost command authority stops only the auxiliary request / ' + operation + ' / ' + stage, async t => {
      const file = fixture(t);
      const purposes: string[] = [];
      const retry = stage === 'settled' || stage === 'retry-expiry';
      const submitted = retry || stage === 'reply';
      const question = { operator: 'human', action: 'check', question: '当前进度如何？' };
      let interrupt: (() => void) | undefined, checked = false, clock = Date.now();
      const report = await runNote(file, 'no-candidate', {
        now: () => clock,
        config: { maxRounds: 2, questions: operation === 'question' },
        retry: { max: 1, waitMs: 100, faults: ['busy'] }, questions: [question],
        async onBoundary(ready) {
          let now = Date.now();
          const c = connect(file, ready, undefined, () => now);
          const other = connect(file, ready, undefined, () => now);
          try {
            const parameter = operation === 'review' ? JSON.stringify(disputed(ready)) : question.question;
            const command = { ...c.context(question.action), operation, parameter, maxMicros: 200_000 };
            const { target, version, id: commandId, maxMicros } = command;
            const expires = now + 1;
            c.controls.approve(c.approver, {
              id: 'once', requester: 'human', operation, target, version, commandId, expires,
              parameterHash: digest(parameter), maxMicros,
            });
            interrupt = () => {
              if (stage === 'retry-expiry') now = expires;
              else other.controls.revoke(other.approver, 'once');
            };
            const act = () => c.controls.execute(c.operator, command);
            assert.deepEqual(await act(), { decision: 'unknown', replayed: false });
            assert.deepEqual(await act(), { decision: 'unknown', replayed: true });
            const attempts = ready.calls.book.attempts(target).filter(a => a.purpose === operation);
            assert.equal(attempts.length, 1);
            const [attempt] = attempts;
            assert.equal(attempt?.stage, submitted ? 'settled' : 'released');
            assert.equal(attempt?.retryAt, undefined);
            assert.equal(attempt?.delivered, undefined);
            if (operation === 'review') assert.equal(ready.memory.store.reviews(ready.trialId)[0]?.state, 'failed');
            checked = true;
          } finally { other.close(); c.close(); }
        },
        probe(phase, attempt) {
          if (attempt.purpose !== operation || attempt.index !== 0 || phase !== (retry ? 'settled' : stage)) return;
          if (retry) queueMicrotask(() => { clock += 100; interrupt!(); });
          else interrupt!();
        },
        supplier({ request }) {
          purposes.push(request.purpose);
          if (request.purpose === operation) {
            const reply = operation === 'review' ? { verdict: 'unsupported', citations: [], basis: '合成复核' } : '进度';
            return { ...answer(JSON.stringify(reply)), usage: usage(9), ...(retry && { transient: 'busy' as const }) };
          }
          return { ...(purposes.length === 1 ? tool('ask_memory', { query: '无匹配' }) : answer('停止')), usage: usage(5) };
        },
      });
      assert.deepEqual(purposes, submitted ? ['main', operation, 'main'] : ['main', 'main']);
      assert.ok(checked && !report.blind && report.execution !== 'unknown');
      assert.deepEqual([report.execution.rounds, report.usage.pending, report.usage.knownMicros], [2, 0, submitted ? 19 : 10]);
    });
  }
}

test('T14 T32 Commander requests one live pause and resume across reconnects with no duplicate Pi charge', async t => {
  const file = fixture(t);
  const epochs: number[] = [], purposes: string[] = [];
  let checked = false;
  const report = await runNote(file, 'accepted', {
    config: { commander: true, maxRounds: 2 },
    onBind: ready => { epochs.push(ready.calls.binding.epoch); },
    async onBoundary(ready) {
      if (ready.calls.binding.epoch !== 1) return;
      const c = connect(file, ready, 'approval');
      try {
        assert.deepEqual(c.issue('请查看当前任务的运行状态。', 'query'), { phase: 'running', blind: false });
        assert.deepEqual(await c.issue('请暂停当前任务。', 'pause'), { decision: 'approval_required', replayed: false });
        assert.ok(c.approve('pause'));
        assert.deepEqual(await c.issue('暂停', 'pause'), { decision: 'requested', replayed: false });
      } finally { c.close(); }
    },
    async onPaused(ready) {
      const c = connect(file, ready, 'approval');
      try {
        assert.deepEqual(c.issue('这个任务的进度怎么样？', 'query'), { phase: 'paused', blind: false });
        assert.deepEqual(await c.issue('麻烦帮我暂停当前任务。', 'pause'), { decision: 'requested', replayed: true });
        assert.ok(c.approve('resume'));
        assert.deepEqual(await c.issue('请恢复当前任务。', 'resume'), { decision: 'requested', replayed: false });
        assert.deepEqual(await c.issue('恢复', 'resume'), { decision: 'requested', replayed: true });
        assert.deepEqual(c.history().map(e => e.name),
          ['approval_required', 'approved', 'accepted', 'requested', 'approved', 'accepted', 'requested']);
        checked = true;
      } finally { c.close(); }
    },
    supplier: ({ request }) => {
      purposes.push(request.purpose);
      const response = purposes.length === 1 ? tool('ask_memory', { query: '确认' }) : tool('ctf_submit', { candidate: 'B 室' });
      return { ...response, usage: usage(19) };
    },
  });
  assert.ok(checked && !report.blind && report.execution !== 'unknown');
  assert.equal(report.outcome, 'solved');
  assert.deepEqual(epochs, [1, 2]);
  assert.deepEqual(purposes, ['main', 'main']);
  assert.deepEqual([report.execution.rounds, report.usage.requests, report.usage.knownMicros], [2, 2, 38]);
  assert.equal(report.cleanup, 'released');
});

for (const mode of [undefined, 'approval', 'autonomous'] as const) {
  test('T12 T32 operator can stop a blind trial without Commander approval / ' + (mode ?? 'off'), async t => {
    const file = fixture(t);
    const batch = new Batch(file);
    try {
      const variant = await freezeOfflineVariant('fixture', { commander: !!mode });
      const id = batch.freeze({ tasks: [{ task: note, family: 'local' }], variants: [variant], variable: 'commander' });
      let checked = false, calls = 0;
      const action = await startSyntheticPlan(file, id, 3_500_000, trial => runNote(file, 'accepted', {
        batch: trial,
        async onReady(ready) {
          const c = connect(file, ready, mode);
          try {
            if (mode) {
              assert.deepEqual(c.issue('查询状态', 'status'), { phase: 'running', blind: true });
              assert.throws(c.history, /blind/i);
              assert.deepEqual(await c.issue('请取消当前任务。', 'cmd-stop'), {
                decision: mode === 'approval' ? 'approval_required' : 'denied', replayed: false,
              });
            } else assert.throws(() => c.issue('请取消当前任务。', 'cmd-stop'), /denied/i);
            assert.deepEqual(await c.stop(), { decision: 'done', replayed: false });
            assert.deepEqual(await c.stop(), { decision: 'done', replayed: true });
            checked = true;
          } finally { c.close(); }
        },
        supplier() { ++calls; return tool('ctf_submit', { candidate: 'B 室' }); },
      }));
      assert.equal(action.decision, 'done');
      assert.ok(checked);
      assert.equal(calls, 0);
      batch.reveal(id);
      const report = batch.report(id);
      assert.ok(!report.blind);
      const { trials: [trial], scores } = report.variants[0]!;
      assert.deepEqual([trial?.outcome, trial?.cleanup, scores.allKnownMicros], ['cancelled', 'released', 0]);
    } finally { batch.close(); }
  });
}

test('T27 T33 read-only dashboard discloses limits, measured phases and unsettled usage only after reveal', async t => {
  const file = fixture(t);
  const variant = await freezeOfflineVariant('visible-after-reveal', {
    intentView: true, maxCostUsd: 1.25, maxRounds: 2, maxTokens: 100_000, maxOutputTokens: 512,
  });
  const batch = new Batch(file);
  const reader = new Batch(file, { readOnly: true });
  try {
    const id = batch.freeze({
      tasks: [{ task: note, family: 'local' }], variants: [variant], variable: 'intentView',
      maxMicros: 2_000_000, sharedMicros: 3_000_000,
    });
    const action = await startSyntheticPlan(file, id, 3_000_000, trial => runNote(file, 'accepted', {
      batch: trial,
      supplier: () => ({ ...tool('ctf_submit', { candidate: 'B 室' }), usage: null }),
    }));
    assert.equal(action.decision, 'done');
    const hidden = dashboard(reader.report(id));
    assert.match(hidden, /盲测尚未揭晓/);
    assert.doesNotMatch(hidden, /visible-after-reveal|intentView|模拟成绩|预算|阶段用时|用途|待核对|faux|\$/);
    batch.reveal(id);
    const report = reader.report(id);
    assert.ok(!report.blind);
    const scores = report.variants[0]!.scores;
    assert.equal(scores.cost.pending, 1);
    const html = dashboard(report);
    assert.equal(dashboard(reader.report(id)), html);
    assert.match(html, /控制变量.*intentView/);
    assert.match(html, /单次试验上限 \$1\.25/);
    assert.match(html, /每版共享上限 \$3\.00/);
    assert.match(html, /待核对请求<\/dt><dd>1/);
    assert.match(html, /阶段用时/);
    assert.match(html, /用途摘要/);
    assert.match(html, /未结清/);
    assert.ok(html.includes('<th scope="row">求解</th><td>1</td><td>' + scores.times.solving!.total + '</td>'));
    assert.match(html, /<th scope="row">主请求<\/th><td>1<\/td><td>1<\/td><td>1<\/td>/);
    assert.doesNotMatch(html, /<script|<form|note\.txt|会议室|B 室/);
  } finally { reader.close(); batch.close(); }
});
