import assert from 'node:assert/strict';
import { test } from 'node:test';
import { candidateDigest } from '../src/judging.js';
import type { Reader } from '../src/evidence/ledger.js';
import {
  MemoryAgent, type ReviewConfig, type ReviewMeter, type ReviewPackage, type ReviewReply, type Reviewer, type Usage,
} from '../src/evidence/review.js';
import { noteReviewer } from '../src/offline/evidence-scenario.js';
import { OFFLINE_REVIEW } from '../src/offline/memory-bridge.js';
import { mockReviewer } from '../src/offline/reviewer.js';
import { fullConfig, lab, meter, NOTE, TRIAL } from './evidence-lab.js';
import { HOST, memoryLab, text } from './memory-lab.js';

const supportsAll = [{ when: () => true, verdict: 'supported' as const, basis: 'synthetic rule' }];
const timeoutError = () => new DOMException('review deadline', 'TimeoutError');

function noteLab(t: Parameters<typeof lab>[0]) {
  const l = lab(t);
  const { traceId } = l.record('c-note', 'read_note', { path: 'note.txt' }, NOTE);
  const first = l.cite(l.solver, traceId, 'result', '拟用 A 室');
  const second = l.cite(l.solver, traceId, 'result', '确认改用 B 室');
  const propose = (assertion: string, citations = [second], topic = 'meeting-room') =>
    l.store.propose(l.solver, { kind: 'fact', topic, assertion, citations });
  return Object.assign(l, { traceId, first, second, propose });
}

function customReviewer(fn: (pkg: ReviewPackage, signal: AbortSignal) => Promise<ReviewReply>): Reviewer {
  return { id: 'memory-agent:custom', simulated: true, review: fn };
}

test('T05 malformed reviewer replies (null, primitive, invalid verdict, invalid usage) and finishReview error settle once and fail', async t => {
  const l = noteLab(t);
  const cases: { name: string; reply: () => unknown; expectedReason: string; expectedUsage: Usage | null }[] = [
    { name: 'null reply', reply: () => null, expectedReason: 'invalid_reply', expectedUsage: null },
    { name: 'primitive reply', reply: () => 'supported', expectedReason: 'invalid_reply', expectedUsage: null },
    {
      name: 'invalid verdict with known usage',
      reply: () => ({ verdict: 'maybe', citations: [l.second], basis: 'bad verdict', usage: { input: 40, output: 10 }, simulated: true }),
      expectedReason: 'invalid_reply',
      expectedUsage: { input: 40, output: 10 },
    },
    {
      name: 'invalid usage negative input',
      reply: () => ({ verdict: 'supported', citations: [l.second], basis: 'ok', usage: { input: -1, output: 5 }, simulated: true }),
      expectedReason: 'invalid_reply',
      expectedUsage: null,
    },
    {
      name: 'invalid usage float output',
      reply: () => ({ verdict: 'supported', citations: [l.second], basis: 'ok', usage: { input: 10, output: 1.5 }, simulated: true }),
      expectedReason: 'invalid_reply',
      expectedUsage: null,
    },
    {
      name: 'invalid usage non-object',
      reply: () => ({ verdict: 'supported', citations: [l.second], basis: 'ok', usage: '10', simulated: true }),
      expectedReason: 'invalid_reply',
      expectedUsage: null,
    },
    {
      name: 'invalid citations shape',
      reply: () => ({ verdict: 'supported', citations: 'not-array', basis: 'ok', usage: { input: 12, output: 3 }, simulated: true }),
      expectedReason: 'invalid_citations',
      expectedUsage: { input: 12, output: 3 },
    },
    {
      name: 'non-boolean simulated',
      reply: () => ({ verdict: 'supported', citations: [l.second], basis: 'ok', usage: null, simulated: 'yes' }),
      expectedReason: 'invalid_reply',
      expectedUsage: null,
    },
    {
      name: 'throwing usage getter',
      reply: () => ({ get usage() { throw new Error('hostile getter'); } }),
      expectedReason: 'invalid_reply',
      expectedUsage: null,
    },
  ];

  for (const c of cases) {
    const m = meter();
    const reviewer = customReviewer(async () => c.reply() as ReviewReply);
    const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer, meter: m });
    const claim = l.propose(`畸形回复：${c.name}`);
    const { request } = agent.request(TRIAL, claim.id, { requester: 'worker:w1' });
    const result = await agent.process(TRIAL, request.id);
    assert.equal(result.state, 'failed', c.name);
    assert.equal(result.reason, c.expectedReason, c.name);
    assert.equal(l.store.review(TRIAL, request.id).state, 'failed', c.name);
    assert.equal(m.settled.length, 1, c.name);
    assert.deepEqual(m.settled[0]?.usage, c.expectedUsage, c.name);
    assert.equal(l.store.entry(l.solver, 'query', claim.id)?.status, 'inferred', c.name);
  }

  // Synchronous throw from reviewer.review settles once with unknown usage and fails.
  const syncMeter = meter();
  const syncThrower: Reviewer = {
    id: 'memory-agent:sync-throw',
    simulated: true,
    review() { throw new Error('sync boom'); },
  };
  const syncAgent = new MemoryAgent(l.store, { config: fullConfig, reviewer: syncThrower, meter: syncMeter });
  const syncClaim = l.propose('同步抛错的 B 室');
  const syncReq = syncAgent.request(TRIAL, syncClaim.id, { requester: 'worker:w1' }).request;
  const syncRes = await syncAgent.process(TRIAL, syncReq.id);
  assert.deepEqual([syncRes.state, syncRes.reason], ['failed', 'reviewer_error']);
  assert.equal(syncMeter.settled.length, 1);
  assert.equal(syncMeter.settled[0]?.usage, null);

  // finishReview throwing must not leave the request stuck in reviewing or settle twice.
  const finishMeter = meter();
  const goodReviewer = mockReviewer({ rules: supportsAll, usage: { input: 25, output: 8 } });
  const finishAgent = new MemoryAgent(l.store, { config: fullConfig, reviewer: goodReviewer, meter: finishMeter });
  const finishClaim = l.propose('finishReview 抛错的 B 室');
  const finishReq = finishAgent.request(TRIAL, finishClaim.id, { requester: 'worker:w1' }).request;
  const stub = t.mock.method(l.store, 'finishReview', () => { throw new Error('synthetic finish failure'); });
  try {
    const finishRes = await finishAgent.process(TRIAL, finishReq.id);
    assert.deepEqual([finishRes.state, finishRes.reason], ['failed', 'finish_error']);
  } finally {
    stub.mock.restore();
  }
  assert.equal(l.store.review(TRIAL, finishReq.id).state, 'failed');
  assert.equal(finishMeter.settled.length, 1);
  assert.deepEqual(finishMeter.settled[0]?.usage, { input: 25, output: 8 });
  assert.equal(l.store.entry(l.solver, 'query', finishClaim.id)?.status, 'inferred');
});

test('T05 concurrent process + handoff aborts the underlying reviewer and settles before handoff returns', async t => {
  const l = noteLab(t);
  let reviewerSignal: AbortSignal | undefined;
  let calls = 0;
  const reviewer = customReviewer(async (_pkg, signal) => {
    calls++;
    reviewerSignal = signal;
    // Deliberately ignore signal to verify handoff still aborts, settles and completes.
    return await new Promise<ReviewReply>(() => {});
  });
  const m = meter();
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer, meter: m });
  const claim = l.propose('并发交接超时的 B 室');
  const { request } = agent.request(TRIAL, claim.id, { requester: 'worker:w1' });

  // Start processing first without a deadline, then join via handoff with a deadline.
  const running = agent.process(TRIAL, request.id);
  assert.equal(l.store.review(TRIAL, request.id).state, 'reviewing');
  assert.equal(calls, 1);

  const deadline = new AbortController();
  const handing = agent.handoff(l.solver, 'compaction', { requests: [request.id], deadline: deadline.signal });
  deadline.abort();
  const { brief, unreviewed } = await handing;

  // Immediately upon handoff returning: reviewer signal aborted, meter already settled, store timed_out.
  assert.equal(reviewerSignal?.aborted, true, 'underlying reviewer signal must be aborted');
  assert.equal(m.settled.length, 1, 'meter must be settled before handoff returns');
  assert.equal(m.settled[0]?.usage, null);
  assert.equal(l.store.review(TRIAL, request.id).state, 'timed_out');
  assert.deepEqual(unreviewed, [request.id]);
  assert.equal(brief.pendingReviews, 0);

  const fromProcess = await running;
  assert.equal(fromProcess.state, 'timed_out');

  // Calling process again reads store state (inflight cleared, no leaked promise or extra call).
  const after = await agent.process(TRIAL, request.id);
  assert.equal(after.state, 'timed_out');
  assert.equal(calls, 1);
});

test('T03 T04 cross-trial process does not leak another trial inflight result or abort it', async t => {
  const l = noteLab(t);
  l.store.registerTrial({ trialId: 'trial-other', jobId: 'job-other' });
  const gate = Promise.withResolvers<void>();
  let signalA: AbortSignal | undefined;
  const reviewer = customReviewer(async (pkg, signal) => {
    signalA = signal;
    await gate.promise;
    return {
      verdict: 'supported', citations: pkg.evidence.map(e => e.citation),
      basis: 'ok', usage: { input: 10, output: 5 }, simulated: true,
    };
  });
  const m = meter();
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer, meter: m });
  const claim = l.propose('跨试验隔离的 B 室');
  const { request } = agent.request(TRIAL, claim.id, { requester: 'worker:w1' });

  const runningA = agent.process(TRIAL, request.id);
  const otherAbort = new AbortController();
  await assert.rejects(agent.process('trial-other', request.id, otherAbort.signal), /Unknown review request for this trial/);
  otherAbort.abort();
  assert.equal(signalA?.aborted, false, 'other trial signal must not abort trial A');

  gate.resolve();
  const doneA = await runningA;
  assert.equal(doneA.trialId, TRIAL);
  assert.equal(doneA.state, 'reviewed');
  assert.equal(m.settled.length, 1);
});

test('T05 pre-aborted signals end immediately without hanging', async t => {
  const l = noteLab(t);
  const m = meter();
  let calls = 0;
  const hanging = customReviewer(async () => {
    calls++;
    return await new Promise<ReviewReply>(() => {});
  });
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: hanging, meter: m });

  const reqTimeout = agent.request(TRIAL, l.propose('预超时信号 B 室').id, { requester: 'worker:w1' }).request;
  const resTimeout = await agent.process(TRIAL, reqTimeout.id, AbortSignal.abort(timeoutError()));
  assert.deepEqual([resTimeout.state, resTimeout.reason], ['timed_out', 'review_timeout']);

  const reqCancel = agent.request(TRIAL, l.propose('预取消信号 B 室').id, { requester: 'worker:w1' }).request;
  const resCancel = await agent.process(TRIAL, reqCancel.id, AbortSignal.abort());
  assert.deepEqual([resCancel.state, resCancel.reason], ['failed', 'cancelled']);
  assert.deepEqual([calls, m.reserved.length], [0, 0]);

  // Direct untilAborted edge case: signal aborts synchronously inside reviewer.review before returning a hanging promise.
  const controller = new AbortController();
  const syncAbortReviewer = customReviewer(() => {
    controller.abort();
    return new Promise<ReviewReply>(() => {});
  });
  const m2 = meter();
  const agent2 = new MemoryAgent(l.store, { config: fullConfig, reviewer: syncAbortReviewer, meter: m2 });
  const reqSync = agent2.request(TRIAL, l.propose('同步中止 B 室').id, { requester: 'worker:w1' }).request;
  const resSync = await agent2.process(TRIAL, reqSync.id, controller.signal);
  assert.deepEqual([resSync.state, resSync.reason], ['failed', 'cancelled']);
  assert.equal(m2.settled.length, 1);
  assert.equal(m2.settled[0]?.usage, null);

  // Handoff with an already-aborted deadline aborts and settles an already in-flight review immediately.
  const m3 = meter();
  const agent3 = new MemoryAgent(l.store, { config: fullConfig, reviewer: hanging, meter: m3 });
  const reqLive = agent3.request(TRIAL, l.propose('已中止交接 B 室').id, { requester: 'worker:w1' }).request;
  const live = agent3.process(TRIAL, reqLive.id);
  const { unreviewed } = await agent3.handoff(l.solver, 'cleanroom', { requests: [reqLive.id], deadline: AbortSignal.abort() });
  assert.deepEqual(unreviewed, [reqLive.id]);
  assert.equal(m3.settled.length, 1);
  assert.equal(m3.settled[0]?.usage, null);
  assert.equal((await live).state, 'timed_out');
});

test('T05 default timeoutMs aborts an un-signaled hanging review as timed_out with fake timers', async t => {
  const l = noteLab(t);
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let reviewerSignal: AbortSignal | undefined;
  const reviewer = customReviewer(async (_pkg, signal) => {
    reviewerSignal = signal;
    return await new Promise<ReviewReply>(() => {});
  });
  const m = meter();
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer, meter: m, timeoutMs: 500 });
  const claim = l.propose('默认超时的 B 室');
  const { request } = agent.request(TRIAL, claim.id, { requester: 'worker:w1' });

  const running = agent.process(TRIAL, request.id);
  t.mock.timers.tick(499);
  assert.equal(reviewerSignal?.aborted, false);
  assert.equal(l.store.review(TRIAL, request.id).state, 'reviewing');

  t.mock.timers.tick(1);
  const result = await running;
  assert.equal(reviewerSignal?.aborted, true);
  assert.deepEqual([result.state, result.reason], ['timed_out', 'review_timeout']);
  assert.equal(m.settled.length, 1);
  assert.equal(m.settled[0]?.usage, null);
  assert.equal(l.store.entry(l.solver, 'query', claim.id)?.status, 'inferred');

  // A fast review clears its timeout timer on exit without stray aborts.
  const fastReviewer = mockReviewer({ rules: supportsAll });
  const fastMeter = meter();
  const fastAgent = new MemoryAgent(l.store, { config: fullConfig, reviewer: fastReviewer, meter: fastMeter, timeoutMs: 500 });
  const fastClaim = l.propose('快速完成的 B 室');
  const fastReq = fastAgent.request(TRIAL, fastClaim.id, { requester: 'worker:w1' }).request;
  const fastRes = await fastAgent.process(TRIAL, fastReq.id);
  assert.equal(fastRes.state, 'reviewed');
  t.mock.timers.tick(1_000);
  assert.equal(fastMeter.settled.length, 1);
});

test('T07 T23 revived skipped review uses a distinct meter callId per attempt', async t => {
  const l = noteLab(t);
  const seen = new Set<string>();
  const reserved: string[] = [];
  const settledCalls: { id: string; usage: Usage | null }[] = [];
  let deny = true;
  const strictMeter: ReviewMeter = {
    reserve(call) {
      assert.ok(!seen.has(call.id), `duplicate meter callId: ${call.id}`);
      seen.add(call.id);
      reserved.push(call.id);
      return !deny;
    },
    settle(id, usage) { settledCalls.push({ id, usage }); },
    release() {},
  };

  const reviewer = mockReviewer({ rules: supportsAll, usage: { input: 30, output: 10 } });
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer, meter: strictMeter });
  const claim = l.propose('配额恢复后的 B 室');
  const first = agent.request(TRIAL, claim.id, { requester: 'worker:w1' }).request;

  // Attempt 1: quota denied -> skipped
  const skipped1 = await agent.process(TRIAL, first.id);
  assert.deepEqual([skipped1.state, skipped1.reason], ['skipped', 'insufficient_quota']);

  // Attempt 2: revived, still denied -> skipped with a fresh callId
  const revived1 = agent.request(TRIAL, claim.id, { requester: 'worker:w1' });
  assert.deepEqual([revived1.fresh, revived1.request.id, revived1.request.state], [true, first.id, 'pending']);
  const skipped2 = await agent.process(TRIAL, revived1.request.id);
  assert.deepEqual([skipped2.state, skipped2.reason], ['skipped', 'insufficient_quota']);

  // Attempt 3: revived on a new MemoryAgent after clock advances and store reopens -> fresh callId
  l.at(100);
  l.reopen();
  deny = false;
  const agent2 = new MemoryAgent(l.store, { config: fullConfig, reviewer, meter: strictMeter });
  const revived2 = agent2.request(TRIAL, claim.id, { requester: 'worker:w1' });
  assert.deepEqual([revived2.fresh, revived2.request.id, revived2.request.state], [true, first.id, 'pending']);
  const done = await agent2.process(TRIAL, revived2.request.id);
  assert.equal(done.state, 'reviewed');
  assert.equal(reserved.length, 3);
  assert.equal(new Set(reserved).size, 3);
  assert.deepEqual(settledCalls, [{ id: reserved[2]!, usage: { input: 30, output: 10 } }]);
});

test('T19 T23 dispose aborts all in-flight reviews, settles meter, and bridge.close triggers it', async t => {
  const l = noteLab(t);
  const signals: AbortSignal[] = [];
  const reviewer = customReviewer(async (_pkg, signal) => {
    signals.push(signal);
    return await new Promise<ReviewReply>(() => {});
  });
  const m = meter();
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer, meter: m });
  const req1 = agent.request(TRIAL, l.propose('卸载清理 1：B 室').id, { requester: 'worker:w1' }).request;
  const req2 = agent.request(TRIAL, l.propose('卸载清理 2：B 室').id, { requester: 'worker:w1' }).request;

  const p1 = agent.process(TRIAL, req1.id);
  const p2 = agent.process(TRIAL, req2.id);
  assert.equal(signals.length, 2);

  await agent.dispose();
  assert.ok(signals.every(s => s.aborted), 'dispose must abort every in-flight reviewer signal');
  assert.equal(m.settled.length, 2, 'dispose must wait until every in-flight call is settled');
  assert.ok(m.settled.every(s => s.usage === null));
  assert.deepEqual(
    [(await p1).state, (await p2).state, l.store.review(TRIAL, req1.id).state, l.store.review(TRIAL, req2.id).state],
    ['failed', 'failed', 'failed', 'failed'],
  );

  // Post-dispose process never reserves quota or calls reviewer; second dispose is idempotent.
  const req3 = agent.request(TRIAL, l.propose('卸载后不再发起：B 室').id, { requester: 'worker:w1' }).request;
  const res3 = await agent.process(TRIAL, req3.id);
  assert.deepEqual([res3.state, res3.reason, signals.length, m.reserved.length], ['failed', 'cancelled', 2, 2]);
  await agent.dispose();

  // Memory bridge close() aborts and settles in-flight reviews without waiting for a 5s timer.
  let bridgeSignal: AbortSignal | undefined;
  const bridgeReviewer = customReviewer(async (_pkg, signal) => {
    bridgeSignal = signal;
    return await new Promise<ReviewReply>(() => {});
  });
  const ml = await memoryLab(t, { reviewer: bridgeReviewer });
  ml.bind();
  ml.host.add('c-note', 'ctf_material', { name: 'note.txt' }, NOTE);
  await ml.host.within(HOST.runId, () => ml.host.collect());
  const found = JSON.parse(text(await ml.host.within(HOST.runId, () => ml.host.invoke('ask_memory', { query: '确认改用 B 室' })))!);
  const { before: _b, after: _a, ...ptr } = found.slices[0];
  await ml.host.invoke('propose_note', {
    kind: 'fact', topic: 'meeting-room', assertion: '关闭时在途的 B 室', citations: [ptr], verify: false,
  });
  const asked = JSON.parse(text(await ml.host.invoke('ask_memory', { query: '关闭时在途的 B 室' }))!);
  assert.equal(asked.reviews.length, 1);
  assert.equal(asked.reviews[0].state, 'reviewing');
  assert.equal(bridgeSignal?.aborted, false);
  await ml.bridge.close();
  assert.equal(bridgeSignal?.aborted, true);
  const report = ml.evaluation.report(ml.trialId);
  assert.ok(!report.blind);
  assert.deepEqual([report.usage.memoryReviews, report.usage.pending], [1, 1]);
  const reviews = ml.evidence.reviews(ml.trialId);
  assert.equal(reviews.length, 1);
  assert.deepEqual([reviews[0]?.state, reviews[0]?.reason], ['failed', 'cancelled']);
});

test('T23 MemoryAgent.ask reviews only matched branch-local cited inferred entries, dedupes repeats, and respects gate', async t => {
  const l = noteLab(t);
  const { store } = l;
  store.registerBranch({ trialId: TRIAL, workerId: 'w1', branchId: 'b1-clean', workspace: 'ws-1', parent: 'b1' });
  const clean: Reader = { trialId: TRIAL, id: 'solver-clean', workerId: 'w1', branchId: 'b1-clean' };
  const grantId = store.grantAccess(TRIAL, { readerId: 'auditor', audit: true });
  const auditor: Reader = { trialId: TRIAL, id: 'auditor', grantId };

  // Record facts, channel kinds, uncited notes, and worker-scoped entries that must NOT trigger review on ordinary ask.
  store.observe(TRIAL, l.first);
  store.observe(TRIAL, l.second);
  store.propose(l.solver, { kind: 'note', topic: 'meeting-room', assertion: '无引文推测：确认改用 B 室' });
  store.propose(l.solver, { kind: 'hint', topic: 'meeting-room', assertion: '提示：确认改用 B 室', citations: [l.second] });
  store.propose(l.solver, { kind: 'cve_lead', topic: 'meeting-room', assertion: '线索：确认改用 B 室', citations: [l.second] });
  const submit = l.record('c-submit', 'ctf_submit', { candidate: 'synthetic-candidate' }, 'submitted');
  store.propose(l.solver, { kind: 'candidate_flag', topic: 'meeting-room', submission: { id: submit.traceId, digest: candidateDigest('synthetic-candidate') } });

  const reviewer = mockReviewer({
    rules: [{ when: p => p.target.assertion.includes('最后确认的是 B 室'), verdict: 'supported', basis: 'confirmed' }],
  });
  const m = meter();
  const agent = new MemoryAgent(store, { config: fullConfig, reviewer, meter: m });

  // Facts / slices / channel kinds / uncited notes -> zero review requests and zero calls.
  const plain = agent.ask(l.solver, '确认改用 B 室');
  assert.ok(plain.slices.length >= 1 && plain.entries.length >= 1);
  assert.deepEqual(plain.reviews, []);
  assert.deepEqual([reviewer.calls, m.reserved.length, store.reviews(TRIAL).length], [0, 0, 0]);

  // Worker-scoped inferred entry created on b1, queried from another branch b1-clean -> zero calls.
  const workerScoped = store.propose(l.solver, {
    kind: 'fact', topic: 'cross-branch', assertion: '跨分支 worker 级推测：B 室', citations: [l.second], scope: 'worker',
  });
  const fromClean = agent.ask(clean, '跨分支 worker 级推测');
  // Speculation stays on the branch that wrote it (§5.4), so the other branch never sees it.
  assert.ok(!fromClean.entries.some(e => e.id === workerScoped.id));
  assert.deepEqual(fromClean.reviews, []);
  assert.equal(reviewer.calls, 0);

  // Auditor query -> zero calls.
  const fromAudit = agent.ask(auditor, '跨分支 worker 级推测', { purpose: 'audit' });
  assert.deepEqual(fromAudit.reviews, []);
  assert.equal(reviewer.calls, 0);

  // Branch-local cited inferred entry -> supported -> reviewed once; repeated ask does not re-review.
  const supported = l.propose('最后确认的是 B 室');
  const firstAsk = agent.ask(l.solver, '最后确认的是 B 室');
  assert.equal(firstAsk.reviews.length, 1);
  assert.equal(firstAsk.reviews[0]?.entryId, supported.id);
  assert.equal(firstAsk.reviews[0]?.fresh, true);
  // Concurrent repeat while reviewing hits dedupe.
  const duringAsk = agent.ask(l.solver, '最后确认的是 B 室');
  assert.equal(duringAsk.reviews.length, 1);
  assert.equal(duringAsk.reviews[0]?.fresh, false);
  await agent.settled();
  assert.equal(reviewer.calls, 1);
  assert.equal(store.entry(l.solver, 'query', supported.id)?.status, 'verified');
  // After promotion it is a fact, so ask creates no review entry at all.
  const afterAsk = agent.ask(l.solver, '最后确认的是 B 室');
  assert.deepEqual(afterAsk.reviews, []);
  assert.equal(reviewer.calls, 1);

  // Unsupported inferred entry stays inferred, yet repeat ask does NOT re-review the same evidence version.
  const unsupported = l.propose('会议最终在 A 室', [l.first]);
  const askA1 = agent.ask(l.solver, '会议最终在 A 室');
  assert.equal(askA1.reviews.length, 1);
  assert.equal(askA1.reviews[0]?.fresh, true);
  await agent.settled();
  assert.equal(reviewer.calls, 2);
  assert.equal(store.entry(l.solver, 'query', unsupported.id)?.status, 'inferred');
  const askA2 = agent.ask(l.solver, '会议最终在 A 室');
  assert.equal(askA2.reviews.length, 1);
  assert.deepEqual([askA2.reviews[0]?.state, askA2.reviews[0]?.fresh], ['reviewed', false]);
  await agent.settled();
  assert.equal(reviewer.calls, 2);

  // Disabled Memory Agent or missing authorization: zero calls and entry stays inferred.
  for (const [patch, reason] of [
    [{ memoryAgent: false }, 'memory_agent_disabled'],
    [{ authorized: { review: false, dataUse: true } }, 'review_not_authorized'],
    [{ authorized: { review: true, dataUse: false } }, 'data_use_not_authorized'],
  ] as [Partial<ReviewConfig>, string][]) {
    const rev = mockReviewer({ rules: supportsAll });
    const mOff = meter();
    const offAgent = new MemoryAgent(store, { config: { ...fullConfig, ...patch }, reviewer: rev, meter: mOff });
    const claim = l.propose(`禁用条件 ${reason} 下的 B 室`);
    const res = offAgent.ask(l.solver, `禁用条件 ${reason}`);
    assert.equal(res.reviews.length, 1, reason);
    assert.deepEqual([res.reviews[0]?.state, res.reviews[0]?.reason], ['skipped', reason], reason);
    await offAgent.settled();
    assert.deepEqual([rev.calls, mOff.reserved.length], [0, 0], reason);
    assert.equal(store.entry(l.solver, 'query', claim.id)?.status, 'inferred', reason);
  }

  // EvidenceStore.search remains strictly read-only (works on a read-only handle).
  const ro = l.reopen(true);
  assert.ok(ro.search(l.solver, '最后确认的是 B 室').entries.length >= 1);
});

test('T23 memory-bridge ask_memory triggers on-demand review for inferred notes and attaches review states', async t => {
  const reviewer = noteReviewer();
  const ml = await memoryLab(t, { reviewer });
  ml.bind();
  ml.host.add('c-note', 'ctf_material', { name: 'note.txt' }, NOTE);
  await ml.host.within(HOST.runId, () => ml.host.collect());

  // Ordinary query hitting only raw slice -> zero review calls and empty reviews array.
  const rawAsk = JSON.parse(text(await ml.host.within(HOST.runId, () => ml.host.invoke('ask_memory', { query: '确认改用 B 室' })))!);
  assert.deepEqual(rawAsk.reviews, []);
  assert.equal(reviewer.calls, 0);
  const { before: _b, after: _a, ...ptr } = rawAsk.slices[0];

  // Propose without verify -> stays inferred, zero review calls so far.
  const proposed = JSON.parse(text(await ml.host.invoke('propose_note', {
    kind: 'fact', topic: 'meeting-room', assertion: '最后确认的是 B 室', citations: [ptr], verify: false,
  }))!);
  assert.equal(reviewer.calls, 0);

  // Querying that inferred claim triggers on-demand review and returns review status.
  const inferredAsk = JSON.parse(text(await ml.host.invoke('ask_memory', { query: '最后确认的是 B 室' }))!);
  assert.equal(inferredAsk.reviews.length, 1);
  assert.equal(inferredAsk.reviews[0].entryId, proposed.entryId);
  assert.equal(inferredAsk.reviews[0].state, 'reviewing');
  await ml.bridge.settled();
  assert.equal(reviewer.calls, 1);
  assert.equal(ml.evidence.entry(ml.bridge.reader, 'query', proposed.entryId)?.status, 'verified');
  const report = ml.evaluation.report(ml.trialId);
  assert.ok(!report.blind);
  assert.equal(report.usage.memoryReviews, 1);

  // Repeat ask after verification triggers no new review.
  const repeatAsk = JSON.parse(text(await ml.host.invoke('ask_memory', { query: '最后确认的是 B 室' }))!);
  assert.deepEqual(repeatAsk.reviews, []);
  assert.equal(reviewer.calls, 1);

  // Disabled Memory Agent via bridge: ask_memory reports skipped and makes zero calls.
  const offReviewer = noteReviewer();
  const off = await memoryLab(t, { review: { ...OFFLINE_REVIEW, memoryAgent: false }, reviewer: offReviewer });
  off.bind();
  off.host.add('c-note', 'ctf_material', { name: 'note.txt' }, NOTE);
  await off.host.within(HOST.runId, () => off.host.collect());
  const offRaw = JSON.parse(text(await off.host.within(HOST.runId, () => off.host.invoke('ask_memory', { query: '确认改用 B 室' })))!);
  const { before: _b2, after: _a2, ...offPtr } = offRaw.slices[0];
  await off.host.invoke('propose_note', {
    kind: 'fact', topic: 'meeting-room', assertion: '最后确认的是 B 室', citations: [offPtr], verify: false,
  });
  const offAsk = JSON.parse(text(await off.host.invoke('ask_memory', { query: '最后确认的是 B 室' }))!);
  assert.equal(offAsk.reviews.length, 1);
  assert.deepEqual([offAsk.reviews[0].state, offAsk.reviews[0].reason], ['skipped', 'memory_agent_disabled']);
  await off.bridge.settled();
  assert.equal(offReviewer.calls, 0);
});
