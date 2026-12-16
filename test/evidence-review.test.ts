import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { setImmediate as tick } from 'node:timers/promises';
import { test } from 'node:test';
import { candidateDigest } from '../src/judging.js';
import type { Reader } from '../src/evidence/ledger.js';
import { MemoryAgent, type ReviewConfig, type ReviewPackage } from '../src/evidence/review.js';
import { mockReviewer } from '../src/offline/reviewer.js';
import { fullConfig, lab, meter, NOTE, TRIAL } from './evidence-lab.js';

const supportsAll = [{ when: () => true, verdict: 'supported' as const, basis: 'synthetic rule' }];
const timeout = () => new DOMException('review deadline', 'TimeoutError');

function noteLab(t: Parameters<typeof lab>[0]) {
  const l = lab(t);
  const { traceId } = l.record('c-note', 'read_note', { path: 'note.txt' }, NOTE);
  const first = l.cite(l.solver, traceId, 'result', '拟用 A 室');
  const second = l.cite(l.solver, traceId, 'result', '确认改用 B 室');
  const propose = (assertion: string, citations = [second], topic = 'meeting-room') =>
    l.store.propose(l.solver, { kind: 'fact', topic, assertion, citations });
  return Object.assign(l, { traceId, first, second, propose });
}

test('T05 a review timeout, queue timeout or reviewer failure is never a completion', async t => {
  const l = noteLab(t);
  const reviewer = mockReviewer({ behavior: 'hang', rules: supportsAll });
  const m = meter();
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer, meter: m, timeoutMs: 1_000 });
  const claim = l.propose('最后确认的是 B 室');
  const { request } = agent.request(TRIAL, claim.id, { requester: 'worker:w1' });
  const controller = new AbortController();
  const running = agent.process(TRIAL, request.id, controller.signal);
  assert.equal(l.store.review(TRIAL, request.id).state, 'reviewing');
  assert.equal(l.store.render(l.solver, 'compaction').pendingReviews, 1);
  controller.abort(timeout());
  const timedOut = await running;
  assert.deepEqual([timedOut.state, timedOut.reason], ['timed_out', 'review_timeout']);
  assert.deepEqual(m.settled, [{ id: `review:${request.id}`, usage: null }], 'sent call keeps unknown usage');
  assert.equal(l.store.entry(l.solver, 'query', claim.id)?.status, 'inferred');
  const brief = l.store.render(l.solver, 'compaction');
  assert.equal(brief.pendingReviews, 0);
  assert.match(brief.text, /\[推测·未核验\] fact · meeting-room：最后确认的是 B 室/);
  const again = agent.request(TRIAL, claim.id, { requester: 'worker:w1' });
  assert.deepEqual([again.fresh, again.request.id, again.request.state], [false, request.id, 'timed_out']);
  await agent.process(TRIAL, request.id);
  assert.equal(reviewer.calls, 1, 'no re-wake without new material');

  reviewer.setBehavior('reply');
  const queued = agent.request(TRIAL, l.propose('B 室是最终会议室').id, { requester: 'worker:w1' }).request;
  l.at(1_000);
  const stale = await agent.process(TRIAL, queued.id);
  assert.deepEqual([stale.state, stale.reason, reviewer.calls], ['timed_out', 'queue_timeout', 1]);
  assert.ok(m.released.includes(`review:${queued.id}`));

  reviewer.setBehavior('fail');
  const broken = await agent.process(TRIAL, agent.request(TRIAL, l.propose('会议在 B 室').id, { requester: 'worker:w1' }).request.id);
  assert.deepEqual([broken.state, broken.reason], ['failed', 'reviewer_error']);
  assert.ok(l.store.facts(l.solver, 'main').every(f => f.status === 'observed' || f.status === 'verified'));
  assert.ok(!l.store.facts(l.solver, 'main').some(f => f.author.startsWith('worker:')));
});

test('T05 a late verdict on an old revision is audit-only and cannot revive a superseded claim', async t => {
  const l = noteLab(t);
  const held = Promise.withResolvers<void>();
  const reviewer = mockReviewer({ rules: supportsAll, gate: () => held.promise });
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer, meter: meter(), timeoutMs: 1_000 });
  const grantId = l.store.grantAccess(TRIAL, { readerId: 'auditor', audit: true });
  const auditor: Reader = { trialId: TRIAL, id: 'auditor', grantId };

  const claim = l.propose('最后确认的是 B 室');
  const running = agent.process(TRIAL, agent.request(TRIAL, claim.id, { requester: 'worker:w1' }).request.id);
  l.store.supersede(TRIAL, claim.id, { by: 'program', reason: 'replaced by a newer proposal' });
  held.resolve();
  const done = await running;
  assert.deepEqual([done.state, done.outcome?.verdict, done.outcome?.applied, done.outcome?.ignored],
    ['reviewed', 'supported', false, 'target_changed']);
  assert.equal(l.store.entry(auditor, 'audit', claim.id)?.status, 'superseded');
  assert.equal(l.store.entry(l.solver, 'query', claim.id), null);
  assert.throws(() => l.store.restore(TRIAL, claim.id, { by: 'w1', citations: [l.second] }), /new evidence/);
  const restored = l.store.restore(TRIAL, claim.id, { by: 'w1', citations: [l.first] });
  assert.deepEqual([restored.status, restored.rev, restored.relations.restores], ['inferred', 3, 2]);

  const slow = Promise.withResolvers<void>();
  const late = mockReviewer({ rules: supportsAll, gate: () => slow.promise });
  const lateAgent = new MemoryAgent(l.store, { config: fullConfig, reviewer: late, meter: meter(), timeoutMs: 1_000 });
  const other = l.propose('B 室已确认');
  const pending = lateAgent.process(TRIAL, lateAgent.request(TRIAL, other.id, { requester: 'worker:w1' }).request.id);
  l.at(2_000);
  slow.resolve();
  const expired = await pending;
  assert.deepEqual([expired.state, expired.reason], ['timed_out', 'late_result']);
  assert.equal(l.store.entry(l.solver, 'query', other.id)?.status, 'inferred');
  assert.ok(l.store.audit(auditor).events.some(e => e.name === 'review_result_ignored' && e.details.why === 'late_result'));
});

test('T05 revoking evidence after compaction notifies earlier readers; no cache, record or branch restores it', async t => {
  const l = noteLab(t);
  const { store } = l;
  store.registerBranch({ trialId: TRIAL, workerId: 'w1', branchId: 'b1-clean', workspace: 'ws-1', parent: 'b1' });
  store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace: 'ws-2' });
  const clean: Reader = { trialId: TRIAL, id: 'solver-clean', workerId: 'w1', branchId: 'b1-clean' };
  const peer: Reader = { trialId: TRIAL, id: 'peer', workerId: 'w2', branchId: 'b2' };
  const fact = store.share(TRIAL, store.observe(TRIAL, l.second).id, 'test');

  const firstDelta = store.issueBrief(l.solver, 'main');
  assert.ok(firstDelta.entries.some(r => r.id === fact.id));
  store.markBrief(TRIAL, firstDelta.id!, 'submitted');
  assert.ok(!store.render(l.solver, 'main').entries.some(r => r.id === fact.id), 'delta does not repeat');
  const compaction = store.issueBrief(l.solver, 'compaction');
  const peerBrief = store.issueBrief(peer, 'peer');
  store.markBrief(TRIAL, peerBrief.id!, 'submitted');
  store.markBrief(TRIAL, peerBrief.id!, 'unknown');
  assert.ok(compaction.entries.some(r => r.id === fact.id) && peerBrief.entries.some(r => r.id === fact.id));

  store.withdrawTrace(TRIAL, l.traceId, 'material owner withdrew consent');
  for (const reader of [l.solver, peer]) {
    assert.ok(store.notices(reader).some(n => n.entryId === fact.id && n.reason === 'basis_withdrawn'), reader.id);
  }
  const delta = store.issueBrief(l.solver, 'main');
  assert.match(delta.text.split('\n')[2]!, new RegExp(`^! 撤销 条目 ${fact.id} `));
  store.markBrief(TRIAL, delta.id!, 'submitted');
  assert.equal(store.render(l.solver, 'main').notices.length, 1, 'submitted is not delivery; the notice repeats');
  store.markBrief(TRIAL, delta.id!, 'visible');
  assert.equal(store.render(l.solver, 'main').notices.length, 0, 'notice delivered once visible');

  const check = () => {
    assert.equal(l.store.cachedBrief(l.solver, 'compaction'), null);
    const replay = l.store.rerender(l.solver, compaction.id!);
    assert.ok(!replay.entries.some(r => r.id === fact.id) && replay.dropped === compaction.entries.length);
    assert.ok(!l.store.rerender(peer, peerBrief.id!).entries.some(r => r.id === fact.id));
    for (const [reader, purpose] of [[l.solver, 'main'], [l.solver, 'compaction'], [clean, 'cleanroom'], [peer, 'peer']] as const) {
      assert.ok(!l.store.render(reader, purpose).entries.some(r => r.id === fact.id), purpose);
      assert.equal(l.store.entry(reader, purpose, fact.id), null, purpose);
    }
    assert.deepEqual(l.store.search(l.solver, '确认改用'), { entries: [], slices: [] });
  };
  check();
  assert.throws(() => store.share(TRIAL, fact.id, 'test'), /Only applicable/);
  assert.throws(() => l.propose('仍是 B 室'), /review_restricted/);
  l.reopen();
  check();
});

test('T05 handoff waits only for its own reviews until the deadline, then uses the latest valid ledger', async t => {
  const l = noteLab(t);
  const held = Promise.withResolvers<void>();
  const reviewer = mockReviewer({
    rules: supportsAll, gate: pkg => pkg.target.assertion.includes('慢') ? held.promise : Promise.resolve(),
  });
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer, meter: meter() });
  const fast = agent.request(TRIAL, l.propose('最后确认的是 B 室').id, { requester: 'worker:w1' }).request;
  const slow = agent.request(TRIAL, l.propose('慢审：B 室为最终').id, { requester: 'worker:w1' }).request;
  const unrelated = agent.request(TRIAL, l.propose('与交接无关的 B 室断言').id, { requester: 'worker:w1' }).request;
  const deadline = new AbortController();
  const handing = agent.handoff(l.solver, 'compaction', { requests: [fast.id, slow.id], deadline: deadline.signal });
  await tick();
  deadline.abort();
  const { brief, unreviewed } = await handing;
  assert.deepEqual(unreviewed, [slow.id]);
  assert.equal(l.store.review(TRIAL, slow.id).state, 'timed_out');
  assert.equal(l.store.review(TRIAL, unrelated.id).state, 'pending');
  assert.equal(reviewer.calls, 2);
  assert.equal(brief.pendingReviews, 1);
  assert.match(brief.text, /\[已核验\] fact · meeting-room：最后确认的是 B 室/);
  assert.match(brief.text, /\[推测·未核验\] fact · meeting-room：慢审：B 室为最终/);
  held.resolve();
  await tick();
  assert.equal(l.store.review(TRIAL, slow.id).state, 'timed_out');
});

test('T23 default-on review: ordinary queries make no call; one promotion is reviewed once and metered', async t => {
  const l = noteLab(t);
  const { store } = l;
  store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace: 'ws-1' });
  const peer: Reader = { trialId: TRIAL, id: 'peer', workerId: 'w2', branchId: 'b2' };
  const reviewer = mockReviewer({ rules: supportsAll, usage: { input: 120, output: 30 } });
  const m = meter();
  const config: ReviewConfig = { isolation: true, cancellation: true, metering: true, authorized: { review: true, dataUse: true } };
  const agent = new MemoryAgent(store, { config, reviewer, meter: m });

  const candidate = 'synthetic-candidate-not-public';
  const submit = l.record('c-submit', 'ctf_submit', { candidate }, 'submitted');
  store.propose(l.solver, { kind: 'candidate_flag', topic: 'candidate', submission: { id: submit.traceId, digest: candidateDigest(candidate) } });
  store.propose(peer, { kind: 'note', topic: 'meeting-room', assertion: '他人私有推测：会议在 C 室' });
  store.observe(TRIAL, l.first);
  const claim = l.propose('最后确认的是 B 室');
  store.search(l.solver, 'B 室');
  store.readTrace(l.solver, 'query', { traceId: l.traceId, version: 1, field: 'result' });
  store.locate(l.solver, 'query', l.second);
  store.render(l.solver, 'main');
  store.issueBrief(l.solver, 'compaction');
  store.entry(l.solver, 'query', claim.id);
  assert.deepEqual([reviewer.calls, m.reserved.length], [0, 0]);

  const first = agent.request(TRIAL, claim.id, { requester: 'worker:w1' });
  assert.deepEqual([first.fresh, first.request.state, first.nonconforming], [true, 'pending', false]);
  const done = await agent.process(TRIAL, first.request.id);
  assert.equal(done.state, 'reviewed');
  assert.deepEqual(m.reserved, [{ id: `review:${done.id}`, purpose: 'review', upperBound: { input: 8_000, output: 1_000 } }]);
  assert.deepEqual(m.settled, [{ id: `review:${done.id}`, usage: { input: 120, output: 30 } }]);
  const again = agent.request(TRIAL, claim.id, { requester: 'worker:w1', rev: first.request.rev });
  assert.deepEqual([again.fresh, again.request.id, again.request.state], [false, done.id, 'reviewed']);
  await agent.process(TRIAL, again.request.id);
  assert.equal(reviewer.calls, 1);

  const pkg = reviewer.packages[0]!;
  assert.deepEqual(Object.keys(pkg).sort(), ['conflicts', 'evidence', 'requestId', 'target', 'trigger']);
  assert.deepEqual(JSON.parse(JSON.stringify(pkg)), pkg, 'plain data only, no handles');
  assert.deepEqual(pkg.evidence.map(e => [e.slice, e.before, e.after]), [['确认改用 B 室', '拟用 A 室\n', '']]);
  assert.doesNotMatch(JSON.stringify(pkg), /C 室|synthetic-candidate/);
  assert.ok(!readFileSync(l.file).includes(candidate), 'candidate plaintext never reaches the evidence file');

  const selfReview = new MemoryAgent(store, { config, reviewer: mockReviewer({ id: 'worker:w1' }), meter: meter() });
  const own = selfReview.request(TRIAL, l.propose('B 室是确认结果').id, { requester: 'worker:w1' });
  assert.deepEqual([own.request.state, own.request.reason], ['skipped', 'reviewer_not_independent']);
});

test('T23 disabled, missing isolation, authorization or quota: zero calls and the proposal stays unreviewed', async t => {
  const l = noteLab(t);
  const cases: [Partial<ReviewConfig>, string][] = [
    [{ memoryAgent: false }, 'memory_agent_disabled'],
    [{ isolation: false }, 'isolation_unavailable'],
    [{ cancellation: false }, 'cancellation_unavailable'],
    [{ metering: false }, 'metering_unavailable'],
    [{ authorized: { review: false, dataUse: true } }, 'review_not_authorized'],
    [{ authorized: { review: true, dataUse: false } }, 'data_use_not_authorized'],
  ];
  for (const [patch, reason] of cases) {
    const reviewer = mockReviewer({ rules: supportsAll });
    const m = meter();
    const agent = new MemoryAgent(l.store, { config: { ...fullConfig, ...patch }, reviewer, meter: m });
    const claim = l.propose(`最后确认的是 B 室（${reason}）`);
    const { request } = agent.request(TRIAL, claim.id, { requester: 'worker:w1' });
    const after = await agent.process(TRIAL, request.id);
    assert.deepEqual([request.state, request.reason, after.state], ['skipped', reason, 'skipped'], reason);
    assert.deepEqual([reviewer.calls, m.reserved.length], [0, 0], reason);
    assert.equal(l.store.entry(l.solver, 'query', claim.id)?.status, 'inferred', reason);
  }
  const strict = new MemoryAgent(l.store, {
    config: { ...fullConfig, isolation: false, requireIndependentReview: true }, reviewer: mockReviewer(), meter: meter(),
  });
  assert.equal(strict.request(TRIAL, l.propose('严格要求审校的 B 室').id, { requester: 'worker:w1' }).nonconforming, true);

  const reviewer = mockReviewer({ rules: supportsAll });
  const broke = meter({ deny: true });
  const claim = l.propose('额度不足时的 B 室');
  const poor = new MemoryAgent(l.store, { config: fullConfig, reviewer, meter: broke });
  const skipped = await poor.process(TRIAL, poor.request(TRIAL, claim.id, { requester: 'worker:w1' }).request.id);
  assert.deepEqual([skipped.state, skipped.reason, reviewer.calls, broke.settled.length], ['skipped', 'insufficient_quota', 0, 0]);
  assert.equal(l.store.entry(l.solver, 'query', claim.id)?.status, 'inferred');
  // Skipped is not done: once quota exists, the same request is revived and reviewed once.
  const rich = new MemoryAgent(l.store, { config: fullConfig, reviewer, meter: meter() });
  const revived = rich.request(TRIAL, claim.id, { requester: 'worker:w1' });
  assert.deepEqual([revived.fresh, revived.request.id, revived.request.state], [true, skipped.id, 'pending']);
  await rich.process(TRIAL, revived.request.id);
  assert.deepEqual([reviewer.calls, l.store.entry(l.solver, 'query', claim.id)?.status], [1, 'verified']);
});
