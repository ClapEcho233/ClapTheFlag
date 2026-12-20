import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { toSnapshot } from '../src/evidence/capture.js';
import type { Reader } from '../src/evidence/ledger.js';
import { MemoryAgent, type ReviewPackage, type Reviewer } from './evidence-legacy.js';
import { sha256, type TraceCitation } from '../src/evidence/traces.js';
import { mockReviewer } from './evidence-reviewer.js';
import { fullConfig, lab, meter, NOTE, settled, TRIAL } from './evidence-lab.js';

// Synthetic material only. Each test names the defect it pins down; all fail on the pre-fix store.
const supportsAll = [{ when: () => true, verdict: 'supported' as const, basis: 'synthetic rule' }];
const peerHost = { runId: 'run-2', agentSessionId: 'session-2' };

function noteLab(t: Parameters<typeof lab>[0], options: { retainUntil?: number } = {}) {
  const l = lab(t);
  const { traceId } = l.record('c-note', 'read_note', { path: 'note.txt' }, NOTE, options);
  const first = l.cite(l.solver, traceId, 'result', '拟用 A 室');
  const second = l.cite(l.solver, traceId, 'result', '确认改用 B 室');
  return Object.assign(l, { traceId, first, second });
}

// A second Worker on its own branch, by default in the same workspace so only ownership differs.
function addPeer(l: ReturnType<typeof lab>, workspace = 'ws-1', grantId?: string) {
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b2', ...peerHost });
  const peer: Reader = { trialId: TRIAL, id: 'peer', workerId: 'w2', branchId: 'b2', ...(grantId ? { grantId } : {}) };
  return peer;
}

function contradicting(pick: (pkg: ReviewPackage) => TraceCitation[]) {
  const packages: ReviewPackage[] = [];
  const reviewer: Reviewer = {
    id: 'memory-agent:contradict', simulated: true,
    async review(pkg) {
      packages.push(structuredClone(pkg));
      return { verdict: 'contradicted', citations: pick(pkg), basis: 'synthetic counter-evidence', usage: { input: 1, output: 1 }, simulated: true };
    },
  };
  return Object.assign(reviewer, { packages });
}

const auditorOf = (l: ReturnType<typeof lab>): Reader =>
  ({ trialId: TRIAL, id: 'auditor', grantId: l.store.grantAccess(TRIAL, { readerId: 'auditor', audit: true }) });

test('T04 T23 hint, cve_lead and candidate_flag cannot be promoted through a contest and a conflict review', t => {
  const l = noteLab(t);
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });
  const submit = l.record('c-submit', 'ctf_submit', { candidate: 'synthetic' }, 'submitted');
  const channel = [
    l.store.propose(l.solver, { kind: 'cve_lead', topic: 'svc', assertion: '参考线索：可能对应虚构编号 X-1', citations: [l.second] }),
    l.store.propose(l.solver, { kind: 'hint', topic: 'svc', assertion: '提示：看第二行', citations: [l.second] }),
    l.store.propose(l.solver, { kind: 'candidate_flag', topic: 'cand', submission: { id: submit.traceId, digest: sha256('synthetic') } }),
  ];
  for (const entry of channel) {
    l.store.contest(TRIAL, entry.id, { by: 'program', reason: 'synthetic conflict' });
    assert.throws(() => agent.request(TRIAL, entry.id, { requester: 'worker:w1', trigger: 'conflict' }), /never promoted/, entry.kind);
    assert.equal(l.store.reviews(TRIAL).length, 0, entry.kind);
  }
});

test('T05 a conflict review in flight cannot write verified once its basis is tainted, withdrawn or expired', async t => {
  for (const [label, spoil, why] of [
    ['taint', (l: ReturnType<typeof noteLab>) => l.store.taintTrace(TRIAL, l.traceId, 'synthetic injection'), 'basis_tainted'],
    ['withdraw', (l: ReturnType<typeof noteLab>) => l.store.withdrawTrace(TRIAL, l.traceId, 'synthetic withdrawal'), 'basis_restricted'],
    ['expire', (l: ReturnType<typeof noteLab>) => l.at(5_000), 'basis_restricted'],
  ] as const) {
    const l = noteLab(t, { retainUntil: 5_000 });
    const held = Promise.withResolvers<void>();
    const reviewer = mockReviewer({ rules: supportsAll, gate: () => held.promise });
    const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer, meter: meter() });
    const claim = l.store.propose(l.solver, { kind: 'fact', topic: 'meeting-room', assertion: '最后确认的是 B 室', citations: [l.second] });
    l.store.contest(TRIAL, claim.id, { by: 'program', reason: 'synthetic conflict' });
    const { request } = agent.request(TRIAL, claim.id, { requester: 'worker:w1', trigger: 'conflict' });
    const running = agent.process(TRIAL, request.id);
    assert.equal(l.store.review(TRIAL, request.id).state, 'reviewing', label);
    spoil(l);
    held.resolve();
    const done = await running;
    assert.deepEqual([done.state, done.outcome?.applied, done.outcome?.ignored], ['reviewed', false, why], label);
    const auditor = auditorOf(l);
    assert.equal(l.store.entry(auditor, 'audit', claim.id)?.status, 'contested', label);
    assert.ok(l.store.audit(auditor).events.some(e => e.name === 'review_result_ignored' && e.details.why === why), label);
  }
});

test('T05 conflict trigger with a contradicted verdict may cite the package conflicts, including shared facts and named entries', async t => {
  const l = noteLab(t);
  const peer = addPeer(l);
  const peerTrace = l.record('c-peer', 'read_note', { path: 'peer.txt' }, '确认会议改在 B 室', { branchId: 'b2', host: peerHost });
  const sharedPeer = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(peer, peerTrace.traceId, 'result', '确认会议改在 B 室')).id, 'test');
  const privatePeer = l.store.propose(peer, { kind: 'note', topic: 'read_note/result', assertion: '他人私有推测：会议在 C 室' });
  const named = l.store.observe(TRIAL, l.second);
  // Target lives in b1 on another topic, so the observation enters the package only by being named.
  const claim = l.store.propose(l.solver, { kind: 'fact', topic: 'meeting-room', assertion: '会议最终在 A 室', citations: [l.first] });
  l.store.contest(TRIAL, claim.id, { by: 'program', reason: 'conflicts with the confirmed line', conflictsWith: [named.id] });
  const reviewer = contradicting(pkg => [pkg.conflicts.find(c => c.entryId === named.id)!.citations[0]!]);
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer, meter: meter() });
  const done = await agent.process(TRIAL, agent.request(TRIAL, claim.id, { requester: 'worker:w1', trigger: 'conflict' }).request.id);
  assert.deepEqual([done.state, done.outcome?.verdict, done.outcome?.applied], ['reviewed', 'contradicted', true]);
  const auditor = auditorOf(l);
  const after = l.store.entry(auditor, 'audit', claim.id)!;
  assert.deepEqual([after.status, after.relations.reason], ['superseded', 'review_contradicted']);
  assert.deepEqual(reviewer.packages[0]!.conflicts.map(c => c.entryId), [named.id]);

  // Same topic as the peer's shared fact: it enters the package; the peer's private inference never does.
  const second = l.store.propose(l.solver, { kind: 'fact', topic: 'read_note/result', assertion: '会议在 A 室', citations: [l.first] });
  l.store.contest(TRIAL, second.id, { by: 'program', reason: 'synthetic conflict' });
  const pick = contradicting(pkg => [pkg.conflicts.find(c => c.entryId === sharedPeer.id)!.citations[0]!]);
  const agent2 = new MemoryAgent(l.store, { config: fullConfig, reviewer: pick, meter: meter() });
  const out = await agent2.process(TRIAL, agent2.request(TRIAL, second.id, { requester: 'worker:w1', trigger: 'conflict' }).request.id);
  const ids = pick.packages[0]!.conflicts.map(c => c.entryId);
  assert.ok(ids.includes(sharedPeer.id) && ids.includes(named.id) && !ids.includes(privatePeer.id));
  assert.doesNotMatch(JSON.stringify(pick.packages[0]), /C 室/);
  assert.deepEqual([out.outcome?.applied, l.store.entry(auditor, 'audit', second.id)?.status], [true, 'superseded']);

  // A contradiction may not cite traces outside the target and its conflicts.
  const third = l.store.propose(l.solver, { kind: 'fact', topic: 'other', assertion: '会议在 D 室', citations: [l.first] });
  l.store.contest(TRIAL, third.id, { by: 'program', reason: 'synthetic conflict' });
  const stray = contradicting(() => [l.second]);
  const agent3 = new MemoryAgent(l.store, { config: fullConfig, reviewer: stray, meter: meter() });
  const bad = await agent3.process(TRIAL, agent3.request(TRIAL, third.id, { requester: 'worker:w1', trigger: 'conflict' }).request.id);
  assert.deepEqual([bad.state, bad.reason], ['failed', 'invalid_citations']);
});

test('T04 a cached brief is never served to another branch of the same reader id', t => {
  const l = noteLab(t);
  l.store.propose(l.solver, { kind: 'note', topic: 'room', assertion: '工作者级推测：可能在 B 室', scope: 'worker' });
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w1', branchId: 'b1x', workspace: 'ws-1' });
  const sameIdOtherBranch: Reader = { ...l.solver, branchId: 'b1x' };
  const brief = l.store.issueBrief(l.solver, 'compaction');
  assert.match(brief.text, /工作者级推测/);
  assert.ok(l.store.cachedBrief(l.solver, 'compaction'));
  assert.equal(l.store.cachedBrief(sameIdOtherBranch, 'compaction'), null);
  assert.doesNotMatch(l.store.render(sameIdOtherBranch, 'compaction').text, /工作者级推测/);
});

test('T04 T30 a cached peer brief with raw quotes is void once the non-audit raw grant expires', t => {
  const l = noteLab(t);
  const grantId = l.store.grantAccess(TRIAL, { readerId: 'peer', expiresAt: 5_000 });
  const peer = addPeer(l, 'ws-1', grantId);
  l.store.share(TRIAL, l.store.observe(TRIAL, l.second).id, 'test');
  const brief = l.store.issueBrief(peer, 'peer');
  assert.match(brief.text, /result\[13,31\) 「确认改用 B 室」/);
  assert.ok(l.store.cachedBrief(peer, 'peer'));
  l.at(5_000);
  assert.equal(l.store.cachedBrief(peer, 'peer'), null);
  const now = l.store.render(peer, 'peer');
  assert.doesNotMatch(now.text, /result\[13,31\) 「/);
  assert.match(now.text, /result\[13,31\) 原文未授权/);
});

test('T05 a submitted brief does not consume a revocation notice; unknown keeps it pending; only visible delivers it', t => {
  const l = noteLab(t);
  const fact = l.store.observe(TRIAL, l.second);
  const shown = l.store.issueBrief(l.solver, 'main');
  l.store.markBrief(TRIAL, shown.id!, 'submitted');
  l.store.contest(TRIAL, fact.id, { by: 'program', reason: 'synthetic revocation' });
  const delivered = () => l.store.notices(l.solver).filter(n => n.entryId === fact.id).map(n => n.delivered);

  const lost = l.store.issueBrief(l.solver, 'main');
  assert.equal(lost.notices.length, 1);
  l.store.markBrief(TRIAL, lost.id!, 'submitted');
  assert.deepEqual(delivered(), [false]);
  l.store.markBrief(TRIAL, lost.id!, 'unknown');
  assert.deepEqual(delivered(), [false]);
  assert.equal(l.store.render(l.solver, 'main').notices.length, 1, 'the notice is sent again');

  const seen = l.store.issueBrief(l.solver, 'main');
  l.store.markBrief(TRIAL, seen.id!, 'submitted');
  l.store.markBrief(TRIAL, seen.id!, 'visible');
  assert.deepEqual(delivered(), [true]);
  assert.equal(l.store.render(l.solver, 'main').notices.length, 0);
  // Entry-level delta dedupe is unchanged: the first, merely submitted brief already counted.
  assert.ok(!l.store.render(l.solver, 'main').entries.some(r => r.id === fact.id));
  const audit = l.store.audit(auditorOf(l));
  assert.deepEqual(audit.notices.map(n => [n.entryId, n.deliveredIn]), [[fact.id, seen.id]]);
  assert.ok(audit.consumption.some(c => c.entryId === fact.id && c.briefId === shown.id && c.visibility === 'submitted'));
});

test('T30 expired retention and truncation are both marked 复核受限 before any purge, expired facts cannot be shared', t => {
  const l = noteLab(t, { retainUntil: 10_000 });
  const fact = l.store.observe(TRIAL, l.second);
  const snapshot = toSnapshot(settled('c-long', 'read_note', { path: 'long.txt' }, '开头记录'.repeat(8) + '尾部'), ['arguments', 'result'], 24);
  assert.equal(snapshot.fields.result.state === 'stored' && snapshot.fields.result.truncated, true);
  const long = l.store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, snapshot);
  const cut = l.store.observe(TRIAL, l.cite(l.solver, long.traceId, 'result', '开头记录'));
  assert.ok(l.store.facts(l.solver, 'main').some(f => f.id === cut.id), 'truncation is labelled, not retracted');
  assert.match(l.store.render(l.solver, 'compaction').text, new RegExp(`引文 ${long.traceId}@v1 result\\[0,12\\) 复核受限（原文已截断） 「开头记录」`));
  l.at(10_000);
  const text = l.store.render(l.solver, 'compaction').text;
  assert.doesNotMatch(text, /确认改用 B 室/);
  assert.ok(!l.store.facts(l.solver, 'main').some(f => f.id === fact.id), 'expired basis is hidden immediately for non-audit readers');
  assert.match(text, new RegExp(`引文 ${long.traceId}@v1 result\\[0,12\\) 复核受限（原文已截断） 「`), 'no retention limit on that trace');
  const auditView = auditorOf(l);
  const auditText = l.store.render(auditView, 'audit').text;
  assert.match(auditText, new RegExp(`引文 ${l.traceId}@v1 result\\[13,31\\) 复核受限（原文已到期）$`, 'm'));
  assert.doesNotMatch(auditText, /确认改用 B 室/);
  assert.equal(l.store.entry(auditView, 'audit', fact.id)?.status, 'observed', 'expired basis stays uncontested in audit until purgeExpired');
  assert.throws(() => l.store.share(TRIAL, fact.id, 'test'), /Only applicable/);
});

test('T03 T04 restore and propose cannot cite another Worker\'s private trace', t => {
  const l = noteLab(t);
  const peer = addPeer(l);
  const peerTrace = l.record('c-peer', 'read_note', { path: 'peer.txt' }, '他人原文：会议在 B 室', { branchId: 'b2', host: peerHost });
  const foreign = l.cite(peer, peerTrace.traceId, 'result', '会议在 B 室');
  const obs = l.store.observe(TRIAL, l.first);
  l.store.supersede(TRIAL, obs.id, { by: 'program', reason: 'synthetic' });
  assert.throws(() => l.store.restore(TRIAL, obs.id, { by: 'w1', citations: [foreign] }), /not_visible/);
  assert.throws(() => l.store.propose(l.solver, { kind: 'note', topic: 'x', assertion: 'y', citations: [foreign] }), /not_visible/);
});

test('T06 T04 traces from an older workspace are unreadable and cannot back new citations or a restore', t => {
  const l = noteLab(t);
  const obs = l.store.observe(TRIAL, l.first);
  // Same worker, another branch whose workspace differs: its read gate refuses the trace.
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w1', branchId: 'b1y', workspace: 'ws-other' });
  assert.deepEqual(l.store.readTrace({ ...l.solver, branchId: 'b1y' }, 'query', { traceId: l.traceId, version: 1, field: 'result' }),
    { status: 'denied', reason: 'stale_workspace' });

  l.store.setWorkspace(TRIAL, 'b1', 'ws-1b');
  assert.deepEqual(l.store.readTrace(l.solver, 'query', { traceId: l.traceId, version: 1, field: 'result' }),
    { status: 'denied', reason: 'stale_workspace' });
  assert.throws(() => l.store.propose(l.solver, { kind: 'note', topic: 'x', assertion: 'y', citations: [l.second] }), /stale_workspace/);
  assert.throws(() => l.store.observe(TRIAL, l.second), /stale_workspace/);
  assert.throws(() => l.store.restore(TRIAL, obs.id, { by: 'w1', citations: [l.second] }), /stale_workspace/);
  const fresh = l.record('c-note-2', 'read_note', { path: 'note.txt' }, NOTE);
  const restored = l.store.restore(TRIAL, obs.id, { by: 'w1', citations: [l.cite(l.solver, fresh.traceId, 'result', '拟用 A 室')] });
  assert.equal(restored.conditions.workspace, 'ws-1b');
});

function cleanLab(t: Parameters<typeof lab>[0]) {
  const l = noteLab(t);
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w1', branchId: 'b1-clean', workspace: 'ws-1', parent: 'b1' });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b1-clean', runId: 'run-c', agentSessionId: 'session-c' });
  const clean: Reader = { trialId: TRIAL, id: 'solver-clean', workerId: 'w1', branchId: 'b1-clean' };
  return Object.assign(l, { clean });
}

test('T22 a clean room gets only applicable shared facts and its own entries, not the parent branch\'s unshared ones', t => {
  const l = cleanLab(t);
  const unshared = l.store.observe(TRIAL, l.second);
  const shared = l.store.share(TRIAL, l.store.observe(TRIAL, l.first).id, 'test');
  const own = l.record('c-clean', 'read_note', { path: 'clean.txt' }, '净室新读到的内容', { branchId: 'b1-clean', host: { runId: 'run-c', agentSessionId: 'session-c' } });
  const ownFact = l.store.observe(TRIAL, l.cite(l.clean, own.traceId, 'result', '新读到的内容'));
  const room = l.store.render(l.clean, 'cleanroom').entries.map(r => r.id);
  assert.deepEqual(room.sort(), [shared.id, ownFact.id].sort());
  assert.ok(!room.includes(unshared.id));
  assert.equal(l.store.entry(l.clean, 'cleanroom', unshared.id), null);
});

test('T04 worker-scope speculation and human information stay in the branch that wrote them', t => {
  const l = cleanLab(t);
  const guess = l.store.propose(l.solver, { kind: 'note', topic: 'room', assertion: '工作者级推测：B 室', scope: 'worker' });
  const operator = l.store.addOperatorNote(TRIAL, { branchId: 'b1', operator: 'alice', topic: 'room', text: '人工信息：复查', authorization: 'plan-1' });
  for (const purpose of ['compaction', 'query', 'main', 'cleanroom'] as const) {
    const ids = l.store.entries(l.clean, purpose).map(e => e.id);
    assert.ok(!ids.includes(guess.id) && !ids.includes(operator.id), purpose);
  }
  assert.doesNotMatch(l.store.render(l.clean, 'compaction').text, /工作者级推测/);
  assert.deepEqual(l.store.search(l.clean, '工作者级推测').entries, []);
  // Control: the originating branch still sees its own speculation and human information.
  assert.ok(l.store.entries(l.solver, 'compaction').some(e => e.id === guess.id));
  assert.ok(l.store.entries(l.solver, 'main').some(e => e.id === operator.id));
});

test('T05 T34 taint or withdrawal after a submitted brief requires isolation: no sharing, peers excluded, no model call', t => {
  const l = noteLab(t);
  const peer = addPeer(l, 'ws-2');
  const dir = l.record('c-dir', 'list_dir', { path: '.' }, 'a.txt\nb.txt');
  const tainted = l.store.observe(TRIAL, l.second);
  const sharedY = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(l.solver, dir.traceId, 'result', 'a.txt')).id, 'test');
  const laterZ = l.store.observe(TRIAL, l.cite(l.solver, dir.traceId, 'result', 'b.txt'));
  l.store.issueBrief(l.solver, 'compaction'); // generated only: never reached a context
  l.store.contest(TRIAL, laterZ.id, { by: 'program', reason: 'ordinary contest' });
  l.store.supersede(TRIAL, laterZ.id, { by: 'program', reason: 'ordinary supersede' });
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), false, 'contest and supersede only retract and notify');
  const freshZ = l.store.observe(TRIAL, l.cite(l.solver, dir.traceId, 'result', 'a.txt\nb.txt'));

  const handed = l.store.issueBrief(l.solver, 'main');
  assert.ok(handed.entries.some(r => r.id === tainted.id));
  l.store.markBrief(TRIAL, handed.id!, 'submitted');
  assert.ok(l.store.render(peer, 'peer').entries.some(r => r.id === sharedY.id));
  l.store.taintTrace(TRIAL, l.traceId, 'instruction-like content');

  assert.equal(l.store.isolationPending(TRIAL, 'b1'), true);
  assert.deepEqual(
    l.store.isolation(TRIAL).map(r => [r.branchId, r.entryId, r.trace, r.reason, r.confirmedAt]),
    [
      ['b1', tainted.id, null, 'tainted_trace', null],
      ['b1', null, { traceId: l.traceId, version: 1, field: 'result' }, 'tainted_trace', null],
    ],
  );
  assert.throws(() => l.store.share(TRIAL, freshZ.id, 'test'), /isolation/);
  assert.ok(!l.store.render(peer, 'peer').entries.some(r => r.id === sharedY.id), 'peers drop the branch until isolated');
  assert.ok(!l.store.entries(peer, 'peer').some(e => e.id === sharedY.id));
  assert.ok(l.store.facts(l.solver, 'main').some(f => f.id === sharedY.id), 'own branch keeps its valid facts');
  const auditor = auditorOf(l);
  assert.ok(l.store.audit(auditor).events.some(e => e.name === 'isolation_required' && e.details.branchId === 'b1'));
  assert.equal(l.store.reviews(TRIAL).length, 0);

  assert.throws(() => l.store.confirmIsolation(TRIAL, 'b1', ''), /Invalid/);
  assert.equal(l.store.confirmIsolation(TRIAL, 'b1', 'operator:test'), 2);
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);
  assert.ok(l.store.render(peer, 'peer').entries.some(r => r.id === sharedY.id));
  assert.equal(l.store.share(TRIAL, freshZ.id, 'test').scope, 'shared_ground_truth');
  assert.ok(l.store.audit(auditor).events.some(e => e.name === 'isolation_confirmed' && e.details.by === 'operator:test'));
});

test('T05 T34 a brief confirmed visible isolates the branch too; a merely generated brief does not', t => {
  const l = noteLab(t);
  const tainted = l.store.observe(TRIAL, l.second);
  const shown = l.store.issueBrief(l.solver, 'main');
  assert.ok(shown.entries.some(r => r.id === tainted.id));
  l.store.markBrief(TRIAL, shown.id!, 'submitted');
  l.store.markBrief(TRIAL, shown.id!, 'visible');
  l.store.taintTrace(TRIAL, l.traceId, 'instruction-like content');
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), true, 'the old context definitely holds the text');
  assert.ok(l.store.isolation(TRIAL).some(r => r.branchId === 'b1' && r.entryId === tainted.id));
  // Control: a brief that was only generated never reached a context (verified on a non-producing branch;
  // producer b1 still isolates for the trace itself, with zero entry-level brief isolation records).
  const c = noteLab(t);
  const cPeer = addPeer(c, 'ws-2');
  const shared = c.store.share(TRIAL, c.store.observe(TRIAL, c.second).id, 'test');
  const peerDraft = c.store.issueBrief(cPeer, 'peer');
  assert.ok(peerDraft.entries.some(r => r.id === shared.id));
  c.store.issueBrief(c.solver, 'main');
  c.store.taintTrace(TRIAL, c.traceId, 'instruction-like content');
  assert.equal(c.store.isolationPending(TRIAL, 'b2'), false, 'merely generated brief must not isolate non-producing peer');
  assert.equal(c.store.isolationPending(TRIAL, 'b1'), true, 'producing branch isolates via trace isolation');
  assert.ok(c.store.isolation(TRIAL).every(r => r.entryId === null), 'no generated-only brief produces entry isolation');
});

test('T05 T34 revoking a raw grant isolates the branch whose submitted brief showed those quotes', t => {
  const l = noteLab(t);
  const grantId = l.store.grantAccess(TRIAL, { readerId: 'peer' });
  const peer = addPeer(l, 'ws-1', grantId);
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w3', branchId: 'b3', workspace: 'ws-3' });
  const third: Reader = { trialId: TRIAL, id: 'third', workerId: 'w3', branchId: 'b3' };
  const peerTrace = l.record('c-peer', 'read_note', { path: 'peer.txt' }, '同伴确认：B 室', { branchId: 'b2', host: peerHost });
  const peerFact = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(peer, peerTrace.traceId, 'result', '同伴确认')).id, 'test');
  const peerOther = l.store.observe(TRIAL, l.cite(peer, peerTrace.traceId, 'result', 'B 室'));
  l.store.share(TRIAL, l.store.observe(TRIAL, l.second).id, 'test');
  const brief = l.store.issueBrief(peer, 'peer');
  assert.match(brief.text, /result\[13,31\) 「确认改用 B 室」/);
  l.store.markBrief(TRIAL, brief.id!, 'submitted');
  assert.ok(l.store.render(third, 'peer').entries.some(r => r.id === peerFact.id));

  l.store.revokeAccess(TRIAL, grantId);
  assert.equal(l.store.isolationPending(TRIAL, 'b2'), true);
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);
  assert.ok(!l.store.render(third, 'peer').entries.some(r => r.id === peerFact.id));
  assert.throws(() => l.store.share(TRIAL, peerOther.id, 'test'), /isolation/);
});

test('T04 an observation revoked and later restored on new evidence cannot be revived from its old citation', t => {
  const l = noteLab(t);
  const obs = l.store.observe(TRIAL, l.first);
  l.store.supersede(TRIAL, obs.id, { by: 'program', reason: 'synthetic' });
  l.store.restore(TRIAL, obs.id, { by: 'w1', citations: [l.second] });
  assert.throws(() => l.store.observe(TRIAL, l.first), /revoked/);
  assert.equal(l.store.entries(auditorOf(l), 'audit').filter(e => e.author === 'program').length, 1);
});

test('T03 a rejected citation leaves a citation_rejected audit event without the quote text', t => {
  const l = noteLab(t);
  assert.throws(() => l.store.observe(TRIAL, { ...l.second, quote: '伪造的引文内容' }), /quote_mismatch/);
  assert.throws(() => l.store.propose(l.solver, { kind: 'note', topic: 't', assertion: 'a',
    citations: [{ ...l.second, traceId: 'no-such-trace' }] }), /unknown_trace/);
  const auditor = auditorOf(l);
  const events = l.store.audit(auditor).events.filter(e => e.name === 'citation_rejected');
  assert.deepEqual(events.map(e => [e.details.op, e.details.reason]), [['observe', 'quote_mismatch'], ['propose', 'unknown_trace']]);
  assert.deepEqual(Object.keys(events[0]!.details).sort(), ['end', 'field', 'op', 'reason', 'start', 'traceId', 'version']);
  assert.doesNotMatch(JSON.stringify(events), /伪造|确认改用/);
  assert.equal(l.store.entries(auditor, 'audit').length, 0, 'the rejected writes themselves rolled back');
});

test('T06 a workspace change leaves entries that cite no trace, such as human information, in place', t => {
  const l = noteLab(t);
  const fact = l.store.observe(TRIAL, l.second);
  const note = l.store.addOperatorNote(TRIAL, { branchId: 'b1', operator: 'alice', topic: 'room', text: '人工信息：复查第二行', authorization: 'plan-1' });
  l.store.setWorkspace(TRIAL, 'b1', 'ws-1b');
  const auditor = auditorOf(l);
  assert.equal(l.store.entry(auditor, 'audit', note.id)?.status, 'inferred');
  assert.equal(l.store.entry(auditor, 'audit', fact.id)?.status, 'superseded');
  assert.match(l.store.render(l.solver, 'main').text, /\[人工信息·未核验\] hint · room：人工信息：复查第二行/);
});

test('T04 search rejects a non-positive or fractional limit and returns at most limit results', t => {
  const l = noteLab(t);
  for (const limit of [0, -1, 1.5, Number.NaN]) assert.throws(() => l.store.search(l.solver, '室', { limit }), /limit/, String(limit));
  const found = l.store.search(l.solver, '室', { limit: 1 });
  assert.deepEqual([found.slices.length, found.entries.length], [1, 0]);
});

test('T13 a snapshot field larger than the plugin cap is rejected even with a consistent digest', t => {
  const l = noteLab(t);
  const base = toSnapshot(settled('c-big', 'read_note', { path: 'big.txt' }, 'small'), ['arguments', 'result']);
  const text = 'x'.repeat(64 * 1024 + 1);
  const big = { ...base, fields: { ...base.fields, result: { state: 'stored', text, sha256: sha256(text), bytes: text.length,
    sourceBytes: text.length, truncated: false, hostRedacted: false, modeRedactions: 0 } } };
  assert.throws(() => l.store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, big), /Invalid snapshot field result/);
});

test('T04 share needs a named actor', t => {
  const l = noteLab(t);
  const fact = l.store.observe(TRIAL, l.second);
  for (const by of ['', '   ']) assert.throws(() => l.store.share(TRIAL, fact.id, by), /Invalid share/);
  assert.equal(l.store.entry(l.solver, 'main', fact.id)?.scope, 'branch:b1');
});

test('T03 contest accepts only other entries of the same trial as named conflicts', t => {
  const l = noteLab(t);
  const fact = l.store.observe(TRIAL, l.second);
  l.store.registerTrial({ trialId: 'trial-other', jobId: 'job-other' });
  l.store.registerBranch({ trialId: 'trial-other', workerId: 'w9', branchId: 'b9', workspace: 'ws-9' });
  const other = l.store.addOperatorNote('trial-other', { branchId: 'b9', operator: 'bob', topic: 't', text: '其他试验', authorization: 'p' });
  for (const conflictsWith of [[other.id], ['no-such-entry'], [fact.id], ['']]) {
    assert.throws(() => l.store.contest(TRIAL, fact.id, { by: 'program', reason: 'r', conflictsWith }), /Invalid contest|Unknown entry|another trial/);
  }
  assert.equal(l.store.entry(l.solver, 'main', fact.id)?.status, 'observed');
});

function openFor(l: ReturnType<typeof noteLab>) {
  const claim = l.store.propose(l.solver, { kind: 'fact', topic: 'room', assertion: 'B 室', citations: [l.second] });
  return (patch: object) => l.store.openReview({ trialId: TRIAL, entryId: claim.id, trigger: 'assess', requester: 'worker:w1',
    reviewer: 'memory-agent:mock', timeoutMs: 1_000, skip: null, ...patch } as Parameters<typeof l.store.openReview>[0]);
}

test('T23 openReview rejects an unknown trigger and a non-positive or fractional timeout', t => {
  const l = noteLab(t);
  const open = openFor(l);
  for (const patch of [{ trigger: 'promote' }, { timeoutMs: 0 }, { timeoutMs: Number.NaN }, { timeoutMs: 1.5 }]) {
    assert.throws(() => open(patch), /Invalid review request/, JSON.stringify(patch));
  }
  assert.equal(l.store.reviews(TRIAL).length, 0);
});

test('T23 a repeated skipped request records the current skip reason', t => {
  const l = noteLab(t);
  const open = openFor(l);
  const skipped = open({ skip: 'memory_agent_disabled' }).request;
  const again = open({ skip: 'isolation_unavailable' });
  assert.deepEqual([again.fresh, again.request.id, again.request.state, again.request.reason],
    [false, skipped.id, 'skipped', 'isolation_unavailable']);
  assert.equal(l.store.review(TRIAL, skipped.id).reason, 'isolation_unavailable');
});

test('T23 finishReview reports reviewer_not_independent before no_basis when the reviewer is the author', t => {
  const l = noteLab(t);
  const claim = l.store.propose(l.solver, { kind: 'fact', topic: 'room', assertion: 'B 室', citations: [l.second] });
  const { request } = l.store.openReview({ trialId: TRIAL, entryId: claim.id, trigger: 'assess', requester: 'worker:w1',
    reviewer: 'memory-agent:mock', timeoutMs: 1_000, skip: null });
  l.store.beginReview(TRIAL, request.id);
  // Simulates a request record whose reviewer equals the author; the store must not trust it.
  const db = new DatabaseSync(l.file);
  db.prepare(`UPDATE ev_reviews SET data=json_set(data,'$.reviewer','worker:w1') WHERE id=?`).run(request.id);
  db.close();
  const out = l.store.finishReview(TRIAL, request.id, { reviewer: 'worker:w1', simulated: true, verdict: 'supported', citations: [], basis: 'x' });
  assert.deepEqual([out.state, out.reason], ['failed', 'reviewer_not_independent']);
});

test('T04 a COMMIT that fails and rolls back reports its own error, and the store stays usable', t => {
  const l = lab(t);
  const exec = DatabaseSync.prototype.exec;
  let armed = true;
  DatabaseSync.prototype.exec = function (this: DatabaseSync, sql: string) {
    if (armed && sql === 'COMMIT') {
      armed = false;
      exec.call(this, 'ROLLBACK');
      throw new Error('simulated commit failure');
    }
    return exec.call(this, sql);
  };
  t.after(() => { DatabaseSync.prototype.exec = exec; });
  assert.throws(() => l.store.registerBranch({ trialId: TRIAL, workerId: 'w5', branchId: 'b5', workspace: 'ws-5' }), /simulated commit failure/);
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w5', branchId: 'b5', workspace: 'ws-5' });
  assert.ok(l.store.audit(auditorOf(l)).events.filter(e => e.name === 'branch_registered').length === 2);
});

test('T04 compaction briefs carry only notices not yet confirmed delivered', t => {
  const l = noteLab(t);
  const fact = l.store.observe(TRIAL, l.second);
  l.store.markBrief(TRIAL, l.store.issueBrief(l.solver, 'compaction').id!, 'submitted');
  l.store.contest(TRIAL, fact.id, { by: 'program', reason: 'synthetic revocation' });
  const first = l.store.issueBrief(l.solver, 'compaction');
  assert.equal(first.notices.length, 1);
  l.store.markBrief(TRIAL, first.id!, 'submitted');
  assert.equal(l.store.render(l.solver, 'compaction').notices.length, 1);
  l.store.markBrief(TRIAL, first.id!, 'visible');
  assert.equal(l.store.render(l.solver, 'compaction').notices.length, 0);
});

test('T05 a compliant ruled_out keeps its scope and reopen condition and is promoted only by review', async t => {
  const l = noteLab(t);
  const ruled = l.store.propose(l.solver, { kind: 'ruled_out', topic: 'meeting-room', assertion: '不是 A 室', citations: [l.second],
    appliesTo: '本试验的会议记录', reopenWhen: '出现新的会议通知' });
  assert.deepEqual([ruled.status, ruled.conditions.appliesTo, ruled.conditions.reopenWhen], ['inferred', '本试验的会议记录', '出现新的会议通知']);
  assert.match(l.store.render(l.solver, 'compaction').text, /范围 本试验的会议记录 · 重开条件 出现新的会议通知/);
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });
  await agent.process(TRIAL, agent.request(TRIAL, ruled.id, { requester: 'worker:w1' }).request.id);
  const verified = l.store.entry(l.solver, 'main', ruled.id)!;
  assert.deepEqual([verified.status, verified.kind, verified.conditions.reopenWhen], ['verified', 'ruled_out', '出现新的会议通知']);
});
