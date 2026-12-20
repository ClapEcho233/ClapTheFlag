import assert from 'node:assert/strict';
import { test } from 'node:test';
import { toSnapshot } from '../src/evidence/capture.js';
import type { Entry, Reader } from '../src/evidence/ledger.js';
import { MemoryAgent, type ReviewPackage, type Reviewer } from './evidence-legacy.js';
import { mockReviewer } from './evidence-reviewer.js';
import { fullConfig, lab, meter, NOTE, settled, TRIAL } from './evidence-lab.js';

// Final-review defects of the evidence core. Synthetic material only; each test fails on the pre-fix code.
const supportsAll = [{ when: () => true, verdict: 'supported' as const, basis: 'synthetic rule' }];
const contradictsAll = [{ when: () => true, verdict: 'contradicted' as const, basis: 'synthetic rule' }];
const peerHost = { runId: 'run-2', agentSessionId: 'session-2' };
const cleanHost = { runId: 'run-c', agentSessionId: 'session-c' };
type Lab = ReturnType<typeof lab>;

function noteLab(t: Parameters<typeof lab>[0]) {
  const l = lab(t);
  const { traceId } = l.record('c-note', 'read_note', { path: 'note.txt' }, NOTE);
  const first = l.cite(l.solver, traceId, 'result', '拟用 A 室');
  const second = l.cite(l.solver, traceId, 'result', '确认改用 B 室');
  return Object.assign(l, { traceId, first, second });
}

function addPeer(l: Lab, workspace = 'ws-1', grantId?: string): Reader {
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w2', branchId: 'b2', workspace });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b2', ...peerHost });
  return { trialId: TRIAL, id: 'peer', workerId: 'w2', branchId: 'b2', ...(grantId ? { grantId } : {}) };
}

function addClean(l: Lab): Reader {
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w1', branchId: 'b1-clean', workspace: 'ws-1', parent: 'b1' });
  l.store.bindRun({ trialId: TRIAL, branchId: 'b1-clean', ...cleanHost });
  return { trialId: TRIAL, id: 'solver-clean', workerId: 'w1', branchId: 'b1-clean' };
}

const auditorOf = (l: Lab): Reader =>
  ({ trialId: TRIAL, id: 'auditor', grantId: l.store.grantAccess(TRIAL, { readerId: 'auditor', audit: true }) });

async function verify(l: Lab, entryId: string) {
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });
  const done = await agent.process(TRIAL, agent.request(TRIAL, entryId, { requester: 'worker:w1' }).request.id);
  assert.equal(done.outcome?.verdict, 'supported');
}

test('A1 T05 T23 a retracted assertion cannot be re-proposed on the evidence it already used', async t => {
  for (const retract of ['contest', 'supersede', 'contradicted'] as const) {
    const l = noteLab(t);
    const input = { kind: 'fact', topic: 'meeting-room', assertion: '最后确认的是 B 室', citations: [l.second] };
    const claim = l.store.propose(l.solver, input);
    if (retract === 'contradicted') {
      const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: contradictsAll }), meter: meter() });
      await agent.process(TRIAL, agent.request(TRIAL, claim.id, { requester: 'worker:w1' }).request.id);
    } else {
      await verify(l, claim.id);
      if (retract === 'contest') l.store.contest(TRIAL, claim.id, { by: 'program', reason: 'synthetic conflict' });
      else l.store.supersede(TRIAL, claim.id, { by: 'program', reason: 'synthetic replacement' });
    }
    const reviews = l.store.reviews(TRIAL).length;
    assert.throws(() => l.store.propose(l.solver, input), { message: /^retracted_requires_new_evidence/ }, retract);
    // Dropping the citations is not new evidence either.
    assert.throws(() => l.store.propose(l.solver, { ...input, citations: [] }), { message: /^retracted_requires_new_evidence/ }, retract);
    const auditor = auditorOf(l);
    assert.equal(l.store.entries(auditor, 'audit').filter(e => e.assertion === input.assertion).length, 1, retract);
    assert.equal(l.store.reviews(TRIAL).length, reviews, retract);
    assert.ok(!l.store.facts(l.solver, 'main').some(f => f.assertion === input.assertion), retract);

    // Controls: new evidence, another assertion and another branch still write new entries.
    const again = l.record('c-note-2', 'read_note', { path: 'note.txt' }, NOTE);
    const fresh = l.store.propose(l.solver, { ...input, citations: [l.second, l.cite(l.solver, again.traceId, 'result', '确认改用 B 室')] });
    assert.deepEqual([fresh.status, fresh.id === claim.id], ['inferred', false], retract);
    assert.equal(l.store.propose(l.solver, { ...input, assertion: '另一个断言：B 室' }).status, 'inferred', retract);
    l.store.registerBranch({ trialId: TRIAL, workerId: 'w1', branchId: 'b1x', workspace: 'ws-1' });
    assert.equal(l.store.propose({ ...l.solver, branchId: 'b1x' }, input).conditions.branchId, 'b1x', retract);
  }
});

test('A2 T05 entries returned by ask_memory get revocation notices, delivered only by a visible brief', async t => {
  const l = noteLab(t);
  const verified = l.store.propose(l.solver, { kind: 'fact', topic: 'meeting-room', assertion: '最后确认的是 B 室', citations: [l.second] });
  await verify(l, verified.id);
  const reviewer = mockReviewer({ rules: supportsAll });
  const m = meter();
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer, meter: m });
  const found = agent.ask(l.solver, '最后确认的是 B 室');
  assert.ok(found.entries.some(e => e.id === verified.id));
  assert.deepEqual([reviewer.calls, m.reserved.length], [0, 0], 'retrieval of a verified fact makes zero review calls');
  const auditor = auditorOf(l);
  assert.equal(l.store.audit(auditor).consumption.length, 0, 'ask alone does not register delivery before reply trimming');
  l.store.recordQuery(l.solver, found.entries);
  assert.ok(l.store.audit(auditor).consumption.some(c =>
    c.entryId === verified.id && c.briefId.startsWith('query:') && c.visibility === 'unknown'));
  assert.equal(l.store.audit(auditor).events.filter(e => e.name === 'brief_generated').length, 0);
  l.store.contest(TRIAL, verified.id, { by: 'program', reason: 'synthetic revocation' });
  const delivered = () => l.store.notices(l.solver).filter(n => n.entryId === verified.id).map(n => n.delivered);
  assert.deepEqual(delivered(), [false]);
  const brief = l.store.issueBrief(l.solver, 'main');
  assert.equal(brief.notices.length, 1);
  l.store.markBrief(TRIAL, brief.id!, 'submitted');
  assert.deepEqual(delivered(), [false], 'submitted is not delivery');
  l.store.markBrief(TRIAL, brief.id!, 'visible');
  assert.deepEqual(delivered(), [true]);
  // A query is not a brief: it does not count for the main delta.
  const other = l.store.observe(TRIAL, l.first);
  l.store.recordQuery(l.solver, agent.ask(l.solver, '拟用').entries);
  assert.ok(l.store.render(l.solver, 'main').entries.some(r => r.id === other.id));

  // Control: plain search and unrecorded MemoryAgent.ask record nothing and so notify no one.
  const c = noteLab(t);
  const quiet = c.store.observe(TRIAL, c.second);
  const cAgent = new MemoryAgent(c.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });
  assert.ok(c.store.search(c.solver, '确认改用').entries.some(e => e.id === quiet.id));
  assert.ok(cAgent.ask(c.solver, '确认改用').entries.some(e => e.id === quiet.id));
  c.store.contest(TRIAL, quiet.id, { by: 'program', reason: 'synthetic revocation' });
  assert.deepEqual(c.store.notices(c.solver), []);
});

test('A3 T04 entry, entries, facts and search hide quotes the reader may not read; search honours subtask topics', async t => {
  const l = lab(t);
  const secret = l.record('c-token', 'read_note', { path: 'token.txt' }, 'raw_secret_token');
  const fact = l.store.propose(l.solver, { kind: 'fact', topic: 'read_note/token', assertion: '令牌文件已读取',
    citations: [l.cite(l.solver, secret.traceId, 'result', 'raw_secret_token')] });
  await verify(l, fact.id);
  l.store.share(TRIAL, fact.id, 'test');
  const peer = addPeer(l);
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w3', branchId: 'b3', workspace: 'ws-3' });
  assert.match(l.store.render(peer, 'peer').text, /原文未授权/);
  const quotes = (entries: (Entry | null)[]) => entries.filter(e => e?.id === fact.id).map(e => e!.citations[0]!.quote);
  for (const purpose of ['peer', 'query', 'main'] as const) {
    for (const got of [l.store.entries(peer, purpose), l.store.facts(peer, purpose), [l.store.entry(peer, purpose, fact.id)]]) {
      assert.deepEqual(quotes(got), [''], purpose);
    }
  }
  assert.deepEqual(quotes(l.store.search(peer, '令牌').entries), ['']);
  assert.doesNotMatch(JSON.stringify(l.store.search(peer, '令牌')), /raw_secret_token/);

  // Subtask readers see shared entries only within their topics on every path, search included.
  const narrow: Reader = { trialId: TRIAL, id: 'sub', workerId: 'w3', branchId: 'b3', topics: ['other'] };
  assert.deepEqual(l.store.search(narrow, '令牌').entries, []);
  assert.deepEqual(l.store.entries(narrow, 'query'), []);
  const wide: Reader = { ...narrow, topics: ['read_note'] };
  assert.deepEqual(l.store.search(wide, '令牌').entries.map(e => e.id), [fact.id]);

  // Controls: the owner, an auditor and a raw-granted peer still see the archived quote; internal state keeps it.
  const auditor = auditorOf(l);
  assert.deepEqual(quotes([l.store.entry(l.solver, 'query', fact.id)]), ['raw_secret_token']);
  assert.deepEqual(quotes(l.store.search(l.solver, '令牌').entries), ['raw_secret_token']);
  assert.deepEqual(quotes([l.store.entry(auditor, 'audit', fact.id)]), ['raw_secret_token']);
  const granted = { ...peer, grantId: l.store.grantAccess(TRIAL, { readerId: 'peer' }) };
  assert.deepEqual(quotes(l.store.facts(granted, 'peer')), ['raw_secret_token']);
  assert.ok(l.store.audit(auditor).revisions.filter(e => e.id === fact.id).every(e => e.citations[0]!.quote === 'raw_secret_token'));
});

test('A4 T22 a clean-room branch never reads the old branch\'s worker-scope entries or unshared traces, whatever the purpose', async t => {
  const l = noteLab(t);
  const workerFact = l.store.propose(l.solver, { kind: 'fact', topic: 'room', assertion: '工作者级事实：B 室', citations: [l.second], scope: 'worker' });
  await verify(l, workerFact.id);
  const shared = l.store.share(TRIAL, l.store.observe(TRIAL, l.first).id, 'test');
  const hidden = l.record('c-private', 'read_note', { path: 'private.txt' }, '旧分支私有原文');
  const clean = addClean(l);
  const own = l.record('c-clean', 'read_note', { path: 'clean.txt' }, '净室新读到的内容', { branchId: 'b1-clean', host: cleanHost });
  const ownCite = l.cite(clean, own.traceId, 'result', '新读到的内容');
  const ownFact = l.store.observe(TRIAL, ownCite);
  const ownWorker = l.store.propose(clean, { kind: 'fact', topic: 'room', assertion: '净室工作者级事实', citations: [ownCite], scope: 'worker' });
  await verify(l, ownWorker.id);

  for (const purpose of ['main', 'compaction', 'query', 'cleanroom'] as const) {
    const ids = l.store.entries(clean, purpose).map(e => e.id);
    assert.ok(!ids.includes(workerFact.id) && ids.includes(shared.id) && ids.includes(ownFact.id) && ids.includes(ownWorker.id), purpose);
    assert.equal(l.store.entry(clean, purpose, workerFact.id), null, purpose);
    assert.doesNotMatch(l.store.render(clean, purpose).text, /工作者级事实：B 室/, purpose);
  }
  assert.deepEqual(l.store.search(clean, '工作者级事实：B 室').entries, []);
  assert.deepEqual(l.store.readTrace(clean, 'query', { traceId: hidden.traceId, version: 1, field: 'result' }),
    { status: 'denied', reason: 'cleanroom_lineage' });
  assert.deepEqual(l.store.search(clean, '私有原文').slices, []);
  assert.deepEqual(l.store.suggest(clean, 'query', { traceId: hidden.traceId, version: 1, field: 'result' }, '私有原文'), []);
  assert.equal(l.store.trace(clean, 'query', hidden.traceId, 1), null);
  // A trace cited by a visible shared fact stays readable so the clean room can re-check that fact.
  assert.equal(l.store.readTrace(clean, 'query', { traceId: l.traceId, version: 1, field: 'result' }).status, 'ok');
  assert.match(l.store.render(clean, 'cleanroom').text, /「拟用 A 室」/);
  assert.equal(l.store.readTrace(clean, 'query', { traceId: own.traceId, version: 1, field: 'result' }).status, 'ok');
  // The clean room's own proposal on that shared evidence can still be reviewed.
  const restated = l.store.propose(clean, { kind: 'note', topic: 'room', assertion: '曾拟用 A 室', citations: [l.first] });
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer: mockReviewer({ rules: supportsAll }), meter: meter() });
  const done = await agent.process(TRIAL, agent.request(TRIAL, restated.id, { requester: 'worker:w1' }).request.id);
  assert.deepEqual([done.state, done.reason], ['reviewed', null]);
  // Once that shared fact is retracted, the old branch's trace is no longer readable from the clean room.
  l.store.contest(TRIAL, shared.id, { by: 'program', reason: 'synthetic revocation' });
  assert.deepEqual(l.store.readTrace(clean, 'query', { traceId: l.traceId, version: 1, field: 'result' }),
    { status: 'denied', reason: 'cleanroom_lineage' });

  // Control: a sibling branch of the same Worker that is not a clean room keeps the old access.
  l.store.registerBranch({ trialId: TRIAL, workerId: 'w1', branchId: 'b1x', workspace: 'ws-1' });
  const sibling: Reader = { ...l.solver, branchId: 'b1x' };
  assert.ok(l.store.entries(sibling, 'main').some(e => e.id === workerFact.id));
  assert.equal(l.store.readTrace(sibling, 'query', { traceId: hidden.traceId, version: 1, field: 'result' }).status, 'ok');
});

test('A5 T30 a citation into a truncated field cannot promote or share, yet stays locatable and observable', async t => {
  const l = lab(t);
  const snapshot = toSnapshot(settled('c-cut', 'read_note', { path: 'note.txt' }, NOTE), ['arguments', 'result'], 12);
  assert.ok(snapshot.fields.result.state === 'stored' && snapshot.fields.result.truncated && snapshot.fields.result.text === '拟用 A 室');
  const { traceId } = l.store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, snapshot);
  const prefix = l.cite(l.solver, traceId, 'result', '拟用 A 室');
  const claim = l.store.propose(l.solver, { kind: 'fact', topic: 'meeting-room', assertion: '会议最终在 A 室', citations: [prefix] });
  const reviewer = mockReviewer({ rules: supportsAll });
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer, meter: meter() });
  const opened = agent.request(TRIAL, claim.id, { requester: 'worker:w1' });
  assert.deepEqual([opened.request.state, opened.request.reason, reviewer.calls], ['skipped', 'basis_restricted', 0]);
  assert.equal(l.store.entry(l.solver, 'query', claim.id)?.status, 'inferred');
  const observed = l.store.observe(TRIAL, prefix);
  assert.equal(observed.status, 'observed', 'the prefix is still directly observable');
  assert.throws(() => l.store.share(TRIAL, observed.id, 'test'), /Only applicable/);
  const read = l.store.readTrace(l.solver, 'query', { traceId, version: 1, field: 'result', start: prefix.start, end: prefix.end });
  assert.ok(read.status === 'ok' && read.truncated && read.text === '拟用 A 室');
  assert.equal(l.store.locate(l.solver, 'query', prefix).ok, true);
  assert.match(l.store.render(l.solver, 'compaction').text, /复核受限（原文已截断） 「拟用 A 室」/);
  // Controls: an untruncated field (even when the sibling field is truncated) still promotes and shares.
  const whole = toSnapshot(settled('c-whole', 'read_note', { path: 'long/path/that/truncates.txt' }, '确认改用 B 室'), ['arguments', 'result'], 20);
  assert.ok(whole.fields.arguments.state === 'stored' && whole.fields.arguments.truncated);
  assert.ok(whole.fields.result.state === 'stored' && !whole.fields.result.truncated);
  const saved = l.store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, whole);
  const fullCite = l.cite(l.solver, saved.traceId, 'result', '确认改用 B 室');
  const fullClaim = l.store.propose(l.solver, { kind: 'fact', topic: 'meeting-room', assertion: '最后确认的是 B 室', citations: [fullCite] });
  await verify(l, fullClaim.id);
  assert.equal(l.store.entry(l.solver, 'main', fullClaim.id)?.status, 'verified');
  assert.equal(l.store.share(TRIAL, fullClaim.id, 'test').scope, 'shared_ground_truth');
});

test('A6 T04 T05 T34 a branch awaiting isolation is hidden from every other branch and from review conflicts', async t => {
  const l = noteLab(t);
  const peer = addPeer(l, 'ws-2');
  const dir = l.record('c-dir', 'list_dir', { path: '.' }, 'a.txt\nb.txt');
  const sharedY = l.store.share(TRIAL, l.store.observe(TRIAL, l.cite(l.solver, dir.traceId, 'result', 'a.txt')).id, 'test');
  l.store.observe(TRIAL, l.second);
  const handed = l.store.issueBrief(l.solver, 'main');
  l.store.markBrief(TRIAL, handed.id!, 'submitted');
  l.store.taintTrace(TRIAL, l.traceId, 'instruction-like content');
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), true);
  const clean = addClean(l);

  const peerTrace = l.record('c-peer', 'list_dir', { path: '.' }, 'a.txt 不存在', { branchId: 'b2', host: peerHost });
  const packages: ReviewPackage[] = [];
  const reviewer: Reviewer = {
    id: 'memory-agent:capture', simulated: true,
    async review(pkg) {
      packages.push(structuredClone(pkg));
      return { verdict: 'unsupported', citations: [], basis: 'synthetic', usage: { input: 1, output: 1 }, simulated: true };
    },
  };
  const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer, meter: meter() });
  const conflictIds = async (assertion: string) => {
    const target = l.store.propose(peer, { kind: 'fact', topic: 'list_dir/result', assertion,
      citations: [l.cite(peer, peerTrace.traceId, 'result', 'a.txt 不存在')] });
    l.store.contest(TRIAL, target.id, { by: 'program', reason: 'synthetic conflict' });
    await agent.process(TRIAL, agent.request(TRIAL, target.id, { requester: 'worker:w2', trigger: 'conflict' }).request.id);
    return packages.at(-1)!.conflicts.map(c => c.entryId);
  };

  const sees = (reader: Reader, purpose: Parameters<typeof l.store.render>[1]) =>
    [l.store.render(reader, purpose).entries.some(r => r.id === sharedY.id), l.store.entry(reader, purpose, sharedY.id) !== null,
      l.store.facts(reader, purpose).some(f => f.id === sharedY.id)];
  const others = [[peer, 'main'], [peer, 'compaction'], [peer, 'query'], [peer, 'peer'], [clean, 'cleanroom'], [clean, 'main']] as const;
  for (const [reader, purpose] of others) assert.deepEqual(sees(reader, purpose), [false, false, false], `${reader.id}/${purpose}`);
  assert.ok(!l.store.search(peer, 'a.txt').entries.some(e => e.id === sharedY.id));
  assert.ok(!(await conflictIds('a.txt 不存在（待隔离时）')).includes(sharedY.id));
  // Control: the isolating branch itself keeps its valid facts.
  assert.deepEqual(sees(l.solver, 'compaction'), [true, true, true]);

  l.store.confirmIsolation(TRIAL, 'b1', 'operator:test');
  for (const [reader, purpose] of others) assert.deepEqual(sees(reader, purpose), [true, true, true], `${reader.id}/${purpose} after`);
  assert.ok(l.store.search(peer, 'a.txt').entries.some(e => e.id === sharedY.id));
  assert.ok((await conflictIds('a.txt 不存在（隔离后）')).includes(sharedY.id));
});

test('A7 T17 T30 missing-field reasons are a fixed set and a submit snapshot must say the candidate was never kept', t => {
  const l = lab(t);
  const submit = toSnapshot(settled('c-submit', 'ctf_submit', { candidate: 'synthetic' }, 'submitted'), ['arguments', 'result']);
  const withArgs = (snapshot: typeof submit, argumentsField: unknown) =>
    ({ ...snapshot, fields: { ...snapshot.fields, arguments: argumentsField } });
  const put = (input: unknown) => l.store.putSnapshot({ trialId: TRIAL, branchId: 'b1' }, input);
  assert.throws(() => put(withArgs(submit, { state: 'missing', reason: 'synthetic-leaked-candidate' })), /Invalid snapshot field arguments/);
  assert.throws(() => put(withArgs(submit, { state: 'missing', reason: 'not_permitted_by_retention' })), /Candidate plaintext/);
  const note = toSnapshot(settled('c-note', 'read_note', { path: 'note.txt' }, NOTE), ['result']);
  assert.throws(() => put(withArgs(note, { state: 'missing', reason: 'free text from the plugin' })), /Invalid snapshot field arguments/);
  assert.throws(() => put(withArgs(note, { state: 'missing', reason: 'toString' })), /Invalid snapshot field arguments/);
  assert.throws(() => put({ ...note, fields: { ...note.fields, result: { state: 'missing', reason: 'x' } } }), /Invalid snapshot field result/);
  // Controls: the snapshots the plugin really produces are accepted and keep their reason.
  const ok = put(submit);
  assert.deepEqual(l.store.readTrace(l.solver, 'query', { traceId: ok.traceId, version: 1, field: 'arguments' }),
    { status: 'missing', reason: 'candidate_plaintext_never_retained' });
  const kept = put(note);
  assert.deepEqual(l.store.readTrace(l.solver, 'query', { traceId: kept.traceId, version: 1, field: 'arguments' }),
    { status: 'missing', reason: 'not_permitted_by_retention' });
});

test('T37 two team branches sharing Worker and workspace still require exact shared ranges',async t=>{
  const l=noteLab(t);
  l.store.saveTeam(TRIAL,0,'{}',Number.MAX_SAFE_INTEGER,64);
  const old=l.store.propose(l.solver,{kind:'fact',topic:'room',assertion:'确认房间',citations:[l.second],scope:'worker'});
  await verify(l,old.id);
  const shared=l.store.share(TRIAL,l.store.observe(TRIAL,l.first).id,'test');
  l.store.registerBranch({trialId:TRIAL,workerId:'w1',branchId:'next',workspace:'ws-1'});
  const peer:Reader={...l.solver,branchId:'next',id:'next'};
  assert.equal(l.store.entry(peer,'main',old.id),null);
  assert.equal(l.store.entry(peer,'main',shared.id)?.id,shared.id);
  assert.equal(l.store.locate(peer,'query',l.first).ok,true);
  assert.equal(l.store.locate(peer,'query',l.second).ok,false);
  assert.deepEqual(l.store.history(peer,{query:l.second.quote}).slices,[]);
  const window=l.store.readTrace(peer,'query',l.first);
  assert.ok(window.status==='ok' && window.text===l.first.quote && !window.after && !window.before);
  const copy=l.store.propose(peer,{kind:'note',topic:'room',assertion:'曾拟用 A 室',citations:[l.first]});
  l.store.contest(TRIAL,shared.id,{by:'program',reason:'synthetic revocation'});
  assert.equal(l.store.entry(peer,'query',copy.id),null);
  assert.equal(l.store.readTrace(peer,'query',l.first).status,'denied');
  assert.equal(l.store.readTrace(l.solver,'query',l.first).status,'ok');
});
