import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { test, type TestContext } from 'node:test';
import { MAX_FIELD_BYTES } from '../src/evidence/capture.js';
import { SolverMemory, type MemoryOptions, type MemoryPurpose } from '../src/evidence/session.js';
import type { ReviewPackage } from '../src/evidence/review.js';
import type { Revision } from '../src/evidence/store.js';
import type { TraceCitation } from '../src/evidence/traces.js';
import { estimateTokens } from '../src/evidence/views.js';
import { lab, NOTE, TRIAL } from './evidence-lab.js';

const ref = ({ id, rev }: Revision) => ({ id, rev });
const read = { name: 'notice', version: 'edition-2', args: { name: 'notice' }, result: NOTE, exit: 'success' as const };
const parse = (r: { text: string }) => JSON.parse(r.text);
const intent = (basis: Revision, goal = '隐藏目标') => ({ kind: 'intent', goal, basis: [ref(basis)] });

function setup(t: TestContext, changes: Partial<MemoryOptions> = {}) {
  const sessions: SolverMemory[] = [];
  t.after(() => sessions.forEach(s => s.close()));
  const l = lab(t);
  let now = 1;
  const calls: { purpose: MemoryPurpose; action: string; value: unknown; versions: string[] }[] = [];
  const options: MemoryOptions = {
    trialId: TRIAL, workerId: 'w1', branchId: 'b1', jobId: 'job-notes', runId: 'execution',
    workspace: 'ws-1', active: () => true, now: () => now, retainUntil: 5_000,
    ...changes,
    call: async (purpose, action, value, versions, signal) => {
      calls.push({ purpose, action, value, versions });
      if (changes.call) return changes.call(purpose, action, value, versions, signal);
      const pkg = value as ReviewPackage;
      return { verdict: 'supported', citations: pkg.evidence.map(e => e.citation), basis: '模拟独立审校' };
    },
  };
  l.at(now);
  function open(overrides: Partial<MemoryOptions> = {}) {
    const s = new SolverMemory(l.store, { ...options, ...overrides });
    sessions.push(s);
    return s;
  }
  let session = open();
  function sample(action = 'read', data = read) {
    const trace = session.capture(action, data);
    const entry = l.store.facts(session.reader, 'query').find(e => e.citations[0]?.traceId === trace.traceId)!;
    assert.ok(entry);
    return entry;
  }
  return {
    l, calls, sample, open, get session() { return session; },
    at(value: number) { now = value; l.at(value); },
    restart() { sessions.forEach(s => s.close()); l.reopen(); session = open(); return session; },
    async propose(action: string, value: object) { return parse(await session.tool(action, 'propose_note', value)); },
    async ask(action: string, value: object) { return parse(await session.tool(action, 'ask_memory', value)); },
    audit() {
      const grantId = l.store.grantAccess(TRIAL, { readerId: 'auditor', audit: true });
      return l.store.audit({ trialId: TRIAL, id: 'auditor', grantId });
    },
  };
}

test('T35 Solver intent transitions, scoped results, immutable revisions, stale edits, backlinks and cycles', async t => {
  const h = setup(t, { intentView: true });
  const primary = h.sample();
  const value = intent(primary);
  const created = await h.propose('create', value);
  assert.equal(created.status, 'inferred');
  assert.equal(created.state, 'open');
  assert.equal(created.rev, 1);
  for (const [n, bad] of [
    { goal: '' }, { verify: false }, { basis: [] }, { author: 'solver:b1' }, { status: 'verified' },
    { branchId: 'b1' }, { state: 'confirmed' }, { basis: [{ id: 'missing', rev: 1 }] }, { results: [ref(primary)] },
  ].entries()) await assert.rejects(h.propose('bad-' + n, { ...value, ...bad }));
  const second = await h.propose('related', {
    ...value, goal: '另一个目标', relation: { type: 'refines', ...ref(created) },
  });
  await assert.rejects(h.propose('loop', {
    ...value, ...ref(created), relation: { type: 'replaces', ...ref(second) },
  }), /cycle/);
  await assert.rejects(h.propose('self', {
    ...value, ...ref(created), relation: { type: 'refines', ...ref(created) },
  }), /cycle/);
  const editing = { ...value, ...ref(created), state: 'testing', method: '独立检查' };
  const changes = await Promise.allSettled([h.propose('edit-a', editing), h.propose('edit-b', editing)]);
  assert.equal(changes.filter(r => r.status === 'fulfilled').length, 1);
  assert.equal(changes.filter(r => r.status === 'rejected').length, 1);
  const current = { ...value, id: created.id, rev: 2 };
  for (const state of ['confirmed', 'refuted']) await assert.rejects(h.propose('no-results-' + state, { ...current, state }));
  const result = h.sample('verify', { ...read, name: 'updated', version: 'edition-3', result: '核实变更' });
  const closed = await h.propose('close', { ...current, state: 'confirmed', results: [ref(result)] });
  assert.equal(closed.rev, 3);
  const query = await h.ask('by-version', { version: 'edition-3' });
  assert.deepEqual(query.intents.map(ref), [ref(closed)]);
  const reverse = await h.ask('by-intent', { id: closed.id });
  assert.deepEqual(reverse.entries.map(ref), [ref(primary), ref(result)]);
  assert.deepEqual(reverse.intents.map(ref), [ref(closed)]);
  assert.doesNotMatch(h.session.brief('main').text, /隐藏目标/);
  await assert.rejects(h.propose('no-reopen', { ...value, ...ref(closed), state: 'open' }));
  const renewed = await h.propose('reopen', { ...value, ...ref(closed), state: 'open', reopened: '已有新通知' });
  assert.equal(renewed.rev, 4);
  h.restart();
  assert.deepEqual(await h.propose('create', value), created);
  await assert.rejects(h.propose('create', { ...value, goal: 'replace' }));
  assert.equal(h.audit().intents.length, 5);
  assert.equal(h.l.store.facts(h.session.reader, 'query').length, 2);
  const cross = h.open({ workerId: 'peer', branchId: 'peer', runId: 'other' });
  await assert.rejects(cross.tool('write', 'propose_note', value));
  assert.deepEqual(h.l.store.intents(cross.reader), []);
  assert.equal(h.calls.length, 0);
});

for (const reason of ['contest', 'withdraw', 'taint', 'expiry', 'usage', 'workspace'] as const) {
  test('T36 T49 intent invalidation, per-revision notifications and restart on ' + reason, async t => {
    const h = setup(t, { intentView: true, sourcePolicies: {
      'edition-2': { retainUntil: reason === 'expiry' ? 11 : 200, ...(reason === 'usage' && { useUntil: 11 }) },
      'edition-3': { retainUntil: 200 },
    } });
    const affected = h.sample();
    const other = h.sample('control', { ...read, name: 'unaffected', version: 'edition-3', result: '独立依据' });
    const active = await h.propose('active', intent(affected));
    const control = await h.propose('control', intent(other, '无关目标'));
    await h.session.delivered('active', 'delivered');
    await h.session.delivered('control', 'unsent');
    const sibling = h.open({ readerId: 'other-reader' });
    const clipped = parse(await sibling.tool('clipped', 'ask_memory', { query: '无关目标', limit: 1 }));
    assert.deepEqual(clipped.intents.map(ref), [ref(control)]);
    await sibling.delivered('clipped', 'delivered');
    const brief = await h.session.handoff('compact', 'compaction', []);
    h.session.markBrief(brief.id, 'submitted');
    h.session.markBrief(brief.id, 'unknown');
    assert.match(brief.text, /隐藏目标/);
    const store = h.l.store;
    const trace = affected.citations[0]!.traceId;
    if (reason === 'contest') store.contest(TRIAL, affected.id, { by: 'operator', reason: 'retired' });
    if (reason === 'taint') store.taintTrace(TRIAL, trace, 'invalid source');
    if (reason === 'withdraw') store.withdrawTrace(TRIAL, trace, 'withdrawn');
    if (reason === 'expiry' || reason === 'usage') h.at(11);
    if (reason === 'workspace') store.setWorkspace(TRIAL, 'b1', 'new');
    assert.ok(!store.intents(h.session.reader).some(i => i.id === active.id));
    assert.equal(store.cachedBrief(h.session.reader, 'compaction', { intentView: true }), null);
    if (reason === 'workspace') return;
    h.restart();
    const { session } = h;
    const isolated = ['taint', 'withdraw'].includes(reason);
    assert.equal(session.isolated(), isolated);
    if (isolated) h.l.store.confirmIsolation(TRIAL, 'b1', 'test');
    assert.deepEqual(h.l.store.intents(session.reader).map(ref), [ref(control)]);
    assert.ok(h.audit().intents.find(i => i.id === active.id)?.invalid);
    const notices = () => h.l.store.notices(session.reader).filter(n => n.entryId === active.id);
    assert.equal(notices().length, 1);
    assert.equal(h.l.store.notices(sibling.reader).filter(n => n.entryId === active.id).length, 0);
    await assert.rejects(h.propose('active', intent(affected)));
    const notice = session.brief();
    assert.match(notice.text, /依据失效/);
    assert.doesNotMatch(notice.text, /隐藏目标/);
    session.markBrief(notice.id, 'submitted');
    session.markBrief(notice.id, 'visible');
    assert.ok(notices()[0]!.delivered);
    h.restart();
    assert.equal(notices().length, 1);
    assert.doesNotMatch(h.session.brief().text, /依据失效|隐藏目标/);
    assert.equal(h.calls.length, 0);
  });
}

test('T37 five progress states, sharing, branch-private fields and exact clean-room windows', async t => {
  const h = setup(t, { intentView: true });
  const { l, session } = h;
  const basis = h.sample();
  const outcome = h.sample('local-check', {
    ...read, version: 'check-3', result: '仅该次检验不符\n不能共享的相邻行', args: { name: '隐私参数' },
  });
  const shared = l.store.share(TRIAL, outcome.id, 'operator');
  const privateOutcome = h.sample('other-check', { ...read, version: 'check-4', result: '不可共享的检验结果' });
  for (const [i, state] of ['open', 'testing', 'confirmed', 'refuted', 'abandoned', 'abandoned', 'refuted'].entries()) {
    const goal = '旧分支目标-' + i;
    const payload = intent(basis, goal);
    let current = await h.propose('create-' + i, payload);
    if (state !== 'open') current = await h.propose('try-' + i, { ...payload, ...ref(current), state: 'testing', method: '验证方式' });
    if (state !== 'open' && state !== 'testing') {
      const results = i === 5 ? [] : [ref(i === 6 ? privateOutcome : shared)];
      await h.propose('final-' + i, { ...payload, ...ref(current), state, results,
        condition: '私有条件-' + i, appliesTo: '仅限当前情况', reopenWhen: '重试建议' });
    }
  }
  const main = session.brief();
  const compact = await session.handoff('compact', 'compaction', [shared.citations[0]!.traceId]);
  for (const brief of [main, compact]) {
    assert.ok(estimateTokens(brief.text) <= 1200);
    assert.match(brief.text, /旧分支目标-0/);
    assert.match(brief.text, /旧分支目标-1/);
    assert.match(brief.text, /私有条件-3/);
    assert.match(brief.text, /已放弃，未证伪/);
    assert.doesNotMatch(brief.text, /旧分支目标-2|私有条件-5/);
  }
  const clean = h.open({ parent: 'b1', branchId: 'clean', runId: 'fresh', readerId: 'solver:clean' });
  const peer = h.open({ workerId: 'peer', branchId: 'peer', runId: 'peer' });
  const room = await clean.handoff('room', 'cleanroom', []);
  assert.match(room.text, /仅该次检验不符/);
  const forbid = /旧分支目标|私有条件|重试建议|验证方式|隐私参数|相邻行|不可共享|意图/;
  for (const result of [room, peer.brief(), clean.brief(), await clean.tool('lookup', 'ask_memory', {}),
    await clean.tool('read', 'read_trace', shared.citations[0]), await peer.tool('lookup', 'ask_memory', {})]) {
    assert.doesNotMatch(result.text, forbid);
  }
  const tRef = { traceId: shared.citations[0]!.traceId, version: 1, field: 'result' as const };
  const exact = l.store.readTrace(clean.reader, 'query', tRef);
  assert.ok(exact.status === 'ok' && exact.text === shared.citations[0]!.quote);
  assert.deepEqual(l.store.suggest(clean.reader, 'query', tRef, '相邻行'), []);
  assert.deepEqual(l.store.search(clean.reader, '相邻行').slices, []);
  const crossLine = { version: 'check-3', query: '不符 不能共享' };
  const own = await h.ask('cross-line', crossLine);
  assert.equal(own.slices[0].quote, '不符\n不能共享');
  assert.equal(parse(await clean.tool('cross-line-clean', 'ask_memory', crossLine)).status, 'no_visible_match');
  await assert.rejects(clean.tool('private', 'read_trace', l.cite(session.reader, tRef.traceId, 'result', '相邻行')));
  assert.deepEqual(l.store.intents(clean.reader), []);
  assert.deepEqual(l.store.intents(session.reader, 'peer'), []);
  assert.deepEqual(l.store.intents(session.reader, 'subtask'), []);
  assert.throws(() => l.store.rerender(clean.reader, compact.id));
  l.store.contest(TRIAL, shared.id, { by: 'operator', reason: 'obsolete' });
  assert.doesNotMatch(clean.brief('cleanroom').text, /仅该次检验不符/);
  assert.equal(l.store.readTrace(clean.reader, 'query', tRef).status, 'denied');
  assert.equal(h.calls.length, 0);
});

test('T38 view opt-in does not require a model or activate either model experiment', async t => {
  for (const options of [{}, { intentView: false }, { intentView: true, memoryAgent: false }, { intentView: true }]) {
    const h = setup(t, options);
    const basis = h.sample();
    if (options.intentView) {
      await h.propose('intent', intent(basis));
      assert.match(h.session.brief().text, /隐藏目标/);
      assert.equal((await h.ask('version', { version: read.version })).intents.length, 1);
    } else {
      await assert.rejects(h.propose('intent', intent(basis)));
      assert.ok(!Object.hasOwn(await h.ask('version', { version: read.version }), 'intents'));
      assert.doesNotMatch(h.session.brief().text, /意图/);
    }
    await assert.rejects(h.ask('semantic', { query: '不同词', semantic: true }));
    await h.session.handoff('compact', 'compaction', [basis.citations[0]!.traceId]);
    assert.equal(h.calls.length, 0);
    const note = { kind: 'note', topic: 'topic', assertion: '独立主张', citations: basis.citations, verify: true };
    await h.propose('ordinary', note);
    await h.propose('ordinary', note);
    assert.deepEqual(h.calls.map(c => c.purpose), options.memoryAgent === false ? [] : ['review']);
  }
});

test('T47 one same-branch organization sees only omitted slices, verifies observations locally and cannot self-review', async t => {
  const h = setup(t, { organize: true, call: async (purpose, _action, packet) => {
    assert.equal(purpose, 'organize');
    const { slices } = packet as { slices: TraceCitation[] };
    return { observations: slices, explanation: '对最终安排的一种尚未核实的解释', verdict: 'supported', state: 'confirmed' };
  } });
  const main = h.sample();
  const trace = main.citations[0]!.traceId;
  const covered = h.sample('covered', { ...read, result: '单行完整记录' });
  assert.equal(h.calls.length, 0);
  h.at(500);
  h.session.brief('main');
  await h.session.handoff('nothing', 'compaction', []);
  await h.session.handoff('covered', 'compaction', [covered.citations[0]!.traceId]);
  await h.session.handoff('room', 'cleanroom', [trace]);
  const sibling = h.open({ workerId: 'peer', branchId: 'other', runId: 'run-2' });
  await sibling.handoff('foreign', 'compaction', [trace]);
  assert.equal(h.calls.length, 0);
  const response = await h.session.handoff('overlap', 'compaction', [trace, trace]);
  const packet = h.calls[0]!.value as { slices: TraceCitation[] };
  assert.equal(packet.slices.length, 1);
  assert.equal(packet.slices[0]!.quote, '确认改用 B 室');
  assert.deepEqual(h.calls[0]!.versions, [read.version]);
  assert.match(response.text, /直接观察.*\n  引文 notice@edition-2 .*@v1 result\[13,31\) 「确认改用 B 室」/);
  assert.match(response.text, /推测·未核验.*尚未核实的解释/);
  assert.doesNotMatch(response.text, /已核验|意图/);
  const notes = h.l.store.entries(h.session.reader, 'query');
  assert.ok(notes.some(e => e.author === 'memory:organize' && e.status === 'inferred'));
  assert.equal(h.l.store.reviews(TRIAL).length, 0);
  await h.session.handoff('overlap', 'compaction', [trace]);
  h.restart();
  await h.session.handoff('later', 'compaction', [trace]);
  assert.deepEqual(h.calls.map(c => c.purpose), ['organize']);
  assert.equal(h.audit().events.filter(e => e.name === 'organize_applied').length, 1);
  h.l.store.contest(TRIAL, covered.id, { by: 'test', reason: 'unrelated' });
  assert.match(h.session.brief('compaction').text, /确认改用 B 室/);
  h.l.store.withdrawTrace(TRIAL, trace, 'withdraw');
  assert.doesNotMatch(h.l.store.render(h.session.reader, 'compaction').text, /确认改用 B 室|尚未核实的解释/);
});

test('T45 T47 compaction shares an exact long quote with the organizer explanation in the same brief', async t => {
  const line = '列'.repeat(640);
  const h = setup(t, { organize: true, call: async (_purpose, _action, value) => ({
    observations: (value as { slices: TraceCitation[] }).slices, explanation: '可能需要核对后一项',
  }) });
  const first = h.sample('read', { ...read, result: '清单\n' + line });
  const id = first.citations[0]!.traceId;
  const compact = await h.session.handoff('compact', 'compaction', [id]);
  const check = (text: string) => {
    assert.match(text, /\[推测·未核验\] note · 整理建议：可能需要核对后一项/);
    assert.match(text, /\[直接观察\] fact/);
    assert.equal(text.split(line).length - 1, 1);
    assert.equal(text.split(id + '@v1 result[7,1927)').length - 1, 2);
    assert.ok(estimateTokens(text) <= 1200);
  };
  check(compact.text);
  const main = h.session.brief('main').text;
  assert.ok(main.includes(line));
  assert.doesNotMatch(main, /可能需要核对后一项|见上/);
  h.restart();
  check(h.l.store.rerender(h.session.reader, compact.id).text);
  assert.deepEqual(h.calls.map(c => c.purpose), ['organize']);
});

test('T45 equal quote text stays distinct across source, version, field and interval', t => {
  const { l } = setup(t);
  const quote = '短行';
  const args = { line: quote };
  const body = JSON.stringify(args) + '\n' + quote;
  const first = l.record('one', 'read_note', args, body);
  const second = l.record('one', 'read_note', args, body + '\n更正');
  const other = l.record('other', 'read_note', args, body);
  assert.equal(first.traceId, second.traceId);
  assert.notEqual(first.version, second.version);
  const c = l.cite(l.solver, first.traceId, 'result', quote);
  const later = l.store.suggest(l.solver, 'query', c, quote).at(-1)!;
  const arg = l.cite(l.solver, first.traceId, 'arguments', quote);
  assert.notEqual(c.start, later.start);
  assert.equal(c.start, arg.start);
  const refs = [c, later, arg, l.cite(l.solver, first.traceId, 'result', quote, second.version),
    l.cite(l.solver, other.traceId, 'result', quote), c];
  for (const [i, citation] of refs.entries()) l.store.propose(l.solver, {
    kind: 'note', topic: '条目' + i, assertion: '自述「短行」', citations: [citation],
    appliesTo: '单条适用' + i, reopenWhen: '另查' + i,
  });
  const brief = l.store.render(l.solver, 'compaction');
  assert.equal(brief.omitted, 0);
  const lines = brief.text.split('\n').filter(line => line.startsWith('  引文 '));
  assert.equal(lines.length, 6);
  assert.ok(lines.slice(0, 5).every(line => line.endsWith('「短行」')));
  assert.ok(lines[5]!.includes(first.traceId + '@v1 result[' + c.start + ',' + c.end + ') 见上'));
  assert.equal(brief.text.split('自述「短行」').length - 1, 6);
  assert.match(brief.text, /范围 单条适用5 · 重开条件 另查5/);
});

test('T45 omitted or restricted quotes cannot anchor another block', t => {
  const { l } = setup(t);
  const { traceId } = l.record('large', 'read_note', {}, '保留正文');
  const c = l.cite(l.solver, traceId, 'result', '保留正文');
  for (const assertion of ['长'.repeat(1300), '短判断']) {
    l.store.propose(l.solver, { kind: 'note', topic: '候选项', assertion, citations: [c] });
  }
  const compact = l.store.render(l.solver, 'compaction');
  assert.equal(compact.omitted, 1);
  assert.match(compact.text, /短判断/);
  assert.match(compact.text, /「保留正文」/);
  assert.doesNotMatch(compact.text, /见上/);
  l.store.withdrawTrace(TRIAL, traceId, 'synthetic');
  const grantId = l.store.grantAccess(TRIAL, { readerId: 'audit', audit: true });
  const audit = l.store.render({ trialId: TRIAL, id: 'audit', grantId }, 'audit', { budget: 5000 });
  assert.equal(audit.entries.length, 2);
  assert.equal(audit.text.split('原文已撤回').length - 1, 2);
  assert.doesNotMatch(audit.text, /保留正文|见上/);
});

test('T45 a peer without raw access receives no quote anchors, including after a grant is revoked', async t => {
  const h = setup(t);
  const raw = '条目之外的限定原文';
  const { traceId } = h.l.record('read', 'read_note', {}, raw);
  const citation = h.l.cite(h.l.solver, traceId, 'result', raw);
  for (const topic of ['观察一', '观察二']) {
    const claim = await h.propose(topic, { kind: 'fact', topic, assertion: '独立结论', citations: [citation], verify: true });
    assert.equal(claim.status, 'verified');
    h.l.store.share(TRIAL, claim.id, 'test');
  }
  const peer = h.open({ workerId: 'peer', branchId: 'other', runId: 'peer' }).reader;
  const denied = (grantId?: string) => {
    const text = h.l.store.render(grantId ? { ...peer, grantId } : peer, 'peer').text;
    assert.equal(text.split('原文未授权').length - 1, 2);
    assert.doesNotMatch(text, /条目之外的限定原文|见上/);
  };
  denied();
  const grantId = h.l.store.grantAccess(TRIAL, { readerId: peer.id });
  const granted = h.l.store.render({ ...peer, grantId }, 'peer').text;
  assert.equal(granted.split(raw).length - 1, 1);
  assert.equal(granted.split(' 见上').length - 1, 1);
  h.l.store.revokeAccess(TRIAL, grantId);
  denied(grantId);
});

test('T47 T50 unavailable, invalid or interrupted organization retains only eligible local evidence and never resends', async t => {
  for (const reason of ['authorization', 'quota', 'timeout', 'unknown', 'cancelled', 'fabricated']) {
    const cancel = new AbortController();
    const h = setup(t, { organize: true, call: async (_purpose, _action, raw) => {
      if (reason === 'cancelled') cancel.abort();
      if (reason === 'fabricated') {
        const { slices } = raw as { slices: TraceCitation[] };
        return { observations: [{ ...slices[0], quote: '伪造文字' }], explanation: '不可信解释' };
      }
      throw new Error(reason);
    } });
    const trace = h.sample().citations[0]!.traceId;
    const first = h.session.handoff('same-action', 'compaction', [trace], cancel.signal);
    if (reason === 'cancelled') await assert.rejects(first);
    else {
      const result = await first;
      assert.match(result.text, /主动整理不可用/);
      assert.match(result.text, /拟用 A 室/);
      assert.doesNotMatch(result.text, /伪造文字|不可信解释|确认改用 B 室/);
    }
    h.restart();
    await h.session.handoff('same-action', 'compaction', [trace]);
    assert.equal(h.calls.length, 1);
    assert.equal(h.l.store.facts(h.session.reader, 'query').length, 1);
  }
});

const semanticInput = { query: '此后在哪儿集合，先前何处有分歧？', version: read.version, semantic: true };
function semanticAnswer(input: unknown, conflict = false) {
  const { slices } = input as { slices: TraceCitation[] };
  return { answers: slices.map((c, index) => ({
    text: index ? '更正后选择后一地点' : '先前的暂定地点', citations: [c], status: 'verified',
  })), conflict };
}

test('T48 explicit semantic result cites visible source ranges without becoming evidence or triggering a review', async t => {
  const h = setup(t, { semantic: true, call: async (_purpose, _action, value) => semanticAnswer(value) });
  h.sample();
  h.sample('different', { ...read, version: 'other-edition', result: '不可误用的另一版' });
  const before = h.l.store.entries(h.session.reader, 'query');
  const literal = await h.ask('literal', { query: '确认改用', semantic: true, version: read.version });
  assert.deepEqual(literal.slices.map((s: TraceCitation) => s.quote), ['确认改用 B 室']);
  const empty = await h.ask('empty', { ...semanticInput, version: 'absent' });
  assert.equal(empty.status, 'no_visible_match');
  assert.equal((await h.ask('local', { ...semanticInput, semantic: false })).status, 'no_visible_match');
  assert.equal(h.calls.length, 0);
  const reply = await h.ask('semantic', semanticInput);
  assert.equal(reply.answers.length, 2);
  assert.equal(reply.answers[0].text, '先前的暂定地点');
  assert.equal(reply.answers[1].text, '更正后选择后一地点');
  assert.equal(reply.answers[0].status, 'inferred');
  assert.equal(reply.answers[1].status, 'inferred');
  assert.equal(reply.conflict, false);
  const packet = h.calls[0]!.value as { question: string; slices: TraceCitation[] };
  assert.equal(packet.question, semanticInput.query);
  assert.deepEqual(packet.slices.map(s => s.quote), ['拟用 A 室', '确认改用 B 室']);
  assert.doesNotMatch(JSON.stringify(packet), /不可误用|other-edition|意图/);
  assert.deepEqual(h.calls[0]!.versions, [read.version]);
  for (const [i, answer] of reply.answers.entries()) {
    assert.deepEqual(answer.citations, [packet.slices[i]]);
    const raw = parse(await h.session.tool('check-' + i, 'read_trace', answer.citations[0]));
    assert.equal(raw.text, packet.slices[i]!.quote);
  }
  await h.session.delivered('semantic', 'delivered');
  assert.deepEqual(h.l.store.entries(h.session.reader, 'query'), before);
  assert.equal(h.l.store.reviews(TRIAL).length, 0);
  h.restart();
  const replay = await h.ask('semantic', semanticInput);
  assert.deepEqual(h.calls.map(c => c.purpose), ['semantic']);
  assert.doesNotMatch(JSON.stringify(replay), /更正后选择/);
  assert.doesNotMatch(h.session.brief('compaction').text, /更正后选择/);
});

test('T48 conflict is shown side by side and never resolved by an unsupported interpretation', async t => {
  const h = setup(t, { semantic: true, call: async (_purpose, _action, value) => semanticAnswer(value, true) });
  h.sample();
  const response = await h.ask('conflict', semanticInput);
  assert.equal(response.conflict, true);
  assert.deepEqual(response.answers.map((answer: { text: string }) => answer.text), ['拟用 A 室', '确认改用 B 室']);
  assert.doesNotMatch(JSON.stringify(response), /更正后选择|先前的暂定/);
  const small = await h.ask('clip', { ...semanticInput, limit: 1 });
  assert.equal(small.conflict, true);
  assert.deepEqual(small.answers, []);
  assert.equal(small.omittedAnswers, 2);
});

test('T48 semantic answers and fallback respect escaped wire room before registering citations', async t => {
  let room = 256, fail = false;
  const h = setup(t, { semantic: true, intentView: true, queryRoom: () => room,
    call: async (_purpose, _action, value) => {
      if (fail) throw new Error('unavailable');
      const { slices } = value as { slices: TraceCitation[] };
      return { answers: [{ text: '在 B 室', citations: [slices.at(-1)!] }] };
    } });
  h.sample();
  const ask = async (action: string, input: object = semanticInput) => {
    const reply = await h.session.tool(action, 'ask_memory', input);
    const bytes = Buffer.byteLength(JSON.stringify(reply.text)) - 2;
    assert.ok(bytes <= room, action + ' used ' + bytes + ' of ' + room);
    return parse(reply);
  };
  const local = await ask('local', { version: read.version });
  assert.equal(local.slices.length, 1);
  const clipped = await ask('clipped');
  assert.deepEqual(clipped.slices, local.slices);
  assert.equal(clipped.answers?.length ?? 0, 0);
  assert.equal(clipped.omittedAnswers, 1);
  const receipt = h.l.store.claim(h.session.reader, 'tool', 'clipped', ['ask_memory', semanticInput]).refs!;
  assert.deepEqual(receipt.traces, local.slices.map(({ quote: _quote, ...ref }: TraceCitation) => ref));
  fail = true;
  const failed = await ask('failed');
  assert.deepEqual(failed.slices, local.slices);
  assert.equal(failed.limitation, 'unavailable');
  room = 2048;
  assert.equal((await ask('unavailable')).limitation, 'unavailable');
  fail = false;
  assert.equal((await ask('fits')).answers[0].text, '在 B 室');
  room = 64;
  assert.equal((await ask('tiny')).status, 'omitted');
  room = 0;
  await assert.rejects(ask('no-room'), /No memory reply space/);
  assert.equal(h.calls.length, 4);
});

test('T48 semantic conflicts fit as a group including escaped quotes and the final comma', async t => {
  let room = Infinity;
  const h = setup(t, { semantic: true, queryRoom: () => room,
    call: async (_purpose, _action, value) => semanticAnswer(value, true) });
  h.sample('read', { ...read, result: '拟用 "A" 室\n确认改用 "B" 室' });
  const ask = (action: string) => h.session.tool(action, 'ask_memory', semanticInput);
  const full = await ask('full');
  assert.equal(parse(full).answers.length, 2);
  room = Buffer.byteLength(JSON.stringify(full.text)) - 2;
  assert.equal((await ask('equal')).text, full.text);
  room--;
  const clipped = await ask('clipped');
  assert.deepEqual(parse(clipped).answers, []);
  assert.equal(parse(clipped).omittedAnswers, 2);
  const receipt = h.l.store.claim(h.session.reader, 'tool', 'clipped', ['ask_memory', semanticInput]).refs!;
  assert.equal(receipt.traces.length, parse(clipped).slices.length + parse(clipped).attempts.length);
});

test('T48 semantic results count every JSON field against the archive ceiling even without wire limits', async t => {
  let texts = ['x'];
  const h = setup(t, { semantic: true, call: async (_purpose, _action, value) => {
    const { slices } = value as { slices: TraceCitation[] };
    return { answers: texts.map(text => ({ text, citations: [slices.at(-1)!] })) };
  } });
  h.sample();
  const ask = (action: string) => h.session.tool(action, 'ask_memory', semanticInput);
  const one = parse(await ask('one'));
  const header = Buffer.byteLength(JSON.stringify({ ...one, answers: [] }));
  const item = Buffer.byteLength(JSON.stringify(one.answers[0])) - 1;
  const count = 32;
  const budget = MAX_FIELD_BYTES - header - count * item - (count - 1);
  texts = Array.from({ length: count }, (_, i) => 'x'.repeat(Math.floor(budget / count) + Number(i < budget % count)));
  assert.equal(Buffer.byteLength((await ask('equal')).text), MAX_FIELD_BYTES);
  texts[count - 1] += 'x';
  const clipped = await ask('over');
  assert.ok(Buffer.byteLength(clipped.text) <= MAX_FIELD_BYTES);
  assert.equal(parse(clipped).answers.length, count - 1);
  assert.equal(parse(clipped).omittedAnswers, 1);
});

test('T40 T48 only inferences actually included in a delivered semantic response are reviewed', async t => {
  const h = setup(t, { semantic: true, call: async (purpose, _action, value) => {
    if (purpose === 'semantic') return semanticAnswer(value);
    const pkg = value as ReviewPackage;
    return { verdict: 'supported', citations: pkg.evidence.map(e => e.citation), basis: '审校核对' };
  } });
  const source = h.sample();
  for (const key of ['A', 'B']) {
    await h.propose('propose-' + key, { kind: 'note', topic: 'room', assertion: '判断' + key, citations: source.citations });
  }
  const query = { ...semanticInput, limit: 1, topic: 'room' };
  const answer = await h.ask('ask', query);
  assert.equal(answer.entries.length, 1);
  assert.equal(answer.entries[0].assertion, '判断A');
  assert.equal((h.calls[0]!.value as { entries: unknown[] }).entries.length, 2);
  await h.session.delivered('ask', 'unknown');
  assert.deepEqual(h.calls.map(c => c.purpose), ['semantic']);
  h.restart();
  await h.session.delivered('ask', 'delivered');
  await h.session.delivered('ask', 'delivered');
  assert.deepEqual(h.calls.map(c => c.purpose), ['semantic', 'review']);
  assert.equal((h.calls[1]!.value as ReviewPackage).target.entryId, answer.entries[0].id);
  await h.ask('ordinary', { topic: 'room' });
  await h.session.delivered('ordinary', 'delivered');
  assert.deepEqual(h.calls.map(c => c.purpose), ['semantic', 'review', 'review']);
});

test('T48 semantic history depends on the whole input without consuming an undisplayed inference', async t => {
  const h = setup(t, { semantic: true, call: async (_purpose, _action, value) => {
    const { slices } = value as { slices: TraceCitation[] };
    return { answers: [{ text: '间接依赖后一判断', citations: [slices[0]] }] };
  } });
  const first = h.sample('first', { ...read, result: '内联引文' });
  const hidden = await h.propose('hidden', { kind: 'note', topic: '待查', assertion: '后一判断', citations: first.citations });
  await h.session.delivered('hidden', 'unsent');
  const other = h.sample('other', { ...read, version: 'unrelated', result: '无关记录' });
  const query = { ...semanticInput, limit: 1 };
  const result = await h.ask('ask', query);
  assert.equal(result.answers.length, 1);
  assert.deepEqual(result.entries.map(ref), [ref(first)]);
  assert.deepEqual((h.calls[0]!.value as { entries: Revision[] }).entries.map(ref), [ref(first), ref(hidden)]);
  await h.session.delivered('ask', 'delivered');
  assert.deepEqual(h.audit().consumption.map(r => r.entryId), [first.id]);
  assert.equal(h.l.store.reviews(TRIAL).length, 0);
  h.restart();
  h.l.store.contest(TRIAL, other.id, { by: 'test', reason: 'unrelated' });
  assert.equal(h.session.validOutput('ask'), true);
  h.l.store.contest(TRIAL, hidden.id, { by: 'test', reason: 'changed' });
  assert.equal(h.session.validOutput('ask'), false);
  assert.equal(h.session.isolated(), false);
  assert.deepEqual(h.audit().notices.map(n => n.entryId), [hidden.id]);
  assert.doesNotMatch(JSON.stringify(await h.ask('ask', query)), /后一判断/);
  assert.deepEqual(h.calls.map(c => c.purpose), ['semantic']);
});

test('T48 an omitted semantic answer introduces no hidden material versions or history dependencies', async t => {
  let room = Infinity;
  const h = setup(t, { semantic: true, queryRoom: () => room, call: async (_purpose, _action, value) => {
    const { slices } = value as { slices: TraceCitation[] };
    return { answers: [{ text: '参照第二份记录', citations: [slices[0]] }] };
  } });
  h.sample('local', { ...read, version: 'first', result: '首份' });
  const hidden = h.sample('hidden', { ...read, version: 'second', result: '次份' });
  const input = { query: semanticInput.query, semantic: true, name: read.name, limit: 1 };
  const full = await h.session.tool('full', 'ask_memory', input);
  assert.deepEqual(full.versions, ['first', 'second']);
  assert.doesNotMatch(full.text, /次份|second/);
  await h.session.delivered('full', 'delivered');
  room = 256;
  const clipped = await h.session.tool('clipped', 'ask_memory', input);
  assert.equal(parse(clipped).omittedAnswers, 1);
  assert.deepEqual(clipped.versions, ['first']);
  await h.session.delivered('clipped', 'delivered');
  h.restart();
  h.l.store.contest(TRIAL, hidden.id, { by: 'test', reason: 'correction' });
  assert.equal(h.session.validOutput('full'), false);
  assert.equal(h.session.validOutput('clipped'), true);
  assert.equal(h.session.validHistory(['clipped', 'full'], []), false);
  assert.equal(h.session.validHistory(['clipped'], []), true);
  assert.deepEqual(h.calls.map(c => c.versions), [['first', 'second'], ['first', 'second']]);
});

test('T48 semantic dependencies follow retained answers across grant revocation without widening raw reads', async t => {
  for (const state of ['unsent', 'clipped', 'unknown', 'delivered'] as const) {
    const h = setup(t, { semantic: true, call: async (_purpose, _action, value) => {
      const { slices } = value as { slices: TraceCitation[] };
      assert.deepEqual(slices.map(c => c.quote), ['本地', '授权阅读']);
      return { answers: [{ text: '综合两项', citations: [slices[0]] }] };
    } });
    h.sample('local', { ...read, result: '本地' });
    const peer = h.open({ workerId: 'peer', branchId: 'foreign', runId: 'peer' });
    const remote = peer.capture('shared', { ...read, result: '授权阅读' });
    const readerId = 'allowed';
    const grantId = h.l.store.grantAccess(TRIAL, { readerId });
    const reader = h.open({ readerId, grantId, queryRoom: () => state === 'clipped' ? 256 : Infinity });
    const reply = parse(await reader.tool('ask', 'ask_memory', { ...semanticInput, limit: 1 }));
    assert.equal(reply.answers?.length ?? 0, state === 'clipped' ? 0 : 1);
    await reader.delivered('ask', state === 'clipped' ? 'delivered' : state);
    assert.equal(h.audit().traceConsumption.some(r => r.traceId === remote.traceId), false);
    h.l.store.revokeAccess(TRIAL, grantId);
    assert.equal(reader.isolated(), state === 'unknown' || state === 'delivered', state);
    assert.equal(reader.validOutput('ask'), false);
  }
});

test('T47 organizer explanations depend on all sent ranges while direct observations retain their own basis', async t => {
  for (const when of ['in-flight', 'later', 'expiry', 'withdraw']) {
    const h = setup(t, { organize: true, sourcePolicies: {
      one: { retainUntil: 5000 }, two: when === 'expiry' ? { retainUntil: 100 } : { retainUntil: 5000, useUntil: 100 },
    }, call: async (_purpose, _action, value) => {
      const { slices } = value as { slices: TraceCitation[] };
      assert.deepEqual(slices.map(c => c.quote), ['新增观察', '另项']);
      if (when === 'in-flight') h.at(100);
      return { observations: [slices[0]], explanation: '来自整包的解释' };
    } });
    const a = h.sample('a', { ...read, version: 'one', result: '已见 A\n新增观察' });
    const b = h.sample('b', { ...read, version: 'two', result: '已见 B\n另项' });
    const ids = [a, b].map(e => e.citations[0]!.traceId);
    const handoff = await h.session.handoff('move', 'compaction', ids);
    assert.match(handoff.text, /新增观察/);
    if (when === 'in-flight') assert.doesNotMatch(handoff.text, /来自整包的解释/);
    else {
      assert.match(handoff.text, /来自整包的解释/);
      h.session.markBrief(handoff.id, 'submitted');
      const reader = h.open({ memoryAgent: false });
      const reply = await reader.tool('note', 'ask_memory', { topic: '整理建议' });
      assert.deepEqual(reply.versions, ['one', 'two']);
      assert.equal(parse(reply).entries[0].citations.length, 1);
      await reader.delivered('note', 'delivered');
      h.restart();
      assert.equal(h.session.validOutput('note'), true);
      assert.equal(h.session.validBrief(handoff.id, true), true);
      if (when === 'withdraw') h.l.store.withdrawTrace(TRIAL, ids[1]!, 'revoked');
      else h.at(100);
      assert.equal(h.session.validOutput('note'), false);
      assert.equal(h.session.validBrief(handoff.id, true), false);
      if (when === 'expiry') {
        h.restart();
        assert.equal(h.session.isolated(), false);
        assert.equal(h.l.store.outstandingRetention(TRIAL).length, 0);
      }
    }
    const refreshed = h.l.store.render(h.session.reader, 'compaction');
    assert.match(refreshed.text, /新增观察/);
    assert.doesNotMatch(refreshed.text, /来自整包的解释/);
    assert.equal(h.l.store.entries(h.session.reader, 'query').some(e => e.author === 'memory:organize'), false);
    assert.deepEqual(h.calls.map(c => c.purpose), ['organize']);
  }
});

test('T47 T48 legacy auxiliary receipts cannot vouch for model text but ordinary reads remain reusable', async t => {
  const h = setup(t, { semantic: true, organize: true, call: async (purpose, _action, packet) => {
    if (purpose === 'semantic') return semanticAnswer(packet);
    return { observations: (packet as { slices: TraceCitation[] }).slices, explanation: '旧版整理解释' };
  } });
  const record = h.sample();
  await h.ask('ordinary', { version: read.version });
  await h.session.delivered('ordinary', 'delivered');
  await h.ask('ask', semanticInput);
  await h.session.delivered('ask', 'delivered');
  const drop = [record.citations[0]!.traceId];
  const summary = await h.session.handoff('handoff', 'compaction', drop);
  assert.match(summary.text, /旧版整理解释/);
  const db = new DatabaseSync(h.l.file);
  try {
    const journal = db.prepare('SELECT refs FROM ev_actions').all();
    assert.doesNotMatch(JSON.stringify(journal), /旧版整理解释|拟用 A 室|确认改用 B 室|先前的暂定地点/);
    db.exec(`UPDATE ev_actions SET refs=json_remove(refs,'$.semantic') WHERE purpose='tool';
      UPDATE ev_actions SET refs=COALESCE(json_extract(refs,'$.traces'),refs) WHERE purpose='organize';
      UPDATE ev_actions SET refs=NULL WHERE purpose='semantic'`);
  } finally { db.close(); }
  h.restart();
  assert.equal(h.session.validOutput('ordinary'), true);
  assert.equal(h.session.validOutput('ask'), false);
  const rebuilt = await h.session.handoff('handoff', 'compaction', drop);
  assert.match(rebuilt.text, /确认改用 B 室/);
  assert.doesNotMatch(rebuilt.text, /旧版整理解释/);
  assert.equal(h.session.validBrief(summary.id), false);
  assert.doesNotMatch(JSON.stringify(await h.ask('ask', semanticInput)), /先前的暂定地点/);
  assert.deepEqual(h.calls.map(c => c.purpose), ['semantic', 'organize']);
});

test('T48 T50 semantic failures and late source changes never reuse model text or repeat a send', async t => {
  for (const reason of ['authorization', 'quota', 'timeout', 'unknown', 'cancelled', 'fabricated', 'expired']) {
    const cancel = new AbortController();
    const h = setup(t, { semantic: true, call: async (_purpose, _action, value) => {
      if (reason === 'cancelled') cancel.abort();
      if (reason === 'fabricated') {
        const answer = semanticAnswer(value);
        answer.answers[1]!.citations[0]!.quote = '伪造文字';
        return answer;
      }
      if (reason === 'expired') { h.at(5000); return semanticAnswer(value); }
      throw new Error(reason);
    } });
    h.sample();
    const first = h.session.tool('same', 'ask_memory', semanticInput, cancel.signal);
    if (reason === 'cancelled') await assert.rejects(first);
    else {
      const result = await first;
      assert.equal(parse(result).answers, undefined);
      assert.ok(parse(result).limitation);
      assert.doesNotMatch(result.text, /伪造文字|更正后选择/);
      if (reason === 'expired') assert.doesNotMatch(result.text, /拟用 A 室|确认改用/);
      else assert.match(result.text, /拟用 A 室/);
    }
    h.restart();
    if (reason === 'cancelled') await assert.rejects(h.ask('same', semanticInput));
    else await h.ask('same', semanticInput);
    assert.deepEqual(h.calls.map(c => c.purpose), ['semantic']);
  }
});

test('T49 closed, single and combined switches, independent model purposes and clean-room scope', async t => {
  for (const options of [
    {}, { organize: false, semantic: false, intentView: false }, { intentView: true }, { organize: true }, { semantic: true },
    { semantic: true, organize: true, intentView: true }, { semantic: true, organize: true, intentView: true, memoryAgent: false },
  ]) {
    const h = setup(t, { ...options, call: async (purpose, _action, value) =>
      purpose === 'semantic' ? semanticAnswer(value) : { observations: (value as { slices: TraceCitation[] }).slices },
    });
    const evidence = h.sample();
    if (options.intentView) await h.propose('intent', intent(evidence));
    else await assert.rejects(h.propose('intent', intent(evidence)));
    const semantic = options.semantic && options.memoryAgent !== false;
    const organize = options.organize && options.memoryAgent !== false;
    if (semantic) await h.ask('ask', semanticInput);
    else await assert.rejects(h.ask('ask', semanticInput));
    const dropping = [evidence.citations[0]!.traceId];
    await h.session.handoff('compact', 'compaction', dropping);
    const clean = h.open({ branchId: 'clean', parent: 'b1', runId: 'clean' });
    assert.equal((await clean.handoff('room', 'cleanroom', dropping)).text, '');
    const reply = parse(await clean.tool('ask-clean', 'ask_memory', semantic ? semanticInput : { version: read.version }));
    assert.equal(reply.status, 'no_visible_match');
    assert.equal(h.l.store.intents(clean.reader).length, 0);
    assert.deepEqual(h.calls.map(c => c.purpose), [...(semantic ? ['semantic'] : []), ...(organize ? ['organize'] : [])]);
  }
});
