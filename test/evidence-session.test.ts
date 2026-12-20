import assert from 'node:assert/strict';
import { test, type TestContext } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { fullConfig, lab, meter, NOTE, TRIAL } from './evidence-lab.js';
import { MemoryAgent } from './evidence-legacy.js';
import { mockReviewer } from './evidence-reviewer.js';
import { header } from '../src/evidence/views.js';
import { SolverMemory, type MemoryOptions } from '../src/evidence/session.js';
import { MAX_FIELD_BYTES } from '../src/evidence/capture.js';
import { inspectEvidence } from '../src/offline/inspect.js';
import { AUDITOR } from '../src/offline/run.js';
import type { ReviewPackage } from '../src/evidence/review.js';
import type { TraceCitation } from '../src/evidence/traces.js';

function fixture(t: TestContext, extras: Partial<MemoryOptions> = {}) {
  let session: SolverMemory;
  t.after(() => session?.close());
  const l = lab(t);
  let now = 10;
  const calls: { purpose: string; action: string; value: unknown; versions: string[] }[] = [];
  const options: MemoryOptions = {
    trialId: TRIAL, workerId: 'w1', branchId: 'b1', jobId: 'job-notes', workspace: 'ws-1', runId: 'execution',
    now: () => now, active: () => true, retainUntil: 5000,
    call: async (purpose, action, value, versions) => {
      calls.push({ purpose, action, value, versions });
      const pkg = value as ReviewPackage;
      return { verdict: 'supported', citations: pkg.evidence.map(e => e.citation), basis: 'simulated exact support' };
    }, ...extras,
  };
  l.at(now);
  session = new SolverMemory(l.store, options);
  return {
    l, calls, get session() { return session; },
    at(n: number) { now = n; l.at(n); },
    restart(change: Partial<MemoryOptions> = {}) {
      session.close();
      l.reopen();
      session = new SolverMemory(l.store, { ...options, ...change });
      return session;
    },
  };
}

const note = { field: 'notice', version: 'edition-2', text: NOTE };
const first = { name: note.field, version: note.version, field: 'result', start: 0, end: 12, quote: '拟用 A 室' };
const last = { ...first, start: 13, end: 31, quote: '确认改用 B 室' };
const read = { name: note.field, version: note.version, args: { name: note.field }, result: NOTE, exit: 'success' as const };
const observe = (session: SolverMemory, action: string, citation: unknown) =>
  session.tool(action, 'propose_note', { kind: 'observe', citation });
const body = (reply: { text: string }) => JSON.parse(reply.text);

test('Evidence quality is read-only, trial/job bound and limited to eight numbers', t => {
  const l = lab(t);
  const empty = {
    rejectedCitations: 0, contested: 0, revocations: 0, pendingReviews: 0,
    outstandingInferences: 0, isolationRequired: 0, interventions: 0,
  };
  // lab registers a trial, a branch and a run. A later trial shares the
  // database sequence, but must not advance this trial's event cursor.
  l.store.registerTrial({ trialId: 'other', jobId: 'other-job' });
  l.reopen(true);
  assert.deepEqual(l.store.quality(TRIAL, 'job-notes'), { ...empty, lastEvent: 3 });
  assert.deepEqual(l.store.quality('other', 'other-job'), { ...empty, lastEvent: 4 });
  assert.throws(() => l.store.quality(TRIAL, 'other-job'), /binding mismatch/);
  assert.throws(() => l.store.quality('unknown', 'job-notes'), /binding mismatch/);
  assert.deepEqual(l.store.quality(TRIAL, 'job-notes'), { ...empty, lastEvent: 3 });
});

test('Evidence quality keeps event history and counts only active inferences and pending requests', t => {
  const l = lab(t);
  const { traceId } = l.record('read', 'read_note', {}, NOTE, { retainUntil: 100 });
  const c = l.cite(l.solver, traceId, 'result', first.quote);
  assert.throws(() => l.store.observe(TRIAL, { ...c, quote: 'unrelated' }), /quote_mismatch/);
  const fact = l.store.observe(TRIAL, c);
  for (const id of ['one', 'two']) {
    const brief = l.store.issueBrief({ ...l.solver, id }, 'main');
    l.store.markBrief(TRIAL, brief.id!, 'submitted');
  }
  for (let i = 0; i < 2; i++) l.store.contest(TRIAL, fact.id, { by: 'operator', reason: 'withdraw' });
  l.store.addOperatorNote(TRIAL, {
    branchId: 'b1', operator: 'fixture-operator', topic: 'manual', text: 'synthetic hint', authorization: 'fixture-only',
  });
  const request = (assertion: string) => {
    const entry = l.store.propose(l.solver, { kind: 'note', topic: 'room', assertion, citations: [c] });
    return l.store.openReview({
      trialId: TRIAL, entryId: entry.id, requester: 'solver', reviewer: 'reviewer',
      trigger: 'assess', timeoutMs: 500, skip: null,
    }).request;
  };
  const waiting = request('第一处提及');
  const active = request('仍需判断');
  assert.ok(l.store.beginReview(TRIAL, active.id).pkg);
  const quality = () => l.store.quality(TRIAL, 'job-notes');
  const other = l.record('other', 'read_note', {}, 'unrelated input');
  l.store.taintTrace(TRIAL, other.traceId, 'isolation test');
  assert.equal(quality().outstandingInferences, 0);
  l.store.confirmIsolation(TRIAL, 'b1', 'fixture');
  const db = new DatabaseSync(l.file, { readOnly: true });
  t.after(() => db.close());
  const lastEvent = () => Number(db.prepare('SELECT MAX(seq) AS latest FROM ev_events WHERE trial_id=?').get(TRIAL)!.latest);
  const history = { rejectedCitations: 1, contested: 1, revocations: 1, isolationRequired: 1, interventions: 1 };
  assert.deepEqual(quality(), { ...history, pendingReviews: 2, outstandingInferences: 2, lastEvent: lastEvent() });
  l.store.abortReview(TRIAL, waiting.id, 'failed', 'unavailable');
  l.store.finishReview(TRIAL, active.id, {
    verdict: 'supported', citations: [c], basis: 'exact evidence', reviewer: 'reviewer', simulated: true,
  });
  const settled = { ...history, pendingReviews: 0, outstandingInferences: 1, lastEvent: lastEvent() };
  assert.deepEqual(quality(), settled);
  l.reopen(true);
  l.at(100);
  assert.deepEqual(quality(), { ...settled, outstandingInferences: 0 });
});

test('T03 T17 T30 first-turn citations require an exact submitted field version and range, with no tool trace', async t => {
  const h = fixture(t);
  const { session, l } = h;
  session.inline('send', [{ ...note, start: 13, end: 31 }], 'submitted');
  for (const [i, invalid] of [first, { ...last, field: 'arguments' }, { ...last, version: 'edition-1' },
    { ...last, name: 'other' }, { ...last, start: 14 }, { ...last, quote: 'untrue' }].entries()) {
    await assert.rejects(observe(session, 'invalid-' + i, invalid));
  }
  const reply = body(await observe(session, 'observe', last));
  assert.equal(reply.status, 'observed');
  assert.deepEqual(body(await observe(session, 'observe', last)), reply);
  await assert.rejects(observe(session, 'observe', first));
  assert.equal(l.store.facts(session.reader, 'query').length, 1);
  const auditor = { trialId: TRIAL, id: 'inspect', grantId: l.store.grantAccess(TRIAL, { readerId: 'inspect', audit: true }) };
  const c = l.store.facts(auditor, 'audit')[0]!.citations[0]!;
  assert.equal(l.store.audit(auditor).events.filter(e => e.name === 'trace_recorded').length, 0);
  assert.deepEqual(l.store.search(session.reader, '拟用').slices, []);
  assert.equal(l.store.locate(auditor, 'audit', c).ok, true);
  assert.equal(l.store.readTrace(auditor, 'audit', c).status, 'ok');
  assert.equal(h.calls.length, 0);
  session.close();
  l.reopen(true);
  assert.equal(l.store.locate(auditor, 'audit', c).ok, true);
  l.reopen();
  l.store.withdrawTrace(TRIAL, c.traceId, 'withdrawn');
  assert.equal(l.store.locate(auditor, 'audit', c).ok, false);
  assert.equal(l.store.facts(session.reader, 'query').length, 0);
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), true);
  assert.doesNotMatch(JSON.stringify(l.store.audit(auditor)), /确认改用 B/);
});

test('T03 T41 unknown, unsent and unsupported retention cannot serve as evidence', async t => {
  const h = fixture(t);
  for (const state of ['unknown', 'unsent'] as const) {
    h.session.inline(state, [note], state);
    await assert.rejects(observe(h.session, 'observe-' + state, last));
  }
  assert.equal(h.calls.length, 0);
  const none = fixture(t, { retainUntil: 0 });
  none.session.inline('send', [note], 'submitted');
  assert.equal(none.l.store.search(none.session.reader, '确认').slices.length, 0);
  await assert.rejects(observe(none.session, 'observe', last));
  assert.throws(() => none.restart({ useUntil: 100 }), /usage|retention/i);
  for (const key of ['offlineDeletion', 'removeAuthorCopies']) {
    const noStore = fixture(t, { [key]: true });
    noStore.session.inline('send', [note], 'submitted');
    await assert.rejects(observe(noStore.session, 'observe', last));
  }
});

test('T39 generated, omitted, indeterminate, submitted, visible and branch-specific deltas', t => {
  const h = fixture(t);
  const evidence = h.session.capture('read', read);
  const e = h.l.store.facts(h.session.reader, 'query')[0]!;
  const generated = h.session.brief();
  assert.ok(generated.text.includes('拟用'));
  const trimmed = h.session.brief('main', 64);
  assert.ok(!trimmed.text.includes('拟用'));
  h.session.markBrief(trimmed.id, 'submitted');
  h.restart();
  assert.ok(h.session.brief().text.includes('拟用'));
  h.session.markBrief(generated.id, 'unsent');
  const uncertain = h.session.brief();
  h.session.markBrief(uncertain.id, 'unknown');
  h.restart();
  assert.throws(() => h.session.brief(), /reconciliation/i);
  h.session.markBrief(uncertain.id, 'unsent');
  const submitted = h.session.brief();
  h.session.markBrief(submitted.id, 'submitted');
  h.session.markBrief(submitted.id, 'unknown');
  h.restart();
  assert.ok(!h.session.brief().text.includes('拟用'));
  assert.ok(h.session.brief('compaction').text.includes('拟用'));
  assert.ok(h.l.store.render({ ...h.session.reader, id: 'fresh' }, 'main').text.includes('拟用'));
  assert.equal(h.l.store.readTrace(h.session.reader, 'query', { ...evidence, field: 'result' }).status, 'ok');
  h.l.store.contest(TRIAL, e.id, { by: 'test', reason: 'incorrect' });
  const corrected = h.session.brief();
  assert.ok(corrected.text.includes('撤销'));
  h.session.markBrief(corrected.id, 'submitted');
  h.restart();
  const repeated = h.session.brief();
  assert.ok(repeated.text.includes('撤销'));
  h.session.markBrief(repeated.id, 'submitted');
  h.session.markBrief(repeated.id, 'visible');
  assert.ok(!h.session.brief().text.includes('撤销'));
  assert.equal(h.calls.length, 0);
});

test('T23 T40 actual delivery alone starts a query review; clipping, replay and cancellation do not', async t => {
  const h = fixture(t);
  const { l, session } = h;
  const record = session.capture('read', read);
  const c = l.cite(session.reader, record.traceId, 'result', last.quote);
  for (const suffix of ['one', 'two']) {
    await session.tool('propose-' + suffix, 'propose_note', {
      kind: 'note', assertion: 'inferred ' + suffix, topic: 'schedule', citations: [c],
    });
  }
  const q = { query: 'inferred', limit: 1 };
  const found = body(await session.tool('ask', 'ask_memory', q));
  assert.equal(found.entries.length, 1);
  assert.equal(found.omitted, 1);
  assert.equal(h.calls.length, 0);
  await session.delivered('ask', 'unknown');
  assert.equal(h.calls.length, 0);
  await session.delivered('ask', 'delivered');
  await session.delivered('ask', 'delivered');
  assert.equal(h.calls.length, 1);
  const pkg = h.calls[0]!.value as ReviewPackage;
  assert.equal(pkg.target.entryId, found.entries[0].id);
  assert.deepEqual(h.calls[0]!.versions, [read.version]);
  await session.tool('cancel', 'ask_memory', { query: 'inferred' });
  await session.delivered('cancel', 'unsent');
  assert.equal(h.calls.length, 1);
  await session.tool('both', 'ask_memory', { query: 'inferred' });
  await session.delivered('both', 'delivered');
  assert.equal(h.calls.length, 2);
  h.restart();
  await h.session.delivered('both', 'delivered');
  assert.equal(h.calls.length, 2);
});

test('T41 use expiry is separate from retention, read-only reopening and writable catch-up', async t => {
  const h = fixture(t, { useUntil: 20, retainUntil: 30 });
  h.session.inline('first', [note], 'submitted');
  await observe(h.session, 'direct', last);
  const { l, session } = h;
  const auditor = { trialId: TRIAL, id: 'audit', grantId: l.store.grantAccess(TRIAL, { readerId: 'audit', audit: true }) };
  const c = l.store.facts(auditor, 'audit')[0]!.citations[0]!;
  h.at(20);
  assert.equal(l.store.facts(session.reader, 'query').length, 0);
  assert.equal(l.store.readTrace(session.reader, 'query', c).status, 'denied');
  assert.equal(l.store.locate(auditor, 'audit', c).ok, true);
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), false);
  session.close();
  h.at(30);
  l.reopen(true);
  assert.equal(l.store.locate(auditor, 'audit', c).ok, false);
  const hasRaw = () => {
    const db = new DatabaseSync(l.file, { readOnly: true });
    try { return Number(db.prepare('SELECT COUNT(*) n FROM ev_fields WHERE text IS NOT NULL').get()!.n); }
    finally { db.close(); }
  };
  assert.equal(hasRaw(), 1);
  h.restart();
  assert.equal(hasRaw(), 0);
  assert.equal(l.store.isolationPending(TRIAL, 'b1'), true);
  assert.equal(h.calls.length, 0);
});


for (const order of ['before', 'after'] as const) {
  test('T45 baseline compaction retains evidence, an unfinished note and local failure with noise ' + order, async t => {
    const h = fixture(t);
    const { session, l } = h;
    const noise = () => {
      for (let i = 0; i < 18; i++) session.capture('noise-' + i, {
        ...read, name: 'noise', version: 'revision-' + i, result: '旁注-' + i + '-' + '无关'.repeat(48),
      });
    };
    if (order === 'before') noise();
    const actual = session.capture('source', read);
    const c = l.cite(session.reader, actual.traceId, 'result', last.quote);
    await session.tool('verify', 'propose_note', {
      kind: 'fact', topic: 'schedule', assertion: '当前通知确认 B 室', citations: [c], verify: true,
    });
    await session.tool('todo', 'propose_note', {
      kind: 'note', topic: 'todo', assertion: '待核对开放时间', citations: [c],
    });
    await session.tool('failed', 'propose_note', {
      kind: 'attempt_failed', topic: 'access', assertion: '本次请求超时', citations: [c],
      appliesTo: '当前查询', reopenWhen: '开放后再核对',
    });
    if (order === 'after') noise();
    const handoff = await session.handoff('compact', 'compaction', [actual.traceId]);
    const brief = l.store.render(session.reader, 'compaction');
    assert.equal(handoff.text, brief.text);
    assert.ok(brief.tokens <= 1200 && brief.omitted > 0);
    for (const marker of ['当前通知确认 B 室', '确认改用 B 室', 'simulated exact support', 'edition-2', '待核对开放时间',
      '本次请求超时', '当前查询', '开放后再核对', '未核验']) assert.ok(brief.text.includes(marker), marker);
    assert.doesNotMatch(brief.text, /ruled_out|intent|意图/);
    const missing = Array.from({ length: 18 }, (_, i) => i).find(i => !brief.text.includes('旁注-' + i + '-'))!;
    const reply = body(await session.tool('recover', 'ask_memory', { name: 'noise', version: 'revision-' + missing }));
    assert.equal(reply.entries.length, 1);
    assert.ok(reply.slices.some((s: TraceCitation) => s.quote.startsWith('旁注-' + missing + '-')));
    assert.deepEqual(h.calls.map(e => e.purpose), ['review']);
  });
}

test('T35 T45 a long observation fits once alongside an open goal and a scoped failure', async t => {
  const { session, calls } = fixture(t, { intentView: true });
  const line = '编号清单 ' + '列'.repeat(590);
  const source = session.capture('list', { ...read, tool: 'run_command', result: line + '\n下一页待查' });
  const lookup = body(await session.tool('lookup', 'ask_memory', { id: source.traceId }));
  await session.delivered('lookup', 'delivered');
  const { id, rev } = lookup.entries[0];
  await session.tool('goal', 'propose_note', { kind: 'intent', goal: '核对下一页', basis: [{ id, rev }] });
  session.capture('failed', { ...read, tool: 'run_command', exit: 'error', result: '没有下一页' });
  const delta = session.brief();
  session.markBrief(delta.id, 'submitted');
  assert.equal(session.brief().text, '');
  const compact = await session.handoff('compact', 'compaction', [source.traceId]);
  assert.match(compact.text, /推测·未核验\] attempt_failed .*本次执行失败/);
  assert.match(compact.text, /范围 notice@edition-2/);
  for (const { text } of [delta, compact]) {
    assert.equal(text.split(line).length, 2);
    assert.ok(text.includes(source.traceId + '@v1 result[0,' + Buffer.byteLength(line) + ')'));
    assert.match(text, /直接观察/);
    assert.match(text, /核对下一页/);
    assert.match(text, /没有下一页/);
    assert.ok(Math.ceil(Buffer.byteLength(text) / 3) <= 1200);
  }
  assert.deepEqual(calls, []);
});

test('T35 T37 T45 T46 a multi-stage goal survives repeated compaction and local recovery', async t => {
  const h = fixture(t, { memoryAgent: true, intentView: true });
  const ref = ({ id, rev }: { id: string; rev: number }) => ({ id, rev });
  const invoke = async (action: string, name: 'propose_note' | 'ask_memory' | 'read_trace', args: object) => {
    const result = body(await h.session.tool(action, name, args));
    await h.session.delivered(action, 'delivered');
    return result;
  };
  const capture = async (action: string, version: string, result: string) => {
    const { traceId } = h.session.capture(action, { ...read, tool: 'run_command', version, result });
    const lookup = await invoke('lookup-' + action, 'ask_memory', { id: traceId, limit: 1 });
    assert.equal(lookup.entries[0].status, 'observed');
    return ref(lookup.entries[0]);
  };
  const compact = async (phase: number) => {
    const dropped = Array.from({ length: 20 }, (_, i) => {
      const id = 'sample-' + phase + '-' + i;
      return h.session.capture(id, { ...read, name: 'scratch', version: id,
        result: id + ' 无关记录'.repeat(40) }).traceId;
    });
    const brief = await h.session.handoff('compact-' + phase, 'compaction', dropped);
    const local = h.l.store.render(h.session.reader, 'compaction', { intentView: true });
    assert.equal(brief.text, local.text);
    assert.ok(local.tokens <= 1200 && local.omitted > 0);
    t.diagnostic(JSON.stringify({ phase, tokens: local.tokens, omitted: local.omitted }));
    h.session.markBrief(brief.id, 'submitted');
    return brief.text;
  };

  const shared = await capture('shared', 'summary', '开放时间有更新\n内部备注');
  h.l.store.share(TRIAL, shared.id, 'fixture');
  const prefix = '初版清单\n' + '甲'.repeat(17_999);
  const original = await capture('original', 'v1', prefix + '截止时间为周三');
  const goal = { kind: 'intent', goal: '核实周四是否开放', basis: [original] };
  const opened = await invoke('open', 'propose_note', goal);
  const firstBrief = await compact(1);
  assert.match(firstBrief, /意图·推测·open.*核实周四是否开放/);
  assert.match(firstBrief, /初版清单/);
  assert.doesNotMatch(firstBrief, /截止时间/);

  h.restart();
  const active = await invoke('by-version', 'ask_memory', { name: read.name, version: 'v1', limit: 1 });
  assert.deepEqual(active.intents.map(ref), [ref(opened)]);
  const attempt = await invoke('try', 'propose_note', { ...goal, ...ref(active.intents[0]),
    state: 'testing', method: '对照日期' });
  assert.ok(h.session.validOutput('by-version'), 'an ordinary progress edit preserves the prior query receipt');
  const secondBrief = await compact(2);
  assert.match(secondBrief, /意图·推测·testing.*核实周四是否开放.*对照日期/);
  assert.doesNotMatch(secondBrief, /意图·推测·open/);

  // Search the unobserved tail, including a term crossing the excerpt boundary.
  const query = { name: read.name, query: '截止时间' };
  const prior = await invoke('old-tail', 'ask_memory', { ...query, version: 'v1' });
  assert.equal(prior.entries.length, 0);
  const citation = prior.slices[0];
  assert.equal(citation.start, Buffer.byteLength(prefix));
  const text = await invoke('inspect-tail', 'read_trace', citation);
  assert.equal(text.text + text.after, '截止时间为周三');
  const counter = await capture('check', 'check-v1', '周四超出开放期限');
  const rejected = await invoke('stop', 'propose_note', { ...goal, ...ref(attempt), state: 'refuted',
    results: [counter], condition: '已过截止日', appliesTo: '仅初版', reopenWhen: '收到新清单' });
  const thirdBrief = await compact(3);
  assert.match(thirdBrief, /意图·推测·refuted.*已过截止日.*仅初版.*收到新清单/);
  assert.match(thirdBrief, /周四超出开放期限/);
  assert.doesNotMatch(thirdBrief, /核实周四是否开放/);

  h.restart();
  const stopped = await invoke('stopped', 'ask_memory', { id: opened.id });
  assert.deepEqual(stopped.intents.map(ref), [ref(rejected)]);
  assert.deepEqual(stopped.entries.map(ref), [original, counter]);
  const revised = await capture('revised', 'v2', '修订清单\n截止时间为周五');
  const updated = await invoke('new-tail', 'ask_memory', { name: read.name, version: 'v2' });
  assert.deepEqual(updated.entries.map(ref), [revised]);
  assert.deepEqual(updated.slices.filter((s: TraceCitation) => s.field === 'result')
    .map((s: TraceCitation) => s.quote), ['修订清单', '截止时间为周五']);
  assert.deepEqual(updated.intents, []);
  assert.equal((await invoke('repeat-old', 'read_trace', citation)).after, text.after);
  const reopened = await invoke('reopen', 'propose_note', { ...goal, ...ref(rejected), state: 'open',
    basis: [revised], reopened: '修订版已到' });
  assert.deepEqual(ref(reopened), { id: opened.id, rev: 4 });
  const fourthBrief = await compact(4);
  assert.ok(fourthBrief.includes(revised.id + '@' + revised.rev));
  assert.match(fourthBrief, /修订清单/);
  assert.doesNotMatch(fourthBrief, /意图·推测·refuted|已过截止日/);
  const current = await invoke('by-goal', 'ask_memory', { id: opened.id });
  assert.deepEqual(current.intents.map(ref), [ref(reopened)]);
  assert.deepEqual(current.entries.map(ref), [revised]);
  assert.deepEqual((await invoke('old-version', 'ask_memory', { version: 'v1' })).intents, []);

  const room = new SolverMemory(h.l.store, { ...h.session.options, parent: 'b1', branchId: 'fresh', runId: 'fresh-run' });
  try {
    const handoff = await room.handoff('room', 'cleanroom', []);
    assert.match(handoff.text, /开放时间有更新/);
    assert.doesNotMatch(handoff.text, /内部备注|核实周四|初版清单|修订清单|周四超出|意图|无关记录/);
    for (const [i, filter] of [query, { id: opened.id }, { id: citation.traceId }].entries()) {
      assert.equal(body(await room.tool('restricted-' + i, 'ask_memory', filter)).status, 'no_visible_match');
    }
    await assert.rejects(room.tool('restricted-read', 'read_trace', citation));
  } finally { room.close(); }
  assert.ok(h.session.validOutput('by-version'));
  h.l.store.contest(TRIAL, original.id, { by: 'fixture', reason: 'old source disputed' });
  assert.equal(h.session.validOutput('by-version'), false);
  assert.ok(h.session.validOutput('by-goal'));
  assert.deepEqual(h.calls, []);
});

for (const padding of [10, 999]) {
  test('T46 keyword survives excerpt boundaries and returns exact UTF-8 bytes / ' + padding, async t => {
    const { session, calls } = fixture(t);
    const prefix = '索引\n' + '甲'.repeat(padding);
    const match = 'Beta版本';
    const source = session.capture('notes', { ...read, result: prefix + match + '已发布' });
    session.capture('revision', { ...read, version: 'another', result: match });
    const query = { query: 'beta版本', name: read.name, version: read.version };
    const found = body(await session.tool('lookup', 'ask_memory', query));
    assert.equal(found.status, 'found');
    assert.equal(found.attempts.length, 1);
    assert.equal(found.attempts[0].traceId, source.traceId);
    const slice = found.slices[0];
    assert.ok(slice.quote.includes(match));
    assert.equal(slice.start + Buffer.byteLength(slice.quote.split(match)[0]), Buffer.byteLength(prefix));
    assert.equal(body(await session.tool('read', 'read_trace', slice)).text, slice.quote);
    await session.delivered('lookup', 'delivered');
    assert.deepEqual(calls, []);
  });
}

test('T46 T48 literal queries search authorized source text under topic and entry filters',async t=>{
  let peer:SolverMemory;
  t.after(()=>peer?.close());
  const {session,l,calls}=fixture(t,{semantic:true});
  l.store.saveTeam(TRIAL,0,JSON.stringify({root:'b1'}),5000,10000);
  const ref=session.capture('early',{...read,tool:'run_command',result:'north delta stake\nrobin flint'});
  session.capture('other',{...read,tool:'run_command',version:'v2',result:'other\nrobin flint elsewhere'});
  const [entry]=l.store.history(session.reader,{id:ref.traceId}).entries;
  assert.ok(entry);
  assert.doesNotMatch(entry.assertion,/flint/);
  peer=new SolverMemory(l.store,{...session.options,branchId:'peer',runId:'peer-run'});
  let i=0;
  const ask=async (who:SolverMemory,input:object)=>{
    const action='literal-'+ ++i;
    const result=body(await who.tool(action,'ask_memory',input));
    await who.delivered(action,'delivered');
    return result;
  };
  const query='ROBIN   flint';
  assert.equal((await ask(session,{query})).slices.length,2);
  const local=await ask(session,{id:entry.id,query,semantic:true});
  assert.equal(calls.length,0);
  assert.equal(local.slices[0].quote,'robin flint');
  for(const scope of [{id:entry.id},{topic:entry.topic,version:read.version},{id:ref.traceId}]){
    assert.match(JSON.stringify(await ask(session,scope)),/robin flint/);
    const hit=await ask(session,{...scope,query});
    assert.equal(hit.status,'found');
    assert.deepEqual(hit.entries,[]);
    assert.equal(hit.attempts.length,1);
    assert.equal(hit.attempts[0].traceId,ref.traceId);
    assert.equal(hit.slices.length,1);
    assert.equal(hit.slices[0].quote,'robin flint');
    assert.equal(body(await session.tool('read-'+i,'read_trace',hit.slices[0])).text,'robin flint');
    assert.equal((await ask(session,{...scope,query:'north flint'})).status,'no_visible_match');
    assert.equal((await ask(peer,{...scope,query})).status,'no_visible_match');
  }
  const shared=l.store.share(TRIAL,entry.id,'fixture');
  const allowed=await ask(peer,{id:shared.id,query:'delta'});
  assert.equal(allowed.slices[0].quote,'north delta stake');
  for(const scope of [{id:shared.id},{topic:entry.topic},{id:ref.traceId},{}]){
    const hidden=await ask(peer,{...scope,query});
    assert.equal(hidden.status,'no_visible_match');
    assert.equal(hidden.omitted,0);
  }
  assert.deepEqual(calls,[]);
});

test('T46 versioned attempts, never excerpted text, reverse lookup and no search leakage', async t => {
  const h = fixture(t);
  const { session, l } = h;
  const early = session.capture('one', { ...read, version: 'edition-1', result: '候选\n第一版未摘录' });
  const late = session.capture('two', read);
  const observations = l.store.facts(session.reader, 'query');
  assert.equal(observations.length, 2);
  assert.doesNotMatch(JSON.stringify(observations), /未摘录|确认改用/);
  let n = 0;
  async function ask(query: object) { return body(await session.tool('ask' + n++, 'ask_memory', query)); }
  const v1 = await ask({ name: 'notice', version: 'edition-1' });
  assert.equal(v1.attempts.length, 1);
  assert.equal(v1.attempts[0].action, 'one');
  assert.match(JSON.stringify(v1), /第一版未摘录/);
  assert.doesNotMatch(JSON.stringify(v1), /确认改用|edition-2/);
  const v2 = await ask({ name: 'notice', version: 'edition-2' });
  assert.equal(v2.attempts[0].traceId, late.traceId);
  assert.doesNotMatch(JSON.stringify(v2), /第一版|edition-1/);
  const slice = (await ask({ query: '确认改用' })).slices[0];
  assert.equal(body(await session.tool('read', 'read_trace', slice)).text, last.quote);
  assert.equal((await ask({ topic: observations[0]!.topic })).entries.length, 2);
  const linked = await ask({ id: observations[0]!.id });
  assert.equal(linked.attempts[0].traceId, early.traceId);
  assert.equal(linked.attempts[0].materialVersion, 'edition-1');
  assert.equal((await ask({ id: late.traceId })).entries[0].id, observations[1]!.id);
  assert.equal((await ask({ query: '不存在的行' })).status, 'no_visible_match');
  const sibling = new SolverMemory(l.store, { ...session.options, workerId: 'peer', branchId: 'peer', runId: 'peer' });
  assert.equal(body(await sibling.tool('peer', 'ask_memory', { name: 'notice' })).status, 'no_visible_match');
  await assert.rejects(sibling.tool('raw', 'read_trace', slice));
  sibling.close();
  const other = new SolverMemory(l.store, { ...session.options, trialId: 'other', jobId: 'other-job', branchId: 'other-branch' });
  other.capture('other', { ...read, result: 'foreign' });
  assert.doesNotMatch(JSON.stringify(await ask({ name: 'notice' })), /foreign/);
  assert.equal(body(await other.tool('other-read', 'ask_memory', { id: late.traceId })).status, 'no_visible_match');
  other.close();
  l.store.setWorkspace(TRIAL, 'b1', 'next-generation');
  assert.equal((await ask({ name: 'notice' })).status, 'no_visible_match');
  await assert.rejects(session.tool('stale', 'read_trace', slice));
  assert.deepEqual(h.calls, []);
});

test('T23 T40 repeated and disabled review, failed registration, denial and cancelled delivery', async t => {
  for (const memoryAgent of [true, false]) {
    const h = fixture(t, { memoryAgent });
    const { l, session } = h;
    const ref = session.capture('read', read);
    const citation = l.cite(session.reader, ref.traceId, 'result', last.quote);
    const claim = { kind: 'note', assertion: '候选解释', topic: 'schedule', citations: [citation] };
    await session.tool('proposal', 'propose_note', claim);
    const db = new DatabaseSync(l.file);
    try {
      db.exec("CREATE TRIGGER delivery_failure BEFORE UPDATE ON ev_actions WHEN NEW.state='registered' BEGIN SELECT RAISE(ABORT,'blocked'); END");
      await assert.rejects(session.tool('registration', 'ask_memory', { query: '候选解释' }), /blocked/);
      await session.delivered('registration', 'delivered');
    } finally { db.exec('DROP TRIGGER delivery_failure'); db.close(); }
    await session.tool('cancelled', 'ask_memory', { query: '候选解释' });
    await session.delivered('cancelled', 'unsent');
    await session.delivered('cancelled', 'delivered');
    assert.equal(h.calls.length, 0);
    for (const action of ['explicit', 'repeated', 'repeated']) {
      const reply = body(await session.tool(action, 'propose_note', { ...claim, verify: true }));
      assert.equal(reply.status, memoryAgent ? 'verified' : 'inferred');
      if (!memoryAgent) assert.equal(reply.review?.reason, 'memory_agent_disabled');
    }
    assert.equal(h.calls.length, memoryAgent ? 1 : 0);
    assert.equal(l.store.reviews(TRIAL).length, memoryAgent ? 1 : 0);
  }
});

test('T23 a narrowed review citation still identifies the original proposal after restart', async t => {
  let reviews = 0;
  const h = fixture(t, {
    call: async (_purpose, _action, value) => {
      reviews++;
      const { citation } = (value as ReviewPackage).evidence[0]!;
      return { verdict: 'supported', citations: [{ ...citation, end: 6, quote: '拟用' }], basis: 'precise excerpt' };
    },
  });
  const trace = h.session.capture('source', read);
  const original = h.l.cite(h.session.reader, trace.traceId, 'result', first.quote);
  const proposal = { kind: 'fact', topic: 'room', assertion: '第一方案仅为备选', citations: [original], verify: true };
  const submit = async (action: string, input = proposal) => body(await h.session.tool(action, 'propose_note', input));
  const verified = await submit('first');
  assert.equal(verified.status, 'verified');
  h.restart();
  const entry = h.l.store.entry(h.session.reader, 'query', verified.id)!;
  assert.equal(entry.citations[0]?.quote, '拟用');
  assert.deepEqual(await submit('again'), verified);
  assert.deepEqual(await submit('precise', { ...proposal, citations: entry.citations }), verified);
  assert.equal(reviews, 1);
  const widerScope = { ...proposal, scope: 'worker' };
  assert.notEqual((await submit('worker', widerScope)).id, verified.id);
  assert.equal(reviews, 2, 'different scopes must not share a review result');
  h.l.store.contest(TRIAL, verified.id, { by: 'operator', reason: 'withdrawn' });
  await assert.rejects(submit('revoked'), /retracted_requires_new_evidence/);
  h.at(5000);
  await assert.rejects(submit('expired', widerScope));
  assert.equal(reviews, 2);
});

test('T23 T40 a project conflict can be reviewed without prior query delivery only from the affected branch', async t => {
  const { session, calls, l } = fixture(t);
  const firstSource = session.capture('source', read);
  const secondSource = session.capture('counter', { ...read, version: 'edition-3', result: '另有安排' });
  const firstCitation = l.cite(session.reader, firstSource.traceId, 'result', last.quote);
  const other = l.store.facts(session.reader, 'query').find(e => e.citations[0]?.traceId === secondSource.traceId)!;
  const pending = body(await session.tool('claim', 'propose_note', {
    kind: 'note', topic: 'meeting-room', assertion: '通知仍适用', citations: [firstCitation],
  }));
  const dispute = l.store.contest(TRIAL, pending.id, { reason: '后续通知', by: 'fixture', conflictsWith: [other.id] });
  const peer = new SolverMemory(l.store, { ...session.options, branchId: 'peer', workerId: 'peer', runId: 'peer-run' });
  try { await peer.reviewConflict(dispute); } finally { peer.close(); }
  await session.reviewConflict(pending);
  assert.equal(calls.length, 0);
  await session.reviewConflict(dispute);
  await session.reviewConflict(dispute);
  assert.equal(calls.length, 1);
  const { trigger, conflicts } = calls[0]!.value as ReviewPackage;
  assert.equal(trigger, 'conflict');
  assert.deepEqual(conflicts.map(c => c.entryId), [other.id]);
  assert.deepEqual(calls[0]!.versions, [note.version, 'edition-3']);
  assert.equal(l.store.entry(session.reader, 'query', pending.id)?.status, 'verified');
});

test('T41 failed cleanup rolls back, close reports outstanding versions, restart retries without exposing expired bytes', async t => {
  const h = fixture(t, { sourcePolicies: {
    'edition-2': { retainUntil: 20 }, 'edition-3': { retainUntil: 50 },
  } });
  const { session, l } = h;
  const expired = session.capture('expiring', read);
  const control = session.capture('control', { ...read, version: 'edition-3', result: '未来版本' });
  const old = session.brief();
  session.markBrief(old.id, 'submitted');
  const db = new DatabaseSync(l.file);
  try {
    db.exec("CREATE TRIGGER fail_cleanup BEFORE UPDATE OF text ON ev_fields BEGIN SELECT RAISE(ABORT,'cleanup unavailable'); END");
    h.at(20);
    assert.throws(() => session.close(), /cleanup unavailable/);
    l.reopen(true);
    assert.deepEqual(l.store.outstandingRetention(TRIAL), [expired]);
    assert.equal(l.store.readTrace(session.reader, 'query', { ...expired, field: 'result' }).status, 'restricted');
    assert.equal(l.store.readTrace(session.reader, 'query', { ...control, field: 'result' }).status, 'ok');
    assert.equal(l.store.validBrief(session.reader, old.id), false);
    assert.ok(db.prepare("SELECT 1 FROM ev_fields WHERE trace_id=? AND text IS NOT NULL").get(expired.traceId));
    assert.doesNotMatch(l.store.render(session.reader, 'compaction').text, /拟用|确认改用/);
  } finally { db.exec('DROP TRIGGER fail_cleanup'); db.close(); }
  h.restart();
  assert.deepEqual(l.store.outstandingRetention(TRIAL), []);
  assert.equal(l.store.purgeExpired(TRIAL), 0);
  assert.equal(l.store.readTrace(session.reader, 'query', { ...control, field: 'result' }).status, 'ok');
  assert.equal(h.calls.length, 0);
});

test('T40 fixed offline contrast: review before clipping vs after one actual delivery, under the same serial fake clock', async t => {
  // Five synthetic milliseconds per review. The measured interval is from
  // the query until all requests it triggered finish, before the handoff.
  const comparison = [];
  for (const policy of ['before', 'delivered'] as const) {
    let now = 10;
    const reviewer = mockReviewer({
      rules: [{ when: () => true, verdict: 'supported' }], usage: { input: 20, output: 10 },
      gate: async () => { now += 5; h.at(now); },
    });
    const h = fixture(t, { call: async (_purpose, _action, value, _versions, signal) => reviewer.review(value as ReviewPackage, signal) });
    const { session, l } = h;
    const source = session.capture('source', read);
    const citation = l.cite(session.reader, source.traceId, 'result', last.quote);
    const notes = ['甲', '乙'].map(assertion => l.store.propose(session.reader, {
      kind: 'note', topic: '测量组', assertion, citations: [citation],
    }));
    const start = now;
    if (policy === 'before') {
      const agent = new MemoryAgent(l.store, { config: fullConfig, reviewer, meter: meter() });
      const found = agent.ask(session.reader, '测量组');
      assert.equal(found.entries.length, 2);
      l.store.recordQuery(session.reader, [notes[0]!]);
      await agent.handoff(session.reader, 'compaction', {
        requests: found.reviews.map(r => r.requestId), deadline: new AbortController().signal,
      });
      await agent.dispose();
    } else {
      const result = body(await session.tool('query', 'ask_memory', { query: '测量组', limit: 1 }));
      assert.equal(result.entries[0].id, notes[0]!.id);
      await session.delivered('query', 'delivered');
      await session.handoff('handoff', 'compaction', []);
    }
    const unreviewed = l.store.entries(session.reader, 'compaction').filter(e => e.topic === '测量组' && e.status === 'inferred');
    comparison.push({ policy, requests: reviewer.calls, waitMs: now - start, unreviewed: unreviewed.length });
  }
  t.diagnostic(JSON.stringify(comparison));
  assert.deepEqual(comparison, [
    { policy: 'before', requests: 2, waitMs: 10, unreviewed: 0 },
    { policy: 'delivered', requests: 1, waitMs: 5, unreviewed: 1 },
  ]);
});

test('T03 T17 T30 inline reconciliation cannot change identity, fabricate a tool, or disclose unauthorized metadata', async t => {
  const h = fixture(t);
  const { session, l } = h;
  const [pending] = session.inline('delivery', [{ ...note, start: 13 }], 'unknown');
  assert.ok(pending);
  assert.equal(session.canRebuild([note.version]), false);
  assert.throws(() => session.inline('delivery', [note], 'submitted'));
  const [submitted] = session.inline('delivery', [{ ...note, start: 13 }], 'submitted');
  assert.deepEqual(submitted, pending);
  assert.equal(session.canRebuild([note.version]), true);
  assert.equal(session.canRebuild(['invalid']), false);
  assert.equal(l.store.trace(session.reader, 'query', pending.traceId, 1), null);
  assert.equal(l.store.source(session.reader, 'query', pending.traceId, 1)?.source, 'inline');
  assert.equal(l.store.source({ trialId: TRIAL, id: 'no-access' }, 'audit', pending.traceId, 1), null);
  await observe(session, 'first', last);
  const inspect = () => inspectEvidence(l.file, { now: () => 10 })[0]!;
  assert.deepEqual(inspect(), { trialId: TRIAL, access: 'audit_grant_missing' });
  const grantId = l.store.grantAccess(TRIAL, { readerId: AUDITOR, audit: true });
  const audited = inspect();
  assert.ok(audited.access === 'audit');
  assert.equal(audited.inline, 1);
  assert.equal(audited.traces, 0);
  assert.equal(audited.citations[0]?.source, 'inline');
  assert.equal(audited.citations[0]?.material?.version, note.version);
  assert.equal(audited.citations[0]?.material?.submitted?.start, 13);
  assert.equal(audited.citations[0]?.check, 'ok');
  l.store.revokeAccess(TRIAL, grantId);
  assert.deepEqual(inspect(), { trialId: TRIAL, access: 'audit_grant_missing' });
  const [unsent] = session.inline('unsent', [note], 'unsent');
  l.store.taintTrace(TRIAL, unsent!.traceId, 'not shared');
  assert.equal(session.isolated(), false);
  const tool = session.capture('tool', read);
  l.store.taintTrace(TRIAL, tool.traceId, 'unsafe output');
  assert.deepEqual(session.isolationReasons(), ['tainted_trace']);
  assert.equal(session.canRebuild([note.version]), true);
  l.store.withdrawTrace(TRIAL, pending.traceId, 'unavailable');
  assert.equal(session.canRebuild([note.version]), false);
});

test('T04 T25 T39 history dependencies use one fresh evidence snapshot per check', async t => {
  const h = fixture(t, { useUntil: 100 });
  const { session, l } = h;
  const outputs: string[] = [], briefs: string[] = [];
  for (let i = 0; i < 30; i++) {
    const action = 'entry-' + i;
    session.capture(action, { ...read, result: 'sample ' + i, tool: 'run_command' });
    outputs.push(action);
    const brief = session.brief();
    assert.ok(brief.text);
    session.markBrief(brief.id, 'submitted');
    briefs.push(brief.id);
  }
  const pending = session.brief('compaction');
  const fact = l.store.facts(session.reader, 'query')[0]!;
  await session.tool('lookup', 'ask_memory', { id: fact.id });
  assert.equal(session.validHistory([...outputs, 'lookup'], briefs, pending.id), false);
  await session.delivered('lookup', 'delivered');
  outputs.push('lookup');
  const exec = DatabaseSync.prototype.exec;
  let reads = 0;
  const hook = t.mock.method(DatabaseSync.prototype, 'exec', function (this: DatabaseSync, sql: string) {
    if (sql === 'BEGIN') reads++;
    return exec.call(this, sql);
  });
  try {
    assert.equal(session.validHistory(outputs, briefs, pending.id), true);
    assert.equal(reads, 1);
    assert.equal(session.validHistory(outputs, [...briefs, pending.id]), false, 'not yet submitted');
    assert.equal(reads, 2);
  } finally { hook.mock.restore(); }
  assert.equal(session.validHistory([...outputs, 'missing'], briefs, pending.id), false);
  assert.equal(session.validHistory(outputs, [...briefs, 'missing']), false);
  assert.equal(session.validHistory(outputs, briefs, 'missing'), false);
  assert.equal(session.validHistory([], [], pending.id), true);
  l.store.contest(TRIAL, fact.id, { by: 'operator', reason: 'retracted' });
  assert.equal(session.validHistory(outputs, briefs, pending.id), false);
  assert.equal(session.validHistory(['lookup'], []), false);
  assert.equal(session.validHistory([], [], pending.id), false);
  assert.equal(session.validHistory(outputs.slice(0, -1), []), true, 'raw command records still authorized');
  h.at(100);
  assert.equal(session.validHistory(outputs.slice(0, -1), []), false);
  session.close();
  assert.equal(session.validHistory([], []), false);
});

for (const expiry of ['retention', 'use', 'grant', 'unrelated'] as const) {
  test('T04 T25 T39 a deadline reached while validating history is effective on return / ' + expiry, async t => {
    let peer: SolverMemory | undefined;
    t.after(() => peer?.close());
    const h = fixture(t);
    const { l, session } = h;
    l.record('long', 'read_note', {}, 'still visible', { retainUntil: 200 });
    if (expiry !== 'grant') l.record('short', 'read_note', {}, 'temporary',
      expiry === 'use' ? { retainUntil: 200, useUntil: 100 } : { retainUntil: 100 });
    if (expiry === 'grant') {
      const grantId = l.store.grantAccess(TRIAL, { readerId: 'peer', expiresAt: 100 });
      peer = new SolverMemory(l.store, { ...session.options, branchId: 'peer', workerId: 'other',
        runId: 'peer-run', readerId: 'peer', grantId });
      const grantSource = session.capture('source', { ...read, result: 'other branch' });
      const cite = l.cite(session.reader, grantSource.traceId, 'result', 'other branch');
      await peer.tool('remote', 'read_trace', cite);
      await peer.delivered('remote', 'delivered');
    }
    const reader = peer ?? session;
    const actions = expiry === 'grant' ? ['remote'] : expiry === 'unrelated' ? ['long'] : ['long', 'short'];
    h.at(99);
    assert.equal(reader.validHistory(actions, []), true);
    const exec = DatabaseSync.prototype.exec;
    let advanced = false;
    const hook = t.mock.method(DatabaseSync.prototype, 'exec', function (this: DatabaseSync, sql: string) {
      if (!advanced && sql === 'COMMIT') {
        advanced = true;
        h.at(100);
      }
      return exec.call(this, sql);
    });
    try {
      assert.equal(reader.validHistory(actions, []), expiry === 'unrelated');
      assert.ok(advanced);
    } finally { hook.mock.restore(); }
    assert.equal(reader.validHistory(actions, []), expiry === 'unrelated');
    assert.equal(session.validOutput('long'), true);
  });
}

test('T04 T39 revalidation of snapshots, receipt state, source revisions, readers, notices and schedules', async t => {
  const h = fixture(t, { useUntil: 100 });
  const { session, l } = h;
  const capture = session.capture('capture', read);
  const fact = l.store.facts(session.reader, 'query')[0]!;
  const first = session.brief();
  assert.equal(session.validBrief(first.id), true);
  session.markBrief(first.id, 'submitted');
  const standalone = session.brief();
  const q = { id: fact.id };
  await session.tool('selected', 'ask_memory', q);
  assert.equal(session.validOutput('selected'), false);
  await session.delivered('selected', 'unknown');
  assert.equal(session.validOutput('selected'), false);
  await session.delivered('selected', 'delivered');
  assert.equal(session.validOutput('selected'), true);
  await session.tool('read-trace', 'read_trace', fact.citations[0]!);
  await session.delivered('read-trace', 'delivered');
  assert.equal(session.validOutput('read-trace'), true);
  assert.equal(session.validOutput('capture'), true);
  assert.equal(session.validOutput('arbitrary'), false);
  l.store.contest(TRIAL, fact.id, { by: 'operator', reason: 'revoked' });
  assert.equal(session.validOutput('selected'), false);
  assert.equal(session.validBrief(first.id), false);
  assert.equal(session.validBrief(standalone.id), false, 'a pending revocation must be included');
  assert.equal(session.validHistory(['read-trace'], [], standalone.id), false);
  assert.ok(session.validHistory(['read-trace'], [], session.brief().id));
  assert.equal(session.validOutput('read-trace'), true, 'ordinary retraction does not revoke raw access');
  assert.equal(session.validBrief(session.brief().id), true);
  h.at(100);
  assert.equal(session.validOutput('capture'), false);
  assert.equal(session.validOutput('read-trace'), false);
  assert.equal(l.store.readTrace(session.reader, 'query', { ...capture, field: 'result' }).status, 'denied');
});

test('T05 T25 shared assertions retain source permissions without exposing private quotes to other reviewers', async t => {
  const { l, session, calls } = fixture(t);
  session.capture('local-material', read);
  const citation = l.store.facts(session.reader, 'query')[0]!.citations[0]!;
  const verified = body(await session.tool('verified', 'propose_note', {
    kind: 'note', topic: 'arrangements', assertion: '已阅通知', citations: [citation], verify: true,
  }));
  const shared = l.store.share(TRIAL, verified.id, 'fixture');
  const peer = new SolverMemory(l.store, { ...session.options, readerId: session.reader.id,
    workerId: 'w2', branchId: 'b2', runId: 'peer-run' });
  try {
    const own = session.brief();
    assert.throws(() => peer.markBrief(own.id, 'submitted'));
    assert.equal(session.validBrief(own.id), true);
    const peerBrief = peer.brief();
    assert.deepEqual(peerBrief.versions, [note.version]);
    assert.doesNotMatch(peerBrief.text, /拟用 A 室/);
    const result = await peer.tool('query', 'ask_memory', { id: shared.id });
    assert.equal(body(result).entries[0]?.citations[0]?.quote, '');
    assert.deepEqual(result.versions, [note.version]);
    peer.capture('peer-material', { ...read, result: '今日安排', version: 'different' });
    const alternative = l.store.facts(peer.reader, 'query').find(e => e.conditions.branchId === 'b2')!.citations[0]!;
    await peer.tool('counter', 'propose_note', {
      kind: 'note', topic: 'arrangements', assertion: '另有通知', citations: [alternative], verify: true,
    });
    const review = calls.at(-1)!;
    assert.equal((review.value as ReviewPackage).conflicts[0]?.assertion, '已阅通知');
    assert.doesNotMatch(JSON.stringify(review.value), /拟用 A 室/);
    assert.deepEqual(review.versions, ['different', note.version]);
  } finally { peer.close(); }
});

test('T03 T46 a failed read archives exactly the displayed text and tracks the exit separately', async t => {
  const { session } = fixture(t);
  session.capture('read-failed', { ...read, result: '文件不存在', exit: 'error' });
  const reply = body(await session.tool('lookup-failed', 'ask_memory', { version: note.version }));
  assert.equal(reply.attempts[0].exit, 'error');
  assert.equal(reply.slices[0].quote, '文件不存在');
  assert.equal(reply.slices[0].start, 0);
});

test('T05 T49 an old query cannot acquire a newly shared slice from its original material', async t => {
  const { l, session } = fixture(t);
  const t1 = session.capture('source', read);
  const original = l.store.facts(session.reader, 'query')[0]!;
  l.store.share(TRIAL, original.id, 'fixture');
  const other = new SolverMemory(l.store, { ...session.options, branchId: 'new', parent: 'b1', runId: 'clean' });
  try {
    const lookup = async (action: string) => body(await other.tool(action, 'ask_memory', { version: note.version }));
    assert.deepEqual((await lookup('old')).slices.map((c: TraceCitation) => c.quote), [first.quote]);
    await other.delivered('old', 'delivered');
    const next = l.store.observe(TRIAL, l.cite(session.reader, t1.traceId, 'result', last.quote));
    l.store.share(TRIAL, next.id, 'fixture');
    assert.deepEqual((await lookup('old')).slices.map((c: TraceCitation) => c.quote), [first.quote]);
    assert.deepEqual((await lookup('new')).slices.map((c: TraceCitation) => c.quote), [first.quote, last.quote]);
  } finally { other.close(); }
});

test('T05 T39 T49 read_trace receipts bind the two sides of a citation across clean-room restarts', async t => {
  const h = fixture(t);
  const { l, session } = h;
  const trace = session.capture('source', read);
  const whole = l.store.facts(session.reader, 'query')[0]!;
  const citation = l.cite(session.reader, trace.traceId, 'result', 'A');
  const narrow = l.store.observe(TRIAL, { ...citation, start: 6, end: 9, quote: ' A ' });
  l.store.share(TRIAL, narrow.id, 'fixture');
  const clean = () => new SolverMemory(l.store, { ...session.options, branchId: 'new', parent: 'b1', runId: 'clean' });
  let other = clean();
  try {
    const lookup = async (action: string) => {
      const { before, text, after } = body(await other.tool(action, 'read_trace', citation));
      return [before, text, after];
    };
    assert.deepEqual(await lookup('narrow'), [' ', 'A', ' ']);
    await other.delivered('narrow', 'delivered');
    other.close();
    h.restart();
    other = clean();
    l.store.share(TRIAL, whole.id, 'fixture');
    assert.deepEqual(await lookup('narrow'), [' ', 'A', ' '], 'a later grant cannot enlarge a replay');
    assert.deepEqual(await lookup('wide'), ['拟用 ', 'A', ' 室']);
    await other.delivered('wide', 'delivered');
    assert.ok(other.validOutput('wide'));
    other.close();
    h.restart();
    other = clean();
    l.store.contest(TRIAL, whole.id, { by: 'operator', reason: 'withdraw the two sides' });
    assert.equal(other.validOutput('wide'), false, 'the surrounding text was part of the original reply');
    assert.ok(other.validOutput('narrow'));
    assert.deepEqual(await lookup('fresh'), [' ', 'A', ' ']);
  } finally { other.close(); }
});

for (const independent of [false, true]) {
  test('T05 T49 clean-room proposals cannot grant each other raw access / independent support ' + independent, async t => {
    const { l, session, calls } = fixture(t);
    const trace = session.capture('source', read);
    const whole = l.store.facts(session.reader, 'query')[0]!;
    const citation = whole.citations[0]!;
    const single = l.cite(session.reader, trace.traceId, 'result', 'A');
    l.store.share(TRIAL, whole.id, 'fixture');
    l.store.share(TRIAL, l.store.observe(TRIAL, single).id, 'fixture');
    const topic = 'plan';
    const proposal = { kind: 'fact', topic, assertion: '第一处提及', citations: [citation], verify: true };
    if (independent) {
      const source = body(await session.tool('independent', 'propose_note', proposal));
      l.store.share(TRIAL, source.id, 'fixture');
    }
    const other = new SolverMemory(l.store, { ...session.options, branchId: 'new', parent: 'b1', runId: 'clean' });
    try {
      const local = { kind: 'note', topic, assertion: '仍需核对整行', citations: [citation] };
      const noteId = body(await other.tool('local', 'propose_note', local)).id;
      await other.delivered('local', 'delivered');
      // Both derived claims were legitimately verified while the original
      // share was active. Neither independently owns the old branch's bytes.
      const derived = [];
      for (const action of ['one', 'two']) {
        const result = body(await other.tool(action, 'propose_note', { ...proposal, assertion: proposal.assertion + action }));
        assert.equal(result.status, 'verified');
        derived.push(l.store.share(TRIAL, result.id, 'fixture'));
      }
      assert.ok(other.validOutput('local'));
      l.store.contest(TRIAL, whole.id, { by: 'operator', reason: 'withdraw the original share' });
      assert.equal(other.validOutput('local'), independent);
      for (const id of [noteId, ...derived.map(e => e.id)]) {
        assert.equal(!!l.store.entry(other.reader, 'query', id), independent);
      }
      const result = body(await other.tool('lookup', 'ask_memory', { id: noteId }));
      assert.equal(JSON.stringify(result).includes(first.quote), independent);
      assert.equal(other.brief('compaction').text.includes(local.assertion), independent);
      assert.equal(l.store.locate(other.reader, 'query', citation).ok, independent);
      assert.ok(l.store.locate(other.reader, 'query', single).ok);
      await other.tool('check', 'propose_note', { ...proposal, assertion: '核对单个字母', citations: [single] });
      const pkg = calls.at(-1)!.value as ReviewPackage;
      assert.equal(pkg.target.assertion, '核对单个字母');
      assert.equal(pkg.conflicts.some(c => c.entryId === noteId), independent);
      if (!independent) await assert.rejects(other.tool('repeat', 'propose_note', local));
    } finally { other.close(); }
  });
}

test('T05 T39 T46 page reads bind to the same branch, stored version and redacted UTF-8 bytes', async t => {
  const h = fixture(t, { rangeReads: true });
  const { session, l } = h;
  const text = '甲🧩乙\ntoken=synthetic-secret-001\n' + 'a'.repeat(3000);
  const trace = session.capture('raw', { ...read, tool: 'run_command', result: text });
  const request = { ...trace, field: 'result', start: 1, end: 9 };
  const page = body(await session.tool('first', 'read_trace', request));
  assert.deepEqual([page.start, page.end, page.text, page.before, page.after], [3, 7, '🧩', null, null]);
  await session.delivered('first', 'delivered');
  assert.ok(session.validOutput('first'));
  const large = body(await session.tool('large', 'read_trace', { ...request, start: 0, end: 2000 }));
  assert.equal(Buffer.byteLength(large.text), 2000);
  assert.ok(large.text.includes('[MODE-REDACTED]') && !large.text.includes('synthetic-secret'));
  for (const [i, patch] of [{ end: 2002 }, { end: 5000, start: 4999 }, { start: 1, end: 2 }, { field: 'arguments' },
    { version: 2 }, { start: -1 }, { quote: '🧩' }, { quote: '' }, { start: 3, end: 7, quote: '乙' }].entries()) {
    await assert.rejects(session.tool('bad' + i, 'read_trace', { ...request, ...patch }));
  }
  const shared = l.store.facts(session.reader, 'query')[0]!;
  l.store.share(TRIAL, shared.id, 'fixture');
  const child = new SolverMemory(l.store, { ...session.options, branchId: 'child', runId: 'child-run', parent: 'b1' });
  try { await assert.rejects(child.tool('foreign', 'read_trace', { ...request, start: 3, end: 7 })); }
  finally { child.close(); }
  h.restart();
  assert.deepEqual(body(await h.session.tool('first', 'read_trace', request)), page);
  l.store.withdrawTrace(TRIAL, trace.traceId, 'withdrawn');
  assert.equal(h.session.validOutput('first'), false);
  await assert.rejects(h.session.tool('first', 'read_trace', request));
  await assert.rejects(h.session.tool('late', 'read_trace', request));
  assert.deepEqual(h.calls, []);
});

test('T05 T39 range-only lookup is unavailable without a grant or after expiry', async t => {
  const h = fixture(t);
  const trace = h.session.capture('raw', read);
  const request = { ...trace, field: 'result', start: 0, end: first.end };
  await assert.rejects(h.session.tool('off', 'read_trace', request));
  h.restart({ rangeReads: true });
  assert.equal(body(await h.session.tool('on', 'read_trace', request)).text, first.quote);
  await h.session.delivered('on', 'delivered');
  h.at(5000);
  assert.equal(h.session.validOutput('on'), false);
  await assert.rejects(h.session.tool('expired', 'read_trace', request));
});

test('T40 query wire budget removes whole entries before review registration', async t => {
  let room = 1;
  const { l, calls, session } = fixture(t, { queryRoom: () => room });
  const trace = session.capture('capture', read);
  const citation = l.cite(session.reader, trace.traceId, 'result', last.quote);
  await session.tool('note', 'propose_note', { kind: 'note', topic: 'sample',
    assertion: 'wire-bound', citations: [citation] });
  const filter = { query: 'wire-bound' };
  const omitted = body(await session.tool('small', 'ask_memory', filter));
  assert.equal(omitted.status, 'omitted');
  await session.delivered('small', 'delivered');
  assert.equal(calls.length, 0);
  room = 64000;
  assert.equal(body(await session.tool('small', 'ask_memory', filter)).entries.length, 0);
  const found = body(await session.tool('large', 'ask_memory', filter));
  assert.equal(found.entries.length, 1);
  await session.delivered('large', 'delivered');
  assert.equal(calls.length, 1);
});

test('T35 T45 exact goal lookup keeps the requested goal ahead of bulky related slices', async t => {
  const { session, calls } = fixture(t, { intentView: true, queryRoom: () => 103000 });
  const trace = session.capture('header', { ...read, result: 'header\n' + '\\'.repeat(65529) });
  const [entry] = body(await session.tool('lookup', 'ask_memory', { id: trace.traceId, limit: 1 })).entries;
  const basis = [{ id: entry.id, rev: entry.rev }];
  const goal = '复核清单 ' + '核'.repeat(300);
  const opened = body(await session.tool('open', 'propose_note', { kind: 'intent', goal, basis }));
  const result = body(await session.tool('lookup-intent', 'ask_memory', { id: opened.id }));
  assert.equal(result.intents.length, 1);
  assert.equal(result.intents[0].goal, goal);
  assert.deepEqual(result.intents[0].basis, basis);
  assert.equal(result.entries[0].id, entry.id);
  assert.ok(result.slices.length && result.omitted > 0);
  assert.deepEqual(calls, []);
});

test('P1 first-line control vs regional observations: middle, tail, exact ranges, expiry', async t => {
  for (const regional of [false,true]) {
    const opts = { ...{ intentView:true }, regional };
    const h=fixture(t,opts);
    const middle='校核位置', end='limit at end';
    const result='header\r\n'+'🎯'.repeat(900)+'\n'+middle+'\n'+'零'.repeat(1200)+'\r\n'+end;
    const ref=h.session.capture('multi',{...read,result,exit:'error'});
    const brief=h.session.brief('compaction').text;
    const entries=h.l.store.entries(h.session.reader,'query');
    assert.equal(brief.includes(middle),regional);
    assert.equal(brief.includes(end),regional);
    assert.match(brief,/本次读取失败/);
    assert.ok(Buffer.byteLength(brief)<=3600);
    for (const c of entries.flatMap(e=>e.citations)) {
      assert.equal(c.traceId,ref.traceId);
      assert.equal(Buffer.from(result).subarray(c.start,c.end).toString(),c.quote);
      assert.ok(h.l.store.locate(h.session.reader,'query',c).ok);
    }
    assert.ok(h.restart().brief('compaction').text.includes(middle)===regional);
    h.at(5001);
    assert.ok(!h.session.brief('compaction').text.includes(middle));
    assert.equal(body(await h.session.tool('lookup','ask_memory',{query:middle})).slices.length,0);
    assert.equal(h.calls.length,0);
    t.diagnostic(JSON.stringify({regional,entries:entries.length,bytes:Buffer.byteLength(brief)}));
  }
});

test('P1 ordinary one-line results, blank first line and omitted ranges remain retrievable',async t=>{
  for(const regional of [false,true]){
    const h=fixture(t,{...{regional},memoryAgent:false});
    h.session.capture('plain',{...read,result:'ordinary'});
    assert.equal(h.l.store.entries(h.session.reader,'query').length,1);
    const raw='\r\nstart\n'+'-'.repeat(1000)+'\nrare row\n'+'-'.repeat(4000)+'\nend';
    h.session.capture('empty-header',{...read,result:raw});
    const brief=h.session.brief('compaction').text;
    assert.equal(brief.includes('start'),regional);
    assert.ok(!brief.includes('rare row'));
    assert.equal(body(await h.session.tool('precise','ask_memory',{query:'rare row'})).slices[0].quote,'rare row');
    assert.ok(brief.includes('ordinary'));
  }
});

test('P1 recall preserves explicit lookup, all-visible fallback, replay and withdrawal',async t=>{
  const h=fixture(t,{alreadyVisible:hit=>hit.quote.includes('current')});
  const a=h.session.capture('new',{...read,version:'two',result:'current sample'});
  const b=h.session.capture('old',{...read,version:'one',result:'historic sample'});
  const search=async(action:string,filter:object={})=>body(await h.session.tool(action,'ask_memory',{query:'sample',...filter}));
  const first=await search('broad');
  assert.deepEqual(first.slices.map((s:TraceCitation)=>s.traceId),[b.traceId]);
  assert.equal(first.omitted,1);
  assert.equal((await search('narrow',{version:'two'})).slices[0].traceId,a.traceId);
  assert.equal((await search('byid',{id:a.traceId})).slices[0].traceId,a.traceId);
  h.restart({alreadyVisible:()=>true});
  assert.deepEqual(await search('broad'),first);
  assert.equal((await search('all')).slices.length,2);
  h.l.store.withdrawTrace(TRIAL,b.traceId,'withdrawn');
  assert.ok(h.session.isolated());
  await assert.rejects(search('after'), /Inactive memory binding/);
});

test('T46 wordHits ranks distinct literal terms in individual authorized excerpts without promoting claims',async t=>{
  const options={wordHits:true,intentView:true};
  const h=fixture(t,options);
  const {session,l,calls}=h;
  const left='header\r\nRiverbank river river\nblue first river\nBLUE idle';
  const right='summary\nCafe\u0301, BLUE, RIVER\nriver second blue';
  const a=session.capture('left',{...read,result:left});
  const b=session.capture('right',{...read,result:right,version:'edition-3'});
  const citation=l.cite(session.reader,a.traceId,'result','Riverbank');
  l.store.propose(session.reader,{kind:'note',topic:'river',assertion:'blue speculation',citations:[citation]});
  const query=' RIVER\t river   blue  café ';
  const result=await session.tool('terms','ask_memory',{query});
  const reply=body(result);
  assert.equal(reply.match,'partial_terms');
  assert.equal(reply.status,'found');
  assert.deepEqual(reply.entries,[]);
  assert.deepEqual(reply.intents,[]);
  assert.deepEqual(reply.slices.map((c:TraceCitation)=>c.quote),
    ['Cafe\u0301, BLUE, RIVER','blue first river','river second blue','Riverbank river river','BLUE idle']);
  assert.deepEqual(reply.attempts.map((r:TraceCitation)=>r.traceId),[b.traceId,a.traceId]);
  for(const c of reply.slices) {
    const raw=c.traceId===a.traceId?left:right;
    assert.equal(Buffer.from(raw).subarray(c.start,c.end).toString(),c.quote);
    assert.ok(l.store.locate(session.reader,'query',c).ok);
  }
  assert.deepEqual(result.versions.sort(),[read.version,'edition-3']);
  await session.delivered('terms','delivered');
  assert.ok(session.validOutput('terms'));
  const one=await session.tool('one','ask_memory',{query,limit:1});
  assert.deepEqual(body(one).slices,reply.slices.slice(0,1));
  assert.deepEqual(body(one).attempts,reply.attempts.slice(0,1));
  assert.deepEqual(one.versions,['edition-3']);
  assert.equal(body(one).omitted,5);
  assert.deepEqual(l.store.reviews(TRIAL),[]);
  assert.deepEqual(calls,[]);
});

test('T46 wordHits keeps default, exact, constrained, one-term and explicit semantic modes unchanged',async t=>{
  const h=fixture(t,{semantic:true,intentView:true});
  const ref=h.session.capture('material',{...read,result:'header\nblue flagstone\nstone\nriver\nCedar   field'});
  const entry=h.l.store.facts(h.session.reader,'query')[0]!;
  const goal='blue notebook';
  await h.session.tool('goal','propose_note',{kind:'intent',goal,basis:[{id:entry.id,rev:entry.rev}]});
  const query='blue river';
  const settings={wordHits:true,semantic:true,intentView:true};
  const ask=async(action:string,input:object)=>body(await h.session.tool(action,'ask_memory',input));
  const probes=[{query,id:ref.traceId},{query,id:entry.id},{query,name:read.name},{query,topic:entry.topic},
    {query,version:read.version},{query:'blue BLUE'},{query:'blue'},{query:'unseen terms'},
    {query:'CEDAR field'},{query:'stone river'},{query:goal},{query,semantic:false}];
  const before=await Promise.all(probes.map((p,i)=>ask('before-'+i,p)));
  assert.equal(before[10].intents.length,1);
  const baseline=await ask('missing',{query});
  assert.equal(baseline.status,'no_visible_match');
  const off={...settings,wordHits:false};
  h.restart(off);
  assert.deepEqual(await ask('disabled',{query}),baseline);
  h.restart(settings);
  for (const [i,input] of probes.entries()) assert.deepEqual(await ask('after-'+i,input),before[i]);
  assert.deepEqual(await ask('missing',{query}),baseline);
  assert.deepEqual(h.calls,[]);
});

test('T40 T46 T48 wordHits keeps exact assertions ahead of excerpts, even if clipped, and never replaces semantic lookup',async t=>{
  let room=Infinity;
  const calls:string[]=[];
  const h=fixture(t,{wordHits:true,semantic:true,queryRoom:()=>room,call:async purpose=>{
    calls.push(purpose);
    return {answers:[],conflict:false};
  }});
  const {session,l}=h;
  const ref=session.capture('local',{...read,result:'header\nblue paint\nriver pebble'});
  const basis=l.cite(session.reader,ref.traceId,'result','header');
  const entry=l.store.propose(session.reader,{kind:'note',topic:'provisional',assertion:'blue current '+'?'.repeat(500),
    citations:[basis]});
  const ask=async(action:string,input:object)=>body(await session.tool(action,'ask_memory',input));
  const exact=await ask('assertion',{query:'blue current'});
  assert.equal(exact.entries[0].id,entry.id);
  assert.equal(exact.match,undefined);
  room=540;
  const clipped=await ask('small',{query:'blue current'});
  assert.deepEqual(clipped.entries,[]);
  assert.deepEqual(clipped.slices,[]);
  assert.equal(clipped.match,undefined);
  room=Infinity;
  const query='river blue';
  assert.equal((await ask('ordinary',{query})).match,'partial_terms');
  await session.delivered('ordinary','delivered');
  assert.equal((await ask('plain',{query,semantic:false})).status,'no_visible_match');
  assert.deepEqual(calls,[]);
  assert.equal((await ask('semantic',{query,semantic:true})).match,undefined);
  assert.deepEqual(calls,['semantic']);
  assert.deepEqual(l.store.reviews(TRIAL),[]);
});

test('T39 T45 wordHits accounts for both escaped and local bytes, pairs sources and pins clipped replies',async t=>{
  let room=Infinity;
  const h=fixture(t,{wordHits:true,intentView:true,queryRoom:()=>room});
  const query='orchid hyacinth';
  const wire=(text:string)=>Buffer.byteLength(JSON.stringify(text))-2;
  const ask=async(action:string)=>h.session.tool(action,'ask_memory',{query});
  h.session.capture('east',{...read,version:'east',result:'header\norchid '+String.raw`"\\`.repeat(35)});
  h.session.capture('west',{...read,version:'west',result:'cover\nhyacinth meadow'});
  const full=await ask('full');
  assert.equal(body(full).slices.length,2);
  room=wire(full.text);
  assert.deepEqual(await ask('exact-fit'),full);
  room--;
  const clipped=await ask('clipped');
  assert.ok(wire(clipped.text)<=room);
  const fewer=body(clipped);
  assert.equal(fewer.match,'partial_terms');
  assert.equal(fewer.omitted,2);
  assert.equal(fewer.slices.length,1);
  assert.equal(fewer.attempts.length,1);
  assert.equal(fewer.attempts[0].traceId,fewer.slices[0].traceId);
  assert.deepEqual(clipped.versions,['east']);
  await h.session.delivered('clipped','delivered');
  room=170;
  const tiny=await ask('tiny');
  assert.ok(wire(tiny.text)<=room);
  assert.equal(body(tiny).status,'omitted');
  assert.deepEqual(body(tiny).attempts,[]);
  assert.deepEqual(tiny.versions,[]);
  await h.session.delivered('tiny','delivered');
  room=Infinity;
  h.restart();
  assert.deepEqual(await ask('clipped'),clipped);
  assert.deepEqual(await ask('tiny'),tiny);
  h.session.capture('bulky',{...read,result:'title\n'+('orchid '+'\\'.repeat(900)+'\n').repeat(70)});
  const busy=await ask('busy');
  assert.ok(body(busy).omitted>0);
  assert.ok(Buffer.byteLength(busy.text)<=MAX_FIELD_BYTES);
  const visible=body(busy);
  assert.deepEqual(new Set(visible.attempts.map((a:TraceCitation)=>a.traceId)),
    new Set(visible.slices.map((s:TraceCitation)=>s.traceId)));
  h.session.capture('later',{...read,result:'orchid hyacinth'});
  assert.equal(body(await ask('fresh')).match,undefined);
  assert.deepEqual(await ask('clipped'),clipped);
  const db=new DatabaseSync(h.l.file,{readOnly:true});
  try {
    const rows=db.prepare("SELECT refs FROM ev_actions WHERE purpose='tool'").all();
    assert.ok(rows.length>0);
    assert.doesNotMatch(JSON.stringify(rows),/orchid|hyacinth/);
  } finally { db.close(); }
  assert.deepEqual(h.calls,[]);
});

for(const scoped of [false,true])for(const team of [false,true]) {
  test('T05 T46 T49 wordHits respects adjacent private text and shares after replay / '+(team?'team':'clean room')+' / scoped='+scoped,async t=>{
    const h=fixture(t,{wordHits:scoped?'scoped':true});
    if (team) h.l.store.saveTeam(TRIAL,0,JSON.stringify({root:'b1'}),5000,10000);
    const trace=h.session.capture('archive',{...read,args:{name:'arg-private'},result:'left-private violet right-private\ngold later'});
    const share=(quote:string)=>{
      const c=h.l.cite(h.session.reader,trace.traceId,'result',quote);
      return h.l.store.share(TRIAL,h.l.store.observe(TRIAL,c).id,'author');
    };
    const open=()=>new SolverMemory(h.l.store,{...h.session.options,branchId:'next',runId:'next-run',...(!team&&{parent:'b1'})});
    let peer=open();
    try {
      const ask=async(action:string,query='gold violet')=>body(await peer.tool(action,'ask_memory',
        {query,...(scoped&&{id:trace.traceId})}));
      assert.equal((await ask('empty')).status,'no_visible_match');
      const initial=share('violet');
      const narrow=await ask('before');
      assert.equal(narrow.match,'partial_terms');
      assert.deepEqual(narrow.slices.map((s:TraceCitation)=>s.quote),['violet']);
      assert.equal(narrow.omitted,0);
      assert.doesNotMatch(JSON.stringify(narrow),/private|later/);
      assert.equal((await ask('neighbors','private later')).status,'no_visible_match');
      await peer.delivered('before','delivered');
      peer.close();
      h.restart();
      peer=open();
      share('gold later');
      assert.deepEqual(await ask('before'),narrow);
      assert.deepEqual((await ask('after')).slices.map((s:TraceCitation)=>s.quote),['violet','gold later']);
      assert.equal((await ask('empty')).slices.length,0);
      h.l.store.contest(TRIAL,initial.id,{by:'author',reason:'removed'});
      assert.equal(peer.validOutput('before'),false);
      const revoked=await ask('before');
      assert.deepEqual(revoked.slices,[]);
      assert.deepEqual(revoked.attempts,[]);
      assert.equal(revoked.omitted,0);
      assert.equal(revoked.status,'no_visible_match');
      assert.deepEqual((await ask('still-visible')).slices.map((s:TraceCitation)=>s.quote),['gold later']);
      assert.deepEqual(h.calls,[]);
    } finally { peer.close(); }
  });
}

test('T05 T49 wordHits does not duplicate a replay on overlapping shares or keep a range withdrawn during fitting',async t=>{
  const {l,session}=fixture(t,{wordHits:true});
  const result='violet\ngold later';
  const trace=session.capture('archive',{...read,result});
  const share=(quote:string)=>{
    const c=l.cite(session.reader,trace.traceId,'result',quote);
    return l.store.share(TRIAL,l.store.observe(TRIAL,c).id,'author');
  };
  const narrow=share('violet');
  const other=share('gold later');
  let duringFit:(()=>void)|undefined;
  const peer=new SolverMemory(l.store,{...session.options,branchId:'new',parent:'b1',runId:'new-run',
    queryRoom:()=>{duringFit?.();return Infinity;}});
  const ask=async (action:string,query='violet bloom')=>body(await peer.tool(action,'ask_memory',{query}));
  const remove=(id:string)=>l.store.contest(TRIAL,id,{by:'author',reason:'withdrawn'});
  try {
    const old=await ask('old');
    assert.equal(old.slices.length,1);
    await peer.delivered('old','delivered');
    const broad=share(result);
    assert.deepEqual(await ask('old'),old);
    remove(broad.id);
    duringFit=()=>remove(narrow.id);
    assert.deepEqual((await ask('old')).slices,[]);
    assert.equal(peer.validOutput('old'),false);
    // Revalidate the precise range when registering the first delivery,
    // even when a different range of the same trace remains authorized.
    share('later');
    duringFit=()=>remove(other.id);
    await assert.rejects(ask('racing','gold bloom'),/Memory evidence changed/);
  } finally { peer.close(); }
});

test('T05 T34 wordHits binds actual raw delivery to its grant and drops expired or unsubmitted text',async t=>{
  const h=fixture(t,{wordHits:true});
  const {session,l}=h;
  session.capture('source',{...read,result:'title\namber'});
  session.inline('not-submitted',[{field:'unseen',text:'violet draft',version:'v2'}],'unsent');
  const input={query:'amber violet'};
  const grantId=l.store.grantAccess(TRIAL,{readerId:'peer'});
  const peer=new SolverMemory(l.store,{...session.options,branchId:'other',workerId:'other',runId:'other-run',readerId:'peer',grantId});
  try {
    const hit=body(await peer.tool('peer-query','ask_memory',input));
    assert.equal(hit.match,'partial_terms');
    assert.deepEqual(hit.slices.map((s:TraceCitation)=>s.quote),['amber']);
    await peer.delivered('peer-query','delivered');
    assert.equal(peer.validHistory(['peer-query'], []), true);
    l.store.revokeAccess(TRIAL,grantId);
    assert.equal(peer.validHistory(['peer-query'], []), false);
    assert.equal(peer.validOutput('peer-query'),false);
    assert.ok(peer.isolated());
    await assert.rejects(peer.tool('peer-query','ask_memory',input),/Inactive memory binding/);
    assert.equal(session.isolated(),false);
    assert.deepEqual(body(await session.tool('owner','ask_memory',input)).slices.map((s:TraceCitation)=>s.quote),['amber']);
    h.at(5001);
    assert.equal(body(await session.tool('past','ask_memory',input)).status,'no_visible_match');
    assert.deepEqual(h.calls,[]);
  } finally { peer.close(); }
});

test('T25 T42 publishing a fact preserves the author’s delivered evidence but never a corrected or peer receipt',async t=>{
  const h=fixture(t,{useUntil:100});
  const {session,l}=h;
  session.capture('source',read);
  const entry=l.store.facts(session.reader,'query')[0]!;
  const before=l.store.issueBrief(session.reader,'main');
  assert.ok(before.entries.some(x=>x.id===entry.id && x.rev===entry.rev));
  session.markBrief(before.id!,'submitted');
  await session.tool('prior','ask_memory',{id:entry.id});
  await session.delivered('prior','delivered');
  const pub=l.store.share(TRIAL,entry.id,'writer',{reader:session.reader,rev:entry.rev});
  assert.equal(pub.rev,entry.rev+1);
  assert.equal(session.validOutput('prior'),true);
  assert.equal(session.validBrief(before.id!,true),true);
  assert.equal(session.validHistory(['prior'], [before.id!]), true);
  assert.equal(session.validHistory(['prior'], [], before.id!), false);
  assert.equal(session.validBrief(before.id!),false,'fresh requests must use the new revision');
  const peer=new SolverMemory(l.store,{...session.options,readerId:session.reader.id,
    workerId:'w2',branchId:'b2',runId:'peer-run'});
  try {
    assert.equal(peer.validOutput('prior'),false);
    assert.equal(peer.validBrief(before.id!,true),false);
    assert.equal(peer.validHistory(['prior'], [before.id!]), false);
    assert.throws(()=>l.store.share(TRIAL,entry.id,'writer',{reader:session.reader,rev:entry.rev}));
    l.store.contest(TRIAL,entry.id,{by:'operator',reason:'new conflict'});
    assert.equal(session.validOutput('prior'),false);
    assert.equal(session.validBrief(before.id!,true),false);
  } finally {peer.close();}
});

test('T04 T39 T45 an oversized sole observation remains addressable without consuming its body', async t => {
  const {session, l, calls} = fixture(t);
  const line = '纸'.repeat(1000) + '🟧'.repeat(400);
  const src = session.capture('wide', {...read, result: line});
  const item = l.store.facts(session.reader,'query')[0]!;
  assert.equal(item.citations[0]?.traceId,src.traceId);
  const b = session.brief('compaction');
  const brief = l.store.render(session.reader,'compaction');
  assert.equal(brief.entries.length,0);
  assert.equal(brief.omitted,1);
  assert.doesNotMatch(b.text,/纸|🟧/u);
  assert.ok(b.text.includes('ask_memory') && b.text.includes(item.id),'missing authorized query handle');
  assert.ok(brief.tokens<=brief.budget);
  assert.deepEqual(b.versions,[read.version]);
  session.markBrief(b.id,'submitted');
  assert.ok(session.validBrief(b.id,true));
  assert.equal(l.store.render(session.reader,'main').omitted,1);
  const lookup=body(await session.tool('exact-id','ask_memory',{id:item.id}));
  assert.equal(lookup.entries[0].id,item.id);
  assert.equal(lookup.entries[0].rev,item.rev);
  await session.delivered('exact-id','delivered');
  assert.equal(calls.length,0);
  l.store.contest(TRIAL,item.id,{by:'test',reason:'changed'});
  assert.equal(session.validBrief(b.id,true),false);
  assert.doesNotMatch(l.store.render(session.reader,'compaction').text,/ask_memory/);
});

test('T04 T45 lookup hints stay inside budget and out of ineligible branch views', t => {
  const {session,l,calls}=fixture(t);
  session.capture('small',read);
  const ordinary=session.brief();
  assert.doesNotMatch(ordinary.text,/ask_memory/);
  session.markBrief(ordinary.id,'submitted');
  const source=session.capture('wide',{...read,version:'edition-large',result:'🟢'.repeat(1000)});
  const only=l.store.facts(session.reader,'query').find(f=>f.citations[0]?.traceId===source.traceId)!;
  const tiny=l.store.render(session.reader,'main',{budget:64});
  assert.ok(tiny.tokens<=64 && tiny.omitted===1);
  const wire=(text:string)=>Buffer.byteLength(JSON.stringify({role:'user',content:text}))+1;
  const original=header('main',tiny.ledgerRev,tiny.pendingReviews)+'\n（另有 1 条记录因预算省略）';
  const full=l.store.render(session.reader,'main');
  assert.ok(wire(full.text)<=wire(original),'lookup must not grow the serialized main request');
  assert.ok(wire(full.text)<=200 && wire(tiny.text)<=200);
  const permitted=l.store.render(session.reader,'main');
  assert.ok(permitted.text.includes(only.id));
  const clean=l.store.render(session.reader,'cleanroom',{sharedOnly:true});
  assert.doesNotMatch(clean.text,/ask_memory/);
  assert.ok(!clean.text.includes(only.id));
  assert.equal(calls.length,0);
});

test('T35 T39 T45 an omitted revision hint tracks its goal, versions and original view',async t => {
  const {session, l, calls}=fixture(t,{intentView:true});
  session.capture('basis',read);
  const {id,rev}=l.store.facts(session.reader,'query')[0]!;
  const input={kind:'intent', goal:'复核'.repeat(750),basis:[{id,rev}]};
  const opened=body(await session.tool('open','propose_note',input));
  const brief=session.brief('compaction');
  const local=l.store.render(session.reader,'compaction',{intentView:true});
  assert.deepEqual(local.lookup,{id:opened.id,rev:opened.rev,intent:true});
  assert.ok(brief.text.includes(opened.id) && !brief.text.includes(input.goal));
  assert.deepEqual(brief.versions,[read.version]);
  assert.equal(local.intents?.length,0);
  const pending=session.brief('compaction');
  session.markBrief(brief.id,'submitted');
  assert.equal(session.validBrief(brief.id,true),true);
  const closed=l.store.render(session.reader,'compaction',{intentView:false});
  assert.equal(closed.lookup,undefined);
  assert.doesNotMatch(closed.text,/ask_memory/);
  const resumed=body(await session.tool('lookup-goal','ask_memory',{id:opened.id}));
  assert.equal(resumed.intents[0].goal,input.goal);
  await session.tool('new-step','propose_note',{...input,id:opened.id,rev:opened.rev,state:'testing',method:'对照原文'});
  assert.equal(session.validBrief(pending.id),false);
  assert.equal(session.validBrief(brief.id),true);
  assert.equal(session.validBrief(brief.id,true),true);
  l.store.contest(TRIAL,id,{by:'test',reason:'basis revoked'});
  assert.equal(session.validBrief(brief.id,true),false);
  assert.deepEqual(calls,[]);
});

test('T23 T45 an omitted revision hint alone cannot request review or authorize body replay',async t=>{
  const {session,l,calls}=fixture(t);
  const src=session.capture('read',read);
  const c=l.cite(session.reader,src.traceId,'result',last.quote);
  const proposed=l.store.propose(session.reader,{kind:'note',topic:'check',assertion:'尚未核实'.repeat(350),citations:[c]});
  const brief=session.brief('compaction');
  const local=l.store.render(session.reader,'compaction');
  assert.deepEqual(local.lookup,{id:proposed.id,rev:proposed.rev});
  assert.ok(!local.entries.some(r=>r.id===proposed.id));
  session.markBrief(brief.id,'submitted');
  session.markBrief(brief.id,'visible');
  assert.deepEqual(calls,[]);
  l.store.contest(TRIAL,proposed.id,{by:'test',reason:'changed'});
  assert.equal(session.validBrief(brief.id,true),false);
  assert.ok(!l.store.notices(session.reader).some(n=>n.entryId===proposed.id));
  assert.equal(l.store.cachedBrief(session.reader,'compaction'),null);
  assert.deepEqual(calls,[]);
});

test('T46 scoped wordHits stays inside the named trace or fact and reuses only the delivered source',async t=>{
  const h=fixture(t,{wordHits:true,semantic:true,intentView:true});
  const origin=h.session.capture('local',{...read,result:'indigo river\ncloud\nlavender'});
  const fact=h.l.store.facts(h.session.reader,'query').find(e=>e.citations.some(c=>c.traceId===origin.traceId))!;
  h.session.capture('peer',{...read,version:'other',result:'indigo cloud\nsecret marker'});
  const ask=async(action:string,input:object)=>body(await h.session.tool(action,'ask_memory',input));
  const query='indigo cloud';
  const off=await ask('old',{id:fact.id,query});
  assert.equal(off.status,'no_visible_match');
  const settings={wordHits:'scoped' as const,semantic:true,intentView:true};
  h.restart(settings);
  for(const id of [fact.id,origin.traceId]){
    const hit=await ask('hit'+id,{id,query});
    assert.equal(hit.match,'partial_terms');
    assert.ok(hit.attempts.length && hit.slices.length);
    for(const s of [...hit.attempts,...hit.slices])assert.equal(s.traceId,origin.traceId);
    assert.doesNotMatch(JSON.stringify(hit),/secret marker/);
    assert.equal((await ask('literal'+id,{id,query:'indigo river'})).match,undefined);
    assert.equal((await ask('strict'+id,{id,query,semantic:false})).status,'no_visible_match');
    assert.equal((await ask('version'+id,{id,version:'other',query})).status,'no_visible_match');
    assert.deepEqual(await ask('hit'+id,{id,query}),hit);
  }
  assert.equal((await ask('none',{id:'unknown',query})).status,'no_visible_match');
  assert.deepEqual(h.calls,[]);
});

test('T45 T48 scoped wordHits leaves space for explicit recall without displacing mandatory notices',async t=>{
  const bytes=(s:string)=>s?Buffer.byteLength(JSON.stringify({role:'user',content:s}))+1:0;
  let room=Infinity,consults=0;
  const h=fixture(t,{semantic:true,intentView:true,wordHits:true,queryRoom:s=>room-bytes(s),
    call:async(purpose,_action,value)=>{
      assert.equal(purpose,'semantic');
      consults++;
      const {slices}=value as {slices:TraceCitation[]};
      return {answers:[{text:'The last item',citations:[slices[0]!]}]};
    }});
  const old=h.session.capture('withdrawal',{...read,result:'temporary note'});
  const oldFact=h.l.store.facts(h.session.reader,'query').find(e=>e.citations.some(c=>c.traceId===old.traceId))!;
  h.session.markBrief(h.session.brief().id,'submitted');
  h.l.store.contest(TRIAL,oldFact.id,{by:'operator',reason:'retracted-source'.repeat(8)});
  assert.ok(h.l.store.notices(h.session.reader).some(n=>n.entryId===oldFact.id));
  const ref=h.session.capture('target',{...read,result:'ochre\nlavender'});
  const entry=h.l.store.facts(h.session.reader,'query').find(e=>e.citations.some(c=>c.traceId===ref.traceId))!;
  for(let i=0;i<28;i++)h.session.capture('long-'+i,{...read,result:'synthetic '+i+' '+('b'.repeat(120))});
  const question={id:entry.id,query:'last item',semantic:true};
  const full=h.session.previewBrief(h.session.reader,'compaction');
  room=bytes(full)-1;
  assert.ok(room>1600);
  await assert.rejects(h.session.tool('before','ask_memory',question),/No memory reply space/);
  assert.equal(consults,0);
  Object.assign(h.session.options,{wordHits:'scoped'});
  const result=await h.session.tool('after','ask_memory',question);
  assert.equal(consults,1);
  const parsed=body(result);
  assert.equal(parsed.answers?.[0]?.citations?.[0]?.traceId,ref.traceId);
  const available=room-(Buffer.byteLength(JSON.stringify(result.text))-2);
  const next=h.session.brief('main',Math.floor(available/4));
  assert.ok(bytes(next.text)<=available);
  assert.ok(next.text.includes(oldFact.id));
  // The mandatory block alone is larger than this legal 64-token trial brief.
  assert.equal(h.l.store.render(h.session.reader,'main',{budget:64}).notices.length,0);
  room=512;
  await assert.rejects(h.session.tool('tight','ask_memory',question),/No memory reply space/);
  assert.equal(consults,1);
  room=0;
  await assert.rejects(h.session.tool('none','ask_memory',question),/No memory reply space/);
  assert.equal(consults,1);
});

test('T45 T48 scoped wordHits uses an empty incremental brief after prior delivery',async t=>{
 const bytes=(s:string)=>s?Buffer.byteLength(JSON.stringify({role:'user',content:s}))+1:0;
 let room=Infinity,consults=0;
 const h=fixture(t,{semantic:true,intentView:true,wordHits:'scoped',queryRoom:s=>room-bytes(s),
    call:async(purpose,_action,value)=>{
      assert.equal(purpose,'semantic');
      consults++;
      return {answers:[{text:'The last item',citations:[(value as {slices:TraceCitation[]}).slices[0]!]}]};
    }});
 const ref=h.session.capture('target',{...read,result:'ochre\nlavender'});
 const entry=h.l.store.facts(h.session.reader,'query').find(e=>e.citations.some(c=>c.traceId===ref.traceId));
 for(let i=0;i<12;i++){
   h.session.capture('long-'+i,{...read,result:'synthetic '+i+' '+('b'.repeat(120))});
   const b=h.session.brief(); h.session.markBrief(b.id,'submitted'); h.session.markBrief(b.id,'visible');
 }
 const question={id:entry!.id,query:'last item',semantic:true};
 const full=h.session.previewBrief(h.session.reader,'compaction');
 const main=h.session.previewBrief(h.session.reader,'main');
 room=bytes(full)-1;
 assert.ok(room>1600);
 assert.equal(main,'');
 const result=await h.session.tool('after','ask_memory',question);
 assert.equal(consults,1);
 assert.equal(body(result).answers?.[0]?.citations?.[0]?.traceId,ref.traceId);
});
test('T46 scoped wordHits does not widen named traces through a shared citation',async t=>{
 const h=fixture(t,{wordHits:'scoped'});
 const first=h.session.capture('A',{...read,result:'indigo river\ncloud\nlavender'});
 const second=h.session.capture('B',{...read,result:'indigo cloud\nseparate marker'});
 const cite=(traceId:string,quote:string)=>h.l.cite(h.session.reader,traceId,'result',quote);
 const note=h.l.store.propose(h.session.reader,{kind:'note',topic:'color check',assertion:'uncertain',citations:[cite(first.traceId,'lavender'),cite(second.traceId,'marker')]});
 const reply=body(await h.session.tool('ask','ask_memory',{query:'indigo cloud',id:first.traceId}));
 const byNote=body(await h.session.tool('fact','ask_memory',{query:'indigo cloud',id:note.id}));
 assert.equal(byNote.status,'found');
 assert.ok(byNote.slices.some((s:TraceCitation)=>s.traceId===second.traceId));
 const hit=body(await h.session.tool('narrow','ask_memory',{query:'marker',id:first.traceId}));
 assert.equal(hit.status,'no_visible_match');
 assert.equal(reply.match,'partial_terms');
 assert.ok(reply.slices.every((s:TraceCitation)=>s.traceId===first.traceId));
});
test('T45 T48 scoped wordHits skips semantic work when even a minimal answer will not fit',async t=>{
 const bytes=(s:string)=>s?Buffer.byteLength(JSON.stringify({role:'user',content:s}))+1:0;
 let room=Infinity,consults=0;
 const h=fixture(t,{semantic:true,intentView:true,wordHits:'scoped',queryRoom:s=>room-bytes(s),
    call:async(purpose,_action,value)=>{
      assert.equal(purpose,'semantic');
      consults++;
      const c=(value as {slices:TraceCitation[]}).slices[0]!;
      return {answers:[{text:'q',citations:[{...c,quote:'o',end:c.start+1}]}]};
    }});
 const ref=h.session.capture('target',{...read,result:'ochre\nlavender'});
 const entry=h.l.store.facts(h.session.reader,'query').find(e=>e.citations.some(c=>c.traceId===ref.traceId));
 for(let i=0;i<14;i++)h.session.capture('long-'+i,{...read,result:'synthetic '+i+' '+('b'.repeat(120))});
 const question={id:entry!.id,query:'last item',semantic:true};
 for (room of [700,1200,1800,2200]){
  const result=await h.session.tool('after'+room,'ask_memory',question);
  assert.equal(consults,0);
  assert.ok(!body(result).answers?.length);
  assert.ok(Buffer.byteLength(JSON.stringify(result.text))-2<=room);
 }
 room=4000;
 const delivered=body(await h.session.tool('usable','ask_memory',question));
 assert.equal(consults,1);
 assert.equal(delivered.answers?.[0]?.citations?.[0]?.traceId,ref.traceId);
});

test('T46 T48 scoped semantic recall pins a named trace across exact, fallback, request and replay', async t=>{
  const packets: TraceCitation[][]=[];
  const h=fixture(t,{wordHits:'scoped',semantic:true,call:async (_purpose,_action,payload)=>{
    const {slices}=payload as {slices:TraceCitation[]};
    packets.push(slices);
    return {answers:[{text:'an interpretation',citations:[slices[0]!]}]};
  }});
  const a=h.session.capture('left',{...read,result:'amber cloud'});
  const b=h.session.capture('right',{...read,result:'separate marker'});
  const cite=(id:string,quote:string)=>h.l.cite(h.session.reader,id,'result',quote);
  const note=h.l.store.propose(h.session.reader,{kind:'note',topic:'colors',assertion:'uncertain',
    citations:[cite(a.traceId,'amber'),cite(b.traceId,'marker')]});
  const ask=async(action:string,query:string,id=a.traceId)=>body(await h.session.tool(action,'ask_memory',{query,id,semantic:true}));
  const exact=await ask('exact','amber');
  assert.equal(packets.length,0);
  assert.equal(exact.status,'found');
  const unseen=await ask('absent','separate marker');
  assert.equal(packets.length,1);
  assert.ok(packets[0]!.every(c=>c.traceId===a.traceId));
  assert.equal(unseen.answers[0].citations[0].traceId,a.traceId);
  const replay=await ask('absent','separate marker');
  assert.equal(packets.length,1);
  for (const reply of [exact,unseen,replay]) assert.ok(!JSON.stringify(reply).includes(b.traceId));
  assert.ok((await ask('note','separate marker',note.id)).slices.some((c:TraceCitation)=>c.traceId===b.traceId));
  assert.equal(packets.length,1);
});

const hintOptions={semantic:true,wordHits:'scoped' as const,semanticHints:true};
const hintInput={semantic:true,query:'orchid meadow'};
test('T40 T46 T48 semanticHints only suggests locally visible traces when semantic scope is ambiguous',async t=>{
  const h=fixture(t,hintOptions);
  const a=h.session.capture('a',{...read,result:'header\norchid by the river'});
  const b=h.session.capture('b',{...read,version:'edition-3',result:'header\nmeadow near the hill'});
  const citation=h.l.cite(h.session.reader,a.traceId,'result','orchid');
  h.l.store.propose(h.session.reader,{kind:'note',topic:'orchid',assertion:'possible habitat',citations:[citation]});
  const reply=await h.session.tool('wide','ask_memory',hintInput);
  const result=body(reply);
  assert.equal(result.match,'partial_terms');
  assert.equal(result.limitation,'specify_source');
  assert.equal(result.status,'found');
  assert.equal(result.answers,undefined);
  assert.deepEqual(result.entries,[]);
  assert.deepEqual(result.slices.map((s:TraceCitation)=>s.quote),['orchid by the river','meadow near the hill']);
  assert.deepEqual(result.attempts.map((x:TraceCitation)=>x.traceId),[a.traceId,b.traceId]);
  for(const c of result.slices)assert.ok(h.l.store.locate(h.session.reader,'query',c).ok);
  assert.deepEqual(reply.versions.sort(),[read.version,'edition-3']);
  await h.session.delivered('wide','delivered');
  assert.ok(h.session.validOutput('wide'));
  assert.deepEqual(h.l.store.reviews(TRIAL),[]);
  assert.deepEqual(h.calls,[]);
  const db=new DatabaseSync(h.l.file,{readOnly:true});
  try {
    const rows=db.prepare('SELECT purpose,refs FROM ev_actions').all();
    assert.deepEqual(rows.map(r=>r.purpose),['tool']);
    assert.doesNotMatch(JSON.stringify(rows),/orchid|meadow/);
  } finally {db.close();}
});

test('T46 T48 T50 semanticHints leaves disabled, literal, one-version and named semantic paths unchanged',async t=>{
  const calls:string[]=[];
  const h=fixture(t,{...hintOptions,call:async(purpose,action,snapshot)=>{
    assert.equal(purpose,'semantic');
    calls.push(action);
    const {slices}=snapshot as {slices:TraceCitation[]};
    return {answers:[{text:'a synthetic inference',citations:[slices[0]!]}]};
  }});
  const ask=async(action:string,extra:object={})=>body(await h.session.tool(action,'ask_memory',{...hintInput,...extra}));
  const none=await ask('empty');
  assert.equal(none.status,'no_visible_match');
  const a=h.session.capture('first',{...read,result:'header\norchid at dawn'});
  h.session.capture('same-version',{...read,result:'header\nmeadow nearby'});
  assert.equal((await ask('one-version')).answers.length,1);
  h.session.capture('next',{...read,version:'v3',result:'header\nmeadow tonight'});
  const topic=h.l.store.facts(h.session.reader,'query')[0]!.topic;
  const scopes=[{id:a.traceId},{name:read.name},{version:read.version},{topic}];
  for(const [i,scope] of scopes.entries()){
    const result=await ask('named-'+i,scope);
    assert.equal(result.match,undefined);
    assert.equal(result.answers.length,1);
  }
  assert.deepEqual(calls,['one-version','named-0','named-1','named-2','named-3']);
  for(const [i,opts] of [{semanticHints:false},{wordHits:true},{wordHits:false}].entries()){
    h.restart(opts);
    assert.deepEqual(await ask('off-'+i),none);
  }
  h.restart();
  assert.deepEqual(await ask('plain',{semantic:false}),none);
  assert.deepEqual(await ask('single-term',{query:'missing'}),none);
  assert.deepEqual(await ask('absent',{query:'absent unseen'}),none);
  const untouched=body(await h.session.tool('ordinary','ask_memory',{query:hintInput.query}));
  assert.equal(untouched.match,'partial_terms');
  assert.equal(untouched.limitation,undefined);
  h.session.capture('literal',{...read,version:'v4',result:'orchid meadow'});
  const literal=await ask('literal-query');
  assert.equal(literal.match,undefined);
  assert.equal(literal.status,'found');
  assert.ok(literal.slices.some((c:TraceCitation)=>c.quote==='orchid meadow'));
  assert.equal(calls.length,5);
  for(const change of [{semantic:false},{memoryAgent:false}]){
    h.restart(change);
    await assert.rejects(ask('invalid-'+Object.keys(change)[0]),/Semantic lookup unavailable/);
  }
});

test('T39 T46 T48 semanticHints binds clipped receipts, new hits and escaped byte limits',async t=>{
  let room=Infinity;
  const h=fixture(t,{...hintOptions,queryRoom:()=>room});
  const ask=(id:string,extra:object={})=>h.session.tool(id,'ask_memory',{...hintInput,...extra});
  const wire=(s:string)=>Buffer.byteLength(JSON.stringify(s))-2;
  h.session.capture('west',{...read,version:'west',result:'header\norchid '+String.raw`"\\`.repeat(30)});
  h.session.capture('east',{...read,version:'east',result:'header\nmeadow plain'});
  const plain=await h.session.tool('baseline','ask_memory',{query:hintInput.query});
  room=wire(plain.text);
  const tight=await ask('tight');
  assert.deepEqual(tight,plain);
  room--;
  const clipped=await ask('clipped');
  assert.ok(wire(clipped.text)<=room);
  assert.equal(body(clipped).slices.length,1);
  assert.equal(body(clipped).attempts.length,1);
  assert.deepEqual(clipped.versions,['west']);
  await h.session.delivered('clipped','delivered');
  room=160;
  const tiny=await ask('tiny');
  assert.equal(body(tiny).status,'omitted');
  assert.ok(wire(tiny.text)<=room);
  assert.deepEqual(tiny.versions,[]);
  await h.session.delivered('tiny','delivered');
  room=1;
  await assert.rejects(ask('no-room'),/No memory reply space/);
  room=Infinity;
  const limited=await ask('limited',{limit:1});
  assert.equal(body(limited).slices.length,1);
  assert.deepEqual(limited.versions,['west']);
  await h.session.delivered('limited','delivered');
  const absent=await ask('absent',{query:'wind stone'});
  assert.equal(body(absent).status,'no_visible_match');
  await h.session.delivered('absent','delivered');
  h.restart();
  h.session.capture('many',{...read,version:'many',result:'header\n'+('meadow '+'\\'.repeat(900)+'\n').repeat(70)});
  const large=await ask('large');
  assert.ok(Buffer.byteLength(large.text)<=MAX_FIELD_BYTES && body(large).omitted>0);
  h.session.capture('new',{...read,version:'new',result:'orchid meadow\nwind stone'});
  assert.deepEqual(await ask('clipped'),clipped);
  assert.deepEqual(await ask('limited',{limit:1}),limited);
  assert.deepEqual(await ask('tiny'),tiny);
  const prior=await ask('absent',{query:'wind stone'});
  assert.deepEqual(prior.versions,[]);
  assert.deepEqual(body(prior).slices,[]);
  assert.equal(body(await ask('fresh')).match,undefined);
  assert.deepEqual(h.calls,[]);
  assert.deepEqual(h.l.store.reviews(TRIAL),[]);
});

test('T05 T34 T49 semanticHints respects raw revocation, expiry and non-submitted material',async t=>{
  const h=fixture(t,hintOptions);
  const {session,l}=h;
  session.capture('first',{...read,result:'heading\norchid'});
  session.capture('second',{...read,version:'v3',result:'heading\nmeadow'});
  session.inline('draft',[{field:'not-shown',text:'orchid meadow private',version:'v4'}],'unsent');
  const readerId='guest',grantId=l.store.grantAccess(TRIAL,{readerId});
  const peer=new SolverMemory(l.store,{...session.options,branchId:'guest',workerId:'guest',runId:'guest-run',readerId,grantId});
  try {
    const hit=await peer.tool('hints','ask_memory',hintInput);
    assert.deepEqual(body(hit).slices.map((c:TraceCitation)=>c.quote),['orchid','meadow']);
    assert.doesNotMatch(hit.text,/private|not-shown/);
    await peer.delivered('hints','delivered');
    assert.ok(peer.validOutput('hints'));
    l.store.revokeAccess(TRIAL,grantId);
    assert.equal(peer.validHistory(['hints'],[]),false);
    assert.ok(peer.isolated());
    await assert.rejects(peer.tool('hints','ask_memory',hintInput),/Inactive memory binding/);
    assert.equal(body(await session.tool('owner','ask_memory',hintInput)).match,'partial_terms');
    h.at(5001);
    assert.equal(body(await session.tool('expired','ask_memory',hintInput)).status,'no_visible_match');
    assert.deepEqual(h.calls,[]);
  } finally {peer.close();}
});

test('T05 T46 T49 semanticHints replays only the original shared ranges after a source disappears',async t=>{
  const h=fixture(t,hintOptions);
  const {session,l}=h;
  const a=session.capture('left',{...read,result:'left-private orchid right-private\nnew orchid'});
  const b=session.capture('right',{...read,version:'v3',result:'other-private meadow private'});
  const share=(id:string,quote:string)=>{
    const c=l.cite(session.reader,id,'result',quote);
    return l.store.share(TRIAL,l.store.observe(TRIAL,c).id,'author');
  };
  const peer=new SolverMemory(l.store,{...session.options,branchId:'next',runId:'next-run',parent:'b1'});
  const ask=(action:string)=>peer.tool(action,'ask_memory',hintInput);
  try {
    assert.equal(body(await ask('hidden')).status,'no_visible_match');
    const left=share(a.traceId,'orchid'),right=share(b.traceId,'meadow');
    const hit=await ask('both');
    assert.equal(body(hit).match,'partial_terms');
    assert.deepEqual(body(hit).slices.map((s:TraceCitation)=>s.quote),['orchid','meadow']);
    assert.doesNotMatch(hit.text,/private/);
    await peer.delivered('both','delivered');
    assert.ok(peer.validOutput('both'));
    share(a.traceId,'new orchid');
    assert.deepEqual(await ask('both'),hit);
    l.store.contest(TRIAL,right.id,{by:'author',reason:'retired'});
    assert.equal(peer.validOutput('both'),false);
    const narrower=await ask('both');
    assert.deepEqual(body(narrower).slices.map((s:TraceCitation)=>s.quote),['orchid']);
    assert.deepEqual(narrower.versions,[read.version]);
    l.store.contest(TRIAL,left.id,{by:'author',reason:'retired'});
    const gone=await ask('both');
    assert.deepEqual(gone.versions,[]);
    assert.deepEqual(body(gone).slices,[]);
    assert.equal(body(gone).status,'no_visible_match');
    assert.deepEqual(h.calls,[]);
  } finally {peer.close();}
});

test('T45 T48 T50 semanticHints cannot turn a denied or unfit semantic answer into an automatic retry',async t=>{
  let calls=0,room=Infinity;
  const h=fixture(t,{...hintOptions,queryRoom:()=>room,call:async()=>{
    calls++;
    throw new Error('Synthetic budget exhausted');
  }});
  const a=h.session.capture('a',{...read,result:'header\norchid in a garden'});
  h.session.capture('b',{...read,version:'later',result:'header\nmeadow under snow'});
  const ask=async(id:string,input:object)=>body(await h.session.tool(id,'ask_memory',input));
  const local=await ask('broad',hintInput);
  assert.equal(local.limitation,'specify_source');
  assert.equal(calls,0);
  const named={...hintInput,id:a.traceId};
  room=160;
  const tight=await ask('small',named);
  assert.equal(tight.match,undefined);
  assert.ok(!tight.answers?.length);
  assert.equal(calls,0);
  room=Infinity;
  const failed=await ask('named',named);
  assert.equal(failed.limitation,'unavailable');
  assert.equal(failed.match,undefined);
  await h.session.delivered('named','delivered');
  assert.equal((await ask('named',named)).match,undefined);
  assert.equal(calls,1);
});
