import assert from 'node:assert/strict';
import { test, type TestContext } from 'node:test';
import { fauxAssistantMessage } from '@earendil-works/pi-ai';
import { Batch, Controls, commander, dashboard, type Operator, type Command, type Approval, type LiveState }
  from '../src/batch/index.js';
import { questionVersion } from '../src/runtime/auxiliary.js';
import { digest } from '../src/runtime/policy.js';
import { Calls } from '../src/runtime/calls.js';
import { lab, scope, usage } from './runtime-lab.js';

function control(t: TestContext, mode?: 'approval' | 'autonomous') {
  const q = '当前进度怎样？';
  const plan = scope('one');
  plan.grants.find(g => g.purpose === 'question')!.versions = [questionVersion('user', 'ask', q)];
  const f = lab(t, plan);
  const approve = Symbol(), operator = Symbol(), bot = Symbol(), reader = Symbol();
  const targets = ['one', 'two', 'three'];
  const actors = new Map<symbol, Operator>([
    [approve, { id: 'admin', role: 'approver', targets }], [operator, { id: 'user', role: 'operator', targets }],
    [bot, { id: 'bot', role: 'commander', targets }], [reader, { id: 'guest', role: 'reader', targets: ['one'] }],
  ]);
  const state: LiveState = {
    phase: 'running', blind: false, version: 'v1', availableMicros: 2000,
    allowed: ['start', 'cancel', 'pause', 'resume', 'question', 'intervene', 'review']
  };
  const dispatched: Command[] = [];
  const interventions: string[] = [];
  const contexts: unknown[] = [];
  const calls = new Calls(f.book, f.binding, ({ context, request }) => {
    contexts.push(context);
    assert.equal(request.purpose, 'question');
    return { reply: fauxAssistantMessage(JSON.stringify('Working')), usage: usage(9) };
  }, () => f.clock.now);
  const setup = {
    now: () => f.clock.now, actors, ...(mode ? { commander: mode } : {}),
    dispatcher: {
      inspect: () => state, calls: () => calls,
      perform: async (command: Command) => { dispatched.push(command); },
      recordIntervention: (command: Command) => { interventions.push(command.id); },
    },
  };
  const commands = new Controls(f.db, setup);
  const peer = new Controls(f.db, setup);
  t.after(() => { commands.close(); peer.close(); });
  const action: Command = { id: 'command-id', operation: 'start', target: 'one', version: 'v1', parameter: '', maxMicros: 100 };
  function once(c: Command, requester = 'user'): Approval {
    return {
      id: 'approval-' + c.id, commandId: c.id, requester, operation: c.operation, version: c.version,
      target: c.target, expires: 1000, maxMicros: c.maxMicros, parameterHash: digest(c.parameter)
    };
  }
  return { ...f, approve, operator, bot, reader, state, dispatched, contexts, commands, peer, interventions, action, once, q };
}

test('T14 T32 replay at a second connection neither spends another approval nor repeats an action', async t => {
  const f = control(t);
  const { commands, operator, approve, action } = f;
  assert.equal((await commands.execute(operator, action)).decision, 'approval_required');
  assert.equal(commands.approve(approve, f.once(action)), true);
  assert.equal(commands.approve(approve, f.once(action)), false);
  const [original, duplicate] = await Promise.all([commands.execute(operator, action), f.peer.execute(operator, action)]);
  assert.equal(original.decision, 'done');
  assert.equal(duplicate.replayed, true);
  assert.equal(f.dispatched.length, 1);
  assert.equal((await commands.execute(operator, { ...action, id: 'another' })).decision, 'approval_required');
  await assert.rejects(f.peer.execute(operator, { ...action, parameter: 'different' }), /conflict/i);
  assert.throws(() => commands.approve(operator, f.once(action)));
  await assert.rejects(commands.execute(f.reader, action));
  assert.throws(() => commands.status(f.reader, 'three'));
  assert.equal(f.dispatched.length, 1);
});

test('T32 scoped approval binds exact targets, count, expiry, parameters and budget; revoke survives restart', async t => {
  const f = control(t, 'autonomous');
  const g: Approval = {
    id: 'scope', requester: 'bot', mode: 'scope', operation: 'start', targets: ['one', 'two'], count: 2,
    version: 'v1', parameterHash: digest(''), maxMicros: 200, expires: 500
  };
  f.commands.approve(f.approve, g);
  const run = (target: string, id: string, amount = 100) => f.peer.execute(f.bot, { ...f.action, target, id, maxMicros: amount });
  assert.equal((await run('one', 'first')).decision, 'done');
  assert.equal((await run('one', 'rerun')).decision, 'denied');
  assert.equal((await run('three', 'outside')).decision, 'denied');
  assert.equal((await run('two', 'too_costly', 101)).decision, 'denied');
  assert.equal((await run('two', 'second')).decision, 'done');
  f.commands.approve(f.approve, { ...g, id: 'expired' });
  f.clock.now = 500;
  assert.equal((await run('two', 'expired')).decision, 'denied');
  f.commands.approve(f.approve, { ...g, id: 'revoked', expires: 1000 });
  f.commands.revoke(f.approve, 'revoked');
  assert.equal((await run('two', 'revoked')).decision, 'denied');
  assert.equal(f.dispatched.length, 2);
});

test('T43 no implicit model activity, explicit minimal question uses the same ledger, no solver feedback', async t => {
  const f = control(t, 'approval');
  assert.equal(f.commands.status(f.reader, 'one').phase, 'running');
  const c: Command = { ...f.action, id: 'ask', operation: 'question', parameter: f.q, maxMicros: 1800 };
  assert.equal((await f.commands.execute(f.operator, c)).decision, 'approval_required');
  assert.equal(f.contexts.length, 0);
  f.commands.approve(f.approve, f.once(c));
  const answer = await f.commands.execute(f.operator, c);
  assert.deepEqual(answer, { decision: 'done', replayed: false, answer: 'Working' });
  assert.equal(f.contexts.length, 1);
  assert.equal(f.dispatched.length, 0);
  assert.equal(f.interventions.length, 0);
  assert.equal(f.book.state('one').rounds, 0);
  assert.equal(f.book.attempts('one')[0]?.actual?.micros, 9);
  assert.ok(!JSON.stringify(f.contexts).includes('operator:'));
  assert.ok(!JSON.stringify(f.commands.history(f.operator, 'one')).includes(f.q));
  assert.deepEqual(await f.peer.execute(f.operator, c), { decision: 'done', replayed: true });
  assert.equal(f.contexts.length, 1);
  const intervention: Command = { ...f.action, id: 'hint', operation: 'intervene', parameter: 'Working' };
  assert.equal((await f.commands.execute(f.operator, intervention)).decision, 'approval_required');
  f.commands.approve(f.approve, f.once(intervention));
  assert.equal((await f.commands.execute(f.operator, intervention)).decision, 'done');
  assert.deepEqual(f.interventions, ['hint']);
  f.state.blind = true;
  for (const request of [c, intervention]) {
    const next = { ...request, id: 'blind-' + request.id };
    f.commands.approve(f.approve, f.once(next));
    assert.equal((await f.commands.execute(f.operator, next)).decision, 'denied');
  }
  assert.throws(() => f.commands.history(f.reader, 'one'));
  assert.equal(f.contexts.length, 1);
  assert.equal(f.dispatched.length, 1);
  const stop = { ...f.action, id: 'cancel', operation: 'cancel' as const, maxMicros: 0 };
  assert.equal((await f.commands.execute(f.operator, stop)).decision, 'done');
});

test('T12 T32 Commander opt-in is explicit, constrained and inert on arbitrary language', async t => {
  const off = control(t);
  assert.throws(() => commander(off.commands, off.bot, '状态', off.action));
  assert.throws(() => commander(off.commands, off.operator, '状态', off.action));
  assert.throws(() => commander(off.commands, off.bot, '请启动当前任务。', off.action), /denied/i);
  assert.deepEqual([off.contexts.length, off.dispatched.length, off.book.attempts('one').length], [0, 0, 0]);
  const on = control(t, 'approval');
  assert.throws(() => commander(on.commands, on.operator, '启动', on.action));
  assert.deepEqual(commander(on.commands, on.bot, '状态', on.action), { phase: 'running', blind: false });
  assert.throws(() => commander(on.commands, on.bot, '提高额度', on.action));
  const pending = await commander(on.commands, on.bot, '启动', on.action);
  assert.ok('decision' in pending && pending.decision === 'approval_required');
  on.commands.approve(on.approve, on.once(on.action, 'bot'));
  const started = await commander(on.commands, on.bot, '启动', on.action);
  assert.ok('decision' in started && started.decision === 'done');
  assert.equal(on.dispatched.length, 1);
  assert.equal(on.contexts.length, 0);
});

test('T12 T32 T43 Commander rejects compound, ambiguous and out-of-scope requests before dispatch', async t => {
  const f = control(t, 'autonomous');
  const issue = (text: string, context = f.action) => commander(f.commands, f.bot, text, context);
  for (const text of ['不要暂停', '请暂停当前任务？', '暂停后恢复', '取消或恢复', '暂停\n恢复', '暂停任务 two',
    '请查询其他任务的进度', '请批准当前任务', '请提高预算', '请审校并发给求解器', '请问模型进展如何？',
    '请恢复当前任务，增加一轮', '现在能否启动？', '请问取消当前任务', '一次审校', '停止', '']) {
    assert.throws(() => issue(text), /command/i);
  }
  assert.throws(() => issue('请查看当前任务状态', { ...f.action, target: 'outside' }), /denied/i);
  assert.throws(() => commander(f.commands, f.reader, '请查看状态', f.action), /denied/i);
  assert.deepEqual(issue('现在进度如何？'), { phase: 'running', blind: false });
  assert.deepEqual(issue('请问当前任务的进度如何？'), { phase: 'running', blind: false });
  assert.deepEqual(f.commands.history(f.operator, 'one'), []);
  assert.deepEqual(await issue('请启动当前任务。'), { decision: 'denied', replayed: false });
  assert.deepEqual(await issue('请取消当前任务。', { ...f.action, id: 'cancel', maxMicros: 0 }),
    { decision: 'denied', replayed: false });
  assert.deepEqual([f.contexts.length, f.dispatched.length, f.book.attempts('one').length], [0, 0, 0]);
});

test('T32 Commander binds Chinese aliases to one authorized operation, target, version and cost', async t => {
  const f = control(t, 'approval');
  const review: Command = { ...f.action, operation: 'review', id: 'check' };
  const issue = (text: string, context = review) => commander(f.commands, f.bot, text, context);
  f.commands.approve(f.approve, f.once(review, 'bot'));
  assert.deepEqual(await issue('请审校当前任务。', { ...review, id: 'stale', version: 'v0' }),
    { decision: 'denied', replayed: false });
  assert.deepEqual(await issue('请发起一次审校。', { ...review, id: 'other' }),
    { decision: 'approval_required', replayed: false });
  assert.deepEqual(await issue('请发起一次审校。'), { decision: 'done', replayed: false });
  assert.deepEqual(await issue('审校'), { decision: 'done', replayed: true });
  await assert.rejects(async () => issue('取消'), /conflict/i);
  await assert.rejects(async () => issue('审校', { ...review, maxMicros: 101 }), /conflict/i);
  assert.deepEqual(f.dispatched, [review]);
  assert.equal(f.contexts.length, 0);
});

test('T33 standalone dashboard escapes names and shows only progress before the one reveal', t => {
  const f = control(t);
  const batch = new Batch(f.db);
  t.after(() => batch.close());
  const id = batch.freeze({
    tasks: [{
      task: { id: 'demo', source: 'test', prompt: 'role', materials: [{ name: 'file', text: 'book' }] },
      family: 'x'
    }], variants: [{ version: '<script>spoof</script>', settings: {
      '<data>': '<img src="hidden">', unrelated: 'private-field'
    } }], variable: '<data>'
  });
  const hidden = dashboard(batch.report(id));
  assert.ok(!hidden.includes('spoof'));
  assert.ok(!hidden.includes('模拟成绩'));
  batch.cancel(id);
  batch.reveal(id);
  const visible = dashboard(batch.report(id));
  assert.ok(visible.includes('spoof'));
  assert.ok(!visible.includes('<script>'));
  assert.ok(!visible.includes('book'));
  assert.ok(visible.includes('模拟成绩'));
  assert.match(visible, /&#60;data&#62;/);
  assert.match(visible, /&#60;img src=&#34;hidden&#34;&#62;/);
  assert.match(visible, /<th scope="row">求解<\/th><td>0<\/td><td>—<\/td>/);
  assert.match(visible, /尚无请求记录/);
  assert.doesNotMatch(visible, /<img|<data>|private-field/);
  assert.doesNotMatch(hidden, /hidden|data|private-field|控制变量|预算|阶段用时|待核对/);
});

test('T32 T43 decline a known insufficient question cap before consuming the approval', async t => {
  const f = control(t);
  const command: Command = { ...f.action, id: 'ask', operation: 'question', parameter: f.q, maxMicros: 1 };
  f.commands.approve(f.approve, f.once(command));
  assert.equal((await f.commands.execute(f.operator, command)).decision, 'denied');
  assert.equal(f.dispatched.length, 0);
  assert.equal(f.contexts.length, 0);
  assert.equal(f.book.attempts('one').length, 0);
  assert.ok(!f.commands.history(f.operator, 'one').some(e => e.name === 'accepted'));
});
