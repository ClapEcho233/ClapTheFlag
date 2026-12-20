import assert from 'node:assert/strict';
import { setImmediate as tick } from 'node:timers/promises';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { fauxAssistantMessage } from '@earendil-works/pi-ai';
import { Calls, type Invoice } from '../src/runtime/calls.js';
import { Ledger } from '../src/runtime/ledger.js';
import { closeWorker } from '../src/batch/runtime.js';
import { check, lab, packet, scope, usage } from './runtime-lab.js';

for (const mode of ['open', 'closed'] as const) {
  test('P2 T08 T50 late invoice after controller cancellation / ' + mode, async t => {
    const { db, binding, book, plan, reader, clock } = lab(t);
    const active = mode === 'open' ? book : new Ledger(db, () => clock.now);
    const entered = Promise.withResolvers<void>();
    const late = Promise.withResolvers<Invoice>();
    const calls = new Calls(active, binding, async () => { entered.resolve(); return late.promise; });
    const attempt = calls.call(packet('semantic')).catch(error => error);
    await entered.promise;
    await calls.stop('cancelled');
    assert.match(String(await attempt), /aborted/);
    assert.equal(reader.attempts(plan.job)[0]!.stage, 'pending_reconciliation');
    if (mode === 'closed') active.close();
    late.resolve({ reply: fauxAssistantMessage('discard'), usage: usage(17) });
    await tick();
    const [row] = reader.attempts(plan.job);
    assert.ok(row && !row.delivered);
    assert.equal(row.stage, 'settled');
    assert.equal(row.actual?.micros, 17);
    book.settle(plan.job, row.id, usage(17));
    assert.equal(reader.events(plan.job).filter(e => e.name === 'settled').length, 1);
    assert.equal(reader.state(plan.job).phase, 'cancelled');
  });
}

test('P1 T31 fresh family tainted between send permit and submission never reaches supplier', async t => {
  const plan = scope();
  plan.family = { id: 'fixture', freshOnly: true, plan: 'batch-plan' };
  const { db, book, reader, binding } = lab(t, plan);
  const controller = new DatabaseSync(db);
  t.after(() => controller.close());
  controller.exec('CREATE TABLE batch_taint(plan TEXT, family TEXT)');
  let receipts = 0;
  const calls = new Calls(book, binding, () => {
    ++receipts;
    return { reply: fauxAssistantMessage('stop'), usage: usage(1) };
  }, Date.now, phase => {
    if (phase === 'permitted') controller.exec("INSERT INTO batch_taint VALUES('batch-plan','fixture')");
  });
  await assert.rejects(calls.call(packet('main')), /exposed/);
  assert.equal(receipts, 0);
  assert.equal(controller.prepare('SELECT state FROM rt_family').get()!.state, 'unsent');
  assert.equal(reader.attempts(plan.job)[0]!.stage, 'released');
  assert.equal(reader.balance(plan.job).micros.available, 3500000);
});

test('T34 forced isolation may not consume a room when even the minimum output reserve is unavailable', t => {
  const plan = scope();
  plan.limits.job.micros = 1;
  const { book, binding } = lab(t, plan);
  const result = book.cleanRoom(binding, 'replace', 'forced', { ...check, unsafe: true, handoff: 'empty', workspace: 'next' });
  assert.equal(result.accepted, false);
  assert.equal(book.state(plan.job).rooms, 0);
  assert.equal(book.state(plan.job).phase, 'closed');
});

for(const cause of ['permission_error','budget_exhausted','window_exhausted','safety_stop'] as const)
  test('T34 a late clean-room refusal preserves its cause / '+cause,t=>{
    const plan=scope();
    if(cause==='budget_exhausted')plan.limits.job.micros=1;
    const {book,binding}=lab(t,plan);
    if(cause==='permission_error')book.revoke(plan.job,'main');
    const result=book.cleanRoom(binding,'switch','solver',{...check,workspace:'replacement',handoff:'ready',unsafe:false,
      isolated:cause!=='safety_stop',input:cause==='window_exhausted'?plan.limits.contextWindow:0});
    assert.equal(result.accepted,false);
    assert.equal('cause' in result ? result.cause:null,cause);
    assert.equal(book.state(plan.job).rooms,0);
  });

test('T07 a shared global account cannot silently loosen or add a pacing limit',t=>{
  const plan=scope();
  plan.limits.minIntervalMs=60;
  const {book}=lab(t,plan);
  const peer={...plan,job:'peer',trial:'peer',limits:{...plan.limits,minIntervalMs:1}};
  assert.throws(()=>book.open(peer,'other'),/Account limit drift/);
  const unpaced:ReturnType<typeof scope>=structuredClone(peer);
  delete unpaced.limits.minIntervalMs;
  assert.throws(()=>book.open(unpaced,'other'),/Account limit drift/);
  unpaced.global='separate';
  assert.equal(book.open(unpaced,'other').job,'peer');
  assert.throws(()=>book.open({...peer,job:'third',trial:'third',global:'separate'},'third'),/Account limit drift/);
});

test('T07 paced admission covers a second Job and auxiliary calls without charging a wait', t=>{
  const plan=scope();
  plan.limits.minIntervalMs=60;
  const {book,clock,binding}=lab(t,plan);
  const peer=book.open({...plan,job:'peer',trial:'peer'},'peer-generation');
  const request=(purpose:'main'|'review')=>({purpose,action:purpose,manifest:packet(purpose).manifest,input:5,output:10,payload:'p'});
  const first=book.reserve(binding,request('main'));
  assert.ok(first.ok);
  assert.equal(book.markSent(binding,first.request.id,'p').ok,true);
  clock.now+=30;
  assert.equal(book.submitted(plan.job,first.request.id,binding,true).ok,true);
  book.submitted(plan.job,first.request.id);
  book.settle(plan.job,first.request.id,usage(4));
  const next=request('review');
  clock.now+=10;
  const waiting=book.reserve(peer,next);
  assert.ok(!waiting.ok && waiting.reason==='waiting' && waiting.waitMs===50);
  assert.equal(book.balance('peer').micros.available,3500000);
  assert.equal(book.state('peer').rounds,0);
  clock.now+=49;
  assert.equal(book.reserve(peer,next).ok,false);
  clock.now++;
  const sent=book.reserve(peer,next);
  assert.ok(sent.ok);
  assert.equal(sent.request.id,waiting.id);
  assert.equal(sent.request.index,0);
  assert.equal(book.attempts('peer').length,1);
});

for (const mode of ['fixed','immutable','pending','pacing','stale'] as const)
test('T07 only a waiting flexible request can shrink before reservation / '+mode,t=>{
  const plan=scope();
  plan.limits.job.micros=50;
  plan.limits.minIntervalMs=60;
  plan.flexibleOutput=mode!=='fixed';
  const {book,binding,clock}=lab(t,plan);
  const req={action:'solve',purpose:'main' as const,manifest:packet('main').manifest,input:35,output:15,payload:'full'};
  const first=book.reserve(binding,{...req,purpose:'review',action:'review',input:10,output:1});
  assert.ok(first.ok);
  assert.ok(book.markSent(binding,first.request.id,'full').ok);
  assert.ok(book.submitted(plan.job,first.request.id,binding).ok);
  const waiting=book.reserve(binding,req);
  assert.ok(!waiting.ok && waiting.reason==='contended' && waiting.id);
  const original=book.attempts(plan.job)[1]!;
  clock.now+=10;
  book.settle(plan.job,first.request.id,mode==='pending'?null:usage(5),undefined,first.request.at);
  const adjustment={id:waiting.id,requote:(remaining:number)=>{
    assert.ok(mode==='pacing'||mode==='stale');
    assert.equal(remaining,45);
    return {output:10,payload:mode==='stale'?'full':'smaller'};
  }};
  const next=book.reserve(binding,req,mode==='immutable'?undefined:adjustment);
  assert.ok(!next.ok);
  assert.equal(book.state(plan.job).rounds,0);
  if(mode!=='pacing'){
    assert.equal(next.reason,mode==='pending'?'pending_reconciliation':mode==='stale'?'conflict':'exhausted');
    assert.equal(book.attempts(plan.job)[1]!.stage,'released');
    return;
  }
  assert.equal(next.reason,'waiting');
  assert.equal(next.waitMs,50);
  assert.deepEqual(book.attempts(plan.job)[1],original);
  assert.equal(book.balance(plan.job).micros.available,45);
  clock.now+=50;
  const ready=book.reserve(binding,req,adjustment);
  assert.ok(ready.ok && ready.request.id===waiting.id && ready.request.payload==='smaller');
  assert.equal(book.balance(plan.job).micros.available,0);
  assert.equal(book.state(plan.job).rounds,1);
  assert.deepEqual(book.markSent(binding,ready.request.id,'full'),{ok:false,reason:'conflict'});
});

for (const paced of [true,false])
test('T07 transport pacing excludes pre-send delay and includes the next Job / '+paced,async t=>{
  const plan=scope();
  if (paced) plan.limits.minIntervalMs=6000;
  const {book,reader,clock,binding}=lab(t,plan);
  const peer=book.open({...plan,job:'other',trial:'other'},'other-generation');
  const starts:number[]=[];
  const calls=new Calls(book,binding,async ()=>{
    starts.push(clock.now);
    await tick();
    clock.now+=50; // Waiting for a reply must not move the send boundary.
    return {reply:fauxAssistantMessage('ok'),usage:usage(3)};
  },()=>clock.now);
  const initial=packet('main');
  // A slow journal commit or archive can occur after the pre-send gate.
  initial.onSubmission=()=>{clock.now+=400;};
  await calls.call(initial);
  assert.deepEqual(starts,[500]);
  const request={purpose:'review' as const,action:'review',manifest:packet('review').manifest,input:5,output:10,payload:'p'};
  clock.now=6400;
  const other=book.reserve(peer,request);
  if (!paced) {
    assert.ok(other.ok);
    assert.equal(reader.attempts(plan.job)[0]?.transportAt,undefined);
    return;
  }
  assert.ok(!other.ok && other.reason==='waiting');
  assert.equal(other.waitMs,100);
  assert.equal(reader.state('other').rounds,0);
  clock.now+=99;
  assert.ok(!book.reserve(peer,request).ok);
  clock.now++;
  const permit=book.reserve(peer,request);
  assert.ok(permit.ok);
  assert.equal(permit.request.id,other.id);
  assert.equal(clock.now-starts[0]!,6000);
});

test('T07 controller stop during the local receipt prevents a late supplier invocation',async t=>{
  const plan=scope();
  plan.limits.minIntervalMs=6000;
  const {book,binding,clock}=lab(t,plan);
  let calls=0;
  const runtime=new Calls(book,binding,()=>{
    ++calls;
    return {reply:fauxAssistantMessage('unused'),usage:usage(3)};
  },()=>clock.now);
  const first=packet('main');
  first.onSubmission=()=>{
    clock.now=150;
    book.stop(plan.job,'pausing');
    clock.now=500;
  };
  await assert.rejects(runtime.call(first),/aborted|inactive/);
  assert.equal(calls,0);
  assert.equal(book.attempts(plan.job)[0]?.stage,'pending_reconciliation');
});

test('T07 late transport observation can only extend the bound set by an interruption',async t=>{
  const plan=scope();
  plan.limits.minIntervalMs=6000;
  const {book,binding,clock}=lab(t,plan);
  const runtime=new Calls(book,binding,()=>{
    clock.now=150;
    book.stop(plan.job,'pausing');
    clock.now=500;
    return {reply:fauxAssistantMessage('ignored'),usage:usage(3)};
  },()=>clock.now);
  await assert.rejects(runtime.call(packet('main')),/aborted|inactive/);
  assert.equal(book.attempts(plan.job)[0]?.dispatchBoundAt,500);
  assert.equal(book.attempts(plan.job)[0]?.stage,'settled');
});

for(const stop of ['cancel','judging','restart'] as const)
test('T07 interrupted dispatch waits from the recovery bound without another send / '+stop,t=>{
  const plan=scope();
  plan.limits.minIntervalMs=60;
  const {book,db,clock,binding}=lab(t,plan);
  const peer=book.open({...plan,job:'other',trial:'other'},'workspace');
  const req={purpose:'main' as const,action:'a',manifest:packet('main').manifest,input:5,output:10,payload:'p'};
  const first=book.reserve(binding,req);
  assert.ok(first.ok);
  assert.ok(book.markSent(binding,first.request.id,'p').ok);
  assert.ok(book.submitted(plan.job,first.request.id,binding,true).ok);
  clock.now+=100;
  if(stop==='judging'){
    using evaluation=new DatabaseSync(db);
    evaluation.exec('BEGIN IMMEDIATE');
    closeWorker(evaluation,plan.job,'closed',clock.now);
    evaluation.exec('COMMIT');
  } else if(stop==='restart') book.stop(plan.job,'pausing');
  else book.cancel(plan.job,first.request.id);
  const next=book.reserve(peer,req);
  assert.ok(!next.ok && next.reason==='waiting' && next.waitMs===60);
  assert.equal(book.attempts(plan.job)[0]?.stage,'pending_reconciliation');
  assert.equal(book.attempts('other').length,1);
  assert.equal(book.state('other').rounds,0);
  clock.now+=20;
  book.settle(plan.job,first.request.id,usage(4));
  assert.equal(book.attempts(plan.job)[0]?.dispatchBoundAt,200);
  clock.now+=40;
  assert.ok(book.reserve(peer,req).ok);
});

for (const how of ['release','abort','revoke','deadline'] as const)
test('T07 paced request keeps one ID and no reservation during '+how,async t=>{
  const plan=scope();
  plan.limits.minIntervalMs=how==='release'?40:60_000;
  const {book,binding,clock,reader}=lab(t,plan);
  const sent:string[]=[];
  const calls=new Calls(book,binding,({request})=>{
    sent.push(request.action);
    return {reply:fauxAssistantMessage('ok'),usage:usage(3)};
  },()=>clock.now);
  await calls.call(packet('review'));
  const before=reader.balance(plan.job);
  const ctrl=new AbortController();
  const promise=calls.call(packet('main'),ctrl.signal);
  const waiting=reader.attempts(plan.job).at(-1)!;
  assert.equal(waiting.stage,'accepted');
  assert.equal(reader.state(plan.job).rounds,0);
  assert.deepEqual(reader.balance(plan.job),before);
  assert.deepEqual(sent,['review']);
  if (how==='release') {
    clock.now+=40;
    await promise;
    assert.deepEqual(sent,['review','main']);
    assert.equal(reader.state(plan.job).rounds,1);
    assert.equal(reader.attempts(plan.job).at(-1)?.transportAt,140);
  } else {
    if(how==='abort')ctrl.abort();
    if(how==='revoke')book.revoke(plan.job,'main');
    if(how==='deadline')clock.now=plan.solveAt;
    await assert.rejects(promise,how==='revoke'?/authorization/:how==='abort'?/aborted/:/deadline/);
    assert.deepEqual(sent,['review']);
    assert.equal(reader.state(plan.job).rounds,0);
    assert.deepEqual(reader.balance(plan.job),before);
    assert.equal(reader.attempts(plan.job).at(-1)?.stage,'released');
  }
  assert.equal(reader.attempts(plan.job).length,2);
  assert.equal(reader.attempts(plan.job).at(-1)?.id,waiting.id);
});

for (const mode of ['failure', 'revoked', 'success'] as const) {
  test('P2 T07 faux submission archive preserves admission and billing / ' + mode, async t => {
    const { db, book, binding, reader, clock, plan } = lab(t);
    const controller = new Ledger(db, () => clock.now);
    t.after(() => controller.close());
    const before = reader.balance(plan.job).micros.available!;
    let receipts = 0, invocations = 0;
    const calls = new Calls(book, binding, () => {
      ++invocations;
      return { reply: fauxAssistantMessage('ok'), usage: usage(3) };
    }, () => clock.now);
    const request = packet('main');
    request.delivery = { brief: 'synthetic-brief' };
    request.onSubmission = () => {
      ++receipts;
      if (mode === 'revoked') controller.revoke(plan.job, 'main');
      if (mode !== 'success') throw new Error('Local archive unavailable');
    };
    if (mode === 'success') await calls.call(request);
    else await assert.rejects(calls.call(request), { reason: mode === 'revoked' ? 'authorization' : 'archive' });

    const [row] = reader.attempts(plan.job);
    assert.ok(row?.submitted);
    assert.equal(receipts, 1);
    assert.equal(invocations, Number(mode === 'success'));
    assert.equal(!!row.archived, mode === 'success');
    assert.equal(!!row.delivered, mode === 'success');
    assert.equal(row.stage, mode === 'success' ? 'settled' : 'pending_reconciliation');
    assert.equal(row.actual?.micros, mode === 'success' ? 3 : undefined);
    assert.equal(reader.balance(plan.job).micros.available, before - (mode === 'success' ? 3 : row.upper.micros));
  });
}
