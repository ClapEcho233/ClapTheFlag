import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fauxAssistantMessage, fauxToolCall } from '@earendil-works/pi-ai';
import { EvidenceStore } from '../src/evidence/store.js';
import { SolverMemory } from '../src/evidence/session.js';
import { executeTeam } from '../src/team/runtime.js';
import { prepareWorkspace, inspectWorkspace } from '../src/runtime/workspace.js';
import { resolveOptions } from '../src/preview.js';
import { isolatedRequest } from '../src/runtime/auxiliary.js';
import { localFlash } from '../src/provider/plan.js';
import { features, price } from '../src/offline/contract.js';
import { teamPolicy, bindTeam, type Agent } from '../src/team/plan.js';
import { categories, digest, roleFor, type Purpose } from '../src/runtime/policy.js';
import { Ledger, type Attempt, type Scope } from '../src/runtime/ledger.js';
import { Calls, model, snapshot, type DiagnosticAdapter } from '../src/runtime/calls.js';
import { check, lab, usage } from './runtime-lab.js';

// No network transport. This synthetic task exercises the real route gates.
const task={source:'Contest-CTF',id:'fixture',prompt:'When does the workshop close?',materials:[]};
const recipient=localFlash.baseUrl+'/chat/completions#'+localFlash.id;
const clockStep=6000;
const opts={management:true,planning:false,independent:false,pages:true,solvers:1,requests:1,
  storageBytes:200000,reviewSec:1,reviewMicros:1,handoffSec:5};
const config=resolveOptions({cleanRoomRetries:0,semantic:true,organize:true,allowCompaction:true});
const capacity={contextWindow:4000,maxOutputTokens:128};
const cap=50000;
function scope(teamEnabled:boolean,cfg=config,budget=cap):Scope {
  const team=teamEnabled?bindTeam(teamPolicy(opts,cfg,recipient,true),cfg,task,price,
    capacity,50,80,{currency:'TOK',capMicros:budget}):undefined;
  const purposes:Purpose[]=['main','review'];
  if(cfg.allowCompaction)purposes.push('compression');
  if(cfg.semantic)purposes.push('semantic');
  if(cfg.organize)purposes.push('organize');
  if(team)purposes.push('management');
  const quota={tokens:budget,micros:budget};
  return {job:'solver',batch:'trial',global:'plan',worker:'worker',trial:'trial',identity:'pinned',
    ...(team && {team}),contestMemory:true,taskHash:digest(task),recipient,estimateCurrency:'TOK',
    family:{plan:'plan',id:'fixture',freshOnly:true},features:features(cfg),flexibleOutput:true,
    solveAt:1_000_000,judgeAt:1_000_000,totalAt:null,price,limits:{...capacity,
      job:quota,batch:quota,global:quota,cleanRoomRetries:0,minIntervalMs:clockStep},
    grants:purposes.map(purpose=>({purpose,revision:'fixed',expires:1_000_000,recipient,
      role:roleFor[purpose],categories:[...categories],versions:['read','peer']}))};
}
function fakeAdapter(plan:Scope,sent:Attempt[],agent?:Agent):DiagnosticAdapter {
    return {recipient,solver:true,firstInput:80,maxRounds:undefined,contestMemory:true,
      ...(plan.team && {team:{hash:plan.team.hash,...(agent&&{agent})}}),
      model:{...model,provider:'raccoon',api:'openai-completions',...localFlash,maxTokens:128},
      memoryPurposes:(['organize','semantic'] as const).filter(k=>plan.features?.[k]),inputSize:()=>60,toolResult(){},brief(){},
      authorize:(ctx,_remaining,purpose)=>({input:purpose==='main'?80:160,output:128,payload:digest(ctx)}),
      async send(_ctx,r,_signal,dispatch,after){
        dispatch(); sent.push(r); after?.();
        return {confirmed:true,reply:fauxAssistantMessage('{"ok":true}'),usage:usage(5)};
      }};
}
function setup(t:TestContext,b=true,cfg=config,budget=cap){
  const x=lab(t,scope(b,cfg,budget));
  const {book,binding,clock,plan}=x;
  const sent:Attempt[]=[];
  const solver:Agent={role:'main',session:'solver',worker:binding.worker,branch:binding.branch};
  if(b)book.enterSession(binding,solver);
  const adapter=(a?:Agent)=>fakeAdapter(plan,sent,a);
  const calls=(a?:Agent)=>new Calls(book,binding,adapter(a),()=>clock.now);
  const ask=(purpose:'main'|'organize'|'semantic'|'review',action:string,a?:Agent,v='read')=>({
    ...snapshot('semantic',action,{question:'When?'},[{category:purpose==='main'?'prompt':'brief',versions:[v]}]),
    purpose,...(a&&{agent:a})});
  return {...x,sent,solver,calls,adapter,ask};
}

test('T49 T50 contest memory cannot open a fresh family before the Solver',async t=>{
  const h=setup(t,false);
  await assert.rejects(h.calls().call(h.ask('semantic','early')),/authorization/);
  assert.equal(h.sent.length,0);
});

test('T49 T50 opted-in contest Solver shares one account without a new start, round or review',async t=>{
  const h=setup(t);
  const c=h.calls(h.solver);
  await c.call(h.ask('main','init',h.solver));
  for(const p of ['organize','semantic'] as const){
    h.clock.now+=clockStep;
    await c.call(h.ask(p,p,h.solver));
    await assert.rejects(c.call(h.ask(p,p,h.solver)),/replay/);
  }
  const state=h.book.state(h.plan.job);
  assert.equal(state.rounds,1);
  assert.equal(state.collaboration!.leases[0]!.starts,1);
  assert.equal(state.collaboration!.peakInput,80);
  assert.equal(state.reviewReminded,false);
  assert.deepEqual(h.sent.map(r=>r.purpose),['main','organize','semantic']);
  assert.equal(h.book.balance(h.plan.job).micros.settled,cap-15);
});

test('T49 contest freezing is explicit and scoped to serial Flash with the right source',()=>{
  const off=resolveOptions({cleanRoomRetries:0});
  const base=teamPolicy(opts,off,recipient);
  assert.ok(!('contestMemory' in base));
  assert.equal(JSON.stringify(base.roles).includes('semantic'),false);
  assert.throws(()=>teamPolicy(opts,off,recipient,true));
  assert.throws(()=>teamPolicy(opts,config,recipient));
  assert.throws(()=>teamPolicy(opts,config,'faux/note@1',true));
  assert.throws(()=>teamPolicy({...opts,requests:2},config,recipient,true));
  assert.throws(()=>teamPolicy(opts,resolveOptions({cleanRoomRetries:0,organize:true}),recipient,true));
  const policy=teamPolicy(opts,config,recipient,true);
  assert.equal(policy.contestMemory,true);
  assert.deepEqual(policy.roles.slice(1),base.roles.slice(1));
  assert.notEqual(policy.roles[0]!.schema,base.roles[0]!.schema);
  assert.throws(()=>bindTeam(policy,config,{...task,source:'synthetic'},price,capacity,50,80,
    {currency:'TOK',capMicros:cap}));
});

test('T31 T49 development pair scope needs the declared arm, confirmed origin and serial model',()=>{
  for(const team of [false,true]){
    const valid=():Scope=>{
      const s=scope(team);
      s.family={plan:s.global,id:'fixture',freshOnly:false,developmentOf:'a'.repeat(64),
        devSlot:{order:'BA',ordinal:team?0:1}};
      return s;
    };
    const invalid:Array<(s:Scope)=>void>=[
      s=>{s.family!.devSlot!.ordinal=team?1:0;},s=>{s.family!.devSlot!.ordinal=2;},
      s=>{s.family!.devSlot!.order='BB' as 'BA';},s=>{delete s.family!.developmentOf;},
      s=>{s.limits.minIntervalMs=5999;},s=>{s.family!.freshOnly=true;},
      s=>{delete s.taskHash;},s=>{s.recipient='elsewhere';}
    ];
    if(!team)invalid.push(s=>{delete s.family!.devSlot;});
    for(const modify of invalid) {
      const s=valid(); modify(s);
      const book=new Ledger(':memory:',()=>100);
      try{assert.throws(()=>book.open(s,'generation'),/scope/);}
      finally{book.close();}
    }
    const book=new Ledger(':memory:',()=>100);
    try{assert.ok(book.open(valid(),'generation'));}
    finally{book.close();}
  }
});

test('T49 ledger refuses missing markers, mismatched purposes, model, rate, account or family',()=>{
  const invalid:Array<(s:Scope)=>void>=[
    s=>{delete s.contestMemory;},s=>{delete s.family;},s=>{s.features!.organize=false;},
    s=>{s.features!.memoryAgent=false;},s=>{s.limits.minIntervalMs=5999;},
    s=>{s.recipient='another';},s=>{s.grants=s.grants.filter(g=>g.purpose!=='semantic');},
    s=>{s.family!.freshOnly=false;},s=>{s.family!.plan='another';},
    s=>{s.grants=s.grants.filter(g=>g.purpose!=='compression');},
    s=>{s.retry={faults:['busy'],max:1,waitMs:10};},
  ];
  for(const modify of invalid){
    const s=scope(true); modify(s);
    const book=new Ledger(':memory:',()=>100);
    try{assert.throws(()=>book.open(s,'generation'),/contest memory/);}
    finally{book.close();}
  }
  const alone=scope(false);
  delete alone.contestMemory;
  const unmarked=new Ledger(':memory:',()=>100);
  try{assert.throws(()=>unmarked.open(alone,'generation'),/contest memory/);}
  finally{unmarked.close();}
  const dev=scope(true);
  dev.family={plan:dev.global,freshOnly:false,id:'fixture',developmentOf:'a'.repeat(64)};
  const book=new Ledger(':memory:',()=>100);
  try{assert.ok(book.open(dev,'generation'));}
  finally{book.close();}
});

for(const team of [false,true])for(const purpose of ['organize','semantic'] as const)
test('T49 T50 only the enabled purpose runs via its own frozen adapter / '+(team?'B':'A')+' '+purpose,async t=>{
  const cfg=resolveOptions({cleanRoomRetries:0,[purpose]:true,allowCompaction:purpose==='organize'});
  const h=setup(t,team,cfg);
  const a=team?h.solver:undefined;
  const c=h.calls(a);
  await c.call(h.ask('main','start',a));
  h.clock.now+=clockStep;
  const isolated=()=>isolatedRequest(c,purpose,'one',{slices:[]},['read'],undefined,[],undefined,undefined,a);
  assert.deepEqual(await isolated(),{ok:true});
  await assert.rejects(isolated(),/replay/);
  const other=purpose==='organize'?'semantic':'organize';
  await assert.rejects(c.call(h.ask(other,'other',a)),/unverified_adapter/);
  assert.equal(h.sent.length,2);
  assert.equal(h.sent[1]!.agent?.session,a?.session);
  assert.equal(h.sent[1]!.purpose,purpose);
  assert.equal(h.sent[1]!.index,0);
  assert.equal(h.sent[1]!.protectInput,80);
  assert.equal(h.book.state(h.plan.job).rounds,1);
});

test('T49 T50 missing adapter confirmation or changed model rejects before any dispatch',async t=>{
  const h=setup(t,false);
  const noMarker=h.adapter();
  delete noMarker.contestMemory;
  const noPurposes=h.adapter();
  delete noPurposes.memoryPurposes;
  const wrongModel=h.adapter();
  wrongModel.model={...wrongModel.model,id:'unapproved'};
  for(const adapter of [noMarker,noPurposes,wrongModel]){
    const c=new Calls(h.book,h.binding,adapter,()=>h.clock.now);
    await assert.rejects(c.call(h.ask('main','start')),/unverified_adapter/);
  }
  assert.equal(h.sent.length,0);
});

test('T25 T49 only the current Solver can ask and a peer is not a source for the question',async t=>{
  const h=setup(t);
  const {solver,book,binding,clock}=h;
  const log=h.calls(solver);
  await log.call(h.ask('main','start',solver));
  clock.now+=clockStep;
  const manager:Agent={role:'management',session:'boss',branch:'boss',worker:'boss'};
  book.enterSession(binding,manager);
  await assert.rejects(h.calls(manager).call(h.ask('semantic','advisor',manager)),/authorization/);
  await assert.rejects(log.call(h.ask('semantic','no-lease')),/authorization/);
  book.leaveSession(binding,solver,'paused');
  const peer:Agent={role:'main',session:'other',worker:'other',branch:'other'};
  book.enterSession(binding,peer);
  await assert.rejects(log.call(h.ask('semantic','stale',solver)),/authorization/);
  const c=h.calls(peer);
  await assert.rejects(c.call(h.ask('semantic','borrow',solver)),/authorization/);
  await assert.rejects(c.call(h.ask('semantic','cold',peer)),/authorization/);
  await c.call(h.ask('main','next',peer,'peer'));
  book.leaveSession(binding,peer,'paused');
  book.enterSession(binding,solver);
  clock.now+=clockStep;
  await log.call(h.ask('semantic','answer',solver));
  const answer=h.sent.at(-1)!;
  assert.deepEqual([...new Set(answer.manifest.flatMap(m=>m.versions))],['read']);
  assert.equal(answer.agent?.session,solver.session);
  clock.now+=clockStep;
  await log.call(h.ask('review','still-independent'));
  assert.equal(h.sent.at(-1)!.agent,undefined);
  assert.equal(book.state(h.plan.job).rounds,2);
});

for(const team of [false,true])test('T07 T50 contest memory leaves a main request affordable / '+(team?'B':'A'),async t=>{
  // Balance after start: 325. A 288-token auxiliary alone would fit,
  // but could not leave even the 80-token input for another Solver turn.
  const h=setup(t,team,config,330);
  const a=team?h.solver:undefined;
  const c=h.calls(a);
  await c.call(h.ask('main','start',a));
  h.clock.now+=clockStep;
  await assert.rejects(c.call(h.ask('organize','too-expensive',a)),/exhausted/);
  await c.call(h.ask('main','second',a));
  assert.deepEqual(h.sent.map(r=>r.purpose),['main','main']);
  assert.equal(h.book.balance(h.plan.job).tokens.available,320);
});

test('T07 T50 the shared slot is paced and remains occupied throughout a slow memory call',async t=>{
  const {binding,book,solver,calls,ask,clock,plan}=setup(t);
  await calls(solver).call(ask('main','start',solver));
  const req={action:'search',purpose:'semantic' as const,input:20,output:10,payload:'search',
    agent:solver,manifest:[{category:'brief' as const,versions:['read']}]};
  clock.now+=clockStep-1;
  const waiting=book.reserve(binding,req);
  assert.ok(!waiting.ok && waiting.reason==='waiting' && waiting.waitMs===1);
  clock.now++;
  const grant=book.reserve(binding,req);
  assert.ok(grant.ok && grant.request.id===waiting.id);
  assert.ok(book.markSent(binding,grant.request.id,req.payload).ok);
  assert.ok(book.submitted(plan.job,grant.request.id,binding,true).ok);
  const dispatchBoundAt=clock.now;
  clock.now+=clockStep*2;
  const competing=book.reserve(binding,{...req,action:'organize',purpose:'organize'});
  assert.ok(!competing.ok && competing.reason==='contended');
  const next={...req,action:'second',purpose:'main' as const};
  const held=book.reserve(binding,next);
  assert.ok(!held.ok && held.reason==='contended');
  assert.equal(book.state(plan.job).rounds,1);
  book.submitted(plan.job,grant.request.id);
  book.settle(plan.job,grant.request.id,usage(2),undefined,dispatchBoundAt);
  const admitted=book.reserve(binding,next);
  assert.ok(admitted.ok && admitted.request.id===held.id);
  assert.equal(book.state(plan.job).rounds,2);
  book.cancel(plan.job,admitted.request.id,true);
});

test('T50 a revoke during the pacing wait releases the unsent request',async t=>{
  const h=setup(t);
  const c=h.calls(h.solver);
  await c.call(h.ask('main','start',h.solver));
  h.clock.now+=clockStep-1;
  const pending=c.call(h.ask('semantic','wait',h.solver));
  assert.equal(h.book.attempts(h.plan.job).at(-1)!.stage,'accepted');
  h.book.revoke(h.plan.job,'semantic');
  h.clock.now++;
  await assert.rejects(pending,/authorization/);
  assert.equal(h.sent.length,1);
  assert.equal(h.book.attempts(h.plan.job).at(-1)!.stage,'released');
});

for(const revoke of ['main','compression','organize','lease'] as const)
test('T25 T50 contest memory rechecks at the last transport boundary / '+revoke,async t=>{
  const h=setup(t);
  await h.calls(h.solver).call(h.ask('main','start',h.solver));
  h.clock.now+=clockStep;
  const adapter=h.adapter(h.solver);
  adapter.send=async (_ctx,_req,_signal,dispatch)=>{
    if(revoke==='lease')h.book.leaveSession(h.binding,h.solver,'paused');
    else h.book.revoke(h.plan.job,revoke,'read');
    dispatch();
    throw new Error('must not reach the transport');
  };
  const c=new Calls(h.book,h.binding,adapter,()=>h.clock.now);
  await assert.rejects(c.call(h.ask('organize','cut',h.solver)),/authorization/);
  const last=h.book.attempts(h.plan.job).at(-1)!;
  assert.equal(last.stage,'released');
  assert.equal(last.transportAt,undefined);
  assert.equal(h.book.balance(h.plan.job).micros.available,cap-5);
});

test('T50 a cancelled in-flight contest memory action stays held across takeover and is never replayed',async t=>{
  const h=setup(t);
  await h.calls(h.solver).call(h.ask('main','start',h.solver));
  h.clock.now+=clockStep;
  const adapter=h.adapter(h.solver);
  const controller=new AbortController();
  adapter.send=async (_ctx,req,_signal,dispatch,after)=>{
    dispatch();h.sent.push(req);after?.();controller.abort();
    return {usage:null,reply:fauxAssistantMessage('{}')};
  };
  const c=new Calls(h.book,h.binding,adapter,()=>h.clock.now);
  const req=h.ask('semantic','interrupted',h.solver);
  await assert.rejects(c.call(req,controller.signal),/aborted/);
  const last=h.book.attempts(h.plan.job).at(-1)!;
  assert.equal(last.stage,'pending_reconciliation');
  assert.equal(last.delivered,undefined);
  assert.equal(h.book.balance(h.plan.job).tokens.available,cap-5-last.upper.tokens);
  const recheck=h.book.resume(h.plan.job,h.binding.epoch,check);
  assert.equal(recheck.decision,'reverify');
  h.book.settle(h.plan.job,last.id,usage(2),'aborted');
  const recovered=h.book.resume(h.plan.job,recheck.binding.epoch,check);
  assert.equal(recovered.decision,'resume');
  h.book.enterSession(recovered.binding,h.solver);
  h.clock.now+=clockStep;
  const resumed=new Calls(h.book,recovered.binding,h.adapter(h.solver),()=>h.clock.now);
  await assert.rejects(resumed.call(req),/replay/);
  assert.equal(h.book.balance(h.plan.job).tokens.available,cap-7);
  assert.equal(h.sent.length,2);
  assert.equal(h.book.state(h.plan.job).rounds,1);
});

test('T50 memory in a resumed Solver does not satisfy a new handoff',async t=>{
  const h=setup(t);
  await h.calls(h.solver).call(h.ask('main','start',h.solver));
  h.book.leaveSession(h.binding,h.solver,'paused');
  h.clock.now+=clockStep;
  const gap=h.book.handoff(h.binding);
  const resumed={...h.solver,handoff:gap.id};
  h.book.enterSession(h.binding,resumed);
  await h.calls(resumed).call(h.ask('organize','cut',resumed));
  const stats=h.book.state(h.plan.job).collaboration!;
  assert.equal(stats.handoffs[0]!.request,undefined);
  assert.equal(stats.leases[0]!.starts,1);
  assert.equal(stats.admissionWaitMs,0);
});

test('T48 T50 Pi team delivers a cited semantic answer via the same Solver session',{timeout:5000},async t=>{
  const dir=mkdtempSync(join(tmpdir(),'contest-memory-'));
  let at=100;
  const now=()=>at;
  const book=new Ledger(':memory:',now);
  const store=new EvidenceStore(join(dir,'evidence.sqlite'),{now});
  const plan=scope(true);
  book.prepare(plan.job);
  for(const grant of plan.grants)grant.versions=plan.team!.sources;
  const workspace=prepareWorkspace(book,plan.job,dir,[]);
  const binding=book.open(plan,inspectWorkspace(workspace));
  const memory=new SolverMemory(store,{trialId:plan.trial,jobId:plan.job,workerId:binding.worker,
    branchId:binding.branch,runId:'run',workspace:workspace.generation,simulated:true,
    now,active:()=>book.active(binding).ok,deadline:plan.solveAt,retainUntil:plan.judgeAt,
    memoryAgent:true,semantic:true,organize:true});
  const sent:Attempt[]=[];
  const calls=new Calls(book,binding,fakeAdapter(plan,sent),now);
  t.after(async()=>{
    await calls.retire();memory.close();store.close();book.close();
    rmSync(dir,{recursive:true,force:true});
  });
  let done=false, visible='', managerView='';
  const provider=(agent:Agent)=>{
    const adapter=fakeAdapter(plan,sent,agent);
    adapter.team!.advisorInput=()=>{};
    adapter.send=async(ctx,r,_signal,dispatch,after)=>{
      dispatch();sent.push(r);after?.();at+=clockStep;
      if(r.purpose==='management'){
        managerView=JSON.stringify(ctx.messages);
        return {confirmed:true,reply:fauxAssistantMessage('continue'),usage:usage(5)};
      }
      if(r.purpose==='semantic'){
        const packet=JSON.parse(String(ctx.messages[0]!.content));
        const response={answers:[{text:'A workshop schedule',citations:[packet.slices[0]]}],conflict:false};
        return {confirmed:true,reply:fauxAssistantMessage(JSON.stringify(response)),usage:usage(5)};
      }
      if(sent.length>1)visible=JSON.stringify(ctx.messages);
      const tool=sent.length===1?fauxToolCall('ask_memory',{query:'event type',semantic:true}):
        fauxToolCall('ctf_submit',{candidate:'fixture'});
      return {confirmed:true,reply:fauxAssistantMessage(tool,{stopReason:'toolUse'}),usage:usage(5)};
    };
    return {...adapter,queryRoom:()=>8192};
  };
  const result=await executeTeam({calls,config,plan:plan.team!,memory,workspace,task,now,
    provider,remaining:()=>done?0:1,recovered:false,createWorkspace:()=>assert.fail(),
    submit:()=>{done=true;return 'accepted';},receive:()=>done});
  assert.equal(result.cause,'completed');
  assert.deepEqual(sent.map(r=>r.purpose),['main','semantic','management','main']);
  assert.deepEqual(sent[1]!.agent,sent[0]!.agent);
  assert.ok(managerView);
  assert.doesNotMatch(managerView,/A workshop schedule/);
  assert.match(visible,/A workshop schedule/);
  assert.equal(book.state(plan.job).rounds,2);
  assert.equal(book.state(plan.job).collaboration!.leases[0]!.starts,2);
});
