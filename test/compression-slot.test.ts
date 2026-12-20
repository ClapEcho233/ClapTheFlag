import assert from 'node:assert/strict';
import {test,type TestContext} from 'node:test';
import {normalizeContext} from '@earendil-works/pi-ai';
import {effectiveLimits,features,price} from '../src/offline/contract.js';
import {note} from '../src/offline/fixtures.js';
import {resolveOptions} from '../src/preview.js';
import {localFlash} from '../src/provider/plan.js';
import {Calls,inputSize} from '../src/runtime/calls.js';
import {Ledger,type Scope,type Request} from '../src/runtime/ledger.js';
import {categories,roleFor} from '../src/runtime/policy.js';
import {bindTeam,teamPolicy} from '../src/team/plan.js';
import {check,lab,scope,usage} from './runtime-lab.js';

function setup(t:TestContext,options:{paced?:boolean;cap?:number;off?:boolean;advice?:boolean}={}) {
  const cfg=resolveOptions({cleanRoomRetries:0,memoryAgent:false,allowCompaction:true,maxOutputTokens:512,contextWindow:100000});
  const recipient=localFlash.baseUrl+'/chat/completions#'+localFlash.id;
  const policy=teamPolicy({management:true,planning:true,independent:true,pages:true,solvers:1,requests:1,
    ...(options.advice && {waitForAdvice:true}),maxBranches:3,storageBytes:1_000_000,reviewSec:300,reviewMicros:100000,handoffSec:60},cfg,recipient);
  const account={currency:'TOK' as const,capMicros:options.cap??700000};
  const limits=effectiveLimits(cfg);
  const team=bindTeam(policy,cfg,note,price,limits,1000,1200,account);
  const base=scope(),quota={micros:account.capMicros,tokens:account.capMicros};
  const p:Scope={...base,recipient,team,taskHash:team.task,features:features(cfg),estimateCurrency:account.currency,
    flexibleOutput:true,price,windowCut:true,pageFirst:true,...(!options.off && {waitForCompression:true as const}),
    family:{plan:base.global,id:'fixture',freshOnly:true},
    limits:{...limits,job:quota,batch:quota,global:quota,cleanRoomRetries:0,...(options.paced && {minIntervalMs:6000})},
    grants:[...team.roles.map(r=>r.purpose),'compression' as const].map(purpose=>({purpose,recipient,
      categories:[...categories],role:roleFor[purpose],versions:team.sources,revision:'test',expires:base.solveAt}))};
  const {book,binding,db,clock}=lab(t,p);
  const peer=new Ledger(db,()=>clock.now);
  t.after(()=>peer.close());
  const solver={role:'main' as const,worker:binding.worker,branch:binding.branch,session:'solver'};
  const manager={role:'management' as const,worker:'manager',branch:'manager',session:'manager'};
  book.enterSession(binding,solver);
  peer.enterSession(binding,manager);
  const input={input:64,output:100,manifest:[{category:'prompt' as const,versions:team.sources}]};
  const ask={...input,agent:manager,purpose:manager.role,action:'manage',payload:'management'};
  const main={...input,agent:solver,purpose:solver.role,action:'solve',payload:'main'};
  const summary={...main,purpose:'compression' as const,protectInput:1200,action:'compression/cut/1',
    payload:'summary',requiredCompression:true as const};
  const send=(req:Request)=>{
    const r=peer.reserve(binding,req);
    assert.ok(r.ok,JSON.stringify(r));
    assert.ok(peer.markSent(binding,r.request.id,req.payload).ok);
    assert.ok(peer.submitted(p.job,r.request.id,binding).ok);
    return r.request;
  };
  return {book,peer,binding,p,clock,ask,main,summary,send};
}

for(const paced of [false,true])
test('T07 T42 one required compression waits for one slot without a second round / paced='+paced,t=>{
  const {book,peer,binding,p,clock,ask,summary,send}=setup(t,{paced});
  const first=send(ask);
  const before=book.balance(p.job);
  const pending=book.reserve(binding,summary);
  assert.ok(!pending.ok && pending.reason==='contended' && pending.id);
  const {requiredCompression:_,...changed}=summary;
  for(const req of [changed,{...summary,protectInput:summary.protectInput+1}])
    assert.deepEqual(book.reserve(binding,req),{ok:false,reason:'conflict'});
  clock.now+=20;
  assert.deepEqual(book.reserve(binding,summary),pending);
  assert.deepEqual(book.balance(p.job),before);
  assert.equal(book.events(p.job).filter(e=>e.name==='waiting').length,1);
  peer.settle(p.job,first.id,usage(5),undefined,first.at);
  // A second auxiliary turn cannot repeatedly win the race to the only slot.
  const next=peer.reserve(binding,{...ask,action:'manage-again'});
  assert.ok(!next.ok && next.reason==='contended');
  if(paced){
    assert.deepEqual(book.reserve(binding,summary),{ok:false,reason:'waiting',id:pending.id,waitMs:5980});
    clock.now+=5980;
  }
  const sent=send(summary);
  assert.equal(sent.id,pending.id);
  assert.equal(sent.index,0);
  assert.equal(sent.purpose,'compression');
  assert.equal(sent.until,p.solveAt);
  peer.settle(p.job,sent.id,usage(7),undefined,clock.now);
  assert.equal(book.balance(p.job).micros.available,700000-12);
  assert.equal(book.state(p.job).rounds,0);
  assert.equal(book.attempts(p.job).length,2);
  const replay=book.reserve(binding,summary);
  assert.ok(!replay.ok && replay.reason==='replay');
});

test('T07 T42 a pacing wait can encounter a busy slot without losing its original identity',t=>{
  const {book,peer,binding,p,clock,ask,summary,send}=setup(t,{paced:true});
  const first=send(ask);
  peer.settle(p.job,first.id,usage(5),undefined,clock.now);
  const again={...ask,action:'manage-again'};
  const paced=book.reserve(binding,summary);
  assert.ok(!paced.ok && paced.reason==='waiting' && paced.id);
  const also=peer.reserve(binding,again);
  assert.ok(!also.ok && also.reason==='waiting');
  clock.now+=6000;
  const second=send(again);
  assert.equal(second.id,also.id);
  assert.deepEqual(book.reserve(binding,summary),{ok:false,reason:'contended',id:paced.id});
  peer.settle(p.job,second.id,usage(5),undefined,clock.now);
  clock.now+=1;
  assert.deepEqual(book.reserve(binding,summary),{ok:false,reason:'waiting',id:paced.id,waitMs:5999});
  assert.deepEqual(peer.reserve(binding,{...ask,action:'third'}),{ok:false,reason:'contended'});
  clock.now+=5999;
  const sent=send(summary);
  assert.equal(sent.id,paced.id);
  assert.equal(sent.waitedForSlot,true);
  assert.equal(book.events(p.job).filter(e=>e.name==='waiting').length,1);
  assert.equal(book.attempts(p.job).length,3);
  assert.equal(book.state(p.job).rounds,0);
  peer.settle(p.job,sent.id,usage(5),undefined,clock.now);
});

for(const mode of ['cancel','revoked','main-revoked','expired','paused'] as const)
test('T07 T42 cancellation or lost permission releases a waiting compression / '+mode,t=>{
  const {book,peer,binding,p,clock,ask,summary,send}=setup(t);
  const first=send(ask);
  const waiting=book.reserve(binding,summary);
  assert.ok(!waiting.ok && waiting.id);
  peer.settle(p.job,first.id,usage(5));
  if(mode==='cancel')book.cancelWaiting(binding,waiting.id);
  if(mode==='revoked')peer.revoke(p.job,'compression');
  if(mode==='main-revoked')peer.revoke(p.job,'main');
  if(mode==='expired')clock.now=p.solveAt;
  if(mode==='paused')peer.stop(p.job,'pausing',binding);
  const refused=book.reserve(binding,summary);
  assert.equal(refused.ok,false);
  const last=book.attempts(p.job).at(-1)!;
  assert.equal(last.id,waiting.id);
  assert.equal(last.stage,'released');
  assert.ok(!last.submitted);
  assert.equal(book.state(p.job).rounds,0);
  if(mode==='cancel'||mode==='revoked')assert.ok(peer.reserve(binding,{...ask,action:'next'}).ok);
});

test('T07 T42 a takeover releases the unreserved slot wait without replaying the same cut',t=>{
  const {book,peer,binding,p,ask,main,summary}=setup(t);
  assert.ok(peer.reserve(binding,ask).ok);
  const waiting=book.reserve(binding,summary);
  assert.ok(!waiting.ok && waiting.id);
  const next=peer.resume(p.job,binding.epoch,check);
  assert.equal(next.decision,'resume');
  peer.enterSession(next.binding,summary.agent);
  assert.deepEqual(book.reserve(binding,summary),{ok:false,reason:'inactive'});
  assert.deepEqual(peer.reserve(next.binding,summary),{ok:false,reason:'replay'});
  assert.equal(book.attempts(p.job).length,2);
  assert.ok(book.attempts(p.job).every(r=>r.stage==='released' && !r.submitted));
  assert.equal(book.balance(p.job).tokens.available,p.limits.job.tokens);
  assert.equal(book.state(p.job).rounds,0);
  assert.ok(peer.reserve(next.binding,main).ok);
});

for(const mode of ['abort','source'] as const)
test('T07 T42 the call layer clears a slot wait before any transport / '+mode,async t=>{
  const {book,peer,binding,p,clock,ask,summary,send}=setup(t);
  const first=send(ask);
  let sent=0,valid=true;
  const controller=new AbortController();
  const calls=new Calls(book,binding,{
    team:{hash:p.team!.hash,agent:summary.agent},recipient:p.recipient,solver:true,
    model:{id:'synthetic',name:'synthetic',provider:'test',baseUrl:'https://unused.invalid',api:'openai-completions',
      input:['text'],reasoning:false,cost:{input:0,output:0,cacheRead:0,cacheWrite:0},
      maxTokens:p.limits.maxOutputTokens,contextWindow:p.limits.contextWindow},
    maxRounds:p.limits.maxRounds,firstInput:1200,inputSize,toolResult(){},brief(){},
    authorize:()=>({payload:summary.payload,input:summary.input,output:summary.output}),
    async send(){sent++;throw new Error('unexpected transport');}
  },()=>clock.now);
  try{
    const waiting=calls.call({...summary,context:normalizeContext({messages:[
      {role:'system',content:'synthetic',timestamp:0},{role:'user',content:'history',timestamp:0},
    ]})},controller.signal,()=>valid);
    const accepted=book.attempts(p.job).find(a=>a.action===summary.action);
    assert.ok(accepted?.stage==='accepted' && accepted.waitedForSlot);
    if(mode==='abort')controller.abort();
    else valid=false;
    await assert.rejects(waiting,mode==='abort'?/aborted/:/authorization/);
    assert.equal(sent,0);
    assert.equal(book.attempts(p.job).find(a=>a.id===accepted.id)?.stage,'released');
    assert.equal(book.state(p.job).rounds,0);
    peer.settle(p.job,first.id,usage(5));
    assert.ok(peer.reserve(binding,{...ask,action:'next'}).ok);
  }finally{await calls.retire();}
});

test('T07 T42 main keeps priority over queued compression, which cannot block itself or another main',t=>{
  const {book,peer,binding,p,ask,main,summary,send}=setup(t);
  const first=send(ask);
  const waiting=book.reserve(binding,summary);
  assert.ok(!waiting.ok && waiting.id);
  const second=book.reserve(binding,{...summary,action:'competing'});
  assert.ok(!second.ok && !second.id);
  const ready=book.reserve(binding,main);
  assert.ok(!ready.ok && ready.id);
  peer.settle(p.job,first.id,usage(5));
  assert.ok(!book.reserve(binding,summary).ok);
  const actual=send(main);
  assert.equal(actual.id,ready.id);
  assert.equal(book.state(p.job).rounds,1);
  assert.ok(!book.reserve(binding,{...summary,action:'same-session'}).ok);
  assert.equal(book.attempts(p.job).filter(r=>r.stage==='accepted').length,0);
});

test('T07 T42 only an eligible Solver compression may wait for the slot',t=>{
  const {book,binding,p,ask,summary,send}=setup(t);
  send(ask);
  const {requiredCompression:_,...optional}=summary;
  for(const req of [optional,{...optional,agent:ask.agent},{...summary,agent:ask.agent},
      {...ask,action:'not-compression',requiredCompression:true as const}])assert.ok(!book.reserve(binding,req).ok);
  assert.equal(book.attempts(p.job).length,1);
  const off=setup(t,{off:true});
  off.send(off.ask);
  assert.ok(!off.book.reserve(off.binding,off.summary).ok);
  assert.equal(off.book.attempts(off.p.job).length,1);
});

for(const cap of [2039,2040])
test('T07 T42 a full slot never lowers the ordinary auxiliary floor / '+cap,t=>{
  const {book,binding,p,ask,summary,send}=setup(t,{cap});
  send(ask);
  // 164 occupied + 164 summary + (1,200 + 512) protected = 2,040 tokens.
  const refused=book.reserve(binding,summary);
  assert.ok(!refused.ok);
  assert.equal(refused.reason,cap===2039?'exhausted':'contended');
  assert.equal(book.attempts(p.job).length,cap===2039?1:2);
  assert.equal(book.balance(p.job).tokens.available,cap-164);
});

for(const role of ['management','independent','planning'] as const)
test('T07 T42 waitForAdvice keeps one authorized turn behind main / '+role,t=>{
  const {book,peer,binding,p,clock,ask,main,send}=setup(t,{paced:true,advice:true});
  const agent=role==='management'?ask.agent:{role,branch:role,session:role,worker:role};
  if(role!=='management')peer.enterSession(binding,agent);
  const req={...ask,agent,purpose:role,protectInput:1200};
  const first=send(main);
  const before=book.balance(p.job);
  const queued=peer.reserve(binding,req);
  assert.ok(!queued.ok && queued.reason==='contended' && queued.id);
  const more={...main,action:'main/2'};
  const priority=book.reserve(binding,more);
  assert.ok(!priority.ok && priority.reason==='contended' && priority.id);
  assert.deepEqual(peer.reserve(binding,req),queued);
  assert.deepEqual(peer.reserve(binding,{...req,protectInput:1199}),{ok:false,reason:'conflict'});
  assert.deepEqual(book.balance(p.job),before);
  book.settle(p.job,first.id,usage(5),undefined,clock.now);
  clock.now+=6000;
  assert.deepEqual(peer.reserve(binding,req),queued);
  const next=send(more);
  assert.equal(next.id,priority.id);
  book.settle(p.job,next.id,usage(7),undefined,clock.now);
  assert.deepEqual(peer.reserve(binding,req),{ok:false,reason:'waiting',id:queued.id,waitMs:6000});
  clock.now+=6000;
  const actual=send(req);
  assert.equal(actual.id,queued.id);
  assert.equal(actual.index,0);
  assert.equal(actual.waitedForSlot,undefined);
  peer.settle(p.job,actual.id,usage(8),undefined,clock.now);
  assert.equal(book.state(p.job).rounds,2);
  assert.equal(book.attempts(p.job).length,3);
  assert.equal(book.balance(p.job).micros.available,700000-20);
  assert.deepEqual(peer.reserve(binding,req),{ok:false,reason:'replay'});
});

test('T07 waitForAdvice defaults off even with a pacing policy',t=>{
  const {peer,binding,ask,main,send}=setup(t,{paced:true});
  send(main);
  assert.deepEqual(peer.reserve(binding,{...ask,protectInput:1200}),{ok:false,reason:'contended'});
});

for(const mode of ['abort','revoke','expired','handoff','control'] as const)
test('T07 T42 waitForAdvice loses the slot cleanly / '+mode,t=>{
  const {book,peer,binding,p,clock,ask,main,send}=setup(t,{paced:true,advice:true});
  const first=send(main),req={...ask,protectInput:1200};
  const pending=peer.reserve(binding,req);
  assert.ok(!pending.ok && pending.id && pending.waitForAdvice);
  assert.deepEqual(peer.reserve(binding,{...req,action:'duplicate'}),{ok:false,reason:'contended'});
  book.settle(p.job,first.id,usage(5),undefined,clock.now);
  if(mode==='abort')book.cancelWaiting(binding,pending.id);
  if(mode==='revoke')peer.revoke(p.job,'management');
  if(mode==='expired')clock.now=p.solveAt;
  if(mode==='handoff')peer.leaveSession(binding,ask.agent,'paused');
  if(mode==='control')peer.stop(p.job,'pausing',binding);
  const again=peer.reserve(binding,req);
  assert.equal(again.ok,false);
  const last=book.attempts(p.job).at(-1)!;
  assert.equal(last.id,pending.id);
  assert.equal(last.stage,'released');
  assert.ok(!last.submitted);
  assert.equal(book.state(p.job).rounds,1);
  assert.equal(book.balance(p.job).tokens.available,699995);
});

for(const cap of [100327,100328])
test('T07 waitForAdvice protects one full window during overlap / '+cap,t=>{
  const {book,binding,p,ask,main,send}=setup(t,{paced:true,advice:true,cap});
  send(main);
  const r=book.reserve(binding,{...ask,protectInput:1200});
  assert.ok(!r.ok);
  assert.equal(r.reason,cap===100327?'exhausted':'contended');
  assert.equal(!!r.waitForAdvice,cap===100328);
  assert.equal(book.balance(p.job).tokens.available,cap-164);
});

test('T07 waitForAdvice never delays an already waiting mandatory compression',t=>{
  const {book,peer,binding,p,clock,ask,summary,send}=setup(t,{paced:true,advice:true});
  const advisor={role:'planning' as const,branch:'other',session:'other',worker:'other'};
  book.enterSession(binding,advisor);
  const first=send({...ask,action:'plan',agent:advisor,purpose:advisor.role});
  const req={...ask,protectInput:1200};
  const delayed=peer.reserve(binding,req);
  assert.ok(!delayed.ok && delayed.waitForAdvice);
  const cut=book.reserve(binding,summary);
  assert.ok(!cut.ok && cut.id);
  book.settle(p.job,first.id,usage(5),undefined,clock.now);
  clock.now+=6000;
  assert.deepEqual(peer.reserve(binding,req),delayed);
  const compression=send(summary);
  assert.equal(compression.id,cut.id);
  peer.settle(p.job,compression.id,usage(7),undefined,clock.now);
  clock.now+=6000;
  assert.equal(send(req).id,delayed.id);
  assert.equal(book.state(p.job).rounds,0);
});
