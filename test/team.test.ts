import test from 'node:test';
import assert from 'node:assert/strict';
import { fauxAssistantMessage, fauxToolCall, type Message } from '@earendil-works/pi-ai';
import { Board, emptyBoard, emptyInbox, Inbox, type View } from '../src/team/board.js';
import { previewTeam, teamTools } from '../src/team/plan.js';
import { note } from '../src/offline/fixtures.js';
import { EvidenceStore } from '../src/evidence/store.js';
import { lab, scope } from './runtime-lab.js';
import { Ledger } from '../src/runtime/ledger.js';
import { categories, roleFor } from '../src/runtime/policy.js';

const view:View={agent:{branch:'b',session:'m',worker:'w',role:'management'},versions:['v']};
const plan={management:true,pages:true,planning:true,independent:true,solvers:1,requests:2,
  storageBytes:1_000_000,reviewSec:5,reviewMicros:10,handoffSec:1};

test('E0 frozen roles reject unverified combinations and never give reasoners effects',()=>{
  assert.throws(()=>previewTeam({...plan,storageBytes:1},{cleanRoomRetries:0},note),/storage/i);
  assert.throws(()=>previewTeam(plan,{},note));
  assert.throws(()=>previewTeam({...plan,solvers:3},{cleanRoomRetries:0},note));
  const frozen=previewTeam(plan,{cleanRoomRetries:0},note);
  assert.deepEqual(frozen.roles.find(r=>r.purpose==='independent')?.tools,['board_read','goal','compare','advice']);
  assert.ok(!frozen.roles.find(r=>r.purpose==='management')!.tools.includes('ctf_submit'));
});

test('E0 showResumption is an opt-in frozen flag and does not change tools or the first request',()=>{
  const settings={cleanRoomRetries:0};
  const absent=previewTeam(plan,settings,note);
  const off={...plan,showResumption:false},on={...plan,showResumption:true};
  assert.deepEqual(previewTeam(off,settings,note),absent);
  const frozen=previewTeam(on,settings,note);
  assert.deepEqual(frozen.options,on);
  assert.notEqual(frozen.hash,absent.hash);
  assert.deepEqual(frozen.roles,absent.roles);
  assert.equal(frozen.first,absent.first);
  const malformed={...plan,showResumption:'true'} as unknown as typeof plan;
  assert.throws(()=>previewTeam(malformed,settings,note));
});

test('E0 showAdvice is opt-in and does not grant roles, tools or extra storage',()=>{
  const settings={cleanRoomRetries:0};
  const serial={...plan,requests:1};
  const absent=previewTeam(serial,settings,note);
  assert.deepEqual(previewTeam({...serial,showAdvice:false},settings,note),absent);
  assert.throws(()=>previewTeam({...plan,showAdvice:true},settings,note));
  assert.throws(()=>previewTeam({...plan,solvers:2,showAdvice:true},settings,note));
  const enabled=previewTeam({...serial,showAdvice:true},settings,note);
  assert.equal(enabled.options.showAdvice,true);
  assert.notEqual(enabled.hash,absent.hash);
  assert.deepEqual(enabled.roles,absent.roles);
  assert.equal(enabled.first,absent.first);
  assert.equal(enabled.initialStorageBytes,absent.initialStorageBytes);
  assert.throws(()=>previewTeam({...serial,planning:false,independent:false,showAdvice:true},settings,note));
  assert.throws(()=>previewTeam({...serial,showAdvice:1} as unknown as typeof plan,settings,note));
});

test('E0 collaboration exposes only the selected consultation modes and file permissions',()=>{
  const declared=(planning:boolean,independent:boolean,inheritWork:boolean)=>{
    const opts={...plan,planning,independent,inheritWork};
    const tools=teamTools(opts,'management',async()=>{throw new Error('schema only');});
    const schema=(name:string)=>JSON.stringify(tools.find(t=>t.name===name)?.parameters??null);
    const published=tools.some(t=>t.name==='published_files');
    assert.equal(published,inheritWork);
    assert.equal(schema('arrange').includes('inherit'),inheritWork);
    assert.equal(schema('consult').includes('planning'),planning);
    assert.equal(schema('consult').includes('independent'),independent);
    const consult=tools.find(t=>t.name==='consult');
    const disposition=tools.find(t=>t.name==='disposition');
    if(planning || independent) {
      assert.match(consult!.description,/异步.*咨询单 id.*本次唤醒结束前不会收到新答复/);
      assert.match(disposition!.description,/advice.*answered.*咨询单 id.*consultations\[\]\.id/);
    } else {
      assert.equal(consult,undefined);
      assert.equal(disposition,undefined);
    }
    assert.ok(!tools.some(t=>['write_file','ctf_submit','request_clean_room','run_command'].includes(t.name)));
  };
  declared(false,false,false);
  declared(true,false,true);
  declared(false,true,true);
  declared(true,true,false);
  assert.throws(()=>previewTeam({...plan,management:false,pages:false,planning:false,independent:false,
    inheritWork:true},{cleanRoomRetries:0},note));
});

test('E0 pages pin evidence, stale only affected paragraphs, filter before graph traversal',()=>{
  const b=new Board(emptyBoard());
  const source=b.record(view,'source','experiment','no result');
  const condition=b.record(view,'fact','condition','timer',[source]);
  const write=(id:string,link:string)=>b.write(view,{kind:'page',id,previous:0,title:id,links:[link,'missing'],
    paragraphs:[{text:'stable',basis:[source]},{text:'conditional',basis:id==='a'?[condition]:[source]}]});
  const a=write('a','b'), other=write('b','a');
  b.consume('reader',[a,other]);
  b.write(view,{kind:'fact',id:condition.id,title:'condition',previous:1,paragraphs:[{text:'changed',basis:[source]}]});
  assert.deepEqual(b.state.notices.map(n=>n.item),[a]);
  const rows=b.read(view,{id:'a'});
  assert.equal(rows.length,2);
  assert.deepEqual(rows[0]!.paragraphs?.map(p=>p.pending),[false,true]);
  assert.deepEqual(rows[0]!.links,['b']);
  assert.ok(!rows[1]!.pending);
  assert.ok(!JSON.stringify(rows[0]).includes('conditional'));
  assert.ok(JSON.stringify(b.read(view,a)).includes('conditional'));
  assert.throws(()=>write('a','b'));
  assert.deepEqual(b.read({...view,versions:[]}),[]);
  assert.deepEqual(b.read({...view,blind:true},{id:'a'}),[]);
  assert.throws(()=>b.write({...view,agent:{...view.agent,role:'main'}},{kind:'page',id:'p',title:'p',previous:0,paragraphs:[]}));
});

test('E0 inbox rechecks racing subscriptions, deferred holes and simultaneous thresholds after reopen',()=>{
  const clock={reviewSec:5,reviewMicros:10};
  for (const [at,cost] of [[5000,0],[100,10],[5001,11]] as const) {
    const i=new Inbox(emptyInbox(0));
    const add=(key:string)=>i.push({session:'s',key,kind:'activity'});
    add('a'); add('a');
    assert.deepEqual(i.wake(4999,9,clock),[]);
    assert.equal(i.wake(at,cost,clock).length,2);
    assert.equal(i.wake(at,cost,clock).length,2);
    i.push({key:'late',session:'s',kind:'artifact'});
    i.acknowledge([1,2],['artifact'],[1],'inspect later',at,cost);
    const reopened=new Inbox(structuredClone(i.state));
    assert.deepEqual(reopened.wake(at,cost,clock).map(e=>e.seq),[3,1]);
    reopened.acknowledge([3,1],[],[],'',at,cost);
    assert.deepEqual(reopened.wake(at+5000,cost+10,clock),[]);
  }
});

test('E0 checkpoint CAS and expiry reject stale writers and readers',()=>{
  let time=0;
  const store=new EvidenceStore(':memory:',{now:()=>time});
  try {
    store.registerTrial({trialId:'t',jobId:'j'});
    store.saveTeam('t',0,'{}',5,100);
    store.saveTeam('t',1,'{"v":1}',5,100);
    assert.throws(()=>store.saveTeam('t',1,'{}',5,100));
    assert.equal(store.teamCheckpoint('t')?.revision,2);
    time=5;
    store.purgeExpired('t');
    assert.throws(()=>store.teamCheckpoint('t'));
  } finally {store.close();}
});

test('E0 retired history controls are not accepted as compaction authorization',()=>{
  assert.throws(()=>previewTeam({...plan,...{context:true}},{cleanRoomRetries:0},note));
  assert.throws(()=>previewTeam(plan,{...{modelCompression:true},cleanRoomRetries:0},note));
  for (const allowCompaction of [false,true]) {
    const frozen=previewTeam(plan,{cleanRoomRetries:0,allowCompaction},note);
    assert.ok(frozen.roles.every(r=>!r.tools.includes('context_view')));
  }
});

test('E0 two SQLite connections cannot claim two handoffs, forge a role, or spend the protected floor',t=>{
  const p=scope();
  const frozen=previewTeam(plan,{cleanRoomRetries:0,maxOutputTokens:512,contextWindow:100000},note);
  p.team=frozen;
  p.taskHash=frozen.task;
  p.limits.cleanRoomRetries=0;
  p.grants=frozen.roles.map(({purpose})=>({purpose,role:roleFor[purpose],categories:[...categories],
    recipient:p.recipient,versions:frozen.sources,revision:'r',expires:p.solveAt}));
  const cost=frozen.first+p.limits.maxOutputTokens;
  p.limits.job={tokens:cost+512};
  const {book,binding,db,clock}=lab(t,p);
  const peer=new Ledger(db,()=>clock.now);
  t.after(()=>peer.close());
  const gap=book.handoff(binding);
  clock.now+=500;
  assert.deepEqual(peer.handoff(binding),gap);
  const manager=view.agent;
  book.enterSession(binding,manager);
  assert.throws(()=>peer.enterSession(binding,{...manager,worker:'second',session:'second',branch:'second'}));
  const req={agent:manager,purpose:manager.role,action:'plan',payload:'snapshot',input:1,output:512,
    manifest:[{category:'prompt' as const,versions:frozen.sources}]};
  assert.equal(book.reserve(binding,req).ok,false);
  assert.equal(book.balance(p.job).tokens.available,cost+512);
  assert.equal(peer.reserve(binding,{...req,action:'forged',purpose:'main'}).ok,false);
  book.leaveSession(binding,manager,'paused');
  const a={role:'main' as const,session:'next',worker:'worker',branch:'next',handoff:gap.id};
  peer.enterSession(binding,a);
  assert.throws(()=>book.enterSession(binding,{...a,session:'late',branch:'late',worker:'different'}));
  assert.equal(book.state(p.job).collaboration!.handoffs[0]!.request,undefined);
  const admission=peer.reserve(binding,{...req,action:'solver',agent:a,purpose:'main',input:frozen.first});
  assert.ok(admission.ok);
  assert.equal(book.state(p.job).collaboration!.handoffs[0]!.request,undefined);
  assert.ok(book.markSent(binding,admission.request.id,req.payload).ok);
  const dispatched=clock.now;
  assert.ok(peer.submitted(p.job,admission.request.id,binding,true).ok);
  assert.equal(book.state(p.job).collaboration!.handoffs[0]!.request,undefined);
  clock.now+=100;
  assert.ok(peer.submitted(p.job,admission.request.id).ok);
  assert.ok(peer.submitted(p.job,admission.request.id).ok);
  const runtime=book.state(p.job).collaboration!;
  assert.equal(runtime.handoffs[0]!.request,admission.request.id);
  assert.equal(runtime.handoffs[0]!.started,dispatched);
  assert.equal(runtime.admissionWaitMs,0);
  assert.equal(runtime.leases.find(l=>l.agent.session===a.session)!.starts,1);
});

for (const mode of ['yield','cancel','revoke','spare'] as const)
test('E0 T07 a waiting Solver keeps its identity across a management turn / '+mode,t=>{
  const p=scope();
  const frozen=previewTeam({...plan,requests:mode==='spare'?2:1},
    {cleanRoomRetries:0,maxOutputTokens:512,contextWindow:100000},note);
  p.team=frozen;
  p.taskHash=frozen.task;
  p.limits.cleanRoomRetries=0;
  p.grants=frozen.roles.map(({purpose})=>({purpose,role:roleFor[purpose],categories:[...categories],
    recipient:p.recipient,versions:frozen.sources,revision:'r',expires:p.solveAt}));
  const {book,binding,db,clock}=lab(t,p);
  const peer=new Ledger(db,()=>clock.now);
  t.after(()=>peer.close());
  const solver={role:'main' as const,session:'solver',worker:binding.worker,branch:binding.branch};
  const manager=view.agent;
  book.enterSession(binding,solver);
  peer.enterSession(binding,manager);
  const ask={agent:manager,purpose:manager.role,action:'read',payload:'first',input:8,output:32,
    manifest:[{category:'prompt' as const,versions:frozen.sources}]};
  const main={...ask,agent:solver,purpose:solver.role,action:'solve',payload:'work',input:frozen.first};
  const next={...ask,action:'next',payload:'result'};
  const first=peer.reserve(binding,ask);
  assert.ok(first.ok);
  assert.ok(peer.markSent(binding,first.request.id,ask.payload).ok);
  assert.ok(peer.submitted(p.job,first.request.id).ok);
  const before=book.balance(p.job);
  const waiting=book.reserve(binding,main);
  if(mode==='spare'){
    assert.ok(waiting.ok);
    peer.settle(p.job,first.request.id,{input:8,output:1,cacheRead:0,cacheWrite:0});
    assert.ok(peer.reserve(binding,next).ok);
    return;
  }
  assert.ok(!waiting.ok && waiting.reason==='contended' && waiting.id);
  clock.now+=100;
  assert.deepEqual(book.reserve(binding,main),waiting);
  assert.deepEqual(book.balance(p.job),before);
  assert.equal(book.state(p.job).rounds,0);
  assert.equal(book.events(p.job).filter(e=>e.name==='waiting').length,1);
  peer.settle(p.job,first.request.id,{input:8,output:1,cacheRead:0,cacheWrite:0});
  if(mode==='cancel')book.cancelWaiting(binding,waiting.id);
  if(mode==='revoke'){
    peer.revoke(p.job,'main');
    const denied=book.reserve(binding,main);
    assert.ok(!denied.ok && denied.reason==='authorization');
  }
  const other=peer.reserve(binding,next);
  if(mode!=='yield'){
    assert.ok(other.ok);
    assert.equal(book.state(p.job).rounds,0);
    return;
  }
  assert.ok(!other.ok && other.reason==='contended');
  const ready=book.reserve(binding,main);
  assert.ok(ready.ok);
  assert.equal(ready.request.id,waiting.id);
  assert.equal(ready.request.index,0);
  assert.equal(book.state(p.job).rounds,1);
  assert.ok(book.markSent(binding,ready.request.id,main.payload).ok);
  assert.ok(book.submitted(p.job,ready.request.id).ok);
  assert.equal(peer.state(p.job).collaboration!.admissionWaitMs,100);
});

test('E0 a revision between preparing a read and delivering it still notifies the reader once',()=>{
  const b=new Board(emptyBoard());
  const current=b.record(view,'fact','result','initial');
  const page=b.write(view,{kind:'page',id:'dependent',previous:0,title:'dependent',paragraphs:[{text:'first',basis:[current]}]});
  b.write(view,{kind:'fact',id:current.id,previous:1,title:'result',paragraphs:[{text:'new',basis:[]}]});
  const warnings=b.notices('resumed',[page,page],view);
  assert.deepEqual(warnings,[{session:'resumed',item:page,cause:current}]);
  assert.equal(b.state.consumed.length,0);
  assert.equal(b.state.notices.length,0);
  b.consume('late',[page,page],view);
  b.consume('late',[page],view);
  assert.deepEqual(b.state.notices,[{session:'late',item:page,cause:current}]);
  assert.equal(b.read(view,current)[0]!.pending,true);
  assert.equal(b.read(view,{id:current.id})[0]!.pending,false);
  // This read explicitly carried the old revision and its pending status.
  // It must not generate a second management wake with no new invalidation.
  b.consume('informed',b.read(view,current),view);
  b.consume('informed',b.read(view,{id:page.id}),view);
  assert.equal(b.state.notices.length,1);
  assert.equal(b.state.consumed.filter(x=>x.session==='informed').length,2);
  b.consume('resumed',[page],view,warnings);
  assert.deepEqual(b.notices('resumed',[page],view),[]);
  assert.deepEqual(b.notices('late',[],view),[{session:'late',item:page,cause:current}]);
});

test('T28 handoffHints exposes only operations and preserves disabled previews',()=>{
  const base={...plan,shareFacts:true,requests:1,maxBranches:3},settings={cleanRoomRetries:0};
  const off={...base,handoffHints:false},on={...base,handoffHints:true};
  assert.deepEqual(previewTeam(off,settings,note),previewTeam(base,settings,note));
  assert.notEqual(previewTeam(on,settings,note).hash,previewTeam(base,settings,note).hash);
  assert.throws(()=>previewTeam({...on,requests:2},settings,note));
  const opts={...plan,requests:1,handoffHints:true};
  assert.throws(()=>previewTeam(opts,settings,note));
  const message=(options:typeof base,name:string,role:'management'|'main'='management')=>
    teamTools(options,role,async()=>{throw new Error('schema only');}).find(t=>t.name===name)!.description;
  assert.doesNotMatch(message(base,'arrange'),/proposal\//);
  assert.match(message(on,'arrange'),/goal\/.*proposal\//);
  assert.match(message(on,'arrange'),/paused/);
  assert.match(message(on,'board_read','main'),/read_trace/);
  assert.match(message(on,'signal','main'),/handoff/);
  assert.doesNotMatch(message(on,'board_read','main'),/published_files/);
  const privatePlan={...on,privateWork:true,sharePublished:true as const};
  assert.doesNotMatch(message({...privatePlan,handoffHints:false} as typeof privatePlan,'board_read'),/私有命令/);
  assert.match(message(privatePlan,'board_read'),/私有命令/);
  assert.match(message(privatePlan,'board_read','main'),/published_files/);
  assert.match(message(privatePlan,'publish','main'),/管理者.*Solver/);
});
