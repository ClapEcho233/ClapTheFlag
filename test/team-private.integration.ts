import assert from 'node:assert/strict';
import { test, type TestContext } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import type { TranscriptContext } from '@earendil-works/pi-ai';
import { SolverMemory } from '../src/evidence/session.js';
import { EvidenceStore } from '../src/evidence/store.js';
import { effectiveLimits, features, price } from '../src/offline/contract.js';
import { lastTool, note, tool } from '../src/offline/fixtures.js';
import { resolveOptions } from '../src/preview.js';
import { Calls, inputSize, type DiagnosticAdapter, type Supplier } from '../src/runtime/calls.js';
import { Ledger, type Scope } from '../src/runtime/ledger.js';
import { categories, digest, roleFor } from '../src/runtime/policy.js';
import { fileTools, workLimits } from '../src/runtime/work-policy.js';
import { inspectWorkspace, prepareWorkspace, releaseRegistered } from '../src/runtime/workspace.js';
import { bindTeam, declarations, initialTeam, previewTeam, teamOptions, teamPolicy, type Agent } from '../src/team/plan.js';
import { Board } from '../src/team/board.js';
import { executeTeam } from '../src/team/runtime.js';
import { scope, usage } from './runtime-lab.js';

const serial = { management:true, pages:false, planning:true, independent:true, solvers:1, requests:1,
  reviewMicros:900000, reviewSec:300, handoffSec:5, maxBranches:2, storageBytes:1_000_000 };
const enabled = { ...serial, privateWork:true, shareFacts:true };
const settings = { cleanRoomRetries:0, memoryAgent:false, maxRounds:22, contextWindow:100000, maxOutputTokens:512 };
const config = resolveOptions(settings);
const recipient = 'synthetic/private';
const now = () => 100;
const account = {currency:'TOK' as const,capMicros:3500000};

test('E0 privateWork is off by default and only grants serial provider Solvers branch-local file tools', () => {
  const off = {...serial,privateWork:false};
  assert.deepEqual(teamOptions(off),serial);
  assert.deepEqual(teamPolicy(off,config,recipient),teamPolicy(serial,config,recipient));
  assert.deepEqual(previewTeam(off,settings,note),previewTeam(serial,settings,note));
  assert.throws(()=>previewTeam(enabled,settings,note));
  const policy=teamPolicy(enabled,config,recipient);
  assert.deepEqual(policy.work,workLimits);
  assert.match(policy.workspace,/private/);
  for (const role of policy.roles) {
    const tools=declarations(policy.options,config,role.purpose,true);
    assert.ok(!role.tools.includes('published_files'));
    assert.doesNotMatch(JSON.stringify(tools.find(t=>t.name==='arrange')??null),/inherit/);
    for(const name of [...fileTools,'run_command']) assert.equal(role.tools.includes(name),role.purpose==='main');
  }
  const {maxBranches:_,...unbounded}=enabled;
  for(const o of [unbounded,{...enabled,management:false},{...enabled,requests:2},{...enabled,solvers:2,requests:2},
    {...enabled,inheritWork:true},{...enabled,compute:{}},{...enabled,privateWork:1}]) {
    assert.throws(()=>teamOptions(o as typeof serial));
  }
});

function privateScope(sharePublished=false,cleanRoomRetries=0) {
  const config=resolveOptions({...settings,cleanRoomRetries});
  const limits=effectiveLimits(config);
  const policy=teamPolicy({...enabled,...(sharePublished && {sharePublished:true as const})},config,recipient);
  const plan=bindTeam(policy,config,note,price,limits,15000,15000,account);
  const base=scope(), quota={micros:account.capMicros};
  const p:Scope={...base,recipient,team:plan,taskHash:plan.task,features:features(config),flexibleOutput:true,
    estimateCurrency:account.currency,price,offlineWork:true,workIndex:true,
    limits:{...limits,cleanRoomRetries,maxRounds:settings.maxRounds,job:quota,batch:quota,global:quota},
    grants:plan.roles.map(({purpose})=>({purpose,role:roleFor[purpose],categories:[...categories],
      recipient,versions:plan.sources,revision:'synthetic',expires:base.solveAt}))};
  return {p,plan,config};
}

function setup(t:TestContext,sharePublished=false,cleanRoomRetries=0,clock=now) {
  const {p,plan,config}=privateScope(sharePublished,cleanRoomRetries);
  const dir=mkdtempSync(join(tmpdir(),'private-team-'));
  const book=new Ledger(':memory:',clock);
  const store=new EvidenceStore(':memory:',{now:clock});
  const createWorkspace=()=>prepareWorkspace(book,p.job,dir,note.materials.map(m=>m.text),undefined,true);
  book.prepare(p.job);
  const workspace=createWorkspace();
  const binding=book.open(p,inspectWorkspace(workspace));
  book.checkpoint(binding,inspectWorkspace(workspace));
  const memory=new SolverMemory(store,{now:clock,trialId:p.trial,jobId:p.job,workerId:binding.worker,
    branchId:binding.branch,runId:'initial',workspace:workspace.generation,active:()=>book.active(binding).ok,
    work:{book,binding},memoryAgent:false,intentView:true,retainUntil:p.solveAt,deadline:p.solveAt});
  t.after(()=>{
    memory.close();
    releaseRegistered(book,p.job,dir);
    assert.ok(book.resources(p.job).every(r=>r.state==='released'));
    store.close(); book.close(); rmSync(dir,{recursive:true,force:true});
  });
  // A provider-shaped adapter with no transport. Pi still owns the loop and
  // tool validation, and every request goes through the actual ledger.
  async function run(supplier:Supplier,recovered=false) {
    const provider=(agent?:Agent):DiagnosticAdapter & { queryRoom:()=>number }=>({
      team:{hash:plan.hash,...(agent && {agent}),advisorInput:()=>{}},recipient,solver:true,
      firstInput:plan.first,maxRounds:settings.maxRounds,inputSize,queryRoom:()=>50000,
      model:{id:'synthetic',name:'synthetic',provider:'test',baseUrl:'https://unused.invalid',api:'openai-completions',
        reasoning:false,input:['text'],cost:{input:0,output:0,cacheRead:0,cacheWrite:0},
        maxTokens:p.limits.maxOutputTokens,contextWindow:p.limits.contextWindow},
      toolResult:()=>{},brief:()=>{},
      authorize:context=>({payload:digest(context),input:inputSize(context),output:p.limits.maxOutputTokens}),
      async send(context,request,signal,dispatch,afterDispatch){
        dispatch(); afterDispatch?.();
        return {...await supplier({context,request,signal}),confirmed:true,usage:usage()};
      }
    });
    const calls=new Calls(book,binding,provider(),clock);
    let closed=false;
    try {
      return await executeTeam({calls,plan,memory,now:clock,recovered,provider,task:note,workspace,createWorkspace,config,
        submit(){closed=true;return 'accepted';},receive:()=>closed,remaining:()=>1});
    } finally { await calls.retire(); }
  }
  return {run,p,plan,store,book,binding,memory,workspace,createWorkspace};
}

test('E0 work goal declarations require both the index and intent view',()=>{
  for(const intentView of [false,true])for(const work of [false,true]) {
    const tools=declarations(work?enabled:serial,{...config,intentView},'main',true);
    for(const name of ['write_file','edit_file','run_command']) {
      const declaration=JSON.stringify(tools.find(t=>t.name===name)??null);
      assert.equal(declaration.includes('"goal"'),work && intentView);
      assert.equal(declaration.includes('当前黑板目标'),work && intentView);
    }
  }
});

for(const stop of ['expired','revoked'] as const)
test('E1 a valid board goal cannot outlive its grant / '+stop,async t=>{
  let at=now(),n=0;
  const {run,p,book}=setup(t,false,0,()=>at);
  await run(({request,context})=>{
    if(request.purpose!=='main')return tool('arrange',{op:'wait',reason:'fixture'});
    if(++n===1)return tool('goal',{question:'Example',basis:[]});
    const goal=JSON.parse(lastTool(context));
    if(stop==='expired')at=p.solveAt;
    else book.revoke(p.job,'main',p.team!.sources[0]!);
    return tool('write_file',{path:'work/late',text:'no',goal});
  });
  assert.equal(n,2);
  assert.equal(book.effects(p.job).filter(e=>e.kind==='write_file').length,0);
});

test('E1 a current board goal binds a branch-local action and remains a historical link, never a private intent', async t=>{
  const {run,p,store,book,memory}=setup(t);
  let n=0, goal:{id:string;rev:number}, reply='', historical='';
  const result=await run(({request,context})=>{
    if(request.purpose!=='main')return tool('arrange',{op:'wait',reason:'fixture'});
    switch(++n) {
      case 1: return tool('goal',{question:'Check the layout',basis:[]});
      case 2: goal=JSON.parse(lastTool(context));return tool('write_file',{path:'work/example',text:'hello',goal});
      case 3: return tool('ask_memory',{id:goal.id});
      case 4: reply=lastTool(context);return tool('goal',{question:'Compare captions',basis:[]});
      case 5: return tool('ask_memory',{id:goal.id});
      case 6: historical=lastTool(context);return tool('ctf_submit',{candidate:'synthetic'});
      default: throw new Error('Unexpected request');
    }
  });
  assert.equal(n,6,result.cause);
  assert.match(goal!.id,/^goal\//);
  const effects=book.effects(p.job);
  const writes=effects.filter(e=>e.kind==='write_file');
  assert.equal(writes.length,1);
  assert.deepEqual(writes[0]!.work!.settlement!.index!.goal,goal!);
  for (const text of [reply,historical]) {
    const page=JSON.parse(text);
    assert.equal(page.work.length,1);
    assert.deepEqual(page.work[0].index.goal,goal!);
    assert.deepEqual(page.intents,[]);
    assert.doesNotMatch(text,/Check the layout|hello/);
  }
  const lookup=effects.find(e=>e.kind==='ask_memory')!.id;
  assert.ok(memory.validOutput(lookup));
  assert.equal((await memory.tool(lookup,'ask_memory',{id:goal!.id})).text,reply);
  store.withdrawTrace(p.trial,writes[0]!.work!.settlement!.traceId,'removed');
  assert.equal(memory.validOutput(lookup),false);
  assert.deepEqual(store.workFor(memory.reader,goal!.id),[]);
});

test('E1 a resumed Solver can still associate work with its own current board goal',async t=>{
  const {run,p,book}=setup(t);
  let n=0,parent='',goal:{id:string;rev:number},lookup='';
  const result=await run(({request,context})=>{
    if(request.purpose!=='main')return tool('arrange',{op:'wait',reason:'fixture'});
    switch(++n) {
      case 1: parent=request.agent!.session;return tool('goal',{question:'Compare the captions',basis:[]});
      case 2: goal=JSON.parse(lastTool(context));return tool('explore',{op:'checkpoint'});
      case 3: return tool('explore',{op:'fork',checkpoint:JSON.parse(lastTool(context)).id});
      case 4: return tool('write_file',{path:'work/peer',text:'unrelated',goal});
      case 5: return tool('explore',{op:'return',session:parent});
      case 6: return tool('write_file',{path:'work/captions',text:'two lines',goal});
      case 7: return tool('ask_memory',{id:goal.id});
      case 8: lookup=lastTool(context);return tool('ctf_submit',{candidate:'synthetic'});
      default: throw new Error('Unexpected request');
    }
  });
  assert.equal(n,8,result.cause);
  const main=book.attempts(p.job).filter(q=>q.purpose==='main' && q.submitted);
  assert.notEqual(main[3]!.agent!.session,parent);
  assert.equal(main[5]!.agent!.session,parent);
  assert.notEqual(main[5]!.agent!.handoff,main[0]!.agent!.handoff);
  const writes=book.effects(p.job).filter(e=>e.kind==='write_file');
  assert.equal(writes.length,1);
  assert.equal(writes[0]!.agent!.session,parent);
  assert.deepEqual(writes[0]!.work!.settlement!.index!.goal,goal!);
  assert.deepEqual(JSON.parse(lookup).work.map((w:{action:string})=>w.action),[writes[0]!.id]);
});

test('E1 invalid board references cannot start an effect, including inherited parent goals',async t=>{
  const {run,p,book}=setup(t);
  let n=0, goal:{id:string;rev:number}, original:{id:string;rev:number}, parent='',point='';
  const write=(goal:{id:string;rev:number})=>tool('write_file',{path:'work/rejected'+n,text:'no',goal});
  const result=await run(({request,context})=>{
    if(request.purpose!=='main')return tool('arrange',{op:'wait',reason:'fixture'});
    switch(++n) {
      case 1: parent=request.agent!.session;return tool('goal',{question:'First',basis:[]});
      case 2: original=JSON.parse(lastTool(context));return write({...original,rev:original.rev+1});
      case 3: return write({id:'goal/'+digest('synthetic'),rev:1});
      case 4: return tool('goal',{question:'Second',basis:[]});
      case 5: goal=JSON.parse(lastTool(context));return write(original);
      case 6: return tool('explore',{op:'checkpoint'});
      case 7: point=JSON.parse(lastTool(context)).id;return tool('explore',{op:'fork',checkpoint:point});
      case 8: assert.notEqual(request.agent!.session,parent);return write(goal);
      case 9: return tool('ask_memory',{id:goal.id});
      case 10: assert.deepEqual(JSON.parse(lastTool(context)).work,[]);return tool('write_file',{path:'work/plain',text:'ok'});
      case 11: return tool('ctf_submit',{candidate:'synthetic'});
      default: throw new Error('Unexpected request');
    }
  });
  assert.equal(n,11,result.cause);
  const writes=book.effects(p.job).filter(e=>e.kind==='write_file');
  assert.equal(writes.length,1);
  assert.equal(writes[0]!.work!.settlement!.index!.goal,undefined);
});

test('E1 a plausible restored goal without a settled creation receipt is not a work capability',async t=>{
  const {run,p,plan,binding,store,book}=setup(t);
  const first:Agent={role:'main',session:'first',branch:binding.branch,worker:binding.worker};
  const manager:Agent={role:'management',session:'manager',branch:'manager',worker:'manager'};
  const base=initialTeam(note,plan,binding.branch,first,manager,now());
  const goal=new Board(base.board).record({agent:first,versions:plan.sources},'goal','Example','open');
  const forged={...base,solvers:[{...base.solvers[0],goal:goal.id}]};
  store.saveTeam(p.trial,0,JSON.stringify(forged),p.solveAt,serial.storageBytes);
  let n=0,refusal='';
  const result=await run(({request,context})=>{
    if(request.purpose!=='main')return tool('arrange',{op:'wait',reason:'fixture'});
    if(++n===1)return tool('write_file',{path:'work/stale',text:'no',goal});
    refusal=lastTool(context);
    return tool('ctf_submit',{candidate:'synthetic'});
  },true);
  assert.equal(n,2,result.cause);
  assert.match(refusal,/goal.*未执行/);
  assert.equal(book.effects(p.job).filter(e=>e.kind==='write_file').length,0);
});

test('E1 revising a transitive board dependency retires the current work goal',async t=>{
  const {run,p,book}=setup(t);
  let n=0,goal:{id:string;rev:number};
  const result=await run(({request,context})=>{
    if(request.purpose!=='main')return tool('arrange',{op:'wait',reason:'fixture'});
    switch(++n) {
      case 1: return tool('publish',{name:'sample',previous:0,content:'blue'});
      case 2: {
        const {id,rev}=JSON.parse(lastTool(context));
        return tool('goal',{question:'First',basis:[{id,rev}]});
      }
      case 3: return tool('goal',{question:'Second',basis:[JSON.parse(lastTool(context))]});
      case 4: goal=JSON.parse(lastTool(context));return tool('publish',{name:'sample',previous:1,content:'red'});
      case 5: return tool('write_file',{path:'work/stale',text:'no',goal});
      case 6: return tool('ctf_submit',{candidate:'synthetic'});
      default: throw new Error('Unexpected request');
    }
  });
  assert.equal(n,6,result.cause);
  assert.match(goal!.id,/^goal\//);
  assert.equal(book.effects(p.job).filter(e=>e.kind==='write_file').length,0);
});

test('E1 private work survives a return but never enters another branch or the collaboration index', async t=>{
  const {run,p,store,book}=setup(t);
  const path='work/private.py';
  const page=(context:TranscriptContext)=>JSON.parse(JSON.parse(lastTool(context)).result);
  let n=0, point='', parent='', child='', first='', second='', initial='', restored='', childRestored='', privateTrace='';
  const peer:string[]=[];
  const result=await run(({request,context})=>{
    if(request.agent?.session!==parent && parent)peer.push(JSON.stringify(context.messages));
    if(request.purpose!=='main')return tool('arrange',{op:'wait',reason:'fixture'});
    switch(++n) {
      case 1: parent=request.agent!.session;return tool('write_file',{path,text:'parent-only'});
      case 2: first=page(context).changes[0].version;privateTrace=JSON.parse(lastTool(context)).traceId;
        return tool('explore',{op:'checkpoint'});
      case 3: point=JSON.parse(lastTool(context)).id;return tool('explore',{op:'fork',checkpoint:point});
      case 4: child=request.agent!.session;return tool('list_files',{});
      case 5: initial=JSON.stringify(page(context).files);return tool('explore',{op:'list'});
      case 6: return tool('board_read',{});
      case 7: return tool('write_file',{path:'work/child.py',text:'child-only'});
      case 8: second=page(context).changes[0].version;return tool('explore',{op:'return',session:parent});
      case 9: return tool('read_file',{path});
      case 10: restored=page(context).text;return tool('explore',{op:'return',session:child});
      case 11: return tool('read_file',{path:'work/child.py'});
      case 12: childRestored=page(context).text;return tool('ctf_submit',{candidate:'synthetic'});
      default: throw new Error('Unexpected request');
    }
  });
  assert.equal(n,12,result.cause);
  assert.equal(initial,'[]'); assert.equal(restored,'parent-only');
  assert.equal(childRestored,'child-only');
  const actors=book.state(p.job).collaboration!.leases.filter(l=>l.agent.role==='main');
  assert.equal(actors.length,2);
  assert.equal(new Set(actors.map(x=>x.workspace)).size,2);
  for (const {agent:a} of actors) {
    const reader={trialId:p.trial,id:'solver:'+a.branch,branchId:a.branch,workerId:a.worker};
    assert.equal(store.workFor(reader,a.session===parent?first:second).length,1);
    assert.equal(store.workFor(reader,a.session===parent?second:first).length,0);
    if(a.session!==parent) assert.equal(store.trace(reader,'query',privateTrace,1),null);
  }
  assert.equal(book.effects(p.job).filter(e=>e.kind==='inherit_work').length,0);
  const saved=JSON.parse(store.teamCheckpoint(p.trial)!.body);
  const projection=JSON.stringify([saved.board,saved.checkpoints,...peer]);
  for(const value of [first,privateTrace,'parent-only','work/private.py','snapshot/','inheritedSnapshot','published_files']) {
    assert.ok(value && !projection.includes(value),value);
  }
  assert.ok(second && !JSON.stringify(saved.board).includes(second));
  assert.equal(book.verifyWork(book.state(p.job).active),true);
});

test('E1 private work cannot acquire sharing rights through a shorter review or a different citation',t=>{
  const {memory,store,p,plan}=setup(t);
  const {reader}=memory;
  const raw='synthetic private output';
  const original=note.materials[0]!;
  const version=digest([original.name,original.text]);
  const cite=(ref:{traceId:string;version:number},quote:string)=>
    ({...ref,field:'result' as const,start:0,end:Buffer.byteLength(quote),quote});
  const file=cite(memory.capture('record',{name:original.name,version,tool:'run_command',
    args:{script:'work/hidden.py'},result:raw,exit:'success'}),raw);
  const material=cite(memory.capture('source',{name:original.name,version,args:{name:original.name},
    result:original.text,exit:'success'}),original.text);
  const prompt=cite(memory.inline('submitted',[{field:'prompt',text:note.prompt,version:digest(note.prompt)}],
    'submitted')[0]!,note.prompt);
  const publish=(e:{id:string;rev:number})=>{
    const options={reader,rev:e.rev,originalSources:plan.sources};
    return store.share(p.trial,e.id,'solver',options);
  };
  const review=(id:string)=>{
    const request=store.openReview({trialId:p.trial,entryId:id,requester:'solver',reviewer:'reviewer',
      trigger:'assess',timeoutMs:500,skip:null}).request;
    assert.ok(store.beginReview(p.trial,request.id).pkg);
    const result=store.finishReview(p.trial,request.id,{verdict:'supported',citations:[material],
      basis:'ordinary source',reviewer:'reviewer',simulated:true});
    assert.ok(result.outcome?.applied);
    return store.entry(reader,'query',id)!;
  };
  const direct=store.observe(p.trial,file),ordinary=store.observe(p.trial,material);
  const mixed=store.propose(reader,{kind:'note',topic:'mixed',assertion:'fixture',citations:[material,file]});
  const narrowed=review(mixed.id);
  assert.deepEqual(narrowed.citations,[material]);
  assert.throws(()=>publish(direct),/private/i);
  assert.throws(()=>publish(narrowed),/private/i);
  store.supersede(p.trial,direct.id,{by:'reviewer',reason:'fixture'});
  store.restore(p.trial,direct.id,{by:'reviewer',citations:[material]});
  const restored=review(direct.id);
  assert.deepEqual(restored.citations,[material]);
  assert.throws(()=>publish(restored),/private/i);
  assert.equal(publish(store.observe(p.trial,prompt)).scope,'shared_ground_truth');
  assert.equal(publish(ordinary).scope,'shared_ground_truth');
  const safe=store.propose(reader,{kind:'note',topic:'raw',assertion:'fixture',citations:[material,prompt]});
  assert.equal(publish(review(safe.id)).scope,'shared_ground_truth');
});

test('E0 private ledger refuses missing grants, altered roles, forged transfers and shared directories',t=>{
  const {p,book,binding,workspace,createWorkspace}=setup(t);
  for(const key of ['offlineWork','workIndex'] as const) {
    const changed=structuredClone(p);
    delete changed[key];
    assert.throws(()=>book.open(changed,'unverified'),/private/);
  }
  const invalid=structuredClone(p);
  const {hash:_,...policy}=invalid.team!;
  policy.roles[0]!.tools.push('published_files');
  invalid.team={...policy,hash:digest(policy)};
  assert.throws(()=>book.open(invalid,'unverified'),/private/);
  const first:Agent={role:'main',session:'first',branch:binding.branch,worker:binding.worker};
  const peer:Agent={...first,branch:'other',session:'other'};
  const manager:Agent={role:'management',session:'manager',branch:'manager',worker:'manager'};
  const proof=inspectWorkspace(workspace);
  book.enterSession(binding,first,proof);
  const head=book.workState(binding,proof).head;
  assert.throws(()=>book.beginEffect(binding,'transfer','inherit_work',{},head,first));
  assert.throws(()=>book.beginEffect(binding,'publish','published_files',{},undefined,first));
  assert.throws(()=>book.beginEffect(binding,'write','write_file',{},undefined,first));
  book.enterSession(binding,manager);
  assert.throws(()=>book.beginEffect(binding,'inherit','arrange',{op:'start',inherit:{branch:'a'}},undefined,manager));
  assert.throws(()=>book.beginEffect(binding,'edit','edit_file',{},head,manager));
  book.leaveSession(binding,first,'paused');
  assert.throws(()=>book.enterSession(binding,peer,proof));
  const other=inspectWorkspace(createWorkspace());
  book.enterSession(binding,peer,other);
  assert.throws(()=>book.beginEffect(binding,'wrong','list_files',{},head,peer));
  assert.throws(()=>book.workState(binding,proof));
  assert.throws(()=>book.solverWorkspace(binding,first));
  assert.throws(()=>book.solverWorkspace(binding,{...peer,branch:first.branch}));
  book.leaveSession(binding,peer,'paused');
  assert.throws(()=>book.enterSession(binding,first,other));
  book.enterSession(binding,first,proof);
  assert.equal(inspectWorkspace(book.solverWorkspace(binding,first)),proof);
});

test('E1 stale inherited state is refused before recovery, even with the current plan hash',async t=>{
  const {p,plan,binding,store,book,run}=setup(t);
  const first:Agent={role:'main',session:'first',branch:binding.branch,worker:binding.worker};
  const manager:Agent={role:'management',session:'manager',branch:'manager',worker:'manager'};
  const base=initialTeam(note,plan,binding.branch,first,manager,now());
  const inherit={branch:'old',snapshot:'unverified'};
  let revision=0;
  for(const state of [
    {...base,solvers:[{...base.solvers[0],inherit}]},
    {...base,solvers:[{...base.solvers[0],snapshot:inherit.snapshot}]},
    {...base,checkpoints:[{id:'point',session:first.session,inherit}]},
    {...base,checkpoints:[{id:'point',session:first.session,snapshot:inherit.snapshot}]},
    {...base,pending:{op:'start',reason:'test',inherit}},
    {...base,wake:{arranged:{effect:'test',decision:{op:'start',reason:'test',inherit}}}},
    {...base,board:{...base.board,records:[{id:'snapshot/unverified'}]}},
    {...base,board:{...base.board,records:[{id:'attempt/1',kind:'attempt',title:'run_command'}]}},
    {...base,inbox:{...base.inbox,events:[{object:'snapshot/unverified'}]}},
  ]) {
    revision=store.saveTeam(p.trial,revision,JSON.stringify(state),p.solveAt,serial.storageBytes);
    await assert.rejects(run(()=>{throw new Error('unexpected request');},true),/authorization/);
    assert.equal(book.attempts(p.job).length,0);
  }
});

test('E1 only explicit text and original material facts cross private work boundaries',async t=>{
  const {run,p,store,memory}=setup(t);
  const raw='restricted-output';
  const version=digest(note.prompt);
  const ref=memory.capture('private-capture',{name:'prompt',version,tool:'run_command',
    args:{script:'work/never-publish.py'},result:raw,exit:'success'});
  const secret=store.observe(p.trial,{...ref,field:'result',start:0,end:Buffer.byteLength(raw),quote:raw});
  const [source]=memory.inline('original',[{field:'prompt',version,text:note.prompt}],'submitted');
  const original=store.observe(p.trial,{...source,field:'result',start:0,end:Buffer.byteLength(note.prompt),quote:note.prompt});
  let n=0,m=0,artifact='',privateDenied=false,managerSaw=false,childSaw=false;
  const peer:string[]=[];
  const result=await run(({context,request})=>{
    if(request.purpose==='management') {
      peer.push(JSON.stringify(context.messages));
      if(++m===1)return tool('evidence_read',{id:'fact/'+original.id,rev:1,citation:0});
      if(m===2)managerSaw=lastTool(context).includes(note.prompt);
      return tool('arrange',{op:'start',reason:'fixture'});
    }
    if(n>=4) peer.push(JSON.stringify(context.messages));
    switch(++n) {
      case 1:return tool('share_fact',{id:secret.id,rev:secret.rev});
      case 2:privateDenied=!!context.messages.some(r=>r.role==='toolResult' && r.toolName==='share_fact' && r.isError);
        return tool('share_fact',{id:original.id,rev:original.rev});
      case 3:return tool('publish',{name:'note',previous:0,content:'ordinary-text'});
      case 4:artifact=JSON.parse(lastTool(context)).id;
        return tool('signal',{kind:'end',reason:'done'});
      case 5:return tool('board_read',{id:artifact});
      case 6:childSaw=lastTool(context).includes('ordinary-text');
        return tool('ctf_submit',{candidate:'synthetic'});
      default:throw new Error('Unexpected request');
    }
  });
  assert.equal(n,6,result.cause);
  assert.ok(privateDenied && managerSaw && childSaw);
  assert.deepEqual(store.facts(memory.reader,'peer').map(f=>f.id),[original.id]);
  const exposed=JSON.stringify([peer,JSON.parse(store.teamCheckpoint(p.trial)!.body).board]);
  for(const text of [raw,secret.id,ref.traceId,'never-publish.py']) assert.ok(!exposed.includes(text),text);
});

test('T25 sharePublished keeps filenames, version IDs and contents off the manager and board',async t=>{
  const {run,store,p,book}=setup(t,true);
  const path='work/visible.txt',text='fictional-peer-only';
  let n=0,manager='',version='',shared='',received='';
  const result=await run(({context,request})=>{
    if(request.purpose==='management'){
      manager+=JSON.stringify(context);
      return tool('arrange',{op:'start',reason:'fixture'});
    }
    switch(++n){
      case 1:return tool('write_file',{path,text});
      case 2:
        version=JSON.parse(lastTool(context)).work.changes[0].version;
        return tool('publish_file',{version,path});
      case 3:
        shared=lastTool(context);
        return tool('signal',{kind:'end',reason:'fixture'});
      case 4:
        assert.ok(JSON.stringify(context).includes(version));
        assert.ok(!JSON.stringify(context).includes(text));
        return tool('published_files',{});
      case 5:{
        const [{branch,snapshot,version}]=JSON.parse(lastTool(context));
        return tool('published_files',{branch,snapshot,version});
      }
      case 6:
        received=JSON.parse(lastTool(context)).text;
        return tool('ctf_submit',{candidate:'synthetic'});
      default:throw new Error('Unexpected request');
    }
  });
  assert.equal(n,6,result.cause);
  assert.equal(received,text);
  const projection=manager+JSON.stringify(JSON.parse(store.teamCheckpoint(p.trial)!.body).board);
  assert.ok(manager && version && shared);
  for(const value of [path,text,version,JSON.parse(shared).snapshot,'publish_file','published_files'])
    assert.ok(!projection.includes(value),value);
  assert.equal(book.effects(p.job).filter(e=>e.work?.shared).length,1);
  assert.equal(book.effects(p.job).filter(e=>e.kind==='inherit_work').length,0);
});

for(const mode of ['withdrawn','revoked','clean','tampered'] as const)
test('T25 T49 sharePublished refuses withdrawn authority or crossing the isolation boundary / '+mode,async t=>{
  const {book,binding,workspace,memory,store,p,plan,createWorkspace}=setup(t,true,mode==='clean'?1:0);
  const {performWork}=await import('../src/runtime/work.js');
  const {TeamFiles}=await import('../src/team/work.js');
  const owner:Agent={role:'main',branch:binding.branch,session:'owner',worker:binding.worker};
  const manager:Agent={role:'management',branch:'manager',session:'manager',worker:'manager'};
  const proof=inspectWorkspace(workspace);
  book.enterSession(binding,owner,proof);
  const state=book.workState(binding,proof);
  const args={path:'work/selected',text:'temporary-publication'};
  book.beginEffect(binding,'write','write_file',args,state.head,owner);
  const r=await performWork(book,binding,workspace,'write','write_file',args,new AbortController().signal);
  const ref=memory.capture('write',{tool:'write_file',staged:true,name:'work/',version:state.versions[0]!,
    versions:state.versions,args,result:r.output,exit:'success'});
  assert.ok(book.endEffect(binding,'write',digest(r.output),r.change,{
    ...ref,exit:0,reason:null,publication:'committed'}));
  memory.reconcileWork('write');
  const input={path:args.path,version:JSON.parse(r.output).changes[0].version};
  const head=book.workState(binding,proof).head;
  book.beginEffect(binding,'share','publish_file',input,head,owner);
  const item=book.publishable(binding,owner,input);
  assert.deepEqual(book.readPublished(binding,owner,{}),[]);
  assert.ok(book.endEffect(binding,'share',digest(item),undefined,undefined,item));
  assert.deepEqual(book.readPublished(binding,owner,{}),[item]);
  book.leaveSession(binding,owner,'paused');
  book.enterSession(binding,manager);
  assert.throws(()=>book.readPublished(binding,manager,{}));
  assert.throws(()=>book.beginEffect(binding,'arrange','arrange',{inherit:item},undefined,manager));
  book.leaveSession(binding,manager,'ended');
  const target=createWorkspace(),targetProof=inspectWorkspace(target);
  const request={branch:item.branch,snapshot:item.snapshot,version:item.version};
  const source={branch:item.branch,snapshot:item.snapshot,versions:[item.version]};
  const peer:Agent={...owner,session:'new',branch:'new'};
  if(mode==='clean'){
    const next=book.cleanRoom(binding,'switch','manual',{workspace:targetProof,identity:p.identity,
      authorized:true,isolated:true,stopped:true,unsafe:false,handoff:'fixture',input:plan.first,
      team:{by:owner,revision:1}});
    assert.ok(next.accepted);
    peer.branch=next.binding.branch;
    book.enterSession(next.binding,peer,targetProof);
    assert.deepEqual(book.readPublished(next.binding,peer,{}),[]);
    assert.throws(()=>book.readPublished(next.binding,peer,request));
    assert.throws(()=>book.preparePublished(next.binding,peer,source));
    assert.throws(()=>book.readPublished(binding,owner,request));
    return;
  }
  book.enterSession(binding,peer,targetProof);
  const fresh=book.workState(binding,targetProof).head;
  assert.throws(()=>book.beginEffect(binding,'forged','inherit_work',{...source,versions:[]},fresh,peer));
  assert.throws(()=>book.beginEffect(binding,'all','inherit_work',{...source,versions:[item.version,'other']},fresh,peer));
  assert.throws(()=>book.solverWorkspace(binding,owner));
  assert.throws(()=>book.workState(binding,proof));
  if(mode==='tampered'){
    book.beginEffect(binding,'copy','inherit_work',source,fresh,peer);
    let saved=false;
    assert.equal(book.endEffect(binding,'copy','forged',{hash:'f'.repeat(64),bytes:0,save(){saved=true;}},
      {...ref,exit:0,reason:null,publication:'committed',inherited:source}),false);
    assert.equal(saved,false);
    assert.deepEqual(book.workState(binding,targetProof).head,fresh);
    return;
  }
  const calls=new Calls(book,binding,async()=>{throw new Error('No requests permitted');},now);
  try{
    const files=new TeamFiles(calls,memory,()=>[owner,peer]);
    assert.deepEqual(files.selected({},peer,target,memory),[item]);
    if(mode==='withdrawn')store.withdrawTrace(p.trial,ref.traceId,'fixture');
    else book.revoke(p.job,'main');
    assert.throws(()=>files.selected({},peer,target,memory));
    assert.throws(()=>files.selected(request,peer,target,memory));
    assert.throws(()=>files.selected({...request,inherit:true},peer,target,memory));
    assert.equal(book.effects(p.job).filter(e=>e.kind==='inherit_work').length,0);
  }finally{await calls.retire();}
});
