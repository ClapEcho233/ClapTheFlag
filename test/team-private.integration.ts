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

function privateScope() {
  const limits=effectiveLimits(config);
  const policy=teamPolicy(enabled,config,recipient);
  const plan=bindTeam(policy,config,note,price,limits,15000,15000,account);
  const base=scope(), quota={micros:account.capMicros};
  const p:Scope={...base,recipient,team:plan,taskHash:plan.task,features:features(config),flexibleOutput:true,
    estimateCurrency:account.currency,price,offlineWork:true,workIndex:true,
    limits:{...limits,cleanRoomRetries:0,maxRounds:settings.maxRounds,job:quota,batch:quota,global:quota},
    grants:plan.roles.map(({purpose})=>({purpose,role:roleFor[purpose],categories:[...categories],
      recipient,versions:plan.sources,revision:'synthetic',expires:base.solveAt}))};
  return {p,plan};
}

function setup(t:TestContext) {
  const {p,plan}=privateScope();
  const dir=mkdtempSync(join(tmpdir(),'private-team-'));
  const book=new Ledger(':memory:',now);
  const store=new EvidenceStore(':memory:',{now});
  const createWorkspace=()=>prepareWorkspace(book,p.job,dir,note.materials.map(m=>m.text),undefined,true);
  book.prepare(p.job);
  const workspace=createWorkspace();
  const binding=book.open(p,inspectWorkspace(workspace));
  book.checkpoint(binding,inspectWorkspace(workspace));
  const memory=new SolverMemory(store,{now,trialId:p.trial,jobId:p.job,workerId:binding.worker,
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
    const calls=new Calls(book,binding,provider(),now);
    let closed=false;
    try {
      return await executeTeam({calls,plan,memory,now,recovered,provider,task:note,workspace,createWorkspace,config,
        submit(){closed=true;return 'accepted';},receive:()=>closed,remaining:()=>1});
    } finally { await calls.retire(); }
  }
  return {run,p,plan,store,book,binding,memory,workspace,createWorkspace};
}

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
