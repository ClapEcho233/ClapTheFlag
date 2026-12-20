import assert from 'node:assert/strict';
import { test, type TestContext } from 'node:test';
import { chmodSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fauxAssistantMessage, fauxToolCall, type TranscriptContext } from '@earendil-works/pi-ai';
import { answer, lastTool, note, tool } from '../src/offline/fixtures.js';
import { runNote, type NoteOptions } from '../src/offline/run.js';
import { previewTeam, type TeamOptions } from '../src/team/plan.js';
import type { BoardState } from '../src/team/board.js';
import { previewOffline } from '../src/preview.js';
import { digest } from '../src/runtime/policy.js';
import { EvidenceStore } from '../src/evidence/store.js';
import { Ledger } from '../src/runtime/ledger.js';
import { tracePath } from '../src/runtime/trace.js';
import type { Supplier } from '../src/runtime/calls.js';
import { usage } from './runtime-lab.js';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { meetingJudge } from '../src/offline/judge.js';
import { example } from '../src/offline/team.js';

const team:TeamOptions={management:true,pages:true,planning:true,independent:true,solvers:1,requests:2,
  handoffSec:2,reviewSec:300,reviewMicros:300000,storageBytes:2_000_000};
const config={maxRounds:10,cleanRoomRetries:0,maxOutputTokens:512};
const pass=()=>tool('ctf_submit',{candidate:'B 室'});
const command=(op:string)=>tool('arrange',{op,reason:'fixture'});
const texts=(c:TranscriptContext)=>JSON.stringify(c.messages);
async function run(t:TestContext,supplier:Supplier,options:NoteOptions={},baseline=false) {
  const dir=mkdtempSync(join(tmpdir(),'team-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const file=join(dir,'evaluation.sqlite');
  const contexts:TranscriptContext[]=[];
  const r=await runNote(file,'accepted',{...(!baseline && {team}),config,...options,supplier:q=>{
    contexts.push(q.context);
    return supplier(q);
  }});
  assert.equal(r.blind,false);
  assert.equal(r.cleanup,'released');
  const book=new Ledger(file,Date.now,true);
  t.after(()=>book.close());
  const requests=book.attempts(r.jobId!).filter(x=>x.submitted);
  const events=readFileSync(tracePath(dir,r.trialId),'utf8').trim().split('\n').map(line=>JSON.parse(line));
  assert.equal(r.realPasses,0);
  return {r,requests,events,contexts,state:book.state(r.jobId!)};
}
const adviceTeam=(showAdvice?:boolean)=>({...team,requests:1,maxBranches:3,
  ...(showAdvice!==undefined && {showAdvice})});
const perspectiveTeam={...team,perspective:true,management:false,pages:false,planning:false,requests:1,showAdvice:true};
test('E1 perspective sends the original task once and only the Solver sees both its own notes and the opinion',async t=>{
  const preview=previewTeam(perspectiveTeam,config,note);
  assert.deepEqual(preview.roles.map(r=>r.purpose),['main','independent']);
  assert.deepEqual(preview.roles[1]!.tools,['advice']);
  assert.equal(preview.roles[0]!.tools.includes('signal'),false);
  let turn=0;
  const detail={finding:'Independent alternative',basis:'public note wording',verify:'test the later entry'};
  const {r,requests,contexts,events,state}=await run(t,({request})=>request.purpose==='independent'?
    tool('advice',detail):++turn<3?tool('ask_memory',{query:'unpublished deliberation'}):pass(),
    {now:()=>100,team:perspectiveTeam});
  assert.equal(r.outcome,'solved',r.reason);
  assert.deepEqual(requests.map(q=>q.purpose),['main','independent','main','main']);
  assert.equal(state.collaboration!.wakeups,0);
  assert.equal(events.filter(e=>e.name==='wake').length,0);
  assert.equal(contexts[1]!.messages.length,2);
  assert.deepEqual(requests[1]!.manifest.map(i=>i.category),['prompt','attachment','metadata']);
  assert.ok(requests[1]!.protectInput!>=preview.first);
  const consultation=texts(contexts[1]!);
  assert.ok(consultation.includes(note.prompt) && consultation.includes('确认改用'));
  assert.doesNotMatch(consultation,/unpublished deliberation|toolResult|board_read|compare|published_files/);
  assert.ok(texts(contexts[2]!).includes('unpublished deliberation'));
  for(const term of [...Object.values(detail),'author_opinion'])
    assert.deepEqual(contexts.flatMap((c,i)=>texts(c).includes(term)?[i]:[]),[2]);
});
test('E1 perspective fences a second request and rechecks independent authorization before dispatch',async t=>{
  for(const revoke of [false,true]){
    let turn=0;
    let calls!:Parameters<NonNullable<NoteOptions['onBind']>>[0]['calls'];
    let checked=false;
    const {requests,r}=await run(t,({request})=>request.purpose==='independent'?
      tool('advice',{finding:'idea',basis:'quoted entry',verify:'compare'}):
      ++turn===1?tool('ask_memory',{query:'private'}):pass(),{
      team:perspectiveTeam,now:()=>100,onBind:x=>{calls=x.calls;},probe:(phase,q)=>{
        if(q.purpose!=='independent')return;
        const {book,binding}=calls;
        if(revoke && phase==='reserved'){
          book.revoke(binding.job,'independent');
          checked=true;
        }else if(!revoke && phase==='settled'){
          const next=book.reserve(binding,{...q,action:'another consultation'});
          assert.ok(!next.ok && next.reason==='replay');
          assert.throws(()=>book.enterSession(binding,{...q.agent!,worker:'other',session:'other',branch:'other'}));
          checked=true;
        }
      }});
    assert.ok(checked);
    assert.equal(r.outcome,'solved',r.reason);
    assert.equal(r.usage.pending,0);
    assert.deepEqual(requests.map(q=>q.purpose),revoke?['main','main']:['main','independent','main']);
  }
});
test('E1 perspective never polls or retries on direct success, denied permissions, invalid replies or an exhausted round limit',async t=>{
  for(const mode of ['direct','denied','malformed','limited'] as const){
    let turn=0;
    const {requests,r}=await run(t,({request})=>request.purpose==='independent'?
      tool('advice',{finding:'missing required basis',verify:'check'}):
      mode==='direct' || ++turn>1?pass():tool('ask_memory',{query:'local'}),
      {team:perspectiveTeam,now:()=>100,...(mode==='denied' && {denied:['independent']}),
        ...(mode==='limited' && {config:{...config,maxRounds:1}})});
    assert.deepEqual(requests.map(q=>q.purpose),mode==='limited'||mode==='direct'?['main']:
      mode==='malformed'?['main','independent','main']:['main','main'],mode);
    if(mode!=='limited')assert.equal(r.outcome,'solved',mode);
  }
});
const adviceReply=()=>tool('advice',{finding:'advisory-finding',verify:'advisory-check'});
function adviceRun(t:TestContext,showAdvice?:boolean,options:NoteOptions={},reply=adviceReply) {
  let m=0,n=0;
  return run(t,({request:q})=>{
    const step=q.purpose==='management'?(++m===1?
      tool('consult',{mode:'planning',question:'compare readings',evidence:[]}):command('start')):
      q.purpose==='planning'?reply():++n===1?tool('signal',{kind:'end',reason:'done'}):
      n===2?tool('explore',{op:'list'}):pass();
    return {...step,usage:usage(n>1?5:q.input)};
  },{now:()=>100,team:adviceTeam(showAdvice),config:{...config,allowCompaction:true},...options});
}
test('E1 showAdvice delivers a verified reference to an opinion only once on an existing Solver request',async t=>{
  for(const flag of [undefined,false,true]){
    const {r,requests,contexts,events}=await adviceRun(t,flag);
    assert.equal(r.outcome,'solved',r.reason);
    assert.deepEqual(requests.map(q=>q.purpose),['main','management','management','planning','main','main']);
    assert.equal(events.filter(e=>e.name==='wake').length,1);
    assert.equal(events.filter(e=>e.type==='compaction_committed').length,0);
    assert.equal(r.usage.pending,0);
    assert.deepEqual(contexts.flatMap((c,i)=>texts(c).includes('advisory-check')?[i]:[]),flag?[4]:[]);
    if(flag) {
      const next=texts(contexts[4]!);
      assert.match(next,/advisory-finding/);
      assert.match(next,/author_opinion/);
      assert.match(next,/advice\//);
      for(const category of ['brief','output'])
        assert.ok(requests[4]!.manifest.some(m=>m.category===category && m.versions?.length===2));
    }
  }
});

test('E1 showAdvice skips an oversized opinion without compression or lost requests',async t=>{
  const reply=()=>tool('advice',{finding:'oversized-finding',verify:'a'.repeat(1_500)});
  const before=await adviceRun(t,false,{},reply);
  const large=await adviceRun(t,true,{},reply);
  const room=Math.floor((before.requests[5]!.upper.tokens+large.requests[4]!.upper.tokens)/2);
  const prior=before.requests.slice(0,4).reduce((n,q)=>n+q.input,0);
  assert.match(texts(large.contexts[4]!),/oversized-finding/);
  assert.ok(before.requests[5]!.upper.tokens<room && room<large.requests[4]!.upper.tokens);
  for (const limits of [{contextWindow:room},{maxTokens:prior+room}]) {
    const {r,requests,contexts,events}=await adviceRun(t,true,{config:{...config,...limits,allowCompaction:true}},reply);
    assert.equal(r.outcome,'solved',r.reason);
    assert.deepEqual(requests.map(q=>q.purpose),['main','management','management','planning','main','main']);
    assert.equal(events.filter(e=>e.type==='compaction_committed').length,0);
    assert.ok(contexts.every(c=>!texts(c).includes('oversized-finding')));
  }
});

test('E1 showAdvice is not acknowledged or sent after pre-dispatch revocation',async t=>{
  let n=0,revoked=false;
  let revoke:()=>void;
  const {r,requests,contexts}=await adviceRun(t,true,{
    onBind:({calls:{book,binding}})=>{revoke=()=>book.revoke(binding.job,'main');},
    probe:(phase,q)=>{
      if(phase==='reserved' && q.purpose==='main' && ++n===2){revoke();revoked=true;}
    }});
  assert.ok(revoked);
  assert.equal(r.outcome,'permission_error',r.reason);
  assert.deepEqual(requests.map(q=>q.purpose),['main','management','management','planning']);
  assert.ok(contexts.every(c=>!texts(c).includes('advisory-check')));
  assert.equal(r.usage.pending,0);
});

test('E1 showAdvice restores both optional messages on a confirmed unsent return',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'team-recovery-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const file=join(dir,'evaluation.sqlite'),mockJudge=meetingJudge();
  const options={team:{...adviceTeam(true),showResumption:true},config};
  const child=spawnSync(process.execPath,[fileURLToPath(new URL('./team-crash.js',import.meta.url)),file,
    JSON.stringify(mockJudge.identity),'advice',JSON.stringify(options)],{encoding:'utf8',timeout:15000});
  assert.equal(child.signal,'SIGKILL',child.stderr);
  const received:TranscriptContext[]=[];
  const r=await runNote(file,'accepted',{...options,mockJudge,
    recovery:{trialId:child.stdout.trim(),epoch:1,commandId:'restart'},
    supplier:({context})=>{received.push(context);return pass();}});
  assert.equal(r.blind,false);
  assert.equal(r.cleanup,'released');
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(received.length,1);
  assert.match(texts(received[0]!),/advisory-check/);
  assert.match(texts(received[0]!),/resumed/);
  assert.equal(r.usage.pending,0);
});

test('E1 showAdvice does not cross a clean-room boundary or append inside the new room',async t=>{
  let n=0,m=0;
  const {r,requests,contexts}=await run(t,({request})=>{
    if(request.purpose==='management')return ++m===1?
      tool('consult',{mode:'planning',question:'compare',evidence:[]}):command('start');
    if(request.purpose==='planning')return adviceReply();
    if(++n===1)return tool('request_clean_room',{});
    return n===2?tool('signal',{kind:'end',reason:'done'}):pass();
  },{team:adviceTeam(true),now:()=>100,config:{...config,cleanRoomRetries:1}});
  assert.equal(r.outcome,'solved',r.reason);
  assert.notEqual(requests[0]!.agent!.branch,requests[1]!.agent!.branch);
  assert.equal(requests.filter(q=>q.purpose==='planning').length,1);
  assert.ok(contexts.every(c=>!texts(c).includes('advisory-check')));
});

for(const indexed of [false,true])
test('E1 showAdvice corrects a delivered opinion and preserves manual subscriptions / indexed='+indexed,async t=>{
  let m=0,n=0,session='';
  const {r,requests,contexts,events}=await run(t,({request})=>{
    if(request.purpose==='management') {
      if(++m===1 || m===4)return tool('page_write',{id:'route',previous:m===1?0:1,title:'route',
        paragraphs:[{text:'revision '+m,basis:[]}],links:[],state:'active'});
      if(m===2)return tool('consult',{mode:'planning',question:'compare',evidence:[{id:'page/route',rev:1}]});
      return tool('arrange',{op:'resume',reason:'continue',session});
    }
    if(request.purpose==='planning')return adviceReply();
    session||=request.agent!.session;
    if(++n===2 && indexed)return tool('board_read',{});
    return n<3+Number(indexed)?tool('signal',{kind:'handoff',reason:'pause'}):pass();
  },{team:{...adviceTeam(true),showResumption:true},now:()=>100,config:{...config,maxSubmissions:3}});
  assert.equal(r.outcome,'solved',r.reason);
  const main=contexts.filter((_,i)=>requests[i]!.purpose==='main');
  assert.equal(main.length,3+Number(indexed));
  assert.match(texts(main[1]!),/advisory-check/);
  const last=texts(main.at(-1)!);
  assert.match(last,/notices/);
  assert.match(last,/advice\//);
  assert.match(last,/submissions/);
  assert.doesNotMatch(last,/advisory-check/);
  assert.equal(events.filter(e=>e.name==='wake').length,2);
  assert.equal(events.some(e=>e.type==='team_event' && e.kind==='invalidated' && e.session===session &&
    e.object.startsWith('advice/')),indexed);
});

for(const revised of [false,true])
test('E1 showAdvice checks the exact board dependency before delivery / revised='+revised,async t=>{
  let m=0,n=0;
  const page=(previous:number)=>tool('page_write',{id:'route',previous,title:'route',
    paragraphs:[{text:'revision '+previous,basis:[]}],links:[],state:'active'});
  const {r,requests,contexts}=await run(t,({request})=>{
    if(request.purpose==='management'){
      if(++m===1)return page(0);
      if(m===2)return tool('consult',{mode:'planning',question:'compare',evidence:[{id:'page/route',rev:1}]});
      if(m===3)return command('no_direction');
      if(m===4 && revised)return page(1);
      return command('start');
    }
    if(request.purpose==='planning')return adviceReply();
    return ++n===1?tool('signal',{kind:'end',reason:'done'}):pass();
  },{team:adviceTeam(true),now:()=>100});
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(requests.filter(q=>q.purpose==='planning').length,1);
  assert.equal(texts(contexts.at(-1)!).includes('advisory-check'),!revised);
});

for(const revised of [false,true])
test('E1 showAdvice rechecks the contested revision separately from the counterexample / revised='+revised,async t=>{
  let m=0,n=0,k=0,source:{id:string;rev:number},opinion:{id:string;rev:number};
  const page=(id:string,previous:number)=>tool('page_write',{id,previous,title:'caption order',
    paragraphs:[{text:previous?'updated order':'original order',basis:[]}],links:[],state:'active'});
  const {r,requests,contexts,events}=await run(t,({request,context})=>{
    if(request.purpose==='management'){
      const input=JSON.parse(String(context.messages[1]!.content));
      if(++m===1){
        const {id,rev}=input.index[0];
        source={id,rev};
        return page('captions',0);
      }
      if(m===3){
        opinion=input.consultations[0].answer;
        return revised?page('captions',1):page('unrelated',0);
      }
      return command(m>4?'wait':'start');
    }
    if(request.purpose==='independent')return ++k===1?
      tool('compare',{preliminary:'Check the source text'}):adviceReply();
    switch(++n){
      case 1:return answer('done');
      case 2:return tool('board_read',{id:'page/captions'});
      case 3:return {reply:fauxAssistantMessage([
        fauxToolCall('dispute',{target:{id:'page/captions',rev:1},reason:'compare lines',evidence:[source]}),
        fauxToolCall('signal',{kind:'end',reason:'done'})],{stopReason:'toolUse'})};
      case 4:return tool('board_read',{id:opinion.id});
      case 5:return tool('board_read',opinion);
      default:return pass();
    }
  },{team:adviceTeam(true),now:()=>100});
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(k,2);
  const reads=contexts.filter((_,i)=>requests[i]!.purpose==='independent');
  assert.doesNotMatch(texts(reads[0]!),/page\/captions|original order|compare lines/);
  assert.match(texts(reads[1]!),/original order/);
  assert.deepEqual(JSON.parse(lastTool(reads[1]!)).evidence,[source!]);
  const main=contexts.filter((_,i)=>requests[i]!.purpose==='main');
  assert.equal(main.length,6);
  assert.equal(texts(main[3]!).includes('advisory-finding'),!revised);
  assert.equal(texts(main[3]!).includes('advisory-check'),!revised);
  assert.equal(events.filter(e=>e.type==='team_delivery'&&e.advice?.automatic).length,revised?0:1);
  assert.equal(lastTool(main[4]!).includes('advisory-check'),!revised);
  const [historical]=JSON.parse(lastTool(main[5]!));
  assert.equal(historical.pending,revised);
  assert.equal(historical.paragraphs[0].text,'advisory-check');
  assert.deepEqual(historical.paragraphs[0].basis,[source!,{id:'page/captions',rev:1}]);
});

for(const full of [false,true])
test('E1 showAdvice distinguishes an index from a full delivered read / full='+full,async t=>{
  let m=0,n=0,k=0,snapshot:()=>BoardState;
  const {r,requests,contexts}=await run(t,({request})=>{
    if(request.purpose==='management')return ++m<3?
      tool('consult',{mode:'planning',question:'compare '+m,evidence:[]}):command('start');
    if(request.purpose==='planning')return tool('advice',{finding:'option '+(++k),verify:'verify '+k});
    if(++n===1)return tool('signal',{kind:'end',reason:'done'});
    if(n===2)return tool('board_read',full?{id:snapshot().records.findLast(r=>r.kind==='advice')!.id}:{});
    return n===3?tool('explore',{op:'list'}):pass();
  },{team:adviceTeam(true),now:()=>100,onBind:({memory,trialId})=>{
    snapshot=()=>JSON.parse(memory.store.teamCheckpoint(trialId)!.body).board;
  }});
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(k,2);
  const main=contexts.filter((_,i)=>requests[i]!.purpose==='main');
  const appended=main.map(c=>c.messages.filter(x=>x.role==='user' && String(x.content).includes('verify ')).length);
  assert.deepEqual(appended,[0,1,full?0:1,0]);
  assert.equal(texts(main[2]!).split('verify 2').length,2);
});

test('E1 disabled is identical to absent, standby adds no request before immediate acceptance',async t=>{
  const absent=await run(t,pass,{team:false});
  const original=await run(t,pass,{},true);
  const enabled=await run(t,pass);
  assert.deepEqual(absent.contexts,original.contexts);
  assert.equal(absent.state.plan.team,undefined);
  assert.ok(!absent.events.some(e=>e.type==='collaboration'));
  assert.ok(!texts(absent.contexts[0]!).includes('arrange'));
  for (const result of [absent,enabled]) {
    assert.equal(result.r.outcome,'solved');
    assert.deepEqual(result.requests.map(r=>r.purpose),['main']);
  }
  assert.equal(enabled.state.plan.team?.first,enabled.requests[0]?.input);
  assert.equal(enabled.events.filter(e=>e.name==='standby').length,1);
});

for (const mode of ['empty','wait','no_direction','fault','timeout','denied','exact'] as const)
  test('E1 all solvers stop / '+mode+' / exactly one successor actually dispatched',async t=>{
    let n=0,clock=100;
    const limit=previewTeam(team,config,note).first+config.maxOutputTokens;
    const {requests,r,events,state}=await run(t,({request})=>{
      if (request.purpose==='main') return {...(++n===1?answer('没有思路'):pass()),usage:usage(5)};
      if (request.purpose==='management') {
        if (mode==='timeout') clock+=2000;
        if (mode==='fault') return {...answer(''),transient:'unavailable',usage:usage(10)};
        if (mode==='wait'||mode==='no_direction') return command(mode);
      }
      return answer('无建议');
    },{now:()=>clock,...(mode==='exact' && {config:{...config,maxTokens:limit+5}}),
      ...(mode==='denied' && {denied:['management']})});
    assert.equal(r.outcome,'solved',r.reason);
    assert.equal(state.rounds,2);
    const main=requests.filter(r=>r.purpose==='main');
    assert.equal(main.length,2);
    assert.notEqual(main[0]!.agent?.session,main[1]!.agent?.session);
    assert.equal(main[0]!.agent?.worker,main[1]!.agent?.worker);
    assert.equal(events.filter(e=>e.name==='continued').length,1);
    assert.equal(events.find(e=>e.name==='continued').requestId,main[1]!.id);
    if (mode==='denied' || mode==='exact') assert.equal(requests.length,2);
    if (mode==='no_direction') {
      assert.deepEqual(requests.map(r=>r.purpose),['main','management','independent','management','main']);
      assert.equal(r.usage.byPurpose.find(x=>x.purpose==='independent')?.requests,1);
    }
  });

test('E1 no continuation past global hard stops or unknown main usage',async t=>{
  for (const [options,reason] of [[{maxRounds:1},'round_limit'],[{maxSubmissions:0},'completed']] as const) {
    const {r,requests}=await run(t,()=>answer('done'),{config:{...config,...options}});
    assert.equal(r.reason,reason);
    assert.equal(requests.length,1);
  }
  const unknown=await run(t,()=>({...answer('done'),usage:null}));
  assert.equal(unknown.r.outcome,'metering_error');
  assert.equal(unknown.requests.length,1);
  assert.equal(unknown.requests[0]!.stage,'pending_reconciliation');
  const fault=await run(t,()=>({...answer(''),transient:'busy',usage:usage()}));
  assert.equal(fault.r.outcome,'provider_error');
  assert.equal(fault.requests.length,1);
});

test('E1 history preserves complete paired tools and the requested immutable text version',async t=>{
  let turn=0,artifact='';
  const {r,contexts,requests}=await run(t,({context})=>{
    switch (++turn) {
      case 1:return {reply:fauxAssistantMessage([fauxToolCall('publish',{name:'data',previous:0,content:'early-detail'}),
        fauxToolCall('publish',{name:'data',previous:1,content:'late-detail'})],{stopReason:'toolUse'})};
      case 2:artifact=JSON.parse(lastTool(context)).id;return tool('board_read',{id:artifact,rev:1});
      case 3:return lastTool(context).includes('early-detail')?pass():answer('missing');
      default:return answer('done');
    }
  },{config:{...config,maxRounds:3}});
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(requests.length,3);
  assert.equal(contexts[2]!.messages.filter(m=>m.role==='toolResult' && m.toolName==='publish').length,2);
  assert.ok(!lastTool(contexts[2]!).includes('late-detail'));
});

for (const mode of ['off','peer','clean','stale','inferred'] as const)
test('T37 T49 E1 only a current approved fact can cross a team boundary / '+mode,async t=>{
  const src=note.materials[0]!;
  const citation={name:src.name,version:digest([src.name,src.text]),field:'result',start:0,end:12,quote:'拟用 A 室'};
  const settings={...team,...(mode!=='off' && {shareFacts:true})};
  let n=0,m=0,id='',index:unknown,read:unknown;
  const {r,requests,contexts,events}=await run(t,({request,context})=>{
    if(request.purpose==='management') {
      if(++m===1) {
        index=JSON.parse(String(context.messages[1]!.content)).index;
        if(mode==='peer')return tool('evidence_read',{id:'fact/'+id,rev:1,citation:0});
      } else read=JSON.parse(lastTool(context));
      return command('start');
    }
    switch(++n){
      case 1:return tool('propose_note',mode==='inferred'?{kind:'note',assertion:'private interpretation',
        topic:'route',citations:[]}:{kind:'observe',citation});
      case 2:{
        const entry=JSON.parse(lastTool(context));
        id=entry.id;
        if(mode!=='off')return tool('share_fact',{id,rev:entry.rev+Number(mode==='stale')});
        return tool('signal',{kind:'end',reason:'done'});
      }
      case 3:
        if(mode==='off')return pass();
        return mode==='clean'?tool('request_clean_room',{}):tool('signal',{kind:'end',reason:'done'});
      case 4:return pass();
      default:throw new Error('unexpected');
    }
  },{team:settings,config:{...config,cleanRoomRetries:1}});
  assert.equal(r.outcome,'solved',r.reason);
  assert.ok(id);
  const first=texts(contexts[0]!);
  assert.equal(first.includes('share_fact'),mode!=='off');
  assert.equal(first.includes('evidence_read'),mode!=='off');
  const final=texts(contexts.at(-1)!);
  if (mode==='peer'||mode==='clean'){
    const shared=events.find(e=>e.type==='team_tool'&&e.name==='share_fact');
    assert.equal(JSON.parse(shared.result.content[0].text).rev,2);
    // Only the author can continue its original, unchanged tool transcript.
    assert.ok(contexts[2]!.messages.some(m=>m.role==='toolResult' && m.toolName==='propose_note'));
    assert.ok(contexts[2]!.messages.some(m=>m.role==='toolResult' && m.toolName==='share_fact'));
    assert.ok(texts(contexts[2]!).includes('fact/'+id));
    assert.ok(!contexts.at(-1)!.messages.some(m=>m.role==='toolResult' && m.toolName==='propose_note'));
    assert.ok(final.includes(id));
    if(mode==='clean')assert.equal(requests.at(-1)!.epoch,2);
    else {
      assert.ok(JSON.stringify(index).includes('fact/'+id));
      assert.deepEqual((read as {quote:string}).quote,citation.quote);
      assert.doesNotMatch(JSON.stringify(read),/确认改用/);
    }
  } else {
    assert.ok(!JSON.stringify(index).includes(id));
    assert.ok(!final.includes(id));
    assert.doesNotMatch(final,/private interpretation/);
  }
});

test('E1 resume a paused Solver without changing session or duplicating submission',async t=>{
  let n=0;
  const {r,requests,contexts}=await run(t,({request,context})=>{
    if (request.purpose==='management') {
      const x=JSON.parse(String(context.messages[1]!.content)).solvers[0];
      return tool('arrange',{op:'resume',session:x.session,reason:'continue'});
    }
    return ++n===1?tool('signal',{kind:'handoff',reason:'pause here'}):pass();
  });
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(requests[0]?.agent?.session,requests.at(-1)?.agent?.session);
  assert.match(texts(contexts.at(-1)!),/pause here/);
});

const resumedTeam=(showResumption?:boolean)=>({...team,maxBranches:1,requests:1,
  ...(showResumption!==undefined && {showResumption})});
const markerBytes=(role:string)=>Buffer.byteLength(','+JSON.stringify({
  role:'user',timestamp:0,content:JSON.stringify({resumed:true,role}),
}));
function marker(c:TranscriptContext){
  const found=c.messages.filter(m=>m.role==='user' && typeof m.content==='string' && m.content.includes('"resumed":true'));
  if(!found.length)return '';
  assert.equal(found.length,1);
  assert.equal(found[0],c.messages.at(-1));
  const {role}=JSON.parse(String(found[0]!.content));
  assert.deepEqual(found[0],{role:'user',timestamp:0,content:JSON.stringify({resumed:true,role})});
  return role;
}

for(const enabled of [undefined,false,true])test('E1 showResumption marks only the first decision of each resumed session / '+enabled,async t=>{
  let n=0,m=0,session='';
  const {r,requests,contexts,state}=await run(t,({request})=>{
    if(request.purpose==='planning')return tool('advice',{finding:'check',verify:'open source'});
    if(request.purpose==='management'){
      if(++m===1)return tool('board_read',{});
      if(m===3)return tool('consult',{mode:'planning',question:'check',evidence:[]});
      return tool('arrange',{op:'resume',session,reason:'resume'});
    }
    session||=request.agent!.session;
    if(++n===1 || n===3)return tool('signal',{kind:'handoff',reason:'pause'});
    return n===5?pass():tool('board_read',{});
  },{now:()=>100,team:resumedTeam(enabled)});
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(state.rounds,5);
  assert.deepEqual(requests.map(q=>q.purpose),['main','management','management','main','main',
    'management','management','planning','main','main']);
  assert.deepEqual(contexts.map(marker),enabled?['','','','main','','management','','','main','']:Array(10).fill(''));
});

for(const revoked of [false,true])test('E1 showResumption requires an authorized same-session control resume / revoked='+revoked,async t=>{
  let n=0,paused=false;
  const {r,requests,contexts}=await run(t,()=>++n===3?pass():tool('board_read',{}),{
    team:resumedTeam(true),onBoundary:({control})=>{if(!paused)control.pause('pause');},
    onPaused:({control,calls:{book,binding}})=>{
      paused=true;
      if(revoked)book.revoke(binding.job,'main');
      control.resume('resume');
    }});
  assert.ok(paused);
  assert.equal(r.outcome,revoked?'permission_error':'solved',r.reason);
  assert.deepEqual(requests.map(q=>q.epoch),revoked?[1]:[1,2,2]);
  assert.deepEqual(contexts.map(marker),revoked?['']:['','main','']);
});

test('E1 showResumption excludes fresh successors, clean rooms and both private histories',async t=>{
  let n=0;
  const {r,requests,contexts}=await run(t,({request})=>{
    if(request.purpose==='management')return command('start');
    if(++n===1)return answer('finished');
    if(n===2)return tool('request_clean_room',{});
    return n===3?tool('board_read',{}):pass();
  },{team:{...resumedTeam(true),maxBranches:3},config:{...config,cleanRoomRetries:1}});
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(new Set(requests.filter(q=>q.purpose==='main').map(q=>q.agent!.session)).size,3);
  assert.deepEqual(contexts.map(marker),Array(requests.length).fill(''));
});

test('E1 T07 showResumption cannot displace the last affordable main decision or grow the window',async t=>{
  const play=(enabled:boolean,limits:NoteOptions['config']={})=>{
    let n=0;
    const pause={...fauxToolCall('signal',{kind:'handoff',reason:'pause'}),id:'pause'};
    return run(t,()=>({reply:++n===1?fauxAssistantMessage(pause,{stopReason:'toolUse'}):pass().reply,usage:usage(5)}),
      {team:resumedTeam(enabled),now:()=>100,denied:['management'],config:{...config,...limits}});
  };
  const before=await play(false);
  assert.equal(before.r.outcome,'solved',before.r.reason);
  // Pi's faux API identifier and duration vary. Check the actual request
  // on both sides of the limit instead of comparing two random IDs.
  const bytes=markerBytes('main');
  const room=before.requests[1]!.upper.tokens+Math.floor(bytes/2);
  for(const limits of [{maxTokens:room+5},{contextWindow:room}]){
    const {r,requests,contexts}=await play(true,limits);
    assert.equal(r.outcome,'solved',r.reason);
    const actual=requests[1]!.upper.tokens;
    assert.ok(actual<=room && actual+bytes>room);
    assert.deepEqual(contexts.map(marker),['','']);
  }
});

test('E1 T07 showResumption preserves the paused Solver reservation on a second manager wake',async t=>{
  const play=(enabled:boolean,maxTokens:number)=>{
    let n=0,session='';
    return run(t,({request})=>{
      session||=request.agent!.session;
      const next=request.purpose==='management'?fauxToolCall('arrange',{op:'resume',session,reason:'resume'}):
        ++n<3?fauxToolCall('signal',{kind:'handoff',reason:'pause'}):undefined;
      return {reply:next?fauxAssistantMessage({...next,id:request.action},{stopReason:'toolUse'}):pass().reply,usage:usage(5)};
    },{team:resumedTeam(enabled),now:()=>100,config:{...config,maxTokens}});
  };
  const before=await play(false,50_000);
  const second=before.requests[3]!;
  assert.equal(second.purpose,'management');
  const bytes=markerBytes('management');
  const budget=3*5+second.upper.tokens+second.protectInput!+config.maxOutputTokens+Math.floor(bytes/2);
  const {r,contexts,requests}=await play(true,budget);
  assert.equal(r.outcome,'solved',r.reason);
  assert.deepEqual(requests.map(q=>q.purpose),['main','management','main','management','main']);
  const actual=3*5+requests[3]!.upper.tokens+requests[3]!.protectInput!+config.maxOutputTokens;
  assert.ok(actual<=budget && actual+bytes>budget);
  assert.equal(marker(contexts[3]!), '');
});

test('E1 T42 showResumption marks a return, never the fork, retained history or Pi summaries',async t=>{
  let n=0,session='';
  const {r,requests,contexts}=await run(t,({context,request})=>{
    if(request.purpose==='compression')return {...answer('brief'),usage:usage(5)};
    if(++n===1)return tool('explore',{op:'checkpoint'});
    if(n===2)return tool('explore',{op:'fork',checkpoint:JSON.parse(lastTool(context)).id});
    if(n===3)return tool('explore',{op:'list'});
    if(n===4){
      session=JSON.parse(lastTool(context)).paused[0].session;
      return tool('explore',{op:'return',session});
    }
    return n<=9?largeBoardTurn():pass();
  },{now:()=>100,team:{...resumedTeam(true),maxBranches:2,reviewMicros:5_000_000},
    config:{...config,allowCompaction:true,maxRounds:12,maxTokens:8_000_000}});
  assert.equal(r.outcome,'solved',r.reason);
  assert.notEqual(requests[2]!.agent!.session,session);
  assert.equal(requests[4]!.agent!.session,session);
  assert.ok(requests.some(q=>q.purpose==='compression'));
  assert.deepEqual(contexts.map(marker),contexts.map((_,i)=>i===4?'main':''));
  assert.ok(contexts.every((c,i)=>i===4 || !texts(c).includes('resumed')));
});

test('E1 showResumption keeps required corrections and submission status ahead of the marker',async t=>{
  let n=0,m=0,session='';
  const {r,requests,contexts}=await run(t,({request})=>{
    if(request.purpose==='management'){
      if(++m===1 || m===3)return tool('page_write',{id:'draft',previous:m===1?0:1,title:'draft',
        paragraphs:[{text:'revision '+m,basis:[]}],links:[],state:'active'});
      return tool('arrange',{op:'resume',session,reason:'check'});
    }
    session||=request.agent!.session;
    if(++n===1 || n===3)return tool('signal',{kind:'handoff',reason:'pause'});
    return n===5?pass():tool('board_read',{id:'page/draft'});
  },{now:()=>100,team:resumedTeam(true),config:{...config,maxSubmissions:3}});
  assert.equal(r.outcome,'solved',r.reason);
  const current=contexts.filter((_,i)=>requests[i]!.purpose==='main')[3]!;
  assert.equal(marker(current),'main');
  const preceding=current.messages.slice(0,-1).filter(x=>x.role==='user').map(x=>String(x.content));
  assert.ok(preceding.some(s=>s.includes('"submissions"')));
  assert.ok(preceding.some(s=>s.includes('"notices"') && s.includes('page/draft')));
  assert.equal(marker(contexts.at(-1)!), '');
});

for (const mode of ['revised','unchanged','ended'] as const)
test('E1 a pending board read follows only its submitted session / '+mode,async t=>{
  let n=0,m=0,session='',before:BoardState|undefined,after:BoardState|undefined;
  let snapshot:()=>BoardState;
  const page=(previous:number)=>tool('page_write',{id:'route',previous,title:'route',
    paragraphs:[{text:previous?'updated-result':'earlier-result',basis:[]}],links:[],state:'active'});
  const {r,requests,contexts}=await run(t,({request})=>{
    if(request.purpose==='management'){
      if(++m===1)return page(0);
      if(m===3 && mode==='revised')return page(1);
      if(m>2)before=snapshot();
      return mode==='ended' && m>2 ? command('start') : tool('arrange',{op:'resume',session,reason:'continue'});
    }
    if(++n===1){
      session=request.agent!.session;
      return tool('signal',{kind:'handoff',reason:'prepare a page'});
    }
    if(n===2)return {reply:fauxAssistantMessage([
      fauxToolCall('board_read',{id:'page/route'}),
      fauxToolCall('signal',{kind:mode==='ended'?'end':'handoff',reason:'check the page'}),
    ],{stopReason:'toolUse'})};
    after=snapshot();
    return pass();
  },{onBind:({memory,trialId})=>{snapshot=()=>JSON.parse(memory.store.teamCheckpoint(trialId)!.body).board;}});
  assert.equal(r.outcome,'solved',r.reason);
  const reads=(b:BoardState)=>b.consumed.filter(u=>u.session===session && u.item.id==='page/route');
  assert.deepEqual(reads(before!),[]);
  assert.deepEqual(before!.notices.filter(u=>u.session===session),[]);
  const last=contexts.at(-1)!;
  assert.equal(requests.at(-1)!.agent!.session===session,mode!=='ended');
  assert.equal(texts(last).includes('earlier-result'),mode!=='ended');
  const item={id:'page/route',rev:1};
  assert.deepEqual(reads(after!),mode==='ended'?[]:[{session,item}]);
  const notices=last.messages.flatMap(x=>x.role==='user'?JSON.parse(String(x.content)).notices??[]:[]);
  assert.deepEqual(notices,mode==='revised'?[{session,item,cause:item}]:[]);
  assert.deepEqual(after!.notices.filter(u=>u.session===session),notices.map((n:object)=>({...n,delivered:true})));
});

for(const revoked of [false,true])
test('E1 a paused evidence read requires actual delivery after rebinding / revoked='+revoked,async t=>{
  const {name,text}=note.materials[0]!;
  const citation={name,version:digest([name,text]),field:'result',start:0,end:12,quote:'拟用 A 室'};
  let n=0,id='',paused=false;
  const snapshots:BoardState[]=[];
  const {r,requests,contexts}=await run(t,({context})=>{
    switch(++n){
      case 1:return tool('propose_note',{kind:'observe',citation});
      case 2:{
        const fact=JSON.parse(lastTool(context));
        id='fact/'+fact.id;
        return tool('share_fact',{id:fact.id,rev:fact.rev});
      }
      case 3:return tool('evidence_read',{id,rev:1,citation:0});
      default:return pass();
    }
  },{team:{...team,shareFacts:true},
    onBoundary:({control})=>{if(n===3)control.pause('pause');},
    observe:({memory,trialId})=>snapshots.push(JSON.parse(memory.store.teamCheckpoint(trialId)!.body).board),
    onPaused:({control,calls:{book,binding}})=>{
      paused=true;
      if(revoked)book.revoke(binding.job,'main');
      control.resume('resume');
    }});
  assert.ok(paused);
  assert.equal(r.outcome,revoked?'permission_error':'solved',r.reason);
  const session=requests[0]!.agent!.session;
  const reads=snapshots.map(b=>b.consumed.filter(x=>x.session===session && x.item.id===id));
  assert.deepEqual(reads,revoked?[[]]:[[],[{session,item:{id,rev:1}}]]);
  assert.deepEqual(requests.map(x=>x.epoch),revoked?[1,1,1]:[1,1,1,2]);
  if(!revoked)assert.equal(JSON.parse(lastTool(contexts.at(-1)!)).quote,citation.quote);
});

test('E1 control pause fences the old epoch and resumes the checked transcript',async t=>{
  let n=0,paused=false;
  const {r,requests}=await run(t,()=>++n===1?tool('board_read',{}):pass(),{
    onBoundary:({control})=>{if (!paused) control.pause('pause');},
    onPaused:({control})=>{paused=true;control.resume('resume');},
  });
  assert.ok(paused);
  assert.equal(r.outcome,'solved',r.reason);
  assert.deepEqual(requests.map(x=>x.epoch),[1,2]);
  assert.equal(requests[0]?.agent?.session,requests[1]?.agent?.session);
});

test('E1 pre-comparison index and direct reads hide authored interpretations in publications',async t=>{
  let n=0,m=0;
  let source:{id:string;rev:number},target:{id:string;rev:number};
  const {requests,contexts,r}=await run(t,({request,context})=>{
    if (request.purpose==='management') return command('start');
    if (request.purpose==='independent') {
      if (++m===1) return tool('board_read',target);
      if (m===2) return tool('compare',{preliminary:'first check'});
      return tool('advice',{finding:'inconclusive',verify:'repeat'});
    }
    switch (++n) {
      case 1:return tool('board_read',{});
      case 2:{
        const {id,rev}=JSON.parse(lastTool(context))[0];
        source={id,rev};
        return tool('publish',{name:'private-ranking',previous:0,content:'private-theory'});
      }
      case 3:{
        const {id,rev}=JSON.parse(lastTool(context));
        target={id,rev};
        return {reply:fauxAssistantMessage([
          fauxToolCall('dispute',{target,reason:'other-hypothesis',evidence:[source]}),
          fauxToolCall('signal',{kind:'end',reason:'done'})],{stopReason:'toolUse'})};
      }
      default:return pass();
    }
  });
  const reads=contexts.filter((_,i)=>requests[i]!.purpose==='independent');
  assert.equal(r.outcome,'solved');
  assert.equal(reads.length,3);
  assert.doesNotMatch(texts(reads[0]!),/private-ranking|private-theory|other-hypothesis/);
  assert.deepEqual(JSON.parse(lastTool(reads[1]!)),[]);
  assert.match(texts(reads[2]!),/private-theory/);
});

test('E1 contested interpretation: independent first read, pinned counterexample and successor',async t=>{
  let mains=0,managers=0,checks=0;
  let source:{id:string;rev:number};
  const {r,requests,contexts,events}=await run(t,({context,request})=>{
    if (request.purpose==='management') {
      ++managers;
      if (managers===1) {
        source=JSON.parse(String(context.messages[1]!.content)).index[0];
        return tool('page_write',{id:'trial',previous:0,title:'ranking-red',
          paragraphs:[{text:'timeout-means-false',basis:[{id:source.id,rev:source.rev}]}],links:[],state:'active'});
      }
      if (managers===2) return command('start');
      return command('wait');
    }
    if (request.purpose==='independent') {
      if (++checks===1) return tool('compare',{preliminary:'timeout is inconclusive'});
      return tool('advice',{finding:'still possible',verify:'repeat the observation'});
    }
    switch (++mains) {
      case 1:return answer('done');
      case 2:return tool('board_read',{id:'page/trial'});
      case 3:{
        const dispute={target:{id:'page/trial',rev:1},reason:'alternative-blue',evidence:[{id:source.id,rev:source.rev}]};
        return {reply:fauxAssistantMessage([fauxToolCall('dispute',dispute),fauxToolCall('dispute',dispute),
          fauxToolCall('signal',{kind:'end',reason:'done'})],{stopReason:'toolUse'})};
      }
      case 4:return tool('board_read',{query:'alternative-blue'});
      case 5:return JSON.parse(lastTool(context)).some((row:{kind:string})=>row.kind==='dispute')?pass():answer('missing');
      default:return answer('done');
    }
  },{config:{...config,maxRounds:5}});
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(checks,2);
  const reads=contexts.filter((_,i)=>requests[i]!.purpose==='independent');
  assert.doesNotMatch(texts(reads[0]!),/ranking-red|timeout-means-false|alternative-blue/);
  assert.match(texts(reads[1]!),/alternative-blue/);
  assert.match(texts(reads[1]!),/timeout-means-false/);
  assert.equal(events.filter(e=>e.name==='consultation').length,1);
  assert.equal(events.filter(e=>e.name==='continued').length,2);
  assert.equal(new Set(requests.filter(x=>x.purpose==='management').map(x=>x.agent!.session)).size,1);
  assert.equal(statefulManagerCount(contexts,requests.map(r=>r.purpose))>0,true);
});
function statefulManagerCount(contexts:TranscriptContext[],purposes:string[]) {
  return contexts.filter((c,i)=>purposes[i]==='management' && c.messages.some(m=>m.role==='toolResult' && m.toolName==='page_write')).length;
}

test('E1 parallel workers compete for one registration and never replenish a still active solver',async t=>{
  let first='', primary=0,other=0;
  let started!:()=>void;
  const ready=new Promise<void>(resolve=>{started=resolve;});
  const {r,requests,events}=await run(t,async({request})=>{
    if (request.purpose==='management') return command('start');
    const s=request.agent!.session;
    first||=s;
    if (s===first) {
      if (++primary===1) return tool('signal',{kind:'help',reason:'another check'});
      if (primary===2) {
        await Promise.race([ready,new Promise<void>(resolve=>setTimeout(resolve,500).unref())]);
        return tool('ctf_submit',{candidate:'unconfirmed-1'});
      }
      return answer('stop');
    }
    if (++other===1) {started();return tool('ctf_submit',{candidate:'unconfirmed-2'});}
    return answer('stop');
  },{team:{...team,solvers:2,requests:3},config:{...config,maxSubmissions:1}});
  assert.equal(r.outcome,'unsolved',r.reason);
  assert.equal(r.submissions.length,1);
  assert.equal(r.submissionBudget?.remaining,0);
  assert.equal(new Set(requests.filter(x=>x.purpose==='main').map(x=>x.agent?.worker)).size,2);
  for(const q of requests) {
    const row=events.find(e=>e.type==='request' && e.requestId===q.id);
    assert.equal(row.branchId,q.agent!.branch);
    assert.equal(row.roundId,q.action);
    const response=events.find(e=>e.type==='response' && e.requestId===q.id);
    assert.equal(response.branchId,q.agent!.branch);
    assert.equal(response.roundId,q.action);
  }
  assert.equal(events.filter(e=>e.name==='continued').length,0);
  assert.equal(events.filter(e=>e.type==='submission').length,1);
});

test('E1 advisory context receives no solver capabilities and cannot submit or change a page',async t=>{
  let n=0,asked=0;
  const {r,requests,contexts,events}=await run(t,({request})=>{
    if (request.purpose==='main') return ++n===1?answer('end'):pass();
    if (request.purpose==='management') return ++asked===1?
      tool('consult',{mode:'planning',question:'what else?',evidence:[]}):command('wait');
    return {reply:fauxAssistantMessage([fauxToolCall('ctf_submit',{candidate:'forbidden'}),
      fauxToolCall('page_write',{id:'forbidden'}),fauxToolCall('advice',{finding:'possible',verify:'check'})],{stopReason:'toolUse'})};
  });
  assert.equal(r.outcome,'solved',r.reason);
  const index=requests.findIndex(x=>x.purpose==='planning');
  assert.ok(index>=0);
  assert.doesNotMatch(texts(contexts[index]!),/ctf_submit|page_write|arrange/);
  assert.equal(events.filter(e=>e.name==='consulted' && e.status==='answered').length,1);
  assert.equal(events.filter(e=>e.type==='submission').length,1);
});

for (const valid of [true,false]) test('E1 management deferral must have a nonempty reason / '+valid,async t=>{
  let n=0,m=0;
  const {r,events}=await run(t,({request,context})=>{
    if(request.purpose==='main')return ++n===1?answer('end'):pass();
    if(++m>1)return command('start');
    const {changes}=JSON.parse(String(context.messages[1]!.content));
    return tool('arrange',{op:'wait',reason:valid?'later':'  ',defer:[changes[0].seq]});
  });
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(m,valid?1:2);
  assert.equal(!!events.find(e=>e.type==='team_tool' && e.name==='arrange')?.result.isError,!valid);
});

for (const stage of ['boundary','expired','unknown','assigned','arranged','acknowledged','transferred','clean','switched']) test('E1 SIGKILL recovery / '+stage,async t=>{
  const clean=stage==='clean'||stage==='switched';
  const transfer=['arranged','acknowledged','transferred'].includes(stage);
  const dir=mkdtempSync(join(tmpdir(),'team-recovery-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const file=join(dir,'evaluation.sqlite');
  const mockJudge=meetingJudge();
  const child=spawnSync(process.execPath,[fileURLToPath(new URL('./team-crash.js',import.meta.url)),file,
    JSON.stringify(mockJudge.identity),stage==='expired'?'boundary':stage],{encoding:'utf8',timeout:15000});
  assert.equal(child.signal,'SIGKILL',child.stderr);
  const trialId=child.stdout.trim();
  const received:TranscriptContext[]=[];
  const r=await runNote(file,'accepted',{...example(transfer?'inherit':clean?'clean':'handoff'),mockJudge,
    ...(stage==='expired'&&{now:()=>Date.now()+5_000_000}),
    recovery:{trialId,epoch:clean?2:1,commandId:'restart'},supplier:({context})=>{
      received.push(context);
      return transfer && received.length===1?tool('read_file',{path:'work/extract'}):pass();
    }});
  assert.equal(r.blind,false);
  assert.equal(r.cleanup,'released');
  if (stage==='expired') {
    assert.equal(received.length,0);
    assert.equal(r.phase,'finished');
    assert.equal(r.reason,'solve_deadline');
  } else if (stage==='unknown') {
    assert.equal(received.length,0);
    assert.equal(r.usage.pending,1);
    assert.equal(r.outcome,'interrupted');
  } else {
    assert.equal(r.outcome,'solved',r.reason);
    assert.equal(received.length,transfer?2:1);
    if (stage==='boundary') assert.match(texts(received[0]!),/continue on takeover/);
    else if(!clean) assert.equal(r.collaboration?.continued,1);
    assert.ok(r.execution!=='unknown');
    assert.equal(r.execution.rounds,transfer?4:2);
    assert.equal(r.execution.cleanRooms,+clean);
    if (transfer) {
      assert.equal(readPage(received[1]!).text,'before crash');
      const book=new Ledger(file,Date.now,true);
      try {assert.equal(book.effects(r.jobId!).filter(e=>e.kind==='inherit_work').length,1);}
      finally {book.close();}
    }
  }
});

test('E1 an unaffordable long transcript still leaves room for one fresh real decision',async t=>{
  const prefix=previewTeam(team,config,note).first;
  let n=0;
  const {requests,r}=await run(t,()=>({...(++n===1?tool('board_read',{}):pass()),usage:usage(10)}),
    {config:{...config,maxTokens:prefix+config.maxOutputTokens+10}});
  assert.equal(r.outcome,'solved',r.reason);
  assert.deepEqual(requests.map(r=>r.purpose),['main','main']);
  assert.notEqual(requests[0]!.agent!.session,requests[1]!.agent!.session);
  assert.equal(r.collaboration?.continued,1);
});

test('E1 cancellation during management never hands off and preserves the pending charge',async t=>{
  const cancel=new AbortController();
  const {r,requests}=await run(t,({request})=>{
    if (request.purpose==='main') return answer('stop');
    cancel.abort();
    return {...command('start'),usage:null};
  },{signal:cancel.signal});
  assert.equal(r.outcome,'cancelled');
  assert.deepEqual(requests.map(r=>r.purpose),['main','management']);
  assert.ok(!requests.at(-1)!.delivered);
  assert.equal(r.collaboration?.continued,0);
});

test('E1 a pending receipt survives handoff eligibility checks and is not classified as another failure',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'team-pending-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const report=await runNote(join(dir,'trial.sqlite'),'timeout',{team,config:{...config,maxSubmissions:1,judgeWaitSec:1},
    supplier:({request})=>request.purpose==='main' && request.delivery?.inline?pass():answer('stop')});
  assert.equal(report.blind,false);
  assert.equal(report.outcome,'judge_error');
  assert.equal(report.reason,'unconfirmed');
  assert.equal(report.submissionBudget?.remaining,0);
  assert.equal(report.collaboration?.continued,0);
});

test('E1 C09 C11 recover a pinned artifact after a different branch edits a copy',async t=>{
  // Supplier decisions after each switch read only the visible request. Publication
  // and copy are separate actions. A new version never overwrites the first.
  const phases=new Map<string,number>();
  const {r,requests,events}=await run(t,({request,context})=>{
    const session=request.agent!.session;
    const n=(phases.get(session)??0)+1;
    phases.set(session,n);
    if (request.purpose==='management') {
      const solvers=JSON.parse(String(context.messages[1]!.content)).solvers as {state:string;session:string}[];
      const x=solvers.find(s=>s.state==='paused');
      if (solvers.length===1 || !x) return command('start');
      return tool('arrange',{op:'resume',session:x.session,reason:'check the original'});
    }
    const status=context.messages.filter(m=>m.role==='user').map(m=>JSON.parse(String(m.content)));
    const index=status.find(row=>row.index)?.index??[];
    const first=index.find((item:{kind:string})=>item.kind==='artifact');
    if (request.agent!.handoff && n===1) {
      if (!first) return answer('missing');
      return tool('publish',{from:{id:first.id,rev:1},name:'reading',previous:0,content:'ignored on copy'});
    }
    if (request.agent!.handoff && n===2) return tool('publish',{name:'reading',previous:1,content:'local-only edit'});
    if (request.agent!.handoff && n===3) return answer('end second branch');
    if (n===1) {
      const material=status[0].find((part:{field:string})=>part.field==='note.txt');
      return tool('publish',{name:'reading',previous:0,content:material.text.split('\n').at(-1)});
    }
    if (n===2) return tool('goal',{question:'verify the first reading',basis:[{id:first.id,rev:1}]});
    if (n===3 || n===6) return tool('board_read',{});
    if (n===4) return tool('publish',{name:'reading',previous:1,content:'later unrelated value'});
    if (n===5) return tool('goal',{question:'verify a different condition',basis:[{id:first.id,rev:1}]});
    if (n===7) return tool('signal',{kind:'handoff',reason:'keep the original'});
    if (n===8) return tool('board_read',{id:first.id,rev:1});
    const row=JSON.parse(lastTool(context))[0];
    const candidate=row.paragraphs[0].text.replace(/^确认改用/,'').trim();
    return tool('ctf_submit',{candidate});
  },{config:{...config,maxRounds:12}});
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(requests.filter(q=>q.purpose==='main').length,12);
  assert.equal(requests.filter(q=>q.purpose==='management').length,2);
  assert.equal(r.collaboration?.resumes,1);
  assert.equal(r.collaboration?.continued,2);
  assert.equal(r.collaboration?.workers,1);
  assert.equal(requests[0]?.agent?.session,requests.at(-1)?.agent?.session);
  const effects=events.filter(e=>e.type==='team_tool');
  assert.equal(effects.filter(e=>e.name==='publish').length,4);
  assert.equal(effects.filter(e=>e.name==='board_read').length,3);
  assert.equal(events.filter(e=>e.type==='submission').length,1);
});

for (const idle of [false,true])
test('E1 T07 management yields the only slot to a queued Solver, not an idle handoff / idle='+idle,async t=>{
  let mains=0,managers=0;
  const {r,requests,events,state}=await run(t,async ({request})=>{
    if(request.purpose==='main'){
      if(++mains===1)return idle?answer('done'):tool('signal',{kind:'help',reason:'check the index'});
      return pass();
    }
    assert.equal(request.purpose,'management');
    if(++managers===1){
      // The active Solver can finish its tool turn and seek admission.
      await new Promise<void>(resolve=>setImmediate(resolve));
      return tool('board_read',{});
    }
    return command(idle?'start':'wait');
  },{team:{...team,requests:1}});
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(r.usage.pending,0);
  assert.equal(state.rounds,2);
  assert.deepEqual(requests.map(q=>q.purpose),idle?['main','management','management','main']:['main','management','main']);
  assert.equal(events.filter(e=>e.name==='continued').length,idle?1:0);
  assert.equal(events.filter(e=>e.name==='board_read' && e.type==='team_tool').length,1);
  assert.ok(requests.every(q=>q.index===0&&q.stage==='settled'));
});

test('E1 compaction alone never registers management or implicit continuation',async t=>{
  const {r,requests,contexts}=await run(t,()=>answer('end'),{
    team:false,config:{...config,allowCompaction:true}});
  assert.equal(r.outcome,'unsolved');
  assert.equal(requests.length,1);
  assert.doesNotMatch(texts(contexts[0]!),/context_view/);
  assert.doesNotMatch(texts(contexts[0]!),/board_read|arrange|dispute/);
  assert.equal(r.collaboration,undefined);
});

const workTeam={...team,inheritWork:true};
const readPage=(context:TranscriptContext)=>JSON.parse(JSON.parse(lastTool(context)).result);

test('E1 C11 a serial solver forks from a selected immutable checkpoint and returns to its original session',async t=>{
  const serial={...workTeam,maxBranches:2};
  let n=0,checkpoint='',session='',version='',first='',second='';
  const path='work/data';
  const {r,requests,state,events}=await run(t,({context,request})=>{
    if (request.purpose!=='main') return command('wait');
    switch(++n) {
      case 1:session=request.agent!.session;return tool('write_file',{path,text:'at checkpoint'});
      case 2:version=readPage(context).changes[0].version;return tool('explore',{op:'checkpoint'});
      case 3:checkpoint=JSON.parse(lastTool(context)).id;return tool('write_file',{path,version,text:'later'});
      case 4:return tool('explore',{op:'fork',checkpoint});
      case 5:return tool('read_file',{path});
      case 6:first=readPage(context).text;return tool('explore',{op:'list'});
      case 7:return tool('explore',{op:'return',session:JSON.parse(lastTool(context)).paused[0].session});
      case 8:return tool('read_file',{path});
      case 9:second=readPage(context).text;return pass();
      default:throw new Error('unexpected');
    }
  },{team:serial});
  assert.equal(r.outcome,'solved',r.reason);
  assert.deepEqual([first,second],['at checkpoint','later']);
  assert.deepEqual(requests.map(r=>r.purpose),Array(9).fill('main'));
  assert.equal(requests[7]!.agent!.session,session);
  assert.notEqual(requests[4]!.agent!.session,session);
  assert.equal(state.rounds,9);
  assert.equal(r.collaboration?.resumes,1);
  assert.equal(events.filter(e=>e.type==='work_inherited').length,1);
  assert.ok(events.some(e=>e.type==='team_event' && e.kind==='state' && e.detail==='paused'));
});

for(const direct of [true,false])for(const tight of [true,false])
test('E1 T07 return target / '+(direct?'explicit':'oldest')+' / '+(tight?'tight':'ample'),async t=>{
  const serial={...team,requests:1,maxBranches:3,shareFacts:true,showResumption:true};
  const cfg={...config,allowCompaction:true};
  const text='x'.repeat(6000);
  // Pay for the long history at the first fork. The remaining allowance
  // fits the second session but cannot repeat the first session's history.
  const maxTokens=2*(previewTeam(serial,cfg,note).first+text.length);
  let n=0;
  const {r,requests,state}=await run(t,({request,context})=>{
    if(request.purpose==='management')return {...command('wait'),usage:usage(5)};
    const step=()=>{
      switch(++n){
        case 1:return tool('publish',{name:'index',previous:0,content:text});
        case 2:return tool('explore',{op:'checkpoint'});
        case 3:return tool('explore',{op:'fork',checkpoint:JSON.parse(lastTool(context)).id});
        case 4:return tool('explore',{op:direct?'list':'checkpoint'});
        case 5:return direct?tool('explore',{op:'return',session:JSON.parse(lastTool(context)).paused[0].session}):
          tool('explore',{op:'fork',checkpoint:JSON.parse(lastTool(context)).id});
        case 6:return direct?pass():answer('finished this direction');
        case 7:return pass();
        default:throw new Error('Unexpected request');
      }
    };
    return {...step(),usage:usage(n===3?request.input:5)};
  },{now:()=>100,team:serial,config:{...cfg,...(tight && {maxTokens})}});
  const main=requests.filter(q=>q.purpose==='main');
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(main.length,direct?6:7);
  assert.notEqual(main[0]!.agent!.session,main[3]!.agent!.session);
  assert.equal(main.at(-1)!.agent!.session,main[tight?3:0]!.agent!.session);
  assert.equal(r.collaboration?.resumes,direct && tight?0:1);
  assert.ok(state.collaboration!.handoffs.every(h=>h.request));
  assert.equal(r.usage.pending,0);
});

for(const mode of ['fits','too-large','compact','direct','manager','none'] as const)
test('E1 T07 a full handoff skips an unadmittable return before committing its successor / '+mode,async t=>{
  const oversized=mode!=='fits' && mode!=='manager';
  const serial={...team,requests:1,maxBranches:3};
  const cfg={...config,maxOutputTokens:4096,allowCompaction:mode==='compact'};
  const contextWindow=previewTeam(serial,cfg,note).first+cfg.maxOutputTokens+1800;
  let n=0;
  const {r,requests,state,events}=await run(t,({request,context})=>{
    if(request.purpose==='compression')return {...answer('short summary'),usage:usage(5)};
    if(request.purpose==='management' && mode==='manager' && n===3){
      const input=JSON.parse(String(context.messages[1]!.content));
      return tool('arrange',{op:'resume',session:input.solvers[1].session,reason:'use second route'});
    }
    if(request.purpose==='management')return {...command('wait'),usage:usage(5)};
    if(++n===1)return {reply:fauxAssistantMessage([
      {type:'text',text:'a'.repeat(oversized?3000:12)},
      fauxToolCall('signal',{kind:'handoff',reason:'keep this route'})
    ],{stopReason:'toolUse'}),usage:usage(5)};
    if(n===2)return tool('signal',{kind:mode==='none'?'end':'handoff',reason:'another route'});
    if(mode==='direct'){
      if(n===3)return tool('explore',{op:'list'});
      if(n===4)return tool('explore',{op:'return',session:JSON.parse(lastTool(context)).paused[0].session});
    }
    if(n===3)return tool('signal',{kind:'end',reason:'return to an earlier route'});
    return pass();
  },{now:()=>100,team:serial,config:{...cfg,contextWindow}});
  const main=requests.filter(q=>q.purpose==='main');
  const gaps=state.collaboration!.handoffs;
  assert.equal(gaps.length,3);
  assert.equal(r.usage.pending,0);
  assert.equal(state.rounds,main.length);
  if(mode==='none'){
    assert.equal(r.reason,'window_exhausted');
    assert.equal(main.length,3);
    assert.equal(gaps[2]!.request,undefined);
    return;
  }
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(main.length,mode==='direct'?5:4);
  assert.equal(main.at(-1)!.agent!.session,main[mode==='fits'?0:1]!.agent!.session);
  assert.deepEqual(gaps.map(h=>h.request),[main[1]!.id,main[2]!.id,main.at(-1)!.id]);
  assert.equal(events.filter(e=>e.name==='continued' && e.handoff===gaps[2]!.id).length,1);
});

for(const pause of [true,false])test('E1 C11 the frozen branch ceiling preserves an eligible paused solver / '+pause,async t=>{
  const serial={...team,maxBranches:1};
  let n=0;
  const {requests,r}=await run(t,({request})=>request.purpose==='management'?command('wait'):
    ++n===1?tool('signal',{kind:pause?'handoff':'end',reason:'yield'}):pass(),{team:serial});
  const main=requests.filter(x=>x.purpose==='main');
  assert.equal(r.collaboration?.solvers,1);
  if(pause) {
    assert.equal(r.outcome,'solved');
    assert.equal(main[0]!.agent!.session,main[1]!.agent!.session);
    assert.equal(r.collaboration?.resumes,1);
  } else {
    assert.equal(n,1);
    assert.equal(r.reason,'branch_limit');
    assert.equal(r.outcome,'unsolved');
  }
});

test('E1 work inheritance pins an older file, isolates edits and counts all branches',async t=>{
  const path='work/shared.txt';
  let manager=0,main=0,version='',copy='',old='',resumed='',source='',a='',b='';
  const {r,state,events}=await run(t,({context,request})=>{
    if (request.purpose==='management') {
      const input=JSON.parse(String(context.messages[1]!.content));
      const {branch,snapshot}=input.published[0];
      if (++manager===1) return tool('published_files',{branch,snapshot,version});
      if (manager===2) {
        source=JSON.parse(lastTool(context)).text;
        return tool('arrange',{op:'start',reason:'verify earlier state',inherit:{branch,snapshot,versions:[version]}});
      }
      return tool('arrange',{op:'resume',session:input.solvers[0].session,reason:'verify original'});
    }
    switch (++main) {
      case 1: a=request.agent!.branch;return tool('write_file',{path,text:'old version'});
      case 2: version=readPage(context).changes[0].version;return tool('write_file',{path,text:'latest version',version});
      case 3:return tool('signal',{kind:'handoff',reason:'check the first copy'});
      case 4:b=request.agent!.branch;return tool('read_file',{path});
      case 5: {
        const page=readPage(context);
        old=page.text;
        copy=page.version;
        return tool('write_file',{path,version:copy,text:'private change'});
      }
      case 6:return tool('list_files',{});
      case 7:return answer('return');
      case 8:return tool('read_file',{path});
      case 9:resumed=readPage(context).text;return pass();
      default:throw new Error('unexpected attempt');
    }
  },{team:workTeam});
  assert.equal(r.outcome,'solved',JSON.stringify({reason:r.reason,manager,main}));
  assert.deepEqual([source,old,resumed],['old version','old version','latest version']);
  assert.notEqual(version,copy);
  assert.notEqual(a,b);
  const transfer=events.find(e=>e.type==='work_inherited');
  assert.equal(transfer.agent.branch,b);
  assert.equal(transfer.inherited.branch,a);
  assert.deepEqual(transfer.inherited.versions,[version]);
  assert.equal(transfer.files[0].copiedFrom.version,version);
  assert.equal(transfer.files[0].version,copy);
  assert.equal(transfer.bytes,Buffer.byteLength('old version'));
  const list=JSON.parse(JSON.parse(events.find(e=>e.type==='tool_result' && e.tool==='list_files').result).result);
  assert.equal(list.snapshots,4);
  assert.equal(list.remainingBytes,(4<<20)-Buffer.byteLength('old versionlatest versionold versionprivate change'));
  assert.equal(new Set(state.collaboration!.leases.filter(l=>l.agent.role==='main').map(l=>l.workspace)).size,2);
});

test('E1 team clean room drops pages, advisor history, files and stale work while preserving charges',async t=>{
  let n=0,m=0,reply='',index:unknown,listing:unknown,source='',owner='',digestBefore='';
  const {r,requests,contexts,state,events}=await run(t,({request:q,context})=>{
    if(q.purpose==='management'){
      const input=JSON.parse(String(context.messages[1]!.content));
      if(++m===1) return tool('page_write',{id:'old',title:'OLD-PAGE',previous:0,links:[],
        paragraphs:[{text:'OLD-INTERPRETATION',basis:[]}],state:'active'});
      if(m===2) {
        const {branch,snapshot}=input.published[0];
        source=branch;
        digestBefore=snapshot;
        return tool('arrange',{op:'start',reason:'OLD-DECISION',inherit:{branch,snapshot}});
      }
      return command('start');
    }
    switch (++n) {
      case 1:return tool('write_file',{path:'work/old.txt',text:'OLD-FILE'});
      case 2:return tool('publish',{name:'OLD-CLAIM',previous:0,content:'OLD-CONTENT'});
      case 3:return tool('signal',{kind:'handoff',reason:'OLD-REASON'});
      case 4:owner=q.agent!.session;return tool('request_clean_room',{});
      case 5:return tool('published_files',{});
      case 6:index=JSON.parse(lastTool(context));return tool('list_files',{});
      case 7:listing=readPage(context);return tool('board_read',{});
      case 8:return tool('signal',{kind:'end',reason:'fresh'});
      case 9:return tool('request_clean_room',{});
      case 10:reply=lastTool(context);return pass();
      default:throw new Error('Unexpected send');
    }
  },{team:workTeam,config:{...config,cleanRoomRetries:1,maxSubmissions:1}});
  assert.equal(r.outcome,'solved',JSON.stringify({reason:r.reason,n,m,rooms:state.rooms}));
  assert.equal(state.rooms,1);
  assert.equal(state.rounds,n);
  assert.equal(state.collaboration!.clean!.by.session,owner);
  assert.equal(state.collaboration!.leases.filter(l=>l.agent.role==='management').length,1);
  assert.equal(state.collaboration!.leases.filter(l=>l.agent.role==='main').length,4);
  assert.deepEqual(index,[]);
  assert.deepEqual((listing as {files:unknown}).files,[]);
  assert.equal((listing as {snapshots:number}).snapshots,2);
  assert.match(reply,/不足/);
  assert.equal(events.filter(e=>e.type==='clean_room' && e.accepted).length,1);
  assert.equal(r.usage.requests,requests.length);
  assert.equal(r.usage.knownMicros,requests.reduce((sum,x)=>sum+x.actual!.micros,0));
  assert.equal(new Set(requests.map(q=>q.until)).size,1);
  const fresh=requests.find(q=>q.epoch===2)!;
  assert.equal(fresh.purpose,'main');
  assert.notEqual(fresh.agent!.session,owner);
  assert.equal(fresh.agent!.worker,requests.find(q=>q.agent?.session===owner)!.agent!.worker);
  for (const [i,q] of requests.entries()) if(q.epoch===2){
    const wire=texts(contexts[i]!);
    assert.doesNotMatch(wire,/OLD-|work\/old/);
    for(const marker of [source,owner,digestBefore]) assert.ok(!wire.includes(marker));
  }
});

test('E1 clean room is refused before a final round and never implicitly triggered',async t=>{
  let n=0;
  const {state,r,requests}=await run(t,()=>++n===1?tool('request_clean_room',{}):pass(),
    {config:{...config,maxRounds:1,cleanRoomRetries:1}});
  assert.equal(r.reason,'round_limit');
  assert.equal(state.rooms,0);
  assert.equal(requests.length,1);
});

for (const mode of ['safe','revoked','no-capacity','manual'] as const)
  test('E1 team isolation and manual interventions / '+mode,async t=>{
    const allowed=mode==='safe'||mode==='manual';
    let n=0;
    const {r,state,requests,contexts,events}=await run(t,()=>++n===1?
      tool('write_file',{path:'work/private.txt',text:'FORBIDDEN'}):pass(),{
      team:workTeam,config:{...config,cleanRoomRetries:mode==='no-capacity'?0:1},
      onBoundary:({memory,calls,control,trialId})=>{
        if(calls.binding.epoch!==1) return;
        if(mode==='manual') return control.requestRoom('local-command');
        const effect=calls.book.effects(calls.binding.job).find(e=>e.work?.commit)!;
        memory.store.taintTrace(trialId,effect.work!.settlement!.traceId,'synthetic');
        if(mode==='revoked') calls.book.revoke(calls.binding.job,'main');
      }});
    assert.equal(r.outcome,allowed?'solved':'safety_stop',r.reason);
    assert.equal(state.rooms,+allowed);
    assert.equal(requests.length,allowed?2:1);
    assert.doesNotMatch(texts(contexts.at(-1)!),/FORBIDDEN/);
    assert.equal(events.some(e=>e.type==='clean_room' && e.origin==='manual'),mode==='manual');
    assert.equal(r.interventions.length>0,mode==='manual');
  });

test('E1 a parallel Solver requests one clean room and cancels a peer without replaying its pending action',async t=>{
  let primary='',owner='',first=0,stopped=false;
  const {r,requests,state,events}=await run(t,async({request,signal})=>{
    if(request.epoch===2) return pass();
    if(request.purpose==='management') return command('start');
    primary||=request.agent!.session;
    if(request.agent!.session===primary){
      if(++first===1) return tool('signal',{kind:'help',reason:'parallel check'});
      await new Promise<void>(resolve=>signal.addEventListener('abort',()=>{stopped=true;resolve();},{once:true}));
      return {...tool('ctf_submit',{candidate:'late'}),usage:null};
    }
    owner=request.agent!.worker;
    return tool('request_clean_room',{});
  },{team:{...workTeam,solvers:2,requests:3},config:{...config,cleanRoomRetries:1}});
  assert.equal(r.outcome,'solved',r.reason);
  assert.ok(stopped);
  assert.equal(state.rooms,1);
  assert.equal(requests.filter(q=>q.epoch===2).length,1);
  assert.equal(requests.at(-1)!.agent!.worker,owner);
  assert.equal(r.usage.pending,1);
  assert.ok(r.usage.heldMicros>0);
  assert.equal(events.filter(e=>e.type==='submission').length,1);
  assert.equal(events.filter(e=>e.type==='clean_room').length,1);
});

for(const corrupt of [false,true])test('E1 pause with inherited workspace / corrupt='+corrupt,async t=>{
  let n=0,paused=false;
  const path='work/item';
  const {state,r,requests,events}=await run(t,({context,request})=>{
    if(request.purpose==='management'){
      const {branch,snapshot}=JSON.parse(String(context.messages[1]!.content)).published[0];
      return tool('arrange',{op:'start',reason:'check',inherit:{branch,snapshot}});
    }
    switch(++n) {
      case 1:return tool('write_file',{path,text:'original'});
      case 2:return answer('done');
      case 3:return tool('list_files',{});
      case 4:return tool('read_file',{path,version:readPage(context).files[0].version});
      default:return readPage(context).text==='original'?pass():answer('missing');
    }
  },{team:workTeam,onBoundary:({control})=>{if(n===3&&!paused)control.pause('pause');},
    onPaused:({control,calls:{book,binding}})=>{
      paused=true;
      if (corrupt) {
        const copy=book.effects(binding.job).find(e=>e.kind==='inherit_work')!.work!;
        const ws=book.resources(binding.job).find(r=>r.proof && digest(JSON.parse(r.proof))===copy.workspace)!;
        chmodSync(join(ws.handle,'versions',copy.commit!.hash),0o600);
      }
      control.resume('resume');
    }});
  assert.ok(paused);
  assert.equal(r.outcome,corrupt?'safety_stop':'solved',r.reason);
  assert.equal(events.filter(e=>e.type==='work_inherited').length,1);
  assert.equal(state.rooms,0);
  assert.equal(requests.filter(q=>q.epoch===2).length,corrupt?0:2);
});

for(const scenario of ['inherit','clean'])test('E1 CLI rehearsal / '+scenario,t=>{
  const dir=mkdtempSync(join(tmpdir(),'team-cli-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const cli=fileURLToPath(new URL('../src/offline/cli.js',import.meta.url));
  const call=(op:string)=>{
    const r=spawnSync(process.execPath,[cli,'team',op,scenario],{cwd:dir,encoding:'utf8',timeout:15000});
    assert.equal(r.status,0,r.stderr);
    return JSON.parse(r.stdout);
  };
  const preview=call('preview');
  const {report,preview:actual}=call('rehearse');
  assert.deepEqual(actual,preview);
  assert.equal(report.outcome,'solved');
  assert.equal(report.realPasses,0);
  assert.equal(report.cleanup,'released');
  assert.equal(report.execution.cleanRooms,+(scenario==='clean'));
  assert.equal(report.collaboration.solvers,2);
});

for(const grouped of [false,true])for(const tight of [false,true])
test('E1 clean handoff reserves the next decision ahead of review / team='+grouped+' tight='+tight,async t=>{
  const cfg={...config,cleanRoomRetries:1};
  const floor=grouped?previewTeam(team,cfg,note).first+cfg.maxOutputTokens:
    (await previewOffline(cfg)).offline.firstReservation!.tokens;
  const source=note.materials[0]!;
  let n=0;
  const {r,requests,contexts,state}=await run(t,({context,request})=>{
    if(request.purpose==='review'){
      const pkg=JSON.parse(String(context.messages[0]!.content));
      return {...answer(JSON.stringify({verdict:'supported',basis:'private-verification',
        citations:pkg.evidence.map((e:{citation:unknown})=>e.citation)})),usage:usage(10)};
    }
    switch(++n){
      case 1:return {...tool('ask_memory',{version:digest([source.name,source.text]),query:'确认改用'}),usage:usage(0)};
      case 2:return {...tool('propose_note',{kind:'note',assertion:'private-inference',topic:'private-topic',
        citations:[JSON.parse(lastTool(context)).slices[0]]}),usage:usage(0)};
      case 3:{
        const {id,rev}=JSON.parse(lastTool(context));
        return {...tool('request_clean_room',{evidence:[{id,rev},{id,rev}]}),usage:usage(5000)};
      }
      case 4:return pass();
      default:throw new Error('Unexpected handoff');
    }
  },{team:grouped?team:false,config:{...cfg,...(tight&&{maxTokens:floor+5000})}});
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(state.rooms,1);
  assert.equal(requests.filter(x=>x.purpose==='review').length,tight?0:1);
  assert.equal(requests.at(-1)!.epoch,2);
  assert.doesNotMatch(texts(contexts.at(-1)!),/private-inference|private-verification|private-topic/);
});

test('E1 inheritance rejects wrong branches, stale versions and duplicate selections without partial effects',async t=>{
  let initial='',current='',n=0,m=0;
  const path='work/one';
  const {r,events,state}=await run(t,({request,context})=>{
    if (request.purpose==='management') {
      const {branch,snapshot}=JSON.parse(String(context.messages[1]!.content)).published[0];
      const inherit=++m===1?{branch:'wrong',snapshot}:m===2?{branch,snapshot,versions:[current]}:
        m===3?{branch,snapshot,versions:[initial,initial]}:{branch,snapshot,versions:[initial]};
      return tool('arrange',{op:'start',reason:'copy exactly one published version',inherit});
    }
    switch(++n){
      case 1:return tool('write_file',{path,text:'v1'});
      case 2:initial=readPage(context).changes[0].version;return tool('write_file',{path,version:initial,text:'v2'});
      case 3:current=readPage(context).changes[0].version;return tool('signal',{kind:'end',reason:'done'});
      case 4:return tool('read_file',{path});
      case 5:return readPage(context).text==='v1'?pass():answer('wrong copy');
      default:throw new Error('Unexpected send');
    }
  },{team:workTeam});
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(state.collaboration!.leases.filter(l=>l.agent.role==='main').length,2);
  assert.equal(events.filter(e=>e.name==='arrange' && e.result.isError).length,3);
  assert.equal(events.filter(e=>e.type==='work_inherited').length,1);
});

test('E1 published work is a citable board artifact, a new solver can only write its own lease',async t=>{
  let n=0,m=0,ref='',snapshot='',attempted=0,denied=0;
  const path='work/versioned';
  const {r,state,events}=await run(t,({context,request})=>{
    if(request.purpose==='management'){
      const input=JSON.parse(String(context.messages[1]!.content));
      if(++m===1){
        snapshot=input.published[0].snapshot;
        ref=input.index.find((r:{kind:string})=>r.kind==='artifact')?.id;
        return tool('board_read',{id:ref});
      }
      if(m===2) return tool('page_write',{id:'result',title:'artifact-index',links:[],state:'active',
        paragraphs:[{text:'published, needs verification',basis:[{id:ref,rev:1}]}],previous:0});
      return command('start');
    }
    switch(++n){
      case 1:return tool('write_file',{path,text:'original'});
      case 2:return tool('signal',{kind:'handoff',reason:'check indexing'});
      case 3:return tool('list_files',{});
      case 4:return readPage(context).files.length===0 ? pass():answer('unexpected inheritance');
      default:throw new Error('Unexpected request');
    }
  },{team:workTeam,onBoundary:({calls:{book,binding}})=>{
    if(n!==3) return;
    const leases=book.state(binding.job).collaboration!.leases;
    const active=leases.find(l=>l.phase==='running' && l.agent.role==='main')!;
    const other=leases.find(l=>l.phase==='paused' && l.agent.role==='main')!;
    const oldHead=book.workState(binding,other.workspace!).head;
    for(const actor of [active.agent,other.agent,{...active.agent,branch:oldHead.branch}]){
      attempted++;
      try {book.beginEffect(binding,'forged-'+attempted,'write_file',{path},oldHead,actor);}
      catch {denied++;}
    }
  }});
  assert.equal(r.outcome,'solved',r.reason);
  assert.ok(ref && snapshot);
  assert.equal(state.rooms,0);
  assert.deepEqual([attempted,denied],[3,3]);
  const page=events.find(e=>e.type==='team_tool' && e.name==='page_write');
  assert.ok(page && !page.result.isError);
  const data=JSON.parse(events.find(e=>e.name==='board_read').result.content[0].text)[0];
  assert.equal(JSON.parse(data.paragraphs[0].text).snapshot,snapshot);
  assert.doesNotMatch(data.paragraphs[0].text,/original/);
});

test('E1 tainting the source after a copy prevents derivative delivery and starts only from original inputs',async t=>{
  let turns=0;
  const {r,contexts,requests,state}=await run(t,({request,context})=>{
    if(request.purpose==='management'){
      const {branch,snapshot}=JSON.parse(String(context.messages[1]!.content)).published[0];
      return tool('arrange',{op:'start',reason:'inspect copy',inherit:{branch,snapshot}});
    }
    if(request.epoch===2) return pass();
    switch(++turns){
      case 1:return tool('write_file',{path:'work/restricted',text:'withdrawn-file'});
      case 2:return answer('end');
      case 3:return tool('read_file',{path:'work/restricted'});
      default:throw new Error('Unexpected continuation');
    }
  },{team:workTeam,config:{...config,cleanRoomRetries:1},onBoundary:({calls,memory,trialId})=>{
    if(turns!==3 || calls.binding.epoch!==1) return;
    const source=calls.book.effects(calls.binding.job).find(e=>e.kind==='write_file')!;
    memory.store.taintTrace(trialId,source.work!.settlement!.traceId,'synthetic');
  }});
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(state.rooms,1);
  assert.equal(requests.at(-1)!.epoch,2);
  assert.equal(requests.filter(q=>q.purpose==='main').length,4);
  assert.doesNotMatch(texts(contexts.at(-1)!),/withdrawn-file|work\/restricted|inspect copy/);
});

test('E1 manager acknowledges events that arrived while subscribing without waiting for another Solver turn',async t=>{
  const published=Promise.withResolvers<void>(),seen=Promise.withResolvers<void>();
  let n=0,wakes=0,received=false;
  const {r,requests}=await run(t,async({request,context})=>{
    if (request.purpose==='management') {
      if (++wakes===1){
        await published.promise;
        return tool('arrange',{op:'wait',reason:'watch files',subscribe:['artifact']});
      }
      received=texts(context).includes('during-first-wake');
      seen.resolve();
      return command('wait');
    }
    if (++n===1) return tool('signal',{kind:'help',reason:'watch'});
    if (n===2) return tool('publish',{name:'during-first-wake',previous:0,content:'text'});
    published.resolve();
    await Promise.race([seen.promise,new Promise(resolve=>setTimeout(resolve,500))]);
    return pass();
  });
  assert.equal(r.outcome,'solved');
  assert.equal(wakes,2);
  assert.ok(received);
  assert.equal(requests.length,5);
});

test('E1 T07 the last branch protects the paused transcript before optional management',async t=>{
  let n=0;
  const {requests,r}=await run(t,({request})=>request.purpose==='management'?command('wait'):
    ++n===1?tool('signal',{kind:'handoff',reason:'yield'}):pass(),{team:{...team,maxBranches:1}});
  assert.equal(r.outcome,'solved');
  const management=requests.find(x=>x.purpose==='management');
  if (management) assert.ok(management.protectInput!>=requests.at(-1)!.input);
  assert.equal(requests.filter(x=>x.purpose==='main').length,2);
});

for(const mode of ['contest','supersede','withdraw'] as const)
test('E1 T49 a shared fact correction retires its projection, withdrawal still isolates / '+mode,async t=>{
  const source=note.materials[0]!;
  const citation={name:source.name,version:digest([source.name,source.text]),field:'result',start:0,end:12,quote:'拟用 A 室'};
  let n=0,id='',traceId='',changed=false;
  let retirement:unknown;
  const {r,events,requests}=await run(t,({context,request})=>{
    if(request.purpose==='management')return command('wait');
    if(request.epoch===2)return pass();
    switch(++n){
      case 1:return tool('propose_note',{kind:'observe',citation});
      case 2:{
        const fact=JSON.parse(lastTool(context));
        id=fact.id;
        return tool('share_fact',{id,rev:fact.rev});
      }
      case 3:return tool('board_read',{id:'fact/'+id});
      case 4:{
        const entry=JSON.parse(lastTool(context))[0];
        traceId=JSON.parse(entry.paragraphs[0].text).citations[0].traceId;
        return tool('board_read',{});
      }
      case 5:return tool('board_read',{id:'fact/'+id});
      case 6:retirement=JSON.parse(lastTool(context));return pass();
      default:throw new Error('Unexpected continuation');
    }
  },{team:{...team,shareFacts:true},config:{...config,cleanRoomRetries:1},onBoundary:({memory,trialId})=>{
    if(changed||!traceId)return;
    changed=true;
    if(mode==='withdraw')memory.store.taintTrace(trialId,traceId,'synthetic');
    else memory.store[mode](trialId,id,{by:'test',reason:'an assumption changed'});
  }});
  assert.ok(changed);
  if(mode==='withdraw'){
    // The original inline material itself is tainted. No safe clean room.
    assert.equal(r.outcome,'safety_stop',r.reason);
    assert.equal(requests.at(-1)!.epoch,1);
    assert.equal(retirement,undefined);
  }else{
    assert.equal(r.outcome,'solved',r.reason);
    assert.equal(requests.at(-1)!.epoch,1);
    assert.match(JSON.stringify(retirement),/archived":true/);
    assert.doesNotMatch(JSON.stringify(retirement),/拟用/);
    assert.ok(events.some(e=>e.type==='team_event' && e.kind==='invalidated'));
    assert.ok(events.some(e=>e.type==='request' && JSON.stringify(e).includes('notices')));
  }
});

const largeBoardTurn=()=>({reply:fauxAssistantMessage([
  {type:'text',text:'x'.repeat(41000)},fauxToolCall('board_read',{id:'missing'}),
],{stopReason:'toolUse'}),usage:usage(5)});

for(const role of ['main','management'] as const)for(const revised of [true,false])
test('T42 E1 repeated summaries pin their own board revisions / '+role+' revised='+revised,async t=>{
  let n=0,m=0,session='',corrected=false;
  const summaries:string[]=[],after:string[]=[];
  const page=(id:string,previous:number)=>fauxToolCall('page_write',{id,previous,title:id,links:[],state:'active',
    paragraphs:[{text:previous?'updated-reading':'initial-reading',basis:[]}]});
  const write=(...actions:ReturnType<typeof page>[])=>({reply:fauxAssistantMessage(actions,{stopReason:'toolUse'})});
  const pause=()=>tool('signal',{kind:'handoff',reason:'check'});
  const resume=()=>tool('arrange',{op:'resume',session,reason:'continue'});
  const {r,requests}=await run(t,({request,context})=>{
    const wire=texts(context);
    if(request.purpose==='compression'){
      summaries.push(wire);
      return {...answer('pinned-summary-'+summaries.length),usage:usage(5)};
    }
    if(request.agent!.role===role && corrected)after.push(wire);
    if(request.purpose==='management'){
      ++m;
      if(m===1)return role==='main'?write(page('pick',0),page('other',0)):write(page('pick',0));
      if(role==='management'){
        if(m===2)return tool('board_read',{id:'page/pick'});
        if(m<=6)return largeBoardTurn();
        if(m===7) {corrected=true;return write(revised?page('pick',1):page('other',0));}
        if(m===8)return tool('board_read',{id:'page/pick'});
        return resume();
      }
      if(m===3){corrected=true;return write(page(revised?'pick':'other',1));}
      return resume();
    }
    session||=request.agent!.session;
    ++n;
    if(n===1)return pause();
    if(role==='management')return pass();
    if(n===2 || n===8)return tool('board_read',{id:'page/pick'});
    if(n<=6)return largeBoardTurn();
    return n===7?pause():pass();
  },{now:()=>100,team:{...team,maxBranches:1,requests:1,reviewMicros:5_000_000,handoffSec:40},
    config:{...config,allowCompaction:true,maxRounds:12,maxTokens:8_000_000}});
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(summaries.length,2);
  assert.ok(summaries[0]!.includes('initial-reading'));
  assert.ok(summaries[1]!.includes('pinned-summary-1'));
  assert.ok(!summaries[1]!.includes('initial-reading'));
  assert.ok(after.length>=2);
  assert.ok(after.every(payload=>payload.includes('pinned-summary-')===!revised));
  assert.ok(after.at(-1)!.includes(revised?'updated-reading':'initial-reading'));
  if(revised)assert.ok(after.every(payload=>!payload.includes('initial-reading')));
  assert.equal(new Set(requests.filter(q=>q.purpose===role).map(q=>q.agent!.session)).size,1);
});

test("T42 E1 a revised publication invalidates the author's summary but remains readable as history",async t=>{
  let n=0,summaries=0,revised=false;
  const after:TranscriptContext[]=[];
  const {r}=await run(t,({context,request})=>{
    if(request.purpose==='compression')return {...answer('publication-summary-'+ ++summaries),usage:usage(5)};
    if(++n===1)return tool('publish',{name:'draft',previous:0,content:'original-record'});
    if(summaries<2 && n<10)return largeBoardTurn();
    if(!revised){
      revised=true;
      return tool('publish',{name:'draft',previous:1,content:'revised-record'});
    }
    after.push(context);
    const id='artifact/'+request.agent!.branch+'/draft';
    if(after.length===1)return tool('board_read',{id,rev:1});
    return after.length===2?tool('board_read',{id}):pass();
  },{now:()=>100,team:{...team,maxBranches:1,requests:1},
    config:{...config,allowCompaction:true,maxRounds:12,maxTokens:8_000_000}});
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(summaries,2);
  assert.equal(after.length,3);
  assert.ok(after.every(c=>!texts(c).includes('publication-summary-')));
  assert.doesNotMatch(texts(after[0]!),/original-record/);
  const [old]=JSON.parse(lastTool(after[1]!)),[current]=JSON.parse(lastTool(after[2]!));
  assert.deepEqual([old.rev,old.history,old.pending,old.paragraphs[0].text],[1,true,true,'original-record']);
  assert.deepEqual([current.rev,current.history,current.pending,current.paragraphs[0].text],[2,false,false,'revised-record']);
});

for(const mode of ['planning','independent'] as const)
test('T42 T49 E1 a consultant refreshes its own index after summary invalidation / '+mode,async t=>{
  const {name,text}=note.materials[0]!;
  const citation={name,version:digest([name,text]),field:'result',start:0,end:12,quote:'拟用 A 室'};
  let n=0,m=0,q=0,correctionAt=0,summaries=0,id='',session='',correct!:()=>void;
  const after:TranscriptContext[]=[];
  const {r,requests,events}=await run(t,({context,request})=>{
    if(request.purpose==='compression')return {...answer('consult-summary-'+ ++summaries),usage:usage(5)};
    if(request.purpose==='management')return ++m===1?
      tool('consult',{mode,question:'verify',evidence:[]}):tool('arrange',{op:'resume',session,reason:'resume'});
    if(request.purpose===mode){
      if(++q===1)return tool('evidence_read',{id:'fact/'+id,rev:1,citation:0});
      if(summaries<2 && q<10)return largeBoardTurn();
      if(mode==='planning' && !correctionAt){correctionAt=q;return tool('board_read',{id:'missing'});}
      after.push(context);
      if(after.length===1)return mode==='independent'?tool('compare',{preliminary:'verify first'}):tool('board_read',{});
      return tool('advice',{finding:'check',verify:'open the current source'});
    }
    session||=request.agent!.session;
    if(++n===1)return tool('propose_note',{kind:'observe',citation});
    if(n===2){
      const fact=JSON.parse(lastTool(context));
      id=fact.id;
      return tool('share_fact',{id,rev:fact.rev});
    }
    return n===3?tool('signal',{kind:'handoff',reason:'check'}):pass();
  },{now:()=>100,team:{...team,maxBranches:1,requests:1,shareFacts:true,reviewMicros:5_000_000,handoffSec:40},
    config:{...config,allowCompaction:true,maxRounds:12,maxTokens:8_000_000},
    onBind:({memory,trialId})=>{correct=()=>memory.store.contest(trialId,id,{by:'test',reason:'re-check'});},
    probe:(phase,request)=>{
      if(phase!=='delivered')return;
      if(mode==='planning'?request.purpose===mode && q===correctionAt:
        request.purpose==='compression' && summaries===2)correct();
    }});
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(summaries,2);
  assert.equal(events.filter(e=>e.type==='compaction_committed').length,mode==='planning'?2:1);
  assert.equal(after.length,2);
  assert.ok(after.every(c=>!texts(c).includes('consult-summary-')));
  assert.ok(after.every(c=>!String(c.messages[1]!.content).includes('fact/'+id)));
  assert.ok(texts(after[0]!).includes('notices'));
  assert.equal(new Set(requests.filter(a=>a.purpose===mode).map(x=>x.agent!.session)).size,1);
  assert.ok(events.some(e=>e.name==='consulted' && e.status==='answered'));
});

test('T42 E1 main, management and both multi-turn consultants use separate Pi summaries',async t=>{
  const turns=new Map<string,number>();
  const owners=new Map<string,string>();
  const summaries=new Map<string,number>();
  const gaps:string[]=[];
  const {r,requests,events}=await run(t,({request,context})=>{
    const owner=request.agent!;
    const {session,role}=owner;
    const wire=texts(context);
    if(!owners.has(session))owners.set(session,role);
    for (const [id] of owners)if(id!==session && (wire.includes('only-'+id)||wire.includes('prior-'+id)))gaps.push('cross-session');
    if(request.purpose==='compression'){
      if(!wire.includes('only-'+session))gaps.push('wrong input');
      const n=(summaries.get(session)??0)+1;
      if(n>1 && !wire.includes('prior-'+session))gaps.push('missing prior');
      summaries.set(session,n);
      return {...answer('prior-'+session+'-'+n),usage:usage(5)};
    }
    const n=(turns.get(session)??0)+1;
    turns.set(session,n);
    if(summaries.has(session) && !wire.includes('prior-'+session+'-'+summaries.get(session)))gaps.push('missing summary');
    if(role==='main' && owner.handoff)return pass();
    if(n<=5)return {reply:fauxAssistantMessage([
      {type:'text',text:'only-'+session+'-'+n+' '+String(n).repeat(41000)},fauxToolCall('board_read',{})
    ], {stopReason:'toolUse'}),usage:usage(5)};
    if(role==='main')return answer('another perspective would help');
    if(role==='management'){
      if(n===6||n===7)return tool('consult',{mode:n===6?'planning':'independent',question:'verify the observation '+n,evidence:[]});
      return command('wait');
    }
    if(role==='independent' && n===6) return tool('compare',{preliminary:'inspect the new notice independently'});
    return tool('advice',{finding:'read the last line',verify:'check the notice'});
  },{team:{...team,handoffSec:40},config:{...config,allowCompaction:true,maxRounds:15,maxTokens:8_000_000}});
  const counts=[...summaries].map(([id,n])=>[owners.get(id),n] as const);
  t.diagnostic(JSON.stringify({outcome:r.outcome,reason:r.reason,counts,turns:[...turns.values()],gaps}));
  assert.equal(r.outcome,'solved',r.reason);
  assert.deepEqual(gaps,[]);
  assert.deepEqual([...turns.values()].sort((a,b)=>a-b),[1,6,6,7,8]);
  assert.equal(events.filter(e=>e.name==='consulted' && e.status==='answered').length,2);
  assert.deepEqual(counts.map(x=>x[0]).sort(),['independent','main','management','planning']);
  assert.ok(counts.every(([_,n])=>n>=2));
  const charges=requests.filter(q=>q.purpose==='compression');
  assert.equal(charges.length,events.filter(e=>e.type==='compaction_committed').length);
  assert.equal(r.usage.pending,0);
  assert.ok(charges.every(x=>x.stage==='settled' && x.delivered));
  assert.equal(requests.filter(q=>q.purpose==='main').length,7);
});

test('E1 T07 showResumption leaves room for an unsubmitted brief on the paused Solver', async t => {
  const { name, text } = note.materials[0]!;
  const quote = text.split('\n')[0]!;
  const citation = { name, version: digest([name, text]), field: 'result', start: 0, end: Buffer.byteLength(quote), quote };
  const play = (enabled: boolean, maxTokens: number) => {
    let n = 0, m = 0, session = '';
    return run(t, ({ request }) => {
      if (request.purpose === 'management') {
        const reply = tool('arrange', { op: 'resume', session, reason: 'continue' }).reply;
        // Charge the full authorized second wake, including any optional marker.
        return { reply, usage: ++m === 2 ? { ...usage(request.input), output: request.output } : usage(5) };
      }
      session ||= request.agent!.session;
      if (++n > 2) return { ...pass(), usage: usage(5) };
      const pause = { ...fauxToolCall('signal', { kind: 'handoff', reason: 'pause' }), id: 'pause-' + n };
      const observe = { ...fauxToolCall('propose_note', { kind: 'observe', citation }), id: 'observe' };
      // The new observation first enters a main brief after this handoff.
      return { reply: fauxAssistantMessage(n === 1 ? pause : [observe, pause], { stopReason: 'toolUse' }), usage: usage(5) };
    }, { now: () => 100, team: resumedTeam(enabled), config: { ...config, maxTokens } });
  };

  const sample = await play(false, 50_000);
  assert.equal(sample.r.outcome, 'solved', sample.r.reason);
  const manager = sample.requests[3]!, next = sample.requests[4]!;
  assert.equal(manager.purpose, 'management');
  assert.ok(next.delivery?.brief);
  const extra = markerBytes('management');
  // Pi may add durationMs independently to each retained assistant message.
  // Center those optional fields so a faster or slower run stays inside the same gap.
  const history = [sample.contexts[3]!, sample.contexts[4]!].flatMap(c => c.messages.filter(m => m.role === 'assistant'));
  const timing = history.reduce((sum, m) => sum + (Object.hasOwn(m, 'durationMs') ? -0.5 : 0.5), 0);
  const margin = Math.floor(extra / 2 + timing * Buffer.byteLength(',"durationMs":0'));
  const budget = 3 * 5 + manager.upper.tokens + next.upper.tokens + margin;
  for (const enabled of [false, true]) {
    const { r, requests, contexts } = await play(enabled, budget);
    assert.equal(r.outcome, 'solved', r.reason);
    assert.deepEqual(requests.map(q => q.purpose), ['main', 'management', 'main', 'management', 'main']);
    assert.ok(requests[4]!.delivery?.brief);
    assert.equal(marker(contexts[3]!), '');
    assert.equal(marker(contexts[4]!), '');
    const required = 3 * 5 + requests[3]!.upper.tokens + requests[4]!.upper.tokens;
    assert.ok(required <= budget && required + extra > budget);
  }
});

test('E1 showAdvice fits the dispatch checkpoint before sending the optional opinion',async t=>{
  const save=EvidenceStore.prototype.saveTeam;
  let sizes:{bytes:number;automatic:boolean}[]=[];
  t.mock.method(EvidenceStore.prototype,'saveTeam',function(this:EvidenceStore,...args:Parameters<typeof save>){
    const board:BoardState=JSON.parse(args[2]).board;
    sizes.push({bytes:Buffer.byteLength(args[2]),automatic:board.consumed.some(x=>x.advice==='auto')});
    return save.apply(this,args);
  });
  const exercise=async(showAdvice:boolean,storageBytes:number)=>{
    sizes=[];
    let m=0,n=0;
    const {r,requests,contexts}=await run(t,({request:q})=>{
      const step=q.purpose==='management'?(++m===1?
        tool('consult',{mode:'planning',question:'compare readings',evidence:[]}):command('start')):
        q.purpose==='planning'?tool('advice',{finding:'advisory-finding',verify:'v'.repeat(8000)}):
        ++n===1?tool('signal',{kind:'end',reason:'done'}):pass();
      return {...step,usage:usage(n>1?5:q.input)};
    },{now:()=>100,team:{...adviceTeam(showAdvice),storageBytes},
      config:{...config,maxOutputTokens:12288,allowCompaction:true}});
    assert.equal(r.outcome,'solved',r.reason);
    assert.equal(requests.length,5);
    assert.equal(r.usage.pending,0);
    assert.ok(sizes.every(s=>s.bytes<=storageBytes));
    assert.equal(texts(contexts.at(-1)!).includes('advisory-finding'),sizes.some(s=>s.automatic));
    return sizes;
  };
  // Derive both limits from this fixture's current serialized form. No fixed
  // headroom or assumption that the trial ends immediately after this turn.
  const plain=await exercise(false,team.storageBytes);
  const tight=Math.max(...plain.map(s=>s.bytes));
  const full=await exercise(true,team.storageBytes);
  const first=full.find(s=>s.automatic);
  assert.ok(first && first.bytes>tight);
  // The Pi test transport records variable duration and request metadata.
  // Split the observed interval and verify the actual serialized sizes.
  const boundary=Math.floor((tight+first.bytes)/2);
  const skipped=await exercise(true,boundary);
  assert.ok(!skipped.some(s=>s.automatic));
  assert.ok(skipped.some(s=>s.bytes+(first.bytes-tight)>boundary));
});

for(const handoffHints of [false,true])
test('T28 handoffHints reports remaining branches and accepts an existing proposal / '+handoffHints,async t=>{
  let main=0,m=0,wrong=false;
  const options={...team,requests:1,maxBranches:2,handoffHints};
  const {r,contexts,requests,events}=await run(t,({request:q,context})=>{
    if(q.purpose==='main')return ++main===1?answer('done'):pass();
    assert.equal(q.purpose,'management');
    if(++m===1)return tool('arrange',{op:'start',goal:'count the leaves',reason:'fixture'});
    if(m===2){
      wrong=context.messages.some(v=>v.role==='toolResult' && v.toolName==='arrange' && v.isError &&
        v.content[0]?.type==='text' && v.content[0].text.includes('proposal/'));
      return tool('goal',{question:'Count the leaves',basis:[]});
    }
    const msg=context.messages.findLast(v=>v.role==='toolResult') as {content:{text:string}[]};
    const ref=JSON.parse(msg.content[0]!.text);
    return tool('arrange',{op:'start',goal:ref.id,reason:'fixture'});
  },{team:options});
  assert.equal(r.outcome,'solved',r.reason);
  assert.equal(main,2);
  assert.equal(m,3);
  assert.equal(wrong,handoffHints);
  const first=contexts[requests.findIndex(q=>q.purpose==='management')]!;
  assert.equal(texts(first).includes('branchSlots'),handoffHints);
  if(handoffHints)assert.ok(JSON.stringify(first.messages).replaceAll('\\','').includes('"branchSlots":1'));
  assert.equal(events.filter(e=>e.type==='team_tool'&&e.name==='arrange'&&e.result?.isError).length,1);
  assert.equal(events.filter(e=>e.type==='team_tool'&&e.name==='arrange'&&!e.result?.isError).length,1);
});

for (const op of ['start','resume'] as const) for (const handoffHints of [false,true])
test('T28 a busy Solver slot cannot acknowledge a lost arrangement / '+op+'/'+handoffHints,async t=>{
  let main=0,first='',m=0;
  const returning=op==='resume';
  const {r,events,contexts,requests}=await run(t,({request:q})=>{
    if(q.purpose==='main'){
      first||=q.agent!.session;
      if(++main===1 && returning)return tool('signal',{kind:'handoff',reason:'save a checkpoint'});
      if(main===(returning?2:1))return tool('signal',{kind:'help',reason:'check a reading'});
      return pass();
    }
    if(++m===1 && returning)return command('start');
    if(m===(returning?2:1))
      return tool('arrange',{op,...(returning && {session:first}),reason:'try occupied slot'});
    return command('wait');
  },{team:{...team,requests:1,maxBranches:3,handoffHints},now:()=>100});
  assert.equal(r.outcome,'solved',r.reason);
  const arranged=events.filter(e=>e.type==='team_tool' && e.name==='arrange');
  if(returning)assert.equal(arranged[0].result.isError,undefined);
  const rejected=arranged[returning?1:0];
  assert.equal(rejected.args.op,op);
  assert.equal(rejected.result.isError,true);
  assert.equal(rejected.result.content[0].text.includes('未登记'),handoffHints);
  assert.ok(!events.some(e=>e.name==='wake_end' && e.decision?.reason==='try occupied slot'));
  const solvers=requests.filter(q=>q.purpose==='main').map(q=>q.agent!.session);
  assert.equal(new Set(solvers).size,returning?2:1);
  assert.equal(solvers.at(-1),solvers.at(-2));
  const inputs=contexts.filter((_,i)=>requests[i]!.purpose==='management');
  assert.equal(texts(inputs[returning?1:0]!).replaceAll('\\','').includes('"solverSlots":0'),handoffHints);
  if(returning)assert.equal(texts(inputs[0]!).replaceAll('\\','').includes('"solverSlots":1'),handoffHints);
});

for(const mode of ['off','on','manual','wrong-session','old-revision','untargeted','other-session'] as const)
test('T25 T28 passProposal offers only the selected manager question to the running session / '+mode,async t=>{
  let m=0,n=0,ref:{id:string;rev:number}|undefined,session='';
  const question='Would two labels describe the same fictional item?';
  const page=(previous:number)=>tool('page_write',{id:'sample',title:'context',previous,state:'active',
    paragraphs:[{text:'quoted note',basis:[]}],links:[]});
  const {r,requests,contexts,events}=await run(t,({request:q,context})=>{
    if(q.purpose==='management'){
      ++m;
      if(m===1)return page(0);
      if(m===2)return tool('goal',{question,basis:[{id:'page/sample',rev:1}]});
      if(m===3){
        const last=context.messages.findLast(x=>x.role==='toolResult') as {content:{text:string}[]};
        ref=JSON.parse(last.content[0]!.text);
        assert.ok(ref!.id.startsWith('proposal/'));
        return command('start');
      }
      if(m===4 && mode==='old-revision')return page(1);
      if(m===4 && mode!=='untargeted')
        return tool('arrange',{op:'wait',reason:'keep working',goal:ref!.id,...(mode==='wrong-session' && {session:'absent'})});
      if(m===5 && mode==='other-session')return command('start');
      return command('wait');
    }
    ++n;
    if(n===1)return tool('signal',{kind:'end',reason:'done'});
    if(n===2 && mode==='manual')return tool('board_read',{id:ref!.id});
    if(n===(mode==='manual'?3:2)){
      session=q.agent!.session;
      return tool('signal',{kind:'help',reason:'ask for a different perspective'});
    }
    if(n===3 && mode==='other-session')return tool('signal',{kind:'end',reason:'done'});
    return n<6?tool('explore',{op:'list'}):pass();
  },{team:{...adviceTeam(true),handoffHints:true,...(mode!=='off' && {passProposal:true})},now:()=>100});
  assert.equal(r.outcome,'solved',r.reason);
  const delivered=events.filter(e=>e.type==='team_delivery' && e.advice?.proposal);
  const seen=contexts.flatMap((ctx,i)=>requests[i]?.purpose==='main' ?
    ctx.messages.flatMap(v=>{
      if(v.role!=='user' || typeof v.content!=='string')return [];
      let parsed;
      try{parsed=JSON.parse(v.content);}catch{return [];}
      return parsed?.proposal?[{session:requests[i]!.agent!.session,value:parsed.proposal}]:[];
    }):[]);
  const expected=mode==='on';
  assert.equal(seen.length,expected?1:0);
  assert.equal(delivered.length,seen.length);
  if(expected)assert.deepEqual(seen,[{session,value:{...ref,classification:'author_opinion',author:'management',question,
    basis:[{id:'page/sample',rev:1}]}}]);
  assert.ok(requests.every(q=>q.purpose==='main' || q.purpose==='management'));
  assert.ok(!events.some(e=>e.type==='team_delivery' && e.advice?.automatic));
  assert.equal(n,6);
});

for (const mode of ['direct','no-slot','session','mixed','stale','non-wait'] as const)
test('T25 T28 passProposal direct validates the target before any board write / '+mode,async t=>{
  let m=0,n=0;
  const question='Do the sample stickers use the same unit?';
  const page=(previous:number)=>tool('page_write',{id:'labels',title:'units',previous,state:'active',
    paragraphs:[{text:'sample index',basis:[]}],links:[]});
  const basis=[{id:'page/labels',rev:1}];
  const ask=()=>tool('arrange',{op:mode==='non-wait'?'no_direction':'wait',reason:'check',
    proposal:{question,basis},...(mode==='session' && {session:'absent'}),...(mode==='mixed' && {goal:'a'})});
  const {r,events,requests,contexts}=await run(t,({request:q,context})=>{
    if(q.purpose==='management'){
      ++m;
      if(m===1)return page(0);
      if(m===2 && mode==='stale')return page(1);
      if(m===2 && mode==='no-slot')return ask();
      if(m===(mode==='stale'||mode==='no-slot'?3:2))return command('start');
      if(m===(mode==='stale'?4:3) && mode!=='no-slot')return ask();
      return command('wait');
    }
    n++;
    if(n===1)return tool('signal',{kind:'end',reason:'finished first branch'});
    if(n===2)return tool('signal',{kind:'help',reason:'a second view'});
    if(n===5)return tool('board_read',{});
    if(n<6)return tool('explore',{op:'list'});
    const latest=context.messages.findLast(x=>x.role==='toolResult') as {content:{text:string}[]};
    const index=JSON.parse(latest.content[0]!.text) as {kind:string;title:string}[];
    assert.equal(index.filter(x=>x.kind==='proposal' && x.title===question).length,Number(mode==='direct'));
    return pass();
  },{team:{...adviceTeam(true),handoffHints:true,passProposal:'direct'},now:()=>100});
  assert.equal(r.outcome,'solved',r.reason);
  const delivered=events.filter(e=>e.type==='team_delivery' && e.advice?.proposal);
  const seen=contexts.flatMap((ctx,i)=>requests[i]?.purpose==='main'?ctx.messages.flatMap(x=>{
    if(x.role!=='user' || typeof x.content!=='string')return [];
    try{return JSON.parse(x.content)?.proposal??[]}catch{return []}
  }):[]);
  assert.equal(seen.length,Number(mode==='direct'));
  assert.equal(delivered.length,seen.length);
  const action=events.find(e=>e.type==='team_tool' && e.name==='arrange' && e.args.proposal);
  assert.ok(action);
  assert.equal(!!action.result.isError,mode!=='direct');
  if(mode==='direct'){
    const decision=events.find(e=>e.type==='collaboration' && e.name==='wake_end' && e.decision?.goal).decision;
    assert.deepEqual(seen[0],{id:decision.goal,rev:1,classification:'author_opinion',author:'management',question,basis});
    assert.equal(decision.session,delivered[0].agent.session);
    assert.ok(!Object.hasOwn(decision,'proposal'));
  }
});
