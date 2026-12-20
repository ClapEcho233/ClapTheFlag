import assert from 'node:assert/strict';
import {test,type TestContext} from 'node:test';
import {mkdtempSync,mkdirSync,rmSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {normalizeContext,type TranscriptContext} from '@earendil-works/pi-ai';
import {diagnosticAdapter,type Observation} from '../src/provider/adapter.js';
import {profile,withOutput,type ExperimentSlot} from '../src/provider/plan.js';
import {byteSpan,PAGE_BYTES} from '../src/evidence/traces.js';
import {publicResult} from '../src/evidence/capture.js';
import {benchRecipe,type BenchRecipe} from '../src/experiment/bench.js';
import {fitFileOutputs,fitMaterialReplay,fitOutputs,onlyShorterPages,type OutputTrial} from '../src/provider/output.js';
import {DirectHistory} from '../src/provider/visibility.js';
import {digest,upperBound} from '../src/runtime/policy.js';

const text=Array.from({length:1000},(_,i)=>JSON.stringify([i,'river reach',i%37,'ordinary data'])).join('\n').padEnd(40000,' ');
function sample(t:TestContext,body=text){
  const root=mkdtempSync(join(process.cwd(),'local-material-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const dir=join(root,'0');
  mkdirSync(dir);
  writeFileSync(join(dir,'task.json'),JSON.stringify({source:'Contest-CTF',id:'synthetic-table',
    prompt:'Count the rows in the table.',origin:'local-fixture',index:'synthetic',category:'misc',
    asset:'table.txt',sha256:createHash('sha256').update(body).digest('hex')}));
  writeFileSync(join(dir,'table.txt'),body);
  const practice={root,directory:'0',policyId:'a'.repeat(64),capMicros:3_000_000,maxSubmissions:1,
    egress:{mode:'task' as const,minIntervalMs:6000,expires:Date.now()+60000}};
  const records:ExperimentSlot={dataset:'Contest-CTF',template:'synthetic-table',ordinal:0,network:false,repeat:0,arm:'A',
    maxDurationSec:900,cleanRoomRetries:0,totalMicros:6000000,allowCompaction:true,
    windowCut:true,pageFirst:true,paired:true,summarySpace:true,turnSpace:'half'};
  return {practice,records};
}
const wrap=(result:string,traceId='material')=>JSON.stringify({traceId,version:1,field:'result',result});
type Tool={name:string,args:Record<string,unknown>,result:string};
const original:Tool={name:'ctf_material',args:{name:'table.txt'},result:wrap(publicResult(text))};
const command:Tool={name:'run_command',args:{command:'wc',args:['input']},result:wrap('1000','scan')};
const toolSlot=(wire:string,n=0)=>JSON.parse(wire).messages.filter((m:{role:string})=>m.role==='tool')[n];
const team={options:{management:true,pages:true,planning:true,independent:true,solvers:1,requests:1,
  handoffSec:180,reviewSec:300,reviewMicros:3_000_000,storageBytes:2_000_000,shareFacts:true,
  showResumption:true,maxBranches:3},cleanRoomRetries:0};
function read(start:number,end:number):Tool {
  const args={traceId:'material',version:1,field:'result',start,end};
  return {name:'read_trace',args,result:JSON.stringify({status:'ok',text:text.slice(start,end),before:null,after:null,
    sha256:createHash('sha256').update(text).digest('hex'),truncated:false,hostRedacted:false,modeRedactions:0,...args})};
}
async function replay(plan:ReturnType<typeof profile>,steps:Tool[],
    inspect?:(adapter:ReturnType<typeof diagnosticAdapter>,actual:TranscriptContext)=>void){
  const seen:Observation[]=[],bytes:number[]=[],wires:string[]=[],unpaged:number[]=[];
  const agent=plan.preview.team?{session:'local',worker:'test',branch:'branch',role:'main' as const}:undefined;
  const adapter=diagnosticAdapter(plan,'synthetic-fake-only',seen,async(_,init)=>{
    const wire=String(init!.body),n=wires.length,step=steps[n]??command;
    wires.push(wire);
    const data=(v:object)=>'data: '+JSON.stringify({model:plan.preview.model,id:'fake-'+n,...v})+'\n\n';
    const choice=(delta:object,finish_reason:string|null=null)=>({choices:[{index:0,delta,finish_reason}]});
    return new Response(data(choice({tool_calls:[{id:'local-'+n,index:0,type:'function',function:{
      name:step.name,arguments:JSON.stringify(step.args)}}]}))+data(choice({},'tool_calls'))+
      data({...choice({}),usage:{prompt_tokens:35,completion_tokens:9,total_tokens:44}})+'data: [DONE]\n\n',
      {headers:{'Content-Type':'text/event-stream'}});
  },()=>plan.initialStatus!,undefined,undefined,agent);
  let actual=plan.context;
  for(let n=0;n<=steps.length;n++){
    if(n===steps.length)inspect?.(adapter,actual);
    const before=digest(actual),q=adapter.authorize(actual,plan.preview.capMicros,'main');
    assert.equal(q.input,adapter.inputSize(actual));
    unpaged.push(adapter.inputSize(actual,false));
    const now=Date.now(),upper=upperBound(plan.preview.price,q.input,q.output);
    assert.ok(upper.tokens<=plan.model.contextWindow && upper.micros<=plan.preview.capMicros);
    const {reply}=await adapter.send(actual,{...q,id:'local-'+n,purpose:'main',job:'job',epoch:0,
      branch:'branch',index:n,revision:'test',upper,at:now,until:now+60000,...(agent && {agent}),
      stage:'permitted',action:'test',manifest:[]},new AbortController().signal,()=>{});
    assert.equal(seen[n]?.fault,undefined);
    assert.equal(digest(actual),before);
    const wire=wires[n]!;
    assert.equal(Buffer.byteLength(wire),q.input);
    assert.equal(digest(JSON.parse(wire)),q.payload);
    const one=upperBound(plan.preview.price,q.input,1).micros;
    assert.deepEqual(q.requote?.(one),{payload:digest(withOutput(JSON.parse(wire),1)),output:1});
    assert.equal(q.requote?.(one-1),undefined);
    if(seen[n]?.outputPages?.length){
      const changed=structuredClone(actual),m=changed.messages.find(m=>m.role==='toolResult' && m.toolName==='ctf_material');
      if(m?.role==='toolResult' && m.content[0]?.type==='text'){
        m.content[0].text=wrap(text.slice(0,20000)+'!'+text.slice(20001));
        assert.throws(()=>adapter.authorize(changed,plan.preview.capMicros,'main'),/authorization/);
      }
    }
    bytes.push(q.input);
    const call=reply.content[0],step=steps[n];
    if(!step)break;
    assert.ok(call?.type==='toolCall' && call.name===step.name);
    adapter.toolResult(call.id,step.result);
    actual=normalizeContext({messages:[...actual.messages,reply,{role:'toolResult',toolName:step.name,
      toolCallId:call.id,content:[{type:'text',text:step.result}],isError:false,timestamp:0}]});
  }
  return {seen,bytes,unpaged,wires,actual};
}

test('T06 T07 old policy replays complete material whenever the complete request fits',async t=>{
  const {practice,records}=sample(t);
  const plan=profile('raccoon',practice,false,records);
  const {bytes,unpaged,wires,seen}=await replay(plan,[original,command,command]);
  assert.equal(Buffer.byteLength(text),20*PAGE_BYTES);
  assert.deepEqual(bytes,unpaged);
  assert.ok(!wires[0]!.includes('river reach'));
  assert.ok(wires.slice(1).every(w=>w.includes('river reach')));
  assert.ok(seen.every(s=>!s.outputPages));
  t.diagnostic(JSON.stringify({bytes}));
});

for(const arm of ['A','B']) test('T06 T07 T46 only replayed material is shortened / '+arm,async t=>{
  const {practice,records}=sample(t);
  const p=arm==='A'?practice:{...practice,team};
  const r={...records,arm};
  const old=profile('raccoon',p,false,r);
  const off=profile('raccoon',p,false,{...r,materialReplayPages:false});
  const plan=profile('raccoon',p,false,{...r,materialReplayPages:true});
  assert.deepEqual(off.preview,old.preview);
  assert.equal(plan.preview.experiment?.materialReplayPages,true);
  assert.deepEqual(plan.preview.tools,old.preview.tools);
  assert.deepEqual(plan.preview.compaction,old.preview.compaction);
  assert.deepEqual(plan.task,old.task);
  const steps=[original,command,command];
  const plain=await replay(old,steps),short=await replay(plan,steps);
  assert.deepEqual(short.wires.slice(0,2),plain.wires.slice(0,2));
  assert.deepEqual(short.unpaged,plain.bytes);
  for(const i of [2,3]){
    const wire=short.wires[i]!,slot=toolSlot(wire);
    const page=JSON.parse(slot.content);
    assert.ok(short.bytes[i]!<plain.bytes[i]!);
    assert.deepEqual(toolSlot(wire,1),toolSlot(plain.wires[i]!,1));
    assert.equal(page.read,'read_trace');
    assert.equal(page.field,'result');
    assert.equal(page.head.text+text.slice(page.omitted.start,page.omitted.end)+page.tail.text,text);
    assert.equal(page.head.end+page.bytes-page.tail.start,PAGE_BYTES);
    assert.deepEqual(short.seen[i]!.outputPages,[{index:0,bytes:40000,...page.omitted}]);
    const history=new DirectHistory('');
    history.add('ctf_material',original.args,slot);
    for(const start of [0,20000,39998]){
      const hit={traceId:'material',version:1,field:'result' as const,start,end:start+2,quote:text.slice(start,start+2)};
      assert.equal(history.covers(hit,false),start!==20000);
      assert.equal(history.covers({...hit,version:2},false),false);
    }
  }
  const full=short.actual.messages.find(m=>m.role==='toolResult');
  assert.ok(full?.role==='toolResult' && full.content[0]?.type==='text' && full.content[0].text===original.result);
  const mid=read(20000,20000+PAGE_BYTES);
  const page=await replay(plan,[original,command,mid,command]);
  assert.equal(toolSlot(page.wires[3]!,2).content,mid.result);
  assert.equal(toolSlot(page.wires[4]!,2).content,mid.result);
  const history=new DirectHistory('');
  history.add('read_trace',mid.args,toolSlot(page.wires[4]!,2));
  assert.ok(history.covers({traceId:'material',version:1,field:'result',start:20000,end:20002,quote:text.slice(20000,20002)},false));
  t.diagnostic(JSON.stringify({old:plain.bytes,short:short.bytes,read:page.bytes,extraReadBytes:page.bytes[3]!-short.bytes[2]!}));
});

test('T03 T06 T07 shorter views are UTF-8 aligned, reversible and do not widen ordinary pages',()=>{
  const row='x'.repeat(PAGE_BYTES/2-1)+'文'+('a\r\n😀'.repeat(2000))+'文'+'y'.repeat(PAGE_BYTES/2-1);
  const bytes=Buffer.from(row),raw=wrap(row);
  for (const n of [0,1000,Buffer.byteLength(JSON.stringify(raw))-1000]){
    const slot={output:raw},prior=fitOutputs([slot],n),before=slot.output;
    const shown=fitMaterialReplay(slot,raw,0);
    if (prior.length && 'start' in prior[0]!) {
      if (shown) assert.ok(shown.start<=prior[0].start && shown.end>=prior[0].end);
      else assert.equal(slot.output,before);
    }
    if(n===0)assert.ok(shown);
    assert.ok(Buffer.byteLength(JSON.stringify(slot.output))<=Buffer.byteLength(JSON.stringify(before)));
    const view=JSON.parse(slot.output);
    let recovered=view.head.text;
    for(let i=view.omitted.start;i<view.omitted.end;){
      const part=byteSpan(bytes,i,Math.min(i+PAGE_BYTES,view.omitted.end));
      assert.equal(part.start,i);
      assert.ok(part.end>i);
      recovered+=part.text;
      i=part.end;
    }
    assert.equal(recovered+view.tail.text,row);
  }
  for(const value of ['a'.repeat(PAGE_BYTES),'a'.repeat(PAGE_BYTES+1),'😀'.repeat(10)]){
    const slot={content:wrap(value)};
    assert.equal(fitMaterialReplay(slot,slot.content,0),undefined);
    assert.equal(slot.content,wrap(value));
  }
});

test('T42 materialReplayPages is off by default, requires half and is pinned to paired or development runs',t=>{
  const {practice,records}=sample(t);
  const recipe:BenchRecipe={route:'raccoon',settings:['collaboration'],paired:true,dataset:'Contest-CTF',maxSubmissions:1,
    minIntervalMs:6000,expires:practice.egress.expires,capMicros:practice.capMicros,totalMicros:records.totalMicros,
    allowCompaction:true,pageFirst:true,windowCut:true,summarySpace:true,turnSpace:'half'};
  assert.deepEqual(benchRecipe(recipe),benchRecipe({...recipe,materialReplayPages:false}));
  assert.equal(benchRecipe({...recipe,materialReplayPages:true}).materialReplayPages,true);
  const developmentOf='b'.repeat(64);
  assert.equal(benchRecipe({...recipe,paired:false,totalMicros:recipe.capMicros,developmentOf,materialReplayPages:true}).materialReplayPages,true);
  const {paired:_,...dev}=records;
  const fresh=profile('raccoon',{...practice,team},false,{...dev,arm:'B',developmentOf,materialReplayPages:true});
  assert.equal(fresh.preview.experiment?.materialReplayPages,true);
  for(const invalid of [{turnSpace:true},{turnSpace:false},{minIntervalMs:5999},{materialReplayPages:null},
      {materialReplayPages:undefined},{dataset:'InterCode-CTF'},{settings:['management']}]){
    assert.throws(()=>benchRecipe({...recipe,materialReplayPages:true,...invalid} as unknown as BenchRecipe));
  }
  assert.throws(()=>profile('raccoon',{...practice,...{materialReplayPages:true}},false,records));
  for(const invalid of [{arm:'B'},{turnSpace:true},{paired:false},{materialReplayPages:1}])
    assert.throws(()=>profile('raccoon',practice,false,{...records,materialReplayPages:true,...invalid} as ExperimentSlot));
});

test('T25 T31 signalProgress command adds one optional parameter on private serial B only',t=>{
  const {practice,records}=sample(t);
  const opts={...team.options,privateWork:true,showAdvice:true,handoffHints:true,passProposal:'direct' as const};
  const full={...records,arm:'B',privateWork:true as const};
  const frozen=(signalProgress:true|'reply'|'command')=>({...practice,team:{...team,options:{...opts,signalProgress}}});
  const previous=profile('raccoon',frozen('reply'),false,full),on=profile('raccoon',frozen('command'),false,full);
  assert.equal(on.preview.team?.options.signalProgress,'command');
  assert.notEqual(on.preview.team?.hash,previous.preview.team?.hash);
  assert.deepEqual(on.preview.team?.roles.slice(1),previous.preview.team?.roles.slice(1));
  const declarations=(p:typeof on)=>JSON.parse(JSON.stringify(p.body)).tools.map((t:{function:object})=>t.function);
  const old=declarations(previous),fresh=declarations(on);
  assert.deepEqual(old,declarations(profile('raccoon',frozen(true),false,full)));
  const cmd=fresh.find((t:{name:string})=>t.name==='run_command');
  assert.deepEqual(cmd.parameters.properties.progress,{type:'string',minLength:1});
  assert.ok(!cmd.parameters.required.includes('progress'));
  assert.match(cmd.description,/progress.*私有.*代码.*文件.*输出/);
  delete cmd.parameters.properties.progress;
  cmd.description=old.find((t:{name:string})=>t.name==='run_command').description;
  assert.deepEqual(fresh,old);
  assert.throws(()=>profile('raccoon',frozen('command'),false,{...full,arm:'A'}));
  const unbound={...frozen('command'),team:{...team,options:{...opts,privateWork:false,signalProgress:'command' as const}}};
  assert.throws(()=>profile('raccoon',unbound,false,{...records,arm:'B'}));
});

test('T25 T31 signalProgress reply is a serial contest B setting without additional tool or prompt changes',t=>{
  const {practice,records}=sample(t);
  const options={...team.options,showAdvice:true,handoffHints:true,passProposal:'direct' as const,signalProgress:true};
  const before={...practice,team:{...team,options}};
  const on={...practice,team:{...team,options:{...options,signalProgress:'reply' as const}}};
  const full={...records,arm:'B'};
  const old=profile('raccoon',before,false,full),enabled=profile('raccoon',on,false,full);
  assert.equal(enabled.preview.team?.options.signalProgress,'reply');
  assert.notEqual(enabled.preview.team?.hash,old.preview.team?.hash);
  assert.deepEqual(enabled.preview.team?.roles,old.preview.team?.roles);
  assert.deepEqual(enabled.body,old.body);
  const {paired:_,...dev}=full;
  assert.equal(profile('raccoon',on,false,{...dev,developmentOf:'b'.repeat(64)}).preview.team?.options.signalProgress,'reply');
  for(const patch of [{arm:'A'},{arm:'single'},{dataset:'InterCode-CTF'}])
    assert.throws(()=>profile('raccoon',on,false,{...full,...patch} as ExperimentSlot));
  assert.throws(()=>profile('raccoon',{...on,egress:{...practice.egress,minIntervalMs:5999}},false,full));
  for(const patch of [{showAdvice:false},{handoffHints:false},{passProposal:true},{requests:2},{signalProgress:'always'}])
    assert.throws(()=>profile('raccoon',{...on,team:{...team,options:{...options,...patch} as typeof options}},false,full));
});

test('T07 T25 T31 advicePages is scoped to the frozen Solver of a serial contest B plan',t=>{
  const {practice,records}=sample(t);
  const opts={...team.options,showAdvice:true};
  const fresh={...practice,team:{...team,options:opts}};
  const off={...practice,team:{...team,options:{...opts,advicePages:false}}};
  const on={...practice,team:{...team,options:{...opts,advicePages:true}}};
  const full={...records,arm:'B',materialReplayPages:true,showTime:true as const};
  const old=profile('raccoon',fresh,false,full),enabled=profile('raccoon',on,false,full);
  assert.deepEqual(profile('raccoon',off,false,full).preview,old.preview);
  assert.equal(enabled.preview.team?.options.advicePages,true);
  assert.notEqual(enabled.preview.team?.hash,old.preview.team?.hash);
  assert.deepEqual(enabled.preview.team?.roles,old.preview.team?.roles);
  assert.deepEqual(enabled.body,old.body);
  const {paired:_,...dev}=full;
  assert.equal(profile('raccoon',on,false,{...dev,developmentOf:'b'.repeat(64)}).preview.team?.options.advicePages,true);
  assert.throws(()=>profile('raccoon',{...fresh,...{advicePages:true}},false,full),/team option/);
  assert.throws(()=>profile('raccoon',fresh,false,{...full,...{advicePages:true}}),/team option/);
  for(const bad of [{arm:'A'},{arm:'single'},{paired:false},{dataset:'InterCode-CTF'},{pageFirst:false},
      {windowCut:false},{allowCompaction:false}])
    assert.throws(()=>profile('raccoon',on,false,{...full,...bad} as ExperimentSlot));
  for(const bad of [{showAdvice:false},{requests:2},{solvers:2},{planning:false},{independent:false},
      {advicePages:null},{advicePages:'yes'},{advicePages:undefined}])
    assert.throws(()=>profile('raccoon',{...on,team:{...team,options:{...on.team.options,...bad} as typeof on.team.options}},false,full));
  assert.throws(()=>profile('raccoon',{...on,maxSubmissions:10},false,full),/advicePages/);
  assert.throws(()=>profile('raccoon',{...on,egress:{...practice.egress,minIntervalMs:5999}},false,full),/advicePages/);
  const make=(plan:ReturnType<typeof profile>,role:'main'|'management')=>
    diagnosticAdapter(plan,'fixture-only',[],async()=>{throw new Error('no request expected')},
      ()=>plan.initialStatus!,undefined,undefined,{role,worker:'local',branch:'local',session:'local'});
  assert.equal(make(old,'main').adviceSize,undefined);
  assert.equal(make(enabled,'management').adviceSize,undefined);
  assert.equal(typeof make(enabled,'main').adviceSize,'function');
});

test('T07 T25 advicePages cannot charge extra bytes when earlier material replays leave unused room',async t=>{
  const {practice,records}=sample(t);
  const plan=profile('raccoon',{...practice,team:{...team,options:{...team.options,showAdvice:true,advicePages:true}}},
    false,{...records,arm:'B',materialReplayPages:true,showTime:true});
  const content=JSON.stringify({advice:{id:'advice/example',rev:1,classification:'author_opinion',
    finding:'Two colors',verify:'Compare the labels',basis:[]}});
  const out=await replay(plan,[original,original,original,command],(adapter,base)=>{
    const trial=normalizeContext({messages:[...base.messages,{role:'user',timestamp:0,content}]});
    const limit=plan.model.contextWindow-plan.preview.maxOutputTokens;
    assert.ok(adapter.inputSize(base,false)>limit);
    const before=adapter.inputSize(base),after=adapter.inputSize(trial);
    assert.ok(after>before && after<=limit);
    assert.equal(adapter.adviceSize!(trial),undefined);
    t.diagnostic(JSON.stringify({before,after,limit}));
  });
  assert.equal(out.wires.length,5);
  assert.ok(!out.wires.at(-1)!.includes('Compare the labels'));
});

test('T06 T25 advicePages rejects a shifted gap, complete results, changed sources and the entire latest exchange',()=>{
  const raw=wrap('a'.repeat(6000));
  const view=(name:string,original:string,content:string,prior=true):OutputTrial=>({name,original,slot:{content},prior});
  const a={content:raw},b={content:raw};
  assert.ok(fitMaterialReplay(a,raw,0));
  assert.ok(fitOutputs([b],5000).length);
  const old=view('ctf_material',raw,a.content),short=view('ctf_material',raw,b.content);
  assert.ok(onlyShorterPages([old],[short]));
  assert.ok(!onlyShorterPages([short],[old]));
  assert.ok(!onlyShorterPages([view('ctf_material',raw,raw)],[short]));
  assert.ok(!onlyShorterPages([old],[{...short,original:wrap('changed')}]));
  assert.ok(!onlyShorterPages([old,{...old,prior:false}],[short,{...short,prior:false}]));
  const shifted=JSON.parse(b.content);
  shifted.head.text='a'.repeat(1001);
  shifted.head.end=shifted.omitted.start=1001;
  const bad=JSON.stringify(shifted);
  assert.ok(bad.length<a.content.length);
  assert.ok(!onlyShorterPages([old],[view('ctf_material',raw,bad)]));
  for(const [name,value] of [
    ['read_file',{start:0,end:6000,text:'文'.repeat(2000),version:'one'}],
    ['list_files',{files:Array.from({length:150},(_,i)=>({path:'one/'+i})),offset:0,snapshot:'one'}],
  ] as const){
    const raw=JSON.stringify({exit:0,result:JSON.stringify(value)});
    const first={content:raw},second={content:raw};
    fitFileOutputs([first],500);
    fitFileOutputs([second],1500);
    const prior=view(name,raw,first.content),smaller=view(name,raw,second.content);
    assert.ok(onlyShorterPages([prior],[smaller]));
    assert.ok(!onlyShorterPages([smaller],[prior]));
    assert.ok(!onlyShorterPages([view(name,raw,raw)],[prior]));
    assert.ok(!onlyShorterPages([{...prior,prior:false}],[{...smaller,prior:false}]));
  }
});

test('T06 T07 mandatory paging wins, repeated material reads are fresh, and command pages are unchanged',async t=>{
  const {practice,records}=sample(t);
  const base=profile('raccoon',practice,false,records);
  const plan=profile('raccoon',practice,false,{...records,materialReplayPages:true});
  const large={...command,result:wrap('X'.repeat(65536),'large-command')};
  for(const steps of [[original,large],[original,original],[large,command]]){
    const old=await replay(base,steps),now=await replay(plan,steps);
    const prior=JSON.parse(toolSlot(old.wires[2]!).content),view=JSON.parse(toolSlot(now.wires[2]!).content);
    assert.deepEqual(toolSlot(now.wires[2]!,1),toolSlot(old.wires[2]!,1));
    assert.ok(now.bytes[2]!+plan.preview.maxOutputTokens<=plan.model.contextWindow);
    if(steps[0]===large)assert.deepEqual(now.wires,old.wires);
    else {
      if (steps[1]===large)assert.ok(prior.partial && view.omitted.start<=prior.omitted.start && view.omitted.end>=prior.omitted.end);
      assert.equal(view.partial,true);
      assert.deepEqual(now.seen[2]!.outputPages,[{index:0,bytes:40000,...view.omitted}]);
    }
  }
});

test('T46 cost bound for an insistence on rereading all omitted bytes one call per turn',async t=>{
  const {practice,records}=sample(t);
  const from=PAGE_BYTES/2,end=Buffer.byteLength(text)-from;
  const reads=Array.from({length:Math.ceil((end-from)/PAGE_BYTES)},(_,i)=>read(from+i*PAGE_BYTES,Math.min(from+(i+1)*PAGE_BYTES,end)));
  assert.equal(reads.length,19);
  assert.equal(reads.map(r=>JSON.parse(r.result).text).join(''),text.slice(from,end));
  for(const arm of ['A','B']){
    const plan=profile('raccoon',arm==='A'?practice:{...practice,team},false,{...records,arm,materialReplayPages:true});
    const {bytes,wires}=await replay(plan,[original,command,...reads]);
    assert.equal(wires.length,3+reads.length);
    const final=wires.at(-1)!;
    for (const [i,r] of reads.entries())assert.equal(toolSlot(final,i+2).content,r.result);
    assert.ok(bytes.every(b=>b+plan.preview.maxOutputTokens<=plan.model.contextWindow));
    const extra=bytes.slice(3);
    t.diagnostic(JSON.stringify({arm,addedRequests:extra.length,sumInputBytes:extra.reduce((a,b)=>a+b,0),lastInputBytes:extra.at(-1)}));
  }
});
