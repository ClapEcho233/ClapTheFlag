import {test} from 'node:test';
import assert from 'node:assert/strict';
import {templates,generate,sha} from '../src/experiment/cases.js';
import {expected} from '../src/experiment/oracle.js';

for(const key of templates)test('E0 '+key+' repeatable, disjoint inputs and a template-level family',()=>{
  const dev=generate(key,'development',217,0);
  assert.deepEqual(dev,generate(key,'development',217,0));
  const versions=[dev,generate(key,'reserve',217,0),generate(key,'development',218,0),generate(key,'development',217,1)];
  assert.equal(new Set(versions.map(v=>v.manifest.id)).size,4);
  assert.equal(new Set(versions.map(v=>v.manifest.family)).size,1);
  assert.equal(new Set(versions.map(v=>v.manifest.sha256)).size,4);
  for(const {manifest,input} of versions){
    assert.equal(sha(input),manifest.sha256);
    assert.doesNotMatch(manifest.prompt,/ask_memory|ctf_submit|run_command|context_view|share_fact|checkout|explore|步骤|工具/);
    assert.ok(Buffer.byteLength(input)>0 && Buffer.byteLength(input)<=4<<20);
    const h=expected(key,input);
    assert.match(h,/^[0-9a-f]{64}$/);
    assert.ok(!input.includes(h) && !JSON.stringify(manifest).includes(h));
  }
});
test('E0 independent calculations cover empty, boundary, revision, tie, skipped records and negative sums',()=>{
  assert.equal(expected('C01','1\tKEEP\t7\n2\tHOLD\t6\n3\tKEEP\t7\n'),sha('7,7'));
  assert.equal(expected('C02',''),sha('0,0,0,0,0,0,0'));
  assert.equal(expected('C02','1\t2\t5\t1\n1\t7\t3\t0\n'),sha('0,10,0,0,0,0,0'));
  assert.equal(expected('C03','2\t20\n2\t19\n'),sha('0,0,22,0,0'));
  const tie=Array.from({length:8},(_,site)=>Array.from({length:12},(_,i)=>[site,i,-1].join('\t')).join('\n')).join('\n');
  assert.equal(expected('C04',tie),sha(Array(8).fill('0,-11').join(',')));
  assert.equal(expected('C05','C\t3\t4\nV\t3\t5\nV\t4\t2\nF\t3\t5'),sha('1,20'));
  assert.equal(expected('C06','R\ta\t1\t3\nR\ta\t2\t5\nQ\ta\t1'),sha('3'));
  assert.throws(()=>expected('C06','Q\ta\t1'));
  assert.equal(expected('C07','1\tNA\t0\n2\t4\t2'),sha('1,8,2'));
  assert.equal(expected('C08','O\t0\t2\t1\nO\t0\t1\t2\nO\t1\t2\t1\nP\t0\t2\t7'),sha('13,3,0,0,0,0'));
  assert.equal(expected('C09','1\t3\t2\n2\t2\t3'),sha('1,6,2'));
  assert.equal(expected('C10','-1\n251\n1\n0'),sha('4'));
  assert.equal(expected('C11','0\t1\t1\n1\t1800\t2\n0\t1800\t3'),sha('3,2'));
  assert.equal(expected('C12','0\t1\t1\tI\t5\n0\t2\t1\tI\tNA\n1\t1\t1\tO\t3\n2\t1\t1\tI\t4'),
    sha('0,0,0,0,3,4,0,0,0,0,0,0'));
});

import {recipe,schedule,type Recipe} from '../src/experiment/recipe.js';
const base:Recipe={route:'sol',templates:['C01','C02'],seed:10,repeats:2,capMicros:300000,totalMicros:2400000,
  maxDurationSec:90,expires:2000000000000,maxSubmissions:2,
  base:{options:{management:false,pages:false,independent:false,planning:false,
    solvers:1,requests:2,handoffSec:3,reviewMicros:5000,reviewSec:30,storageBytes:1000000},cleanRoomRetries:0},
  change:{option:'management',value:true}};
test('E0 schedule counterbalances by pair, rejects extra variables, invalid combinations and hidden ceilings',()=>{
  assert.deepEqual([...schedule(base)].map(s=>s.arm),['A','B','B','A','A','B','B','A']);
  assert.equal(recipe(base).arms[0]!.team,undefined);
  assert.equal(recipe(base).arms[1]!.team!.options.management,true);
  for (const change of [{option:'pages',value:true},{option:'context',value:false},{option:'context',value:true,also:'pages'},
    {option:'management',value:1},{option:'solvers',value:2},{option:'requests',value:3},{option:'__proto__',value:true}])
    assert.throws(()=>recipe({...base,change} as Recipe));
  for(const change of [{maxSubmissions:0},{maxRounds:0},{maxDurationSec:-1},{totalMicros:1},{repeats:0},{capMicros:1.1},
    {route:'any'},{templates:['C01','C01']},{templates:['C13']},{seed:-1},{extra:true}])
    assert.throws(()=>recipe({...base,...change} as Recipe));
  const serial={...base.base,options:{...base.base.options,management:true}};
  assert.deepEqual([...schedule({...base,base:serial,change:{option:'solvers',value:2}})].map(s=>s.team!.options.solvers),
    [1,2,1,2,1,2,1,2]);
});

test('E0 every supported contrast preserves unrelated team options, trial limits and the paired manifest',()=>{
  const changes:NonNullable<Recipe['change']>[]=[
    {option:'management',value:true},{option:'pages',value:true},
    {option:'planning',value:true},{option:'independent',value:true},{option:'shareFacts',value:true},
    {option:'inheritWork',value:true},{option:'showResumption',value:true},{option:'solvers',value:2},{option:'maxBranches',value:2},
    {option:'cleanRoomRetries',value:1},{option:'maxCpuSeconds',value:2},
    {option:'maxMemoryBytes',value:64<<20},{option:'totalCpuSeconds',value:5}];
  for(const change of changes){
    const {option,value}=change;
    const options=structuredClone(base.base.options);
    options.management=!['management','cleanRoomRetries'].includes(option);
    if(['maxCpuSeconds','maxMemoryBytes','totalCpuSeconds'].includes(option)){
      options.inheritWork=true;
      options.compute={cpuSeconds:1,memoryBytes:32<<20,maxCpuSeconds:1,maxMemoryBytes:32<<20,totalCpuSeconds:2};
    }
    const input={...base,maxRounds:20,base:{options,cleanRoomRetries:0},change};
    const original=structuredClone(input);
    const rows=[...schedule(input)];
    assert.deepEqual(input,original);
    assert.equal(rows.length,8);
    for(const row of rows) {
      const b=row.arm==='B';
      assert.equal(row.pair,Math.floor(row.ordinal/2));
      assert.equal(row.template,base.templates[row.pair%2]);
      assert.equal(row.repeat,Math.floor(row.pair/2));
      const expected=structuredClone(original.base);
      if(b) {
        if(option==='cleanRoomRetries')expected.cleanRoomRetries=1;
        else Object.assign(expected.options.compute??expected.options,{[option]:value});
      }
      assert.deepEqual(row.limits,{maxDurationSec:90,maxRounds:20,totalMicros:2400000,
        cleanRoomRetries:expected.cleanRoomRetries},option);
      assert.deepEqual(row.team,expected.options.management?expected:undefined,option);
    }
  }
});

test('E0 C10 explicit resource ceilings are independent, narrow-only and require a command workspace',()=>{
  const limits={cpuSeconds:1,memoryBytes:32<<20,maxCpuSeconds:2,maxMemoryBytes:64<<20,totalCpuSeconds:5};
  const input={...base,change:{option:'pages' as const,value:true},base:{...base.base,options:{...base.base.options,management:true,inheritWork:true,compute:limits}}};
  const configured=recipe(input);
  assert.deepEqual(configured.arms[0]!.team!.options, input.base.options);
  const changed=recipe({...input,change:{option:'maxCpuSeconds',value:1}});
  assert.deepEqual(changed.arms[1]!.team!.options,{...input.base.options,compute:{...limits,maxCpuSeconds:1}});
  for(const patch of [{cpuSeconds:0},{maxCpuSeconds:3},{maxMemoryBytes:(64<<20)+1},{maxMemoryBytes:32},
    {cpuSeconds:1.5},{totalCpuSeconds:0},{cpuSeconds:2,totalCpuSeconds:1},{totalCpuSeconds:Number.MAX_SAFE_INTEGER},{x:true}])
    assert.throws(()=>recipe({...input,base:{...input.base,options:{...input.base.options,compute:{...limits,...patch}}}}));
  assert.throws(()=>recipe({...input,base:{...input.base,options:{...input.base.options,inheritWork:false}}}));
});

import {Measurement,measurements,sessionStats} from '../src/experiment/measure.js';
const emptyLedger={attempts:()=>[]};

test('C01 delivered evidence excludes HOLD collisions and distinguishes repeated rows by ordinal',()=>{
  const m=new Measurement('C01','1\tKEEP\t600001\n2\tHOLD\t600001\n3\tKEEP\t600001\n4\tKEEP\t700002\n');
  const present=(result:string)=>m.observe({type:'request',purpose:'main',
    body:{input:[{type:'function_call_output',output:JSON.stringify({result})}]}});
  present('2\tHOLD\t600001');
  present('4\tKEEP\t700002\n1\tKEEP\t600001');
  present('600001,600001,700002');
  const summary=m.finish(emptyLedger,'job',[],true);
  assert.equal(summary.counts.firstVisible,0);
  assert.equal(summary.counts.everVisible,3);
  assert.equal(summary.counts.cluePresentations,5);
  assert.deepEqual(summary.visibility,[{firstRequest:2,position:2,presentations:2},
    {firstRequest:3,position:2,presentations:1},{firstRequest:2,position:1,presentations:2}]);
  assert.ok(!JSON.stringify(summary).includes('600001'));
  assert.deepEqual(measurements({...summary,secret:1}),summary);
  assert.equal(measurements({...summary,visibility:[{}]}),undefined);
});

test('C07 failed commands and C03 version conflicts are distinct and cannot recover in another session',()=>{
  const m=new Measurement('C07','');
  let id=0;
  const send=(session:string,exit:number|null,reason:string|null=null)=>{
    const fields={agent:{session},action:String(++id),tool:'run_command',callId:String(id)};
    m.observe({type:'tool_start',...fields,args:{command:'wc'}});
    m.observe({type:'tool_result',...fields,result:JSON.stringify({exit,reason})});
  };
  send('A',1);
  send('B',0);
  send('A',null,'version_conflict');
  const a=m.finish(emptyLedger,'j',[],true).counts;
  assert.equal(a.commands,2);
  assert.equal(a.failedCommands,1);
  assert.equal(a.successfulAfterFailure,0);
  assert.equal(a.repeatedCommands,0);
  assert.equal(a.versionConflicts,1);
});

test('T42 attempt and request counters distinguish legacy, failure and successful split summaries',()=>{
  const m=new Measurement(undefined,'');
  for(const type of ['compaction','compaction','request','request','compaction_committed','session_restored'])
    m.observe({type,purpose:'compression'});
  const fresh=m.finish(emptyLedger,'job',[],true);
  const {summaryRequests,successfulCompactions,sessionRestores,...old}=fresh.counts;
  const legacy=measurements({...fresh,counts:old});
  assert.ok(legacy);
  assert.equal(sessionStats([legacy]).summaryRequests,null);
  assert.deepEqual(sessionStats([legacy,fresh,{...fresh,complete:false}]),
    {measuredTrials:1,attempts:2,summaryRequests:2,committed:1,restores:1});
  assert.equal(measurements({...fresh,counts:{...old,summaryRequests}}),undefined);
  assert.equal(measurements({...fresh,counts:{...fresh.counts,summaryRequests:0}}),undefined);
  assert.equal(measurements({...fresh,counts:{...fresh.counts,summaryRequests:5}}),undefined);
});

import {restrictions} from '../src/provider/egress.js';
test('T07 pacing is explicit, positive, serial, and shared by every comparison arm',()=>{
  const serial={...base,base:{...base.base,options:{...base.base.options,requests:1}}};
  assert.ok(!Object.hasOwn(recipe(serial).recipe,'minIntervalMs'));
  assert.deepEqual(restrictions({mode:'task'}),{mode:'task'});
  assert.throws(()=>recipe({...base,minIntervalMs:5}),/serial/);
  assert.equal(recipe({...serial,minIntervalMs:1}).recipe.minIntervalMs,1);
  for(const minIntervalMs of [0,-1,0.2,Infinity,Number.MAX_SAFE_INTEGER+1]){
    assert.throws(()=>recipe({...serial,minIntervalMs}));
    assert.throws(()=>restrictions({mode:'task',minIntervalMs}));
  }
});

test('T25 T31 privateWork cannot be requested by an ordinary team or synthetic recipe',async()=>{
  const {providerTeam,teamOption,lockedPractice}=await import('../src/provider/plan.js');
  const team={options:{...base.base.options,management:true,requests:1,maxBranches:2},cleanRoomRetries:0};
  const input={...base,route:'raccoon' as const,change:{option:'pages' as const,value:true}};
  for(const enabled of [false,true]){
    const option={...team,options:{...team.options,privateWork:enabled}};
    const original=structuredClone(option);
    const ways=[
      ()=>providerTeam(option),
      ()=>teamOption(['--team='+JSON.stringify(option)]),
      ()=>lockedPractice({team:option,directory:'fixture',capMicros:123}).team,
      ()=>recipe({...input,base:option}).recipe.base,
    ];
    for(const way of ways){
      if(enabled)assert.throws(way,/privateWork/);
      else assert.deepEqual(way(),team);
    }
    assert.deepEqual(option,original);
  }
});

test('T28 advice delivery uses only the submitted main request and separates a manual body from its index',()=>{
  const m=new Measurement(undefined,'');
  m.observe({type:'start',team:{options:{showAdvice:true}}});
  const main={purpose:'main',agent:{session:'a',role:'main'}};
  const confirm=(id:string,advice:object)=>{
    m.observe({type:'request',...main,requestId:id,body:{messages:[]}});
    const sent={type:'team_delivery',...main,requestId:id,advice};
    m.observe(sent);
    m.observe(sent);
  };
  m.observe({type:'team_tool',name:'board_read',result:{isError:false}});
  m.observe({type:'team_delivery',...main,requestId:'unsent',advice:{manual:true}});
  confirm('one',{index:true,automatic:true});
  confirm('two',{manual:true});
  confirm('three',{manual:true,index:true});
  const fresh=m.finish(emptyLedger,'job',[],true);
  const delivery=(raw:unknown)=>measurements(raw)?.adviceDelivery;
  assert.deepEqual(delivery(fresh),{automatic:1,manual:2,index:2});
  for(const automatic of [-1,1.25,4,NaN,'1',true,null]){
    assert.equal(delivery({...fresh,adviceDelivery:{automatic,manual:0,index:0}}),undefined);
  }
  const legacy=new Measurement(undefined,'');
  legacy.observe({type:'request',requestId:'off',...main,body:{messages:[]}});
  legacy.observe({type:'team_delivery',...main,requestId:'off',advice:{automatic:true}});
  assert.equal(delivery(legacy.finish(emptyLedger,'job',[],true)),undefined);
});

import {fitOutputs} from '../src/provider/output.js';

test('T28 T42 a paged result retains its identifier and an absent version remains omitted',()=>{
  for(const responses of [false,true])for(const folded of [false,true]){
    const m=new Measurement(undefined,'');
    const full={traceId:'active',version:2,field:'result',result:'sequence\n'.repeat(700)};
    for(const [i,item] of [full,{...full,version:1},{...full,traceId:'dropped'}].entries()){
      m.observe({type:'tool_result',tool:'run_command',action:'run'+i,callId:'call'+i,result:JSON.stringify(item)});
    }
    const slot={content:JSON.stringify(full)};
    assert.ok(fitOutputs([slot],2000,folded).length);
    const {partial,lossless}=JSON.parse(slot.content);
    assert.equal(partial,true);
    assert.equal(!!lossless,folded);
    const body=responses?{input:[{type:'function_call_output',output:slot.content,call_id:'call0'}]}:
      {messages:[{role:'tool',content:slot.content,tool_call_id:'call0'}]};
    m.observe({type:'request',purpose:'management',body});
    m.observe({type:'request',purpose:'main',body});
    m.observe({type:'request',purpose:'main',body});
    const out=m.finish(emptyLedger,'job',[],true);
    assert.equal(out.complete,true);
    assert.equal(out.counts.resultsDue,3);
    assert.equal(out.counts.resultsOmitted,2);
    assert.equal(out.counts.deliveredRanges,0);
    assert.ok(!JSON.stringify(out).includes('sequence'));
  }
});

test('T28 T46 exact quote receipts count only after delivery and bind their actual requested version',()=>{
  const m=new Measurement(undefined,'');
  const ref={traceId:'source',version:3,field:'result'};
  const source={...ref,result:'左兰右'};
  m.observe({type:'tool_result',tool:'run_command',action:'r',callId:'r',result:JSON.stringify(source)});
  const read=(id:string,version:number,text:string,echo:boolean)=>{
    const base={action:id,callId:id,tool:'read_trace'};
    m.observe({...base,type:'tool_start',args:{...ref,version,start:3,end:6,quote:'兰'}});
    const result=JSON.stringify({status:'ok',text,before:'左',after:'右'});
    m.observe({...base,type:'tool_result',result});
    if(!echo)return;
    const row={role:'tool',content:result,tool_call_id:id};
    for(const agent of [{session:'other'},undefined,undefined])
      m.observe({type:'request',purpose:'main',body:{messages:[row]},agent});
  };
  read('1',3,'兰',false);
  read('2',3,'兰',true);
  read('3',1,'兰',true);
  read('4',3,'蓝',true);
  m.observe({type:'clean_room',accepted:true});
  read('5',3,'兰',true);
  const out=m.finish(emptyLedger,'job',[],true);
  assert.equal(out.complete,true);
  assert.equal(out.counts.traceReads,5);
  assert.equal(out.counts.deliveredRanges,4);
  assert.equal(out.counts.verifiedRanges,2);
  assert.equal(out.counts.matchingRanges,1);
  assert.equal(out.counts.rangeBytes,12);
  assert.equal(out.counts.resultsOmitted,1);
  assert.ok(!JSON.stringify(out).includes('兰'));
});

test('T28 T42 Solver progress after compaction is measured within the same session only',()=>{
  const m=new Measurement(undefined,'');
  const session=(id:string,role='main')=>{
    const agent={session:id,role};
    const event=(type:string,purpose?:string)=>m.observe({agent,type,purpose,body:{messages:[]}});
    return {send:()=>event('request',role),
      checkpoint:()=>{event('compaction');event('request','compression');event('compaction_committed');},
      retry:()=>{event('compaction');event('request','compression');event('request','compression');event('compaction_failed');}};
  };
  m.observe({type:'start',config:{allowCompaction:true}});
  const a=session('a'),b=session('b'),manager=session('mgr','management');
  a.checkpoint();manager.checkpoint();manager.send();manager.retry();
  b.send();b.retry();a.send();a.retry();
  a.checkpoint();b.send();a.send();b.checkpoint();a.send();a.retry();
  m.observe({type:'clean_room',accepted:true});b.send();b.retry();
  const result=m.finish(emptyLedger,'job',[],true);
  const expected={committed:3,followedByMain:2,oneTurnToNext:1};
  assert.deepEqual(Reflect.get(result,'solverCompaction'),expected);
  const copy=measurements({...result,solverCompaction:{...expected,foreign:'hidden'}});
  assert.ok(copy);
  assert.deepEqual(copy,result);
  for(const corrupt of [undefined,null,{}, {...expected,oneTurnToNext:3},{...expected,followedByMain:-1},
    {...expected,committed:5},{...expected,followedByMain:3.1}]){
    const old=measurements({...result,solverCompaction:corrupt});
    assert.ok(old);
    assert.equal(Reflect.get(old,'solverCompaction'),undefined);
  }
  assert.deepEqual(Reflect.get(sessionStats([{...copy,complete:false},copy,undefined]),'solverCompaction'),
    {...expected,measuredTrials:1});
  assert.equal(Reflect.get(sessionStats([{...copy,complete:false}]),'solverCompaction'),undefined);
});

test('T42 a paused branch is not a new Solver and a split summary only counts once',()=>{
  const m=new Measurement(undefined,'');
  m.observe({type:'start',config:{allowCompaction:true}});
  const event=(type:string,purpose?:string)=>m.observe({type,branchId:'worker',purpose,body:{messages:[]}});
  event('compaction');event('request','compression');event('compaction_committed');
  event('session_restored');event('request','main');event('compaction');
  event('request','compression');event('request','compression');event('compaction_committed');
  const result=m.finish(emptyLedger,'job',[],true);
  assert.deepEqual(Reflect.get(result,'solverCompaction'),{committed:2,followedByMain:1,oneTurnToNext:1});
  const off=new Measurement(undefined,'');
  off.observe({type:'start',config:{allowCompaction:false}});
  const normal=off.finish(emptyLedger,'job',[],true);
  assert.equal(Reflect.get(normal,'solverCompaction'),undefined);
  assert.equal(Reflect.get(sessionStats([normal]),'solverCompaction'),undefined);
});
