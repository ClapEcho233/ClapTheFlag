import { createHash } from 'node:crypto';
import { contestRevisions,contests,contestTask } from '../src/provider/contest-source.js';
import { intercodeTask } from '../src/provider/intercode-source.js';
import { localFlash } from '../src/provider/plan.js';
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test, type TestContext } from 'node:test';
import { Evaluation } from '../src/evaluation.js';
import { Ledger } from '../src/runtime/ledger.js';
import { EvidenceStore } from '../src/evidence/store.js';
import { Refusal } from '../src/runtime/calls.js';
import { authorizeBench, benchRecipe, benchReport, freezeBench, previewBench, selectBench, stopBench,
  type BenchRecipe } from '../src/experiment/bench.js';
import { stream } from '../src/experiment/rehearse.js';
import { simulateBench } from '../src/provider/check.js';
import { publicRoot } from '../src/provider/trio.js';
import { benchmarkTask, trioCatalog } from '../src/provider/trio-source.js';
import { authorizeExperiment } from '../src/experiment/plan.js';

const signal=()=>AbortSignal.timeout(60000);
function finishWithoutCandidate(model:string) {
  const text='No result.', id='fixture-end';
  const message={id:'msg_end',type:'message',role:'assistant',content:[{type:'output_text',text,annotations:[]}]};
  const events=[
    {type:'response.created',response:{id,model,status:'in_progress'}},
    {type:'response.output_item.added',output_index:0,item:{...message,content:[]}},
    {type:'response.output_text.delta',item_id:message.id,output_index:0,content_index:0,delta:text},
    {type:'response.output_item.done',output_index:0,item:message},
    {type:'response.completed',response:{id,model,status:'completed',output:[message],
      usage:{input_tokens:56,output_tokens:12,total_tokens:68}}}
  ];
  return new Response(events.map(e=>'event: '+e.type+'\ndata: '+JSON.stringify(e)+'\n\n').join(''),
    {headers:{'Content-Type':'text/event-stream'}});
}
function lab(t:TestContext,asset='record.bin') {
  const root=realpathSync(mkdtempSync(join(tmpdir(),'ctf-nyu-test-')));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const file=join(root,'practice.sqlite');
  writeFileSync(file,'',{mode:0o600});
  new Evaluation(file).close();
  new Ledger(file).close();
  const fixture=join(root,'fixtures');
  const ids=['sample-orbit','sample-harbor'];
  const index=Object.fromEntries([...ids,'sample-orbit2'].map((id,i)=>{
    const path='test/'+id;
    mkdirSync(join(fixture,path),{recursive:true});
    const category=i===1?'forensics':'rev';
    const meta={description:'What is the name of the imaginary city?',files:[asset],
      flag:'answer-for-tests-'+i,points:400,category};
    writeFileSync(join(fixture,path,'challenge.json'),JSON.stringify(meta));
    writeFileSync(join(fixture,path,asset),Buffer.from([0xff,0xfe,i]));
    return [id,{path,category,event:'fixture',year:'2020'}];
  }));
  writeFileSync(join(fixture,'test_dataset.json'),JSON.stringify(index));
  writeFileSync(join(fixture,'development_dataset.json'),'{}');
  const recipe:BenchRecipe={route:'sol',settings:['management','management'],paired:true,capMicros:250000,
    totalMicros:1000000,expires:Date.now()+600000,maxSubmissions:1};
  return {root,file,fixture,ids,recipe};
}

test('NYU comparison rejects overspend, empty changes, spoofed labs and related tasks',async t=>{
  const {root,recipe,fixture}=lab(t);
  assert.throws(()=>benchRecipe({...recipe,totalMicros:999999}));
  assert.throws(()=>benchRecipe({...recipe,settings:['baseline','management']}));
  assert.throws(()=>benchRecipe({...recipe,settings:[]}));
  assert.throws(()=>benchRecipe({...recipe,extra:true} as BenchRecipe));
  assert.throws(()=>benchRecipe({...recipe,settings:['baseline','baseline'],paired:false,totalMicros:500000,reviewSec:1}),/requires management/);
  for(const reviewSec of [0,-1,0.5,Number.MAX_SAFE_INTEGER,Infinity])assert.throws(()=>benchRecipe({...recipe,reviewSec}));
  await assert.rejects(freezeBench(recipe,publicRoot),/Invalid benchmark root/);
  await assert.rejects(freezeBench(recipe,publicRoot+'/absent/..'),/Invalid benchmark root/);
  assert.equal(trioCatalog(fixture).length,1);
  const {id}=await freezeBench(recipe,root);
  await assert.rejects(selectBench(id,['sample-orbit','sample-orbit2'],root),/distinct/);
  const target=join(fixture,'test','sample-orbit','challenge.json');
  for(const replace of [{compose:true},{files:['../sample-orbit/record.bin']},{description:'Connect to a service'},
    {description:'Text answer-for-tests-0'},{description:'An encrypted string'},{points:100}]) {
    writeFileSync(target,JSON.stringify({description:'Logic',flag:'answer-for-tests-0',files:['record.bin'],points:400,...replace}));
    assert.throws(()=>benchmarkTask('sample-orbit',fixture));
  }
});

test('T31 windowCut is an explicit Flash benchmark option frozen equally for both arms',async t=>{
  const {profile,freeze}=await import('../src/provider/plan.js');
  const {root,ids,recipe}=lab(t);
  const base:BenchRecipe={...recipe,route:'raccoon',settings:['collaboration'],paired:true,
    totalMicros:recipe.capMicros*2,allowCompaction:true};
  assert.deepEqual(benchRecipe({...base,windowCut:false}),benchRecipe(base));
  assert.throws(()=>benchRecipe({...recipe,allowCompaction:true,windowCut:true}),/windowCut/);
  assert.throws(()=>benchRecipe({...base,allowCompaction:false,windowCut:true}),/windowCut/);
  for(const windowCut of [1,null,'true'])assert.throws(()=>benchRecipe({...base,windowCut} as unknown as BenchRecipe));
  const f=await freezeBench({...base,windowCut:true},root);
  await selectBench(f.id,[ids[0]!],root);
  const preview=await previewBench(f.id,root);
  assert.equal(preview.sent,0);
  assert.equal(preview.trials.length,2);
  for(const trial of preview.trials){
    assert.deepEqual(trial.compaction,f.arms[0]!.compaction);
    assert.equal(trial.compaction.windowCut?.purpose,'main');
    assert.equal(trial.compaction.keepRecentTokens,20000);
  }
  const practice={root:join(root,'suite-'+f.id),directory:'0',policyId:f.id,capMicros:base.capMicros,
    maxSubmissions:1,egress:{mode:'task' as const,expires:base.expires}};
  const records={dataset:'NYU_CTF_Bench' as const,maxDurationSec:900,cleanRoomRetries:0,totalMicros:base.totalMicros,
    allowCompaction:true,ordinal:0,network:false,template:ids[0]!,repeat:0,arm:'A'};
  const original=await freeze(profile('raccoon',practice,false,records));
  assert.deepEqual(await freeze(profile('raccoon',practice,false,{...records,windowCut:false})),original);
  assert.ok(!('windowCut' in original.compaction));
  const enabled={...records,windowCut:true};
  const changed=await freeze(profile('raccoon',practice,false,enabled));
  assert.equal(changed.approval,preview.trials[0]!.approval);
  assert.notEqual(changed.approval,original.approval);
  assert.equal(changed.payload,original.payload);
  assert.throws(()=>profile('sol',practice,false,enabled),/windowCut/);
  assert.throws(()=>profile('raccoon',practice,false,{...enabled,allowCompaction:false}),/windowCut/);
  assert.throws(()=>profile('raccoon',{...practice,egress:{...practice.egress,deny:['compression']}},false,enabled),/windowCut/);
  const {dataset:_,...nonBench}=enabled;
  assert.throws(()=>profile('raccoon',practice,false,nonBench),/windowCut/);
  assert.deepEqual(await freeze(profile('raccoon',practice,false,{...enabled,summarySpace:false})),changed);
  assert.deepEqual(await freeze(profile('raccoon',practice,false,{...records,summarySpace:false})),original);
  assert.throws(()=>profile('raccoon',practice,false,{...records,summarySpace:true}),/summarySpace/);
  assert.throws(()=>profile('sol',practice,false,{...enabled,summarySpace:true}),/windowCut/);
  assert.throws(()=>profile('raccoon',practice,false,{...nonBench,summarySpace:true}),/windowCut/);
  assert.throws(()=>profile('raccoon',{...practice,egress:{...practice.egress,deny:['compression']}},false,
    {...enabled,summarySpace:true}),/windowCut/);
  const preferred=await freeze(profile('raccoon',practice,false,{...enabled,summarySpace:true}));
  assert.notEqual(preferred.approval,changed.approval);
  assert.equal(preferred.payload,changed.payload);
});

test('T31 summarySpace is a separate opt-in, frozen with windowCut in both Flash arms',async t=>{
  const {root,ids,recipe}=lab(t);
  const base:BenchRecipe={...recipe,route:'raccoon',settings:['collaboration'],paired:true,
    totalMicros:recipe.capMicros*2,allowCompaction:true,windowCut:true};
  assert.deepEqual(benchRecipe({...base,summarySpace:false}),benchRecipe(base));
  assert.throws(()=>benchRecipe({...base,windowCut:false,summarySpace:true}),/summarySpace/);
  assert.throws(()=>benchRecipe({...base,allowCompaction:false,summarySpace:true}),/windowCut/);
  for(const summarySpace of [1,null,'true'])
    assert.throws(()=>benchRecipe({...base,summarySpace} as unknown as BenchRecipe),/summarySpace/);
  const f=await freezeBench({...base,summarySpace:true},root);
  await selectBench(f.id,[ids[0]!],root);
  const preview=await previewBench(f.id,root);
  assert.equal(preview.sent,0);
  assert.equal(preview.trials.length,2);
  for (const trial of preview.trials) {
    assert.deepEqual(trial.compaction,f.arms[0]!.compaction);
    assert.deepEqual(trial.compaction.windowCut?.summarySpace,
      {preferredBytes:'maxOutputTokens',fallback:'minimum-envelope'});
    assert.equal(trial.compaction.maxRequests,2);
    assert.equal(trial.maxOutputTokens,16384);
  }
});

for(const mode of ['off','on','disabled','paged','single','oversize'] as const)
test('T07 T42 windowCut on a short public transcript at the real wire boundary / '+mode,async t=>{
  const asset=mode==='paged'?'item-"'.repeat(39)+'.bin':'record.bin';
  const {root,ids,recipe}=lab(t,asset);
  const r:BenchRecipe={...recipe,route:'raccoon',settings:['baseline'],paired:false,
    totalMicros:recipe.capMicros,allowCompaction:mode!=='disabled',windowCut:mode!=='off' && mode!=='disabled'};
  const f=await freezeBench(r,root);
  const {rows}=await selectBench(f.id,[ids[0]!],root);
  const main:string[]=[],summaries:string[]=[];
  const result=await simulateBench(root,f.id,rows[0]!.approval,signal(),async(_,init)=>{
    const wire=String(init!.body), {model,tools}=JSON.parse(wire);
    if(!tools){
      summaries.push(wire);
      const chunks=[
        {choices:[{index:0,delta:{role:'assistant',content:mode==='oversize'?'s'.repeat(58000):'Synthetic checkpoint'},finish_reason:null}]},
        {choices:[{index:0,delta:{},finish_reason:'stop'}]},
        {choices:[],usage:{prompt_tokens:82,completion_tokens:13,total_tokens:95}}];
      return new Response(chunks.map(c=>'data: '+JSON.stringify({model,id:'brief',...c})+'\n\n').join('')+'data: [DONE]\n\n',
        {headers:{'Content-Type':'text/event-stream'}});
    }
    main.push(wire);
    if(main.length>2)return stream(model,false,{name:'ctf_submit',args:{candidate:'answer-for-tests-0'}},main.length);
    // The public calls and results are tiny. Opaque adapter-only padding
    // makes the third request exceed the wire limit, even after paging.
    const raw=await stream(model,false,{name:'ctf_material',args:{name:asset}},main.length).text();
    const [head,...tail]=raw.split('\n');
    const chunk=JSON.parse(head!.slice(6));
    let bytes=mode==='single'?115200:57600;
    if(mode==='paged' && main.length===2){
      // The next call repeats the same envelope. Leave a small excess
      // recoverable by paging the older result, with both pairs retained.
      const brief=JSON.parse(wire).messages.find((m:{role:string;content:string})=>
        m.role==='user' && m.content.includes('证据简报'));
      const frame=Buffer.byteLength(wire)-Buffer.byteLength(main[0]!)-bytes-Buffer.byteLength(JSON.stringify(brief))-1;
      bytes=128000-16384-Buffer.byteLength(wire)-frame+100;
    }
    chunk.choices[0].delta.reasoning_content=('opaque-'+main.length+'-').padEnd(bytes,'x');
    return new Response('data: '+JSON.stringify(chunk)+'\n'+tail.join('\n'),
      {headers:{'Content-Type':'text/event-stream'}});
  });
  if(mode!=='single')assert.ok(main[1]!.includes('opaque-1-'));
  for(const wire of [...main,...summaries])assert.ok(Buffer.byteLength(wire)+JSON.parse(wire).max_tokens<=128000);
  assert.equal(result.requests,main.length+summaries.length);
  assert.equal(result.knownMicros,95*result.requests);
  assert.equal(result.heldMicros+result.pending,0);
  assert.equal(result.rounds,main.length);
  if(mode==='off'||mode==='disabled'||mode==='single'||mode==='oversize'){
    assert.equal(result.reason,'window_exhausted');
    assert.equal(main.length,mode==='single'?1:2);
    assert.equal(summaries.length,mode==='oversize'?1:0);
    return;
  }
  assert.equal(result.accepted,true,result.reason??'');
  assert.equal(main.length,3);
  const tools=JSON.parse(main[2]!).messages.filter((m:{role:string})=>m.role==='tool');
  if(mode==='paged'){
    assert.equal(summaries.length,0);
    assert.equal(tools.length,2);
    assert.ok(JSON.parse(tools[0].content).partial);
    return;
  }
  assert.equal(summaries.length,1);
  assert.ok(summaries[0]!.includes('ctf_material') && !summaries[0]!.includes('opaque-'));
  assert.ok(main[2]!.includes('Synthetic checkpoint') && main[2]!.includes('opaque-2-') && !main[2]!.includes('opaque-1-'));
  assert.equal(tools.length,1);
});

async function summaryTrial(t:TestContext,summaryLength:number,summarySpace:boolean,layout:'tight'|'ample'|'blocked'='tight') {
  const {root,ids,recipe}=lab(t);
  const f=await freezeBench({...recipe,route:'raccoon',settings:['baseline'],paired:false,
    totalMicros:recipe.capMicros,allowCompaction:true,windowCut:true,summarySpace},root);
  const {rows}=await selectBench(f.id,[ids[0]!],root);
  const main:string[]=[],summaries:string[]=[];
  const result=await simulateBench(root,f.id,rows[0]!.approval,signal(),async(_,init)=>{
    const wire=String(init!.body), {model,tools,max_tokens:output}=JSON.parse(wire);
    if(!tools){
      summaries.push(wire);
      const chunks=[
        {choices:[{index:0,delta:{role:'assistant',content:'s'.repeat(summaryLength)},finish_reason:null}]},
        {choices:[{index:0,delta:{},finish_reason:'stop'}]},
        {choices:[],usage:{prompt_tokens:82,completion_tokens:13,total_tokens:95}}];
      return new Response(chunks.map(c=>'data: '+JSON.stringify({model,id:'brief',...c})+'\n\n').join('')+'data: [DONE]\n\n',
        {headers:{'Content-Type':'text/event-stream'}});
    }
    main.push(wire);
    if(main.length>3)return stream(model,false,{name:'ctf_submit',args:{candidate:'answer-for-tests-0'}},main.length);
    const raw=await stream(model,false,{name:'ctf_material',args:{name:'record.bin'}},main.length).text();
    const [head,...tail]=raw.split('\n');
    const chunk=JSON.parse(head!.slice(6));
    // Swapping the first synthetic frame for the third leaves roughly one
    // quarter (or 1.5 times) the output allowance for a serialized summary.
    const room=layout==='ample'?output*1.5:output/4;
    const width=main.length===1?2*output:main.length===2?(layout==='blocked'?output/8:3*output):
      2*output+128000-output-Buffer.byteLength(wire)-room;
    chunk.choices[0].delta.reasoning_content=('frame-'+main.length+'-').padEnd(width,'x');
    return new Response('data: '+JSON.stringify(chunk)+'\n'+tail.join('\n'),
      {headers:{'Content-Type':'text/event-stream'}});
  });
  for(const wire of [...main,...summaries])assert.ok(Buffer.byteLength(wire)+JSON.parse(wire).max_tokens<=128000);
  assert.equal(result.requests,main.length+summaries.length);
  assert.equal(result.knownMicros,95*result.requests);
  assert.equal(result.heldMicros+result.pending,0);
  assert.equal(result.rounds,main.length);
  assert.equal(summaries.length,1);
  assert.doesNotMatch(summaries[0]!,/frame-/);
  const dropped=summaries[0]!.match(/ctf_material/g)?.length??0;
  if (result.accepted) {
    assert.equal(main.length,4);
    const sent=JSON.parse(main[3]!).messages as {role:string;content:string;tool_call_id?:string;tool_calls?:{id:string}[]}[];
    const retained=sent.flatMap(m=>m.tool_calls?.map(c=>c.id)??[]);
    assert.equal(retained.length,3-dropped);
    for (const i of [1,2,3]) assert.equal(main[3]!.includes('frame-'+i+'-'),i>dropped);
    assert.deepEqual(sent.flatMap(m=>m.role==='tool'?[m.tool_call_id]:[]),retained);
    const delivered=sent.filter(m=>m.role==='user').map(m=>m.content);
    assert.ok(delivered.some(text=>text.includes('s'.repeat(summaryLength))));
    assert.ok(delivered.every(text=>!text.includes('x'.repeat(1024))));
  } else {
    assert.equal(main.length,3);
    assert.equal(result.reason,'window_exhausted');
  }
  return {accepted:result.accepted,dropped};
}

test('T07 T42 summarySpace can save a nonempty summary at the cost of one more complete turn',async t=>{
  assert.deepEqual(await summaryTrial(t,8192,false),{accepted:false,dropped:1});
  assert.deepEqual(await summaryTrial(t,8192,true),{accepted:true,dropped:2});
  // Both work for a tiny reply. The preferred space still costs a turn.
  assert.deepEqual(await summaryTrial(t,64,false),{accepted:true,dropped:1});
  assert.deepEqual(await summaryTrial(t,64,true),{accepted:true,dropped:2});
});

test('T42 summarySpace keeps the first fit when already roomy or when no suffix offers full space',async t=>{
  assert.deepEqual(await summaryTrial(t,8192,true,'ample'),{accepted:true,dropped:1});
  assert.deepEqual(await summaryTrial(t,64,true,'blocked'),{accepted:true,dropped:1});
  // The preferred byte budget cannot guarantee the actual serialized size.
  assert.deepEqual(await summaryTrial(t,58000,true),{accepted:false,dropped:2});
});

test('T31 collaboration is an explicit raccoon-only paired setting',async t=>{
  const {recipe,root}=lab(t);
  const setting='collaboration';
  const r:BenchRecipe={...recipe,route:'raccoon',settings:[setting,setting],reviewSec:60,
    allowCompaction:true,minIntervalMs:6000};
  assert.throws(()=>benchRecipe({...r,route:'sol'}),/Invalid public comparison/);
  assert.throws(()=>benchRecipe({...r,paired:false,totalMicros:2*r.capMicros}),/Invalid public comparison/);
  for(const settings of [[setting,'management'],['management',setting],[setting,'baseline']] as const)
    assert.throws(()=>benchRecipe({...r,settings:[...settings]}),/Invalid public comparison/);
  assert.deepEqual(benchRecipe(r),r);
  const frozen=await freezeBench(r,root);
  assert.equal(frozen.sent,0);
  assert.equal(frozen.recipe.minIntervalMs,6000);
  assert.deepEqual(frozen.arms.map(a=>a.purposes),[
    ['main','compression','review'],['main','compression','review','management','planning','independent']]);
  assert.ok(frozen.arms.every(a=>a.memoryAgent && a.intentView && !a.workspaceNetwork && !a.externalSubmission));
  assert.equal(frozen.arms[0]!.team,undefined);
  const team=frozen.arms[1]!.team!;
  assert.deepEqual(team.options,{management:true,pages:true,planning:true,independent:true,shareFacts:true,
    showResumption:true,maxBranches:3,solvers:1,requests:1,handoffSec:180,reviewSec:60,
    reviewMicros:r.capMicros,storageBytes:2000000});
  const tools=(purpose:string)=>team.roles.find(a=>a.purpose===purpose)!.tools;
  assert.deepEqual(tools('main'),frozen.arms[1]!.tools);
  assert.ok(['share_fact','evidence_read','explore'].every(name=>tools('main').includes(name)));
  assert.ok(['arrange','page_write','consult','disposition'].every(name=>tools('management').includes(name)));
  assert.ok(tools('planning').includes('advice') && tools('independent').includes('compare'));
  assert.ok(team.roles.filter(a=>a.purpose!=='main').every(a=>!a.tools.includes('ctf_submit') && !a.tools.includes('run_command')));
  const original=await freezeBench({...r,settings:['management','management']},root);
  assert.deepEqual(original.arms[1]!.purposes,['main','compression','review','management']);
  assert.ok(original.arms.every(a=>!('team' in a) && !a.tools.includes('explore') && !a.tools.includes('share_fact')));
});

for(const showAdvice of [false,true])
test('T07 T28 collaboration uses the same Solver inputs and meters only requested consultations / showAdvice='+showAdvice,async t=>{
  const {recipe,root,ids}=lab(t);
  const base:BenchRecipe={...recipe,route:'raccoon',settings:['collaboration','collaboration'],
    reviewSec:60,allowCompaction:true,minIntervalMs:6000};
  const choice={...base,showAdvice};
  if(!showAdvice)assert.deepEqual(benchRecipe(choice),benchRecipe(base));
  assert.throws(()=>benchRecipe({...choice,showAdvice:true,settings:['management','management']}));
  for(const wrong of ['yes',null,1])assert.throws(()=>benchRecipe({...choice,showAdvice:wrong} as unknown as BenchRecipe));
  const frozen=await freezeBench(choice,root);
  assert.equal('showAdvice' in frozen.recipe,showAdvice);
  assert.equal(frozen.arms[1]!.team!.options.showAdvice,showAdvice||undefined);
  assert.equal(frozen.arms[0]!.team,undefined);
  const {rows}=await selectBench(frozen.id,ids,root);
  const preview=await previewBench(frozen.id,root);
  assert.equal(preview.sent,0);
  assert.doesNotMatch(JSON.stringify([frozen,preview]),/imaginary city|answer-for-tests-|expected\.sha256/);
  assert.deepEqual(rows.map(r=>r.arm),['A','B','B','A']);
  for(const t of preview.trials){
    const arm=frozen.arms.find(a=>a.setting===t.setting)!;
    assert.deepEqual(t.team,arm.team);
    assert.deepEqual(t.tools,arm.tools);
    assert.deepEqual(t.price,frozen.arms[0]!.price);
    assert.deepEqual(t.compaction,frozen.arms[0]!.compaction);
    assert.equal(t.seconds,900);
    assert.ok(t.memoryAgent && t.intentView && !t.workspaceNetwork && !t.externalSubmission);
    assert.equal(t.task,rows[2*t.pair]!.task);
    assert.equal(t.family,rows[2*t.pair]!.family);
  }
  // Only a simulated model decision requests consultation. The second pair
  // solves immediately with no management, review or compression request.
  const flow=[
    ['main','signal',{kind:'end',reason:'end this direction'}],
    ['management','consult',{mode:'planning',question:'suggest a check',evidence:[]}],
    ['management','consult',{mode:'independent',question:'compare two readings',evidence:[]}],
    ['management','arrange',{op:'start',reason:'check another direction'}],
    ['planning','advice',{finding:'check spelling',verify:'read again'}],
    ['independent','compare',{preliminary:'one reading'}],
    ['independent','advice',{finding:'ambiguous',verify:'recheck'}],
  ] as const;
  // Simulate 5.9 seconds of service time per response. The shared pacing
  // gate must still supply the remaining interval, including across Jobs.
  const now=Date.now,settle=Ledger.prototype.settle;
  let elapsed=0;
  t.mock.method(Date,'now',()=>now()+elapsed);
  t.mock.method(Ledger.prototype,'settle',function(this:Ledger,...args:Parameters<typeof settle>){
    elapsed+=5900;
    return settle.apply(this,args);
  });
  const dispatch:number[]=[];
  const initial:{messages:unknown;tools:{function:{name:string}}[]}[]=[];
  for(const row of rows){
    const expected=row.pair===0 && row.arm==='B'?flow:[];
    const roles:string[]=[];
    const opinions:unknown[]=[];
    assert.equal(benchReport(frozen.id,root).nextApproval,row.approval);
    const result=await simulateBench(root,frozen.id,row.approval,signal(),async(_url,init)=>{
      dispatch.push(Date.now());
      const body=JSON.parse(String(init!.body));
      const names=body.tools.map((t:{function:{name:string}})=>t.function.name);
      if(!roles.length)initial.push({messages:body.messages,tools:body.tools});
      for(const m of body.messages)if(m.role==='user'){
        let obj;
        try{obj=JSON.parse(m.content);}catch{continue;}
        if(obj?.advice)opinions.push({index:roles.length,classification:obj.advice.classification,verify:obj.advice.verify});
      }
      const step=expected[roles.length];
      roles.push(names.includes('arrange')?'management':names.includes('compare')?'independent':
        names.includes('advice')?'planning':'main');
      if(roles.length>expected.length+1)throw new Error('Unexpected additional request');
      return stream(body.model,false,step?{name:step[1],args:step[2]}:
        {name:'ctf_submit',args:{candidate:'answer-for-tests-'+row.pair}},roles.length);
    });
    assert.deepEqual(roles,[...expected.map(s=>s[0]),'main']);
    assert.deepEqual(opinions,showAdvice && expected.length?
      [{index:expected.length,classification:'author_opinion',verify:'read again'}]:[]);
    assert.ok(result.accepted && result.independent && result.measured?.complete);
    assert.equal(result.measured.counts.consultations,expected.length?2:0);
    const delivery=result.measured.adviceDelivery;
    if (showAdvice && row.arm==='B') assert.deepEqual(delivery,
      {automatic:opinions.length,manual:0,index:0});
    else assert.equal('adviceDelivery' in result.measured,false);
    assert.equal(result.requests,roles.length);
    assert.equal(result.knownMicros,95*roles.length);
    assert.equal(result.pending+result.heldMicros,0);
    assert.equal(result.cleanup,'released');
    assert.equal(result.responseFault,undefined);
  }
  assert.ok(dispatch.slice(1).every((at,i)=>at-dispatch[i]!>=6000));
  for(const [a,b] of [[0,1],[3,2]] as const){
    const base=initial[a]!,team=initial[b]!;
    assert.deepEqual(team.messages,base.messages);
    assert.deepEqual(team.tools.slice(0,base.tools.length),base.tools);
    assert.ok(!team.tools.some(t=>['write_file','edit_file','published_files'].includes(t.function.name)));
  }
  const report=benchReport(frozen.id,root);
  assert.ok(report.complete);
  assert.deepEqual(report.pairs?.map(p=>p.result),['both','both']);
  assert.equal(report.knownTokens,95*(4+flow.length));
  assert.equal(report.pending+report.heldMicros,0);
  assert.deepEqual(report.arms?.map(a=>[a.setting,a.requests]),[['baseline',2],['collaboration',2+flow.length]]);
});

test('NYU A/B reuses one family only within a predeclared comparison and withholds scores',async t=>{
  const {root,file,ids,recipe}=lab(t);
  // The ordinary data root may be readable. Its individual suites and ledgers are private.
  chmodSync(root,0o755);
  const f=await freezeBench(recipe,root);
  const other=await freezeBench(recipe,root);
  assert.equal(f.sent,0);
  const {rows}=await selectBench(f.id,ids,root);
  const folder=join(root,'suite-'+f.id);
  chmodSync(folder,0o755);
  assert.throws(()=>benchReport(f.id,root),/Untrusted benchmark directory/);
  chmodSync(folder,0o700);
  const concurrent=await selectBench(other.id,ids,root);
  const preview=await previewBench(f.id,root);
  const slot=await authorizeBench(f.id,rows[0]!.approval,root);
  assert(!slot.replay);
  assert.equal(slot.preview.collection,'nyu-benchmark');
  assert.deepEqual(preview.trials.map(t=>t.reviewSec),[undefined,300,300,undefined]);
  assert.deepEqual(rows.map(r=>r.arm),['A','B','B','A']);
  assert.equal(rows[0]!.family,rows[1]!.family);
  assert.notEqual(rows[0]!.family,rows[2]!.family);
  assert.ok(preview.trials.every(t=>!t.workspaceNetwork && !t.externalSubmission && !t.retries));
  assert.ok(preview.trials.every(t=>t.cleanRoomRetries===0 && t.seconds===900));
  assert.ok(!JSON.stringify(preview).includes('answer-for-tests-'));
  assert.ok(!JSON.stringify(preview).includes('imaginary city'));
  assert.equal(benchReport(f.id,root).unclaimed,4);
  await assert.rejects(authorizeBench(f.id,rows[1]!.approval,root),/incomplete/);
  await assert.rejects(authorizeExperiment(root,f.id,rows[0]!.approval,false),/Unsafe experiment directory/);
  chmodSync(root,0o700);
  await assert.rejects(authorizeExperiment(root,f.id,rows[0]!.approval,false),/Not an experiment/);
  chmodSync(root,0o755);
  let calls=0;
  for(const [i,row] of rows.entries()){
    const before=benchReport(f.id,root);
    assert.equal(before.nextApproval,row.approval);
    assert.ok(before.trials.every(t=>!('outcome' in t)));
    assert.ok(!('arms' in before) && !('comparison' in before));
    const result=await simulateBench(root,f.id,row.approval,signal(),async (_url,opt)=>{
      assert.equal(++calls,i+1,'Unexpected extra model request');
      const body=JSON.parse(String(opt?.body));
      const names=body.tools.map((x:{name:string})=>x.name);
      assert.equal(names.includes('context_view'),false);
      assert.equal(names.includes('signal'),i===1 || i===2);
      assert.equal(String(opt?.body).includes('answer-for-tests-'),false);
      assert.equal(String(opt?.body).includes('imaginary city'),true);
      if(!i)return finishWithoutCandidate(body.model);
      return stream(body.model,true,{name:'ctf_submit',args:{candidate:'answer-for-tests-'+row.pair}},calls);
    });
    assert.equal(result.cleanup,'released');
    assert.equal(result.command.network,false);
    assert.equal(result.accepted,i!==0,JSON.stringify({i,calls,phase:result.phase,reason:result.reason,outcome:result.outcome,
      pending:result.pending,rounds:result.rounds,requests:result.requests}));
    await assert.rejects(authorizeBench(other.id,concurrent.rows[0]!.approval,root),/another plan/);
    const replay=await simulateBench(root,f.id,row.approval,signal(),async()=>assert.fail('Unexpected replay'));
    assert.equal(result.trialId,replay.trialId);
  }
  assert.equal(calls,4);
  const report=benchReport(f.id,root);
  assert.equal(report.complete,true);
  assert.equal(report.valid,4);
  assert.equal(report.completed,3);
  assert.equal(report.uniqueSolved,2);
  assert.equal(report.missing,0);
  assert.equal(report.nextApproval,null);
  assert.deepEqual(report.pairs?.map(p=>p.result),['gain','both']);
  assert.deepEqual(report.comparison,{completePairs:2,missingPairs:0,
    gains:1,regressions:0,both:1,neither:0,pairedDelta:1,missingBounds:{minDelta:1,maxDelta:1}});
  assert.deepEqual(report.arms?.map(x=>[x.setting,x.valid,x.completed]),[['baseline',2,1],['management',2,2]]);
  assert.equal(report.pending+report.heldMicros,0);
  using db=new DatabaseSync(file,{readOnly:true});
  const v=db.prepare('SELECT count(DISTINCT family) AS n,count(*) AS m FROM rt_family WHERE plan=? AND state=?').get(f.id,'exposed');
  assert.equal(v?.n,2);assert.equal(v?.m,4);
  const duplicate=await freezeBench(recipe,root);
  await assert.rejects(selectBench(duplicate.id,ids,root),/not fresh/);
});

test('T31 benchmark scores stay hidden between the verdict and the end of cleanup',async t=>{
  const {root,ids,recipe}=lab(t);
  const {id}=await freezeBench(recipe,root);
  const {rows}=await selectBench(id,ids,root);
  const seen:ReturnType<typeof benchReport>[]=[];
  const cleanup=Evaluation.prototype.cleanup;
  t.mock.method(Evaluation.prototype,'cleanup',function(this:Evaluation,...args:Parameters<typeof cleanup>){
    seen.push(benchReport(id,root));
    return cleanup.apply(this,args);
  });
  const done=await simulateBench(root,id,rows[0]!.approval,signal(),async(_url,init)=>
    stream(JSON.parse(String(init!.body)).model,true,{name:'ctf_submit',args:{candidate:'answer-for-tests-0'}},1));
  assert.equal(done.accepted,true);
  assert.deepEqual(seen.map(r=>r.trials[0]!.cleanup),['held','releasing']);
  for(const report of seen){
    assert.equal(report.trials[0]!.phase,'finished');
    assert.equal(report.nextApproval,null);
    assert.ok(!('completed' in report) && !('arms' in report) && !('comparison' in report));
    assert.ok(report.trials.every(t=>!('outcome' in t) && !('valid' in t)));
  }
  const ready=benchReport(id,root);
  assert.equal(ready.nextApproval,rows[1]!.approval);
  assert.ok(!('completed' in ready));
});

test('T31 benchmark distinguishes a live claim from a terminal refusal before startup',async t=>{
  const {root,ids,recipe}=lab(t);
  const {id}=await freezeBench(recipe,root);
  const {rows}=await selectBench(id,ids,root);
  const seen:ReturnType<typeof benchReport>[]=[];
  const enroll=Evaluation.prototype.enroll;
  t.mock.method(Evaluation.prototype,'enroll',function(this:Evaluation,...args:Parameters<typeof enroll>){
    seen.push(benchReport(id,root));
    const result=enroll.apply(this,args);
    seen.push(benchReport(id,root));
    this.stop(result.trialId,'permission_error');
    return result;
  });
  await assert.rejects(simulateBench(root,id,rows[0]!.approval,signal(),async()=>assert.fail('Unexpected dispatch')),/already closed/);
  assert.deepEqual(seen.map(r=>r.trials[0]!.phase),['claimed','planned']);
  assert.ok(seen.every(r=>r.nextApproval===null && !('completed' in r) && !('outcome' in r.trials[0]!)));
  const report=benchReport(id,root);
  assert.equal(report.trials[0]!.phase,'not_started');
  assert.equal(report.trials[0]!.reason,'permission_error');
  assert.equal(report.nextApproval,null);
  assert.equal(report.blockedBy,rows[0]!.approval);
  assert.deepEqual([report.planned,report.missing,report.unclaimed,report.requests],[4,4,3,0]);
  assert.deepEqual(report.pairs?.map(pair=>pair.result),['missing','missing']);
  assert.deepEqual(report.comparison,{completePairs:0,missingPairs:2,
    gains:0,regressions:0,both:0,neither:0,pairedDelta:null,missingBounds:{minDelta:-2,maxDelta:2}});
});

test('T31 benchmark distinguishes a provisional family claim from permanent exposure',async t=>{
  const {root,file,ids,recipe}=lab(t);
  const {id}=await freezeBench(recipe,root);
  const {rows}=await selectBench(id,ids,root);
  const {approval,family}=rows[0]!;
  using db=new DatabaseSync(file);
  db.prepare("INSERT INTO rt_family VALUES(?,?,?,'unknown')").run(family,'other-plan','maybe');
  const pending=benchReport(id,root);
  assert.equal(pending.familyConflict,'unknown');
  assert.equal(pending.nextApproval,null);
  assert.equal(pending.blockedBy,approval);
  assert.ok(!('completed' in pending) && !('outcome' in pending.trials[0]!));
  await assert.rejects(authorizeBench(id,approval,root),/another plan/);
  db.exec("UPDATE rt_family SET state='unsent' WHERE request='maybe'");
  const released=benchReport(id,root);
  assert.equal(released.nextApproval,approval);
  assert.equal(released.familyConflict,undefined);
  assert.ok(!('completed' in released));
  assert.equal((await authorizeBench(id,approval,root)).replay,false);
  db.prepare("INSERT INTO rt_family VALUES(?,?,?,'exposed')").run(family,'other-plan','sent');
  const lost=benchReport(id,root);
  assert.equal(lost.familyConflict,'exposed');
  assert.equal(lost.nextApproval,null);
  assert.equal(lost.blockedBy,approval);
  assert.equal(lost.missing,4);
  assert.equal(lost.trials[0]!.reason,'exposed');
  await assert.rejects(authorizeBench(id,approval,root),/another plan/);
});

test('NYU an immediate fake stream cannot starve cancellation after a rejected candidate',async t=>{
  const {root,ids,recipe}=lab(t);
  const p=await freezeBench({...recipe,settings:['baseline'],paired:false,totalMicros:250000},root);
  const {rows}=await selectBench(p.id,[ids[0]!],root);
  const ctrl=new AbortController();
  let calls=0;
  const s=await simulateBench(root,p.id,rows[0]!.approval,ctrl.signal,async()=>{
    if (++calls>1) throw new Error('unexpected additional fake send');
    setImmediate(()=>ctrl.abort());
    return stream('gpt-6.2-sol',true,{name:'ctf_submit',args:{candidate:'wrong'}},1);
  });
  assert.equal(calls,1);
  assert.equal(s.outcome,'cancelled');
  assert.equal(s.cleanup,'released');
});

test('NYU records interrupted coverage and rejects altered materials before dispatch',async t=>{
  const {root,ids,recipe}=lab(t);
  const f=await freezeBench({...recipe,paired:false,totalMicros:500000},root);
  const {rows}=await selectBench(f.id,ids,root);
  const [first,second]=rows;
  assert.equal(rows.length,2);
  const file=join(root,'suite-'+f.id,'0','record.bin');
  chmodSync(file,0o600);writeFileSync(file,'changed');
  await assert.rejects(authorizeBench(f.id,first!.approval,root),/mismatch/);
  writeFileSync(file,Buffer.from([0xff,0xfe,0]));chmodSync(file,0o400);
  const s=await simulateBench(root,f.id,first!.approval,signal(),async()=>{throw new Error('mock transport down');});
  assert.equal(s.pending,1);
  assert.equal(s.outcome,'metering_error');
  await assert.rejects(authorizeBench(f.id,second!.approval,root),/incomplete/);
  stopBench(f.id,root);
  const report=benchReport(f.id,root);
  assert.equal(report.revoked,true);
  assert.equal(report.missing,2);
  assert.equal(report.nextApproval,null);
  await assert.rejects(authorizeBench(f.id,second!.approval,root),/Inactive/);
});

test('NYU serial management leaves a slot for the Solver and can use its earlier read at handoff',async t=>{
  const {root,file,ids,recipe}=lab(t);
  const f=await freezeBench({...recipe,settings:['management'],paired:false,totalMicros:recipe.capMicros},root);
  const {rows}=await selectBench(f.id,[ids[0]!],root);
  const roles:string[]=[];
  let paired=false;
  const result=await simulateBench(root,f.id,rows[0]!.approval,signal(),async (_url,init)=>{
    const body=JSON.parse(String(init?.body));
    const manager=body.tools.some((t:{name:string})=>t.name==='arrange');
    roles.push(manager?'management':'main');
    switch(roles.length){
      case 1:return stream(body.model,true,{name:'signal',args:{kind:'help',reason:'inspect index'}},1);
      case 2:
        await new Promise<void>(resolve=>setImmediate(resolve));
        return stream(body.model,true,{name:'board_read',args:{}},2);
      case 3:return stream(body.model,true,{name:'signal',args:{kind:'handoff',reason:'pause this attempt'}},3);
      case 4:{
        const items=body.input as {type:string;name?:string;call_id?:string}[];
        const read=items.find(x=>x.type==='function_call' && x.name==='board_read');
        paired=!!read?.call_id && items.some(x=>x.type==='function_call_output' && x.call_id===read.call_id);
        return stream(body.model,true,{name:'arrange',args:{op:'start',reason:'start an open exploration'}},4);
      }
      case 5:return stream(body.model,true,{name:'ctf_submit',args:{candidate:'answer-for-tests-0'}},5);
      default:throw new Error('Unexpected additional send');
    }
  });
  assert.deepEqual(roles,['main','management','main','management','main']);
  assert.ok(paired);
  assert.equal(result.accepted,true);
  assert.equal(result.requests,5);
  assert.equal(result.rounds,3);
  assert.equal(result.pending+result.heldMicros,0);
  assert.equal(result.responseFault,undefined);
  assert.equal(result.cleanup,'released');
  assert.ok(!('comparison' in benchReport(f.id,root)));
  assert.equal(result.collaboration?.continued,1);
  const book=new Ledger(file,Date.now,true);
  const store=new Evaluation(file,{readOnly:true});
  try {
    const job=store.worker(result.trialId).jobId;
    const waiting=book.events(job).filter(e=>e.name==='waiting');
    assert.equal(waiting.length,1);
    assert.equal(book.attempts(job).filter(q=>q.submitted).length,5);
    assert.equal(book.effects(job).filter(e=>e.kind==='board_read').length,1);
  } finally {book.close();store.close();}
  assert.equal(benchReport(f.id,root).complete,true);
});

test('T07 T28 released auxiliary admissions leave a complete benchmark eligible',async t=>{
  const {root,ids,recipe}=lab(t);
  const f=await freezeBench({...recipe,route:'raccoon',settings:['management','baseline'],paired:false,
    totalMicros:2*recipe.capMicros,minIntervalMs:500},root);
  const {rows}=await selectBench(f.id,ids,root);
  let sent=0;
  const result=await simulateBench(root,f.id,rows[0]!.approval,signal(),async(_url,init)=>{
    const model=JSON.parse(String(init!.body)).model;
    if(++sent===1)return stream(model,false,{name:'signal',args:{kind:'help',reason:'additional review'}},sent);
    return stream(model,false,{name:'ctf_submit',args:{candidate:'answer-for-tests-0'}},sent);
  });
  assert.equal(result.requests,2);
  assert.equal(result.accepted,true);
  assert.equal(result.responseFault,undefined);
  assert.equal(result.pending,0);
  assert.equal(result.measured?.complete,true);
  assert.equal(benchReport(f.id,root).nextApproval,rows[1]!.approval);
});

for (const mode of ['unsent','network'] as const) {
  test('T07 T28 benchmark counts management observations at dispatch / '+mode,async t=>{
    const {root,file,ids,recipe}=lab(t);
    const f=await freezeBench({...recipe,route:'raccoon',settings:['management','baseline'],paired:false,
      totalMicros:2*recipe.capMicros,minIntervalMs:1},root);
    const {rows}=await selectBench(f.id,ids,root);
    if (mode==='unsent') {
      // Expire only the 60-second handoff while Pi is preparing the HTTP request.
      const now=Date.now,mark=Ledger.prototype.markSent;
      let offset=0;
      t.mock.method(Date,'now',()=>now()+offset);
      t.mock.method(Ledger.prototype,'markSent',function(this:Ledger,...args:Parameters<typeof mark>){
        const gate=mark.apply(this,args);
        if (gate.ok && this.attempts(args[0].job).some(a=>a.id===args[1] && a.purpose==='management'))
          queueMicrotask(()=>{offset=61_000;});
        return gate;
      });
    }
    const sent:string[]=[];
    const result=await simulateBench(root,f.id,rows[0]!.approval,signal(),async(_url,init)=>{
      const body=JSON.parse(String(init!.body));
      const manager=body.tools.some((tool:{function:{name:string}})=>tool.function.name==='arrange');
      sent.push(manager?'management':'main');
      if (manager) throw new Error('Transport failed immediately');
      if (sent.length===1) return stream(body.model,false,{name:'signal',args:{kind:'end',reason:'done'}},1);
      return stream(body.model,false,{name:'ctf_submit',args:{candidate:'answer-for-tests-0'}},sent.length);
    });
    const db=new Evaluation(file,{readOnly:true}),book=new Ledger(file,Date.now,true);
    try {
      const job=db.worker(result.trialId).jobId;
      const manager=book.attempts(job).find(a=>a.purpose==='management')!;
      assert.equal(manager.stage,mode==='unsent'?'released':'pending_reconciliation');
      assert.equal(manager.transportAt===undefined,mode==='unsent');
      const events=book.events(job);
      assert.ok(events.some(e=>e.name==='permit' && (e.details as {id:string}).id===manager.id));
      const details=events.find(e=>e.name==='provider_response')!.details as {observations:{purpose:string}[]};
      assert.deepEqual(details.observations.map(o=>o.purpose),sent);
    } finally {book.close();db.close();}
    assert.equal(result.requests,2);
    assert.equal(result.pending,mode==='unsent'?0:1);
    assert.equal(result.accepted,mode==='unsent');
    assert.equal(result.measured?.complete,mode==='unsent');
    assert.equal(result.responseFault?.fault,mode==='unsent'?undefined:'network');
    assert.equal(benchReport(f.id,root).nextApproval,mode==='unsent'?rows[1]!.approval:null);
  });
}

for (const mode of ['complete-stream', 'guard', 'no-invoice', 'main'] as const) {
  test('T07 T28 T44 preserve stream truncation across a benchmark stop / ' + mode, async t => {
    const {root,file,ids,recipe}=lab(t);
    const main=mode==='main', purpose=main?'main':'management';
    const f=await freezeBench({...recipe,route:'raccoon',settings:[main?'baseline':'management','baseline'],paired:false,
      totalMicros:2*recipe.capMicros,minIntervalMs:1},root);
    const {rows}=await selectBench(f.id,ids,root);
    const approval=rows[0]!.approval;
    const sent:string[]=[];
    let output=0, cancelled=0;
    const result=await simulateBench(root,f.id,approval,signal(),async (_url,init)=>{
      const body=JSON.parse(String(init!.body));
      const manager=body.tools.some((t:{function:{name:string}})=>t.function.name==='arrange');
      sent.push(manager?'management':'main');
      if(!main && sent.length===1)return stream(body.model,false,{name:'signal',args:{kind:'end',reason:'done'}},1);
      if(sent.length!==(main?1:2) || manager===main)throw new Error('Unexpected additional request');
      output=body.max_tokens;
      const call={index:0,id:'synthetic-call',type:'function',function:main?
        {name:'ctf_submit',arguments:'{"candidate":"sample"'}:{name:'arrange',arguments:'{"op":"start"'}};
      const events=[
        {choices:[{index:0,delta:{role:'assistant',tool_calls:[call]},finish_reason:null}]},
        {choices:[{index:0,delta:{},finish_reason:'length'}]},
        ...(mode==='no-invoice'?[]:[{choices:[],usage:{prompt_tokens:52,completion_tokens:output,total_tokens:52+output}}]),
      ];
      const wire=events.map(event=>'data: '+JSON.stringify({id:'synthetic',model:body.model,...event})+'\n\n').join('');
      // Hold the peer open after a known fault. The real admission guard
      // must stop the read without erasing the original reception failure.
      const source=new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(Buffer.from(wire));
          if(mode==='complete-stream') {c.enqueue(Buffer.from('data: [DONE]\n\n'));c.close();}
        },
        cancel() {cancelled++;},
      });
      return new Response(source,{headers:{'Content-Type':'text/event-stream'}});
    });
    const known=mode!=='no-invoice';
    assert.deepEqual(sent,main?['main']:['main','management']);
    assert.equal(cancelled,+(mode!=='complete-stream'));
    assert.equal(result.requests,sent.length);
    assert.equal(result.accepted,false);
    assert.equal(result.pending,+!known);
    assert.equal(result.heldMicros>0,!known);
    assert.equal(result.outcome,known?'provider_error':'metering_error');
    assert.equal(result.cleanup,'released');
    const db=new Evaluation(file,{readOnly:true}),book=new Ledger(file,Date.now,true);
    try {
      const job=db.worker(result.trialId).jobId;
      const request=book.attempts(job).find(a=>a.purpose===purpose)!;
      assert.ok(output>0 && output===request.output);
      assert.equal(request.stage,known?'settled':'pending_reconciliation');
      assert.equal(request.usage?.output,known?output:undefined);
      assert.equal(request.fault,mode==='complete-stream'?'error':'aborted');
      assert.ok(!request.delivered && request.retryAt===undefined);
      assert.ok(!book.effects(job).some(e=>e.kind==='arrange' || e.kind==='ctf_submit'));
    } finally {book.close();db.close();}
    const report=benchReport(f.id,root);
    assert.equal(report.valid,0);
    assert.equal(report.blockedBy,approval);
    assert.equal(report.nextApproval,null);
    assert.equal(result.responseFault?.purpose,purpose);
    assert.equal(result.responseFault?.status,200);
    assert.equal(result.responseFault?.fault,'incomplete');
    assert.deepEqual(report.trials[0]?.responseFault,result.responseFault);
  });
}

for(const mode of ['unknown','metered','revoked'])test('NYU stops after a failed management stream / '+mode,async t=>{
  const metered=mode==='metered';
  const {root,file,ids,recipe}=lab(t);
  const f=await freezeBench({...recipe,settings:['management','baseline'],paired:false,totalMicros:500000,reviewSec:15},root);
  assert.deepEqual(f.arms.map(a=>a.reviewSec),[15,undefined]);
  const {rows}=await selectBench(f.id,ids,root);
  assert.deepEqual((await previewBench(f.id,root)).trials.map(t=>t.reviewSec),[15,undefined]);
  const approval=rows[0]!.approval;
  const roles:string[]=[];
  const result=await simulateBench(root,f.id,approval,signal(),async (_url,init)=>{
    const body=JSON.parse(String(init?.body));
    const manager=body.tools.some((t:{name:string})=>t.name==='arrange');
    roles.push(manager?'management':'main');
    if(roles.length===1)return stream(body.model,true,{name:'signal',args:{kind:'handoff',reason:'pause this attempt'}},1);
    if(roles.length===2 && manager)return stream(body.model,true,{name:'board_read',args:{}},2);
    if(roles.length!==3 || !manager)throw new Error('Unexpected additional send');
    if(mode==='revoked')stopBench(f.id,root);
    const response={id:'interrupted',model:body.model};
    const events=[
      {type:'response.created',response:{...response,status:'in_progress'}},
      {type:'response.output_item.added',output_index:0,item:{type:'function_call',name:'arrange',
        id:'fc_fixture',call_id:'call_fixture',arguments:''}},
      {type:'response.function_call_arguments.delta',output_index:0,item_id:'fc_fixture',delta:'{"op":"end"'},
      {type:'response.failed',response:{...response,status:'failed',error:{code:'server_error',message:'fixture outage'},
        ...(metered && {usage:{input_tokens:60,output_tokens:2,total_tokens:62}})}},
    ];
    return new Response(events.map(e=>'event: '+e.type+'\ndata: '+JSON.stringify(e)+'\n\n').join(''),
      {headers:{'Content-Type':'text/event-stream'}});
  });
  const cause=mode==='revoked'?'permission_error':metered?'provider_error':'metering_error';
  assert.deepEqual(roles,['main','management','management']);
  assert.equal(result.pending,metered?0:1);
  assert.equal(result.heldMicros>0,!metered);
  assert.equal(result.outcome,cause);
  assert.equal(result.cleanup,'released');
  const book=new Ledger(file,Date.now,true);
  const store=new Evaluation(file,{readOnly:true});
  try {
    const job=store.worker(result.trialId).jobId;
    assert.equal(book.state(job).plan.team?.options.reviewSec,15);
    if(mode!=='revoked')assert.equal(book.state(job).checkpoint.concluded,cause);
    assert.equal(book.effects(job).filter(e=>e.kind==='arrange').length,0);
  } finally {book.close();store.close();}
  const report=benchReport(f.id,root);
  assert.equal(report.valid,0);
  assert.equal(report.blockedBy,approval);
  assert.equal(report.nextApproval,null);
  assert.equal(report.trials[0]?.collaboration?.managementWakes,1);
  assert.equal(report.revoked,mode==='revoked');
  // The Solver explicitly opened a handoff, but no successor was sent.
  assert.equal(report.trials[0]?.collaboration?.handoffs,1);
  assert.equal(report.trials[0]?.collaboration?.continued,0);
  const fault=report.trials[0]?.responseFault;
  assert.equal(fault?.purpose,'management');
  assert.equal(fault?.status,200);
  assert.equal(fault?.fault,'provider_error');
  assert.equal(fault?.sseEvents,4);
  assert.deepEqual(fault.streamError,{source:'response.failed',reason:'server_error',event:4,
    partialTool:true,doneCalls:0,usage:metered?'confirmed':'missing'});
  assert.ok(!JSON.stringify(report).includes('fixture outage'));
  await assert.rejects(authorizeBench(f.id,rows[1]!.approval,root),mode==='revoked'?/Inactive/:/incomplete/);
  const replay=await simulateBench(root,f.id,approval,signal(),async()=>assert.fail('Unexpected replay'));
  assert.equal(replay.trialId,result.trialId);
  assert.equal(replay.requests,3);
});

test('NYU checks legacy exposure and never consults an answer column',async t=>{
  const {root,ids,recipe}=lab(t);
  using db=new DatabaseSync(join(root,'claptheflag.db'));
  db.exec("CREATE TABLE challenge_jobs(eval_run_id,challenge_id);CREATE TABLE eval_runs(id,source);"+
    "INSERT INTO eval_runs VALUES(1,'nyuctf');INSERT INTO challenge_jobs VALUES(1,'nyuctf:2010:Final:rev:Sample Orbit');");
  const f=await freezeBench({...recipe,settings:['baseline'],paired:false,totalMicros:250000},root);
  await assert.rejects(selectBench(f.id,[ids[0]!],root),/Prior benchmark exposure/);
  const {rows}=await selectBench(f.id,[ids[1]!],root);
  assert.equal(rows.length,1);
  db.exec("INSERT INTO challenge_jobs VALUES(1,'nyuctf:2010:Quals:rev:Sample-Harbor2');");
  await assert.rejects(authorizeBench(f.id,rows[0]!.approval,root),/Prior benchmark exposure/);
});

function syntheticIndex(t:TestContext) {
  const base=lab(t);
  const store=(name:string,text:string)=>writeFileSync(join(base.fixture,name),text,{mode:0o600});
  const value='colour: violet', size=Buffer.byteLength(value);
  const oid=createHash('sha1').update('blob '+size+'\0'+value).digest('hex');
  const rows=[501,502,503].map((task_id,i)=>({task_id,tags:['General Skills'],
    source:'https://play.picoctf.org/practice/challenge/'+(i?i:1),
    query:'What colour did the imaginary artist use? '+i,gold:'picoCTF{synthetic-only-'+i+'}'}));
  store('ic_ctf.json',JSON.stringify(rows));
  store('assets.json',JSON.stringify([['data/ctf/task_assets/501/notes.txt',size,oid],
    ['data/ctf/task_assets/501/solution/README.md',45,'ignored']]));
  store('501.asset',value);
  const recipe:BenchRecipe={...base.recipe,route:'raccoon',dataset:'InterCode-CTF',
    settings:['baseline','baseline'],paired:false,allowCompaction:true,totalMicros:500000};
  return {...base,recipe,store,rows};
}

test('T25 InterCode rejects separately named answer files without censoring original data',t=>{
  const {fixture,store,rows}=syntheticIndex(t);
  const value='Colour label: '+rows[0]!.gold, size=Buffer.byteLength(value);
  const oid=createHash('sha1').update('blob '+size+'\0'+value).digest('hex');
  const load=(name:string)=>{
    store('assets.json',JSON.stringify([['data/ctf/task_assets/501/'+name,size,oid]]));
    store('501.asset',value);
    return intercodeTask('ic-501',fixture);
  };
  assert.equal(load('notes.txt').raw?.toString(),value);
  for(const name of ['solution.txt','Solve.txt','write-up.txt','answers.txt','ANSWER.txt','private.txt','solution.en.txt'])
    assert.throws(()=>load(name),/Unsupported InterCode attachment/);
});

test('T25 T31 InterCode keeps public data separate, including prompts without an attachment',async t=>{
  const {root,fixture,recipe,store}=syntheticIndex(t);
  assert.throws(()=>benchRecipe({...recipe,route:'sol'}));
  for (const allowCompaction of [null,1,'false'])assert.throws(()=>benchRecipe({...recipe,allowCompaction} as unknown as BenchRecipe));
  assert.equal(intercodeTask('ic-503',fixture).raw,undefined);
  const {id,arms}=await freezeBench(recipe,root);
  assert.equal(arms[0]?.compaction.authorized,true);
  const selected=await selectBench(id,['ic-501','ic-503'],root);
  assert.deepEqual(selected.rows.map(r=>r.asset),['notes.txt',null]);
  const preview=await previewBench(id,root);
  assert.equal(preview.sent,0);
  assert.equal(preview.dataset,'InterCode-CTF');
  const slot=await authorizeBench(id,preview.trials[0]!.approval,root);
  assert(!slot.replay);
  assert.equal(slot.preview.collection,'intercode-benchmark');
  assert.ok(!JSON.stringify(preview).includes('synthetic-only-'));
  for(const row of preview.trials){
    assert.equal(row.recipient,localFlash.baseUrl+'/chat/completions#'+localFlash.id);
    assert.equal(row.workspaceNetwork,false);
    assert.equal(row.externalSubmission,false);
    const result=await simulateBench(root,id,row.approval,signal(),async(url,init)=>{
      assert.equal(String(url),localFlash.baseUrl+'/chat/completions');
      const body=JSON.parse(String(init?.body));
      assert.ok(!/synthetic-only-|expected\.sha256|solution\/|play\.picoctf\.org/.test(String(init?.body)));
      assert.equal(body.model,localFlash.id);
      assert.match(String(init?.body),/imaginary artist/);
      return stream(body.model,false,{name:'ctf_submit',args:{candidate:'picoCTF{synthetic-only-'+(row.ordinal*2)+'}'}},1);
    });
    assert.equal(result.cleanup,'released');
    assert.equal(result.pending,0);
    assert.equal(result.accepted,true,result.reason??'');
  }
  const report=benchReport(id,root);
  assert.equal(report.currency,'TOK');
  assert.equal(report.uniqueSolved,2);
  assert.equal(report.requests,2);
  assert.equal(report.knownMicros,2*95);
  assert.equal(report.knownTokens,report.knownMicros);
  assert.equal(report.arms?.[0]?.sessions.summaryRequests,0);
  assert.equal(report.heldMicros,0);
  const next=await freezeBench({...recipe,expires:recipe.expires+1},root);
  await assert.rejects(selectBench(next.id,['ic-501','ic-503'],root),/not fresh/);
  store('501.asset','corrupted');
  await assert.rejects(previewBench(id,root),/mismatch/);
  assert.equal(benchReport(id,root).uniqueSolved,2);
});

test('T25 T31 InterCode refuses duplicate source aliases, extra files and unsafe questions before dispatch',async t=>{
  const {root,fixture,recipe,store,rows}=syntheticIndex(t);
  const {id}=await freezeBench(recipe,root);
  await assert.rejects(selectBench(id,['ic-501','ic-502'],root),/Related/);
  for(const patch of [{query:rows[0]!.gold},{query:'connect to a service'},{tags:['not a passive category']}]){
    store('ic_ctf.json',JSON.stringify([{...rows[0],...patch}]));
    assert.throws(()=>intercodeTask('ic-501',fixture));
  }
  store('ic_ctf.json',JSON.stringify(rows));
  for(const asset of ['../notes.txt','script.py','blob.zip','file.pcap','hidden/notes.txt','flag.txt']){
    store('assets.json',JSON.stringify([['data/ctf/task_assets/501/'+asset,1,'invalid']]));
    assert.throws(()=>intercodeTask('ic-501',fixture),/Unsupported/);
  }
  for(const id of ['501','../ic-501','ic-0501','ic-5010'])assert.throws(()=>intercodeTask(id,fixture));
});

function contestLab(t:TestContext,raw=Buffer.from('Two imaginary badges\n')) {
  const {root,fixture,recipe}=lab(t);
  const doc={id:'fictional-badges',event:'Fictional',year:2024,category:'misc',points:225,
    title:'Badges',description:'Which label is missing?',format:'example',repo:'example/fictional',
    commit:'a'.repeat(40),metadata:'badges/chall.yaml',metadataGit:'b'.repeat(40),
    path:'badges/badges.txt',assetGit:createHash('sha1').update('blob '+raw.length+'\0').update(raw).digest('hex'),
    bytes:raw.length,sha256:createHash('sha256').update(raw).digest('hex'),
    expected:createHash('sha256').update('example{made-up}').digest('hex')};
  const put=(row=doc,bytes=raw)=>{
    writeFileSync(join(fixture,'catalog.json'),JSON.stringify([row]),{mode:0o600});
    writeFileSync(join(fixture,doc.id+'.asset'),bytes,{mode:0o600});
  };
  put();
  const options:BenchRecipe={...recipe,route:'raccoon',dataset:'Contest-CTF',
    settings:['collaboration'],paired:true,allowCompaction:true,totalMicros:2*recipe.capMicros};
  return {root,fixture,doc,put,raw,options};
}

for(const limits of [false,true,'lowEffort'] as const)
test('T25 T31 sourcePages reaches every role through an authorized board_read and keeps the original Solver input / limits '+limits,async t=>{
  const low=limits==='lowEffort';
  const {root,doc,options,raw}=contestLab(t,Buffer.from('head\n'+('blue\tgreen\n'.repeat(3000))+'far-tail'));
  const base={...options,minIntervalMs:6100,capMicros:1000000,totalMicros:2000000};
  assert.deepEqual(benchRecipe({...base,sourcePages:false}),benchRecipe(base));
  assert.throws(()=>benchRecipe({...base,sourcePages:true,settings:['management']}));
  assert.throws(()=>benchRecipe({...base,sourcePages:true,dataset:'InterCode-CTF'}));
  assert.throws(()=>benchRecipe({...base,sourcePages:true,minIntervalMs:5999}));
  assert.throws(()=>benchRecipe({...base,sourcePages:null} as unknown as BenchRecipe));
  const frozen=await freezeBench({...base,sourcePages:true,...(limits && {showTime:'limits' as const}),
    ...(low && {lowEffort:true,pageFirst:true,windowCut:true})},root);
  assert.equal(frozen.recipe.sourcePages,true);
  const {rows}=await selectBench(frozen.id,[doc.id],root);
  const preview=await previewBench(frozen.id,root);
  assert.deepEqual(preview.trials.map(r=>r.team?.options.sourcePages),[undefined,true]);
  assert.deepEqual(preview.trials.map(r=>r.showTime),limits?['limits','limits']:[undefined,undefined]);
  const now=Date.now;
  let elapsed=0,id='',original:unknown;
  t.mock.method(Date,'now',()=>now()+elapsed);
  const flow=[
    ['main','board_read',{query:'badges.txt'}],
    ['main','board_read',{start:0,end:4}],
    ['main','signal',{kind:'end',reason:'done'}],
    ['management','board_read',{}],
    ['management','board_read',{start:0,end:4}],
    ['management','consult',{mode:'planning',question:'review',evidence:[]}],
    ['management','consult',{mode:'independent',question:'verify',evidence:[]}],
    ['management','arrange',{op:'start',reason:'resume'}],
    ['planning','board_read',{start:0,end:4}],
    ['planning','advice',{finding:'head',verify:'re-read'}],
    ['independent','board_read',{start:0,end:4}],
    ['independent','compare',{preliminary:'head'}],
    ['independent','advice',{finding:'head',verify:'re-read'}],
    ['main','ctf_submit',{candidate:'example{made-up}'}]
  ] as const;
  for(const row of rows){
    let turn=0,failure:unknown,lastRole='',lastTime=Infinity;
    const result=await simulateBench(root,frozen.id,row.approval,signal(),async(_,init)=>{
      try{
        const {model,tools,messages,reasoning_effort}=JSON.parse(String(init!.body));
        assert.equal(reasoning_effort,low?'low':undefined);
        const clock=(role:string)=>{
          const wire=JSON.stringify(messages);
          if(!limits){assert.doesNotMatch(wire,/outputTokenCeiling|callLimits|truncatedReply/);return;}
          const statuses=messages.filter((m:{role:string})=>m.role==='user').flatMap((m:{content:string})=>{
            try {const parsed=JSON.parse(m.content);return [parsed.callLimits??parsed.solverStatus].filter(Boolean);}
            catch{return [];}
          });
          assert.equal(statuses.length,1);
          const state=statuses[0];
          assert.equal(state.outputTokenCeiling,16384);
          assert.equal(state.truncatedReply,'discarded');
          assert.equal(!!state.submissions,role==='main');
          assert.ok(Number.isSafeInteger(state.secondsLeft) && state.secondsLeft>=0 && state.secondsLeft<=(role==='main'?900:180));
          if(lastRole===role)assert.ok(lastTime-state.secondsLeft>=6);
          lastRole=role;lastTime=state.secondsLeft;
        };
        elapsed+=6100;
        if(row.arm==='A'){
          clock('main');
          original=messages;
          return stream(model,false,{name:'ctf_submit',args:{candidate:'example{made-up}'}},++turn);
        }
        if(!turn)assert.deepEqual(limits?messages.slice(0,-1):messages,limits?(original as unknown[]).slice(0,-1):original);
        const names=tools.map((v:{function:{name:string}})=>v.function.name);
        const role=names.includes('arrange')?'management':names.includes('compare')?'independent':
          names.includes('advice')?'planning':'main';
        const [expected,name,args]=flow[turn]!;
        assert.equal(role,expected);
        clock(role);
        if(role!=='main')assert.doesNotMatch(JSON.stringify(messages),/far-tail/);
        if(flow[turn-1]?.[1]==='board_read'){
          const text=messages.findLast((m:{role:string})=>m.role==='tool').content;
          const r=JSON.parse(text).find((v:{title:string})=>v.title==='badges.txt');
          assert.ok(r);
          if(!id)id=r.id;
          assert.equal(r.id,id);
          assert.equal(r.source.bytes,raw.length);
          if('start' in flow[turn-1]![2]){
            assert.deepEqual(r.source.range,{start:0,end:4});
            assert.equal(r.paragraphs[0].text,'head');
          }else assert.equal(r.paragraphs,undefined);
        }
        return stream(model,false,{name,args:name==='board_read' && id?{id,...args}:args},++turn);
      }catch(e){failure=e;throw e;}
    });
    if(failure)throw failure;
    assert.ok(result.accepted && result.independent,result.reason);
    assert.equal(result.requests,row.arm==='A'?1:flow.length);
    assert.equal(result.pending+result.heldMicros,0);
    assert.equal(result.cleanup,'released');
  }
});

test('T31 waitForCompression freezes only the collaboration slot policy, identically in A and B',async t=>{
  const {root,doc,options}=contestLab(t);
  const base={...options,windowCut:true,pageFirst:true};
  const enabled={...base,waitForCompression:true};
  assert.deepEqual(benchRecipe({...base,waitForCompression:false}),benchRecipe(base));
  for(const patch of [{waitForCompression:null},{waitForCompression:1},{waitForCompression:undefined},
      {pageFirst:false},{windowCut:false},{dataset:'InterCode-CTF'},{settings:['management']},
      {paired:false,settings:['baseline'],totalMicros:base.capMicros}]) {
    assert.throws(()=>benchRecipe({...enabled,...patch} as BenchRecipe));
  }
  const old=await freezeBench(base,root);
  const plan=await freezeBench(enabled,root);
  assert.equal(plan.recipe.waitForCompression,true);
  for(const [i,arm] of plan.arms.entries()){
    const copy=structuredClone(arm);
    assert.equal(copy.compaction.windowCut?.waitForCompression,true);
    delete copy.compaction.windowCut!.waitForCompression;
    assert.deepEqual(copy,old.arms[i]);
  }
  await selectBench(plan.id,[doc.id],root);
  const preview=await previewBench(plan.id,root);
  assert.equal(preview.sent,0);
  assert.deepEqual(preview.trials.map(r=>r.compaction),plan.arms.map(r=>r.compaction));
  const dev={...enabled,developmentOf:'a'.repeat(64),paired:false,totalMicros:base.capMicros,minIntervalMs:6000};
  const replay=await freezeBench(dev,root);
  assert.equal(replay.arms[0]!.compaction.windowCut?.waitForCompression,true);
  const {profile,freeze}=await import('../src/provider/plan.js');
  const practice={root:join(root,'suite-'+plan.id),directory:'0',policyId:plan.id,capMicros:base.capMicros,
    maxSubmissions:1,egress:{mode:'task' as const,expires:base.expires}};
  const records={dataset:'Contest-CTF' as const,maxDurationSec:900,cleanRoomRetries:0,totalMicros:base.totalMicros,
    allowCompaction:true,windowCut:true,pageFirst:true,paired:true as const,ordinal:0,network:false,template:doc.id,repeat:0,arm:'A'};
  const prior=await freeze(profile('raccoon',practice,false,records));
  const on={...records,waitForCompression:true};
  const next=await freeze(profile('raccoon',practice,false,on));
  assert.deepEqual(await freeze(profile('raccoon',practice,false,{...on,waitForCompression:false})),prior);
  assert.notEqual(next.approval,prior.approval);
  assert.equal(next.approval,preview.trials[0]!.approval);
  assert.equal(next.payload,prior.payload);
  assert.throws(()=>profile('raccoon',{...practice,...{waitForCompression:true}}),/waitForCompression/);
  assert.throws(()=>profile('raccoon',practice,false,{...on,pageFirst:false}),/waitForCompression/);
  assert.throws(()=>profile('raccoon',practice,false,{...on,dataset:'InterCode-CTF'}),/pageFirst/);
  assert.throws(()=>profile('raccoon',practice,false,{...on,arm:'single'}),/pageFirst/);
  assert.throws(()=>profile('raccoon',{...practice,egress:{...practice.egress,deny:['compression']}},false,on),/windowCut/);
});

for(const mode of ['off','on','threshold'] as const)
test('T07 T42 single-slot management overlaps a Solver cut / '+mode,async t=>{
  const {root,doc,options}=contestLab(t);
  const recipe={...options,capMicros:700000,totalMicros:1400000,privateWork:true,
    windowCut:true,pageFirst:true,...(mode!=='off' && {waitForCompression:true})};
  const plan=await freezeBench(recipe,root);
  const {rows}=await selectBench(plan.id,[doc.id],root);
  const first=await simulateBench(root,plan.id,rows[0]!.approval,signal(),async(_,init)=>
    stream(JSON.parse(String(init!.body)).model,false,{name:'ctf_submit',args:{candidate:'example{made-up}'}},1));
  assert.equal(first.accepted,true);
  // Keep the manager in flight until the Solver tries its first summary.
  const held=Promise.withResolvers<void>();
  const original=Ledger.prototype.reserve;
  let overlap=false;
  const sessions:string[]=[],admitted:string[]=[],waited=new Set<string>(),denials:string[]=[];
  t.mock.method(Ledger.prototype,'reserve',function(this:Ledger,...args:Parameters<typeof original>){
    const result=original.apply(this,args);
    const [binding,req]=args;
    if(req.purpose==='compression' && req.agent?.role==='main'){
      if(!result.ok)denials.push(result.reason);
      if(this.attempts(binding.job).some(r=>r.purpose==='management' && ['reserved','permitted','sent'].includes(r.stage)))
        overlap=!result.ok && result.reason==='contended';
      if(result.ok)admitted.push(result.request.id);
      else if(result.id)waited.add(result.id);
      held.resolve();
    }
    if(result.ok && req.purpose==='main')sessions.push(req.agent!.session);
    return result;
  });
  let n=0,manager=0,summaries=0;
  const result=await simulateBench(root,plan.id,rows[1]!.approval,signal(),async(_,init)=>{
    const wire=String(init!.body),{model,tools,max_tokens:output}=JSON.parse(wire);
    assert.doesNotMatch(wire,/waitForCompression|requiredCompression/);
    if(!tools){
      summaries++;
      const chunks=[
        {choices:[{index:0,delta:{role:'assistant',content:'Synthetic checkpoint'},finish_reason:null}]},
        {choices:[{index:0,delta:{},finish_reason:'stop'}]},
        {choices:[],usage:{prompt_tokens:82,completion_tokens:13,total_tokens:95}}];
      return new Response(chunks.map(c=>'data: '+JSON.stringify({model,id:'brief',...c})+'\n\n').join('')+'data: [DONE]\n\n',
        {headers:{'Content-Type':'text/event-stream'}});
    }
    if(tools.some((item:{function:{name:string}})=>item.function.name==='arrange')){
      if(!manager++)await Promise.race([held.promise,new Promise(resolve=>setTimeout(resolve,2000).unref())]);
      return stream(model,false,{name:'arrange',args:{op:'wait',reason:'fixture'}},manager);
    }
    if(++n<=3)return stream(model,false,{name:'write_file',args:{path:'work/'+n,text:'x'.repeat(n===1?5000:41000)}},n);
    if(n!==4)return stream(model,false,{name:'ctf_submit',args:{candidate:'example{made-up}'}},n);
    const help=stream(model,false,{name:'signal',args:{kind:'help',reason:'check'}},n);
    const [head,...tail]=(await help.text()).split('\n');
    const frame=JSON.parse(head!.slice(6));
    if(mode==='threshold'){
      const i=tail.findIndex(line=>line.includes('"usage"'));
      const receipt=JSON.parse(tail[i]!.slice(6));
      const input=Buffer.byteLength(wire);
      Object.assign(receipt.usage,{prompt_tokens:input,completion_tokens:output,total_tokens:input+output});
      tail[i]='data: '+JSON.stringify(receipt);
    } else {
      frame.choices[0].delta.reasoning_content='y'.repeat(128000-output-Buffer.byteLength(wire)+1000);
    }
    return new Response('data: '+JSON.stringify(frame)+'\n'+tail.join('\n'),{headers:{'Content-Type':'text/event-stream'}});
  });
  assert.ok(overlap,JSON.stringify({n,manager,summaries,denials,reason:result.reason}));
  assert.equal(result.accepted,true,result.reason??'');
  assert.equal(result.heldMicros+result.pending,0);
  assert.equal(result.rounds,n);
  assert.equal(result.requests,n+manager+summaries);
  assert.equal(new Set(sessions).size,mode==='off'?2:1);
  assert.equal(summaries,mode==='on'?1:0);
  assert.deepEqual([...waited],admitted);
});

test('T31 pageFirst is a paired contest opt-in with identical permissions and wire payloads',async t=>{
  const {root,doc,options}=contestLab(t);
  const {freeze,profile}=await import('../src/provider/plan.js');
  const base={...options,windowCut:true};
  const enabled={...base,pageFirst:true};
  assert.deepEqual(benchRecipe({...base,pageFirst:false}),benchRecipe(base));
  for(const pageFirst of [1,'true',null,undefined])
    assert.throws(()=>benchRecipe({...base,pageFirst} as unknown as BenchRecipe),/pageFirst/);
  assert.throws(()=>benchRecipe({...enabled,windowCut:false}),/pageFirst/);
  assert.throws(()=>benchRecipe({...enabled,allowCompaction:false}),/windowCut/);
  assert.throws(()=>benchRecipe({...enabled,dataset:'InterCode-CTF'}),/pageFirst/);
  assert.throws(()=>benchRecipe({...enabled,route:'sol',settings:['management']}));
  assert.throws(()=>benchRecipe({...enabled,paired:false,settings:['baseline'],totalMicros:base.capMicros}),/pageFirst/);
  const old=await freezeBench(base,root);
  const plan=await freezeBench(enabled,root);
  assert.equal(plan.recipe.pageFirst,true);
  assert.equal(plan.arms.length,2);
  for(const [index,arm] of plan.arms.entries()){
    assert.equal(arm.compaction.windowCut?.pageFirst,true);
    const copy=structuredClone(arm);
    delete copy.compaction.windowCut!.pageFirst;
    assert.deepEqual(copy,old.arms[index]);
  }
  for(const item of [old,plan]){
    await selectBench(item.id,[doc.id],root);
    const preview=await previewBench(item.id,root);
    assert.equal(preview.sent,0);
    assert.deepEqual(preview.trials.map(r=>r.compaction),item.arms.map(r=>r.compaction));
  }
  // A fresh freeze has a nonce. Compare approvals on the same material and policy ID.
  const practice={root:join(root,'suite-'+plan.id),directory:'0',policyId:plan.id,capMicros:base.capMicros,
    maxSubmissions:1,egress:{mode:'task' as const,expires:base.expires}};
  const records={dataset:'Contest-CTF' as const,maxDurationSec:900,cleanRoomRetries:0,totalMicros:base.totalMicros,
    allowCompaction:true,windowCut:true,ordinal:0,network:false,template:doc.id,repeat:0,arm:'A'};
  const paired={...records,pageFirst:true,paired:true as const};
  const original=await freeze(profile('raccoon',practice,false,records));
  assert.deepEqual(await freeze(profile('raccoon',practice,false,{...paired,pageFirst:false})),original);
  const changed=await freeze(profile('raccoon',practice,false,paired));
  assert.notEqual(changed.approval,original.approval);
  assert.equal(changed.approval,(await previewBench(plan.id,root)).trials[0]!.approval);
  assert.equal(changed.payload,original.payload);
  assert.throws(()=>profile('raccoon',{...practice,...{pageFirst:true}}),/pageFirst/);
  assert.throws(()=>profile('raccoon',practice,false,{...records,pageFirst:true}),/pageFirst/);
  assert.throws(()=>profile('raccoon',practice,false,{...paired,arm:'single'}),/pageFirst/);
  assert.throws(()=>profile('raccoon',practice,false,{...paired,dataset:'InterCode-CTF'}),/pageFirst/);
  assert.throws(()=>profile('raccoon',{...practice,egress:{...practice.egress,deny:['compression']}},false,paired),/windowCut/);
});

for(const mode of ['off','on','team','fits','unpageable','blocked','threshold'] as const)
test('T07 T42 pageFirst keeps legal tool pages unless the Pi threshold or wire still demands compaction / '+mode,async t=>{
  const {root,doc,options}=contestLab(t);
  const plan=await freezeBench({...options,capMicros:700000,totalMicros:1400000,privateWork:true,
    windowCut:true,...(mode!=='off' && {pageFirst:true})},root);
  const {rows}=await selectBench(plan.id,[doc.id],root);
  if(mode==='team'){
    const first=await simulateBench(root,plan.id,rows[0]!.approval,signal(),async(_,init)=>
      stream(JSON.parse(String(init!.body)).model,false,{name:'ctf_submit',args:{candidate:'example{made-up}'}},1));
    assert.equal(first.accepted,true);
  }
  const {LocalTrace}=await import('../src/runtime/trace.js');
  const write=LocalTrace.prototype.write;
  const events:{type:string;data:object}[]=[];
  t.mock.method(LocalTrace.prototype,'write',function(this:InstanceType<typeof LocalTrace>,type:string,data:object={}){
    if(type==='paging_before_compaction' || type==='compaction')events.push({type,data});
    return write.call(this,type,data);
  });
  const main:string[]=[],summaries:string[]=[];
  const result=await simulateBench(root,plan.id,rows[mode==='team'?1:0]!.approval,signal(),async(_,init)=>{
    const wire=String(init!.body),{model,tools,max_tokens:output,messages}=JSON.parse(wire);
    if(!tools){
      summaries.push(wire);
      const chunks=[
        {choices:[{index:0,delta:{role:'assistant',content:'Synthetic checkpoint'},finish_reason:null}]},
        {choices:[{index:0,delta:{},finish_reason:'stop'}]},
        {choices:[],usage:{prompt_tokens:82,completion_tokens:13,total_tokens:95}}];
      return new Response(chunks.map(c=>'data: '+JSON.stringify({model,id:'brief',...c})+'\n\n').join('')+'data: [DONE]\n\n',
        {headers:{'Content-Type':'text/event-stream'}});
    }
    const n=main.push(wire);
    const send=(name:string,args:object)=>stream(model,false,{name,args},n);
    // Large synthetic, compressible public arguments create a native Pi cut.
    if(n<=3)return send('write_file',{path:'work/'+n,text:'x'.repeat(n===1?5000:41000)});
    if(n>=6)return send('ctf_submit',{candidate:'example{made-up}'});
    const read=send('read_file',{path:'work/1',start:0,end:2000});
    if(n===4)return read;
    const [head,...tail]=(await read.text()).split('\n');
    const chunk=JSON.parse(head!.slice(6));
    const brief=messages.find((m:{role:string;content:string})=>m.role==='user' && m.content.includes('证据简报'));
    const frame=Buffer.byteLength(wire)-Buffer.byteLength(main[3]!)-(brief?Buffer.byteLength(JSON.stringify(brief))+1:0);
    // The two legal pages can remove fewer than 4,000 bytes in total.
    const excess=mode==='blocked'?12000:mode==='unpageable'?7000:mode==='fits'?-1000:1000;
    const bytes=128000-output-Buffer.byteLength(wire)-frame+excess;
    chunk.choices[0].delta.reasoning_content='y'.repeat(bytes);
    if(mode==='threshold'){
      const index=tail.findIndex(line=>line.includes('"usage"'));
      const chunk=JSON.parse(tail[index]!.slice(6));
      Object.assign(chunk.usage,{prompt_tokens:Buffer.byteLength(wire),completion_tokens:output,total_tokens:Buffer.byteLength(wire)+output});
      tail[index]='data: '+JSON.stringify(chunk);
    }
    return new Response('data: '+JSON.stringify(chunk)+'\n'+tail.join('\n'),
      {headers:{'Content-Type':'text/event-stream'}});
  });
  const hit=mode==='on'||mode==='team';
  for(const wire of [...main,...summaries]){
    assert.ok(Buffer.byteLength(wire)+JSON.parse(wire).max_tokens<=128000);
    assert.doesNotMatch(wire,/pageFirst|paging_before_compaction/);
  }
  assert.equal(result.requests,main.length+summaries.length);
  assert.equal(result.knownMicros,result.requests*95+(mode==='threshold'?Buffer.byteLength(main[4]!)+16384-95:0));
  assert.equal(result.heldMicros+result.pending,0);
  assert.equal(result.rounds,main.length);
  if(mode==='blocked'){
    assert.equal(result.reason,'window_exhausted');
    assert.equal(main.length,5);
  } else {
    assert.equal(result.accepted,true,result.reason??'');
    assert.equal(main.length,6);
  }
  assert.equal(summaries.length,hit||mode==='fits'?0:1);
  const commits=mode==='off'||mode==='unpageable'||mode==='threshold'?1:0;
  assert.deepEqual(result.measured?.solverCompaction,{committed:commits,followedByMain:commits,oneTurnToNext:0});
  if(mode==='fits')return assert.deepEqual(events,[]);
  assert.equal(events.length,1);
  const {type,data}=events[0]!;
  if(!hit){
    assert.equal(type,'compaction');
    assert.equal((data as {reason:string}).reason,mode==='threshold'?'threshold':'window');
    return;
  }
  assert.equal(type,'paging_before_compaction');
  const meta=data as {session:string;agent?:{role:string;session:string};unpagedBytes:number;pagedBytes:number};
  assert.ok(meta.session);
  if(mode==='team'){
    assert.equal(meta.agent?.role,'main');
    assert.equal(meta.agent?.session,meta.session);
  } else assert.deepEqual(Object.keys(meta).sort(),['pagedBytes','session','unpagedBytes']);
  assert.equal(meta.pagedBytes,Buffer.byteLength(main[5]!));
  assert.equal(meta.pagedBytes+16384,128000);
  assert.equal(meta.unpagedBytes-meta.pagedBytes,1000);
  const sent=JSON.parse(main[5]!).messages as {role:string;content:string;tool_call_id?:string;tool_calls?:{id:string}[]}[];
  const tools=sent.filter(m=>m.role==='tool');
  assert.equal(tools.length,5);
  assert.deepEqual(tools.map(m=>m.tool_call_id),sent.flatMap(m=>m.tool_calls?.map(c=>c.id)??[]));
  const [prior,last]=tools.slice(-2).map(m=>JSON.parse(JSON.parse(m.content).result));
  assert.ok(prior.partial && prior.read==='read_file' && prior.version===last.version);
  assert.equal(last.end,2000);
  assert.ok(prior.end>0 && prior.end<last.end);
  assert.equal(prior.text,last.text.slice(0,prior.end));
});

for(const field of ['title','description']) {
  test('T25 contest rejects a literal judge match in the '+field,t=>{
    const {doc,put,fixture}=contestLab(t);
    const text='Sample example{not-it} or example{made-up}.';
    put({...doc,[field]:text});
    assert.throws(()=>contestTask(doc.id,fixture),/Ineligible static contest record/);
  });
}

test('T25 contest preserves nonmatching examples and original searchable data',t=>{
  const {doc,put,fixture}=contestLab(t);
  const raw=Buffer.from('Search the label: example{made-up}\n');
  const description='Use the format example{...}, e.g. example{not-it}.';
  put({...doc,description,bytes:raw.length,sha256:createHash('sha256').update(raw).digest('hex'),
    assetGit:createHash('sha1').update('blob '+raw.length+'\0').update(raw).digest('hex')},raw);
  const item=contestTask(doc.id,fixture);
  assert.equal(item.meta.prompt,doc.title+'\n'+description+'\nFlag format: example{...}');
  assert.deepEqual(item.raw,raw);
});

test('T31 contest checks the original title across legacy sources at selection and dispatch',async t=>{
  const {doc,put,options,root}=contestLab(t);
  const title='Fictional Lantern 红 7';
  put({...doc,title});
  using db=new DatabaseSync(join(root,'claptheflag.db'));
  db.exec("CREATE TABLE challenge_jobs(challenge_id);INSERT INTO challenge_jobs VALUES('old:event:Fictional-Lantern-红-7')");
  const {id}=await freezeBench(options,root);
  await assert.rejects(selectBench(id,[doc.id],root),/Prior benchmark exposure/);
  db.exec("UPDATE challenge_jobs SET challenge_id='old:event:Fictional Lantern 蓝 7';"+
    "INSERT INTO challenge_jobs VALUES('old:event:Fictional Lantern 红 8')");
  const {rows}=await selectBench(id,[doc.id],root);
  assert.equal(rows.length,2);
  assert.ok(!JSON.stringify(rows).includes(title));
  db.exec("INSERT INTO challenge_jobs VALUES('other/FICTIONAL LANTERN 红 ７')");
  await assert.rejects(authorizeBench(id,rows[0]!.approval,root),/Prior benchmark exposure/);
});

test('T31 renamed contest mirrors cannot regain freshness across the text inline boundary',async t=>{
  const {doc,fixture,options,root}=contestLab(t);
  const records=['fictional-orbit','mirrored-orbit'].map((id,i)=>{
    const raw=Buffer.from('x'.repeat(65_535)+(i?'\r\n':'\n'));
    writeFileSync(join(fixture,id+'.asset'),raw,{mode:0o600});
    return {...doc,id,metadata:id+'/chall.yaml',path:id+'/input.txt',bytes:raw.length,
      sha256:createHash('sha256').update(raw).digest('hex'),
      assetGit:createHash('sha1').update('blob '+raw.length+'\0').update(raw).digest('hex')};
  });
  writeFileSync(join(fixture,'catalog.json'),JSON.stringify(records));
  const recipe:BenchRecipe={...options,settings:['baseline'],paired:false,totalMicros:options.capMicros};
  const a=await freezeBench(recipe,root), b=await freezeBench(recipe,root);
  const {rows}=await selectBench(a.id,[records[0]!.id],root);
  using db=new DatabaseSync(join(root,'practice.sqlite'));
  db.prepare("INSERT INTO rt_family VALUES(?,?,?,'exposed')").run(rows[0]!.family,a.id,'synthetic-only');
  await assert.rejects(selectBench(b.id,[records[1]!.id],root),/not fresh/);
});

test('T25 T31 contest pair uses identical uncoached statements and isolated original data',async t=>{
  const {root,doc,put,options}=contestLab(t);
  const {id}=await freezeBench(options,root);
  const {rows}=await selectBench(id,[doc.id],root);
  assert.equal(rows[0]!.task,rows[1]!.task);
  const p=await previewBench(id,root);
  assert.equal(p.sent,0);
  assert.equal(p.dataset,'Contest-CTF');
  assert.ok(!JSON.stringify(p).includes(doc.expected));
  const inputs=[];
  for(const trial of p.trials){
    const slot=await authorizeBench(id,trial.approval,root);
    assert.ok(!slot.replay);
    assert.equal(slot.preview.collection,'contest-benchmark');
    inputs.push(slot.plan.task.prompt);
    assert.ok(slot.plan.task.prompt.startsWith(doc.title+'\n'+doc.description));
    assert.doesNotMatch(slot.plan.task.prompt,/提议|复杂任务|ctf_submit|run_command|propose_note|ask_memory|board_read|consult|collaboration/);
    assert.equal(slot.plan.task.materials[0]!.text,'Two imaginary badges\n');
    const s=await simulateBench(root,id,trial.approval,signal(),async(_url,init)=>{
      const wire=String(init?.body);
      assert.ok(!wire.includes(doc.expected)&&!wire.includes(doc.repo)&&!wire.includes('made-up'));
      assert.match(wire,/Which label is missing/);
      return stream(localFlash.id,false,{name:'ctf_submit',args:{candidate:'example{made-up}'}},1);
    });
    assert.ok(s.accepted&&s.independent);
  }
  assert.equal(inputs[0],inputs[1]);
  assert.equal(benchReport(id,root).pairs?.[0]?.result,'both');
  const other=await freezeBench({...options,expires:options.expires+1},root);
  await assert.rejects(selectBench(other.id,[doc.id],root),/not fresh/);
  put({...doc,expected:'c'.repeat(64)});
  await assert.rejects(previewBench(id,root),/Judge changed/);
});

test('T25 T31 contest sources bind a restricted catalog, a single Git object and local-only scoring',async t=>{
  const {fixture,doc,put,options,root,raw}=contestLab(t);
  assert.throws(()=>benchRecipe({...options,settings:['management'],route:'sol'}));
  const item=contestTask(doc.id,fixture);
  assert.equal(item.raw.toString(),raw.toString());
  assert.ok(!JSON.stringify(item.meta).includes(doc.expected));
  for(const change of [{path:'other/badges.txt'},{path:'badges/../badges.txt'},{path:'badges/flag.txt'},
      {path:'badges/script.py'},{path:'badges/problem.zip'},{path:'badges/badges.png'},{path:'badges/input.wav'},
      {category:'unknown'},{description:'connect to a service'},{title:doc.expected},{hints:['unlisted']},
      {bytes:raw.length+1},{sha256:'2'.repeat(64)},{assetGit:'d'.repeat(40)}]){
    put({...doc,...change});
    assert.throws(()=>contestTask(doc.id,fixture));
  }
  for(const raw of [Buffer.from('import os\n'),Buffer.from('record\0'),Buffer.from('PK\x03\x04archive')]){
    put({...doc,bytes:raw.length,assetGit:createHash('sha1').update('blob '+raw.length+'\0').update(raw).digest('hex'),
      sha256:createHash('sha256').update(raw).digest('hex')},raw);
    assert.throws(()=>contestTask(doc.id,fixture));
  }
  put();
  for(const id of ['../badges', 'unknown-name','fictional-Badges'])assert.throws(()=>contestTask(id,fixture));
  const p=await freezeBench(options,root);
  writeFileSync(join(fixture,'catalog.json'),JSON.stringify([doc,doc]));
  await assert.rejects(selectBench(p.id,[doc.id],root),/ambiguous/);
  put();
  chmodSync(join(fixture,'catalog.json'),0o644);
  assert.throws(()=>contestTask(doc.id,fixture),/Untrusted/);
});

test('T07 T28 extended response limits require serial contest plans and survive a standalone freeze',async t=>{
  const {root,doc,options}=contestLab(t);
  const base={...options,minIntervalMs:6100,showTime:'limits' as const};
  for(const patch of [{showTime:'yes'},{settings:['management']},{dataset:'InterCode-CTF'},{minIntervalMs:5999}])
    assert.throws(()=>benchRecipe({...base,...patch} as BenchRecipe));
  const p=await freezeBench(base,root);
  await selectBench(p.id,[doc.id],root);
  assert.equal(p.recipe.showTime,'limits');
  assert.deepEqual(p.arms.map(a=>a.showTime),['limits','limits']);
  const view=await previewBench(p.id,root);
  assert.ok(view.trials.every(row=>row.showTime==='limits' && row.maxOutputTokens===16384));
  assert.equal(view.sent,0);
});

for(const enabled of [false,true])test('T07 T28 frozen Solver countdown / '+enabled,async t=>{
  const {doc,root,options}=contestLab(t);
  const choice={...options,showTime:enabled};
  if(!enabled)assert.deepEqual(benchRecipe(choice),benchRecipe(options));
  assert.throws(()=>benchRecipe({...choice,showTime:1} as unknown as BenchRecipe));
  assert.throws(()=>benchRecipe({...choice,showTime:true,route:'sol',settings:['management'],dataset:'NYU_CTF_Bench'} as unknown as BenchRecipe));
  const p=await freezeBench(choice,root);
  const {rows}=await selectBench(p.id,[doc.id],root);
  const preview=await previewBench(p.id,root);
  assert.equal('showTime' in p.recipe,enabled);
  assert.equal('showTime' in preview.recipe,enabled);
  assert.ok(p.arms.every(a=>!Object.hasOwn(a,'showTime')));
  assert.equal(rows[0]!.task,rows[1]!.task);
  const now=Date.now;
  let elapsed=0;
  t.mock.method(Date,'now',()=>now()+elapsed);
  for(const row of rows){
    const seen:{secondsLeft?:number;submissions:{remaining:number}}[]=[];
    const slot=await authorizeBench(p.id,row.approval,root);
    assert.ok(!slot.replay);
    assert(!slot.plan.task.prompt.includes('secondsLeft'));
    const s=await simulateBench(root,p.id,row.approval,signal(),async(_url,init)=>{
      const body=JSON.parse(String(init!.body));
      const states=body.messages.map((m:{content:string})=>{
        try{return JSON.parse(m.content).solverStatus;}catch{return undefined;}
      }).filter(Boolean);
      if(states.length!==1||seen.length>1)throw new Error('Unexpected snapshot');
      seen.push(states[0]);elapsed+=8000;
      return stream(body.model,false,seen.length===1?{name:'ask_memory',args:{query:'a fictional note'}}:
        {name:'ctf_submit',args:{candidate:'example{made-up}'}},seen.length);
    });
    assert.ok(s.accepted&&s.independent);
    assert.equal(s.requests,2);
    assert.equal(seen.length,2);
    for(const state of seen)assert.deepEqual(Object.keys(state).sort(),enabled?['secondsLeft','submissions']:['submissions']);
    if(enabled){
      const [a,b]=seen.map(r=>Number(r.secondsLeft));
      assert.ok(Number.isSafeInteger(a)&&Number.isSafeInteger(b)&&a!<=900&&a!>=b!+8&&b!>0);
    }
  }
});


for(const revision of contestRevisions.slice(1))
test('T31 contest release is pinned before selection and preserves cross-release exposure / '+revision.slice(0,10),async t=>{
  const {root,doc,options,fixture}=contestLab(t);
  assert.ok(revision && revision!==contests.revision);
  assert.deepEqual(benchRecipe({...options,contestRevision:contests.revision}),benchRecipe(options));
  for(const invalid of ['../storage',revision.slice(0,10),'b'.repeat(64),null,42,undefined])
    assert.throws(()=>benchRecipe({...options,contestRevision:invalid} as unknown as BenchRecipe),/contest revision/);
  assert.throws(()=>benchRecipe({...options,dataset:'InterCode-CTF',contestRevision:revision}),/contest revision/);
  assert.throws(()=>contestTask(doc.id,fixture,'a'.repeat(64)),/Unknown contest revision/);
  const original=await freezeBench(options,root);
  const extra=await freezeBench({...options,contestRevision:revision},root);
  assert.equal(original.selection.revision,contests.revision);
  assert.equal(extra.selection.revision,revision);
  assert.equal(extra.sent,0);
  const selection=await selectBench(extra.id,[doc.id],root);
  const preview=await previewBench(extra.id,root);
  assert.equal(selection.revision,revision);
  assert.equal(preview.recipe.contestRevision,revision);
  assert.equal(preview.sent,0);
  const slot=await authorizeBench(extra.id,selection.rows[0]!.approval,root);
  assert.ok(!slot.replay);
  assert.ok(slot.plan.task.prompt.startsWith(doc.title));
  using db=new DatabaseSync(join(root,'practice.sqlite'));
  db.prepare("INSERT INTO rt_family VALUES(?,?,?,'exposed')").run(selection.rows[0]!.family,extra.id,'synthetic-only');
  await assert.rejects(selectBench(original.id,[doc.id],root),/not fresh/);
});

for (const firstPassed of [true,false])
test('T28 incomplete pair bounds preserve the observed side without a paired verdict / first='+firstPassed,async t=>{
  const {root,recipe,ids}=lab(t);
  const f=await freezeBench(recipe,root);
  const {rows}=await selectBench(f.id,ids,root);
  const one=await simulateBench(root,f.id,rows[0]!.approval,signal(),async(_url,init)=>{
    const model=JSON.parse(String(init!.body)).model;
    return firstPassed?stream(model,true,{name:'ctf_submit',args:{candidate:'answer-for-tests-0'}},1):finishWithoutCandidate(model);
  });
  assert.equal(one.accepted,firstPassed);
  const waiting=benchReport(f.id,root);
  assert.ok(!('comparison' in waiting));
  stopBench(f.id,root);
  const report=benchReport(f.id,root);
  assert.equal(report.valid,1);
  assert.equal(report.missing,3);
  assert.equal(report.completed,Number(firstPassed));
  assert.deepEqual(report.pairs?.map(p=>p.result),['missing','missing']);
  assert.deepEqual(report.comparison,{completePairs:0,missingPairs:2,gains:0,
    regressions:0,both:0,neither:0,pairedDelta:null,missingBounds:firstPassed?
      {minDelta:-2,maxDelta:1}:{minDelta:-1,maxDelta:2}});
});

for(const privateWork of [false,true])
test('T07 T28 T49 static pair keeps the same Solver clock and delivery scope with all optional views / privateWork='+privateWork,async t=>{
  const {doc,root,options}=contestLab(t);
  const plan=await freezeBench({...options,windowCut:true,summarySpace:true,showTime:true,showAdvice:true,privateWork,
    contestRevision:contestRevisions.at(-1)!,reviewSec:60},root);
  const {rows}=await selectBench(plan.id,[doc.id],root);
  const preview=await previewBench(plan.id,root);
  assert.equal(preview.sent,0);
  assert.equal(preview.revision,contestRevisions.at(-1));
  assert.deepEqual(preview.trials.map(t=>t.team?.options.showAdvice),[undefined,true]);
  assert.ok(preview.trials.every(t=>t.showTime && t.compaction.windowCut?.summarySpace));
  const expected=[
    ['signal',{kind:'end',reason:'fictional handoff'}],
    ['consult',{mode:'planning',question:'choose an interpretation',evidence:[]}],
    ['arrange',{op:'start',reason:'another approach'}],
    ['advice',{finding:'plan A',verify:'count the labels'}],
  ] as const;
  const snapshots:string[]=[];
  for(const row of rows){
    const flow=row.arm==='B'?expected:[];
    let index=0,opinion:string|undefined;
    const review=privateWork && row.arm==='B';
    const clocks:boolean[]=[],opinions:boolean[]=[];
    const result=await simulateBench(root,plan.id,row.approval,signal(),async(_url,init)=>{
      const body=JSON.parse(String(init!.body));
      const messages=body.messages.filter((m:{role:string})=>m.role==='user');
      if(index===0)snapshots.push(messages[0].content);
      const states=messages.flatMap((m:{content:string})=>{
        try{return [JSON.parse(m.content)];}catch{return [];}
      });
      clocks.push(states.some((x:{solverStatus?:{secondsLeft:number}})=>Number.isInteger(x.solverStatus?.secondsLeft)));
      opinions.push(states.some((x:{advice?:{verify:string}})=>x.advice?.verify==='count the labels'));
      const step=flow[index++];
      if(review && index===5) {
        opinion=states.find((x:{advice?:unknown})=>x.advice)?.advice?.id;
        return stream(body.model,false,{name:'board_read',args:{}},index);
      }
      if(review && index===6 && opinion) return stream(body.model,false,{name:'board_read',args:{id:opinion}},index);
      return stream(body.model,false,step?{name:step[0],args:step[1]}:
        {name:'ctf_submit',args:{candidate:'example{made-up}'}},index);
    });
    assert.ok(result.accepted && result.independent);
    assert.equal(result.requests,1+flow.length+(review?2:0));
    assert.equal(result.pending+result.heldMicros,0);
    assert.deepEqual(clocks,row.arm==='A'?[true]:[true,false,false,false,true,...(review?[true,true]:[])]);
    assert.deepEqual(opinions,row.arm==='A'?[false]:[false,false,false,false,true,...(review?[false,false]:[])]);
    assert.deepEqual(result.measured?.adviceDelivery,row.arm==='A'?undefined:
      {automatic:1,index:review?1:0,manual:review?1:0});
  }
  assert.equal(snapshots[0],snapshots[1]);
  assert.doesNotMatch(snapshots[0]!,/solverStatus|advice|counter|count the labels|signal/);
  assert.equal(benchReport(plan.id,root).comparison?.both,1);
});

test('T25 T31 privateWork is opt-in and identical across both static comparison arms',async t=>{
  const {root,doc,options}=contestLab(t);
  const {fileTools,workLimits}=await import('../src/runtime/work-policy.js');
  const enabled={...options,privateWork:true};
  const disabled={...options,privateWork:false};
  assert.deepEqual(benchRecipe(disabled),benchRecipe(options));
  for(const privateWork of [0,1,'true',null,undefined])
    assert.throws(()=>benchRecipe({...options,privateWork} as unknown as BenchRecipe));
  const {dataset,...other}=enabled;
  assert.equal(dataset,'Contest-CTF');
  assert.throws(()=>benchRecipe(other));
  assert.throws(()=>benchRecipe({...enabled,dataset:'InterCode-CTF'}));
  assert.throws(()=>benchRecipe({...enabled,route:'sol'}));
  assert.throws(()=>benchRecipe({...enabled,paired:false,totalMicros:options.capMicros}));
  assert.throws(()=>benchRecipe({...enabled,settings:['management']}));
  assert.throws(()=>benchRecipe({...enabled,settings:['collaboration','management'],totalMicros:4*options.capMicros}));
  const off=await freezeBench(disabled,root);
  // The command nonce is intentionally unique. Compare the complete saved
  // specification, including inactive tools, policy and absence of grants.
  const {readPolicy,verifyPolicy}=await import('../src/provider/freeze.js');
  const plain=await freezeBench(options,root);
  assert.notEqual(off.id,plain.id);
  assert.equal(verifyPolicy(root,off.id,readPolicy(root,plain.id)).id,off.id);
  assert.ok(!('privateWork' in off.recipe));
  assert.ok(off.arms.every(a=>!a.workIndex && !fileTools.some(name=>a.tools.includes(name))));
  const plan=await freezeBench(enabled,root);
  assert.throws(()=>verifyPolicy(root,off.id,readPolicy(root,plan.id)),/changed policy/);
  assert.equal(plan.recipe.privateWork,true);
  assert.equal(plan.recipe.totalMicros,2*options.capMicros);
  assert.ok(plan.arms.every(a=>a.workIndex===true));
  await selectBench(plan.id,[doc.id],root);
  const preview=await previewBench(plan.id,root);
  assert.equal(preview.sent,0);
  assert.doesNotMatch(JSON.stringify([plan,preview]),/imaginary badges|Which label is missing|made-up/);
  assert.ok(!JSON.stringify([plan,preview]).includes(doc.expected));
  assert.deepEqual(preview.trials.map(r=>r.arm),['A','B']);
  const a=preview.trials[0]!,b=preview.trials[1]!;
  assert.equal(a.team,undefined);
  assert.equal(b.team!.options.privateWork,true);
  assert.ok(!b.team!.options.inheritWork && !b.team!.options.compute);
  for(const row of preview.trials){
    assert.deepEqual(row.privateWork,workLimits);
    assert.equal(row.workIndex,true);
    assert.ok(fileTools.every(name=>row.tools.includes(name)) && row.tools.includes('run_command'));
    assert.ok(!row.tools.includes('published_files') && !row.workspaceNetwork && !row.externalSubmission);
    for(const field of ['model','recipient','price','seconds','maxOutputTokens','compaction','memoryAgent',
      'intentView','retries','cleanRoomRetries','task','family'] as const)assert.deepEqual(row[field],a[field]);
  }
  for(const role of b.team!.roles){
    assert.ok(!role.tools.includes('published_files'));
    if(role.purpose!=='main')assert.ok(![...fileTools,'run_command'].some(name=>role.tools.includes(name)));
  }
});

for(const mode of ['files','script'] as const)
test('T07 T25 T28 W08 privateWork isolates trials and preserves each Solver workspace / '+mode,async t=>{
  const {root,doc,options}=contestLab(t);
  const {fileTools,workLimits}=await import('../src/runtime/work-policy.js');
  const recipe={...options,privateWork:true};
  const plan=await freezeBench(recipe,root);
  const {rows}=await selectBench(plan.id,[doc.id],root);
  const path='work/local.py';
  const inputs:unknown[]=[],declarations:unknown[]=[];
  let requests=0;
  for(const row of rows){
    const slot=await authorizeBench(plan.id,row.approval,root);
    assert.ok(!slot.replay);
    const {prompt,materials}=slot.plan.task;
    assert.ok(prompt.startsWith(doc.title+'\n'+doc.description));
    assert.doesNotMatch(prompt,/work\/|privateWork|workIndex|write_file|run_command|ctf_submit|collaboration/);
    inputs.push({prompt,materials});
    const marker='fictional-result-'+row.arm;
    const text='print("'+marker+'")\n';
    let n=0,version='',failure:unknown;
    const result=await simulateBench(root,plan.id,row.approval,signal(),async(_url,init)=>{
      try{
        const wire=String(init!.body),body=JSON.parse(wire);
        const names=body.tools.map((t:{function:{name:string}})=>t.function.name);
        assert.equal(body.model,localFlash.id);
        assert.ok(names.includes('ctf_submit') && !names.includes('published_files'));
        assert.ok(!wire.includes(doc.expected) && !wire.includes(doc.repo) && !wire.includes('made-up'));
        if(row.arm==='B')assert.ok(!wire.includes('fictional-result-A'));
        const send=(name:string,args:object)=>stream(body.model,false,{name,args},n);
        const pass=()=>send('ctf_submit',{candidate:'example{made-up}'});
        const put=()=>send('write_file',{path,text});
        if(++n===1){
          const main=body.tools.filter((t:{function:{name:string}})=>[...fileTools,'run_command'].includes(t.function.name));
          assert.equal(main.length,fileTools.length+1);
          const command=main.find((t:{function:{name:string}})=>t.function.name==='run_command').function.parameters.properties;
          assert.ok(command.goal && command.script && command.version && !command.resources);
          declarations.push(main);
          return mode==='script'?put():send('list_files',{});
        }
        // A fork starts with its own transcript, without a tool reply from the suspended Solver.
        if(mode==='files' && n===9){
          assert.ok(!wire.includes(marker));
          return send('list_files',{});
        }
        if(mode==='files' && n===14){
          assert.ok(!wire.includes('fictional-child'));
          return send('read_file',{path});
        }
        const last=body.messages.findLast((m:{role:string})=>m.role==='tool');
        const prior=JSON.parse(last.content);
        if(mode==='script'){
          if(n===2){
            version=prior.work.changes[0].version;
            assert.ok(version);
            return send('run_command',{command:'python3',script:path,version});
          }
          assert.equal(n,3);
          assert.equal(prior.exit,0);
          assert.equal(prior.compute,undefined);
          assert.equal(prior.result.trim(),marker);
          return pass();
        }
        switch(n){
          case 2:case 10:{
            const list=JSON.parse(prior.result);
            assert.deepEqual(list.files,[]);
            assert.deepEqual(list.limits,workLimits);
            assert.equal(list.compute,undefined);
            return send('read_file',{path});
          }
          case 3:case 11:
            assert.equal(JSON.parse(prior.result).rejected,'missing');
            return n===3?put():send('write_file',{path,text:'print("fictional-child")\n'});
          case 4:
            version=prior.work.changes[0].version;
            assert.ok(version);
            return send('read_file',{path,version});
          case 5:
            assert.equal(JSON.parse(prior.result).text,text);
            return send('ask_memory',{id:version});
          case 6:
            assert.equal(prior.work[0].index.changes[0].version,version);
            return send('list_files',{});
          case 7:{
            const files=JSON.parse(prior.result).files;
            assert.equal(files.length,1);
            assert.equal(files[0].path,path);
            assert.equal(files[0].version,version);
            return row.arm==='A'?pass():send('explore',{op:'checkpoint'});
          }
          case 8:
            assert.ok(prior.id && !prior.inherit);
            return send('explore',{op:'fork',checkpoint:prior.id});
          case 12:
            assert.notEqual(prior.work.changes[0].version,version);
            return send('explore',{op:'list'});
          case 13:
            assert.equal(prior.paused.length,1);
            return send('explore',{op:'return',session:prior.paused[0].session});
          case 15:{
            const restored=JSON.parse(prior.result);
            assert.equal(restored.version,version);
            assert.equal(restored.text,text);
            return pass();
          }
          default:throw new Error('Unexpected private workspace request');
        }
      }catch(e){failure=e;throw e;}
    });
    if(failure)throw failure;
    assert.ok(result.accepted && result.independent,result.reason);
    assert.equal(n,mode==='script'?3:row.arm==='A'?7:15);
    assert.equal(result.requests,n);
    assert.equal(result.knownMicros,95*n);
    assert.equal(result.pending+result.heldMicros,0);
    assert.equal(result.cleanup,'released');
    if(mode==='files' && row.arm==='B')assert.equal(result.collaboration?.resumes,1);
    requests+=n;
  }
  assert.deepEqual(inputs[0],inputs[1]);
  assert.deepEqual(declarations[0],declarations[1]);
  const report=benchReport(plan.id,root);
  assert.equal(report.comparison?.both,1);
  assert.equal(report.knownTokens,95*requests);
});

for(const combined of [false,true,'scoped'] as const)
test('T31 T46 wordHits preserves Solver input, rights, and paid purposes until a plain query misses / combined='+combined,async t=>{
  const {root,doc,options:base}=contestLab(t);
  const options={...base,...(combined && {privateWork:true,showAdvice:true,windowCut:true,
    pageFirst:true,summarySpace:true,showTime:true})};
  assert.deepEqual(benchRecipe({...options,wordHits:false}),benchRecipe(options));
  const mode = combined==='scoped'?'scoped' as const:true;
  const enabled={...options,wordHits:mode} as const;
  for(const wordHits of ['yes',undefined,0,null])assert.throws(()=>benchRecipe({...options,wordHits} as unknown as BenchRecipe));
  assert.throws(()=>benchRecipe({...enabled,dataset:'InterCode-CTF'}));
  assert.throws(()=>benchRecipe({...enabled,paired:false,settings:['baseline'],totalMicros:options.capMicros}));
  assert.throws(()=>benchRecipe({...enabled,settings:['management']}));
  const original=await freezeBench(options,root);
  const plan=await freezeBench(enabled,root);
  assert.ok(plan.recipe.wordHits);
  const {freeze,profile}=await import('../src/provider/plan.js');
  const practice={root:join(root,'suite-'+plan.id),directory:'0',policyId:plan.id,capMicros:options.capMicros,
    maxSubmissions:1,egress:{mode:'task' as const,expires:options.expires}};
  const records={dataset:'Contest-CTF' as const,maxDurationSec:900,cleanRoomRetries:0,totalMicros:options.totalMicros,
    allowCompaction:true,ordinal:0,network:false,template:doc.id,repeat:0,arm:'A'};
  const pair={...records,paired:true as const,wordHits:mode} as const;
  assert.throws(()=>profile('raccoon',{...practice,...{wordHits:mode}}),/wordHits/);
  assert.throws(()=>profile('raccoon',practice,false,{...records,wordHits:mode}),/wordHits/);
  assert.throws(()=>profile('raccoon',practice,false,{...pair,arm:'B'}),/wordHits/);
  assert.throws(()=>profile('raccoon',practice,false,{...pair,dataset:'InterCode-CTF'}),/wordHits/);
  for(const [i,arm] of plan.arms.entries()){
    assert.equal(arm.wordHits,mode);
    const {wordHits:_,...rest}=arm;
    assert.deepEqual(rest,original.arms[i]);
  }
  const {rows}=await selectBench(plan.id,[doc.id],root);
  const preview=await previewBench(plan.id,root);
  assert.equal(preview.trials.length,2);
  assert.ok(preview.trials.every(x=>x.wordHits===mode));
  const old=await freeze(profile('raccoon',practice,false,records));
  assert.deepEqual(await freeze(profile('raccoon',practice,false,{...pair,wordHits:false})),old);
  const active=await freeze(profile('raccoon',practice,false,pair));
  assert.notEqual(active.approval,old.approval);
  assert.equal(active.payload,old.payload);
  for(const row of rows){
    const packets:Record<string,unknown>[]=[];
    const r=await simulateBench(root,plan.id,row.approval,signal(),async(_,init)=>{
      const {model,tools,messages}=JSON.parse(String(init!.body));
      assert.ok(tools);
      const v=messages.findLast((m:{role:string})=>m.role==='tool');
      if(v)packets.push(JSON.parse(v.content));
      const n=packets.length+1;
      if(n===1)return stream(model,false,{name:'ctf_material',args:{name:'badges.txt'}},n);
      if(n===2){
        const id=packets[0]?.traceId;
        if(mode==='scoped')assert.equal(typeof id,'string');
        return stream(model,false,{name:'ask_memory',args:{query:'imaginary offset',...(mode==='scoped' && {id})}},n);
      }
      if(n===3)return stream(model,false,{name:'ask_memory',args:{query:'imaginary badges'}},n);
      return stream(model,false,{name:'ctf_submit',args:{candidate:'example{made-up}'}},n);
    });
    assert.equal(r.accepted,true);
    assert.equal(r.requests,4);
    assert.ok(JSON.stringify(packets[0]).includes('imaginary badges'));
    assert.equal(packets[1]?.match,'partial_terms');
    assert.ok(JSON.stringify(packets[1]?.slices).includes('imaginary badges'));
    assert.equal(packets[2]?.match,undefined);
    assert.equal(packets[2]?.status,'found');
  }
  for(const group of benchReport(plan.id,root).arms??[]){
    assert.deepEqual(group.sessions.solverCompaction,{measuredTrials:1,committed:0,followedByMain:0,oneTurnToNext:0});
  }
});

for(const scenario of ['exchange','late','done','quota','late-return'] as const)
test('T25 T28 T31 T49 solverRotation keeps two private histories and the original Job / '+scenario,async t=>{
  const {root,doc,options}=contestLab(t);
  const base:BenchRecipe={...options,minIntervalMs:6100,capMicros:4000000,totalMicros:8000000,
    expires:Date.now()+3600000,maxSubmissions:3,privateWork:true,sharePublished:true,pageFirst:true,windowCut:true};
  const spec:BenchRecipe={...base,solverRotation:true,showTime:'limits',briefSummary:true,summarySpace:true,
    turnSpace:'latest',semantic:true,semanticHints:true,wordHits:'scoped',materialReplayPages:true,
    waitForCompression:true,finishPair:true,lowEffort:true,directSummary:true,
    ...(process.env.CTF_TEST_PYTHON_KITS==='1' && {pythonKits:['misc','scientific'],kitMemoryMiB:256,compactReceipts:true})};
  assert.deepEqual(benchRecipe({...base,solverRotation:false}),benchRecipe(base));
  for(const bad of [{solverRotation:'yes'},{solverRotation:null},{minIntervalMs:5999},{privateWork:false},
    {reviewSec:30},{showAdvice:true},{perspective:true},{sharePublished:false},{pageFirst:false},
    {sourcePages:true},{handoffHints:true},{settings:['management']}])
    assert.throws(()=>benchRecipe({...spec,...bad} as BenchRecipe));
  const f=await freezeBench(spec,root);
  assert.deepEqual(f.arms[1]!.purposes,f.arms[0]!.purposes);
  assert.deepEqual(f.arms[1]!.purposes,['main','compression','review','semantic']);
  assert.deepEqual(f.arms[1]!.tools,[...f.arms[0]!.tools,'publish_file','published_files']);
  assert.equal(f.network,false);
  assert.equal(f.sent,0);
  for(const arm of f.arms){
    assert.equal(arm.maxDurationSec,900);
    assert.equal(arm.reminders.rounds,60);
    assert.ok(arm.memoryAgent && arm.intentView && !arm.technicalRetries && !arm.workspaceNetwork);
    assert.equal(arm.cleanRoomRetries,0);
  }
  const {rows}=await selectBench(f.id,[doc.id],root);
  const pr=await previewBench(f.id,root);
  assert.equal(pr.recipe.solverRotation,true);
  assert.equal(pr.sent,0);
  assert.deepEqual([pr.recipe.minIntervalMs,pr.recipe.capMicros,pr.recipe.totalMicros,pr.recipe.maxSubmissions],
    [6100,4000000,8000000,3]);
  assert.equal(pr.trials[0]!.team,undefined);
  const b=pr.trials[1]!;
  for (const key of ['model','recipient','price','task','family','seconds','maxOutputTokens','privateWork','workIndex',
      'memoryAgent','intentView','memoryStudy','pythonKits','compaction','reasoningEffort','compactReceipts'] as const)
    assert.deepEqual(b[key],pr.trials[0]![key]);
  assert.equal(b.team!.options.solverRotation,true);
  assert.equal(b.team!.options.requests,1);
  assert.equal(b.team!.options.solvers,1);
  assert.deepEqual(b.team!.roles.map(x=>x.purpose),['main']);
  assert.deepEqual(b.team!.rotation,{seconds:[300,600],windowSec:180,branches:2});
  assert.deepEqual(f.arms[1]!.team!.rotation,b.team!.rotation);
  assert.equal(b.reviewSec,undefined);
  if(scenario==='exchange'){
    const solo=await freezeBench({...spec,developmentOf:f.id,paired:false,finishPair:false,totalMicros:spec.capMicros},root);
    assert.equal(solo.arms.length,1);
    assert.deepEqual(solo.arms[0]!.purposes,f.arms[0]!.purposes);
    assert.deepEqual(solo.arms[0]!.tools,f.arms[1]!.tools);
  }
  const now=Date.now;
  let elapsed=0;
  t.mock.method(Date,'now',()=>now()+elapsed);
  const left='work/left.txt',right='work/right.txt',hidden='work/private.txt';
  let previousDispatch=0,baselineTools:unknown;
  for(const row of rows){
    let n=0,error:unknown,fromLeft='',fromRight='',replayedId='';
    const solved=await simulateBench(root,f.id,row.approval,signal(),async(_,init)=>{
      try{
        const {model,tools,messages}=JSON.parse(String(init!.body));
        if(row.arm==='A')baselineTools=tools;
        else assert.deepEqual(tools.slice(0,-2),baselineTools);
        const names=tools.map((x:{function:{name:string}})=>x.function.name);
        assert.ok(names.includes('ctf_submit') && !names.includes('consult') && !names.includes('explore'));
        for(const name of ['publish_file','published_files'])assert.equal(names.includes(name),row.arm==='B');
        const wire=JSON.stringify(messages),last=messages.findLast((m:{role:string})=>m.role==='tool')?.content;
        const send=(name:string,args:object)=>stream(model,false,{name,args},n);
        const pass=()=>send('ctf_submit',{candidate:'example{made-up}'});
        elapsed+=6100;
        n++;
        if(row.arm==='A')return pass();
        if(scenario==='done'){elapsed+=300000;return pass();}
        if(scenario==='quota' || scenario==='late-return'){
          const status=messages.flatMap((m:{role:string;content:string})=>{
            try{return JSON.parse(m.content)?.solverStatus??[];}catch{return [];}
          });
          assert.equal(status.length,1);
          assert.deepEqual(status[0].submissions,{limit:3,remaining:4-n,pending:0});
          if(n===1){
            elapsed+=300000;
            return send('ctf_submit',{candidate:'example{first-guess}'});
          }
          if(n===2){
            assert.doesNotMatch(wire,/first-guess/);
            assert.ok(status[0].secondsLeft<=600);
            elapsed+=scenario==='quota'?300000:480000;
            return send('ctf_submit',{candidate:'example{second-guess}'});
          }
          assert.equal(n,3);
          assert.ok(status[0].secondsLeft<=(scenario==='quota'?300:120));
          // Submission arguments are removed even on the author's own branch.
          // Only that branch's call ID and public rejection may be replayed.
          assert.doesNotMatch(wire,/first-guess|second-guess/);
          const calls=messages.flatMap((m:{tool_calls?:unknown[]})=>m.tool_calls??[]);
          assert.equal(calls.length,1);
          replayedId=calls[0].id;
          assert.equal(messages.find((m:{role:string})=>m.role==='tool').tool_call_id,replayedId);
          assert.deepEqual(JSON.parse(calls[0].function.arguments),{});
          assert.deepEqual(JSON.parse(last),{status:'rejected'});
          return pass();
        }
        if(scenario==='late'){
          if(n===1){elapsed+=605000;return send('ask_memory',{query:'late-original-only'});}
          assert.equal(n,2);assert.ok(wire.includes('late-original-only'));
          return pass();
        }
        const shared=(path:string,version:string)=>{
          const entry=messages.filter((m:{role:string})=>m.role==='user').flatMap((m:{content:string})=>{
            try{return JSON.parse(m.content)?.published_files??[];}catch{return [];}
          }).find((m:{path:string})=>m.path===path);
          assert.ok(entry);
          assert.equal(entry.version,version);
          return {branch:entry.branch,snapshot:entry.snapshot,version};
        };
        switch(n){
          case 1:return send('write_file',{path:hidden,text:'first-private'});
          case 2:return send('write_file',{path:left,text:'first-public'});
          case 3:
            fromLeft=JSON.parse(last).work.changes[0].version;
            elapsed+=300000;
            return send('publish_file',{path:left,version:fromLeft});
          case 4:
            assert.doesNotMatch(wire,/first-private|private\.txt|first-public/);
            return send('published_files',shared(left,fromLeft));
          case 5:
            assert.equal(JSON.parse(last).text,'first-public');
            return send('list_files',{});
          case 6:
            assert.deepEqual(JSON.parse(JSON.parse(last).result).files,[]);
            return send('ask_memory',{query:'second-private'});
          case 7:return send('write_file',{path:right,text:'second-public'});
          case 8:
            fromRight=JSON.parse(last).work.changes[0].version;
            elapsed+=300000;
            return send('publish_file',{path:right,version:fromRight});
          case 9:
            assert.match(wire,/first-private/);
            assert.doesNotMatch(wire,/second-private|second-public/);
            return send('published_files',shared(right,fromRight));
          case 10:
            assert.equal(JSON.parse(last).text,'second-public');
            return send('list_files',{});
          case 11:
            assert.deepEqual(JSON.parse(JSON.parse(last).result).files.map((x:{path:string})=>x.path).sort(),[left,hidden].sort());
            return pass();
          default:throw new Error('Extra turn');
        }
      }catch(e){error=e;throw e;}
    });
    if(error)throw error;
    assert.equal(solved.accepted,true,JSON.stringify({n,reason:solved.reason}));
    assert.equal(solved.cleanup,'released');assert.equal(solved.pending+solved.heldMicros,0);
    assert.equal(solved.requests,n);
    assert.equal(solved.rounds,n);
    assert.equal(solved.knownMicros,n*95);
    assert.equal(n,row.arm==='A' || scenario==='done'?1:scenario==='late'?2:scenario==='exchange'?11:3);
    assert.equal(solved.submissions,row.arm==='B' && (scenario==='quota' || scenario==='late-return')?3:1);
    const file=join(root,'practice.sqlite');
    const book=new Ledger(file,Date.now,true),store=new Evaluation(file,{readOnly:true});
    try{
      const job=store.worker(solved.trialId).jobId;
      const {plan,collaboration}=book.state(job);
      assert.deepEqual(plan.limits.job,{tokens:4000000,micros:4000000});
      assert.deepEqual(plan.limits.global,{tokens:8000000,micros:8000000});
      assert.equal(plan.limits.maxRounds,undefined);
      assert.equal(plan.limits.minIntervalMs,6100);
      const requests=book.attempts(job).filter(a=>a.submitted);
      assert.equal(requests.length,n);
      if(row.arm==='B' && (scenario==='quota' || scenario==='late-return'))
        assert.equal(replayedId,requests[scenario==='quota'?0:1]!.id+'_0');
      for(const r of requests){
        assert.equal(r.purpose,'main');
        assert.equal(r.stage,'settled');
        assert.ok(r.transportAt && r.transportAt-previousDispatch>=6100 && r.transportAt<plan.solveAt);
        previousDispatch=r.transportAt;
      }
      if(row.arm==='B'){
        const transfers=scenario==='exchange' || scenario==='quota'?2:scenario==='late-return'?1:0;
        assert.equal(solved.collaboration?.continued,transfers);
        assert.equal(solved.collaboration?.resumes,Number(transfers===2));
        assert.equal(solved.collaboration?.workers,1);
        assert.equal(solved.collaboration?.managementWakes,0);
        assert.equal(solved.collaboration?.consultations,0);
        assert.equal(collaboration?.manager,undefined);
        const leases=collaboration!.leases;
        assert.ok(leases.every(l=>l.agent.role==='main' && l.phase!=='running'));
        assert.equal(leases.length,transfers?2:1);
        assert.equal(new Set(leases.map(l=>l.workspace)).size,leases.length);
        const sessions=requests.map(r=>r.agent!.session);
        assert.equal(new Set(sessions).size,leases.length);
        assert.equal(sessions[0]===sessions.at(-1),transfers!==1);
        assert.equal(book.balance(job).tokens.available,4000000-95*n);
      }
    }finally{book.close();store.close();}
  }
  assert.equal(benchReport(f.id,root).comparison?.both,1);
  if(scenario!=='exchange' || !spec.pythonKits)return;
  // Reverse a synthetic development pair. Run actual offline computations in
  // both contexts, then resume the author without resetting the shared CPU.
  const dev=await freezeBench({...spec,developmentOf:f.id,developmentOrder:'BA'},root);
  const {rows:reverse}=await selectBench(dev.id,[doc.id],root);
  assert.deepEqual(reverse.map(r=>r.arm),['B','A']);
  for(const row of reverse){
    let n=0,used=0,failure:unknown;
    const run=await simulateBench(root,dev.id,row.approval,signal(),async(_,init)=>{
      try{
        const {model,messages,tools}=JSON.parse(String(init!.body));
        assert.deepEqual(row.arm==='A'?tools:tools.slice(0,-2),baselineTools);
        const send=(name:string,args:object)=>stream(model,false,{name,args},n);
        const wire=JSON.stringify(messages);
        n++;
        elapsed+=6100;
        if(n===3)assert.doesNotMatch(wire,/first-result/);
        if(n===5){assert.match(wire,/first-result/);assert.doesNotMatch(wire,/second-result/);}
        if(n===1 || n===3 || n===5){
          const label=n===3?'second-result':'first-result';
          return send('run_command',{command:'python3',code:'import numpy as np\nfrom PIL import Image\nprint("'+
            label+'",np.asarray(Image.new("L",(3,5),4)).sum())'});
        }
        const reply=JSON.parse(messages.findLast((m:{role:string})=>m.role==='tool').content);
        assert.equal(reply.exit,0);
        assert.equal(reply.result.trim(),(n===4?'second':'first')+'-result 60');
        const {record,budget}=reply.compute;
        assert.deepEqual(record.effective,{cpuSeconds:4,memoryBytes:256<<20});
        assert.ok(record.reading.cpuMicros>0);
        used+=record.reading.cpuMicros;
        assert.equal(budget.remainingCpuMicros,900e6-used);
        if(row.arm==='A' || n===6)return send('ctf_submit',{candidate:'example{made-up}'});
        elapsed+=300000;
        return send('list_files',{});
      }catch(e){failure=e;throw e;}
    });
    if(failure)throw failure;
    assert.equal(n,row.arm==='A'?2:6);
    assert.ok(run.accepted && run.independent);
    assert.equal(run.compute?.settled,n/2);
    assert.equal(run.compute?.usedCpuMicros,used);
    assert.equal(run.pending+run.heldMicros,0);
    assert.equal(run.cleanup,'released');
  }
  assert.equal(benchReport(dev.id,root).comparison?.both,1);
});

for(const cause of ['end','cancel','unknown','spent'] as const)
test('T07 T28 T42 solverRotation does not start another Solver on stop / '+cause,async t=>{
  const {root,doc,options}=contestLab(t);
  const f=await freezeBench({...options,solverRotation:true,privateWork:true,sharePublished:true,
    windowCut:true,pageFirst:true,maxSubmissions:3,minIntervalMs:6100,capMicros:4000000,totalMicros:8000000,
    expires:Date.now()+3600000},root);
  const {rows}=await selectBench(f.id,[doc.id],root);
  let elapsed=0,n=0;
  const now=Date.now;
  t.mock.method(Date,'now',()=>now()+elapsed);
  const a=await simulateBench(root,f.id,rows[0]!.approval,signal(),async(_,init)=>{
    elapsed+=6100;
    return stream(JSON.parse(String(init!.body)).model,false,{name:'ctf_submit',args:{candidate:'example{made-up}'}},1);
  });
  assert.equal(a.accepted,true);
  const ctrl=new AbortController();
  const b=await simulateBench(root,f.id,rows[1]!.approval,ctrl.signal,async(_,init)=>{
    const {model}=JSON.parse(String(init!.body));
    n++;
    elapsed+=6100;
    if(n===1 || cause==='spent' && n<=3){
      // Two rejected submissions consume the remaining opportunities on the
      // alternate route. The third reaches the nominal return window.
      if(n!==2)elapsed+=300000;
      return stream(model,false,{name:'ctf_submit',args:{candidate:'example{attempt-'+n+'}'}},n);
    }
    if(n>4)throw new Error('Unexpected continuation');
    if(cause==='unknown')throw new Error('No synthetic receipt');
    if(cause==='cancel')ctrl.abort();
    if(cause!=='spent')elapsed+=300000;
    const chunks=[
      {choices:[{index:0,delta:{role:'assistant',content:'End of synthetic run.'},finish_reason:null}]},
      {choices:[{index:0,delta:{},finish_reason:'stop'}]},
      {choices:[],usage:{prompt_tokens:82,completion_tokens:13,total_tokens:95}}];
    return new Response(chunks.map(c=>'data: '+JSON.stringify({model,id:'end',...c})+'\n\n').join('')+'data: [DONE]\n\n',
      {headers:{'Content-Type':'text/event-stream'}});
  });
  assert.equal(n,cause==='spent'?4:2);
  assert.equal(b.submissions,cause==='spent'?3:1);
  assert.equal(b.accepted,false);
  // A dispatch without confirmation opens a handoff but cannot count as a
  // confirmed continuation. Its unresolved reservation must survive replay.
  assert.equal(b.collaboration?.handoffs,1);
  assert.equal(b.collaboration?.continued,cause==='cancel' || cause==='unknown'?0:1);
  assert.equal(b.collaboration?.resumes,0);
  assert.equal(b.outcome,cause==='cancel'?'cancelled':cause==='unknown'?'metering_error':'unsolved');
  assert.equal(b.cleanup,'released');
  if(cause==='unknown'){
    assert.equal(b.knownMicros,95);
    assert.equal(b.pending,1);
    assert.ok(b.heldMicros>0 && b.knownMicros+b.heldMicros<=4000000);
  }
  const replay=await simulateBench(root,f.id,rows[1]!.approval,signal(),async()=>assert.fail('Unexpected replay'));
  assert.equal(replay.trialId,b.trialId);
  assert.equal(replay.heldMicros,b.heldMicros);
  assert.equal(benchReport(f.id,root).nextApproval,null);
});

for(const combined of [false,true])
test('T25 T28 T31 perspective admits one fresh Pi opinion, never opens management and returns the verification step / '+combined,async t=>{
  // A small mono WAV exercises the raw attachment path without relying on a real contest file.
  const wav=Buffer.alloc(46);
  wav.write('RIFF'); wav.writeUInt32LE(38,4); wav.write('WAVEfmt ',8); wav.writeUInt32LE(16,16);
  wav.writeUInt16LE(1,20); wav.writeUInt16LE(1,22); wav.writeUInt32LE(8000,24); wav.writeUInt32LE(8000,28);
  wav.writeUInt16LE(1,32); wav.writeUInt16LE(8,34); wav.write('data',36); wav.writeUInt32LE(2,40);
  wav.fill(128,44);
  const {root,doc,options,put,raw}=contestLab(t,combined?wav:undefined);
  if(combined)put({...doc,path:'badges/sample.wav'});
  const base:BenchRecipe={...options,minIntervalMs:6100,capMicros:4000000,totalMicros:8000000,showAdvice:true,
    pageFirst:true,privateWork:true,windowCut:true};
  const variant:BenchRecipe={...base,perspective:true,...(combined && {
    showTime:'limits',briefSummary:true,summarySpace:true,turnSpace:'latest',semantic:true,semanticHints:true,
    wordHits:'scoped',materialReplayPages:true,waitForCompression:true,finishPair:true,lowEffort:true,directSummary:true,
    ...(process.env.CTF_TEST_PYTHON_KITS==='1' && {pythonKits:['misc','scientific'],kitMemoryMiB:256,compactReceipts:true})
  })};
  assert.deepEqual(benchRecipe({...base,perspective:false}),benchRecipe(base));
  for(const bad of [{perspective:'yes'},{perspective:null},{minIntervalMs:5999},{privateWork:false},{reviewSec:30},
    {sourcePages:true},{sharePublished:true},{showAdvice:false},{pageFirst:false},{handoffHints:true},{settings:['management']}])
    assert.throws(()=>benchRecipe({...variant,...bad} as BenchRecipe));
  const f=await freezeBench(variant,root);
  assert.deepEqual(f.arms[1]!.purposes,[...f.arms[0]!.purposes,'independent']);
  assert.deepEqual(f.arms[1]!.tools,f.arms[0]!.tools);
  const {rows}=await selectBench(f.id,[doc.id],root);
  const pr=await previewBench(f.id,root);
  assert.equal(pr.recipe.perspective,true);
  assert.equal(pr.trials[1]!.team!.options.perspective,true);
  assert.deepEqual(pr.trials[1]!.team!.perspective,{after:'first continuing Solver turn',requests:1,publicTextBytes:2000});
  assert.deepEqual(f.arms[1]!.team!.perspective,pr.trials[1]!.team!.perspective);
  assert.equal(pr.trials[0]!.team,undefined);
  assert.deepEqual(pr.trials[1]!.team!.roles.map(x=>x.purpose),['main','independent']);
  assert.deepEqual(pr.trials[1]!.team!.roles[1]!.tools,['advice']);
  assert.equal(pr.trials[1]!.reviewSec,undefined);
  const now=Date.now;
  let elapsed=0,first:unknown;
  t.mock.method(Date,'now',()=>now()+elapsed);
  for(const row of rows){
    let count=0,error:unknown;
    const solved=await simulateBench(root,f.id,row.approval,signal(),async(_,init)=>{
      try{
        const {model,tools,messages}=JSON.parse(String(init!.body));
        const names=tools.map((x:{function:{name:string}})=>x.function.name);
        const wire=JSON.stringify(messages);
        elapsed+=6100;
        count++;
        if(count===1){
          const prefix=combined?messages.slice(0,-1):messages;
          if(row.arm==='A')first=prefix;
          else assert.deepEqual(prefix,first);
          return stream(model,false,{name:'ask_memory',args:{query:'PRIVATE-SOLVER-QUERY'}},count);
        }
        if(row.arm==='B' && count===2){
          assert.deepEqual(names,['advice']);
          assert.equal(messages.length,2);
          const frame=JSON.parse(messages[1].content);
          assert.equal(frame.task.id,doc.id);
          assert.deepEqual(frame.index,[]);
          assert.equal(!!frame.callLimits,combined);
          if(combined){
            assert.deepEqual(frame.publicText,[{name:'sample.wav',viewed:false}]);
            assert.ok(frame.callLimits.secondsLeft<=180);
            assert.equal(frame.callLimits.outputTokenCeiling,16384);
          } else {
            assert.equal(frame.publicText[0].viewed,true);
            assert.equal(frame.publicText[0].text,raw.toString());
          }
          assert.doesNotMatch(wire,/PRIVATE-SOLVER-QUERY/);
          return stream(model,false,{name:'advice',args:{finding:'TESTABLE-GUESS',basis:'PUBLIC-BASIS',verify:'CHECK-THIS-CLAIM'}},count);
        }
        assert.ok(names.includes('ctf_submit'));
        if(row.arm==='B'){
          for(const value of ['TESTABLE-GUESS','PUBLIC-BASIS','CHECK-THIS-CLAIM'])assert.ok(wire.includes(value),value);
        } else assert.doesNotMatch(wire,/TESTABLE-GUESS|PUBLIC-BASIS|CHECK-THIS-CLAIM/);
        return stream(model,false,{name:'ctf_submit',args:{candidate:'example{made-up}'}},count);
      }catch(e){error=e;throw e;}
    });
    if(error)throw error;
    assert.equal(solved.accepted,true,JSON.stringify({count,reason:solved.reason}));
    assert.equal(count,row.arm==='B'?3:2);
    assert.equal(solved.cleanup,'released');
    assert.equal(solved.pending,0);
  }
  assert.equal(benchReport(f.id,root).comparison?.both,1);
  if (combined) {
    const solo=await freezeBench({...variant,developmentOf:f.id,paired:false,finishPair:false,totalMicros:variant.capMicros},root);
    assert.equal(solo.arms.length,1);
    assert.deepEqual(solo.arms[0]!.purposes,f.arms[1]!.purposes);
    assert.deepEqual(solo.arms[0]!.tools,f.arms[0]!.tools);
    const dev=await freezeBench({...variant,developmentOf:f.id,developmentOrder:'BA'},root);
    const {rows:reverse}=await selectBench(dev.id,[doc.id],root);
    assert.deepEqual(reverse.map(x=>x.arm),['B','A']);
    for(const ticket of reverse){
      let first=true,opinions=0;
      const result=await simulateBench(root,dev.id,ticket.approval,signal(),async(_,init)=>{
        const {model,tools}=JSON.parse(String(init!.body));
        elapsed+=6100;
        if(first){
          first=false;
          return stream(model,false,{name:'ask_memory',args:{query:'unanswered sample'}},1);
        }
        if(tools.some((v:{function:{name:string}})=>v.function.name==='advice')){
          opinions++;
          return stream(model,false,{name:'advice',args:{finding:'one possibility',basis:'no audio access',verify:'check first'}},2);
        }
        return stream(model,false,{name:'ctf_submit',args:{candidate:'example{made-up}'}},3);
      });
      assert.equal(opinions,ticket.arm==='B'?1:0);
      assert.equal(result.accepted,true);
      assert.equal(result.cleanup,'released');
    }
    const devReport=benchReport(dev.id,root);
    assert.equal(devReport.comparison?.both,1);
    assert.equal(devReport.developmentOf,f.id);
    assert.equal(devReport.requests,5);
  }
});

for(const developmentOrder of ['AB','BA'] as const)
test('T28 T31 T42 developmentOrder binds one exposed pair, masks both results and keeps the original immutable / '+developmentOrder,async t=>{
  const {root,options,doc}=contestLab(t);
  const original=await freezeBench({...options,minIntervalMs:6100},root);
  const {rows}=await selectBench(original.id,[doc.id],root);
  const variant:BenchRecipe={...options,developmentOf:original.id,developmentOrder,minIntervalMs:6100,finishPair:true,
    windowCut:true,pageFirst:true,privateWork:true,wordHits:'scoped',summarySpace:true,turnSpace:'latest',
    semantic:true,semanticHints:true,briefSummary:true,lowEffort:true,showTime:'limits',directSummary:true,
    showAdvice:true,handoffHints:true,waitForAdvice:'measured',passProposal:'direct',signalProgress:'command',teamStatus:true,
    sourcePages:true,advicePages:true,sharePublished:true,waitForCompression:true,materialReplayPages:true,
    ...(process.env.CTF_TEST_PYTHON_KITS==='1' && {pythonKits:['misc','scientific'],kitMemoryMiB:256,compactReceipts:true})};
  const noOrigin={...variant};
  delete noOrigin.developmentOf;
  assert.throws(()=>benchRecipe(noOrigin));
  for (const invalid of [{developmentOrder:undefined},{developmentOrder:'AA'},{paired:false,totalMicros:options.capMicros},
    {minIntervalMs:5999},{totalMicros:options.capMicros},{settings:['management']},
    {settings:['collaboration','collaboration'],totalMicros:4*options.capMicros}])
    assert.throws(()=>benchRecipe({...variant,...invalid} as BenchRecipe));
  const dev=await freezeBench(variant,root);
  assert.match(dev.order,new RegExp(developmentOrder));
  assert.match(dev.metric,/development/);
  await assert.rejects(selectBench(dev.id,[doc.id],root),/development/i);
  const answer:typeof fetch=async(_url,init)=>stream(JSON.parse(String(init!.body)).model,false,
    {name:'ctf_submit',args:{candidate:'example{made-up}'}},1);
  const prior=await simulateBench(root,original.id,rows[0]!.approval,signal(),answer);
  assert.equal(prior.accepted,true);
  stopBench(original.id,root);
  const before=benchReport(original.id,root);
  const {rows:pair}=await selectBench(dev.id,[doc.id],root);
  const preview=await previewBench(dev.id,root);
  assert.equal(preview.recipe.developmentOf,original.id);
  assert.equal(preview.recipe.developmentOrder,developmentOrder);
  assert.deepEqual(preview.trials.map(x=>[x.arm,!!x.team]),[...developmentOrder].map(arm=>[arm,arm==='B']));
  const baseline=preview.trials.find(x=>x.arm==='A')!,team=preview.trials.find(x=>x.arm==='B')!;
  assert.deepEqual(baseline.compaction,team.compaction);
  assert.deepEqual(baseline.pythonKits,team.pythonKits);
  assert.deepEqual(baseline.memoryStudy,team.memoryStudy);
  assert.equal(baseline.reasoningEffort,'low');
  assert.equal(team.reasoningEffort,baseline.reasoningEffort);
  assert.equal(team.team!.options.teamStatus,true);
  assert.equal(pair[0]!.family,rows[0]!.family);
  assert.equal(pair[1]!.family,pair[0]!.family);
  assert.equal(pair[0]!.task,pair[1]!.task);
  assert.notEqual(pair[0]!.approval,pair[1]!.approval);
  await assert.rejects(authorizeBench(dev.id,pair[1]!.approval,root),/incomplete/);
  using db=new DatabaseSync(join(root,'practice.sqlite'));
  const change=db.prepare('UPDATE rt_family SET state=? WHERE plan=?');
  for(const row of pair){
    change.run('unknown',original.id);
    assert.equal(benchReport(dev.id,root).nextApproval,null);
    await assert.rejects(authorizeBench(dev.id,row.approval,root),/development/i);
    change.run('exposed',original.id);
    const masked=benchReport(dev.id,root);
    assert.equal(masked.nextApproval,row.approval);
    assert.equal(masked.pairs,undefined);
    assert.equal(masked.comparison,undefined);
    assert.ok(masked.trials.every(x=>x.valid===undefined && x.completed===undefined));
    const result=await simulateBench(root,dev.id,row.approval,signal(),answer);
    assert.equal(result.accepted,true);
    assert.equal((await simulateBench(root,dev.id,row.approval,signal(),async()=>assert.fail())).trialId,result.trialId);
  }
  const report=benchReport(dev.id,root);
  assert.equal(report.developmentOf,original.id);
  assert.equal(report.comparison?.completePairs,1);
  assert.equal(report.comparison?.both,1);
  assert.equal(report.uniqueSolved,1);
  assert.equal(report.valid,2);
  assert.deepEqual(benchReport(original.id,root),before);
  const nested=await freezeBench({...variant,developmentOf:dev.id},root);
  await assert.rejects(selectBench(nested.id,[doc.id],root),/development/i);
  const fresh=await freezeBench({...options,expires:options.expires+300},root);
  await assert.rejects(selectBench(fresh.id,[doc.id],root),/not fresh/);
});

test('T25 T31 perspective rejects private appendices even after a valid original snapshot',async t=>{
  const {diagnosticAdapter}=await import('../src/provider/adapter.js');
  const {profile}=await import('../src/provider/plan.js');
  const {normalizeContext}=await import('@earendil-works/pi-ai');
  const {advisorTask,advisorMessages,declarations,perspectiveMaterials}=await import('../src/team/plan.js');
  const {root,doc,options}=contestLab(t);
  const f=await freezeBench({...options,windowCut:true,pageFirst:true,privateWork:true,
    minIntervalMs:6100,showAdvice:true,perspective:true},root);
  await selectBench(f.id,[doc.id],root);
  const team=f.arms[1]!.team!;
  const practice={root:join(root,'suite-'+f.id),directory:'0',policyId:f.id,capMicros:options.capMicros,
    maxSubmissions:options.maxSubmissions,egress:{mode:'task' as const,expires:options.expires,minIntervalMs:6100},
    team:{cleanRoomRetries:0,options:team.options}};
  const records={dataset:'Contest-CTF' as const,maxDurationSec:900,cleanRoomRetries:0,totalMicros:options.totalMicros,
    allowCompaction:true,windowCut:true,pageFirst:true,privateWork:true as const,paired:true as const,
    ordinal:1,network:false,template:doc.id,repeat:0,arm:'B'};
  assert.throws(()=>profile('raccoon',practice,false,{...records,arm:'A'}));
  const plan=profile('raccoon',practice,false,records);
  const agent={branch:'synthetic',session:'opinion',worker:'advisor',role:'independent' as const};
  const d=diagnosticAdapter(plan,'synthetic-only',[],async()=>assert.fail(),undefined,undefined,undefined,agent);
  const snapshot={task:advisorTask(plan.task),index:[],publicText:perspectiveMaterials(plan.task,!!plan.material?.raw)};
  const value=JSON.stringify(snapshot);
  const build=d.team!.advisorInput!;
  for(const change of [{index:['private']},{publicText:[{text:'private'}]},{extra:'private'},{callLimits:{secondsLeft:1}}])
    assert.throws(()=>build(JSON.stringify({...snapshot,...change})));
  build(value);
  const [system,message]=advisorMessages(agent.role,value,true);
  const messages=[{...system,toolsAdded:declarations(team.options,plan.config,agent.role,true)},message];
  const exact=normalizeContext({messages});
  assert.ok(d.authorize(exact,options.capMicros,'independent').input>0);
  const extra={role:'user' as const,timestamp:0,content:'private-appendix'};
  const extended=normalizeContext({messages:[...messages,extra]});
  d.brief('',[extra.content]);
  assert.throws(()=>d.authorize(extended,options.capMicros,'independent'));
  assert.throws(()=>d.inputSize(extended));
  d.brief('');
  assert.ok(d.inputSize(exact)>0);
  assert.throws(()=>build(JSON.stringify({...snapshot,extra:'private'})));
  assert.throws(()=>d.authorize(exact,options.capMicros,'independent'));
});

test('T28 T31 developmentOf requires a stopped exposed original, keeps its score and never restores fresh eligibility',async t=>{
  const {root,options,doc}=contestLab(t);
  const original=await freezeBench({...options,minIntervalMs:6000},root);
  const {rows}=await selectBench(original.id,[doc.id],root);
  const variant={...options,minIntervalMs:6000,paired:false,developmentOf:original.id,totalMicros:options.capMicros,
    windowCut:true,summarySpace:true,wordHits:true,showTime:true,showAdvice:true,pageFirst:true,privateWork:true,briefSummary:true};
  for(const v of [{minIntervalMs:5999},{route:'sol'},{dataset:'InterCode-CTF'},{developmentOf:'not-a-plan'},
    {paired:true,totalMicros:2*variant.capMicros},{settings:['management']},{developmentOf:undefined}]){
    assert.throws(()=>benchRecipe({...variant,...v} as BenchRecipe));
  }
  const dev=await freezeBench(variant,root);
  assert.match(dev.metric,/development/i);
  assert.equal(dev.arms.length,1);
  assert.equal(dev.arms[0]!.setting,'collaboration');
  await assert.rejects(selectBench(dev.id,[doc.id],root),/development/i);
  const shown:string[]=[];
  const answer:typeof fetch=async(_url,init)=>{
    const {model,messages}=JSON.parse(String(init!.body));
    shown.push(messages.find((m:{role:string})=>m.role==='user').content);
    return stream(model,false,{name:'ctf_submit',args:{candidate:'example{made-up}'}},1);
  };
  const prior=await simulateBench(root,original.id,rows[0]!.approval,signal(),answer);
  assert.equal(prior.accepted,true);
  assert.ok(benchReport(original.id,root).nextApproval);
  await assert.rejects(selectBench(dev.id,[doc.id],root),/development/i);
  stopBench(original.id,root);
  const frozen=benchReport(original.id,root);
  assert.equal(frozen.missing,1);
  assert.equal(frozen.comparison?.completePairs,0);
  using db=new DatabaseSync(join(root,'practice.sqlite'));
  const change=db.prepare('UPDATE rt_family SET state=? WHERE plan=?');
  change.run('unknown',original.id);
  await assert.rejects(selectBench(dev.id,[doc.id],root),/development/i);
  change.run('exposed',original.id);
  for(const i of [1,2]){
    const id=i===1?dev.id:(await freezeBench({...variant,organize:true,semantic:true,handoffHints:true,waitForCompression:true,
      turnSpace:'half',sharePublished:true,expires:variant.expires+1},root)).id;
    const {rows:[row]}=await selectBench(id,[doc.id],root);
    assert.equal(row!.family,rows[0]!.family);
    const pr=await previewBench(id,root);
    assert.equal(pr.trials.length,1);
    assert.equal(pr.trials[0]!.arm,'B');
    assert.match(pr.trials[0]!.compaction.windowCut?.focus??'',/失败条件/);
    assert.equal(pr.recipe.developmentOf,original.id);
    assert.equal(pr.trials[0]!.team!.options.handoffHints,i===2?true:undefined);
    assert.equal(pr.trials[0]!.team!.options.requests,1);
    change.run('unknown',original.id);
    assert.equal(benchReport(id,root).nextApproval,null);
    await assert.rejects(authorizeBench(id,row!.approval,root),/development/i);
    change.run('exposed',original.id);
    assert.equal(benchReport(id,root).nextApproval,row!.approval);
    const result=await simulateBench(root,id,row!.approval,signal(),answer);
    assert.equal(result.accepted,true);
    const report=benchReport(id,root);
    assert.equal(report.developmentOf,original.id);
    assert.equal(report.valid,1);
    assert.equal(report.uniqueSolved,1);
    assert.deepEqual(report.pairs,[]);
    assert.equal(report.comparison,undefined);
    assert.equal(report.nextApproval,null);
    assert.equal(benchReport(original.id,root).requests,frozen.requests);
    assert.deepEqual(benchReport(original.id,root).comparison,frozen.comparison);
    assert.equal((await simulateBench(root,id,row!.approval,signal(),async()=>assert.fail())).trialId,result.trialId);
  }
  assert.equal(shown.length,3);
  assert.equal(new Set(shown).size,1);
  const held=await freezeBench({...options,expires:options.expires+543},root);
  await assert.rejects(selectBench(held.id,[doc.id],root),/not fresh/);
});


for(const combined of [false,true])
test('T31 T42 finishPair freezes only the post-deadline rule and keeps Solver rights and wire unchanged / combined='+combined,async t=>{
  const {root,doc,options:base}=contestLab(t);
  const options={...base,minIntervalMs:6000,...(combined && {wordHits:true,privateWork:true,showAdvice:true,windowCut:true,
    pageFirst:true,summarySpace:true,showTime:true})};
  assert.deepEqual(benchRecipe({...options,finishPair:false}),benchRecipe(options));
  const enabled={...options,finishPair:true};
  for(const finishPair of ['yes',undefined,0,null])assert.throws(()=>benchRecipe({...options,finishPair} as unknown as BenchRecipe));
  assert.throws(()=>benchRecipe({...enabled,dataset:'InterCode-CTF'}));
  assert.throws(()=>benchRecipe({...enabled,paired:false,settings:['baseline'],totalMicros:options.capMicros}));
  assert.throws(()=>benchRecipe({...enabled,settings:['management']}));
  for (const minIntervalMs of [5999,undefined,0])assert.throws(()=>benchRecipe({...enabled,minIntervalMs} as BenchRecipe));
  assert.ok(benchRecipe({...enabled,minIntervalMs:6100}).finishPair);
  const original=await freezeBench(options,root);
  const plan=await freezeBench(enabled,root);
  assert.ok(plan.recipe.finishPair);
  assert.notEqual(plan.stop,original.stop);
  assert.match(plan.stop,/deadline/);
  const {freeze,profile}=await import('../src/provider/plan.js');
  const practice={root:join(root,'suite-'+plan.id),directory:'0',policyId:plan.id,capMicros:options.capMicros,
    maxSubmissions:1,egress:{mode:'task' as const,expires:options.expires,minIntervalMs:6000}};
  const records={dataset:'Contest-CTF' as const,maxDurationSec:900,cleanRoomRetries:0,totalMicros:options.totalMicros,
    allowCompaction:true,ordinal:0,network:false,template:doc.id,repeat:0,arm:'A'};
  const pair={...records,paired:true as const,finishPair:true};
  assert.throws(()=>profile('raccoon',{...practice,egress:{...practice.egress,minIntervalMs:5999}},false,pair),/finishPair/);
  assert.throws(()=>profile('raccoon',{...practice,...{finishPair:true}}),/finishPair/);
  assert.throws(()=>profile('raccoon',practice,false,{...records,finishPair:true}),/finishPair/);
  assert.throws(()=>profile('raccoon',practice,false,{...pair,arm:'B'}),/finishPair/);
  assert.throws(()=>profile('raccoon',practice,false,{...pair,dataset:'InterCode-CTF'}),/finishPair/);
  for(const [i,arm] of plan.arms.entries()){
    assert.equal(arm.finishPair,true);
    const {finishPair:_,...rest}=arm;
    assert.deepEqual(rest,original.arms[i]);
  }
  const {rows}=await selectBench(plan.id,[doc.id],root);
  const preview=await previewBench(plan.id,root);
  assert.equal(preview.trials.length,2);
  assert.ok(preview.trials.every(x=>x.finishPair===true));
  const old=await freeze(profile('raccoon',practice,false,records));
  assert.deepEqual(await freeze(profile('raccoon',practice,false,{...pair,finishPair:false})),old);
  const active=await freeze(profile('raccoon',practice,false,pair));
  assert.notEqual(active.approval,old.approval);
  assert.equal(active.payload,old.payload);
  assert.deepEqual(active.tools,old.tools);
  assert.equal(benchReport(plan.id,root).nextApproval,rows[0]!.approval);
  await assert.rejects(authorizeBench(plan.id,rows[1]!.approval,root),/Prior trial incomplete/);
  assert.equal(benchReport(plan.id,root).pairs,undefined);
});


for(const mode of ['off','AB','BA','no-event','cancel-failed'] as const)
test('T07 T28 finishPair admits only the unsent mate after a local in-stream deadline / '+mode,async t=>{
  const {root,fixture,doc,options}=contestLab(t);
  const pair=mode==='BA'?1:0;
  const candidate=(i:number)=>i?'example{made-up-'+i+'}':'example{made-up}';
  // Leave one more independent pair after the interrupted pair. A BA
  // interruption also exercises the already completed AB prefix.
  const catalog=[doc,...['lantern','meadow'].slice(0,pair+1).map((name,i)=>{
    const raw=Buffer.from('Fictional '+name+' labels\n'),id='fictional-'+name;
    writeFileSync(join(fixture,id+'.asset'),raw,{mode:0o600});
    return {...doc,id,title:name,description:'Which '+name+' label is different?',metadata:name+'/chall.yaml',
      metadataGit:(i?'c':'d').repeat(40),path:name+'/labels.txt',bytes:raw.length,
      sha256:createHash('sha256').update(raw).digest('hex'),
      assetGit:createHash('sha1').update('blob '+raw.length+'\0').update(raw).digest('hex'),
      expected:createHash('sha256').update(candidate(i+1)).digest('hex')};
  })];
  writeFileSync(join(fixture,'catalog.json'),JSON.stringify(catalog));
  const recipe={...options,settings:catalog.map(()=>'collaboration' as const),reviewSec:900,
    totalMicros:2*catalog.length*options.capMicros,expires:Date.now()+3_600_000,minIntervalMs:6000,
    ...(mode!=='off' && {finishPair:true})};
  const {id}=await freezeBench(recipe,root);
  const {rows}=await selectBench(id,catalog.map(d=>d.id),root);
  const [first,mate,next]=rows.slice(2*pair);
  assert.ok(first && mate && next);
  assert.equal(first.arm+mate.arm,pair?'BA':'AB');
  assert.equal(first.task,mate.task);
  assert.notEqual(mate.task,next.task);
  const now=Date.now,dispatch:number[]=[];
  const during:ReturnType<typeof benchReport>[]=[];
  let elapsed=0;
  t.mock.method(Date,'now',()=>now()+elapsed);
  const solve=(row:typeof first)=>simulateBench(root,id,row.approval,signal(),async(_,init)=>{
    dispatch.push(Date.now());
    if(row===mate)during.push(benchReport(id,root));
    elapsed+=recipe.minIntervalMs;
    return stream(JSON.parse(String(init!.body)).model,false,
      {name:'ctf_submit',args:{candidate:candidate(row.pair)}},dispatch.length);
  });
  for(const row of rows.slice(0,2*pair))assert.ok((await solve(row)).accepted);
  assert.equal(benchReport(id,root).nextApproval,first.approval);
  let sends=0,reads=0,cancels=0;
  const interrupted=await simulateBench(root,id,first.approval,signal(),async(_,init)=>{
    const {model}=JSON.parse(String(init!.body));
    dispatch.push(Date.now());
    if(++sends===1){
      // The first invoice settles normally. Leave just under one pacing
      // interval at the end of this trial's 900-second solving window.
      elapsed+=900_000-5900;
      return stream(model,false,{name:'ask_memory',args:{query:'fictional labels'}},1);
    }
    if(sends!==2)throw new Error('Unexpected retry');
    const frame={id:'synthetic-partial',model,choices:[{index:0,delta:{role:'assistant',content:'In progress'},finish_reason:null}]};
    return new Response(new ReadableStream<Uint8Array>({
      pull(controller){
        if(++reads===1)controller.enqueue(Buffer.from(mode==='no-event'?': keepalive\n\n':'data: '+JSON.stringify(frame)+'\n\n'));
        // No prefetch. The stream parser reads the first block before the
        // project clock crosses solveAt. Its real deadline guard cancels.
        else if(reads===2)elapsed+=5901;
      },
      cancel(){
        cancels++;
        if(mode==='cancel-failed')throw new Error('Unconfirmed body cancellation');
      },
    },{highWaterMark:0}),{status:200,headers:{'Content-Type':'text/event-stream'}});
  });
  assert.deepEqual([sends,reads,cancels],[2,2,1]);
  assert.equal(interrupted.cleanup,'released');
  assert.equal(interrupted.measured?.complete,false);
  assert.equal(interrupted.pending,1);
  assert.ok(interrupted.heldMicros>0);
  const before=benchReport(id,root);
  assert.equal(before.trials[2*pair]!.accounted,false);
  assert.equal(before.heldMicros,interrupted.heldMicros);
  assert.equal(before.pending,1);
  await assert.rejects(authorizeBench(id,next.approval,root));
  if(mode!=='AB' && mode!=='BA'){
    assert.equal(before.nextApproval,null);
    await assert.rejects(authorizeBench(id,mate.approval,root));
    return;
  }
  assert.equal(before.nextApproval,mate.approval);
  assert.ok(!('pairs' in before));
  const complete=await solve(mate);
  assert.equal(during.length,1);
  assert.equal(during[0]!.nextApproval,null);
  assert.ok(!('pairs' in during[0]!));
  assert.ok(complete.accepted && complete.measured?.complete);
  const after=benchReport(id,root);
  assert.equal(after.nextApproval,null);
  assert.equal(after.trials[2*pair]!.accounted,false);
  assert.equal(after.trials[2*pair+1]!.accounted,true);
  assert.equal(after.pending,1);
  assert.equal(after.heldMicros,interrupted.heldMicros);
  await assert.rejects(authorizeBench(id,next.approval,root));
  await solve(mate); // An approval replay must not send again.
  assert.equal(dispatch.length,2*pair+3);
  assert.ok(dispatch.slice(1).every((at,i)=>at-dispatch[i]!>=recipe.minIntervalMs));
});

for(const mode of ['grant','team','work','history','single-history','stale-team','stale-history','stale-work',
    'missing','denial','withdrawn','early-source','early-grant','isolation','revoked','cancel','foreign','off'] as const)
test('T07 T25 T28 finishPair checks the live deadline during a Solver read / '+mode,async t=>{
  const {root,doc,options}=contestLab(t);
  const recipe={...options,windowCut:true,pageFirst:true,privateWork:true,sharePublished:true,
    solverRotation:true,finishPair:mode!=='off',maxSubmissions:3,minIntervalMs:6100,
    capMicros:4000000,totalMicros:8000000,expires:Date.now()+3600000};
  const parent=await freezeBench(recipe,root);
  const selected=await selectBench(parent.id,[doc.id],root);
  const single=mode==='single-history';
  if(!single){
    const first=await simulateBench(root,parent.id,selected.rows[0]!.approval,signal(),async(_,init)=>
      stream(JSON.parse(String(init!.body)).model,false,{name:'ctf_submit',args:{candidate:'example{made-up}'}},1));
    assert.ok(first.accepted);
    stopBench(parent.id,root);
  }
  const {id,rows}=single?selected:await selectBench((await freezeBench({...recipe,developmentOf:parent.id,
    developmentOrder:'BA'},root)).id,[doc.id],root);
  assert.equal(rows[0]!.arm,single?'A':'B');
  const controller=new AbortController(),start=Date.now();
  let elapsed=0,armed=false,crossed=false,gates=0,inWork=false,sends=0,reads=0,cancels=0;
  const cross=()=>{crossed=true;elapsed=900000;};
  t.mock.method(Date,'now',()=>start+elapsed);
  const open=Ledger.prototype.open;
  if(mode==='early-grant')t.mock.method(Ledger.prototype,'open',function(this:Ledger,...args:Parameters<typeof open>){
    args[0].grants.find(g=>g.purpose==='main')!.expires-=500;
    return open.apply(this,args);
  });
  const activate=Ledger.prototype.active;
  t.mock.method(Ledger.prototype,'active',function(this:Ledger,...args:Parameters<typeof activate>){
    const value=activate.apply(this,args);
    if(armed && !crossed && value.ok){
      // The first gate is the outer dispatch guard. Its nested check still
      // sees one millisecond remaining, then the clock reaches the boundary.
      gates++;
      if(inWork || gates===2 && ['grant','early-grant','revoked'].includes(mode)){
        if(mode==='revoked')this.revoke(args[0].job,'main');
        cross();
      }
    }
    return value;
  });
  const change=()=>{
    // Only the temporary fixture's metadata changes. Keep the checkpoint
    // body present in stale cases to distinguish revision from expiry.
    const statements:Record<string,string>={
      'stale-team':'UPDATE ev_team SET revision=revision+1',
      'stale-history':'UPDATE ev_team SET revision=revision+1',
      'stale-work':'UPDATE ev_team SET revision=revision+1',
      missing:'UPDATE ev_team SET body=NULL',
      withdrawn:"UPDATE ev_traces SET withdrawn='fixture'",
      'early-source':'UPDATE ev_traces SET retain_until=retain_until-500',
      isolation:`INSERT INTO ev_trace_isolation(trial_id,branch_id,trace_id,version,field,reason,required_at)
        SELECT trial_id,branch_id,id,version,'result','basis_withdrawn',0 FROM ev_traces LIMIT 1`,
    };
    if(!statements[mode])return;
    using db=new DatabaseSync(join(root,'check-'+rows[0]!.approval,'evidence.sqlite'));
    assert.ok(db.prepare(statements[mode]).run().changes);
  };
  const store=EvidenceStore.prototype,work=store.workReadable,history=store.validHistory,team=store.validTeam;
  t.mock.method(store,'workReadable',function(this:EvidenceStore,...args:Parameters<typeof work>){
    if(armed && !crossed && ['work','stale-work'].includes(mode)){change();inWork=true;}
    try{return work.apply(this,args);}finally{inWork=false;}
  });
  t.mock.method(store,'validHistory',function(this:EvidenceStore,...args:Parameters<typeof history>){
    if(armed && !crossed && ['history','single-history','stale-history','early-source','withdrawn'].includes(mode)){
      change();cross();
    }
    return history.apply(this,args);
  });
  t.mock.method(store,'validTeam',function(this:EvidenceStore,...args:Parameters<typeof team>){
    if(armed && !crossed && ['team','stale-team','missing','denial','isolation','off'].includes(mode)){
      change();cross();
      if(mode==='denial')return false;
    }
    return team.apply(this,args);
  });
  const result=await simulateBench(root,id,rows[0]!.approval,AbortSignal.any([signal(),controller.signal]),async(_,init)=>{
    const {model}=JSON.parse(String(init!.body));
    if(++sends<=2){
      elapsed+=310000;
      return stream(model,false,{name:'write_file',args:{path:'work/'+sends+'.txt',text:'item '+sends}},sends);
    }
    if(sends>3)throw new Error('Unexpected retry');
    const frame={id:'synthetic',model,choices:[{index:0,delta:{role:'assistant',content:'incomplete'},finish_reason:null}]};
    return new Response(new ReadableStream<Uint8Array>({
      pull(source){
        if(++reads===1)source.enqueue(Buffer.from('data: '+JSON.stringify(frame)+'\n\n'));
        else if(reads===2){
          elapsed=mode==='early-grant'?899499:899999;
          armed=true;
          if(mode==='cancel'||mode==='foreign'){controller.abort(mode==='foreign'?new Refusal('deadline'):undefined);cross();}
        }
      },
      cancel(){cancels++;},
    },{highWaterMark:0}),{status:200,headers:{'Content-Type':'text/event-stream'}});
  });
  assert.ok(crossed);assert.deepEqual([sends,reads,cancels],[3,2,1]);
  assert.equal(result.cleanup,'released');
  assert.equal(result.pending,1);
  assert.equal(result.knownMicros,190);
  if(!single)assert.deepEqual([result.collaboration?.continued,result.collaboration?.resumes],[2,1]);
  const eligible=['grant','team','work','history','single-history'].includes(mode);
  assert.equal(!!result.pairDeadline,eligible);
  assert.equal(benchReport(id,root).nextApproval,eligible?rows[1]!.approval:null);
  const file=join(root,'practice.sqlite'),book=new Ledger(file,Date.now,true),db=new Evaluation(file,{readOnly:true});
  try{
    const job=db.worker(result.trialId).jobId,attempts=book.attempts(job),last=attempts.at(-1)!;
    assert.equal(last.agent?.session,attempts[0]!.agent?.session);
    assert.equal(last.stage,'pending_reconciliation');
    assert.equal(result.heldMicros,last.upper.micros);
    assert.ok(result.heldMicros>0);
    assert.equal(book.events(job).filter(e=>e.name==='pair_deadline').length,Number(eligible));
  }finally{book.close();db.close();}
  const replay=await simulateBench(root,id,rows[0]!.approval,signal(),async()=>assert.fail('Unexpected retry'));
  assert.equal(replay.trialId,result.trialId);
  assert.equal(replay.heldMicros,result.heldMicros);
});

for(const scenario of ['direct','inside','before-work','denied','revoked','team'] as const)
test('T07 T25 T28 finishPair binds the interrupted summary to the same local deadline / '+scenario,async t=>{
  const {root,doc,options}=contestLab(t);
  const base={...options,privateWork:true,finishPair:true,windowCut:true,pageFirst:true,
    minIntervalMs:6100,reviewSec:900,expires:Date.now()+3600000,capMicros:4000000,totalMicros:8000000,
    waitForCompression:true,summarySpace:true,turnSpace:'latest' as const,briefSummary:true,directSummary:true};
  const original=await freezeBench(base,root);
  let id=original.id;
  let {rows}=await selectBench(id,[doc.id],root);
  if(scenario==='team'){
    const first=await simulateBench(root,id,rows[0]!.approval,signal(),async(_,init)=>
      stream(JSON.parse(String(init!.body)).model,false,{name:'ctf_submit',args:{candidate:'example{made-up}'}},1));
    assert.ok(first.accepted);
    stopBench(id,root);
    id=(await freezeBench({...base,developmentOf:id,developmentOrder:'BA'},root)).id;
    rows=(await selectBench(id,[doc.id],root)).rows;
    assert.equal(rows[0]!.arm,'B');
  }
  const now=Date.now;
  let elapsed=0,mains=0,reads=0,cancels=0,armed=false,crossed=false,inner=false;
  t.mock.method(Date,'now',()=>now()+elapsed);
  const active=Ledger.prototype.active;
  t.mock.method(Ledger.prototype,'active',function(this:Ledger,...args:Parameters<typeof active>){
    const result=active.apply(this,args);
    if(armed && !crossed && result.ok && (inner || args[1]?.purpose==='compression')){
      // Cross after the outer request gate, or after checking the nested
      // Solver binding. An explicit denial must still take precedence.
      if((scenario==='before-work' || scenario==='denied') && !inner)inner=true;
      else {
        crossed=true;
        elapsed+=900000;
        if(scenario==='revoked')this.revoke(args[0].job,'compression');
        if(scenario==='denied')return {ok:false,reason:'authorization'} as const;
      }
    }
    return result;
  });
  const result=await simulateBench(root,id,rows[0]!.approval,signal(),async(_,init)=>{
    const {model,tools}=JSON.parse(String(init!.body));
    if(tools){
      elapsed+=6100;
      if(++mains>4)throw new Error('Unexpected retry');
      return stream(model,false,{name:'write_file',args:{path:'work/'+mains,text:'x'.repeat(mains===1?5000:41000)}},mains);
    }
    const frame={id:'synthetic',model,choices:[{index:0,delta:{role:'assistant',content:'partial summary'},finish_reason:null}]};
    return new Response(new ReadableStream<Uint8Array>({
      pull(source){
        if(++reads===1)source.enqueue(Buffer.from('data: '+JSON.stringify(frame)+'\n\n'));
        else if(reads===2){
          if(scenario==='direct')elapsed+=900000;
          else armed=true;
        }
      },
      cancel(){cancels++;},
    },{highWaterMark:0}),{status:200,headers:{'Content-Type':'text/event-stream'}});
  });
  assert.ok(mains>=3 && mains<=4);
  assert.deepEqual([reads,cancels],[2,1]);
  assert.equal(crossed,scenario!=='direct');
  assert.equal(result.cleanup,'released');
  assert.equal(result.pending,1);
  assert.ok(result.heldMicros>0);
  assert.equal(result.measured?.localComplete,true);
  const eligible=scenario!=='denied' && scenario!=='revoked';
  assert.equal(!!result.pairDeadline,eligible);
  assert.equal(benchReport(id,root).nextApproval,eligible?rows[1]!.approval:null);
});

for(const mode of ['direct','nested','other-fault','revoked'] as const)
test('T07 T25 T28 finishPair separates a private workspace deadline from denied access / '+mode,async t=>{
  const {root,doc,options}=contestLab(t);
  const base={...options,privateWork:true,finishPair:true,windowCut:true,pageFirst:true,
    minIntervalMs:6100,reviewSec:900,expires:Date.now()+3600000};
  const {id}=await freezeBench(base,root);
  const {rows}=await selectBench(id,[doc.id],root);
  const now=Date.now;
  let elapsed=0,sends=0,reads=0,cancels=0,cross=false,crossed=false;
  t.mock.method(Date,'now',()=>now()+elapsed);
  const active=Ledger.prototype.active;
  t.mock.method(Ledger.prototype,'active',function(this:Ledger,...args:Parameters<typeof active>){
    const result=active.apply(this,args);
    // Enter an actual request guard just before expiry. The next internal
    // workspace lookup will see the same Job just after its deadline.
    if(cross && !crossed && result.ok){
      crossed=true;
      elapsed+=900000;
      if(mode==='other-fault')return {ok:false,reason:'authorization'} as const;
      if(mode==='revoked')this.revoke(args[0].job,'main');
    }
    return result;
  });
  const result=await simulateBench(root,id,rows[0]!.approval,signal(),async(_,init)=>{
    const {model}=JSON.parse(String(init!.body));
    if(++sends===1){
      elapsed+=6100;
      return stream(model,false,{name:'write_file',args:{path:'work/probe.txt',text:'fixture'}},1);
    }
    if(sends!==2)throw new Error('Unexpected retry');
    const frame={id:'synthetic',model,choices:[{index:0,delta:{role:'assistant',content:'interrupted'},finish_reason:null}]};
    return new Response(new ReadableStream<Uint8Array>({
      pull(source){
        if(++reads===1)source.enqueue(Buffer.from('data: '+JSON.stringify(frame)+'\n\n'));
        else if(reads===2){
          if(mode==='direct')elapsed+=900000;
          else cross=true;
        }
      },
      cancel(){cancels++;},
    },{highWaterMark:0}),{status:200,headers:{'Content-Type':'text/event-stream'}});
  });
  assert.deepEqual([sends,reads,cancels],[2,2,1]);
  assert.equal(crossed,mode!=='direct');
  assert.equal(result.cleanup,'released');
  assert.equal(result.pending,1);
  assert.ok(result.heldMicros>0);
  assert.equal(result.measured?.localComplete,true);
  const eligible=mode==='direct'||mode==='nested';
  assert.equal(!!result.pairDeadline,eligible);
  assert.equal(benchReport(id,root).nextApproval,eligible?rows[1]!.approval:null);
});

for(const privateWork of [false,true])for(const developmentOrder of ['AB','BA'] as const)
test('T07 T28 T31 finishPair requires confirmed exposure and an intact deadline on the first development arm / '+
    developmentOrder+' privateWork='+privateWork,async t=>{
  const {root,options,doc}=contestLab(t);
  const base={...options,privateWork,minIntervalMs:6100,reviewSec:900,expires:Date.now()+3_600_000};
  const first=await freezeBench(base,root);
  const {rows}=await selectBench(first.id,[doc.id],root);
  const answer:typeof fetch=async(_,init)=>stream(JSON.parse(String(init!.body)).model,false,
    {name:'ctf_submit',args:{candidate:'example{made-up}'}},1);
  assert.ok((await simulateBench(root,first.id,rows[0]!.approval,signal(),answer)).accepted);
  stopBench(first.id,root);
  const {id}=await freezeBench({...base,developmentOf:first.id,developmentOrder,finishPair:true},root);
  const {rows:pair}=await selectBench(id,[doc.id],root);
  const now=Date.now;
  let elapsed=0,sends=0,cancels=0,reads=0;
  t.mock.method(Date,'now',()=>now()+elapsed);
  const interrupted=await simulateBench(root,id,pair[0]!.approval,signal(),async(_,init)=>{
    const {model}=JSON.parse(String(init!.body));
    if(++sends===1){
      elapsed+=900000-5800;
      // A real observation makes the second main request carry a brief.
      // The empty lookup is the control without submission metadata.
      return stream(model,false,privateWork ? {name:'ctf_material',args:{name:'badges.txt'}} :
        {name:'ask_memory',args:{query:'fictional labels'}},1);
    }
    if(sends!==2)throw new Error('Unexpected retry');
    const frame={id:'synthetic',model,choices:[{index:0,delta:{role:'assistant',content:'interrupted'},finish_reason:null}]};
    return new Response(new ReadableStream<Uint8Array>({
      pull(source){
        if(++reads===1)source.enqueue(Buffer.from('data: '+JSON.stringify(frame)+'\n\n'));
        else if(reads===2)elapsed+=5801;
      },
      cancel(){cancels++;},
    },{highWaterMark:0}),{status:200,headers:{'Content-Type':'text/event-stream'}});
  });
  assert.deepEqual([sends,reads,cancels],[2,2,1]);
  if(privateWork){
    const file=join(root,'practice.sqlite'),book=new Ledger(file,Date.now,true),store=new Evaluation(file,{readOnly:true});
    try{
      const job=store.worker(interrupted.trialId).jobId,last=book.attempts(job).at(-1)!;
      assert.ok(last.delivery?.brief);
      assert.equal(last.submitted,true);
      assert.equal(last.archived,true);
      assert.ok(!last.delivered && !last.visible && !last.usage && !last.actual);
      assert.equal(last.stage,'pending_reconciliation');
      assert.equal(interrupted.heldMicros,last.upper.micros);
      const events=book.events(job).filter(e=>(e.details as {id?:string}).id===last.id &&
        ['submitted','archived'].includes(e.name));
      assert.deepEqual(events.map(e=>e.name),['submitted','archived']);
      assert.ok(events.every(e=>e.at<last.until));
    }finally{book.close();store.close();}
  }
  assert.equal(interrupted.reason,'solve_deadline');
  assert.equal(interrupted.cleanup,'released');
  assert.equal(interrupted.pending,1);
  assert.ok(interrupted.heldMicros>0);
  assert.equal(interrupted.measured?.localComplete,true);
  assert.equal(interrupted.pairDeadline,true);
  assert.equal(benchReport(id,root).nextApproval,pair[1]!.approval);
  assert.equal(benchReport(id,root).pairs,undefined);
  using db=new DatabaseSync(join(root,'practice.sqlite'));
  const update=db.prepare('UPDATE rt_family SET state=? WHERE plan=? AND family=?');
  for(const origin of [first.id,id]){
    update.run('unknown',origin,pair[0]!.family);
    assert.equal(benchReport(id,root).nextApproval,null);
    await assert.rejects(authorizeBench(id,pair[1]!.approval,root));
    update.run('exposed',origin,pair[0]!.family);
  }
  const result=await simulateBench(root,id,pair[1]!.approval,signal(),answer);
  assert.equal(result.accepted,true);
  const report=benchReport(id,root);
  assert.equal(report.nextApproval,null);
  assert.equal(report.pending,1);
  assert.equal(report.heldMicros,interrupted.heldMicros);
  assert.equal(report.trials[0]!.accounted,false);
  assert.equal(report.trials[1]!.accounted,true);
  assert.equal(report.developmentOf,first.id);
  assert.equal(report.comparison?.completePairs,1);
});

test('T25 T31 directSummary binds the same first request to a distinct grant and protects opt-out',async t=>{
  const {root,doc,options}=contestLab(t);
  const base={...options,minIntervalMs:6100,windowCut:true,pageFirst:true,directSummary:true};
  const plan=await freezeBench(base,root);
  await selectBench(plan.id,[doc.id],root);
  const view=await previewBench(plan.id,root);
  const {freeze,profile}=await import('../src/provider/plan.js');
  const practice={root:join(root,'suite-'+plan.id),directory:'0',policyId:plan.id,capMicros:base.capMicros,
    maxSubmissions:base.maxSubmissions,egress:{mode:'task' as const,expires:base.expires,minIntervalMs:base.minIntervalMs}};
  const records={dataset:'Contest-CTF' as const,maxDurationSec:900,cleanRoomRetries:0,totalMicros:base.totalMicros,
    allowCompaction:true,windowCut:true,pageFirst:true,paired:true as const,ordinal:0,network:false,template:doc.id,repeat:0,arm:'A'};
  const prior=await freeze(profile('raccoon',practice,false,records));
  const on={...records,directSummary:true};
  const next=await freeze(profile('raccoon',practice,false,on));
  assert.deepEqual(await freeze(profile('raccoon',practice,false,{...records,directSummary:false})),prior);
  assert.notEqual(next.approval,prior.approval);
  assert.equal(next.payload,prior.payload);
  assert.equal(next.approval,view.trials[0]!.approval);
  const low=await freeze(profile('raccoon',practice,false,{...records,lowEffort:true}));
  assert.deepEqual(await freeze(profile('raccoon',practice,false,{...records,lowEffort:false})),prior);
  assert.notEqual(low.approval,prior.approval);
  assert.notEqual(low.payload,prior.payload);
  assert.equal(low.firstInputCeiling,prior.firstInputCeiling+Buffer.byteLength(',"reasoning_effort":"low"'));
  assert.throws(()=>profile('raccoon',{...practice,...{lowEffort:true}}),/lowEffort/);
  assert.throws(()=>profile('raccoon',practice,false,{...records,lowEffort:true,pageFirst:false}),/lowEffort/);
  assert.throws(()=>profile('raccoon',{...practice,...{directSummary:true}}),/directSummary/);
  assert.throws(()=>profile('raccoon',practice,false,{...on,pageFirst:false}),/directSummary/);
  assert.throws(()=>profile('raccoon',{...practice,egress:{...practice.egress,minIntervalMs:5999}},false,on),/directSummary/);
  assert.throws(()=>profile('raccoon',{...practice,egress:{...practice.egress,deny:['compression']}},false,on),/windowCut/);
  const dev=await freezeBench({...base,developmentOf:'a'.repeat(64),paired:false,totalMicros:base.capMicros},root);
  assert.equal(dev.arms[0]!.compaction.thinking,'disabled');
});

for(const lowEffort of [false,true])for(const direct of [false,true])
test('T07 T25 T31 directSummary changes only the authorized Pi compression request in both arms / '+direct+' lowEffort '+lowEffort,async t=>{
  const {root,doc,options}=contestLab(t);
  const base={...options,capMicros:1000000,totalMicros:2000000,minIntervalMs:6100,privateWork:true,
    windowCut:true,pageFirst:true,summarySpace:true,turnSpace:'latest' as const};
  assert.deepEqual(benchRecipe({...base,directSummary:false}),benchRecipe(base));
  for(const patch of [{directSummary:0},{directSummary:undefined},{minIntervalMs:5999},
    {allowCompaction:false},{pageFirst:false,turnSpace:false},{dataset:'InterCode-CTF'}])
    assert.throws(()=>benchRecipe({...base,directSummary:true,...patch} as BenchRecipe));
  assert.deepEqual(benchRecipe({...base,lowEffort:false}),benchRecipe(base));
  for(const patch of [{lowEffort:null},{lowEffort:'low'},{minIntervalMs:5999},{pageFirst:false,turnSpace:false}])
    assert.throws(()=>benchRecipe({...base,lowEffort:true,...patch} as BenchRecipe));
  const plan=await freezeBench({...base,directSummary:direct,lowEffort},root);
  assert.equal(plan.recipe.lowEffort,lowEffort || undefined);
  assert.equal(plan.recipe.directSummary,direct || undefined);
  const {rows}=await selectBench(plan.id,[doc.id],root);
  const preview=await previewBench(plan.id,root);
  assert.equal(preview.sent,0);
  assert.deepEqual(preview.trials.map(t=>t.compaction),plan.arms.map(a=>a.compaction));
  const now=Date.now;
  let elapsed=0;
  t.mock.method(Date,'now',()=>now()+elapsed);
  assert.equal(rows.length,2);
  for(const [i,row] of rows.entries()){
    assert.equal(preview.trials[i]!.compaction.thinking,direct?'disabled':undefined);
    assert.equal(plan.arms[i]!.reasoningEffort,lowEffort?'low':undefined);
    assert.equal(preview.trials[i]!.reasoningEffort,plan.arms[i]!.reasoningEffort);
    const main:string[]=[],summaries:string[]=[];
    const result=await simulateBench(root,plan.id,row.approval,signal(),async(_,init)=>{
      const wire=String(init!.body),{model,tools}=JSON.parse(wire);
      elapsed+=6100;
      if(tools){
        const n=main.push(wire);
        return stream(model,false,n<=4?{name:'write_file',args:{path:'work/'+n,text:'x'.repeat(30000)}}:
          {name:'ctf_submit',args:{candidate:'example{made-up}'}},n);
      }
      summaries.push(wire);
      const chunks=[
        {choices:[{index:0,delta:{role:'assistant',content:'Synthetic checkpoint'},finish_reason:null}]},
        {choices:[{index:0,delta:{},finish_reason:'stop'}]},
        {choices:[],usage:{prompt_tokens:82,completion_tokens:13,total_tokens:95}}];
      return new Response(chunks.map(c=>'data: '+JSON.stringify({model,id:'brief',...c})+'\n\n').join('')+'data: [DONE]\n\n',
        {headers:{'Content-Type':'text/event-stream'}});
    });
    assert.ok(result.accepted && result.independent,result.reason);
    assert.equal(result.pending+result.heldMicros,0);
    assert.equal(result.cleanup,'released');
    assert.equal(main.length,5);
    assert.equal(summaries.length,1);
    assert.equal(result.knownMicros,(main.length+summaries.length)*95);
    assert.match(main.at(-1)!,/Synthetic checkpoint/);
    assert.doesNotMatch(summaries[0]!,/reasoning_content|directSummary/);
    for(const wire of [...main,...summaries]){
      const body=JSON.parse(wire);
      assert.equal(body.model,localFlash.id);
      assert.deepEqual(body.thinking,{type:!body.tools && direct?'disabled':'enabled'});
      assert.equal(body.reasoning_effort,lowEffort && (body.tools || !direct)?'low':undefined);
      assert.ok(Buffer.byteLength(wire)+body.max_tokens<=128000);
      assert.equal(body.max_tokens,16384);
    }
  }
});

test('T42 briefSummary freezes only the optional Pi focus on both arms',async t=>{
  const {root,options}=contestLab(t);
  const base={...options,windowCut:true};
  assert.deepEqual(benchRecipe({...base,briefSummary:false}),benchRecipe(base));
  for(const o of [{dataset:'InterCode-CTF'},{windowCut:false},{briefSummary:0},{briefSummary:undefined}]){
    assert.throws(()=>benchRecipe({...base,briefSummary:true,...o} as BenchRecipe));
  }
  const off=await freezeBench({...base,briefSummary:false},root);
  const on=await freezeBench({...base,briefSummary:true},root);
  assert.notEqual(off.id,on.id);
  assert.equal(on.arms.length,2);
  for(const [i,arm] of on.arms.entries()){
    const {focus,...rest}=arm.compaction.windowCut!;
    assert.match(focus??'',/失败条件/);
    assert.deepEqual(rest,off.arms[i]!.compaction.windowCut);
    assert.deepEqual(arm.tools,off.arms[i]!.tools);
    assert.deepEqual(arm.purposes,off.arms[i]!.purposes);
  }
});

test('T25 T31 opt-in Python environments are symmetric, closed by default and independent of task type',async t=>{
  const {options}=contestLab(t);
  const base={...options,privateWork:true};
  const full={...base,pythonKits:['scientific','misc'] as ('scientific'|'misc')[]};
  assert.deepEqual(benchRecipe({...base,pythonKits:[]}),benchRecipe(base));
  assert.deepEqual(benchRecipe(full).pythonKits,['misc','scientific']);
  for(const v of [{privateWork:false},{dataset:'InterCode-CTF'},{route:'sol'},
    ...[undefined,'misc',false,null,['misc','misc'],['external'],['scientific',null],Array(1)].map(pythonKits=>({pythonKits}))]){
    assert.throws(()=>benchRecipe({...full,...v} as BenchRecipe));
  }
});

if(process.env.CTF_TEST_PYTHON_KITS==='1')
test('T07 T25 T31 native Python environments run isolated code under both grants',async t=>{
  const {root,doc,options}=contestLab(t);
  const plan=await freezeBench({...options,privateWork:true,pythonKits:['misc','scientific']},root);
  const {rows}=await selectBench(plan.id,[doc.id],root);
  assert.equal(rows.length,2);
  const preview=await previewBench(plan.id,root);
  const kits=plan.arms[0]!.pythonKits!;
  assert.deepEqual(kits.initial,['misc','scientific']);
  assert.equal(kits.compute.totalCpuSeconds,900);
  assert.equal(kits.wallSeconds,12);
  assert.equal(kits.processes,1);
  const tools:unknown[]=[];
  for(const [i,row] of rows.entries()){
    assert.deepEqual(plan.arms[i]!.pythonKits,kits);
    assert.deepEqual(preview.trials[i]!.pythonKits,kits);
    let n=0,failure:unknown;
    const run=await simulateBench(root,plan.id,row.approval,signal(),async(_url,init)=>{
      try{
        const wire=String(init!.body),body=JSON.parse(wire);
        assert.ok(!wire.includes(doc.expected) && !wire.includes(doc.repo) && !wire.includes('made-up'));
        assert.doesNotMatch(wire,/\/Users\/|\/data\/python-kits\//);
        const send=(name:string,args:object)=>stream(body.model,false,{name,args},n);
        const py=(code:string,opts:object={})=>send('run_command',{command:'python3',code,...opts});
        if(++n===1){
          const tool=body.tools.find((t:{function:{name:string}})=>t.function.name==='run_command').function;
          tools.push(tool);
          assert.ok(tool.parameters.properties.resources && tool.parameters.properties.libraries);
          assert.match(tool.description,/Pillow.*misc.*numpy.*scientific/);
          assert.match(tool.description,/省略 libraries.*全部.*仅.*\[\].*基础环境.*不继承/);
          if(process.platform==='linux')assert.match(tool.description,/128 MiB.*numpy\.linalg\.solve.*256 MiB/);
          return py('from PIL import Image\nimport numpy as np\nprint(np.asarray(Image.new("L",(10,10),3)).sum())');
        }
        const reply=JSON.parse(body.messages.findLast((m:{role:string})=>m.role==='tool').content);
        if(n===5){
          const info=JSON.parse(reply.result);
          assert.deepEqual(info.python.libraries,kits.initial);
          if(process.platform==='linux')assert.match(info.python.memoryNote,/128 MiB.*numpy\.linalg\.solve.*256 MiB/);
          assert.equal(info.compute.active,0);
          assert.equal(info.compute.settled,3);
          assert.ok(info.compute.usedCpuMicros>0);
          assert.equal(info.compute.heldCpuSeconds,0);
          return send('ctf_submit',{candidate:'example{made-up}'});
        }
        assert.equal(reply.exit,0,JSON.stringify(reply).slice(0,200));
        assert.equal(reply.compute.record.stage,'settled');
        assert.equal(reply.compute.budget.active,0);
        const effective=reply.compute.record.effective;
        switch(n){
          case 2:
            assert.deepEqual(effective,{cpuSeconds:4,memoryBytes:128<<20});
            assert.equal(reply.result.trim(),'300');
            return py('import numpy as np,importlib.util\nassert importlib.util.find_spec("PIL") is None\nx=bytearray(135<<20)\nprint(np.arange(10).sum())',
              {libraries:['scientific'],resources:{cpuSeconds:8,memoryBytes:256<<20}});
          case 3:
            assert.deepEqual(effective,{cpuSeconds:8,memoryBytes:256<<20});
            assert.equal(reply.result.trim(),'45');
            assert.ok(reply.compute.record.reading.peakBytes>128<<20);
            return py('import importlib.util as u\nprint(u.find_spec("PIL"),u.find_spec("numpy"))',{libraries:[]});
          case 4:
            assert.deepEqual(effective,{cpuSeconds:2,memoryBytes:64<<20});
            assert.equal(reply.result.trim(),'None None');
            return send('list_files',{});
        }
        throw new Error('unexpected Python request');
      }catch(error){failure=error;throw error;}
    });
    if(failure)throw failure;
    assert.ok(run.accepted && run.independent,run.reason);
    assert.equal(run.requests,5);
    assert.equal(run.pending+run.heldMicros,0);
    assert.equal(run.cleanup,'released');
  }
  assert.deepEqual(tools[0],tools[1]);
  assert.equal(benchReport(plan.id,root).comparison?.both,1);
});

test('T25 T31 kitMemoryMiB needs enabled libraries and preserves legacy recipes at 128',t=>{
  const {options}=contestLab(t);
  const base={...options,privateWork:true};
  const full={...base,pythonKits:['misc'] as ['misc']};
  assert.deepEqual(benchRecipe({...full,kitMemoryMiB:128}),benchRecipe(full));
  for(const kitMemoryMiB of [129,192,256]){
    const recipe={...full,kitMemoryMiB};
    assert.deepEqual(benchRecipe(recipe),{...benchRecipe(full),kitMemoryMiB});
  }
  for(const kitMemoryMiB of [undefined,null,'256',true,127,128.5,257,Infinity])
    assert.throws(()=>benchRecipe({...full,kitMemoryMiB} as BenchRecipe));
  for(const kitMemoryMiB of [128,256])for(const patch of [{},{pythonKits:[]}]){
    const recipe={...base,...patch,kitMemoryMiB};
    assert.throws(()=>benchRecipe(recipe));
  }
});

if(process.env.CTF_TEST_PYTHON_KITS==='1')
for(const memory of [128,256])
test('T07 T25 T31 kitMemoryMiB uses the frozen command default on A and B / '+memory,async t=>{
  const {root,doc,options}=contestLab(t);
  const recipe:BenchRecipe={...options,privateWork:true,windowCut:true,pageFirst:true,waitForCompression:true,
    pythonKits:['misc','scientific'],...(memory!==128 && {kitMemoryMiB:memory})};
  const plan=await freezeBench(recipe,root);
  const {rows}=await selectBench(plan.id,[doc.id],root);
  const preview=await previewBench(plan.id,root);
  assert.equal(rows.length,2);
  assert.equal(plan.recipe.kitMemoryMiB,recipe.kitMemoryMiB);
  assert.equal(plan.arms[1]!.team!.options.kitMemoryMiB,recipe.kitMemoryMiB);
  const {profile,freeze}=await import('../src/provider/plan.js');
  const practice={root:join(root,'suite-'+plan.id),directory:'0',policyId:plan.id,capMicros:recipe.capMicros,
    maxSubmissions:recipe.maxSubmissions,egress:{mode:'task' as const,expires:recipe.expires}};
  const records={dataset:'Contest-CTF' as const,maxDurationSec:900,cleanRoomRetries:0,totalMicros:recipe.totalMicros,
    allowCompaction:true,windowCut:true,pageFirst:true,waitForCompression:true,privateWork:true as const,
    pythonKits:recipe.pythonKits!,paired:true as const,ordinal:0,network:false,template:doc.id,repeat:0,arm:'A'};
  const explicit=await freeze(profile('raccoon',practice,false,{...records,kitMemoryMiB:memory}));
  assert.equal(explicit.approval,preview.trials[0]!.approval);
  assert.throws(()=>profile('raccoon',{...practice,...{kitMemoryMiB:memory}}),/kitMemoryMiB/);
  assert.throws(()=>profile('raccoon',{...practice,team:{options:plan.arms[1]!.team!.options,cleanRoomRetries:0}},
    false,{...records,arm:'B',kitMemoryMiB:192}),/matching contest library/);
  for(const [i,row] of rows.entries()){
    const policy=plan.arms[i]!.pythonKits!;
    assert.equal(policy.kitMemoryMiB,recipe.kitMemoryMiB);
    assert.deepEqual(preview.trials[i]!.pythonKits,policy);
    assert.deepEqual(policy.compute,{cpuSeconds:4,memoryBytes:memory<<20,maxCpuSeconds:8,maxMemoryBytes:256<<20,totalCpuSeconds:900});
    assert.equal(policy.wallSeconds,12);
    let n=0,failure:unknown;
    const run=await simulateBench(root,plan.id,row.approval,signal(),async(_url,init)=>{
      try{
        const body=JSON.parse(String(init!.body));
        const send=(name:string,args:object)=>stream(body.model,false,{name,args},n);
        const py=(code:string,opts:object={})=>send('run_command',{command:'python3',code,...opts});
        if(++n===1){
          const tool=body.tools.find((t:{function:{name:string}})=>t.function.name==='run_command').function;
          assert.ok(tool.description.includes('默认 4 CPU 秒、'+memory+' MiB'));
          return py('import time\nx=bytearray(140<<20)\ntime.sleep(0.2)\nprint(len(x))');
        }
        const reply=JSON.parse(body.messages.findLast((m:{role:string})=>m.role==='tool').content);
        if(n===6){
          const budget=JSON.parse(reply.result).compute;
          assert.deepEqual(budget.plan,policy.compute);
          assert.equal(budget.settled,3);
          assert.equal(budget.rejected,1);
          assert.equal(budget.active+budget.heldCpuSeconds+budget.heldMemoryBytes,0);
          return send('ctf_submit',{candidate:'example{made-up}'});
        }
        const {record,budget}=reply.compute;
        assert.equal(budget.active+budget.heldMemoryBytes,0);
        if(n===5){
          assert.equal(record.stage,'rejected');
          assert.equal(record.reason,'resource_limit');
          return send('list_files',{});
        }
        assert.equal(record.stage,'settled');
        if(n===2){
          assert.deepEqual(record.effective,{cpuSeconds:4,memoryBytes:memory<<20});
          if(memory===128 && process.platform==='linux'){
            // Linux enforces RLIMIT_AS. CPython rejects this specific allocation
            // itself, without a supervisor kill or inferred stop reason.
            assert.equal(budget.memoryControl,'RLIMIT_AS');
            assert.notEqual(reply.exit,0);
            assert.match(reply.result,/MemoryError/);
          } else if(memory===128)assert.equal(record.reading.reason,'memory_limit');
          else {
            assert.equal(reply.exit,0);
            assert.equal(reply.result.trim(),String(140<<20));
            assert.ok(record.reading.peakBytes>128<<20);
          }
          return py('print(2)',{libraries:['misc'],resources:{memoryBytes:96<<20}});
        }
        assert.equal(reply.exit,0);
        if(n===3){
          assert.deepEqual(record.effective,{cpuSeconds:4,memoryBytes:96<<20});
          return py('print(3)',{libraries:[]});
        }
        assert.deepEqual(record.effective,{cpuSeconds:2,memoryBytes:64<<20});
        return py('print(4)',{resources:{memoryBytes:(256<<20)+1}});
      }catch(error){failure=error;throw error;}
    });
    if(failure)throw failure;
    assert.ok(run.accepted && run.independent,run.reason);
    assert.equal(run.requests,6);
    assert.equal(run.pending+run.heldMicros,0);
    assert.equal(run.cleanup,'released');
  }
});

test('T42 turnSpace pins extra byte room on both arms without changing prompts or model limits',async t=>{
  const {root,options,doc}=contestLab(t);
  const base={...options,windowCut:true,pageFirst:true,summarySpace:true,briefSummary:true};
  assert.deepEqual(benchRecipe({...base,turnSpace:false}),benchRecipe(base));
  for(const change of [{summarySpace:false},{pageFirst:false},{windowCut:false},{turnSpace:1},{turnSpace:'bad'},{turnSpace:undefined}])
    assert.throws(()=>benchRecipe({...base,turnSpace:true,...change} as BenchRecipe));
  const off=await freezeBench(base,root);
  const on=await freezeBench({...base,turnSpace:true},root);
  const half=await freezeBench({...base,turnSpace:'half'},root);
  assert.notEqual(on.id,half.id);
  assert.throws(()=>benchRecipe({...base,turnSpace:'latest',minIntervalMs:5999}));
  const latest=await freezeBench({...base,turnSpace:'latest',materialReplayPages:true,minIntervalMs:6100},root);
  assert.notEqual(half.id,latest.id);
  await selectBench(latest.id,[doc.id],root);
  for(const [i,row] of (await previewBench(latest.id,root)).trials.entries()){
    assert.equal(row.compaction.windowCut?.turnSpace?.preferHalfInput,true);
    assert.equal(row.compaction.windowCut?.turnSpace?.preferLatest,true);
    assert.equal(row.compaction.maxRequests,2);
    assert.equal(row.materialReplayPages,true);
    assert.deepEqual(latest.arms[i]!.compaction,row.compaction);
    assert.deepEqual(latest.arms[i]!.tools,off.arms[i]!.tools);
  }
  await selectBench(half.id,[doc.id],root);
  for(const row of (await previewBench(half.id,root)).trials){
    assert.equal(row.compaction.windowCut?.turnSpace?.preferHalfInput,true);
    assert.equal(row.compaction.maxRequests,2);
  }
  await selectBench(on.id,[doc.id],root);
  const pr=await previewBench(on.id,root);
  assert.equal(pr.trials.length,2);
  for(const [i,row] of pr.trials.entries()){
    const cut=row.compaction.windowCut!;
    assert.equal(cut.when,'overflow-after-paging');
    assert.deepEqual(cut.turnSpace,{additionalBytes:'maxOutputTokens',normalCut:true});
    assert.equal(off.arms[i]!.compaction.windowCut?.turnSpace,undefined);
    assert.deepEqual(on.arms[i]!.compaction,row.compaction);
    assert.deepEqual(on.arms[i]!.tools,off.arms[i]!.tools);
    assert.equal(row.compaction.maxRequests,off.arms[i]!.compaction.maxRequests);
    assert.equal(row.compaction.contextWindow,off.arms[i]!.compaction.contextWindow);
  }
});

if(process.env.CTF_TEST_PYTHON_KITS==='1')
test('T25 locked libraries require metering and exact resources, versions and library grants',async()=>{
  const {execFileSync}=await import('node:child_process');
  const {kitPolicy,mountKits,selectKits,assertKits}=await import('../src/runtime/python-kits.js');
  const single=kitPolicy(['misc']);
  assert.deepEqual(kitPolicy(['misc'],128),single);
  const raised=kitPolicy(['misc'],192);
  assert.equal(raised.compute.memoryBytes,192<<20);
  assert.throws(()=>kitPolicy(['misc'],257));
  assert.throws(()=>assertKits({...single,compute:raised.compute}));
  assert.throws(()=>assertKits({...raised,kitMemoryMiB:256}));
  const both=kitPolicy(['misc','scientific']);
  for(const libraries of [['misc'],['scientific'],[]]){
    assert.deepEqual(selectKits(both,'python3',{libraries}),libraries);
    assert.deepEqual(selectKits(both,'python3',{}),['misc','scientific']);
  }
  assert.deepEqual(selectKits(single,'python3',{}),['misc']);
  assert.throws(()=>selectKits(single,'wc',{libraries:[]}));
  assert.throws(()=>selectKits(single,'python3',{libraries:['scientific']}));
  assert.throws(()=>mountKits(single,['scientific']));
  assert.throws(()=>assertKits({...single,compute:{...single.compute,maxCpuSeconds:9}}));
  assert.throws(()=>assertKits({...single,manifest:'x'.repeat(64)}));
  const command=String.raw`
import sys,json
sys.path.insert(0,'scripts/isolation')
import guardian as g
k=json.load(sys.stdin)
s=dict(command='python3',code='pass')
def deny(spec,work):
    try:
        g.compute(b'',spec,work=dict(files={},writes=[],**work))
    except ValueError:
        return
    raise RuntimeError('expected refusal')
default=dict(cpuSeconds=4,memoryBytes=128<<20)
deny(s,dict(kits=k))
deny(s,dict(resources=default))
deny(dict(command='wc'),dict(kits=k,resources=default))
deny(s,dict(kits=k,resources=dict(default,cpuSeconds=9)))
deny(s,dict(kits=k,resources=dict(default,memoryBytes=(256<<20)+1)))
deny(s,dict(kits=dict(k,hashes=dict(k['hashes'],misc='a'*64)),resources=default))
print('ok')
`;
  assert.equal(execFileSync('/usr/bin/python3',['-IBS','-c',command],{input:JSON.stringify(mountKits(single,['misc'])),
    env:{PATH:'/usr/bin:/bin',HOME:'/nonexistent'},encoding:'utf8',stdio:['pipe','pipe','pipe']}).trim(),'ok');
});

test('T25 T31 sharePublished requires private collaboration and only grants B Solver access',async t=>{
  const {options,root,doc}=contestLab(t);
  const base={...options,privateWork:true};
  const enabled={...base,sharePublished:true};
  assert.deepEqual(benchRecipe({...base,sharePublished:false}),benchRecipe(base));
  for(const sharePublished of [1,'true',null,undefined])
    assert.throws(()=>benchRecipe({...base,sharePublished} as unknown as BenchRecipe));
  for(const patch of [{privateWork:false},{paired:false},{settings:['management']},{dataset:'InterCode-CTF'}])
    assert.throws(()=>benchRecipe({...enabled,...patch} as BenchRecipe));
  const old=await freezeBench(base,root);
  const plan=await freezeBench(enabled,root);
  assert.deepEqual(plan.arms[0],old.arms[0]);
  await selectBench(plan.id,[doc.id],root);
  const preview=await previewBench(plan.id,root);
  for(const [a,b] of [plan.arms,preview.trials]){
    assert.equal(a!.team,undefined);
    assert.equal(b!.team!.options.sharePublished,true);
    for(const name of ['publish_file','published_files']){
      assert.ok(!a!.tools.includes(name) && !old.arms[1]!.tools.includes(name));
      assert.ok(b!.tools.includes(name));
      for(const role of b!.team!.roles)assert.equal(role.tools.includes(name),role.purpose==='main');
    }
  }
});

for(const combined of process.env.CTF_TEST_PYTHON_KITS==='1'?[false,true]:[false])
test('T25 T49 W08 sharePublished filters current files for explicit reads and fresh copies / combined '+combined,async t=>{
  const {options,root,doc}=contestLab(t);
  const enabled:BenchRecipe={...options,privateWork:true,sharePublished:true,
    ...(combined && {pythonKits:['misc','scientific'],wordHits:true,
      pageFirst:true,windowCut:true,summarySpace:true,turnSpace:true,waitForCompression:true,briefSummary:true,showAdvice:true,showTime:true})};
  const plan=await freezeBench(enabled,root);
  const {rows}=await selectBench(plan.id,[doc.id],root);
  const path='work/shared.txt',secret='work/unpublished.txt',text='explicitly-visible-once';
  for(const row of rows){
    let n=0,version='',hidden='',old='',failure:unknown;
    let point:{branch:string;snapshot:string;version:string};
    const result=await simulateBench(root,plan.id,row.approval,signal(),async(_url,init)=>{
      try{
        const wire=String(init!.body),body=JSON.parse(wire);
        const send=(name:string,args:object)=>stream(body.model,false,{name,args},n);
        const pass=()=>send('ctf_submit',{candidate:'example{made-up}'});
        ++n;
        if(row.arm==='A')return pass();
        if(n===1)return send('write_file',{path,text:'forgotten-draft'});
        if(n===10){
          assert.ok(!wire.includes(text) && !wire.includes(secret) && !wire.includes(old) && !wire.includes(hidden));
          const info=body.messages.filter((m:{role:string})=>m.role==='user').map((m:{content:string})=>{
            try{return JSON.parse(m.content)?.published_files;}catch{return undefined;}
          }).filter(Boolean);
          assert.deepEqual(info,[[{...point,path}]]);
          return send('published_files',{});
        }
        const last=body.messages.findLast((m:{role:string})=>m.role==='tool')?.content;
        if([5,13,14,15,16,17].includes(n)){
          assert.match(last,/动作未获准/);
          switch(n){
            case 5:return send('write_file',{path:secret,text:'fictional-secret'});
            case 13:return send('published_files',{...point,version:old});
            case 14:return send('published_files',{...point,snapshot:'unregistered'});
            case 15:return send('published_files',{...point,version:hidden,inherit:true});
            case 16:return send('published_files',{branch:point.branch,snapshot:point.snapshot,inherit:true});
            case 17:return send('published_files',point);
          }
        }
        const prior=JSON.parse(last);
        switch(n){
          case 2:
            old=prior.work.changes[0].version;
            return send('publish_file',{path,version:old});
          case 3:
            assert.equal(prior.version,old);
            return send('edit_file',{path,text,version:old,find:'forgotten-draft'});
          case 4:
            version=prior.work.changes[0].version;
            return send('publish_file',{path,version:old});
          case 6:
            hidden=prior.work.changes[0].version;
            return send('publish_file',{path,version});
          case 7:
            assert.equal(prior.version,version);
            assert.equal(prior.path,path);
            point={branch:prior.branch,snapshot:prior.snapshot,version};
            return send('explore',{op:'checkpoint'});
          case 8:
            assert.ok(prior.id && !prior.inherit);
            return send('explore',{op:'list'});
          case 9:return send('explore',{op:'fork',checkpoint:prior.checkpoints[0].id});
          case 11:
            assert.deepEqual(prior,[{...point,path}]);
            assert.ok(!wire.includes(hidden) && !wire.includes(secret) && !wire.includes(text));
            return send('published_files',{branch:point.branch,snapshot:point.snapshot});
          case 12:
            assert.deepEqual(prior,[{...point,path}]);
            return send('published_files',{...point,version:hidden});
          case 18:
            assert.equal(prior.text,text);
            assert.equal(prior.derivedFrom,undefined);
            assert.equal(prior.action,undefined);
            assert.ok(!wire.includes('fictional-secret') && !wire.includes('forgotten-draft') && !wire.includes(secret));
            return send('list_files',{});
          case 19:
            assert.deepEqual(JSON.parse(prior.result).files,[]);
            return send('published_files',{...point,inherit:true});
          case 20:
            assert.ok(prior.snapshot && prior.snapshot!==point.snapshot);
            return send('list_files',{});
          case 21:{
            const list=JSON.parse(prior.result).files;
            assert.deepEqual(list.map((f:{path:string})=>f.path),[path]);
            assert.notEqual(list[0].version,version);
            assert.deepEqual(list[0].copiedFrom,point);
            return send('read_file',{path,version:list[0].version});
          }
          case 22:
            assert.equal(JSON.parse(prior.result).text,text);
            assert.ok(!wire.includes('fictional-secret') && !wire.includes('forgotten-draft') && !wire.includes(secret));
            return pass();
          default:throw new Error('Unexpected sharing step '+n);
        }
      }catch(e){failure=e;throw e;}
    });
    if(failure)throw failure;
    assert.ok(result.accepted && result.independent,JSON.stringify([n,result.reason]));
    assert.equal(n,row.arm==='A'?1:22);
    assert.equal(result.knownMicros,95*n);
    assert.deepEqual(result.measured?.fileSharing,row.arm==='A'?undefined:{published:2,listed:2});
    assert.equal(result.measured?.counts.publishedReads,row.arm==='A'?0:1);
    assert.equal(result.measured?.counts.inherited,row.arm==='A'?0:1);
    assert.equal(result.requests,n);
    assert.equal(result.pending+result.heldMicros,0);
    assert.equal(result.cleanup,'released');
  }
});

test('T49 paired contest memory requires explicit grants and pins identical purposes per arm',async t=>{
  const {root,doc,options}=contestLab(t);
  const base={...options,minIntervalMs:6100};
  assert.deepEqual(benchRecipe({...base,organize:false,semantic:false}),benchRecipe(base));
  for(const patch of [{dataset:'InterCode-CTF'},{minIntervalMs:5999},{route:'sol'},
     {paired:false},{settings:['management']},{semantic:null},{organize:undefined},{allowCompaction:false}])
    assert.throws(()=>benchRecipe({...base,organize:true,semantic:true,...patch} as BenchRecipe));
  const off=await freezeBench(base,root);
  for(const a of off.arms)assert.ok(!Object.hasOwn(a,'memoryStudy')&&!a.purposes.includes('semantic'));
  const both=await freezeBench({...base,semantic:true,organize:true},root);
  await selectBench(both.id,[doc.id],root);
  const preview=await previewBench(both.id,root);
  for(const [i,a] of both.arms.entries()){
    assert.deepEqual(a.memoryStudy?.purposes,['organize','semantic']);
    assert.equal(a.memoryStudy.source,'Contest-CTF');
    assert.ok(a.memoryAgent && a.intentView && !a.technicalRetries);
    assert.deepEqual(preview.trials[i]!.memoryStudy,a.memoryStudy);
    assert.deepEqual(a.tools,off.arms[i]!.tools);
    assert.deepEqual(a.purposes.filter(k=>k==='semantic'||k==='organize'),['organize','semantic']);
  }
  assert.equal(preview.sent,0);
});

for(const enabled of [false,true])
test('T25 T46 T48 semanticHints returns only local source pointers to both arms / '+enabled,async t=>{
  const {root,doc,options}=contestLab(t);
  const base:BenchRecipe={...options,capMicros:2000000,totalMicros:4000000,minIntervalMs:6100,
    reviewSec:300,semantic:true,wordHits:'scoped'};
  assert.deepEqual(benchRecipe({...base,semanticHints:false}),benchRecipe(base));
  for (const invalid of [{semantic:false},{wordHits:true},{wordHits:false},{minIntervalMs:5999},
    {route:'sol'},{dataset:'InterCode-CTF'},{semanticHints:'yes'},{semanticHints:null}])
    assert.throws(()=>benchRecipe({...base,semanticHints:true,...invalid} as BenchRecipe));
  const plan=await freezeBench({...base,semanticHints:enabled},root);
  const {rows}=await selectBench(plan.id,[doc.id],root);
  const preview=await previewBench(plan.id,root);
  const expected=enabled?true:undefined;
  assert.equal(plan.recipe.semanticHints,expected);
  assert.deepEqual(plan.arms.map(a=>a.semanticHints),[expected,expected]);
  assert.deepEqual(preview.trials.map(a=>a.semanticHints),[expected,expected]);
  const now=Date.now;
  let elapsed=0;
  t.mock.method(Date,'now',()=>now()+elapsed);
  for(const row of rows){
    let round=0,failed:unknown,traceId:string|undefined;
    const result=await simulateBench(root,plan.id,row.approval,signal(),async(_,init)=>{
      try{
        const wire=String(init!.body),{model,tools,messages}=JSON.parse(wire);
        elapsed+=6100;
        assert.ok(tools);
        assert.doesNotMatch(wire,/semanticHints|expected\.sha256/);
        const send=(name:string,args:object)=>stream(model,false,{name,args},++round);
        const last=()=>JSON.parse(messages.findLast((m:{role:string})=>m.role==='tool').content);
        if(!round)return send('run_command',{command:'python3',code:'print("imaginary orchard")'});
        if(round===1){
          traceId=last().traceId;
          assert.equal(typeof traceId,'string');
          return send('ask_memory',{query:'orchard unnamed-pigment',semantic:true});
        }
        assert.equal(round,2);
        const reply=last();
        assert.equal(reply.status,enabled?'found':'no_visible_match');
        assert.equal(reply.match,enabled?'partial_terms':undefined);
        assert.equal(reply.limitation,enabled?'specify_source':undefined);
        assert.equal(reply.answers,undefined);
        if(enabled)assert.ok(reply.slices.some((s:{traceId:string;quote:string})=>
          s.traceId===traceId && s.quote.includes('imaginary orchard')));
        return send('ctf_submit',{candidate:'example{made-up}'});
      }catch(error){failed=error;throw error;}
    });
    if(failed)throw failed;
    assert.equal(result.requests,3);
    assert.ok(result.accepted && result.independent,result.reason);
    assert.equal(result.pending+result.heldMicros,0);
    assert.equal(result.cleanup,'released');
  }
});

for(const variant of ['semantic','organize','combined','scoped','lowEffort'] as const)
test('T47 T48 T50 paired contest memory sends only the selected snapshot under both grants / '+variant,async t=>{
  const mode=variant==='lowEffort'?'combined':variant;
  const feature=mode==='combined'||mode==='scoped'?'semantic':mode;
  const {root,doc,options}=contestLab(t);
  const recipe:BenchRecipe={...options,capMicros:3000000,totalMicros:6000000,minIntervalMs:6100,reviewSec:300,
    [feature]:true,...((mode==='combined'||mode==='scoped')&&{privateWork:true,sharePublished:true,handoffHints:true,showTime:true,showAdvice:true,
      pageFirst:true,windowCut:true,summarySpace:true,turnSpace:'half',waitForCompression:true,wordHits:mode==='scoped'?'scoped':true,
      briefSummary:true,organize:mode==='combined',semantic:true,finishPair:true,...(variant==='lowEffort' && {lowEffort:true}),
      ...(mode==='scoped' && process.env.CTF_TEST_PYTHON_KITS==='1' && {compactReceipts:true}),
      ...(process.env.CTF_TEST_PYTHON_KITS==='1'&&{pythonKits:['misc','scientific'] as ['misc','scientific'],kitMemoryMiB:256})})};
  const p=await freezeBench(recipe,root);
  const {rows}=await selectBench(p.id,[doc.id],root);
  if(recipe.kitMemoryMiB){
    const preview=await previewBench(p.id,root);
    assert.deepEqual(preview.trials.map(t=>t.pythonKits?.compute.memoryBytes),[256<<20,256<<20]);
  }
  const now=Date.now;
  let elapsed=0;
  t.mock.method(Date,'now',()=>now()+elapsed);
  for(const row of rows){
    const aux:string[]=[],dispatch:number[]=[];
    let round=0,failed:unknown;
    const r=await simulateBench(root,p.id,row.approval,signal(),async(_,init)=>{
      try{
        const wire=String(init!.body),{model,tools,response_format,messages}=JSON.parse(wire);
        assert.equal(JSON.parse(wire).reasoning_effort,variant==='lowEffort'?'low':undefined);
        dispatch.push(Date.now());
        elapsed+=6100;
        assert.ok(!wire.includes(doc.expected)&&!wire.includes(doc.repo)&&!wire.includes('example{made-up}'));
        if(!tools){
          assert.deepEqual(messages.map((m:{role:string})=>m.role),['system','user']);
          assert.doesNotMatch(wire,/synthetic-auth-sentinel|expected\.sha256/);
          let content='Resume with the synthetic observation.';
          if(response_format){
            assert.equal(response_format.type,'json_object');
            // A verified observation may name the tool in its topic.
            assert.doesNotMatch(wire,/ctf_submit|private-source-label|reasoning_content|tool_calls/);
            assert.ok(!Object.hasOwn(JSON.parse(wire),'tools'));
            aux.push(wire);
            const packet=JSON.parse(messages[1].content);
            assert.ok(packet.slices.length);
            if(feature==='semantic'){
              assert.deepEqual(Object.keys(packet).sort(),['entries','question','slices']);
              const ref=packet.slices.find((s:{quote:string})=>s.quote.includes('violet'));
              assert.equal(ref.field,'result');
              content=JSON.stringify({answers:[{text:'the last pigment',citations:[ref]}],conflict:false});
            }else{
              assert.deepEqual(Object.keys(packet).sort(),['slices','sources']);
              content=JSON.stringify({observations:[0]});
            }
          }else assert.equal(feature,'organize');
          const chunks=[
            {choices:[{index:0,delta:{role:'assistant',content},finish_reason:null}]},
            {choices:[{index:0,delta:{},finish_reason:'stop'}]},
            {choices:[],usage:{prompt_tokens:82,completion_tokens:13,total_tokens:95}}];
          return new Response(chunks.map(c=>'data: '+JSON.stringify({model,id:'mem',...c})+'\n\n').join('')+'data: [DONE]\n\n',
            {headers:{'Content-Type':'text/event-stream'}});
        }
        ++round;
        const send=(name:string,args:object)=>stream(model,false,{name,args},round);
        const last=()=>JSON.parse(messages.findLast((m:{role:string})=>m.role==='tool').content);
        if(round===1){
          assert.equal(JSON.stringify(tools).includes('"semantic"'),feature==='semantic');
          assert.equal(JSON.stringify(tools).includes('semantic=true'),feature==='semantic');
          return send('run_command',{command:'python3',code:'print("ochre\\nviolet") # private-source-label'});
        }
        if(feature==='semantic'){
          if(round===2 && recipe.kitMemoryMiB){
            assert.equal(last().compute.record.effective.memoryBytes,256<<20);
            assert.equal(!!last().compute.budget.plan,!recipe.compactReceipts);
          }
          if(round===2)return send('ask_memory',{query:'the last pigment',id:last().traceId,semantic:true});
          assert.equal(round,3);
          const answer=last().answers[0];
          assert.equal(answer.status,'inferred');
          assert.match(answer.citations[0].quote,/violet/);
        }else if(round<=4)return send('run_command',{command:'python3',code:'print("y"*59000)'});
        return send('ctf_submit',{candidate:'example{made-up}'});
      }catch(e){failed=e;throw e;}
    });
    if(failed)throw failed;
    assert.ok(r.accepted&&r.independent,r.reason);
    assert.ok(aux.length>0 && (feature!=='semantic'||aux.length===1));
    assert.equal(r.requests,dispatch.length);
    assert.ok(dispatch.slice(1).every((at,i)=>at-dispatch[i]!>=6100));
    assert.equal(r.knownMicros,95*r.requests);
    assert.equal(r.pending+r.heldMicros,0);
    assert.equal(r.cleanup,'released');
  }
});

test('T28 handoffHints transmits the safe goal rejection to the frozen manager',async t=>{
  const {root,doc,options}=contestLab(t);
  const p=await freezeBench({...options,minIntervalMs:6100,handoffHints:true},root);
  const {rows}=await selectBench(p.id,[doc.id],root);
  const now=Date.now;
  let elapsed=0,seen=false,m=0;
  t.mock.method(Date,'now',()=>now()+elapsed);
  for(const [index,row] of rows.entries()){
    let round=0;
    const r=await simulateBench(root,p.id,row.approval,signal(),async(_,init)=>{
      const {model,tools,messages}=JSON.parse(String(init!.body));
      elapsed+=6100;
      const send=(name:string,args:object)=>stream(model,false,{name,args},++round);
      if(tools.some((v:{function:{name:string}})=>v.function.name==='arrange')){
        if(++m===1)return send('arrange',{op:'start',goal:'ordinary text',reason:'investigate'});
        const prev=messages.findLast((v:{role:string})=>v.role==='tool');
        seen=prev?.content?.includes('proposal/') && !prev.content.includes('ordinary text');
        return send('arrange',{op:'start',reason:'retry without a reference'});
      }
      if(index===1&&!round)return send('signal',{kind:'end',reason:'done'});
      return send('ctf_submit',{candidate:'example{made-up}'});
    });
    assert.ok(r.accepted&&r.independent,r.reason);
  }
  assert.equal(m,2);
  assert.equal(seen,true);
});

test('T25 T28 handoffHints permits explicit text transfer and hides unshared work and commands',async t=>{
  const {root,doc,options}=contestLab(t);
  const p=await freezeBench({...options,privateWork:true,sharePublished:true,handoffHints:true,
    minIntervalMs:6100,reviewSec:300,capMicros:3000000,totalMicros:6000000},root);
  const {rows}=await selectBench(p.id,[doc.id],root);
  const now=Date.now;
  let elapsed=0,managerReads=0,solverReads=0;
  t.mock.method(Date,'now',()=>now()+elapsed);
  for(const [index,row] of rows.entries()){
    let round=0,main=0,failure:unknown;
    const r=await simulateBench(root,p.id,row.approval,signal(),async(_,init)=>{
      try{
        const {model,tools,messages}=JSON.parse(String(init!.body));
        elapsed+=6100;
        const send=(name:string,args:object)=>stream(model,false,{name,args},++round);
        const descriptions=new Map<string,string>(tools.map((v:{function:{name:string;description:string}})=>
          [v.function.name,v.function.description]));
        const pass=()=>send('ctf_submit',{candidate:'example{made-up}'});
        if(!index)return pass();
        assert.match(descriptions.get('board_read')!,/私有命令/);
        const manager=descriptions.has('arrange');
        if(!manager && ++main<=3){
          if(main===1)return send('write_file',{path:'work/unpublished.txt',text:'private-quartz'});
          if(main===2)return send('publish',{name:'colors',previous:0,content:'green triangle'});
          return send('signal',{kind:'end',reason:'continue from the published note'});
        }
        const packet=JSON.stringify(messages);
        assert.doesNotMatch(packet,/private-quartz|unpublished\.txt/);
        const id=packet.match(/artifact\/[\w/-]+\/colors/)?.[0];
        assert.ok(id);
        if(!packet.includes('green triangle'))return send('board_read',{id});
        if(manager){
          managerReads++;
          return send('arrange',{op:'start',reason:'follow the published note'});
        }
        solverReads++;
        return pass();
      }catch(e){failure=e;throw e;}
    });
    if(failure)throw failure;
    assert.ok(r.accepted&&r.independent,r.reason);
    assert.equal(r.cleanup,'released');
  }
  assert.ok(managerReads>0);
  assert.equal(solverReads,1);
});

test('T25 T31 compactReceipts is limited to a frozen pair or development with Python kits',t=>{
  const {options}=contestLab(t);
  const full={...options,privateWork:true,pythonKits:['misc'] as ['misc']};
  const on={...full,compactReceipts:true};
  assert.deepEqual(benchRecipe(on),{...benchRecipe(full),compactReceipts:true});
  const off={...full,compactReceipts:false};
  assert.deepEqual(benchRecipe(off),benchRecipe(full));
  const dev={...on,paired:false,developmentOf:'f'.repeat(64),minIntervalMs:6000,totalMicros:on.capMicros};
  const devOff={...dev,compactReceipts:false};
  assert.deepEqual(benchRecipe(dev),{...benchRecipe(devOff),compactReceipts:true});
  for(const change of [{pythonKits:[]},{privateWork:false},{dataset:'InterCode-CTF'},{settings:['management']},
    {route:'sol'},{paired:false,totalMicros:on.capMicros},{compactReceipts:1},{compactReceipts:'yes'},{compactReceipts:null},
    {compactReceipts:undefined}])assert.throws(()=>benchRecipe({...on,...change} as BenchRecipe));
});

if(process.env.CTF_TEST_PYTHON_KITS==='1')
test('T07 T25 T31 compactReceipts freezes both arms and shortens only the successful Solver copy',async t=>{
  const {options,root,doc}=contestLab(t);
  const base:BenchRecipe={...options,privateWork:true,pythonKits:['misc']};
  const off=await freezeBench(base,root);
  const on=await freezeBench({...base,compactReceipts:true},root);
  assert.notEqual(off.id,on.id);
  assert.equal(on.recipe.compactReceipts,true);
  const {rows}=await selectBench(on.id,[doc.id],root);
  const preview=await previewBench(on.id,root);
  assert.equal(rows.length,2);
  const {freeze,profile}=await import('../src/provider/plan.js');
  const practice={root:join(root,'suite-'+on.id),directory:'0',policyId:on.id,capMicros:base.capMicros,
    maxSubmissions:base.maxSubmissions,egress:{mode:'task' as const,expires:base.expires}};
  const records={dataset:'Contest-CTF' as const,maxDurationSec:900,cleanRoomRetries:0,totalMicros:base.totalMicros,
    allowCompaction:true,privateWork:true as const,pythonKits:base.pythonKits!,paired:true as const,
    ordinal:0,network:false,template:doc.id,repeat:0,arm:'A'};
  const disabled=await freeze(profile('raccoon',practice,false,records));
  assert.deepEqual(await freeze(profile('raccoon',practice,false,{...records,compactReceipts:false})),disabled);
  const enabled=await freeze(profile('raccoon',practice,false,{...records,compactReceipts:true}));
  assert.equal(enabled.approval,rows[0]!.approval);
  assert.notEqual(enabled.approval,disabled.approval);
  assert.equal(enabled.payload,disabled.payload);
  assert.throws(()=>profile('raccoon',{...practice,...{compactReceipts:true}}),/compactReceipts/);
  assert.throws(()=>profile('raccoon',practice,false,{...records,compactReceipts:true,pythonKits:[]}),/compactReceipts/);
  for(const [i,row] of rows.entries()){
    const {compactReceipts,...rest}=on.arms[i]!;
    assert.equal(compactReceipts,true);
    assert.deepEqual(rest,off.arms[i]);
    assert.equal(preview.trials[i]!.compactReceipts,true);
    let n=0,failure:unknown;
    const run=await simulateBench(root,on.id,row.approval,signal(),async(_,init)=>{
      try {
        const body=JSON.parse(String(init!.body));
        const send=(name:string,args:object)=>stream(body.model,false,{name,args},n);
        if(++n===1)return send('run_command',{command:'python3',code:'print(17)'});
        const reply=JSON.parse(body.messages.findLast((m:{role:string})=>m.role==='tool').content);
        if(n===2){
          assert.equal(reply.result.trim(),'17');
          const {record,budget}=reply.compute;
          assert.deepEqual(Object.keys(record).sort(),['effective','reading','stage']);
          assert.deepEqual(Object.keys(budget).sort(),['availableCpuSeconds','availableMemoryBytes','remainingCpuMicros']);
          assert.equal(record.stage,'settled');
          assert.equal(record.reading.exit,0);
          assert.equal(budget.remainingCpuMicros,900e6-record.reading.cpuMicros);
          return send('run_command',{command:'python3',code:'raise ValueError()'});
        }
        if(n===3){
          assert.equal(reply.compute.record.reading.exit,1);
          assert.deepEqual(reply.compute.budget.plan,rest.pythonKits!.compute);
          assert.equal(reply.compute.budget.settled,2);
          return send('list_files',{});
        }
        assert.equal(n,4);
        assert.equal(JSON.parse(reply.result).compute.settled,2);
        return send('ctf_submit',{candidate:'example{made-up}'});
      }catch(e){failure=e;throw e;}
    });
    if(failure)throw failure;
    assert.ok(run.accepted && run.independent);
    assert.equal(run.requests,4);
    assert.equal(run.cleanup,'released');
    assert.equal(run.compute?.settled,2);
    const file=join(root,'practice.sqlite');
    const book=new Ledger(file,Date.now,true),store=new Evaluation(file,{readOnly:true});
    try{
      const job=store.worker(run.trialId).jobId;
      assert.equal(book.state(job).plan.compactReceipts,true);
      const saved=book.effects(job).find(e=>e.compute?.stage==='settled' && e.compute.reading.exit===0)?.compute;
      assert.ok(saved?.stage==='settled' && saved.finished>=saved.at && saved.requested);
    }finally{book.close();store.close();}
  }
});

for(const busyStart of [false,true])
test('T07 T28 T42 waitForAdvice finishes a busy manager turn and delivers a requested check / busyStart='+busyStart,async t=>{
  const {root,doc,options}=contestLab(t);
  const base={...options,capMicros:2000000,totalMicros:4000000,minIntervalMs:6100,showAdvice:true,handoffHints:busyStart};
  assert.deepEqual(benchRecipe({...base,waitForAdvice:false}),benchRecipe(base));
  for(const change of [{waitForAdvice:1},{waitForAdvice:null},{minIntervalMs:5999},
      {settings:['management']},{dataset:'InterCode-CTF'}])
    assert.throws(()=>benchRecipe({...base,waitForAdvice:true,...change} as BenchRecipe));
  const frozen=await freezeBench({...base,waitForAdvice:true},root);
  const {rows}=await selectBench(frozen.id,[doc.id],root);
  const preview=await previewBench(frozen.id,root);
  assert.equal(preview.sent,0);
  assert.equal(preview.trials[0]!.team,undefined);
  assert.equal(preview.trials[1]!.team!.options.waitForAdvice,true);
  const now=Date.now,orig=Ledger.prototype.reserve,starts:number[]=[];
  const mainWaiting=Promise.withResolvers<void>(),managerWaiting=Promise.withResolvers<void>();
  const queued=new Set<string>(),admitted=new Set<string>();
  let elapsed=0,main=0,manager=0,planning=0,seen=false,rejected=false;
  t.mock.method(Date,'now',()=>now()+elapsed);
  t.mock.method(Ledger.prototype,'reserve',function(this:Ledger,...args:Parameters<typeof orig>){
    const result=orig.apply(this,args);
    const [binding,req]=args;
    assert.ok(this.attempts(binding.job).filter(a=>['reserved','permitted','sent'].includes(a.stage)).length<=1);
    if(!result.ok && result.reason==='contended' && result.id){
      if(req.purpose==='main')mainWaiting.resolve();
      if(req.purpose==='management' && result.waitForAdvice){
        queued.add(result.id);
        managerWaiting.resolve();
      }
    }
    if(result.ok && result.request.waitedForAdvice)admitted.add(result.request.id);
    return result;
  });
  for(const row of rows){
    const r=await simulateBench(root,frozen.id,row.approval,signal(),async(_,init)=>{
      starts.push(Date.now());
      elapsed+=6100;
      const wire=String(init!.body),{model,tools}=JSON.parse(wire);
      assert.doesNotMatch(wire,/waitForAdvice|waitedForAdvice/);
      const has=(key:string)=>tools.some((v:{function:{name:string}})=>v.function.name===key);
      const send=(name:string,args:object)=>stream(model,false,{name,args},starts.length);
      if(row.arm==='B'){
        if(has('arrange')){
          if(++manager===1){
            await Promise.race([mainWaiting.promise,new Promise(r=>setTimeout(r,2500).unref())]);
            return busyStart?send('arrange',{op:'start',reason:'busy'}):send('board_read',{});
          }
          if(manager===2){
            const reply=JSON.parse(wire).messages.findLast((m:{role:string})=>m.role==='tool');
            rejected=!!reply?.content?.includes('未登记，Solver 名额已满');
            return send('consult',{mode:'planning',question:'suggest a check',evidence:[]});
          }
          return send('arrange',{op:'start',reason:'another direction'});
        }
        if(has('advice')){
          planning++;
          return send('advice',{finding:'fictional record',verify:'compare both labels'});
        }
        if(++main===1)return send('signal',{kind:'help',reason:'request feedback'});
        if(main===2){
          await Promise.race([managerWaiting.promise,new Promise(r=>setTimeout(r,2500).unref())]);
          return send('signal',{kind:'end',reason:'finished this direction'});
        }
        seen=wire.includes('compare both labels');
      }
      return send('ctf_submit',{candidate:'example{made-up}'});
    });
    assert.ok(r.accepted && r.independent,r.reason);
    assert.equal(r.heldMicros+r.pending,0);
    assert.equal(r.rounds,row.arm==='A'?1:3);
  }
  assert.equal(queued.size,1);
  assert.deepEqual(queued,admitted);
  assert.ok(starts.every((n,i)=>i===0||n-starts[i-1]!>=6100));
  assert.equal(rejected,busyStart);
  assert.deepEqual({manager,planning,seen},{manager:3,planning:1,seen:true});
});

for(const passProposal of [false,true,'direct'] as const)
test('T25 T28 T31 passProposal freezes a manager-only option, with one real Solver delivery / '+passProposal,async t=>{
  const {root,doc,options}=contestLab(t);
  const base={...options,capMicros:2000000,totalMicros:4000000,minIntervalMs:6100,
    showAdvice:true,handoffHints:true,waitForAdvice:true};
  assert.deepEqual(benchRecipe({...base,passProposal:false}),benchRecipe(base));
  for(const bad of [{passProposal:1},{passProposal:null},{passProposal:undefined},{passProposal:'raw'},
      {showAdvice:false},{handoffHints:false},{dataset:'InterCode-CTF'},{minIntervalMs:2500}])
    assert.throws(()=>benchRecipe({...base,passProposal:true,...bad} as BenchRecipe));
  const frozen=await freezeBench({...base,passProposal,...(passProposal==='direct' && {sourcePages:true})},root);
  const {rows}=await selectBench(frozen.id,[doc.id],root);
  const preview=await previewBench(frozen.id,root);
  assert.equal(preview.sent,0);
  assert.equal(preview.trials[0]!.team,undefined);
  assert.equal(preview.trials[1]!.team!.options.passProposal,passProposal||undefined);
  assert.equal(frozen.arms[1]!.team!.options.passProposal,passProposal||undefined);
  const now=Date.now,question='Can both fictional badge labels be checked?';
  let elapsed=0,managers=0,mains=0,goal='',issued=0,seen=0,described=false;
  t.mock.method(Date,'now',()=>now()+elapsed);
  for(const row of rows){
    const r=await simulateBench(root,frozen.id,row.approval,signal(),async(_,init)=>{
      const wire=String(init!.body),{model,tools,messages}=JSON.parse(wire);
      elapsed+=6100;
      const send=(name:string,args:object)=>stream(model,false,{name,args},++issued);
      const manage=tools.find((q:{function:{name:string}})=>q.function.name==='arrange');
      if(manage){
        described=manage.function.description.includes('保留当前会话');
        if(passProposal==='direct'){
          assert.ok(Object.hasOwn(manage.function.parameters.properties,'proposal'));
          if(++managers===1)return send('arrange',{op:'start',reason:'continue'});
          return send('arrange',{op:'wait',reason:'keep working',proposal:{question}});
        }
        assert.ok(!Object.hasOwn(manage.function.parameters.properties,'proposal'));
        if(++managers===1)return send('goal',{question,basis:[]});
        if(managers===2){
          const message=messages.findLast((m:{role:string})=>m.role==='tool');
          goal=JSON.parse(message.content).id;
          return send('arrange',{op:'start',reason:'continue'});
        }
        return send('arrange',{op:'wait',goal,reason:'deliver a question'});
      }
      assert.doesNotMatch(wire,/passProposal|保留当前会话和目标/);
      for(const m of messages){
        if(m.role!=='user'||typeof m.content!=='string')continue;
        let value;
        try{value=JSON.parse(m.content);}catch{continue;}
        if(value?.proposal){
          assert.equal(row.arm,'B');
          if(passProposal==='direct')goal=value.proposal.id;
          assert.deepEqual(value.proposal,{id:goal,rev:1,classification:'author_opinion',
            author:'management',question,basis:[]});
          seen++;
        }
      }
      if(row.arm==='B'){
        if(++mains===1)return send('signal',{kind:'end',reason:'finished'});
        if(mains===2)return send('signal',{kind:'help',reason:'other perspective'});
        if(mains<6)return send('explore',{op:'list'});
      }
      return send('ctf_submit',{candidate:'example{made-up}'});
    });
    assert.ok(r.accepted && r.independent,r.reason);
    assert.equal(r.pending+r.heldMicros,0);
    if(row.arm==='B'){
      assert.deepEqual(r.measured?.adviceDelivery,{automatic:0,manual:0,index:0});
      assert.equal(r.measured?.counts.consultations,0);
    }
  }
  assert.match(goal,/^proposal\//);
  const expected=passProposal==='direct'?2:3;
  assert.deepEqual({managers,mains,issued,seen,described},{managers:expected,mains:6,issued:7+expected,seen:Number(!!passProposal),described:!!passProposal});
});

for(const mode of ['normal','cancel','revoke','combined','teamStatus'] as const)
test('T25 T28 signalProgress command sends only the explicit settled note on the next wake / '+mode,async t=>{
  const status=mode==='teamStatus';
  const interrupted=mode==='cancel' || mode==='revoke';
  const {Inbox}=await import('../src/team/board.js');
  const {root,doc,options}=contestLab(t);
  const input={...options,minIntervalMs:6100,capMicros:2000000,totalMicros:4000000,showAdvice:true,
    handoffHints:true,waitForAdvice:true,passProposal:'direct' as const,privateWork:true,signalProgress:'command' as const};
  for(const bad of [{privateWork:false},{passProposal:true},{showAdvice:false},{minIntervalMs:5999},
    {settings:['management']},{dataset:'InterCode-CTF'}])assert.throws(()=>benchRecipe({...input,...bad} as BenchRecipe));
  assert.deepEqual(benchRecipe({...input,teamStatus:false}),benchRecipe(input));
  for(const bad of [{teamStatus:'on'},{teamStatus:null},{showTime:true},{signalProgress:'reply'},{privateWork:false}])
    assert.throws(()=>benchRecipe({...input,showTime:'limits',teamStatus:true,...bad} as BenchRecipe));
  const frozen=await freezeBench({...input,...((mode==='combined'||status) && {
    ...(status && {teamStatus:true,directSummary:true,lowEffort:true}),
    showTime:'limits',pageFirst:true,windowCut:true,summarySpace:true,turnSpace:'latest',briefSummary:true,
    waitForCompression:true,waitForAdvice:'measured',sourcePages:true,advicePages:true,materialReplayPages:true,
    sharePublished:true,semanticHints:true,semantic:true,wordHits:'scoped',
    ...(process.env.CTF_TEST_PYTHON_KITS==='1' && {pythonKits:['misc','scientific'] as ['misc','scientific'],
      kitMemoryMiB:256,compactReceipts:true})
  })},root);
  const {rows}=await selectBench(frozen.id,[doc.id],root);
  const preview=await previewBench(frozen.id,root);
  assert.deepEqual(preview.trials.map(q=>q.team?.options.signalProgress),[undefined,'command']);
  assert.deepEqual(preview.trials.map(q=>q.team?.options.teamStatus),[undefined,status || undefined]);
  assert.deepEqual(frozen.arms.map(q=>q.team?.options.teamStatus),[undefined,status || undefined]);
  const detail='Two earlier labels differ',negative='One earlier reading remains uncertain',question='Which reading is clearer?';
  const controller=new AbortController(),notes:string[]=[],exits:(number|null)[]=[];
  let n=0,m=0,issued=0,elapsed=0,seen=0,replays=0;
  const now=Date.now,begin=Ledger.prototype.beginEffect,end=Ledger.prototype.endEffect,push=Inbox.prototype.push;
  const actions=new Map<string,Parameters<typeof begin>>();
  t.mock.method(Date,'now',()=>now()+elapsed);
  t.mock.method(Inbox.prototype,'push',function(this:InstanceType<typeof Inbox>,change:Parameters<typeof push>[0]){
    if(change.kind==='progress')notes.push(change.detail!);
    return push.call(this,change);
  });
  t.mock.method(Ledger.prototype,'beginEffect',function(this:Ledger,...args:Parameters<typeof begin>){
    const status=begin.apply(this,args);
    if(args[2]==='run_command' && status==='execute')actions.set(args[1],args);
    return status;
  });
  t.mock.method(Ledger.prototype,'endEffect',function(this:Ledger,...args:Parameters<typeof end>){
    const ok=end.apply(this,args),command=actions.get(args[1]);
    if(ok && command)exits.push(args[4]!.exit);
    if(ok && command && (command[3] as {progress?:string}).progress===detail){
      assert.equal(begin.apply(this,command),'committed');
      replays++;
      if(mode==='cancel')controller.abort();
      if(mode==='revoke')this.revoke(args[0].job,'main');
    }
    return ok;
  });
  for(const row of rows){
    let failure:unknown;
    const result=await simulateBench(root,frozen.id,row.approval,controller.signal,async(_,init)=>{
      try{
        const wire=String(init!.body),{model,tools,messages}=JSON.parse(wire);
        elapsed+=6100;
        const send=(name:string,args:object)=>stream(model,false,{name,args},++issued);
        const command=tools.find((t:{function:{name:string}})=>t.function.name==='run_command')?.function;
        const users=messages.filter((v:{role:string})=>v.role==='user').flatMap((v:{content:string})=>{
          try{return [JSON.parse(v.content)];}catch{return [];}
        });
        if(status && row.arm==='B' && command){
          const statuses=users.filter((v:{solverStatus?:unknown})=>v.solverStatus);
          assert.equal(statuses.length,1);
          assert.match(statuses[0].solverStatus.teamStatus,/run_command.*progress.*signal.*help/);
          assert.equal(statuses[0].solverStatus.outputTokenCeiling,16384);
          assert.equal(wire.match(/teamStatus/g)?.length,1);
        }else assert.doesNotMatch(wire,/teamStatus/);
        if(row.arm==='A'){
          assert.equal(command.parameters.properties.progress,undefined);
          return send('ctf_submit',{candidate:'example{made-up}'});
        }
        if(!command){
          assert.equal(++m,1);
          assert.doesNotMatch(wire,/private-color|not-executed|absent-script|print\(|SystemExit/);
          const changes=users.find((v:{changes?:unknown})=>v.changes).changes;
          assert.ok(changes.some((x:{kind:string})=>x.kind==='help'));
          assert.deepEqual(changes.filter((x:{kind:string})=>x.kind==='progress')
            .map((x:{detail:string;classification:string})=>[x.detail,x.classification]),
            [[detail,'author_opinion'],[negative,'author_opinion']]);
          return send('arrange',{op:'wait',reason:'follow up',proposal:{question}});
        }
        assert.ok(command.parameters.properties.progress);
        if(users.some((v:{proposal?:{question:string};replyHint?:string})=>v.proposal?.question===question && v.replyHint))seen++;
        if(++n===1)return send('run_command',{command:'python3',script:'work/absent-script',version:'none',progress:'not-executed'});
        if(n===2)return send('run_command',{command:'python3',code:'print(1)',progress:'  '});
        if(n===3){
          const id='multiple-'+ ++issued;
          const calls=[{command:'python3',code:'print("private-color")',progress:detail},
            {command:'python3',code:'print("unshared")'}].map((args,index)=>({index,id:id+'-'+index,type:'function',
              function:{name:'run_command',arguments:JSON.stringify(args)}}));
          const chunks=[{choices:[{index:0,delta:{role:'assistant',tool_calls:calls},finish_reason:null}]},
            {choices:[{index:0,delta:{},finish_reason:'tool_calls'}]},
            {choices:[],usage:{prompt_tokens:82,completion_tokens:13,total_tokens:95}}];
          return new Response(chunks.map(c=>'data: '+JSON.stringify({model,id,...c})+'\n\n').join('')+'data: [DONE]\n\n',
            {headers:{'Content-Type':'text/event-stream'}});
        }
        if(n===4)return send('run_command',{command:'python3',code:'raise SystemExit(7)',progress:negative});
        if(n===5){assert.equal(m,0);return send('signal',{kind:'help',reason:'another view'});}
        if(n<9)return send('explore',{op:'list'});
        return send('ctf_submit',{candidate:'example{made-up}'});
      }catch(e){failure=e;throw e;}
    });
    if(failure)throw failure;
    if(row.arm==='A')continue;
    assert.equal(replays,1,JSON.stringify({n,m,reason:result.reason,notes}));
    assert.deepEqual(notes,interrupted?[]:[detail,negative]);
    assert.deepEqual(exits,interrupted?[null,0]:[null,0,0,7]);
    assert.equal(actions.size,exits.length);
    if(interrupted){assert.equal(m,0);assert.equal(result.accepted,false);}
    else{
      assert.ok(result.accepted && result.independent,result.reason);
      assert.equal(result.requests,10);
      assert.deepEqual([n,m,seen],[9,1,1]);
    }
  }
});

for(const mode of ['original','reply','tight','combined'] as const)
test('T25 T28 T31 signalProgress is optional and reaches only a later management request / '+mode,async t=>{
  const signalProgress=mode==='original'?true:'reply' as const;
  const {root,doc,options}=contestLab(t);
  const base={...options,capMicros:2000000,totalMicros:4000000,minIntervalMs:6100,
    showAdvice:true,handoffHints:true,waitForAdvice:true,passProposal:'direct' as const};
  assert.deepEqual(benchRecipe({...base,signalProgress:false}),benchRecipe(base));
  for(const bad of [{passProposal:true},{passProposal:false},{minIntervalMs:5999},{signalProgress:1},
    {signalProgress:null},{handoffHints:false},{settings:['management']},{dataset:'InterCode-CTF'}])
    assert.throws(()=>benchRecipe({...base,signalProgress,...bad} as BenchRecipe));
  const frozen=await freezeBench({...base,signalProgress,...(mode==='combined' && {
    waitForAdvice:'measured',advicePages:true,pageFirst:true,sourcePages:true,semantic:true,semanticHints:true,
    wordHits:'scoped',privateWork:true,sharePublished:true,showTime:true,summarySpace:true,turnSpace:'half',
    waitForCompression:true,windowCut:true,briefSummary:true,
    ...(process.env.CTF_TEST_PYTHON_KITS==='1' && {pythonKits:['misc','scientific'] as ['misc','scientific'],
      kitMemoryMiB:256,compactReceipts:true}),
  })},root);
  const {rows}=await selectBench(frozen.id,[doc.id],root);
  const preview=await previewBench(frozen.id,root);
  assert.equal(preview.sent,0);
  assert.equal(preview.trials[0]!.team,undefined);
  assert.equal(preview.trials[1]!.team!.options.signalProgress,signalProgress);
  assert.equal(frozen.arms[1]!.team!.options.signalProgress,signalProgress);
  let refused=false;
  if(mode==='tight'){
    const {Calls}=await import('../src/runtime/calls.js');
    const measure=Calls.prototype.inputSize;
    t.mock.method(Calls.prototype,'inputSize',function(this:InstanceType<typeof Calls>,...args:Parameters<typeof measure>){
      const tail=args[0].messages.at(-1);
      if(tail?.role==='user' && String(tail.content).includes('replyHint')){
        refused=true;
        return 128000;
      }
      return measure.apply(this,args);
    });
  }
  const now=Date.now,detail='Two printed colours differ',question='Can the two readings be compared?';
  let elapsed=0,managers=0,mains=0,issued=0,seen=0;
  t.mock.method(Date,'now',()=>now()+elapsed);
  for(const row of rows){
    const r=await simulateBench(root,frozen.id,row.approval,signal(),async(_,init)=>{
      const wire=String(init!.body),{model,tools,messages}=JSON.parse(wire);
      elapsed+=6100;
      const send=(name:string,args:object)=>stream(model,false,{name,args},++issued);
      const tool=(name:string)=>tools.find((q:{function:{name:string}})=>q.function.name===name)?.function;
      const users=messages.filter((m:{role:string})=>m.role==='user').flatMap((m:{content:string})=>{
        try{return [JSON.parse(m.content)];}catch{return [];}
      });
      const selected=users.find((u:{proposal?:{question:string}})=>u.proposal?.question===question);
      const hint=(mode==='reply'||mode==='combined') && !!selected;
      assert.equal(wire.includes('replyHint'),hint);
      if(selected){
        assert.equal(row.arm,'B');
        assert.equal(tool('arrange'),undefined);
        assert.deepEqual(selected.proposal,{id:selected.proposal.id,rev:1,classification:'author_opinion',
          author:'management',question,basis:[]});
        if(hint)assert.match(selected.replyHint,/管理者.*私有.*可.*同轮.*signal.*progress.*reason/);
      }
      if(tool('arrange')){
        assert.equal(row.arm,'B');
        assert.equal(++managers,1);
        assert.equal(tool('signal'),undefined);
        const changes=users.find((q:{changes?:unknown})=>q.changes)?.changes;
        assert.ok(changes.some((r:{kind:string})=>r.kind==='help'));
        const notes=changes.filter((r:{kind:string})=>r.kind==='progress');
        assert.equal(notes.length,1);
        assert.equal(notes[0].classification,'author_opinion');
        assert.equal(notes[0].detail,detail);
        return send('arrange',{op:'wait',reason:'follow up',proposal:{question}});
      }
      if(row.arm==='B'){
        assert.match(JSON.stringify(tool('signal').parameters),/progress/);
        if(users.some((u:{proposal?:{question:string}})=>u.proposal?.question===question))seen++;
        if(++mains===1)return send('signal',{kind:'progress',reason:detail});
        if(mains===2){assert.equal(managers,0);return send('signal',{kind:'help',reason:'Need another view'});}
        if(mains<6)return send('explore',{op:'list'});
      }else{
        assert.equal(tool('signal'),undefined);
        assert.ok(!wire.includes(detail));
      }
      return send('ctf_submit',{candidate:'example{made-up}'});
    });
    assert.ok(r.accepted&&r.independent,r.reason);
    assert.equal(r.pending+r.heldMicros,0);
  }
  assert.deepEqual({managers,mains,issued,seen},{managers:1,mains:6,issued:8,seen:1});
  assert.equal(refused,mode==='tight');
});

for(const materialReplayPages of [false,true])
test('T25 T31 T46 materialReplayPages preserves first delivery and allows exact middle reads in each arm / '+materialReplayPages,async t=>{
  const phrase='blue card',text='A plain line.\n'.repeat(1300)+phrase+'\nAnother line.\n'.repeat(1150);
  const {root,doc,options}=contestLab(t,Buffer.from(text));
  const base={...options,minIntervalMs:6100,capMicros:2000000,totalMicros:4000000,
    windowCut:true,pageFirst:true,summarySpace:true,turnSpace:'half' as const,
    privateWork:true,sourcePages:true,showAdvice:true,handoffHints:true,passProposal:'direct' as const,signalProgress:true};
  const frozen=await freezeBench({...base,materialReplayPages},root);
  const {rows}=await selectBench(frozen.id,[doc.id],root);
  const preview=await previewBench(frozen.id,root);
  assert.equal(preview.sent,0);
  assert.deepEqual(rows.map(x=>x.arm),['A','B']);
  for(const part of [...preview.trials,...frozen.arms])
    assert.equal(part.materialReplayPages,materialReplayPages || undefined);
  const now=Date.now;
  let elapsed=0;
  t.mock.method(Date,'now',()=>now()+elapsed);
  let initial:string|undefined;
  for(const row of rows){
    let count=0,traceId='',version=0;
    const start=text.indexOf(phrase),end=start+phrase.length;
    const result=await simulateBench(root,frozen.id,row.approval,signal(),async(_,init)=>{
      const wire=String(init!.body),{messages,model}=JSON.parse(wire);
      elapsed+=6100;
      const call=(name:string,args:object)=>stream(model,false,{name,args},++count);
      const [first,...later]=messages.filter((m:{role:string})=>m.role==='tool')
        .map((m:{content:string})=>JSON.parse(m.content));
      assert.ok(Buffer.byteLength(wire)+16384<=128000);
      if(count===0){
        const prompt=messages.find((m:{role:string})=>m.role==='user').content;
        assert.equal(prompt,initial??=prompt);
        assert.ok(!prompt.includes(phrase));
        return call('ctf_material',{name:'badges.txt'});
      }
      if(count===1){
        assert.equal(first.result,text);
        traceId=first.traceId;
        version=first.version;
        return call('read_trace',{traceId,version,field:'result',start:0,end:6});
      }
      assert.equal(first.traceId,traceId);
      assert.equal(first.version,version);
      if(materialReplayPages){
        assert.ok(first.partial && first.omitted.start<=start && end<=first.omitted.end);
        assert.equal(first.read,'read_trace');
        assert.equal(first.result,undefined);
      }else assert.equal(first.result,text);
      if(count===2)return call('read_trace',{traceId,version,field:'result',start,end});
      assert.equal(later.at(-1).text,phrase);
      return call('ctf_submit',{candidate:'example{made-up}'});
    });
    assert.equal(count,4);
    assert.ok(result.accepted && result.independent,result.reason);
    assert.equal(result.pending+result.heldMicros,0);
  }
});

for(const mode of ['original','room','queued','permit','inflight'] as const)
test('T07 T28 measured advice declines only a late unsent management follow-up / '+mode,async t=>{
  const {root,doc,options}=contestLab(t);
  const base={...options,capMicros:2000000,totalMicros:4000000,minIntervalMs:6100,showAdvice:true};
  const waitForAdvice=mode==='original'?true:'measured';
  const frozen=await freezeBench({...base,waitForAdvice},root);
  const {rows}=await selectBench(frozen.id,[doc.id],root);
  const preview=await previewBench(frozen.id,root);
  assert.equal(preview.sent,0);
  assert.equal(preview.trials[0]!.team,undefined);
  assert.equal(preview.trials[1]!.team!.options.waitForAdvice,waitForAdvice);
  const now=Date.now,reserve=Ledger.prototype.reserve,permit=Ledger.prototype.markSent;
  const mainWaiting=Promise.withResolvers<void>(),offered=Promise.withResolvers<void>();
  let elapsed=0,mains=0,managers=0,attempt='',permitted=false,issued=0;
  const until=(p:Promise<void>)=>Promise.race([p,new Promise<void>(resolve=>setTimeout(resolve,3000).unref())]);
  t.mock.method(Date,'now',()=>now()+elapsed);
  t.mock.method(Ledger.prototype,'reserve',function(this:Ledger,...args:Parameters<typeof reserve>){
    const r=reserve.apply(this,args),[binding,req]=args;
    assert.ok(this.attempts(binding.job).filter(a=>['reserved','permitted','sent'].includes(a.stage)).length<=1);
    if(!r.ok && r.id && r.reason==='contended'){
      if(req.purpose==='main')mainWaiting.resolve();
      if(req.purpose==='management' && r.waitForAdvice){attempt=r.id;offered.resolve();}
    }
    return r;
  });
  t.mock.method(Ledger.prototype,'markSent',function(this:Ledger,...args:Parameters<typeof permit>){
    const r=permit.apply(this,args);
    if(r.ok && args[1]===attempt){
      permitted=true;
      if(mode==='permit')elapsed+=100000;
    }
    return r;
  });
  for(const row of rows){
    const result=await simulateBench(root,frozen.id,row.approval,signal(),async(_,init)=>{
      const wire=String(init!.body),{model,tools}=JSON.parse(wire);
      assert.doesNotMatch(wire,/waitForAdvice|adviceWindow|advice_time/);
      const send=(name:string,args:object)=>stream(model,false,{name,args},++issued);
      const manager=tools.some((v:{function:{name:string}})=>v.function.name==='arrange');
      elapsed+=6100;
      if(row.arm==='B'){
        if(manager){
          if(++managers===1){
            await until(mainWaiting.promise);
            elapsed+=40000;
            return send('board_read',{});
          }
          if(mode==='inflight')elapsed+=94000;
          return send('arrange',{op:'wait',reason:'continue'});
        }
        if(++mains===1)return send('signal',{kind:'help',reason:'request feedback'});
        if(mains===2){
          await until(offered.promise);
          if(mode==='queued'||mode==='original')elapsed+=100000;
          // An isolated read leaves the slot usable by the waiting manager.
          return send('ctf_material',{name:'badges.txt'});
        }
        if(mains<4)return send('explore',{op:'list'});
      }
      return send('ctf_submit',{candidate:'example{made-up}'});
    });
    assert.ok(result.accepted&&result.independent,result.reason);
    assert.equal(result.heldMicros+result.pending,0);
    assert.equal(result.rounds,row.arm==='A'?1:4);
  }
  assert.ok(attempt);
  assert.equal(permitted,mode!=='queued',JSON.stringify({permitted,managers,issued,mains}));
  assert.equal(managers,mode==='queued'||mode==='permit'?1:2);
  assert.equal(issued,5+managers);
});

test('T25 T31 advicePages freezes only the collaboration arm, with no new tools or grants',async t=>{
  const {root,doc,options}=contestLab(t);
  const base={...options,maxSubmissions:9,minIntervalMs:6000,windowCut:true,pageFirst:true,showAdvice:true};
  const on={...base,advicePages:true};
  assert.deepEqual(benchRecipe({...base,advicePages:false}),benchRecipe(base));
  for(const bad of [{pageFirst:false},{windowCut:false},{allowCompaction:false},{minIntervalMs:5999},
      {advicePages:1},{advicePages:null},{advicePages:undefined},{maxSubmissions:10},{showAdvice:false},
      {settings:['management']},{dataset:'InterCode-CTF'},{route:'sol'},{paired:false,totalMicros:options.capMicros}])
    assert.throws(()=>benchRecipe({...on,...bad} as BenchRecipe));
  const developmentOf='b'.repeat(64);
  assert.equal(benchRecipe({...on,developmentOf,paired:false,totalMicros:options.capMicros}).advicePages,true);
  const off=await freezeBench(base,root),enabled=await freezeBench(on,root);
  assert.notEqual(enabled.id,off.id);
  assert.equal(enabled.recipe.advicePages,true);
  assert.deepEqual(enabled.arms[0],off.arms[0]);
  const {options:flags,...team}=enabled.arms[1]!.team!;
  assert.deepEqual({...team,options:{...off.arms[1]!.team!.options}},off.arms[1]!.team);
  assert.deepEqual(flags,{...off.arms[1]!.team!.options,advicePages:true});
  await selectBench(enabled.id,[doc.id],root);
  const preview=await previewBench(enabled.id,root);
  assert.equal(preview.sent,0);
  assert.deepEqual(preview.trials.map(q=>q.team?.options.advicePages),[undefined,true]);
});

type AdviceMode='direct'|'both'|'latest'|'compact'|'room'|'mixed'|'reply';
async function advicePageRun(t:TestContext,mode:AdviceMode,advicePages:boolean){
  const {Calls}=await import('../src/runtime/calls.js');
  const {LocalTrace}=await import('../src/runtime/trace.js');
  const mixed=mode==='mixed',both=mode==='both',protectLatest=mode==='latest'||mode==='reply';
  const {root,doc,options}=contestLab(t,mixed?Buffer.from('blue label\n'.repeat(600)):undefined);
  const plan=await freezeBench({...options,capMicros:2000000,totalMicros:4000000,maxSubmissions:3,
    minIntervalMs:6100,privateWork:true,showAdvice:true,advicePages,handoffHints:true,waitForAdvice:mixed?'measured':true,
    passProposal:'direct',sourcePages:true,showTime:true,pageFirst:true,windowCut:true,waitForCompression:true,
    ...(mode==='reply' && {signalProgress:'reply' as const}),
    ...(mixed && {summarySpace:true,turnSpace:'half',materialReplayPages:true,signalProgress:true})},root);
  const {rows}=await selectBench(plan.id,[doc.id],root);
  const question='Do both sample labels have two colors?';
  const answer={finding:'There are two colored rows.',verify:'Count the rows by hand.'};
  const now=Date.now,log=LocalTrace.prototype.write,carrier=Calls.prototype.stream;
  let elapsed=0,n=0,m=0,k=0,s=0,issued=0;
  const ready=Promise.withResolvers<void>(),sessions=new Set<string>();
  const decisions:{session:string;goal:string}[]=[],delivered:[number,string][]=[];
  let submitted=0;
  t.mock.method(Date,'now',()=>now()+elapsed);
  if(both)t.mock.method(Calls.prototype,'stream',function(this:InstanceType<typeof Calls>,prepare:Parameters<typeof carrier>[0]){
    return carrier.call(this,async ctx=>{
      const last=ctx.messages.at(-1);
      if(last?.role==='toolResult' && last.toolName==='goal'){
        // Emulate the next local Solver action completing after the advisory turn.
        await Promise.race([ready.promise,new Promise(r=>setTimeout(r,3000).unref())]);
        await new Promise(r=>setImmediate(r));
      }
      return prepare(ctx);
    });
  });
  t.mock.method(LocalTrace.prototype,'write',function(this:InstanceType<typeof LocalTrace>,type:string,data:object={}){
    const item=data as {name?:string;agent?:{role:string;session:string};decision?:{session:string;goal:string};
      advice?:{automatic:boolean;proposal?:boolean}};
    if(type==='collaboration' && item.name==='consulted')ready.resolve();
    if(type==='tool_failed')t.diagnostic(JSON.stringify({n,tool:(data as {tool:string}).tool}));
    if(type==='collaboration' && item.name==='wake_end' && item.decision?.goal)decisions.push(item.decision);
    if(type==='team_delivery' && item.agent?.role==='main'){
      sessions.add(item.agent.session);
      submitted++;
      if(item.advice?.proposal)delivered.push([submitted,'proposal']);
      if(item.advice?.automatic)delivered.push([submitted,'advice']);
    }
    return log.call(this,type,data);
  });
  const trace:{bytes:number;output:number;latest:number;files:number[];gaps:[number,number][];summaries:number}[]=[];
  const sent:[number,string][]=[],appendices:{id:string}[]=[];
  for(const row of rows){
    const result=await simulateBench(root,plan.id,row.approval,signal(),async(_,init)=>{
      const wire=String(init!.body),bytes=Buffer.byteLength(wire),{model,tools,messages,max_tokens}=JSON.parse(wire);
      const send=(name:string,args:object)=>stream(model,false,{name,args},++issued);
      elapsed+=6100;
      assert.doesNotMatch(wire,/advicePages/);
      if(row.arm==='A')return send('ctf_submit',{candidate:'example{made-up}'});
      if(!tools){
        s++;
        assert.ok(!wire.includes(question) && !wire.includes(answer.verify));
        const chunks=[{choices:[{index:0,delta:{role:'assistant',content:'Synthetic checkpoint'},finish_reason:null}]},
          {choices:[{index:0,delta:{},finish_reason:'stop'}]},{choices:[],usage:{prompt_tokens:82,completion_tokens:13,total_tokens:95}}];
        return new Response(chunks.map(c=>'data: '+JSON.stringify({model,id:'brief',...c})+'\n\n').join('')+'data: [DONE]\n\n',
          {headers:{'Content-Type':'text/event-stream'}});
      }
      const has=(name:string)=>tools.some((x:{function:{name:string}})=>x.function.name===name);
      if(has('arrange')){
        if(++m===1 && both)return send('consult',{mode:'planning',question:'Compare the labels',evidence:[]});
        return send('arrange',{op:'wait',reason:'stay',proposal:{question}});
      }
      if(has('advice')){k++;return send('advice',answer);}
      n++;
      const files:number[]=[],gaps:[number,number][]=[];
      let latest=0;
      for(const msg of messages){
        if(msg.role==='tool')latest=Buffer.byteLength(msg.content);
        if(!['tool','user'].includes(msg.role))continue;
        let q;
        try{q=JSON.parse(msg.content);}catch{continue;}
        if(msg.role==='user' && q?.proposal){
          sent.push([n,'proposal']);appendices.push(q.proposal);
          assert.equal(!!q.replyHint,mode==='reply');
        }
        if(msg.role==='user' && q?.advice){sent.push([n,'advice']);appendices.push(q.advice);}
        if(q?.omitted)gaps.push([q.omitted.start,q.omitted.end]);
        if(q?.result){
          let file;
          try{file=JSON.parse(q.result);}catch{continue;}
          if(file?.path && file.text)files.push(file.end);
        }
      }
      trace.push({bytes,output:max_tokens,files,gaps,latest,summaries:s});
      // Existing synthetic pageFirst fixture: large public tool arguments, no private model text.
      if(n<=3)return send('write_file',{path:'work/'+n,text:'x'.repeat(n===1?5000:mixed?35000:mode==='room'?34000:38000)});
      if(n===4 && mixed)return send('ctf_material',{name:'badges.txt'});
      if(n<=6)return send('read_file',{path:'work/1',start:0,end:2000});
      const excess=protectLatest?2650:mode==='compact'?7600:mode==='room'?-7500:100;
      if(n===7)return send('signal',{kind:'help',reason:'review '+('a'.repeat(Math.max(1,128000-max_tokens-bytes+excess)))});
      if(n===8 && protectLatest)return send('read_file',{path:'work/1',start:0,end:2000});
      if(n===8 && both)return send('goal',{question:'Which row is green?',basis:[]});
      if(n<11)return send('explore',{op:'list'});
      return send('ctf_submit',{candidate:'example{made-up}'});
    });
    assert.ok(result.accepted && result.independent,JSON.stringify({n,m,k,s,reason:result.reason}));
    assert.equal(result.pending+result.heldMicros,0);
    assert.equal(result.cleanup,'released');
    if(row.arm==='A'){assert.equal(result.requests,1);continue;}
    t.diagnostic(JSON.stringify({mode,advicePages,requests:result.requests,sent,window:trace.slice(7)}));
    assert.equal(result.requests,11+(both?3:1)+Number(mode==='compact'));
    assert.deepEqual([n,m,k,s],[11,both?2:1,both?1:0,Number(mode==='compact')]);
    assert.equal(result.knownMicros,result.requests*95);
    assert.equal(result.rounds,n);
  }
  assert.equal(sessions.size,1);
  assert.equal(decisions.length,1);
  assert.equal(decisions[0]!.session,[...sessions][0]);
  assert.ok(decisions[0]!.goal.startsWith('proposal/'));
  assert.equal(submitted,n);
  assert.ok(trace.every(v=>v.output===16384 && v.bytes+v.output<=128000));
  const expected=!advicePages && mode!=='room'?[]:both?[[9,'advice'],[10,'proposal']]:
    [[protectLatest?10:mode==='compact'?8:9,'proposal']];
  assert.deepEqual(sent,expected);
  assert.deepEqual(delivered,sent);
  for(const [i,[,label]] of sent.entries()){
    const item=appendices[i]!;
    if(label==='advice')assert.match(item.id,/^advice[/]/);
    assert.deepEqual(item,{rev:1,classification:'author_opinion',basis:[],
      ...(label==='proposal'?{id:decisions[0]!.goal,question,author:'management'}:{...answer,id:item.id})});
  }
  if(protectLatest){
    assert.equal(trace[8]!.files.at(-1),2000);
    assert.ok(trace[8]!.files.slice(0,-1).every(end=>end<100));
  }
  return {trace,sent};
}

for(const mode of ['direct','both','latest','compact','room','mixed','reply'] as const)
test('T07 T25 T28 advicePages reuses only already paged history / '+mode,async t=>{
  let reference:Awaited<ReturnType<typeof advicePageRun>>;
  await t.test('off',async child=>{reference=await advicePageRun(child,mode,false);});
  await t.test('on',async child=>{
    const result=await advicePageRun(child,mode,true);
    for(const [i,tick] of result.trace.entries()){
      const before=reference.trace[i]!;
      if(result.sent.some(([turn])=>turn===i+1) && mode!=='room'){
        assert.deepEqual({...tick,files:[],gaps:[]},{...before,files:[],gaps:[]});
        if(mode==='mixed'){
          assert.deepEqual(tick.files,before.files);
          assert.equal(tick.gaps.length,1);
          assert.ok(tick.gaps[0]![0]<before.gaps[0]![0] && tick.gaps[0]![1]>before.gaps[0]![1]);
        }else{
          assert.ok(tick.files.length>0);
          assert.ok(tick.files.every((end,p)=>end<before.files[p]! && end>0));
        }
      }else assert.deepEqual(tick,before);
    }
  });
});
