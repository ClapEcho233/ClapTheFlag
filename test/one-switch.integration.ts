import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { Evaluation } from '../src/evaluation.js';
import { benchRecipe, benchReport, freezeBench, previewBench, selectBench, type BenchRecipe } from '../src/experiment/bench.js';
import { stream } from '../src/experiment/rehearse.js';
import { simulateBench } from '../src/provider/check.js';
import { Ledger } from '../src/runtime/ledger.js';

function fixture(t:TestContext) {
  const root=realpathSync(mkdtempSync(join(tmpdir(),'one-switch-')));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const file=join(root,'practice.sqlite'),dir=join(root,'fixtures');
  writeFileSync(file,'',{mode:0o600});
  new Evaluation(file).close();
  new Ledger(file).close();
  mkdirSync(dir,{mode:0o700});
  const id='imaginary-grid',raw=Buffer.from('width 3, height 5, value 4\n');
  const candidate='example{sixty}';
  const record={id,event:'Imaginary',year:2024,category:'misc',points:null,title:'Grid',
    description:'Sum the pixels in the drawing.',format:'example',repo:'example/grids',
    commit:'a'.repeat(40),metadata:'grid/chall.yaml',metadataGit:'b'.repeat(40),path:'grid/dimensions.txt',
    assetGit:createHash('sha1').update('blob '+raw.length+'\0').update(raw).digest('hex'),
    bytes:raw.length,sha256:createHash('sha256').update(raw).digest('hex'),
    expected:createHash('sha256').update(candidate).digest('hex')};
  writeFileSync(join(dir,'catalog.json'),JSON.stringify([record]),{mode:0o600});
  writeFileSync(join(dir,id+'.asset'),raw,{mode:0o600});
  return {root,id,candidate};
}

for(const scenario of ['continue','late','end','budget'] as const)
test('T07 T25 T28 T31 T42 T49 solverRotation once / '+scenario,async t=>{
  const {root,id,candidate}=fixture(t);
  const kits=scenario==='continue' && process.env.CTF_TEST_PYTHON_KITS==='1';
  const capMicros=scenario==='budget'?50000:4000000;
  const base:BenchRecipe={dataset:'Contest-CTF',route:'raccoon',settings:['collaboration'],paired:true,
    capMicros,totalMicros:2*capMicros,expires:Date.now()+3600000,minIntervalMs:6100,maxSubmissions:3,
    allowCompaction:true,windowCut:true,pageFirst:true,privateWork:true,sharePublished:true,
    ...(kits && {pythonKits:['misc','scientific'],kitMemoryMiB:256,compactReceipts:true})};
  assert.deepEqual(benchRecipe({...base,solverRotation:false}),benchRecipe(base));
  const spec:BenchRecipe={...base,solverRotation:'once'};
  for(const change of [{minIntervalMs:5999},{privateWork:false},{sharePublished:false},{reviewSec:30},
      {pageFirst:false},{showAdvice:true},{perspective:true},{handoffHints:true}])
    assert.throws(()=>benchRecipe({...spec,...change}));
  const f=await freezeBench(spec,root);
  const {rows}=await selectBench(f.id,[id],root);
  const preview=await previewBench(f.id,root);
  assert.equal(preview.sent,0);
  assert.equal(preview.recipe.solverRotation,'once');
  assert.equal(preview.trials[0]!.team,undefined);
  const b=preview.trials[1]!;
  assert.equal(b.team!.options.solverRotation,'once');
  assert.deepEqual(b.team!.rotation,{seconds:[300],windowSec:180,branches:2});
  assert.deepEqual(f.arms[1]!.team,b.team);
  assert.deepEqual(f.arms[1]!.purposes,f.arms[0]!.purposes);
  assert.deepEqual(b.tools,[...preview.trials[0]!.tools,'publish_file','published_files']);
  for(const key of ['build','model','seconds','privateWork','pythonKits','price','compaction','cleanRoomRetries'] as const)
    assert.deepEqual(b[key],preview.trials[0]![key]);
  let elapsed=0,n=0,used=0,billed=0,failure:unknown;
  const now=Date.now;
  t.mock.method(Date,'now',()=>now()+elapsed);
  const signal=()=>AbortSignal.timeout(60000);
  const a=await simulateBench(root,f.id,rows[0]!.approval,signal(),async(_,init)=>{
    elapsed+=6100;
    return stream(JSON.parse(String(init!.body)).model,false,{name:'ctf_submit',args:{candidate}},1);
  });
  assert.ok(a.accepted && a.independent);
  const result=await simulateBench(root,f.id,rows[1]!.approval,signal(),async(_,init)=>{
    try {
      const {model,messages,max_tokens}=JSON.parse(String(init!.body));
      const wire=JSON.stringify(messages);
      const send=(name:string,args:object)=>{billed+=95;return stream(model,false,{name,args},n);};
      const compute=(label:string)=>kits?send('run_command',{command:'python3',
        code:'import numpy as np\nfrom PIL import Image\nprint("'+label+'",np.asarray(Image.new("L",(3,5),4)).sum())'}):
        send('ask_memory',{query:label});
      const check=(label:string)=>{
        assert.ok(wire.includes(label));
        if(!kits)return;
        const reply=JSON.parse(messages.findLast((m:{role:string})=>m.role==='tool').content);
        assert.equal(reply.exit,0);
        assert.equal(reply.result.trim(),label+' 60');
        const {record,budget}=reply.compute;
        assert.deepEqual(record.effective,{cpuSeconds:4,memoryBytes:256<<20});
        assert.ok(record.reading.cpuMicros>0);
        used+=record.reading.cpuMicros;
        assert.equal(budget.remainingCpuMicros,900e6-used);
      };
      elapsed+=6100;
      n++;
      assert.ok(n<=5);
      if(scenario==='late'){
        if(n===1){elapsed+=605000;return compute('first-only');}
        check('first-only');
        return send('ctf_submit',{candidate});
      }
      if(scenario==='continue' && n===1)return compute('first-only');
      if(n===(scenario==='continue'?2:1)){
        if(scenario==='continue')check('first-only');
        elapsed+=300000;
        return send('ctf_submit',{candidate:'example{rejected}'});
      }
      assert.doesNotMatch(wire,/first-only|example\{rejected\}/);
      if(scenario==='continue'){
        if(n===3){
          // The second session's tool result lands inside D's return window.
          elapsed+=300000;
          return compute('second-only');
        }
        check('second-only');
        return send('ctf_submit',{candidate});
      }
      if(n===2)elapsed+=300000;
      const end=scenario==='end',output=end?13:Math.max(1,max_tokens-1);
      billed+=82+output;
      const call={index:0,id:'synthetic-'+n,type:'function',function:{name:'ask_memory',arguments:'{"query":"grid"}'}};
      const chunks=[
        {choices:[{index:0,delta:{role:'assistant',...(end?{content:'Finished.'}:{tool_calls:[call]})},finish_reason:null}]},
        {choices:[{index:0,delta:{},finish_reason:end?'stop':'tool_calls'}]},
        {choices:[],usage:{prompt_tokens:82,completion_tokens:output,total_tokens:82+output}}];
      return new Response(chunks.map(c=>'data: '+JSON.stringify({model,id:'fixture-'+n,...c})+'\n\n').join('')+'data: [DONE]\n\n',
        {headers:{'Content-Type':'text/event-stream'}});
    }catch(e){failure=e;throw e;}
  });
  if(failure)throw failure;
  assert.equal(result.cleanup,'released');
  assert.equal(result.pending+result.heldMicros,0);
  assert.equal(result.requests,n);
  assert.equal(result.rounds,n);
  assert.equal(result.knownMicros,billed);
  assert.ok(billed<=capMicros);
  assert.equal(result.submissions,scenario==='continue'?2:1);
  assert.equal(result.collaboration?.workers,1);
  assert.equal(result.collaboration?.continued,scenario==='late'?0:1);
  assert.equal(result.collaboration?.resumes,0);
  assert.equal(result.collaboration?.managementWakes,0);
  assert.equal(result.collaboration?.consultations,0);
  assert.equal(result.accepted,scenario==='continue'||scenario==='late');
  if(scenario==='budget')assert.equal(result.reason,'budget_exhausted');
  else assert.equal(n,scenario==='continue'?4:2);
  if(scenario==='end')assert.equal(result.outcome,'unsolved');
  if(scenario!=='continue')return;
  assert.ok(result.independent);
  if(kits){
    assert.equal(result.compute?.settled,2);
    assert.equal(result.compute?.usedCpuMicros,used);
  }
  assert.equal(benchReport(f.id,root).comparison?.both,1);
  for(const developmentOrder of ['AB','BA'] as const){
    const dev=await freezeBench({...spec,developmentOf:f.id,developmentOrder},root);
    const selected=await selectBench(dev.id,[id],root);
    assert.equal(selected.rows.map(r=>r.arm).join(''),developmentOrder);
    const pre=await previewBench(dev.id,root);
    assert.equal(pre.sent,0);
    for(const trial of pre.trials)assert.deepEqual(trial.team,trial.arm==='B'?b.team:undefined);
  }
});
