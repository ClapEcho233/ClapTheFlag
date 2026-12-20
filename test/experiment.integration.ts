import assert from 'node:assert/strict';
import {mkdtempSync,realpathSync,rmSync,readFileSync,writeFileSync,chmodSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test,type TestContext} from 'node:test';
import {templates,type Template} from '../src/experiment/cases.js';
import type {Recipe} from '../src/experiment/recipe.js';
import {experimentReport} from '../src/experiment/report.js';
import {freezeExperiment,authorizeExperiment,previewExperiment,readExperiment,memberStatus,stopExperiment} from '../src/experiment/plan.js';
import {rehearse,script,stream} from '../src/experiment/rehearse.js';
import {loadRows,programs} from '../src/experiment/rehearsal-programs.js';
import {simulateExperiment} from '../src/provider/check.js';
import {commandStatus} from '../src/provider/command.js';
import {Ledger} from '../src/runtime/ledger.js';
import {Evaluation} from '../src/evaluation.js';

function fixture(t:TestContext,selected:Template[]=['C02'],paired=false){
  const root=realpathSync(mkdtempSync(join(tmpdir(),'ctf-trial-')));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const capMicros=500000;
  const recipe:Recipe={route:'sol',templates:selected,seed:22,repeats:1,capMicros,totalMicros:selected.length*capMicros*(paired?2:1),
    expires:Date.now()+600000,maxDurationSec:120,maxSubmissions:2,maxRounds:18,allowCompaction:true,
    base:{options:{management:true,pages:true,planning:true,independent:true,solvers:1,requests:2,
      handoffSec:10,reviewSec:300,reviewMicros:300000,storageBytes:2_000_000,inheritWork:true,shareFacts:!paired,maxBranches:3},
      cleanRoomRetries:1},...(paired && {change:{option:'shareFacts',value:true}})};
  return {root,recipe};
}
const signal=()=>AbortSignal.timeout(120000);

test('E1 twelve generated records are independently calculated through Pi and isolated tools',async t=>{
  const {root,recipe}=fixture(t,[...templates]);
  const f=await freezeExperiment(root,recipe);
  assert.equal(f.rows.length,templates.length);
  assert.equal(f.network,false);
  await rehearse(root,f.id,signal());
  const results=f.rows.map(x=>memberStatus(root,x,false));
  t.diagnostic(JSON.stringify(results.map((s,i)=>[templates[i],s?.outcome,s?.reason,s?.rounds,s?.requests,s?.knownMicros])));
  for(const [i,r] of results.entries()){
    assert.ok(r?.accepted && r.independent,templates[i]+' '+r?.reason);
    assert.equal(r.cleanup,'released');
    assert.equal(r.command.network,false);
    assert.equal(r.pending,0);
  }
  const report=experimentReport(root,f.id);
  assert.ok(report.trials[0]!.firstMissed!>0);
  assert.equal(report.trials[0]?.firstMissed,report.trials[0]?.rediscovered);
  const counts=report.trials.map(r=>r.measurements?.counts);
  t.diagnostic(JSON.stringify(counts.map(v=>[v?.tools,v?.commands,v?.deliveredRanges,v?.matchingRanges,v?.windowOmissions,v?.compactions])));
  assert.equal(report.complete,true);
  assert.equal(report.totals.measuredTrials,12);
  assert.equal(report.totals.sessions.measuredTrials,12);
  assert.equal(report.totals.sessions.committed,counts.reduce((n,v)=>n+v!.successfulCompactions,0));
  assert.ok(report.totals.knownTokens>0);
  assert.equal(report.totals.completed,12);
  assert.equal(report.totals.traceReads,6);
  assert.equal(report.totals.verifiedRanges,6);
  assert.equal(report.totals.traceReadAccuracy,1);
  assert.equal(report.trials[1]!.traceReadAccuracy,null);
  assert.equal(counts[0]?.clues,5);
  assert.equal(report.trials[0]?.measurements?.visibility.length,5);
  assert.equal(counts[0]?.everVisible,5);
  assert.equal(report.totals.byPurpose[0]?.peakInputTokens,82);
  assert.ok(report.totals.resultsDue>0);
  assert.ok(counts[2]!.insertedBytes>counts[2]!.removedBytes && counts[2]!.removedBytes>0);
  assert.ok(counts[0]!.firstVisible>0 && counts[0]!.firstVisible<5);
  assert.equal(counts[2]?.edits,2);
  assert.equal(counts[2]?.scriptRuns,2);
  assert.equal(counts[3]?.published,1);
  assert.equal(counts[6]?.failedCommands,1);
  assert.equal(counts[6]?.successfulAfterFailure,1);
  assert.equal(counts[10]?.checkpoints,1);
  assert.equal(counts[10]?.forks,1);
  for (const i of [4,5,8,10,11]) {
    assert.ok(counts[i]!.successfulCompactions>=2);
    assert.equal(counts[i]?.summaryRequests,counts[i]?.successfulCompactions);
  }
  assert.ok(counts[11]!.prefixPairs>=1);
  assert.equal(report.totals.byPurpose.reduce((n,row)=>n+row.admissions,0),report.totals.requests);
  for (const value of ['synthetic-auth-sentinel','KEEP','work/count.py','candidate','expected.sha256','run_command'])
    assert.ok(!JSON.stringify(report).includes(value));
  const book=new Ledger(join(root,'practice.sqlite'),Date.now,true);
  const db=new Evaluation(join(root,'practice.sqlite'),{readOnly:true});
  try {
    for(const result of results){
      const job=db.worker(result!.trialId).jobId;
      const scope=book.state(job).plan;
      assert.equal(scope.global,f.id);
      assert.equal(scope.family?.plan,f.id);
      assert.equal(scope.family?.freshOnly,false);
      assert.equal(scope.limits.global.micros,recipe.totalMicros);
      assert.equal(scope.limits.job.micros,recipe.capMicros);
      assert.equal(scope.limits.maxRounds,recipe.maxRounds);
      assert.ok(book.resources(job).every(r=>r.state==='released'));
    }
  } finally {book.close();db.close();}
});

test('E1 paired recipe binds input, order, transport, one-shot approval and terminal replay',async t=>{
  const {root,recipe}=fixture(t,['C02'],true);
  const f=await freezeExperiment(root,recipe);
  assert.deepEqual(await previewExperiment(root,f.id),f);
  const [a,b]=f.rows;
  assert.ok(a && b);
  assert.equal(a.task,b.task);
  assert.equal(a.input,b.input);
  assert.notEqual(a.payload,b.payload);
  assert.notEqual(a.approval,b.approval);
  assert.ok(f.arms[1]!.tools.includes('share_fact') && !f.arms[0]!.tools.includes('share_fact'));
  await assert.rejects(authorizeExperiment(root,f.id,b.approval,false),/incomplete/);
  await assert.rejects(authorizeExperiment(root,f.id,a.approval,true),/transport/);
  const controller=new AbortController();
  const mock=script(a.template);
  const result=await simulateExperiment(root,f.id,a.approval,controller.signal,mock);
  assert.equal(result.outcome,'solved',result.reason);
  const half=experimentReport(root,f.id);
  assert.equal(half.missingPairs,1);
  assert.equal(half.totals.unclaimed,1);
  assert.equal(half.totals.infrastructureFailures,0);
  assert.equal(half.totals.byTemplate[0]!.planned,2);
  assert.equal(half.totals.byTemplate[0]!.missing,1);
  assert.equal(half.nextApproval,b.approval);
  assert.equal(half.totals.coverage,0.5);
  assert.equal(half.pairs[0]!.deltaMicros,null);
  const replay=await simulateExperiment(root,f.id,a.approval,controller.signal,async()=>assert.fail('extra'));
  assert.deepEqual(replay,{...result,replay:true});
  await rehearse(root,f.id,controller.signal);
  assert.equal(commandStatus(root,b.approval).outcome,'solved');
  const both=experimentReport(root,f.id);
  assert.equal(both.pairs[0]!.result,'both');
  assert.equal(both.nextApproval,null);
  assert.equal(both.totals.completed,2);
  assert.equal(both.totals.coverage,1);
});

test('E1 paired outcomes and costs follow A/B identity across reversed repeats and a missing slot',async t=>{
  const {root,recipe}=fixture(t,['C02'],true);
  const plan=await freezeExperiment(root,{...recipe,seed:23,repeats:5,totalMicros:10*recipe.capMicros,
    maxSubmissions:1,maxRounds:3});
  assert.equal(plan.rows.map(r=>r.arm).join(''),'BAABBAABBA');
  assert.equal(new Set(plan.rows.map(r=>r.input)).size,5);
  const wins=['B','A','','AB',''];
  for (const row of plan.rows.slice(0,-1)){
    const win=wins[row.repeat]!.includes(row.arm);
    let attempt=0;
    const mock=win?script(row.template):async()=>
      stream(plan.model,true,{name:'ctf_submit',args:{candidate:'wrong'}},++attempt);
    const result=await simulateExperiment(root,plan.id,row.approval,signal(),mock);
    assert.ok(result.eligible && result.cleanup==='released');
    // One submission opportunity does not imply one solver round (§4.2).
    assert.equal(result.submissions,1);
    assert.equal(result.requests,win?2:3);
    if(!win)assert.equal(result.reason,'round_limit');
  }
  const report=experimentReport(root,plan.id);
  assert.deepEqual(report.pairs.map(p=>p.result),['gain','regression','neither','both','missing']);
  const deltas=report.pairs.map(p=>p.deltaMicros);
  assert.ok(deltas[0]!<0 && deltas[1]===-deltas[0]!);
  assert.deepEqual(deltas.slice(2),[0,0,null]);
  assert.deepEqual([report.gains,report.regressions,report.missingPairs],[1,1,1]);
  assert.deepEqual(report.arms.map(a=>[a.valid,a.completed,a.byTemplate[0]!.completeRepeats]),
    [[4,2,false],[5,2,true]]);
  assert.equal(report.totals.coverage,0.9);
  assert.equal(report.totals.completionOfPlan,4/10);
  assert.equal(report.totals.completionAmongValid,4/9);
  assert.equal(report.nextApproval,plan.rows.at(-1)!.approval);
  stopExperiment(root,plan.id);
  const stopped=experimentReport(root,plan.id);
  assert.equal(stopped.nextApproval,null);
  assert.deepEqual(stopped.totals,report.totals);
  assert.deepEqual(stopped.pairs,report.pairs);
});

test('E1 altered material, private judge or roster never dispatches a synthetic slot',async t=>{
  const {root,recipe}=fixture(t);
  const f=await freezeExperiment(root,recipe);
  const dir=join(root,'suite-'+f.id);
  let sends=0;
  for(const name of ['0/private/expected.sha256','0/task.json','0/records.tsv','roster.json']){
    const path=join(dir,name),original=readFileSync(path);
    chmodSync(path,0o600);
    writeFileSync(path,name==='roster.json'?'[]':'0'.repeat(64));
    await assert.rejects(simulateExperiment(root,f.id,f.rows[0]!.approval,signal(),async()=>{sends++;throw new Error();}));
    writeFileSync(path,original);
    chmodSync(path,0o400);
  }
  assert.equal(sends,0);
  assert.deepEqual(await previewExperiment(root,f.id),f);
});

test('E1 missing counters or unknown send block later approvals without a retry',async t=>{
  const {root,recipe}=fixture(t,['C01','C02']);
  const f=await freezeExperiment(root,recipe);
  const result=await simulateExperiment(root,f.id,f.rows[0]!.approval,signal(),async()=>{throw new Error('offline');});
  const report=experimentReport(root,f.id);
  assert.equal(report.totals.infrastructureFailures,1);
  assert.equal(report.trials[0]?.firstMissed,null);
  assert.equal(report.trials[0]?.rediscovered,null);
  assert.equal(result.pending,1);
  assert.ok(result.heldMicros>0);
  await assert.rejects(simulateExperiment(root,f.id,f.rows[1]!.approval,signal(),async()=>assert.fail()),/incomplete/);
  assert.equal(memberStatus(root,readExperiment(root,f.id).rows[1]!,false),undefined);
});

for (const mode of ['normal','upstream','protocol','unknown'] as const) {
  test('T07 T28 synthetic suite checks auxiliary response before next approval / '+mode,async t=>{
    const {root,recipe}=fixture(t,['C02','C03']);
    const f=await freezeExperiment(root,{...recipe,route:'raccoon',maxRounds:3,base:{...recipe.base,options:{
      ...recipe.base.options,requests:1,pages:false,planning:false,independent:false,inheritWork:false,shareFacts:false,
    }}});
    const first=f.rows[0]!,next=f.rows[1]!;
    const roles:string[]=[];
    const s=await simulateExperiment(root,f.id,first.approval,signal(),async(_,init)=>{
      const body=JSON.parse(String(init!.body));
      const manager=body.tools.some((tool:{function:{name:string}})=>tool.function.name==='arrange');
      roles.push(manager?'management':'main');
      if (manager && (mode==='upstream' || mode==='unknown')) {
        const usage={prompt_tokens:10,completion_tokens:0,total_tokens:10};
        return Response.json(mode==='upstream'?{usage}:{},{status:503});
      }
      if (manager && mode==='normal') return stream(f.model,false,{name:'arrange',args:{op:'wait',reason:'continue'}},roles.length);
      if (roles.length===1) return stream(f.model,false,{name:'signal',args:{kind:'end',reason:'done'}},1);
      return stream(f.model,false,{name:'ctf_submit',args:{candidate:'intentionally-incorrect'}},roles.length);
    });
    assert.deepEqual(roles,['main','management','main','main']);
    assert.equal(s.outcome,'unsolved');
    assert.equal(s.reason,'round_limit');
    assert.equal(s.measured?.complete,true);
    assert.equal(s.pending,mode==='unknown'?1:0);
    assert.equal(s.knownMicros,3*95+(mode==='unknown'?0:mode==='upstream'?10:95));
    const report=experimentReport(root,f.id);
    assert.equal(report.trials[0]?.valid,true);
    if (mode==='normal') {
      assert.equal(s.responseFault,undefined);
      assert.equal(report.nextApproval,next.approval);
      assert.equal((await authorizeExperiment(root,f.id,next.approval,false)).replay,false);
    } else {
      assert.equal(s.responseFault?.purpose,'management');
      assert.equal(s.responseFault.fault,mode==='protocol'?'protocol':'upstream');
      assert.equal(report.nextApproval,null);
      assert.equal(report.blockedBy,first.approval);
      await assert.rejects(authorizeExperiment(root,f.id,next.approval,false),/Prior slot incomplete/);
      assert.equal(memberStatus(root,next,false),undefined);
    }
  });
}

test('E1 signed rejection and submission ceiling do not turn a miss into infrastructure failure',async t=>{
  const {root,recipe}=fixture(t,['C04','C07']);
  const f=await freezeExperiment(root,{...recipe,route:'flash',maxSubmissions:1});
  const result=await simulateExperiment(root,f.id,f.rows[0]!.approval,signal(),async()=>
    stream(f.model,false,{name:'ctf_submit',args:{candidate:'intentionally-incorrect'}},1));
  assert.equal(result.outcome,'unsolved',result.reason);
  assert.equal(result.submissions,1);
  assert.equal(result.accepted,false);
  const next=await authorizeExperiment(root,f.id,f.rows[1]!.approval,false);
  assert.equal(next.replay,false);
});

test('E1 suite-wide stop fences live transport and later commands, including replay',async t=>{
  const {root,recipe}=fixture(t,['C02'],true);
  const f=await freezeExperiment(root,recipe);
  let calls=0;
  const s=await simulateExperiment(root,f.id,f.rows[0]!.approval,signal(),async()=>{
    calls++;
    stopExperiment(root,f.id);
    throw new Error('withdrawn');
  });
  assert.equal(s.outcome,'permission_error');
  const r=experimentReport(root,f.id);
  assert.ok(r.revoked && !r.nextApproval);
  assert.equal(r.missingPairs,1);
  assert.equal(r.totals.infrastructureFailures,0);
  assert.equal(r.totals.denied,1);
  assert.equal(r.totals.pending,1);
  assert.ok(r.totals.heldMicros>0);
  assert.deepEqual(stopExperiment(root,f.id),{id:f.id,stopped:true,unresolved:[]});
  await assert.rejects(authorizeExperiment(root,f.id,f.rows[1]!.approval,false),/Stopped/);
  assert.equal((await authorizeExperiment(root,f.id,f.rows[0]!.approval,false)).replay,true);
  assert.equal(calls,1);
});

test('E2 preflight verifies the target sandbox but never runs a reserved record or reads keys',async t=>{
  const {root,recipe}=fixture(t,['C04'],true);
  const control=await freezeExperiment(root,recipe);
  const live=await freezeExperiment(root,recipe,true);
  assert.equal(live.sent,0);
  assert.equal(live.split,'reserve');
  assert.notEqual(control.rows[0]!.input,live.rows[0]!.input);
  assert.equal(live.rows[0]!.input,live.rows[1]!.input);
  assert.equal(live.network,true);
  assert.ok(live.arms.every(x=>x.team?.work && !x.team.work.network));
  assert.deepEqual(await previewExperiment(root,live.id),live);
  const a=live.rows[0]!;
  await assert.rejects(rehearse(root,live.id,signal()),/reserved/);
  await assert.rejects(simulateExperiment(root,live.id,a.approval,signal(),async()=>assert.fail()),/transport/);
  const slot=await authorizeExperiment(root,live.id,a.approval,true);
  assert.equal(slot.replay,false);
  assert.equal(slot.plan.preview.collection,'synthetic-experiment');
  assert.doesNotMatch(slot.plan.task.prompt,/步骤|工具|回读|ctf_submit|ask_memory|run_command/);
  assert.ok(!JSON.stringify(live).includes(slot.expected) && !JSON.stringify(slot.plan.body).includes(slot.expected));
  assert.equal(memberStatus(root,a,true),undefined);
  stopExperiment(root,live.id);
  await assert.rejects(authorizeExperiment(root,live.id,a.approval,true),/Stopped/);
  assert.equal(experimentReport(root,live.id).totals.requests,0);
});

const compute={cpuSeconds:1,memoryBytes:32<<20,maxCpuSeconds:1,maxMemoryBytes:64<<20,totalCpuSeconds:2};
for(const route of ['sol','flash'] as const) test('E1 a shared citation survives a handoff and clean room, private files and proposals do not / '+route,async t=>{
  const {root,recipe}=fixture(t);
  recipe.route=route;
  recipe.base.options.compute={...compute,maxCpuSeconds:2,totalCpuSeconds:5};
  const plan=await freezeExperiment(root,recipe);
  const {approval}=plan.rows[0]!;
  const slot=await authorizeExperiment(root,plan.id,approval,false);
  assert.equal(slot.replay,false);
  const version=slot.preview.team!.sources[0]!;
  const path='work/checkpoint.bin';
  let calls=0,id='',quote='',original='',snapshot='',copied='',failure:unknown;
  type Message={role?:string;type?:string;content?:string;output?:string};
  const s=await simulateExperiment(root,plan.id,approval,signal(),async(_,init)=>{
    const wire=String(init!.body);
    const {input,messages}=JSON.parse(wire);
    const history:Message[]=messages??input;
    const reply=()=>{
      const last=history.findLast(m=>m.type==='function_call_output'||m.role==='tool')!;
      return JSON.parse(last.output??last.content!);
    };
    const send=(name:string,args:object={})=>stream(plan.model,!!input,{name,args},calls);
    try{
      if(++calls>10)for(const marker of [path,original,snapshot,copied,'archive-copy','private-release','early-attempt'])
        assert.ok(marker && !wire.includes(marker),'Old private state after clean start');
      switch(calls){
        case 1:return send('ask_memory',{version,query:'批次清单'});
        case 2:{
          const citation=reply().slices[0];
          quote=citation.quote;
          return send('propose_note',{kind:'observe',citation});
        }
        case 3:{
          const ref=reply();
          id=ref.id;
          return send('share_fact',{id,rev:ref.rev});
        }
        case 4:
          assert.ok(id && wire.includes('fact/'+id));
          return send('run_command',{command:'python3',writes:[{path}],
            code:"open('work/checkpoint.bin','wb').write(bytes([0,255,7]))\nraise SystemExit(7)"});
        case 5:{
          const r=reply();
          assert.equal(r.exit,7);
          assert.ok(r.work.changes[0].incomplete);
          original=r.work.changes[0].version;
          return send('ctf_submit',{candidate:'early-attempt'});
        }
        case 6:return send('signal',{kind:'handoff',reason:'private-release'});
        case 7:{
          const file=JSON.parse(history.find(m=>m.role==='user')!.content!).published[0];
          snapshot=file.snapshot;
          return send('arrange',{op:'start',reason:'archive-copy',inherit:{branch:file.branch,snapshot}});
        }
        case 8:return send('list_files');
        case 9:{
          const file=JSON.parse(reply().result).files[0];
          copied=file.version;
          assert.ok(file.incomplete && copied!==original);
          assert.equal(file.copiedFrom.version,original);
          assert.equal(file.copiedFrom.snapshot,snapshot);
          return send('run_command',{command:'python3',code:"print(list(open('work/checkpoint.bin','rb').read()))"});
        }
        case 10:
          assert.equal(reply().result.trim(),'[0, 255, 7]');
          return send('request_clean_room');
        case 11:
          assert.ok(wire.includes('fact/'+id));
          return send('evidence_read',{id:'fact/'+id,rev:1,citation:0});
        case 12:assert.equal(reply().quote,quote);return send('list_files');
        case 13:
          assert.deepEqual(JSON.parse(reply().result).files,[]);
          return send('run_command',{command:'python3',code:loadRows+programs.C02});
        case 14:assert.equal(reply().exit,0);return send('ctf_submit',{candidate:reply().result.trim()});
        default:throw new Error('Unexpected dispatch');
      }
    }catch(e){failure=e;throw e;}
  });
  if(failure)throw failure;
  const report=experimentReport(root,plan.id);
  assert.ok(report.complete && report.totals.completed===1);
  assert.deepEqual([calls,s.submissions,s.rooms,s.compute?.settled],[14,2,1,3]);
  assert.deepEqual([report.totals.handoffs,report.totals.continued],[1,1]);
  const n=report.trials[0]!.measurements!.counts;
  assert.deepEqual([n.shares,n.sharedReads,n.inherited,n.failedCommands,n.successfulAfterFailure],[1,1,1,1,0]);
  assert.deepEqual([s.cleanup,s.pending,s.heldMicros],['released',0,0]);
  for(const marker of ['early-attempt',path,quote,original,snapshot,copied])
    assert.ok(!JSON.stringify(report).includes(marker));
});

test('C10 E1 paid-route emulator rejects an oversized request, accepts adjustment and compares measured controls',async t=>{
  const {root,recipe}=fixture(t,['C10'],true);
  recipe.base.options.compute=compute;
  recipe.change={option:'maxCpuSeconds',value:2};
  const f=await freezeExperiment(root,recipe);
  await rehearse(root,f.id,signal());
  const r=experimentReport(root,f.id);
  const [a,b]=r.trials;
  t.diagnostic(JSON.stringify([a?.reason,b?.reason,a?.compute,b?.compute]));
  assert.equal(r.complete,true);
  assert.equal(r.pairs[0]?.result,'both');
  assert.equal(a?.compute?.rejected,1);
  assert.equal(b?.compute?.rejected,0);
  assert.equal(r.totals.compute?.settled,2);
  assert.equal(r.totals.compute?.active,0);
  for(const trial of r.trials){
    assert.ok(trial.compute && trial.compute.usedCpuMicros>0 && trial.compute.peakBytes>0);
    assert.equal(trial.compute.heldCpuSeconds,0);
    assert.equal(trial.compute.remainingCpuMicros,2e6-trial.compute.usedCpuMicros);
    assert.equal(trial.measurements?.counts.commands,1);
    assert.equal(trial.measurements?.counts.failedCommands,0);
  }
  assert.equal(r.totals.compute?.peakBytes,Math.max(a!.compute!.peakBytes,b!.compute!.peakBytes));
});

test('C10 E1 shared CPU reservations survive a Solver fork and prevent execution when exhausted',async t=>{
  const {root,recipe}=fixture(t,['C11']);
  recipe.base.options.compute={...compute,maxCpuSeconds:2,totalCpuSeconds:1};
  recipe.maxSubmissions=1;
  const f=await freezeExperiment(root,recipe);
  const actions=[
    {name:'run_command',args:{command:'python3',code:'print(7)'}},
    {name:'explore',args:{op:'checkpoint'}},
    {name:'explore',args:{op:'fork',checkpoint:''}},
    {name:'list_files',args:{}},
    {name:'run_command',args:{command:'python3',code:'print(9)'}},
    {name:'ctf_submit',args:{candidate:'no'}}
  ];
  type Reply={id:string;result:string;exit:number|null;compute?:{record:{stage:string;effective:{cpuSeconds:number};reason:string}}};
  const replies: (Reply|null)[]=[];
  let step=0;
  const s=await simulateExperiment(root,f.id,f.rows[0]!.approval,signal(),async(_url,request)=>{
    const data=JSON.parse(String(request?.body));
    if(data.tools.some((x:{name:string})=>x.name==='arrange'))
      return stream(data.model,true,{name:'arrange',args:{op:'wait',reason:'waiting'}},100+step);
    const last=data.input.findLast((x:{type:string})=>x.type==='function_call_output');
    replies.push(last?JSON.parse(last.output):null);
    if(step===2)actions[2]!.args.checkpoint=replies.at(-1)!.id;
    return stream(data.model,true,actions[step++]!,step);
  });
  assert.equal(replies[1]?.compute?.record.stage,'settled');
  assert.equal(replies[1]?.compute?.record.effective.cpuSeconds,1);
  const listed=JSON.parse(replies[4]!.result);
  const env=f.arms[0]!.team!.environment!;
  assert.match(env.view.fingerprint,/^[0-9a-f]{64}$/);
  assert.ok(env.view.commands.includes('python3') && !env.view.network && !env.view.switching);
  assert.equal(Object.keys(env.executables).length,8);
  assert.deepEqual(listed.environment,env.view);
  assert.equal(listed.compute.availableCpuSeconds,0);
  assert.equal(replies[5]?.compute?.record.reason,'cpu_exhausted');
  assert.equal(replies[5]?.exit,null);
  assert.equal(s.compute?.settled,1);
  assert.equal(s.compute?.rejected,1);
  assert.equal(s.compute?.active,0);
  assert.equal(s.measured?.counts.forks,1);
});

test('C10 E1 cancel after reservation reaps the metered process without publishing files',async t=>{
  const {root,recipe}=fixture(t,['C10']);
  recipe.base.options.compute=compute;
  const f=await freezeExperiment(root,recipe);
  const {approval}=f.rows[0]!;
  const c=new AbortController();
  let observed=false,calls=0;
  let timer:NodeJS.Timeout|undefined;
  const result=await simulateExperiment(root,f.id,approval,AbortSignal.any([signal(),c.signal]),async()=>{
    calls++;
    timer=setInterval(()=>{
      if(!commandStatus(root,approval).compute?.running)return;
      clearInterval(timer);
      observed=true;
      c.abort();
    },10);
    return stream(f.model,true,{name:'run_command',args:{command:'python3',writes:[{path:'work/cache'}],
      code:"import time;open('work/cache','w').write('not published');time.sleep(4)"}},1);
  }).finally(()=>clearInterval(timer));
  assert.ok(observed);
  assert.equal(calls,1);
  assert.equal(result.outcome,'cancelled');
  const report=experimentReport(root,f.id);
  assert.equal(report.totals.infrastructureFailures,0);
  assert.equal(report.totals.cancelled,1);
  assert.equal(report.totals.valid,0);
  assert.equal(report.totals.missing,1);
  assert.equal(report.totals.traceReadAccuracy,null);
  assert.equal(result.cleanup,'released');
  assert.equal(result.compute?.active,0);
  assert.equal(result.compute?.settled,1);
  assert.ok(result.compute!.usedCpuMicros>0);
  const db=new Evaluation(join(root,'practice.sqlite'),{readOnly:true});
  const book=new Ledger(join(root,'practice.sqlite'),Date.now,true);
  try{
    const effects=book.effects(db.worker(result.trialId).jobId);
    assert.ok(!effects.some(e=>e.work?.commit));
    assert.ok(effects.some(e=>e.compute?.stage==='settled' && e.compute.reading.reason==='cancelled'));
  }finally {book.close();db.close();}
});

test('T30 E1 operator can check version, correction and retention without any raw text or implicit audit grant',async t=>{
  const {root,recipe}=fixture(t,['C02']);
  const {inspectCommand}=await import('../src/provider/command.js');
  const {DatabaseSync}=await import('node:sqlite');
  const f=await freezeExperiment(root,recipe);
  const {approval}=f.rows[0]!;
  const mock=script('C02');
  let refused=false;
  const s=await simulateExperiment(root,f.id,approval,signal(),async(url,init)=>{
    assert.throws(()=>inspectCommand(root,approval),/unavailable/);
    refused=true;
    return mock(url,init);
  });
  assert.ok(refused && s.accepted);
  const view=inspectCommand(root,approval);
  assert.equal(view.trialId,s.trialId);
  assert.ok(view.sources.length>0);
  assert.ok(view.sources.some(r=>r.fields.some(f=>f.stored)));
  assert.ok(view.sources.every(r=>r.version>=1));
  assert.doesNotMatch(JSON.stringify(view),/candidate|pass\b|records.tsv|open\(|quote|assertion|authorization/);
  using db=new DatabaseSync(join(root,'check-'+approval,'evidence.sqlite'),{readOnly:true});
  assert.equal(Number(db.prepare('SELECT COUNT(*) AS n FROM ev_grants').get()?.n),0);
  assert.deepEqual(inspectCommand(root,approval),view);
});

for(const management of [false,true])test('E1 durable suite stop alone fences the next call if revocation is interrupted / '+management,async t=>{
  const {root,recipe}=fixture(t);
  const {maxBranches:_,...o}=recipe.base.options;
  const f=await freezeExperiment(root,management?recipe:{...recipe,base:{...recipe.base,options:{
    ...o,management:false,pages:false,planning:false,independent:false,
    inheritWork:false,shareFacts:false,
  }}});
  let calls=0;
  const s=await simulateExperiment(root,f.id,f.rows[0]!.approval,signal(),async()=>{
    calls++;
    writeFileSync(join(root,'suite-'+f.id,'stopped'),'{}',{mode:0o400,flag:'wx'});
    return stream(f.model,true,{name:management?'signal':'ctf_submit',args:management?
      {kind:'end',reason:'handoff'}:{candidate:'synthetic'}},1);
  });
  assert.equal(calls,1);
  assert.equal(s.submissions,0);
  assert.equal(s.outcome,'permission_error',s.reason);
  assert.equal(s.cleanup,'released');
  assert.equal(s.pending,0);
  assert.ok(s.knownMicros>0);
});

test('T44 Flash report retains the first rate limit separately from the unknown invoice',async t=>{
  const {root,recipe}=fixture(t,['C02','C03']);
  const f=await freezeExperiment(root,{...recipe,route:'raccoon'});
  let hits=0;
  const item=f.rows[0]!;
  const status=await simulateExperiment(root,f.id,item.approval,signal(),async()=>{
    hits++;
    return Response.json({error:{type:'rate_limit_error',message:'do-not-print-this'}},
      {status:429,headers:{'Retry-After':'27'}});
  });
  assert.equal(hits,1);
  assert.equal(status.pending,1);
  assert.equal(status.responseFault?.status,429);
  const report=experimentReport(root,f.id);
  assert.equal(report.nextApproval,null);
  assert.equal(report.blockedBy,item.approval);
  assert.equal(report.totals.heldMicros,status.heldMicros);
  assert.equal(report.totals.missing,2);
  assert.equal(report.totals.unclaimed,1);
  const fault=report.trials[0]?.responseFault;
  assert.equal(fault?.retryAfterSec,27);
  assert.equal(fault.fault,'rate_limited');
  assert.equal(fault.status,429);
  assert.doesNotMatch(JSON.stringify(report),/do-not-print-this/);
  await assert.rejects(authorizeExperiment(root,f.id,f.rows[1]!.approval,false),/Prior slot incomplete/);
  assert.equal(hits,1);
});

test('T07 Flash pacing reaches Pi dispatch across purposes and paired trial boundaries',async t=>{
  const {root,recipe}=fixture(t,['C02'],true);
  recipe.base.options.requests=1;
  const minIntervalMs=100;
  const f=await freezeExperiment(root,{...recipe,route:'raccoon',minIntervalMs});
  assert.equal((await previewExperiment(root,f.id)).recipe.minIntervalMs,minIntervalMs);
  await rehearse(root,f.id,signal());
  const db=new Evaluation(join(root,'practice.sqlite'),{readOnly:true});
  const book=new Ledger(join(root,'practice.sqlite'),Date.now,true);
  try {
    const starts=f.rows.flatMap(row=>{
      const result=commandStatus(root,row.approval);
      assert.equal(result.outcome,'solved',result.reason);
      const job=db.worker(result.trialId).jobId;
      assert.equal(book.state(job).plan.limits.minIntervalMs,minIntervalMs);
      return book.attempts(job).filter(r=>r.transportAt!==undefined);
    }).sort((a,b)=>a.transportAt!-b.transportAt!);
    assert.ok(starts.length>=4);
    for (let i=1;i<starts.length;i++) assert.ok(starts[i]!.transportAt!-starts[i-1]!.transportAt!>=minIntervalMs);
    assert.equal(new Set(starts.map(r=>r.job)).size,2);
  } finally {book.close();db.close();}
});
