import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { Measurement } from '../src/experiment/measure.js';
import { closeDeadlineTrace,deadlineProof,firstOfPair } from '../src/provider/deadline.js';
import { LocalTrace } from '../src/runtime/trace.js';
import { beginCommand,commandStatus } from '../src/provider/command.js';
import { Evaluation } from '../src/evaluation.js';
import { Ledger } from '../src/runtime/ledger.js';
import { DatabaseSync } from 'node:sqlite';
import { generateKeyPairSync,randomUUID } from 'node:crypto';
import { mkdirSync,mkdtempSync,rmSync,writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { localFlash } from '../src/provider/plan.js';
import { scope, usage } from './runtime-lab.js';

const slot={finishPair:true,paired:true,dataset:'Contest-CTF',arm:'A',ordinal:0,network:false,repeat:0,
  template:'imaginary',maxDurationSec:900,totalMicros:10000,cleanRoomRetries:0} as const;
const row={ordinal:0,arm:'A',setting:'baseline'};
function fixture(t:TestContext,last:'main'|'review'='main',enabled=true){
  const approval='a'.repeat(64),policy='b'.repeat(64);
  const root=mkdtempSync(join(tmpdir(),'deadline-'));
  const directory=join(root,'check-'+approval),db=join(root,'practice.sqlite');
  mkdirSync(directory,{mode:0o700});
  for(const path of [db,join(directory,'evidence.sqlite')])writeFileSync(path,'',{mode:0o600});
  const clock={now:100};
  const store=new Evaluation(db,{now:()=>clock.now});
  const book=new Ledger(db,()=>clock.now);
  t.after(()=>{book.close();store.close();rmSync(root,{recursive:true,force:true});});
  const recipient=localFlash.baseUrl+'/chat/completions#'+localFlash.id;
  const preview={approval,policyId:policy,collection:'contest-benchmark',route:'raccoon',currency:'TOK',
    model:localFlash.id,recipient,seconds:900,installation:'test',capMicros:5000,constraint:{expires:2000000},
    experiment:enabled?slot:{...slot,finishPair:undefined}} as unknown as Parameters<typeof beginCommand>[2];
  const identity={host:'host',sdk:'sdk',plugin:'test',mode:'pi/provider-check',digest:'pinned'} as const;
  using lease=beginCommand(directory,db,preview,identity.digest,false,row);
  const judge={id:'fake',version:'1',publicKey:generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'}).toString()};
  const {trialId}=store.enroll({source:'Contest-CTF',id:slot.template,prompt:'Count imaginary boxes',materials:[]},
    {identity,judge,providerTrial:lease.trialId,model:localFlash.id,maxSubmissions:1});
  const p=scope(store.start(trialId,approval));
  store.ready(trialId);
  p.trial=trialId;p.worker=store.worker(trialId).workerId;p.global=policy;
  p.recipient=recipient;
  Object.assign(p,store.timing(trialId));
  p.grants=p.grants.filter(g=>g.purpose==='main'||g.purpose==='review').map(g=>({...g,expires:p.solveAt,recipient:p.recipient,revision:approval}));
  p.family={id:'fictional',plan:p.global,freshOnly:true};
  p.estimateCurrency='TOK';
  p.limits.minIntervalMs=6000;
  p.limits.job=p.limits.batch={tokens:5000,micros:5000};
  p.limits.global={tokens:10000,micros:10000};
  const binding=book.open(p,'generation');
  store.bind(trialId,{runId:'fake',sessionId:binding.branch,agentSessionId:p.worker});
  const resource={id:'one',kind:'workspace',handle:'fixture'};
  book.resource(p.job,{...resource,state:'planned'});
  const meter=new Measurement(undefined,'');
  const send=(purpose:'main'|'review',action:string)=>{
    const r=book.reserve(binding,{purpose,action,input:80,output:20,payload:action,
      manifest:[{category:'prompt',versions:['v1']}]});
    assert.ok(r.ok);
    const {id}=r.request;
    assert.ok(book.markSent(binding,id,action).ok);
    assert.ok(book.submitted(p.job,id,binding,true).ok);
    assert.ok(book.submitted(p.job,id).ok);
    meter.observe({type:'request',purpose,requestId:id,body:{messages:[]}});
    return id;
  };
  const first=send('main','one');
  book.settle(p.job,first,usage(30));
  assert.ok(book.deliver(binding,first,'reply'));
  clock.now=p.solveAt-500;
  const id=send(last,'two');
  clock.now=p.solveAt;
  const pending=book.settle(p.job,id,null,'aborted');
  assert.equal(pending.stage,'pending_reconciliation');
  store.stop(trialId,'metering_error');
  store.cleanup(trialId,'releasing');
  book.resource(p.job,{...resource,state:'released'});
  const ok={purpose:'main' as const,status:200,elapsedMs:20,responseModelMatches:true,sseEvents:1,responseBytes:123};
  const observations=[{...ok,complete:true},{...ok,purpose:last,elapsedMs:500,fault:'aborted' as const,
    localEnd:{kind:'deadline' as const,at:clock.now,requestId:id}}];
  const measured={...meter.finish(book,p.job,observations,false),localComplete:true};
  book.notice(binding,'experiment_summary',measured);
  book.notice(binding,'provider_response',{observations});
  const finish=(outstandingResources=0)=>store.cleanup(trialId,'released',{lastEvent:0,outstandingResources,
    rejectedCitations:0,contested:0,revocations:0,pendingReviews:0,outstandingInferences:0,isolationRequired:0,interventions:0});
  const status=()=>commandStatus(root,approval);
  return {book,db,job:p.job,approval,observations,measured,pending,binding,status,finish,trialId,directory};
}

for(const purpose of ['main','review'] as const)
test('T07 T28 deadline proof keeps the last '+purpose+' ceiling and incomplete response',t=>{
  const f=fixture(t,purpose);
  const proof=deadlineProof(f.book,f.db,f.job,f.approval);
  assert.equal(proof?.requestId,f.pending.id);
  assert.equal(f.measured.complete,false);
  assert.ok(proof);
  using trace=new LocalTrace(f.directory,f.trialId);
  assert.ok(closeDeadlineTrace(trace,()=>trace.write('end'),()=>true));
  f.book.notice(f.binding,'pair_deadline',proof);
  assert.ok(!('pairDeadline' in f.status()));
  f.finish();
  const status=f.status();
  assert.equal(status.reason,'solve_deadline');
  assert.equal(status.measured?.complete,false);
  assert.equal(status.pending,1);
  assert.equal(status.heldMicros,100);
  assert.equal(status.pairDeadline,true);
  assert.equal(f.book.balance(f.job).micros.available,5000-30-100);
  assert.equal(f.book.attempts(f.job).at(-1)?.stage,'pending_reconciliation');
});

test('T28 a missing trace end, failed append or revocation while closing cannot seal a deadline',t=>{
  const root=mkdtempSync(join(tmpdir(),'deadline-trace-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  t.mock.method(console,'error',()=>{});
  for(const mode of ['missing','failed','revoked','cancelled'] as const){
    using trace=new LocalTrace(root,randomUUID());
    trace.write('start');
    let active=mode!=='cancelled';
    const ok=closeDeadlineTrace(trace,()=>{
      if(mode==='failed')trace.write('end',{invalid:1n});
      else if(mode!=='missing')trace.write('end');
      if(mode==='revoked')active=false;
    },()=>active);
    assert.equal(ok,false);
  }
});

test('T28 only the frozen first side can seal an opt-in Flash contest pair',()=>{
  assert.equal(firstOfPair(slot,row,false),true);
  const dev={...slot,developmentOf:'c'.repeat(64),developmentOrder:'AB' as const};
  assert.equal(firstOfPair(dev,row,false),true);
  assert.equal(firstOfPair({...dev,developmentOrder:'BA'},row,false),false);
  assert.equal(firstOfPair({...slot,developmentOf:dev.developmentOf},row,false),false);
  assert.equal(firstOfPair({...slot,developmentOrder:'AB'},row,false),false);
  assert.equal(firstOfPair({...dev,repeat:1},row,false),false);
  assert.equal(firstOfPair({...dev,ordinal:2},{...row,ordinal:2},false),false);
  const second={...slot,arm:'B',ordinal:2};
  const side={...row,arm:'B',setting:'collaboration',ordinal:2};
  assert.equal(firstOfPair(second,side,true),true);
  assert.equal(firstOfPair({...slot,finishPair:false},row,false),false);
  assert.equal(firstOfPair(undefined,row,false),false);
  assert.equal(firstOfPair({...slot,dataset:'InterCode-CTF'},row,false),false);
  assert.equal(firstOfPair({...second,ordinal:1},{...side,ordinal:1},true),false);
  assert.equal(firstOfPair(second,{...side,setting:'management'},true),false);
  assert.equal(firstOfPair(slot,side,true),false);
});

test('T07 T28 ordinary aborts, incomplete measurements and damaged ceilings cannot become deadlines',t=>{
  const f=fixture(t);
  const valid=()=>deadlineProof(f.book,f.db,f.job,f.approval);
  assert.ok(valid());
  using db=new DatabaseSync(f.db);
  const attempt=db.prepare('UPDATE rt_attempts SET data=json_set(data,?,json(?)) WHERE id=?');
  const event=db.prepare('UPDATE rt_audit SET details=json_set(details,?,json(?)) WHERE name=?');
  const deny=(mutate:()=>void,key:string)=>{
    db.exec('BEGIN IMMEDIATE');
    mutate();
    db.exec('COMMIT');
    assert.equal(valid(),undefined,key);
  };
  const first=f.book.attempts(f.job)[0]!;
  for(const [path,value] of [
    ['deadlineBlock','partial_frame'],['localEnd',null],['localEnd.requestId',first.id],['localEnd.at',f.pending.until-1],['localEnd.at',f.pending.until+1],
    ['fault','network'],['responseModelMatches',false],['sseEvents',0],['responseBytes',0],['status',503],
    ['protocol',{}],['streamError',{}],['complete',true],
  ] as const){
    deny(()=>event.run('$.observations[1].'+path,JSON.stringify(value),'provider_response'),path);
    db.prepare("UPDATE rt_audit SET details=? WHERE name='provider_response'").run(JSON.stringify({observations:f.observations}));
  }
  for(const [path,value] of [['localComplete',false],['complete',true],['counts.solverRequests',0]] as const){
    deny(()=>event.run('$.'+path,JSON.stringify(value),'experiment_summary'),path);
    db.prepare("UPDATE rt_audit SET details=? WHERE name='experiment_summary'").run(JSON.stringify(f.measured));
  }
  for(const [req,key,value] of [[first,'fault','aborted'],[first,'delivered',false],[first,'stage','pending_reconciliation'],
    [f.pending,'submitted',false],[f.pending,'upper.tokens',99],[f.pending,'upper.micros',99],
    [f.pending,'partial',{output:1}],[f.pending,'fault','error'],[f.pending,'delivered',true]] as const){
    deny(()=>attempt.run('$.'+key,JSON.stringify(value),req.id),key);
    db.prepare('UPDATE rt_attempts SET data=? WHERE id=?').run(JSON.stringify(req),req.id);
  }
  assert.ok(valid());
  db.exec("UPDATE rt_accounts SET frozen=1 WHERE level='global'");
  assert.equal(valid(),undefined);
});

for(const reason of ['legacy','missing','outstanding','withdrawn','cancelled','settled'] as const)
test('T28 command refuses a deadline exception after '+reason,t=>{
  const f=fixture(t,'main',reason!=='legacy');
  const proof=deadlineProof(f.book,f.db,f.job,f.approval);
  assert.ok(proof);
  if(reason!=='missing')f.book.notice(f.binding,'pair_deadline',proof);
  if(reason==='withdrawn')f.book.revoke(f.job,'main');
  if(reason==='cancelled')f.book.notice(f.binding,'cancelled',{});
  if(reason==='settled')f.book.lateUsage(f.job,f.pending.id,usage());
  f.finish(reason==='outstanding'?1:0);
  assert.ok(!('pairDeadline' in f.status()));
});
