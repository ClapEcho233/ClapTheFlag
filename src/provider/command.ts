import { randomUUID } from 'node:crypto';
import { closeSync, constants, lstatSync, openSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { measurements, type Measurements } from '../experiment/measure.js';
import { Evaluation } from '../evaluation.js';
import { inspectMetadata } from '../evidence/inspection.js';
import { EvidenceStore } from '../evidence/store.js';
import { Ledger, requireExited } from '../runtime/ledger.js';
import { digest } from '../runtime/policy.js';
import { releaseRegistered } from '../runtime/workspace.js';
import type { freeze, Route } from './plan.js';
import { firstResponseFault } from './protocol.js';
import { deadlineProof, firstOfPair } from './deadline.js';

type Preview=Awaited<ReturnType<typeof freeze>>;
type RecordData={
  finishPair?:true;
  command:{id:string;action:'run';applicant:string;approver:string;decision:'approved';network:boolean;
    at:number;route:Route;model:string;recipient:string;currency:string;capMicros:number;seconds:number;
    expires:number|null;parameters:string;installation:string;policy:string|null};
  trialId:string;owner:number;identity:string;shared:boolean;database:string;evidence:string;
};

function owned(path:string,directory=false) {
  const f=lstatSync(path,{bigint:true});
  if (Number(f.uid)!==process.getuid?.() || (f.mode&0o077n) ||
      (directory ? !f.isDirectory() : !f.isFile() || f.nlink!==1n)) throw new Error('Untrusted provider files');
  return [f.dev,f.ino,f.birthtimeNs].join('/');
}
function sqlite(path:string) {
  for(const suffix of ['-shm','-wal','-journal'])
    if(lstatSync(path+suffix,{throwIfNoEntry:false})) owned(path+suffix);
  return owned(path);
}
const operator=()=> 'local:'+process.getuid?.();
function locate(root:string,id:string) {
  if (!/^[0-9a-f]{64}$/.test(id) || !lstatSync(root).isDirectory()) throw new Error('Unknown provider command');
  return join(root,'check-'+id);
}

// Immutable receipt is committed before enrollment. A second transaction
// holds the writer lock until the last resource is released or the process
// dies. A replay can still inspect the committed row without acquiring it.
export function beginCommand(directory:string,database:string,preview:Preview,identity:string,network:boolean,
  row?:Parameters<typeof firstOfPair>[1]) {
  owned(directory,true);
  const path=join(directory,'command.sqlite');
  const actor=operator();
  const finishPair=!!row && preview.route==='raccoon' && preview.collection==='contest-benchmark' &&
    firstOfPair(preview.experiment,row,!!preview.team);
  const record:RecordData={
    ...(finishPair && {finishPair:true}),
    command:{id:preview.approval,action:'run',applicant:actor,approver:actor,decision:'approved',network,
      at:Date.now(),route:preview.route,model:preview.model,recipient:preview.recipient,currency:preview.currency,
      capMicros:preview.capMicros,seconds:preview.seconds,expires:'constraint' in preview?preview.constraint?.expires??null:null,
      parameters:digest(preview),installation:preview.installation,policy:'policyId' in preview?preview.policyId:null},
    trialId:randomUUID(),owner:process.pid,identity,shared:'policyId' in preview,
    database:sqlite(database),evidence:sqlite(join(directory,'evidence.sqlite'))};
  closeSync(openSync(path,constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW|constants.O_WRONLY,0o600));
  const db=new DatabaseSync(path);
  try {
    db.exec('BEGIN IMMEDIATE; CREATE TABLE receipt(id INTEGER PRIMARY KEY CHECK(id=1),body TEXT NOT NULL,hash TEXT NOT NULL)');
    db.prepare('INSERT INTO receipt VALUES(1,?,?)').run(JSON.stringify(record),digest(record));
    db.exec('COMMIT; BEGIN IMMEDIATE');
    return {trialId:record.trialId,...(record.finishPair && {finishPair:true as const}),[Symbol.dispose](){db.close();}};
  } catch(error) { db.close(); throw error; }
}

function openCommand(root:string,id:string,cleanup=false) {
  const directory=locate(root,id);
  owned(directory,true);
  const file=join(directory,'command.sqlite');
  sqlite(file);
  const db=new DatabaseSync(file,{readOnly:!cleanup,timeout:0});
  try {
    if (cleanup) {
      try {db.exec('BEGIN IMMEDIATE');} catch {throw new Error('Provider command active or unavailable');}
    }
    const row=db.prepare('SELECT body,hash FROM receipt WHERE id=1').get();
    const data=JSON.parse(String(row?.body)) as RecordData;
    if (row?.hash!==digest(data) || data.command.id!==id || data.command.approver!==operator() ||
        data.command.applicant!==operator() || data.command.action!=='run' || data.command.decision!=='approved')
      throw new Error('Changed provider command');
    const database=data.shared?join(root,'practice.sqlite'):join(directory,'evaluation.sqlite');
    const evidence=join(directory,'evidence.sqlite');
    if (sqlite(database)!==data.database || sqlite(evidence)!==data.evidence) throw new Error('Changed provider database');
    return {...data,directory,database,evidence,[Symbol.dispose](){db.close();}};
  } catch(error) {db.close();throw error;}
}
type Entry=ReturnType<typeof openCommand>;

function inspect(entry:Entry,store:Evaluation) {
  const {trialId,command}=entry;
  using db=new DatabaseSync(entry.database,{readOnly:true,timeout:5000});
  if (!db.prepare('SELECT 1 FROM trials WHERE id=?').get(trialId)) return;
  const report=store.report(trialId);
  if(report.blind || report.identity.digest!==entry.identity || report.model!==command.model)
    throw new Error('Unverified trial identity');
  return report;
}
function status(entry:Entry) {
  const {command,trialId}=entry;
  const store=new Evaluation(entry.database,{readOnly:true});
  try{
    const report=inspect(entry,store);
    const pendingIds:string[]=[];
    let measured:Measurements|undefined,compute:ReturnType<Ledger['computeUsage']>;
    let responseFault:ReturnType<typeof firstResponseFault>,pairDeadline=false;
    if (report?.jobId && report.execution!=='unknown') {
      const book=new Ledger(entry.database,Date.now,true);
      try {
        compute=book.computeUsage(report.jobId);
        if(report.usage.pending)for (const r of book.attempts(report.jobId)) if (r.stage==='pending_reconciliation') pendingIds.push(r.id);
        const events=book.events(report.jobId);
        const event=events.findLast(e=>e.name==='experiment_summary');
        if(event)measured=measurements(event.details);
        responseFault=firstResponseFault(events.findLast(e=>e.name==='provider_response')?.details);
        if(entry.finishPair===true && command.route==='raccoon' && command.currency==='TOK' && command.policy &&
            report.task.source==='Contest-CTF' && report.phase==='finished' && report.valid && report.outcome==='unsolved' &&
            report.reason==='solve_deadline' && report.solvingStoppedBy==='solve_deadline' && report.host!=='cancelled' &&
            report.execution.phase==='closed' && report.execution.policyHash===entry.identity &&
            report.cleanup==='released' && report.quality!=='unknown' && report.quality.outstandingResources===0 &&
            report.quality.interventions===0 && report.usage.pending===1 && pendingIds.length===1 &&
            measured?.complete===false && responseFault?.fault==='aborted'){
          const marks=events.filter(e=>e.name==='pair_deadline');
          const proof=marks.length===1 && deadlineProof(book,entry.database,report.jobId,command.id);
          pairDeadline=!!proof && proof.policy===command.policy && proof.trial===trialId &&
            proof.requestId===pendingIds[0] && proof.solveAt===report.limits?.solveAt &&
            proof.known===report.usage.knownMicros && proof.held===report.usage.heldMicros &&
            proof.held===report.usage.heldTokens && digest(proof)===digest(marks[0]!.details);
        }
      }
      finally {book.close();}
    }
    return {command,trialId,...(compute && {compute}),...(measured && {measured}),phase:report?.phase??'claimed',outcome:report?.outcome,reason:report?.reason,
      cleanup:report?.cleanup??'none',requests:report?.usage.requests??0,pending:report?.usage.pending??0,
      knownMicros:report?.usage.knownMicros??0,heldMicros:report?.usage.heldMicros??0,pendingIds,
      ...(responseFault && {responseFault}),...(pairDeadline && {pairDeadline:true as const}),
      usage:report?.usage,times:report?.times,collaboration:report?.collaboration,quality:report?.quality,
      intervened:!!report?.interventions.length || !!(report?.quality && report.quality!=='unknown' && report.quality.interventions),
      eligible:!!report?.valid,
      independent:!!report && report.execution!=='unknown' && report.execution.independentSubmission,
      accepted:report?.outcome==='solved' && report.receipts.some(r=>r.verdict==='accepted'),
      submissions:report?.submissions.length??0,blocked:report?.blocked,limits:report?.limits,
      rounds:report?.execution && report.execution!=='unknown'?report.execution.rounds:0,
      rooms:report?.execution && report.execution!=='unknown'?report.execution.cleanRooms:0};
  } finally {store.close();}
}
export function inspectCommand(root:string,id:string) {
  using entry=openCommand(root,id);
  const store=new Evaluation(entry.database,{readOnly:true});
  try{return inspectMetadata(entry.evidence,inspect(entry,store));}
  finally{store.close();}
}
export function commandStatus(root:string,id:string) {
  using entry=openCommand(root,id);
  return status(entry);
}
export function replayCommand(root:string,preview:Preview,network:boolean) {
  if (!lstatSync(root,{throwIfNoEntry:false}) || !lstatSync(locate(root,preview.approval),{throwIfNoEntry:false})) return;
  const result=commandStatus(root,preview.approval);
  if (result.command.parameters!==digest(preview) || result.command.network!==network) throw new Error('Different command');
  return {...result,replay:true};
}

// Stop through the same transaction that invalidates all dispatch permits.
// The original process remains responsible for retiring active transports.
export function revokeCommand(root:string,id:string) {
  using entry=openCommand(root,id);
  const store=new Evaluation(entry.database);
  try {
    const report=inspect(entry,store);
    if(!report) throw new Error('No accepted trial');
    if(!report.outcome) store.stop(entry.trialId,'permission_error');
  } finally {store.close();}
  return status(entry);
}

export function cleanupCommand(root:string,id:string) {
  using entry=openCommand(root,id,true);
  const {trialId,directory}=entry;
  const store=new Evaluation(entry.database);
  using handles=new DisposableStack();
  handles.defer(()=>store.close());
  const before=inspect(entry,store);
  if(!before || before.cleanup==='released' || (!before.jobId && before.outcome)) return status(entry);
  requireExited(entry.owner);
  store.stop(trialId,'interrupted');
  const job=before.jobId;
  if (!job) return status(entry);
  const book=new Ledger(entry.database);
  handles.defer(()=>book.close());
  const preparing=before.execution==='unknown';
  if (preparing) {
    using db=new DatabaseSync(entry.database,{readOnly:true,timeout:5000});
    if (db.prepare('SELECT 1 FROM rt_preparing WHERE job=?').get(job)) book.claimPreparation(job,id,'provider-cleanup');
    else if (book.resources(job).some(r=>r.state!=='released')) throw new Error('Missing preparation proof');
  } else {
    const worker=book.state(job);
    if(worker.plan.identity!==entry.identity || worker.plan.trial!==trialId) throw new Error('Changed worker');
    book.claimCleanup(worker.active,'provider-cleanup');
  }
  store.cleanup(trialId,'releasing');
  const released=releaseRegistered(book,job,directory);
  if (preparing && released) book.endPreparation(job);
  const evidence=new EvidenceStore(entry.evidence);
  handles.defer(()=>evidence.close());
  evidence.registerTrial({trialId,jobId:job});
  evidence.purgeExpired(trialId);
  store.cleanup(trialId,released?'released':'outstanding',inspect(entry,store)?.outcome?
    {...evidence.quality(trialId,job),outstandingResources:book.resources(job).filter(r=>r.state!=='released').length}:undefined);
  return status(entry);
}
