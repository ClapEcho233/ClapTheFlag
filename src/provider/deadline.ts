import { DatabaseSync } from 'node:sqlite';
import type { Ledger } from '../runtime/ledger.js';
import type { LocalTrace } from '../runtime/trace.js';
import { charge, digest, upperBound } from '../runtime/policy.js';
import { measurements } from '../experiment/measure.js';
import type { Observation } from './adapter.js';
import type { ExperimentSlot } from './plan.js';

export function firstOfPair(slot:ExperimentSlot|undefined,
  row:{ordinal:number;arm:string;setting:string},team:boolean) {
  if (slot?.developmentOf!==undefined || slot?.developmentOrder!==undefined) {
    if (!slot.developmentOf || !/^[a-f0-9]{64}$/.test(slot.developmentOf) || slot.repeat!==0 ||
        slot.ordinal!==0 || slot.developmentOrder!==(team?'BA':'AB')) return false;
  }
  return slot?.finishPair===true && slot.paired===true && slot.dataset==='Contest-CTF' &&
    Number.isSafeInteger(slot.ordinal) && slot.ordinal>=0 && slot.ordinal%2===0 && slot.ordinal===row.ordinal &&
    slot.arm===row.arm && slot.arm===(team?'B':'A') && row.setting===(team?'collaboration':'baseline');
}

// The final append and close can both fail. A stop during either operation
// must not be converted into a deadline by the caller.
export function closeDeadlineTrace(trace:LocalTrace,finish:()=>void,active:()=>boolean) {
  const status=()=>trace.status;
  if(status()!=='open' || !active())return false;
  finish();
  trace[Symbol.dispose]();
  return status()==='complete' && active();
}

const positive=(n:number|undefined):n is number=>n!==undefined && Number.isSafeInteger(n) && n>0;

// A closed worker cannot pass the normal dispatch gate. Recheck the actual
// account freeze flags, including the plan shared with preceding jobs.
function accountsOpen(database:string,plan:ReturnType<Ledger['state']>['plan']) {
  using db=new DatabaseSync(database,{readOnly:true,timeout:5000});
  const f=plan.family;
  if (!f || f.plan!==plan.global) return false;
  if (f.freshOnly===false) {
    // A development pair is never fresh. Prove exposure on both its original and current accounts.
    const origin=f.developmentOf, slot=f.devSlot;
    if (!origin || !/^[a-f0-9]{64}$/.test(origin) || origin===f.plan || !slot ||
        slot.ordinal!==0 || slot.order!==(plan.team?'BA':'AB') ||
        (plan.limits.minIntervalMs??0)<6000 || !plan.taskHash || plan.retry) return false;
    const exposed=db.prepare("SELECT 1 FROM rt_family WHERE family=? AND plan=? AND state='exposed' LIMIT 1");
    if (!exposed.get(f.id,origin) || !exposed.get(f.id,f.plan)) return false;
  } else if (f.freshOnly!==true || f.developmentOf!==undefined || f.devSlot!==undefined) return false;
  const q=db.prepare('SELECT frozen FROM rt_accounts WHERE level=? AND id=?');
  return (['job','batch','global'] as const).every(k=>q.get(k,plan[k])?.frozen===0);
}

// Reproducible both before publishing cleanup and on status/replay. A late
// invoice or a change to a grant, resource or account invalidates the proof.
export function deadlineProof(book:Ledger,database:string,job:string,approval:string) {
  try {
    const {plan,phase,grants,at}=book.state(job);
    const {solveAt,price}=plan;
    const resources=book.resources(job);
    if(phase!=='closed' || !positive(solveAt) || at<solveAt || plan.estimateCurrency!=='TOK' ||
       !price || !accountsOpen(database,plan) ||
       !resources.some(r=>r.kind==='workspace') || resources.some(r=>r.state!=='released') ||
       digest(grants)!==digest(plan.grants) || grants.some(g=>g.expires!==solveAt || g.revision!==approval))return;
    const events=book.events(job);
    const summary=events.filter(e=>e.name==='experiment_summary');
    const responses=events.filter(e=>e.name==='provider_response');
    if(summary.length!==1 || responses.length!==1 || events.some(e=>['revoked','billing_conflict','cancelled',
       'pausing','takeover','interrupted'].includes(e.name)))return;
    const raw=summary[0]!.details;
    const measured=measurements(raw);
    const obs=(responses[0]!.details as {observations?:Observation[]}).observations;
    if(!measured || measured.complete || measured.piMeasured===false || measured.localComplete!==true ||
       !Array.isArray(obs) || !obs.length)return;
    // An unstarted queued request is neither an invoice nor a response.
    const sent=book.attempts(job).filter(r=>!(r.stage==='released' && r.transportAt===undefined &&
      !r.fault && !r.submitted && !r.usage && !r.actual && !r.delivered && !r.partial && !r.provisional));
    if(sent.length!==obs.length || measured.counts.solverRequests!==sent.filter(r=>r.purpose==='main').length ||
       measured.counts.summaryRequests!==sent.filter(r=>r.purpose==='compression').length ||
       measured.latency.reduce((n,v)=>n+v.responses,0)!==sent.length ||
       measured.latency.reduce((n,v)=>n+v.admissions,0)!==sent.length)return;
    let known=0;
    for(const [i,r] of sent.entries()){
      const o=obs[i]!;
      if(r.job!==job || r.revision!==approval || !grants.some(g=>g.purpose===r.purpose) ||
         !positive(r.transportAt) || r.transportAt<r.at || r.transportAt>=solveAt || r.until!==solveAt ||
         i>0 && sent[i-1]!.transportAt!>=r.transportAt || r.submitted!==true || r.delivery && !r.archived ||
         r.partial || r.provisional || r.retryAt!==undefined || digest(r.upper)!==digest(upperBound(price,r.input,r.output)) ||
         o?.purpose!==r.purpose || o.status!==200 || o.responseModelMatches!==true || !positive(o.sseEvents) ||
         !positive(o.responseBytes) || o.streamError || o.protocol || o.limit || o.deadlineBlock!==undefined ||
         o.retryAfterSec!==undefined)return;
      if(i<sent.length-1){
        if(r.stage!=='settled' || !r.delivered || r.fault!==undefined || !r.usage || !r.actual ||
           digest(r.actual)!==digest(charge(price,r.usage)) || r.actual.micros>r.upper.micros ||
           r.usage.output>r.output || r.actual.tokens-r.usage.output>r.input ||
           o.complete!==true || o.fault!==undefined || o.localEnd!==undefined)return;
        known+=r.actual.micros;
      }
    }
    const last=sent.at(-1)!,o=obs.at(-1)!,end=o.localEnd;
    if(last.stage!=='pending_reconciliation' || last.fault!=='aborted' || last.actual || last.usage || last.delivered ||
       !positive(last.upper.micros) || last.upper.micros!==last.upper.tokens || o.fault!=='aborted' ||
       o.complete===true || end?.kind!=='deadline' || end.requestId!==last.id || !positive(end.at) ||
       end.at<solveAt || end.at>summary[0]!.at || end.at>responses[0]!.at ||
       known+last.upper.micros>(plan.limits.job.micros??0))return;
    return {requestId:last.id,solveAt,at:end.at,policy:plan.global,trial:plan.trial,known,held:last.upper.micros,
      seal:digest([approval,plan,sent,raw,obs])};
  } catch { return; }
}
