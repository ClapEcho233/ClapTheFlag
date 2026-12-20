import { sessionStats } from './measure.js';
import { allPurposes } from '../runtime/policy.js';
import { clearToContinue, validResult, memberStatus, readExperiment, stopped } from './plan.js';
import type { Arm } from './recipe.js';

const fraction=(n:number,d:number)=>d?n/d:null;
export function experimentReport(root:string,id:string) {
  const {spec,rows}=readExperiment(root,id);
  const opened=rows.map(row=>{
    const s=memberStatus(root,row,spec.network);
    const valid=!!s && validResult(s);
    const infrastructureFailure=['environment_error','judge_error','provider_error','metering_error'].includes(s?.outcome??'');
    const completed=valid && s?.outcome==='solved';
    const data=s?.measured?.complete?s.measured:undefined;
    const n=data?.counts;
    const c={template:row.template,repeat:row.repeat,pair:row.pair,arm:row.arm,approval:row.approval,
      phase:s?.phase??'unclaimed',outcome:s?.outcome??null,reason:s?.reason??null,cleanup:s?.cleanup??null,
      valid,completed,accounted:!!s && clearToContinue(s),infrastructureFailure,intervened:!!s?.intervened,
      quality:s?.quality??'unknown',solverMs:s?.times?.solving??null,totalMs:s?.times?.total??null,
      requests:s?.requests??0,knownMicros:s?.knownMicros??0,heldMicros:s?.heldMicros??0,pending:s?.pending??0,
      rounds:s?.rounds??0,rooms:s?.rooms??0,submissions:s?.submissions??0,
      byPurpose:s?.usage?.byPurpose??[],compute:s?.compute,times:s?.times,collaboration:s?.collaboration,measurements:data??null,
      ...(s?.responseFault && {responseFault:s.responseFault}),
      traceReadAccuracy:n?fraction(n.matchingRanges,n.verifiedRanges):null,
      ...(row.template==='C01' && {firstMissed:n?.clueRequests?n.clues-n.firstVisible:null,
        rediscovered:n?.clueRequests?n.everVisible-n.firstVisible:null})};
    return c;
  });
  function summarize(arm?:Arm) {
    const cases=opened.filter(c=>!arm || c.arm===arm);
    const sum=(f:(x:typeof cases[number])=>number)=>cases.reduce((n,c)=>n+f(c),0);
    const planned=cases.length,valid=sum(c=>+c.valid),completed=sum(c=>+c.completed);
    const knownMicros=sum(c=>c.knownMicros),heldMicros=sum(c=>c.heldMicros),pending=sum(c=>c.pending);
    const handoffs=sum(c=>c.collaboration?.handoffs??0),continued=sum(c=>c.collaboration?.continued??0);
    const tools=sum(c=>c.measurements?.counts.tools??0);
    const traceReads=sum(c=>c.measurements?.counts.traceReads??0);
    const verifiedRanges=sum(c=>c.measurements?.counts.verifiedRanges??0);
    const matchingRanges=sum(c=>c.measurements?.counts.matchingRanges??0);
    const byPurpose=allPurposes.flatMap(purpose=>{
      const records=cases.flatMap(c=>c.byPurpose).filter(r=>r.purpose===purpose);
      const lat=cases.flatMap(c=>c.measurements?.latency??[]).filter(r=>r.purpose===purpose);
      return !records.length?[]:[{purpose,requests:records.reduce((a,b)=>a+b.requests,0),
        confirmed:records.reduce((a,b)=>a+b.confirmed,0),
        knownMicros:records.reduce((a,b)=>a+b.knownMicros,0),heldMicros:records.reduce((a,b)=>a+b.heldMicros,0),
        pending:records.reduce((a,b)=>a+b.pending,0),cacheRead:records.reduce((a,b)=>a+b.cacheRead,0),
        cacheWrite:records.reduce((a,b)=>a+b.cacheWrite,0),knownTokens:records.reduce((a,b)=>a+b.knownTokens,0),
        responses:lat.reduce((a,b)=>a+b.responses,0),responseMs:lat.reduce((a,b)=>a+b.responseMs,0),
        admissions:lat.reduce((a,b)=>a+b.admissions,0),waitMs:lat.reduce((a,b)=>a+b.waitMs,0),
        meteredInputs:lat.reduce((a,b)=>a+b.meteredInputs,0),
        peakInputTokens:lat.some(x=>x.meteredInputs)?lat.reduce((a,b)=>Math.max(a,b.peakInputTokens),0):null}];
    });
    const views=cases.flatMap(c=>c.measurements?[c.measurements.counts]:[]);
    const sumView=(f:(c:typeof views[number])=>number)=>views.reduce((n,v)=>n+f(v),0);
    const byTemplate=spec.recipe.templates.map(template=>{
      const trials=cases.filter(x=>x.template===template);
      const valid=trials.filter(x=>x.valid).length,completed=trials.filter(x=>x.completed).length;
      return {template,planned:trials.length,valid,completed,missing:trials.length-valid,
        completeRepeats:valid===trials.length,completionAmongValid:fraction(completed,valid)};
    });
    return {...(arm && {arm}),planned,byTemplate,unclaimed:sum(c=>+(c.phase==='unclaimed')),valid,missing:planned-valid,
      completed,coverage:fraction(valid,planned),completionOfPlan:fraction(completed,planned),
      completionAmongValid:fraction(completed,valid),infrastructureFailures:sum(c=>+c.infrastructureFailure),
      denied:sum(c=>+(c.outcome==='permission_error')),cancelled:sum(c=>+(c.outcome==='cancelled')),
      interrupted:sum(c=>+(c.outcome==='interrupted')),safetyStops:sum(c=>+(c.outcome==='safety_stop')),
      notStarted:sum(c=>+(c.outcome==='not_started')),intervened:sum(c=>+c.intervened),
      elapsedTrials:sum(c=>+(c.totalMs!==null)),elapsedMs:sum(c=>c.totalMs??0),
      missingCleanup:sum(c=>+(!!c.outcome && c.cleanup!=='released')),
      knownTokens:byPurpose.reduce((n,p)=>n+p.knownTokens,0),sessions:sessionStats(cases.map(c=>c.measurements)),
      knownMicros,heldMicros,pending,requests:sum(c=>c.requests),byPurpose,measuredTrials:sum(c=>+!!c.measurements),tools,
      ...(cases.some(c=>c.compute) && {compute:{settled:sum(c=>c.compute?.settled??0),
        cancelledBeforeStart:sum(c=>c.compute?.cancelledBeforeStart??0),running:sum(c=>c.compute?.running??0),
        rejected:sum(c=>c.compute?.rejected??0),active:sum(c=>c.compute?.active??0),
        usedCpuMicros:sum(c=>c.compute?.usedCpuMicros??0),
        peakBytes:cases.reduce((m,c)=>Math.max(m,c.compute?.peakBytes??0),0)}}),
      handoffs,continued,continuationRate:fraction(continued,handoffs),
      resultsDue:sumView(c=>c.resultsDue),resultsOmitted:sumView(c=>c.resultsOmitted),
      commands:sumView(c=>c.commands),failedCommands:sumView(c=>c.failedCommands),repeatedCommands:sumView(c=>c.repeatedCommands),
      prefixPairs:sumView(c=>c.prefixPairs),sharedPrefixBytes:sumView(c=>c.sharedPrefixBytes),
      peakPublicBytes:views.length?views.reduce((a,b)=>Math.max(a,b.peakPublicBytes),0):null,
      deliveredRanges:sumView(c=>c.deliveredRanges),
      traceReads,verifiedRanges,matchingRanges,traceReadAccuracy:fraction(matchingRanges,verifiedRanges)};
  }
  const pairs=spec.recipe.change?opened.filter(x=>x.arm==='A').map(a=>{
    const b=opened.find(x=>x.pair===a.pair && x.arm==='B')!;
    return {template:a.template,repeat:a.repeat,result:!a.valid || !b.valid?'missing':
      a.completed?(b.completed?'both':'regression'):b.completed?'gain':'neither',
      deltaMicros:a.accounted && b.accounted?b.knownMicros-a.knownMicros:null,
      deltaTotalMs:a.valid && b.valid && a.totalMs!==null && b.totalMs!==null?b.totalMs-a.totalMs:null};
  }):[];
  const totals=summarize();
  const revoked=stopped(root,id),expired=Date.now()>=spec.recipe.expires;
  const next=opened.find(c=>!c.accounted);
  const ready=!revoked && !expired && next?.phase==='unclaimed';
  return {id,network:spec.network,level:spec.network?'E2':'E1',split:spec.split,revoked,expired,
    currency:spec.policies[0]!.currency,capMicros:spec.recipe.totalMicros,billedAmount:null,totals,
    primary:spec.primary,change:spec.recipe.change??null,complete:!next,
    nextApproval:ready?next!.approval:null,blockedBy:next && !ready?next.approval:null,
    arms:spec.recipe.change?[summarize('A'),summarize('B')]:[summarize('A')],pairs,
    gains:pairs.filter(p=>p.result==='gain').length,regressions:pairs.filter(p=>p.result==='regression').length,
    missingPairs:pairs.filter(p=>p.result==='missing').length,trials:opened,
    independentFamilies:0,generalization:'泛化未测',realPasses:0};
}
