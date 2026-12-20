import { receptionSummary } from './protocol.js';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { blackCap, type BlackLab } from './blackbox.js';
import { runStatusArm } from './check.js';
import { authorizeStatusPair, pairDir, type Comparison } from './status-pair.js';

export async function runStatusPair(parent:string, id:string, key:string, signal:AbortSignal,
    simulation?: { lab:BlackLab; mock:typeof fetch }, comparison:Comparison='status') {
  const cases = await authorizeStatusPair(parent,id,simulation?.lab,comparison);
  const summaries = [];
  let occupied = 0;
  for (const c of cases) {
    signal.throwIfAborted();
    if (occupied + c.preview.capMicros > blackCap) throw new Error('Pair cap');
    const start = Date.now();
    const r = await runStatusArm(parent,id,c.preview.approval,key,signal,simulation,comparison);
    const info = r.experiment!, d = r.diagnostics!, meta = r.pair!;
    // The operator summary is time-limited. Only the separate private
    // JSONL retains the full conversation. Keep shared reports structural.
    const report = { ...info, parent, study:meta.study, regression:true, decisions:meta.decisions,
      ...(comparison==='drafts' && {submissionBudget:r.submissionBudget, submissionBlocks:r.submissionBlocks,
        candidateActions:meta.candidateActions}),
      elapsedMs:Date.now()-start, trialId:r.trialId, model:r.model, network:r.network,
      outcome:r.outcome, reason:r.reason, cleanup:r.cleanup, protocolOk:r.protocolOk,
      candidateAccepted:r.candidateAccepted, rounds:r.rounds, rooms:r.rooms, requests:r.requests,
      currency:r.currency, capMicros:r.capMicros, pending:r.pending, heldMicros:r.heldMicros,
      multiplier:r.multiplier, rateSource:r.rateSource, billedAmount:null, billing:r.billing, memory:r.memory,
      diagnostics:{ stop:d.stop, remaining:d.remaining,
        final:d.final && {round:d.final.round, epoch:d.final.epoch, hasText:d.final.text !== undefined},
        queries:d.queries.map(({filter:_,...q})=>q) },
      tools:r.tools, responses:r.observations.map(receptionSummary) };
    const json = JSON.stringify(report,null,2);
    if (json.includes(key)) throw new Error('Unsafe report');
    writeFileSync(join(pairDir(c.root,comparison),c.kind+'.report.json'),json+'\n',{flag:'wx',mode:0o600});
    const total = info.knownMicros + r.heldMicros;
    if (!Number.isSafeInteger(total) || total<0 || total>c.preview.capMicros || r.capMicros!==c.preview.capMicros ||
        r.cleanup!=='released' || (r.pending && !r.heldMicros) ||
        (comparison==='drafts' && (r.submissionBudget?.limit!==1 || r.submissions?.length!==1-r.submissionBudget.remaining)))
      throw new Error('Accounting or cleanup');
    occupied += total;
    summaries.push({kind:c.kind,trialId:r.trialId,expires:meta.expires,knownMicros:info.knownMicros,
      heldMicros:r.heldMicros, final:d.final?.text, filters:d.queries.map(q=>q.filter) });
  }
  signal.throwIfAborted();
  const results = summaries.map(({expires,final,filters,...rest})=>({
    ...rest, ...(Date.now()<expires && {final,filters}) }));
  if (JSON.stringify(results).includes(key)) throw new Error('Unsafe result');
  return { id, results, occupiedMicros:occupied, billedAmount:null };
}
