import { qualityCounts, submissionBudget, type Job, type Result, type State, type Usage } from './judging.js';
import type { Receipt } from './receipt.js';
import type { Ledger } from './runtime/ledger.js';
import { integer, allPurposes as purposes, roleFor } from './runtime/policy.js';

type Worker = ReturnType<Ledger['state']>;

export function usageSummary(rows: Usage[], cap?: number, estimateCurrency?: 'CNY' | 'USD' | 'TOK') {
  const total = (field: 'input' | 'output' | 'cacheRead' | 'cacheWrite' | 'micros' | 'heldMicros' | 'heldTokens',
    subset = rows) => integer(subset.reduce((sum, row) => sum + (row[field] ?? 0), 0));
  const costs = (subset: Usage[]) => {
    const knownMicros = total('micros', subset), heldMicros = total('heldMicros', subset);
    const minimumMicros = integer(subset.reduce((n, r) => n + (r.micros ?? r.minimumMicros ?? 0), 0));
    // heldMicros covers the entire open invoice. Only its unproven portion is
    // additional to minimumMicros. Legacy records may have no upper bound.
    const unconfirmedMicros = subset.some(r => r.micros == null && r.heldMicros == null)
      ? null : integer(heldMicros - (minimumMicros - knownMicros));
    return { knownMicros, heldMicros, minimumMicros, unconfirmedMicros };
  };
  const unknown = rows.some(row => row.micros == null);
  const pending = rows.filter(row => row.input === null || row.output === null || row.micros === null ||
    row.cacheRead === null || row.cacheWrite === null).length;
  const review = rows.filter(row => row.purpose === 'review');
  return {
    requests: rows.length, pending, unknownCost: unknown, completionReviews: rows.filter(r => r.purpose === 'completion').length,
    memoryReviews: review.length, knownInputTokens: total('input'), knownOutputTokens: total('output'),
    cacheRead: total('cacheRead'), cacheWrite: total('cacheWrite'), ...costs(rows), heldTokens: total('heldTokens'),
    costUsd: estimateCurrency || unknown || pending ? null : total('micros') / 1e6,
    ...(estimateCurrency && { estimateCurrency, tariffCeilingMicros: unknown || pending ? null : total('micros') }),
    reviewCostShare: !cap ? 'not_applicable' : review.some(r => r.micros == null) ? 'pending' :
      review.reduce((n, r) => n + (r.micros ?? 0), 0) / cap,
    byPurpose: purposes.flatMap(purpose => {
      const records = rows.filter(row => row.purpose === purpose);
      return records.length ? [{
        purpose, role: roleFor[purpose], requests: records.length, confirmed: records.filter(r => r.submitted === true).length,
        ...costs(records), knownInput: total('input', records), knownOutput: total('output', records),
        cacheRead: total('cacheRead', records), cacheWrite: total('cacheWrite', records),
        heldTokens: total('heldTokens', records),
        pending: records.filter(r => r.micros == null || r.input == null || r.output == null ||
          r.cacheRead === null || r.cacheWrite === null).length,
        knownTokens: integer(records.reduce((sum, r) =>
          sum + (r.input ?? 0) + (r.output ?? 0) + (r.cacheRead ?? 0) + (r.cacheWrite ?? 0), 0)),
      }] : [];
    }),
  };
}

type Moment = number | null | undefined;
type Phase = 'queue' | 'preparation' | 'solving' | 'judging' | 'cleanup' | 'total';

// Milliseconds, excluding the queue from total. An absent boundary is unknown,
// even on a finished trial. Reading a report must never advance its clock.
export function phaseTimes(job: Job | undefined, result: Result | undefined,
  { queuedAt, claimedAt, endedAt }: { queuedAt: Moment; claimedAt: Moment; endedAt: Moment }) {
  const times: Partial<Record<Phase, number>> = {};
  function measure(phase: Phase, start: Moment, end: Moment) {
    if (start != null && end != null && Number.isSafeInteger(start) && Number.isSafeInteger(end) &&
        start >= 0 && end >= start) times[phase] = end - start;
  }
  measure('queue', queuedAt, claimedAt);
  if (!job) return times;
  measure('preparation', job.startedAt, job.readyAt);
  if (job.readyAt !== undefined) {
    // A decision can terminate an active solver directly. A legacy stop
    // without a timestamp does not locate the beginning of the judging wait.
    const stoppedAt = job.stoppedAt ?? (!job.stopped && result?.outcome !== 'interrupted' ? result?.at : undefined);
    measure('solving', job.readyAt, stoppedAt);
    measure('judging', stoppedAt, result?.at);
  }
  if (result && endedAt != null && endedAt >= job.startedAt) {
    const end = Math.max(endedAt, result.at);
    measure('cleanup', result.at, end);
    measure('total', job.startedAt, end);
  }
  return times;
}

function completionCheck(details: unknown) {
  const allowed = ['disabled', 'ok', 'warning', 'unavailable', 'skipped'] as const;
  let result: typeof allowed[number] | 'unknown' = 'unknown';
  if (typeof details === 'string') {
    try {
      const entry = JSON.parse(details);
      if (entry?.autoContinue === false) result = allowed.find(value => value === entry.result) ?? 'unknown';
    } catch { /* An unreadable audit row cannot authorize continuation or supply a conclusion. */ }
  }
  return { result, autoContinue: false as const };
}

function collaborationSummary(w: Worker) {
  const runtime=w.collaboration!;
  const solvers=runtime.leases.filter(l=>l.agent.role==='main');
  const started=runtime.handoffs.filter(h=>h.request);
  return {
    plan:w.plan.team!.hash, mode:w.plan.team!.simulated?'synthetic':'provider', solvers:solvers.filter(l=>l.starts).length,
    workers:new Set(solvers.filter(l=>l.starts).map(l=>l.agent.worker)).size,
    managementWakes:runtime.wakeups, consultations:runtime.leases.filter(l=>l.starts &&
      (l.agent.role==='independent' || l.agent.role==='planning')).length,
    handoffs:runtime.handoffs.length, continued:started.length,
    continuationRate:runtime.handoffs.length?started.length/runtime.handoffs.length:null,
    handoffWaitMs:started.reduce((n,h)=>n+h.started!-h.opened,0),
    peakInputBytes:runtime.peakInput, admissionWaitMs:runtime.admissionWaitMs,
    resumes:runtime.handoffs.filter(h=>h.request && h.resumed).length,
  };
}

// Every field here is public by construction. Never serialize a Job or a signed envelope.
export function project(state: State, receipts: Receipt[], worker?: Worker,
  facts: { plannedAt?: number; releasedAt?: number; completion?: unknown; independentSubmission?: boolean;
    interventions?: string[] } = {}) {
  const { plan,job,result,revealed } = state;
  const phase = result ? (job ? 'finished' : 'not_started')
    : !job ? 'planned' : !job.limits ? 'preparing' : job.stopped ? 'waiting' : 'running';
  if (!revealed) return { phase, blind: true as const };
  return {
    phase, blind: false as const, simulated: plan.simulated,
    ...(worker?.collaboration && {collaboration:collaborationSummary(worker)}),
    evalRunId: plan.evalRunId, trialId: plan.trialId, jobId: job?.jobId, ordinal: plan.ordinal,
    task: { source: plan.source, id: plan.taskId, fingerprint: plan.fingerprint, manifest: plan.manifest },
    identity: plan.identity, model: plan.model, tools: plan.allowedTools,
    host: job?.hostState ?? (!job?.host ? 'unbound' : worker?.phase === 'cancelled' ? 'cancelled' :
      worker?.phase === 'closed' || job.stopped || result ? 'stopped' : worker?.phase ?? 'running'),
    limits: job?.limits, solvingStoppedBy: job?.stopped,
    submissions: job?.candidates.map(c => c.state) ?? [], blocked: job?.blocked ?? [],
    ...(plan.maxSubmissions !== undefined && {submissionBudget: submissionBudget(state)}),
    receipts: receipts.map(({ id, judgeId, version, verdict, kind }) => ({ id, judgeId, version, verdict, kind })),
    outcome: result?.outcome, reason: result?.reason,
    planned: 1, valid: !facts.interventions?.length && (result?.outcome === 'solved' || result?.outcome === 'unsolved'),
    interventions: facts.interventions ?? [],
    simulatedPasses: result?.outcome === 'solved' ? 1 : 0, realPasses: 0,
    usage: usageSummary(job?.requests ?? [], worker?.plan.limits.job.micros, worker?.plan.estimateCurrency),
    times: phaseTimes(job, result, { queuedAt: facts.plannedAt, claimedAt: job?.startedAt, endedAt: facts.releasedAt }),
    completionCheck: completionCheck(facts.completion),
    execution: worker ? {
      phase: worker.phase, rounds: worker.rounds, epoch: worker.active.epoch,
      cleanRooms: worker.rooms, roundReminder: worker.reminded, reviewReminder: worker.reviewReminded,
      limits: worker.plan.limits, totalAt: worker.plan.totalAt,
      features: worker.plan.features ?? 'unknown' as const,
      independentSubmission: facts.independentSubmission === true,
      purposes: purposes.filter(p => worker.grants.some(g => g.purpose === p && g.versions.length)),
      policyHash: worker.plan.identity,
    } : 'unknown' as const,
    cleanup: job?.cleanup ?? 'none', quality: qualityCounts(job?.quality) ?? 'unknown' as const,
  };
}
