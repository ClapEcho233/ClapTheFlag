import type { State } from './judging.js';
import type { Receipt } from './receipt.js';

// Every field here is public by construction. Never serialize a Job or a signed envelope.
export function project({ plan, job, result, revealed }: State, receipts: Receipt[]) {
  const phase = result ? (job ? 'finished' : 'not_started')
    : !job ? 'planned' : !job.limits ? 'preparing' : job.stopped ? 'waiting' : 'running';
  if (!revealed) return { phase, blind: true as const };
  const usage = job?.requests ?? [];
  const pending = usage.filter(row => row.input === null || row.output === null).length;
  return {
    phase, blind: false as const, simulated: plan.simulated,
    evalRunId: plan.evalRunId, trialId: plan.trialId, jobId: job?.jobId,
    task: { source: plan.source, id: plan.taskId, fingerprint: plan.fingerprint, manifest: plan.manifest },
    identity: plan.identity, model: plan.model, tools: plan.allowedTools,
    host: job?.hostState ?? (job?.host ? 'running' : 'unbound'),
    limits: job?.limits, solvingStoppedBy: job?.stopped,
    submissions: job?.candidates.map(c => c.state) ?? [], blocked: job?.blocked ?? [],
    receipts: receipts.map(({ id, judgeId, version, verdict, kind }) => ({ id, judgeId, version, verdict, kind })),
    outcome: result?.outcome, reason: result?.reason,
    planned: 1, valid: result?.outcome === 'solved' || result?.outcome === 'unsolved',
    simulatedPasses: result?.outcome === 'solved' ? 1 : 0, realPasses: 0,
    usage: {
      requests: usage.length, completionReviews: usage.filter(row => row.purpose === 'completion').length,
      // Simulated Memory Agent reviews share the task budget; there is no separate quota.
      memoryReviews: usage.filter(row => row.purpose === 'review').length,
      knownInputTokens: usage.reduce((total, row) => total + (row.input ?? 0), 0),
      knownOutputTokens: usage.reduce((total, row) => total + (row.output ?? 0), 0),
      pending, costUsd: 0,
      // The 15% review share needs comparable prices and a cost cap; offline runs have neither.
      reviewCostShare: 'not_applicable' as const,
    },
    cleanup: job?.cleanup ?? 'none',
  };
}
