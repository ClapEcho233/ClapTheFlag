import { createHash, createPublicKey, randomUUID } from 'node:crypto';
import type { Purpose } from './runtime/policy.js';
import type { Identity } from './identity.js';
import { windowAt, type Timing } from './deadlines.js';
import { verifyReceipt, type Receipt, type SignedReceipt } from './receipt.js';

export type Judge = { id: string; version: string; publicKey: string };
export type Plan = {
  evalRunId: string; trialId: string; simulated: true; fingerprint: string;
  manifest: { name: string; sha256: string }[];
  source: string; taskId: string; ordinal: number; group: 'offline'; batchId?: string;
  timing: Timing; judge: Judge; blind: boolean; identity: Identity;
  model: string; allowedTools: string[]; maxSubmissions?: number;
};
export type Binding = { sessionId: string; runId: string; agentSessionId: string };
export type Candidate = {
  id: string; digest: string; submittedAt: number;
  origin?: { action: string; request: string };
  state: 'pending' | 'indeterminate' | 'rejected' | 'accepted' | 'conflict';
};
export type Submission = Pick<Candidate, 'id' | 'digest' | 'submittedAt'> & { trialId: string };
export type Usage = {
  id: string; purpose: Purpose; input: number | null; output: number | null;
  cacheRead?: number | null; cacheWrite?: number | null; micros?: number | null; submitted?: boolean;
  // For an open invoice heldMicros includes its already proven minimum.
  heldMicros?: number; minimumMicros?: number; heldTokens?: number;
};
export type Outcome =
  | 'solved' | 'unsolved' | 'cancelled' | 'judge_error' | 'permission_error'
  | 'environment_error' | 'interrupted' | 'not_started' | 'provider_error' | 'metering_error' | 'safety_stop';
export type StopCause = 'completed' | 'window_initial' | 'window_exhausted' | 'round_limit' | 'branch_limit'
  | 'budget_unavailable' | 'budget_exhausted' | 'provider_error' | 'permission_error' | 'metering_error'
  | 'environment_error' | 'safety_stop' | 'cancelled' | 'interrupted';
export type Result = { outcome: Outcome; reason: string; at: number };
export const qualityFields = ['rejectedCitations', 'contested', 'revocations', 'pendingReviews', 'outstandingInferences',
  'isolationRequired', 'interventions', 'outstandingResources'] as const;
export type Quality = Record<typeof qualityFields[number], number>;
export function qualityCounts(value?: Quality): Quality | undefined {
  if (!value || qualityFields.some(field => !Number.isSafeInteger(value[field]) || value[field] < 0)) return;
  return Object.fromEntries(qualityFields.map(field => [field, value[field]])) as Quality;
}
export type Job = {
  jobId: string; workerId: string; startedAt: number;
  readyAt?: number; limits?: { solveAt: number; judgeAt: number };
  host?: Binding; hostState?: 'completed' | 'cancelled' | 'failed';
  stopped?: 'host_completed' | 'solve_deadline' | StopCause;
  stoppedAt?: number; retiredRuns?: string[]; boundEpoch?: number;
  cleanup: 'held' | 'releasing' | 'released' | 'outstanding';
  quality?: Quality;
  candidates: Candidate[]; requests: Usage[];
  blocked: ('format' | 'outside_scope' | 'missing_permission' | 'submission_limit')[];
};
export type State = {
  plan: Plan; revealed: boolean; job?: Job; result?: Result;
};
export type Event = (name: string, details?: object) => void;
export type Action = { state: State; now: number; log: Event };

export function terminal({ state, now, log }: Action, outcome: Outcome, reason: string) {
  if (state.result) return;
  state.result = { outcome, reason, at: now };
  log('terminal', state.result);
}

// Keeping the cause in the job lets the final rejection resolve to the
// original reason even when the loop has gone away or the database reopened.
function classification(reason: NonNullable<Job['stopped']>): Outcome {
  switch (reason) {
    case 'host_completed': case 'completed': case 'solve_deadline': case 'window_exhausted':
    case 'round_limit': case 'branch_limit': case 'budget_exhausted': return 'unsolved';
    case 'window_initial': case 'budget_unavailable': return 'environment_error';
    case 'provider_error': case 'permission_error': case 'metering_error': case 'environment_error':
    case 'safety_stop': case 'cancelled': case 'interrupted': return reason;
    default: throw new Error('Unknown solve stop cause');
  }
}

export function stopSolving(action: Action, cause: StopCause) {
  // TypeScript unions do not protect the JS/CLI boundary. An outcome such as
  // "solved" is never a permitted stop cause, even with a pending candidate.
  const outcome = classification(cause);
  const { state, now, log } = action;
  if (state.result) return;
  const { job } = state;
  if (!job) return terminal(action, 'not_started', cause);
  if (!job.stopped) {
    job.stopped = cause;
    job.stoppedAt = now;
    log('solve_stopped', { cause });
  }
  if (cause === 'cancelled' || cause === 'safety_stop') return terminal(action, cause, cause);
  if (!job.limits) return terminal(action, outcome, cause);
  advance(action);
}

// Called before new events and after any change that can settle the last pending candidate.
export function advance(action: Action) {
  const { state, now, log } = action;
  const { job, plan } = state;
  if (!job || state.result) return;
  if (!job.limits) {
    if (plan.timing.totalSec !== undefined && BigInt(now - job.startedAt) >= BigInt(plan.timing.totalSec) * 1000n) {
      terminal(action, 'environment_error', 'preparation_deadline');
    }
    return;
  }
  const window = windowAt(job.limits, now);
  if (window !== 'solving' && !job.stopped) {
    if (job.limits.solveAt === job.readyAt) {
      terminal(action, 'environment_error', 'preparation_deadline');
      return;
    }
    job.stopped = 'solve_deadline';
    job.stoppedAt = job.limits.solveAt;
    log('solve_deadline');
  }
  if (!job.stopped) return;
  const unresolved = job.candidates.filter(c => c.state !== 'rejected' && c.state !== 'accepted');
  if (!unresolved.length) terminal(action, classification(job.stopped), job.stopped);
  else if (window === 'expired') {
    for (const candidate of unresolved) {
      if (candidate.state === 'pending') candidate.state = 'indeterminate';
    }
    terminal(action, 'judge_error', unresolved.some(c => c.state === 'conflict') ? 'conflict' : 'unconfirmed');
  }
}

export function candidateDigest(value: string) {
  return createHash('sha256').update(value).digest('hex');
}

export type Registration =
  | { status: 'submitted'; submission: Submission; fresh: boolean }
  | { status: 'blocked' | 'closed'; cause?: 'submission_limit' };

// The unique registration is the debit. A pending, conflicting or rejected
// receipt does not free the slot. No separately updated counter to recover.
export function submissionBudget({plan,job}:State) {
  const limit = plan.maxSubmissions;
  if (limit === undefined) return undefined;
  const used = job?.candidates.length ?? 0;
  if (!Number.isSafeInteger(limit) || limit < used) throw new Error('Invalid submission limit');
  const pending = job?.candidates.filter(c=>c.state !== 'accepted' && c.state !== 'rejected').length ?? 0;
  return { limit, remaining:limit-used, pending };
}
export type SubmissionBudget = NonNullable<ReturnType<typeof submissionBudget>>;

export function register(action: Action, origin: Binding, input: unknown, permitted: boolean): Registration {
  const { state, now, log } = action;
  const { job, plan } = state;
  const host = job?.host;
  if (!job || !host || !job.limits || origin.runId !== host.runId ||
      origin.sessionId !== host.sessionId || origin.agentSessionId !== host.agentSessionId) {
    log('blocked', { cause: 'host_scope' });
    return { status: 'blocked' };
  }
  const object = typeof input === 'object' && input !== null && !Array.isArray(input) ? input : {};
  const value = Object.getOwnPropertyDescriptor(object, 'candidate')?.value as unknown;
  const valid = typeof value === 'string' && value.trim() !== '' && value.isWellFormed();
  const inScope = valid && Reflect.ownKeys(object).length === 1;
  const digest = inScope ? candidateDigest(value) : undefined;
  const existing = job.candidates.find(c => c.digest === digest);
  if (existing) {
    const { id, digest, submittedAt } = existing;
    return { status: 'submitted', submission: { id, digest, submittedAt, trialId: plan.trialId }, fresh: false };
  }
  if (state.result || job.stopped) return { status: 'closed' };
  if (!permitted) {
    job.blocked.push('missing_permission');
    log('blocked', { cause: 'missing_permission' });
    stopSolving(action, 'permission_error');
    return { status: 'blocked' };
  }
  if (digest === undefined) {
    const cause = valid ? 'outside_scope' : 'format';
    job.blocked.push(cause);
    log('blocked', { cause });
    return { status: 'blocked' };
  }
  if (submissionBudget(state)?.remaining === 0) {
    job.blocked.push('submission_limit');
    log('blocked', {cause:'submission_limit'});
    return {status:'blocked', cause:'submission_limit'};
  }
  const submission = { id: randomUUID(), digest, submittedAt: now, trialId: plan.trialId };
  job.candidates.push({ id: submission.id, digest, submittedAt: now, state: 'pending' });
  log('submitted', submission);
  return { status: 'submitted', submission, fresh: true };
}

export function authenticate(state: State, now: number, input: unknown): input is SignedReceipt {
  const { judge, trialId } = state.plan;
  if (!verifyReceipt(input, createPublicKey(judge.publicKey))) return false;
  const r = input.receipt;
  const candidate = state.job?.candidates.find(c => c.digest === r.digest);
  return !!candidate && r.trialId === trialId && r.judgeId === judge.id && r.version === judge.version &&
    r.simulated === state.plan.simulated && r.issuedAt >= candidate.submittedAt && r.issuedAt <= now;
}

// A read-only replay can encounter an incomplete or corrupted copy. Refuse
// to project a success without the original matching acceptance and signature.
export function confirmsPass(state: State, receivedAt: number, envelope: unknown) {
  const { result, job } = state;
  if (result?.outcome !== 'solved' || !job?.limits || !Number.isSafeInteger(receivedAt) ||
      receivedAt !== result.at || receivedAt >= job.limits.judgeAt) return false;
  try {
    if (!authenticate(state, receivedAt, envelope) || envelope.receipt.verdict !== 'accepted') return false;
    return job.candidates.some(c => c.state === 'accepted' && c.digest === envelope.receipt.digest &&
      c.submittedAt < job.limits!.solveAt);
  } catch { return false; }
}

export function adjudicate(action: Action, r: Receipt, previous: readonly string[]) {
  const { state, now, log } = action;
  const job = state.job!;
  const candidate = job.candidates.find(c => c.digest === r.digest)!;
  if (state.result || now >= job.limits!.judgeAt) {
    log('audit_only', { receiptId: r.id, idConflict: previous.length > 0 });
    return;
  }
  if (previous.length) {
    for (const c of job.candidates) {
      if (previous.includes(c.digest) || c === candidate) c.state = 'conflict';
    }
  } else if (r.kind === 'review') {
    // Only an independently signed, new, definitive review can lift a freeze.
    if (candidate.state !== 'conflict' || r.verdict === 'indeterminate') return;
    candidate.state = r.verdict;
  } else if (candidate.state !== 'conflict') {
    if (candidate.state === 'rejected') {
      if (r.verdict === 'accepted') candidate.state = 'conflict';
    } else candidate.state = r.verdict;
  }
  if (candidate.state === 'conflict') log('review_required', { submissionId: candidate.id });
  if (candidate.state === 'accepted') terminal(action, 'solved', 'independent_acceptance');
  advance(action);
}
