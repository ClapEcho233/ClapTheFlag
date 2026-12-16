import { createHash, createPublicKey, randomUUID } from 'node:crypto';
import type { Identity } from './identity.js';
import { windowAt, type Timing } from './deadlines.js';
import { verifyReceipt, type Receipt, type SignedReceipt } from './receipt.js';

export type Judge = { id: string; version: string; publicKey: string };
export type Plan = {
  evalRunId: string; trialId: string; simulated: true; fingerprint: string;
  manifest: { name: string; sha256: string }[];
  source: string; taskId: string; ordinal: 1; group: 'offline';
  timing: Timing; judge: Judge; blind: boolean; identity: Identity;
  model: 'loopback/fixed'; allowedTools: string[];
};
export type Binding = { sessionId: string; runId: string; agentSessionId: string };
export type Candidate = {
  id: string; digest: string; submittedAt: number;
  state: 'pending' | 'indeterminate' | 'rejected' | 'accepted' | 'conflict';
};
export type Submission = Pick<Candidate, 'id' | 'digest' | 'submittedAt'> & { trialId: string };
export type Usage = {
  id: string; purpose: 'main' | 'completion' | 'review'; input: number | null; output: number | null;
};
export type Outcome =
  | 'solved' | 'unsolved' | 'cancelled' | 'judge_error' | 'permission_error'
  | 'environment_error' | 'interrupted' | 'not_started';
export type Result = { outcome: Outcome; reason: string; at: number };
export type Job = {
  jobId: string; workerId: string; startedAt: number;
  readyAt?: number; limits?: { solveAt: number; judgeAt: number };
  host?: Binding; hostState?: 'completed' | 'cancelled' | 'failed';
  stopped?: 'host_completed' | 'solve_deadline';
  cleanup: 'held' | 'releasing' | 'released' | 'outstanding';
  candidates: Candidate[]; requests: Usage[];
  blocked: ('format' | 'outside_scope' | 'missing_permission')[];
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
    job.stopped = 'solve_deadline';
    log('solve_deadline');
  }
  if (!job.stopped) return;
  const unresolved = job.candidates.filter(c => c.state !== 'rejected' && c.state !== 'accepted');
  if (!unresolved.length) terminal(action, 'unsolved', job.stopped);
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
  | { status: 'blocked' | 'closed' };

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
    terminal(action, 'permission_error', 'missing_permission');
    return { status: 'blocked' };
  }
  if (digest === undefined) {
    const cause = valid ? 'outside_scope' : 'format';
    job.blocked.push(cause);
    log('blocked', { cause });
    return { status: 'blocked' };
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
