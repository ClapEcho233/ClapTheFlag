import type { DatabaseSync } from 'node:sqlite';
import { closeDispatch, type Attempt, type Ledger } from '../runtime/ledger.js';
import { qualityCounts, type Job, type Plan, type Result, type Usage } from '../judging.js';
import { digest } from '../runtime/policy.js';
import type { BatchTrial } from './types.js';
import { validateOfflineScope } from './variant.js';

type Runtime = ReturnType<Ledger['state']>;

// A pre-registered comparison may vary a resource setting. Verify the
// complete variant separately before comparing the invariant conditions.
export function verifyEnrollment(trial: BatchTrial, plan: Plan) {
  const c = trial.contract;
  if (!c || trial.evalRunId !== plan.evalRunId || trial.trialId !== plan.trialId || trial.planId !== plan.batchId ||
      trial.original !== plan.fingerprint || trial.ordinal !== plan.ordinal || trial.blind !== plan.blind ||
      trial.taskId !== plan.taskId || trial.source !== plan.source || plan.simulated !== true ||
      digest(c.identity) !== digest(plan.identity) || c.model !== plan.model || c.config.maxSubmissions !== plan.maxSubmissions ||
      c.judge.id !== plan.judge.id || c.judge.version !== plan.judge.version ||
      digest(c.timing) !== digest(plan.timing) || digest(c.tools) !== digest(plan.allowedTools)) {
    throw new Error('Frozen runtime drift');
  }
}

export function runtime(db: DatabaseSync, job: string): Runtime | undefined {
  if (!db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='rt_workers'").get()) return;
  const row = db.prepare('SELECT data FROM rt_workers WHERE job=?').get(job);
  return row ? JSON.parse(String(row.data)) : undefined;
}

function requests(db: DatabaseSync, job: string) {
  return db.prepare('SELECT data FROM rt_attempts WHERE job=? ORDER BY rowid').all(job)
    .map(row => JSON.parse(String(row.data)) as Attempt);
}

function effect(db: DatabaseSync, job: string, action: string) {
  const row = db.prepare('SELECT data FROM rt_effects WHERE job=? AND id=?').get(job, action);
  return row && JSON.parse(String(row.data)) as ReturnType<Ledger['effects']>[number];
}

// Bind a fresh candidate to a delivered Pi decision in the same transaction
// as its submission. A later duplicate cannot retroactively add provenance.
export function submissionOrigin(db: DatabaseSync, job: Job, input: unknown, proof: { action: string; round: string }) {
  const tool = effect(db, job.jobId, proof.action);
  const main = requests(db, job.jobId).find(r => r.action === proof.round && r.purpose === 'main' &&
    r.epoch === job.boundEpoch && r.submitted && r.delivered);
  if (!tool || tool.state !== 'started' || tool.kind !== 'ctf_submit' || tool.epoch !== job.boundEpoch ||
      tool.hash !== digest(input) || !main || digest(tool.agent??null)!==digest(main.agent??null)) throw new Error('Unverified Pi submission');
  return { action: proof.action, request: main.id };
}

function submittedByPi(db: DatabaseSync, job: Job) {
  return job.candidates.some(c => {
    if (c.state !== 'accepted' || !c.origin) return false;
    const { action, request } = c.origin;
    const tool = effect(db, job.jobId, action);
    return !!tool && tool.kind === 'ctf_submit' && tool.state === 'done' &&
      requests(db, job.jobId).some(r => r.id === request && r.purpose === 'main' &&
        r.submitted && r.delivered && r.epoch === tool.epoch);
  });
}

type Registration = { trial: BatchTrial; interventions: string[] };

// Both reports derive eligibility inside the same read transaction as the
// receipt. The assisted outcome stays visible without counting as an
// independent solve. A legacy single trial has no Pi registration to verify.
export function participation(db: DatabaseSync, state: {
  plan?: Plan | undefined; job?: Job | undefined; result?: Result | undefined;
}, worker?: Runtime, registration?: Registration) {
  const { plan, job, result } = state;
  const reasons = new Set<string>();
  if (!registration && plan?.batchId) {
    const row = db.prepare('SELECT trial,interventions FROM batch_trials WHERE id=? AND plan=?')
      .get(plan.trialId, plan.batchId);
    if (row) registration = {
      trial: JSON.parse(String(row.trial)), interventions: JSON.parse(String(row.interventions)),
    };
    else reasons.add('contract_drift');
  }
  for (const reason of registration?.interventions ?? []) {
    reasons.add(['model', 'hint', 'budget', 'manual_clean_room'].includes(reason) ? reason : 'unknown');
  }
  if (qualityCounts(job?.quality)?.interventions) reasons.add('hint');
  const trial = registration?.trial;
  const scope = worker?.plan;
  if (scope && trial) {
    if (scope.trial !== trial.trialId || scope.batch !== trial.evalRunId ||
      scope.limits.job.micros !== trial.maxMicros || (scope.limits.batch.micros ?? null) !== trial.sharedMicros ||
      scope.family?.id !== trial.family.id || scope.family.plan !== trial.planId ||
      scope.family.freshOnly !== trial.family.freshOnly || scope.worker !== job?.workerId) reasons.add('scope_drift');
    if (trial.contract) {
      try {
        if (!plan) throw new Error('Missing trial');
        verifyEnrollment(trial, plan);
        validateOfflineScope(trial, scope);
      } catch { reasons.add('contract_drift'); }
    }
  }
  const submitted = !!worker && !!job && submittedByPi(db, job);
  if (scope && (!trial || trial.contract) && result?.outcome === 'solved' && !submitted) {
    reasons.add('unverified_submission');
  }
  if (trial && result && ['solved', 'unsolved'].includes(result.outcome) && !scope) reasons.add('unverified_runtime');
  if (worker && job && db.prepare(`SELECT 1 FROM rt_audit WHERE job=? AND name IN ('clean_room','manual_room_requested')
    AND json_extract(details,'$.intervention')=1`).get(job.jobId)) reasons.add('manual_clean_room');
  return { interventions: [...reasons], independentSubmission: submitted && !reasons.size };
}

// Evaluation already owns BEGIN IMMEDIATE. No gap between a terminal receipt,
// cancellation or solve deadline and the admission check in Ledger.markSent.
export function closeWorker(db: DatabaseSync, job: string, phase: 'closed' | 'cancelled', now: number) {
  const w = runtime(db, job);
  if (!w || w.phase === 'cancelled' || w.phase === phase) return;
  w.at = Math.max(now, w.at);
  w.phase = phase;
  db.prepare('UPDATE rt_workers SET data=? WHERE job=?').run(JSON.stringify(w), job);
  const audit = db.prepare('INSERT INTO rt_audit(job,at,epoch,name,details) VALUES(?,?,?,?,?)');
  audit.run(job, w.at, w.active.epoch, phase, JSON.stringify({ origin: 'evaluation' }));
  for (const r of requests(db, job)) {
    if (!['accepted', 'reserved', 'permitted', 'sent'].includes(r.stage)) continue;
    r.stage = r.stage === 'accepted' || r.stage === 'reserved' ? 'released' : 'pending_reconciliation';
    closeDispatch(w,r);
    db.prepare('UPDATE rt_attempts SET data=? WHERE job=? AND id=?').run(JSON.stringify(r), job, r.id);
    audit.run(job, w.at, w.active.epoch, 'interrupted', JSON.stringify({ id: r.id, purpose: r.purpose, stage: r.stage }));
  }
}

export function runtimeUsage(db: DatabaseSync, job: string): Usage[] {
  return requests(db, job).filter(r => ['permitted', 'sent', 'settled', 'pending_reconciliation'].includes(r.stage))
    .map(({ id, purpose, partial, usage = partial, actual, submitted, upper, provisional }) => ({
      id, purpose, input: usage?.input ?? null, output: usage?.output ?? null,
      cacheRead: usage?.cacheRead ?? null, cacheWrite: usage?.cacheWrite ?? null, micros: actual?.micros ?? null,
      minimumMicros: actual?.micros ?? provisional?.minimum.micros ?? 0,
      heldMicros: actual ? 0 : provisional?.maximum.micros ?? upper.micros,
      heldTokens: actual ? 0 : (provisional?.maximum.tokens ?? upper.tokens) - (provisional?.minimum.tokens ?? 0),
      submitted: submitted === true,
    }));
}
