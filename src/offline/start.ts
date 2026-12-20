import type { DatabaseSync } from 'node:sqlite';
import type { BatchTrial } from '../batch/types.js';
import { commandHash, type Approval } from '../batch/control.js';
import { OFFLINE_MODEL } from '../runtime/calls.js';
import { digest, integer, type Purpose } from '../runtime/policy.js';

// Only the offline fixture can issue this approval. Read immutable registration
// fields, never scores, candidate values or the contents of a blind task.
export function frozenStart(db: DatabaseSync, planId: string) {
  const rows = db.prepare(`SELECT p.data, t.id, t.trial, t.frozen_at FROM batch_plans p
    JOIN batch_trials t ON t.plan=p.id WHERE p.id=? ORDER BY t.rowid`).all(planId);
  if (!rows.length) throw new Error('No frozen plan');
  const trials = new Map<string, string>();
  const extra = new Set<Purpose>();
  const limits = new Map<string, number>();
  let expires = Infinity;
  for (const row of rows) {
    const trial = JSON.parse(String(row.trial)) as BatchTrial;
    const c = trial.contract;
    if (trial.planId !== planId || trial.trialId !== row.id || trial.source !== 'synthetic' ||
        !c || c.model !== OFFLINE_MODEL || c.identity.mode !== 'pi/offline' || c.identity.plugin !== OFFLINE_MODEL ||
        c.judge.id !== 'mock-notes' || c.judge.version !== '1' || c.workspaceNetwork !== false ||
        c.reference !== null || c.questionVersions.length || !c.purposes.includes('main') ||
        c.purposes.some(p => p === 'question')) {
      throw new Error('Synthetic plan required');
    }
    for (const p of c.purposes) if (p !== 'main' && p !== 'review') extra.add(p);
    // Each comparison version owns a separate balance. Independent trials
    // need their full individual caps. A shared cap counts once per version.
    const prior = limits.get(trial.evalRunId) ?? 0;
    limits.set(trial.evalRunId, integer(trial.sharedMicros ?? prior + integer(trial.maxMicros)));
    // Anchor this synthetic start permission at freeze time. A restart
    // cannot renew it or change any worker's own solving deadline.
    const seconds = Math.min(c.config.maxDurationSec, c.config.totalSec ?? Infinity);
    expires = Math.min(expires, integer(Number(row.frozen_at) + integer(seconds) * 1000));
    trials.set(trial.trialId, digest(trial));
  }
  const maxMicros = integer([...limits.values()].reduce((a, b) => a + b, 0));
  const version = digest(['synthetic', planId, rows[0]!.data, [...trials], maxMicros, expires]);
  return { trials, version, maxMicros, expires, extra };
}

// Recheck under the enrollment writer lock. A low-level call to Batch.run
// can claim a row but cannot manufacture a start approval for a Pi worker.
export function checkStart(db: DatabaseSync, trial: BatchTrial, now: number) {
  if (!db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='ctrl_commands'").get()) {
    throw new Error('Missing start approval');
  }
  const target = trial.planId;
  const { trials, version, expires, maxMicros } = frozenStart(db, target);
  const id = 'synthetic/start/' + target;
  const row = db.prepare(`SELECT c.actor,c.hash,g.approval FROM ctrl_commands c JOIN ctrl_grants g ON g.id=c.grant_id
    WHERE c.id=? AND c.target=? AND c.decision='accepted' AND g.revoked=0 AND g.remaining=0 AND g.micros=0`).get(id, target);
  const permission = row && JSON.parse(String(row.approval)) as Approval;
  if (!permission || permission.mode !== 'once' || permission.commandId !== id || permission.target !== target ||
      permission.operation !== 'start' || permission.version !== version || permission.requester !== row?.actor ||
      permission.parameterHash !== digest('offline-only') || permission.maxMicros !== maxMicros ||
      permission.expires !== expires || now >= expires || trials.get(trial.trialId) !== digest(trial) ||
      row?.hash !== commandHash({ id, operation: 'start', target, version, parameter: 'offline-only', maxMicros })) {
    throw new Error('Invalid start approval');
  }
}
