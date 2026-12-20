import { DatabaseSync } from 'node:sqlite';
import { Batch, Controls, type BatchTrial, type Command, type LiveState, type Operator } from '../batch/index.js';
import { frozenStart } from './start.js';
import { digest, integer, type Purpose } from '../runtime/policy.js';

function registration(file: string, planId: string) {
  const db = new DatabaseSync(file, { readOnly: true });
  try { return frozenStart(db, planId); } finally { db.close(); }
}

// One logical start for the whole pre-registered plan. A second connection
// or a later restart uses the same approval and command IDs. Controls owns
// the durable decision and Batch owns the only traversal of the frozen rows.
export async function startSyntheticPlan(file: string, planId: string, approvedMicros: number,
  execute: (trial: BatchTrial) => Promise<unknown>, additionalPurposes: readonly Purpose[] = []) {
  const frozen = registration(file, planId);
  if (frozen.maxMicros !== integer(approvedMicros)) throw new Error('Synthetic budget mismatch');
  if (additionalPurposes.length !== frozen.extra.size || [...frozen.extra].some(p => !additionalPurposes.includes(p))) {
    throw new Error('Synthetic purpose mismatch');
  }
  const operator = Symbol(), approver = Symbol();
  const requester = 'synthetic-runner';
  const actors = new Map<symbol, Operator>([
    [operator, { id: requester, role: 'operator', targets: [planId] }],
    [approver, { id: 'synthetic-fixture', role: 'approver', targets: [planId] }],
  ]);
  const command: Command = {
    id: 'synthetic/start/' + planId, operation: 'start', target: planId, version: frozen.version,
    parameter: 'offline-only', maxMicros: frozen.maxMicros,
  };
  using handles = new DisposableStack();
  const batch = new Batch(file);
  handles.defer(() => batch.close());
  const inspect = (target: string): LiveState => {
    if (target !== planId) throw new Error('Unexpected plan');
    const current = registration(file, planId);
    const { progress, blind } = batch.report(planId);
    const planned = progress.queued === frozen.trials.size && current.version === frozen.version;
    return {
      version: current.version, availableMicros: current.maxMicros, blind, allowed: planned ? ['start'] : [],
      phase: planned ? 'planned' : progress.running ? 'running' : 'finished',
    };
  };
  const controls = new Controls(file, { actors, dispatcher: {
    inspect,
    async perform(action) {
      if (digest(action) !== digest(command) || inspect(planId).phase !== 'planned') throw new Error('Inactive plan');
      const { progress } = await batch.run(planId, trial => {
        if (frozen.trials.get(trial.trialId) !== digest(trial)) throw new Error('Trial outside approval');
        return execute(trial);
      });
      if (progress.running || progress.queued) return 'requested' as const;
    },
  } });
  handles.defer(() => controls.close());
  if (inspect(planId).phase === 'planned') controls.approve(approver, {
    id: 'synthetic/approval/' + planId, mode: 'once', requester, target: planId, operation: 'start',
    commandId: command.id, version: frozen.version, parameterHash: digest(command.parameter),
    expires: frozen.expires, maxMicros: frozen.maxMicros,
  });
  return await controls.execute(operator, command);
}
