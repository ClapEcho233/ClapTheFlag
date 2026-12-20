import { Batch, freezeOfflineVariant } from '../batch/index.js';
import { resolveOptions } from '../preview.js';
import { micros } from '../runtime/policy.js';
import { startSyntheticPlan } from './authorization.js';
import { note } from './fixtures.js';
import { runNote } from './run.js';

// Two pre-registered versions of the same synthetic practice set. The only
// variable is whether the optional intent schema is in the tool inventory.
export async function runBatch(database: string, shared = false) {
  const tasks = [note, {
    ...note, id: 'notice', prompt: '通知指定哪个会议室？',
    materials: [{ name: 'notice.txt', text: '会议通知：最终地点为 B 室。' }],
  }];
  const batch = new Batch(database);
  try {
    const variants = await Promise.all([freezeOfflineVariant('baseline', { intentView: false }),
      freezeOfflineVariant('intent', { intentView: true })]);
    const maxMicros = micros(resolveOptions().maxCostUsd);
    const repeats = 2, sharedMicros = 4_000_000;
    const id = batch.freeze({
      tasks: tasks.map(task => ({ task, family: 'fixture/' + task.id })),
      variants, variable: 'intentView', repeats, maxMicros, ...(shared ? { sharedMicros } : {}),
    });
    const budget = variants.length * (shared ? sharedMicros : tasks.length * repeats * maxMicros);
    const result = await startSyntheticPlan(database, id, budget, trial => {
      const task = tasks.find(task => task.id === trial.taskId)!;
      return runNote(database, 'accepted', { batch: trial, task });
    });
    if (result.decision !== 'done') throw new Error('Synthetic batch start not confirmed');
    batch.reveal(id);
    return { planId: id, report: batch.report(id) };
  } finally { batch.close(); }
}
