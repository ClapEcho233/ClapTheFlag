import { Batch, freezeOfflineVariant } from '../batch/index.js';
import { Ledger } from '../runtime/ledger.js';
import { auditPilot, pilotAdmission, type InvoiceRow } from '../runtime/pilot.js';
import { digest, integer } from '../runtime/policy.js';
import { startSyntheticPlan } from './authorization.js';
import { fixture, note } from './fixtures.js';
import { runNote } from './run.js';
import type { Supplier } from '../runtime/calls.js';

const tasks = [note, { ...note, id: 'second-notice', prompt: '按通知写出会面地点。',
  materials: [{ name: 'notice.txt', text: '会面地点定为 B 室。' }] }];
async function pilotPlan(count: number) {
  if (integer(count, 1) > 2) throw new Error('A pilot covers one or two tasks');
  const variant = await freezeOfflineVariant('rehearsal', {});
  const c = variant.contract!;
  const maxMicros = 3500000 * count;
  const selected = tasks.slice(0, count);
  const scope = { version: c.identity.digest, model: c.model, adapter: 'offline' as const,
    tariff: digest(c.price), authorization: digest(c), isolation: c.backend,
    judge: digest(c.judge), tasks: selected.map(digest), maxMicros };
  return { variant, selected, scope };
}

export async function previewPilot(count = 2) {
  const { scope } = await pilotPlan(count);
  return { mode: 'preview', tasks: count, requests: 0, realPasses: 0,
    admission: pilotAdmission(scope, {}, Date.now()) };
}

// This entry point is intentionally a synthetic rehearsal. There is no live
// fallback and the caller cannot install a provider by passing a JSON switch.
export async function rehearsePilot(file: string, count = 2, supplierFactory?: () => Supplier) {
  const { variant, selected, scope } = await pilotPlan(count);
  const batch = new Batch(file);
  const checks: ReturnType<typeof auditPilot>[] = [];
  let stopped = false;
  try {
    const planId = batch.freeze({ tasks: selected.map(task => ({ task, family: 'synthetic/' + task.id })),
      variable: 'rehearsal', variants: [variant], repeats: 1, sharedMicros: scope.maxMicros, blind: false });
    const start = await startSyntheticPlan(file, planId, scope.maxMicros, async trial => {
      try {
        const task = selected.find(item => item.id === trial.taskId)!;
        const supplier = supplierFactory?.() ?? fixture('accepted');
        const invoices: InvoiceRow[] = [];
        const completed = await runNote(file, 'accepted', { batch: trial, task,
          supplier: async packet => {
            const invoice = await supplier(packet);
            // The faux adapter estimates usage while streaming. For the
            // independent rehearsal invoice use explicit synthetic units on
            // both sides instead of the initially empty reply.usage object.
            const usage = invoice.usage === undefined ? {
              input: Buffer.byteLength(JSON.stringify(packet.context.messages)),
              output: Buffer.byteLength(JSON.stringify(invoice.reply.content)), cacheRead: 0, cacheWrite: 0,
            } : invoice.usage;
            invoices.push({ request: packet.request.id, purpose: packet.request.purpose, usage: structuredClone(usage) });
            return { ...invoice, usage };
          },
        });
        const ledger = new Ledger(file, Date.now, true);
        try {
          const result = auditPilot(ledger, completed, invoices);
          checks.push(result);
          if (!result.ok) stopped = true;
        } finally { ledger.close(); }
      } catch { stopped = true; }
      if (stopped) batch.cancel(planId);
    });
    const { progress } = batch.report(planId);
    return { mode: 'synthetic', planId, progress, checks,
      completed: start.decision === 'done' && !stopped && checks.length === count && checks.every(c => c.ok),
      admission: pilotAdmission(scope, {}, Date.now()), realPasses: 0, generalization: '泛化未测' };
  } finally { batch.close(); }
}
