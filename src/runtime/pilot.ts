import { assessRealRun, charge, digest, integer, type Purpose, type Usage, type UsageUpdate, usageFields } from './policy.js';
import type { Ledger } from './ledger.js';
import type { Evaluation } from '../evaluation.js';

export type PilotScope = {
  version: string; model: string; adapter: 'offline' | 'live'; tariff: string; authorization: string;
  isolation: string; judge: string; tasks: readonly string[]; maxMicros: number;
};
type Proofs = Parameters<typeof assessRealRun>[2];

// A proof set belongs to one concrete, ordered, bounded pilot. This check
// never constructs a client, reads a key, grants egress or approves a bill.
export function pilotFingerprint(scope: PilotScope) {
  if (![1, 2].includes(scope.tasks.length) || new Set(scope.tasks).size !== scope.tasks.length ||
      ![scope.version, scope.model, scope.tariff, scope.authorization, scope.isolation, scope.judge,
        ...scope.tasks].every(v => typeof v === 'string' && !!v.trim()) ||
      !['offline', 'live'].includes(scope.adapter)) throw new Error('Invalid pilot scope');
  integer(scope.maxMicros, 1);
  return digest(['pilot', scope.version, scope.model, scope.adapter, scope.tariff, scope.authorization,
    scope.isolation, scope.judge, scope.tasks, scope.maxMicros]);
}

export function pilotAdmission(scope: PilotScope, proofs: Proofs, now: number) {
  const fingerprint = pilotFingerprint(scope);
  const reasons: string[] = assessRealRun(fingerprint, integer(now), proofs).reasons;
  if (scope.adapter !== 'live' || scope.model.startsWith('faux/')) reasons.push('no_live_adapter');
  return { allowed: !reasons.length, reasons, fingerprint };
}

export type InvoiceRow = { request: string; purpose: Purpose; usage: UsageUpdate | null };
type Single = ReturnType<Evaluation['report']>;

// Compare observations at the independent supplier boundary with committed
// permits, debits, one authenticated result and ownership-based cleanup.
export function auditPilot(ledger: Ledger, report: Single, receipts: InvoiceRow[]) {
  if (report.blind || !report.jobId || report.execution === 'unknown') throw new Error('Incomplete audit input');
  const job = report.jobId;
  const issues = new Set<string>();
  const attempts = ledger.attempts(job);
  const { plan, active, phase } = ledger.state(job);
  const rows = attempts.filter(a => a.stage !== 'released');
  const events = ledger.events(job);
  const expected = new Set(rows.map(r => r.id));
  if (!rows.some(r => r.purpose === 'main' && r.submitted && r.delivered) ||
      report.outcome === 'solved' && !report.execution.independentSubmission) issues.add('decision');
  if (active.job !== job || plan.trial !== report.trialId || !['closed','cancelled'].includes(phase) ||
      report.phase !== 'finished' || !report.valid || report.outcome === 'solved' &&
        !report.receipts.some(r => r.verdict === 'accepted')) issues.add('outcome');
  if (!plan.price || report.usage.pending || report.usage.unknownCost) issues.add('metering');
  if (rows.length !== report.usage.requests || rows.length !== receipts.length ||
      receipts.some(r => !expected.has(r.request)) || new Set(receipts.map(r => r.request)).size !== receipts.length) {
    issues.add('requests');
  }
  let total = 0;
  for (const row of rows) {
    const log = events.filter(e => (e.details as { id?: string }).id === row.id).map(e => e.name);
    const sequence = ['authorized','reserved','permit','submitted','settled'];
    if (sequence.some((name, i) => log.filter(e => e === name).length !== 1 ||
        (i > 0 && log.indexOf(name) <= log.indexOf(sequence[i - 1]!)))) issues.add('sequence');
    const bill = receipts.find(r => r.request === row.id);
    const actual = row.actual;
    if (!row.submitted || !bill?.usage || !plan.price || !actual || bill.purpose !== row.purpose ||
        row.stage !== 'settled' || (row.delivery && !row.archived) ||
        usageFields.some(k => bill.usage?.[k] == null) || digest(charge(plan.price, bill.usage as Usage)) !== digest(actual) ||
        (['input', 'output', 'cacheRead', 'cacheWrite'] as const).some(k => row.usage?.[k] !== bill.usage?.[k]) ||
        actual.micros > row.upper.micros || actual.tokens > row.upper.tokens) issues.add('metering');
    total += actual?.micros ?? 0;
  }
  if (total !== report.usage.knownMicros || total > (plan.limits.job.micros ?? 0) ||
      events.some(e => e.name === 'billing_conflict')) issues.add('budget');
  const effects = ledger.effects(job);
  if (effects.some(e => e.state !== 'done') || new Set(effects.map(e => e.id)).size !== effects.length) issues.add('effect');
  if (report.cleanup !== 'released' || ledger.resources(job).some(r => r.state !== 'released')) issues.add('cleanup');
  return { trialId: report.trialId, requests: rows.length, knownMicros: total,
    ok: !issues.size, issues: [...issues], outcome: report.outcome, cleanup: report.cleanup };
}
