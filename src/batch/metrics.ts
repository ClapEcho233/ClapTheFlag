import { qualityFields, type Outcome, type Quality } from '../judging.js';
import type { usageSummary } from '../report.js';
import { integer, purposes, roleFor } from '../runtime/policy.js';
import type { Qualification } from './types.js';

export type Observation = {
  trialId: string; fingerprint: string; ordinal: number | null; repetitions: number;
  family: string; qualification: Qualification; frozenQualification?: Qualification; started: boolean;
  outcome: Outcome | 'planned' | 'running' | 'waiting';
  reason: string; conditions: string; interventions: string[];
  knownMicros: number; pending: number;
  availableMicros?: number;
  cleanup?: string;
  quality?: Quality;
  times?: { queue?: number; preparation?: number; solving?: number; judging?: number; cleanup?: number; total?: number };
  usage?: ReturnType<typeof usageSummary>['byPurpose'];
};

function ratio(n: number, d: number, unknown = false) {
  const status = unknown ? 'unknown' : d ? 'known' : 'empty';
  return { numerator: unknown ? null : n, denominator: d, value: status === 'known' ? n / d : null, status };
}

const independent = (r: Observation) => !r.interventions.length;
const valid = (r: Observation) => independent(r) && ['solved', 'unsolved'].includes(r.outcome);
const pass = (r: Observation) => independent(r) && r.outcome === 'solved';
const sum = (values: number[]) => integer(values.reduce((n, x) => n + integer(x), 0));

function stats(values: number[]) {
  const ordered = [...values].sort((a, b) => a - b);
  const length = ordered.length, middle = Math.floor(length / 2);
  return {
    count: length, total: sum(values),
    median: !length ? null : length % 2 ? ordered[middle]! : (ordered[middle - 1]! + ordered[middle]!) / 2,
    p95: length ? ordered[Math.ceil(length * 0.95) - 1]! : null,
  };
}

function group(rows: readonly Observation[]) {
  const groups = new Map<string, Observation[]>();
  const ids = new Set<string>();
  for (const row of rows) {
    if (ids.has(row.trialId)) throw new Error('Duplicate trial');
    integer(row.repetitions, 1);
    if (row.ordinal !== null && integer(row.ordinal, 1) > row.repetitions) throw new Error('Invalid ordinal');
    if (!row.started && (row.outcome === 'solved' || row.outcome === 'unsolved')) throw new Error('Unstarted score');
    ids.add(row.trialId);
    const values = groups.get(row.fingerprint) ?? [];
    if (values.some(v => v.repetitions !== row.repetitions || v.family !== row.family ||
      (row.ordinal !== null && v.ordinal === row.ordinal))) throw new Error('Conflicting trial');
    values.push(row);
    if (values.length > row.repetitions) throw new Error('Invalid repeat count');
    groups.set(row.fingerprint, values);
  }
  return new Map([...groups].map(([fingerprint, data]) => {
    const expected = data[0]!.repetitions, complete = data.length === expected && data.every(valid);
    const first = data.find(r => r.ordinal === 1), successes = data.filter(pass).length;
    const status = expected === 1 ? 'single' : !complete ? 'incomplete' :
      successes === expected ? 'allPassed' : successes === 0 ? 'allFailed' : 'partial';
    return [fingerprint, {
      fingerprint, expected, complete, first, successes, status, data,
      unknownFirst: first === undefined && data.some(r => r.ordinal === null)
    }] as const;
  }));
}

function cost(rows: readonly Observation[], solved: number) {
  const knownMicros = sum(rows.map(r => r.knownMicros));
  const pending = sum(rows.map(r => r.pending));
  const unsettled = pending > 0 || rows.some(r => ['planned', 'running', 'waiting'].includes(r.outcome));
  return {
    knownMicros, pending, status: unsettled ? 'pending' : solved ? 'settled' : 'not_applicable',
    perSolveUsd: !unsettled && solved ? knownMicros / 1_000_000 / solved : null,
  };
}

export function summarize(rows: readonly Observation[]) {
  const tasks = [...group(rows).values()];
  const first = tasks.flatMap(t => t.first ? [t.first] : []);
  const unknown = tasks.some(t => t.unknownFirst);
  const planned = sum(tasks.map(t => t.expected));
  const successes = rows.filter(pass).length;
  const solved = tasks.filter(t => t.successes > 0).length;
  const effective = rows.filter(valid).length;
  const interventions = rows.filter(r => !independent(r));
  const assistedSuccesses = interventions.filter(r => r.outcome === 'solved');
  const assistedSolved = new Set(assistedSuccesses.map(r => r.fingerprint)).size;
  const stability = [...new Set(tasks.map(t => t.expected))].filter(n => n >= 2).sort((a, b) => a - b).map(n => {
    const subset = tasks.filter(t => t.expected === n);
    const count = (s: string) => subset.filter(t => t.status === s).length;
    const complete = subset.filter(t => t.complete).length;
    return {
      repetitions: n, complete, allPassed: count('allPassed'), allFailed: count('allFailed'),
      partial: count('partial'), incomplete: count('incomplete'), rate: ratio(count('allPassed'), complete)
    };
  });
  const fresh = tasks.filter(t => t.data.every(r => r.qualification === 'fresh'));
  const freshFamilies = new Set(fresh.map(t => t.data[0]!.family)).size;
  const families = (predicate: (r: Observation) => boolean) => [...new Set(rows.filter(predicate).map(r => r.family))];
  const byPurpose = purposes.flatMap(purpose => {
    const records = rows.flatMap(r => r.usage?.filter(u => u.purpose === purpose) ?? []);
    return records.length ? [{
      purpose, role: roleFor[purpose], requests: sum(records.map(u => u.requests)), pending: sum(records.map(u => u.pending)),
      confirmed: sum(records.map(u => u.confirmed)),
      heldMicros: sum(records.map(u => u.heldMicros)), heldTokens: sum(records.map(u => u.heldTokens)),
      minimumMicros: sum(records.map(u => u.minimumMicros)),
      unconfirmedMicros: records.some(u => u.unconfirmedMicros === null) ? null : sum(records.map(u => u.unconfirmedMicros!)),
      input: stats(records.map(u => u.knownInput)), output: stats(records.map(u => u.knownOutput)),
      cacheRead: stats(records.map(u => u.cacheRead)), cacheWrite: stats(records.map(u => u.cacheWrite)),
      tokens: stats(records.map(u => u.knownTokens)), micros: stats(records.map(u => u.knownMicros))
    }] : [];
  });
  const times = Object.fromEntries((['queue', 'preparation', 'solving', 'judging', 'cleanup', 'total'] as const)
    .map(phase => [phase, stats(rows.flatMap(r => r.times?.[phase] ?? []))]));
  const recorded = rows.flatMap(row => row.quality ?? []);
  const quality = Object.fromEntries(qualityFields.map(k => [k, sum(recorded.map(q => q[k]))])) as Quality;
  return {
    simulated: true, realPasses: 0, planned, started: rows.filter(r => r.started).length,
    completed: rows.filter(r => r.started && !['planned', 'running', 'waiting'].includes(r.outcome)).length,
    tasks: tasks.length, valid: effective, missing: planned - effective, cancelled: rows.filter(r =>
      r.reason === 'cancelled' || r.outcome === 'cancelled').length,
    notStarted: rows.filter(r => r.outcome === 'not_started').length,
    unavailable: rows.filter(r => r.reason === 'budget_unavailable').length,
    blockedByPending: rows.filter(r => r.reason === 'pending_reconciliation').length,
    preparationFailed: rows.filter(r => r.reason === 'preparation_failed').length,
    solved, successes, endToEnd: ratio(successes, planned), coverage: ratio(solved, tasks.length),
    passAt1: ratio(first.filter(pass).length, tasks.length, unknown),
    validPassAt1: ratio(first.filter(pass).length, first.filter(valid).length, unknown),
    fresh: {
      families: freshFamilies, tasks: fresh.length,
      passAt1: ratio(fresh.filter(t => t.first && pass(t.first)).length, fresh.length, fresh.some(t => t.unknownFirst)),
      lost: families(r => r.frozenQualification === 'fresh' && r.qualification !== 'fresh'),
      unknown: families(r => r.qualification === 'unknown'),
      regression: families(r => r.qualification === 'regression'),
      invalidOrUnknown: tasks.length - fresh.length
    },
    byTask: tasks.map(t => ({
      fingerprint: t.fingerprint, family: t.data[0]!.family, status: t.status,
      first: t.unknownFirst ? 'unknown' : !t.first || !valid(t.first) ? 'missing' : t.first.outcome,
      successes: t.successes, repetitions: t.expected
    })),
    stability, incomplete: tasks.filter(t => !t.complete && t.expected >= 2).length,
    assisted: {
      count: interventions.length, successes: assistedSuccesses.length, solved: assistedSolved,
      cost: cost(interventions, assistedSolved)
    },
    excluded: rows.filter(r => !valid(r)).map(r => ({
      trialId: r.trialId,
      reason: independent(r) ? r.reason : 'intervention'
    })),
    cost: cost(rows.filter(independent), solved), allKnownMicros: sum(rows.map(r => r.knownMicros)),
    byPurpose, times, unreleased: rows.filter(r => r.cleanup && !['none', 'released'].includes(r.cleanup)).length,
    quality: { ...quality, recorded: recorded.length, unknown: rows.filter(r => r.started && !r.quality).length,
      safetyStops: rows.filter(r => r.outcome === 'safety_stop').length },
    evidence: '泛化未测', // Simulated results never establish real-task performance.
  };
}

export function compare(base: readonly Observation[], candidate: readonly Observation[], primary: 'passAt1' | 'solved') {
  const a = group(base), b = group(candidate);
  const left = summarize(base), right = summarize(candidate);
  const leftOnly = [...a.keys()].filter(k => !b.has(k));
  const rightOnly = [...b.keys()].filter(k => !a.has(k));
  const common = [...a.keys()].filter(k => b.has(k));
  const missing: string[] = [], different: string[] = [];
  const first = { improved: [] as string[], regressed: [] as string[], both: [] as string[], neither: [] as string[] };
  const repeats: { fingerprint: string; before: number; after: number; repetitions: number; delta: number }[] = [];
  const pairs: { fingerprint: string; ordinal: number; before: boolean; after: boolean }[] = [];
  for (const key of common) {
    const l = a.get(key)!, r = b.get(key)!;
    let complete = l.complete && r.complete && l.expected === r.expected;
    // Only pair pre-registered ordinals, never sort by completion time or success.
    const beforeRows = new Map(l.data.map(t => [t.ordinal, t]));
    const afterRows = new Map(r.data.map(t => [t.ordinal, t]));
    const known = new Set([...beforeRows.keys(), ...afterRows.keys()].filter(n => n !== null));
    if (known.size < Math.max(l.expected, r.expected)) {
      complete = false;
      missing.push(key + '/unknown');
    }
    for (const ordinal of [...known].sort((x, y) => x - y)) {
      const x = beforeRows.get(ordinal), y = afterRows.get(ordinal);
      if (!x || !y || !valid(x) || !valid(y)) {
        missing.push(key + '/' + ordinal);
        complete = false;
        continue;
      }
      if (x.conditions !== y.conditions || x.family !== y.family || x.qualification !== y.qualification ||
        x.repetitions !== y.repetitions || x.availableMicros !== y.availableMicros) {
        different.push(key + '/' + ordinal);
        complete = false;
        continue;
      }
      const before = pass(x), after = pass(y);
      pairs.push({ fingerprint: key, ordinal, before, after });
      if (ordinal !== 1) continue;
      first[before ? (after ? 'both' : 'regressed') : (after ? 'improved' : 'neither')].push(key);
    }
    if (complete && l.expected > 1) repeats.push({
      fingerprint: key, before: l.successes, after: r.successes,
      repetitions: l.expected, delta: (r.successes - l.successes) / l.expected
    });
  }
  const n = Object.values(first).reduce((total, arr) => total + arr.length, 0);
  const change = (keys: string[]) => {
    const selected = keys.filter(k => first.improved.includes(k)).length - keys.filter(k => first.regressed.includes(k)).length;
    return keys.length ? selected / keys.length : null;
  };
  const fresh = pairs.filter(p => p.ordinal === 1 && a.get(p.fingerprint)?.first?.qualification === 'fresh')
    .map(p => p.fingerprint);
  return {
    primary, common, leftOnly, rightOnly, missing, different, pairs,
    first: {
      ...first, paired: n, delta: n ? (first.improved.length - first.regressed.length) / n : null,
      freshPaired: fresh.length, freshDelta: change(fresh)
    },
    repeats, meanRepeatDelta: repeats.length ? repeats.reduce((total, r) => total + r.delta, 0) / repeats.length : null,
    deltaSolved: right.solved - left.solved,
    deltaMicros: left.cost.status === 'pending' || right.cost.status === 'pending' ? null :
      right.cost.knownMicros - left.cost.knownMicros,
    evidence: !n ? '不可比较' : '泛化未测',
  };
}
