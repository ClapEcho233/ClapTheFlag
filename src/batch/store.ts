import { DatabaseSync } from 'node:sqlite';
import { randomUUID } from 'node:crypto';
import { Evaluation } from '../evaluation.js';
import { confirmsPass, qualityCounts, type Job, type Plan, type Result } from '../judging.js';
import { phaseTimes, usageSummary } from '../report.js';
import { jobCostMicros, resolveOptions } from '../preview.js';
import { prepareTask } from '../material.js';
import { initialInputSize } from '../runtime/initial.js';
import type { Attempt } from '../runtime/ledger.js';
import { digest, integer, upperBound } from '../runtime/policy.js';
import type { BatchPlan, BatchTrial, Settings } from './types.js';
import { compare, summarize, type Observation } from './metrics.js';
import { participation, runtime, runtimeUsage } from './runtime.js';
import { qualification, registerFamily } from './families.js';

type Mode = 'passAt1' | 'solved';
type Frozen = {
  id: string; variable: string; versions: string[]; mode: Mode; repeats: number;
  maxMicros: number; sharedMicros: number | null; freshOnly: boolean; blind: boolean;
  simulated: true; concurrency: 1; reminders: { rounds: number; reviewShare: number };
  stop: 'frozen_order'; valid: ['solved', 'unsolved'];
};
type Row = {
  trial: BatchTrial; phase: 'planned' | 'running' | 'waiting' | 'finished' | 'not_started';
  reason: string; interventions: string[]; available: number; knownFamily: boolean;
  frozenAt: number; claimedAt: number | null; endedAt: number | null;
};
type Options = { now?: () => number; readOnly?: boolean };
const decode = <T>(value: unknown) => JSON.parse(String(value)) as T;
function required(value: string) {
  if (typeof value !== 'string' || !value.trim()) throw new Error('Required field');
  return value;
}
function flag(value: unknown, fallback: boolean) {
  if (value === undefined) return fallback;
  if (typeof value !== 'boolean') throw new Error('Boolean option expected');
  return value;
}
function settings(input: Settings) {
  if (!input || typeof input !== 'object' || Object.getPrototypeOf(input) !== Object.prototype) throw new Error('Invalid settings');
  const entries = Object.entries(input).sort(([a], [b]) => a.localeCompare(b));
  for (const [k, v] of entries) {
    if (!k.trim() || (v !== null && typeof v !== 'string' && typeof v !== 'boolean' && !Number.isFinite(v))) {
      throw new Error('Invalid setting');
    }
  }
  return Object.fromEntries(entries) as Settings;
}

export class Batch {
  readonly #db: DatabaseSync;
  readonly #now: () => number;
  readonly #file: string;
  constructor(filename: string, options: Options = {}) {
    this.#file = filename;
    this.#now = options.now ?? Date.now;
    if (!options.readOnly) new Evaluation(filename).close();
    this.#db = new DatabaseSync(filename, { readOnly: options.readOnly ?? false });
    this.#db.exec('PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;');
    if (options.readOnly) return;
    this.#db.exec(`
      CREATE TABLE IF NOT EXISTS batch_plans(id TEXT PRIMARY KEY,data TEXT NOT NULL,revealed INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS batch_trials(id TEXT PRIMARY KEY,plan TEXT REFERENCES batch_plans,trial TEXT NOT NULL,
        phase TEXT NOT NULL,reason TEXT NOT NULL,interventions TEXT NOT NULL,available INTEGER NOT NULL,
        known INTEGER NOT NULL,frozen_at INTEGER NOT NULL,claimed_at INTEGER,ended_at INTEGER);
      CREATE INDEX IF NOT EXISTS batch_order ON batch_trials(plan,phase);
      CREATE TABLE IF NOT EXISTS batch_events(seq INTEGER PRIMARY KEY,plan TEXT,trial TEXT,at INTEGER,name TEXT,details TEXT);
      CREATE TABLE IF NOT EXISTS batch_alias(alias TEXT PRIMARY KEY, family TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS batch_taint(plan TEXT,family TEXT,reason TEXT,PRIMARY KEY(plan,family));
      CREATE TABLE IF NOT EXISTS rt_family(family TEXT,plan TEXT,request TEXT PRIMARY KEY,state TEXT);
      CREATE INDEX IF NOT EXISTS family_lookup ON rt_family(family);`);
  }

  close() { this.#db.close(); }

  #transaction<T>(fn: () => T, write = true) {
    this.#db.exec(write ? 'BEGIN IMMEDIATE' : 'BEGIN');
    try {
      const result = fn();
      this.#db.exec('COMMIT');
      return result;
    } catch (e) {
      this.#db.exec('ROLLBACK');
      throw e;
    }
  }
  #log(plan: string, trial: string | null, name: string, details: object = {}) {
    this.#db.prepare('INSERT INTO batch_events(plan,trial,at,name,details) VALUES(?,?,?,?,?)')
      .run(plan, trial, integer(this.#now()), name, JSON.stringify(details));
  }
  #plan(id: string) {
    const row = this.#db.prepare('SELECT * FROM batch_plans WHERE id=?').get(id);
    if (!row) throw new Error('Unknown comparison plan');
    return { frozen: decode<Frozen>(row.data), revealed: Boolean(row.revealed) };
  }
  #rows(id: string): Row[] {
    return this.#db.prepare('SELECT * FROM batch_trials WHERE plan=? ORDER BY rowid').all(id)
      .map(row => ({
        trial: decode<BatchTrial>(row.trial), phase: row.phase as Row['phase'],
        reason: String(row.reason), interventions: decode<string[]>(row.interventions), available: Number(row.available),
        knownFamily: Boolean(row.known), frozenAt: Number(row.frozen_at),
        claimedAt: row.claimed_at === null ? null : Number(row.claimed_at),
        endedAt: row.ended_at === null ? null : Number(row.ended_at)
      }));
  }

  freeze(spec: BatchPlan) {
    const id = randomUUID(), variable = required(spec.variable);
    if (!spec.tasks.length || ![1, 2].includes(spec.variants.length) ||
      new Set(spec.variants.map(v => v.version)).size !== spec.variants.length) throw new Error('Invalid plan');
    const variants = spec.variants.map(v => {
      const normalized = settings(v.settings);
      const c = v.contract;
      if (c?.revision && (c.commit!==c.revision.commit || c.identity.digest!==digest([c.revision.code,c.tools])))
        throw new Error('Code or tool drift');
      if (c && (digest(resolveOptions(normalized)) !== c.settingsHash || digest(c.config) !== c.settingsHash ||
        ((spec.blind ?? true) && c.questionVersions.length > 0))) throw new Error('Configuration drift');
      return {
        version: required(v.version), settings: normalized, evalRunId: randomUUID(),
        ...(v.contract ? { contract: structuredClone(v.contract) } : {})
      };
    });
    const controls = variants.map(({ settings, contract: c }) => digest([
      Object.entries(settings).filter(([k]) => k !== variable),
      c && [c.model, c.modelLimits, c.commit, c.revision, c.backend, c.price, c.retentionAfterJudgeMs, c.useUntil, c.retry, c.judge,
        c.workspaceNetwork, c.outputCache, c.automaticContinuation, c.questionVersions, c.reference,
        c.identity.host, c.identity.sdk, c.identity.mode, c.identity.plugin],
    ]));
    if (controls.some(hash => hash !== controls[0])) throw new Error('More than one comparison variable');
    const ceiling = spec.maxMicros;
    const caps = new Map(variants.map(v => [v.version, jobCostMicros(v.contract?.config, ceiling)]));
    const plan: Frozen = {
      id, variable, versions: variants.map(v => v.version),
      mode: spec.sharedMicros === undefined ? 'passAt1' : 'solved',
      repeats: integer(spec.repeats ?? 1, 1), maxMicros: ceiling ?? Math.max(...caps.values()),
      sharedMicros: spec.sharedMicros === undefined ? null : integer(spec.sharedMicros),
      freshOnly: flag(spec.freshOnly, true), blind: flag(spec.blind, true),
      simulated: true, concurrency: 1, reminders: { rounds: 60, reviewShare: 0.15 },
      stop: 'frozen_order', valid: ['solved', 'unsolved']
    };
    integer(spec.tasks.length * variants.length * plan.repeats, 1);
    return this.#transaction(() => {
      const now = integer(this.#now());
      this.#db.prepare('INSERT INTO batch_plans VALUES(?,?,?)').run(id, JSON.stringify(plan), +!plan.blind);
      const tasks = spec.tasks.map(entry => {
        const { task, fingerprint: original } = prepareTask(entry.task);
        const family = registerFamily(this.#db, task, entry.family);
        return { task, original, family, known: entry.family !== null };
      });
      if (new Set(tasks.map(t => t.family.fingerprint)).size !== tasks.length) throw new Error('Duplicate task');
      const insert = this.#db.prepare("INSERT INTO batch_trials VALUES(?,?,?,'planned','planned','[]',?,?,?,NULL,NULL)");
      for (const { task, original, family, known } of tasks) {
        const eligible = qualification(this.#db, family.id, id, known);
        // Store only the first reservation bound. Actual usage and later
        // admissions still belong to the shared ledger, even on the first call.
        const measured = variants.map(variant => {
          const c = variant.contract;
          if (!c) return variant;
          const output = Math.min(c.config.maxOutputTokens ?? Infinity, c.modelLimits.maxOutputTokens);
          return { ...variant, initialUpper: upperBound(c.price, initialInputSize(c.config, task), output) };
        });
        for (let ordinal = 1; ordinal <= plan.repeats; ordinal++) for (const variant of measured) {
          const limit = caps.get(variant.version)!;
          const trial: BatchTrial = {
            ...variant, trialId: randomUUID(), planId: id, ordinal, repetitions: plan.repeats,
            source: task.source, taskId: task.id, original, fingerprint: family.fingerprint,
            versions: [digest(task.prompt), ...task.materials.map(m => digest([m.name, m.text]))],
            conditions: digest([controls[0], plan.repeats, plan.maxMicros, plan.sharedMicros, plan.blind]),
            family: { id: family.id, plan: id, freshOnly: plan.freshOnly }, qualification: eligible,
            maxMicros: limit, sharedMicros: plan.sharedMicros, blind: plan.blind,
          };
          insert.run(trial.trialId, id, JSON.stringify(trial), limit, +known, now);
        }
      }
      this.#log(id, null, 'frozen', { fingerprint: digest(plan), trials: tasks.length * variants.length * plan.repeats });
      return id;
    });
  }

  #available(trial: BatchTrial) {
    const attempts = trial.sharedMicros !== null && this.#db.prepare("SELECT 1 FROM sqlite_schema WHERE name='rt_attempts'").get()
      ? this.#db.prepare('SELECT data FROM rt_attempts WHERE batch=?').all(trial.evalRunId) : [];
    let remaining = BigInt(trial.sharedMicros ?? trial.maxMicros), pending = 0n, held = 0n;
    for (const row of attempts) {
      const a = decode<Attempt>(row.data);
      if (a.actual) remaining -= BigInt(a.actual.micros);
      else if (a.stage === 'pending_reconciliation') {
        const known = BigInt(a.provisional?.minimum.micros ?? 0);
        remaining -= known;
        pending += BigInt(a.provisional?.maximum.micros ?? a.upper.micros) - known;
      } else if (['reserved', 'permitted', 'sent'].includes(a.stage)) held += BigInt(a.upper.micros);
    }
    const available = Math.max(0, Math.min(trial.maxMicros, Number(remaining - pending - held)));
    const required = BigInt(trial.initialUpper?.micros ?? 1);
    const maxTokens = trial.contract?.config.maxTokens;
    const tokenGap = maxTokens !== undefined && (trial.initialUpper?.tokens ?? 0) > maxTokens;
    const reason = trial.contract && !trial.initialUpper ? 'preparation_failed' :
      tokenGap || trial.maxMicros < required || remaining < required ? 'budget_unavailable' :
      remaining - pending < required ? 'pending_reconciliation' :
      remaining - pending - held < required ? 'contended' : undefined;
    return { available, reason };
  }
  #settle(row: Row, reason: string) {
    const { trial } = row;
    const completed = this.#db.prepare('SELECT result FROM outcomes WHERE trial_id=?').get(trial.trialId);
    const result = completed && decode<Result>(completed.result);
    if (result) reason = result.reason;
    else if (this.#db.prepare('SELECT 1 FROM trials WHERE id=?').get(trial.trialId)) return false;
    const phase = result && result.outcome !== 'not_started' ? 'finished' : 'not_started';
    const change = this.#db.prepare(`UPDATE batch_trials SET phase=?,reason=?,ended_at=? WHERE id=?
      AND phase IN ('planned','running','waiting')`)
      .run(phase, reason, integer(this.#now()), trial.trialId);
    if (change.changes) {
      this.#log(trial.planId, trial.trialId, phase, { reason });
      if (!this.#db.prepare("SELECT 1 FROM batch_trials WHERE plan=? AND phase IN ('planned','running','waiting')")
        .get(trial.planId)) {
        // Later plans can expose a family that was untouched here. Preserve
        // this horizon while still reconciling earlier permits and findings.
        const through = Number(this.#db.prepare('SELECT MAX(rowid) AS n FROM rt_family').get()?.n ?? 0);
        this.#log(trial.planId, null, 'completed', { through });
      }
    }
    return true;
  }

  #claim(id: string) {
    return this.#transaction(() => {
      this.#plan(id);
      for (const row of this.#rows(id)) {
        // A result can be durable before the owner has finished cancellation
        // and cleanup. The owner, not its receipt, releases the execution slot.
        if (row.phase === 'running') return;
        if (row.phase === 'waiting') {
          if (!this.#settle(row, 'interrupted')) return;
          continue;
        }
        if (row.phase !== 'planned') continue;
        const trial = row.trial;
        const eligible = qualification(this.#db, trial.family.id, id, row.knownFamily);
        const { available, reason } = this.#available(trial);
        this.#db.prepare('UPDATE batch_trials SET available=? WHERE id=?').run(available, trial.trialId);
        if (reason === 'contended') return;
        if ((trial.family.freshOnly && eligible !== 'fresh') || reason) {
          this.#settle(row, reason ?? eligible);
          continue;
        }
        this.#db.prepare("UPDATE batch_trials SET phase='running',claimed_at=? WHERE id=?")
          .run(integer(this.#now()), trial.trialId);
        this.#log(id, trial.trialId, 'claimed', { available, eligible });
        return trial;
      }
    });
  }

  async run(id: string, execute: (trial: BatchTrial) => Promise<unknown>) {
    const waiting = this.#db.prepare("SELECT id FROM batch_trials WHERE plan=? AND phase='waiting'").get(id);
    if (waiting) {
      const evaluation = new Evaluation(this.#file, { now: this.#now });
      try { evaluation.tick(String(waiting.id)); }
      finally { evaluation.close(); }
    }
    for (;;) {
      const trial = this.#claim(id);
      if (!trial) break;
      let reason = 'not_enrolled';
      try { await execute(structuredClone(trial)); }
      catch { reason = 'preparation_failed'; }
      // The callback's return value is never a verdict. Only a registered
      // candidate may keep the trial alive once its execution has exited.
      if (this.#db.prepare(`SELECT 1 FROM trials t LEFT JOIN outcomes o ON t.id=o.trial_id
        LEFT JOIN jobs j ON j.trial_id=t.id WHERE t.id=? AND o.result IS NULL
        AND json_extract(j.data,'$.stopped') IS NULL`).get(trial.trialId)) {
        const evaluation = new Evaluation(this.#file, { now: this.#now });
        try { evaluation.stop(trial.trialId, reason === 'preparation_failed' ? 'environment_error' : 'interrupted'); }
        finally { evaluation.close(); }
      }
      const closed = this.#transaction(() => {
        const row = this.#rows(id).find(r => r.trial.trialId === trial.trialId)!;
        if (row.phase !== 'running' || this.#settle(row, reason)) return true;
        this.#db.prepare("UPDATE batch_trials SET phase='waiting' WHERE id=?").run(trial.trialId);
        this.#log(id, trial.trialId, 'waiting');
        return false;
      });
      if (!closed) break;
    }
    return this.report(id);
  }

  // Called by the supervisor only after independently confirming that the old
  // executor exited. A claim is never silently recycled or sent a second time.
  reconcile(id: string, trialId: string, stopped: boolean) {
    if (stopped !== true) throw new Error('Prior execution not stopped');
    const prior = this.#transaction(() => {
      const row = this.#rows(id).find(r => r.trial.trialId === trialId);
      if (!row || row.phase !== 'running') return;
      const job = this.#db.prepare('SELECT id FROM jobs WHERE trial_id=?').get(trialId);
      const worker = job && runtime(this.#db, String(job.id));
      if (worker && !['closed', 'cancelled'].includes(worker.phase)) throw new Error('Active runtime');
      this.#log(id, trialId, 'reconciled');
      if (this.#settle(row, 'interrupted')) return;
      return row;
    });
    if (!prior) return;
    const evaluation = new Evaluation(this.#file, { now: this.#now });
    try { evaluation.stop(trialId, 'interrupted'); }
    finally { evaluation.close(); }
    this.#transaction(() => {
      if (!this.#settle(prior, 'interrupted')) {
        this.#db.prepare("UPDATE batch_trials SET phase='waiting' WHERE id=? AND phase='running'").run(trialId);
      }
    });
  }

  cancel(id: string) {
    const active = this.#transaction(() => {
      this.#plan(id);
      const running = [];
      for (const row of this.#rows(id)) {
        if (row.phase === 'planned') this.#settle(row, 'cancelled');
        else if (row.phase === 'running' || row.phase === 'waiting') {
          if (!this.#db.prepare('SELECT 1 FROM trials WHERE id=?').get(row.trial.trialId)) this.#settle(row, 'cancelled');
          else running.push(row);
        }
      }
      return running;
    });
    const evaluation = new Evaluation(this.#file, { now: this.#now });
    try {
      for (const row of active) {
        evaluation.stop(row.trial.trialId, 'cancelled');
        this.#transaction(() => this.#settle(row, 'cancelled'));
      }
    } finally { evaluation.close(); }
  }

  assist(id: string, trialId: string, reason: 'hint' | 'model' | 'budget' | 'manual_clean_room') {
    if (!['hint', 'model', 'budget', 'manual_clean_room'].includes(reason)) throw new Error('Unknown intervention');
    this.#transaction(() => {
      const row = this.#rows(id).find(r => r.trial.trialId === trialId);
      if (!row || row.trial.blind || row.phase !== 'running' ||
        this.#db.prepare('SELECT 1 FROM outcomes WHERE trial_id=?').get(trialId)) throw new Error('Intervention forbidden');
      if (row.interventions.includes(reason)) return;
      this.#db.prepare('UPDATE batch_trials SET interventions=? WHERE id=?')
        .run(JSON.stringify([...row.interventions, reason]), trialId);
      this.#log(id, trialId, 'intervention', { reason });
    });
  }

  // Record a positive, retrospective finding. Existing reports retain the
  // frozen qualification; only the currently applicable fresh subset changes.
  invalidate(id: string, family: string, reason: 'prior_exposure' | 'related_material') {
    if (!['prior_exposure', 'related_material'].includes(reason)) throw new Error('Unknown invalidation');
    this.#transaction(() => {
      if (!this.#rows(id).some(r => r.trial.family.id === family)) throw new Error('Unknown family');
      const added = this.#db.prepare('INSERT OR IGNORE INTO batch_taint VALUES(?,?,?)').run(id, family, reason);
      if (!added.changes) return;
      this.#db.prepare("INSERT INTO rt_family VALUES(?,?,?,'exposed')").run(family, 'outside', randomUUID());
      this.#log(id, null, 'invalidated', { family, reason });
    });
  }

  reveal(id: string) {
    return this.#transaction(() => {
      const { revealed } = this.#plan(id);
      if (revealed) return false;
      for (const row of this.#rows(id)) {
        if (row.phase === 'waiting' && this.#settle(row, 'interrupted')) continue;
        if (!['finished', 'not_started'].includes(row.phase)) throw new Error('Plan incomplete');
      }
      this.#db.prepare('UPDATE batch_plans SET revealed=1 WHERE id=?').run(id);
      this.#db.prepare('UPDATE trials SET revealed=1 WHERE id IN (SELECT id FROM batch_trials WHERE plan=?)').run(id);
      this.#log(id, null, 'revealed');
      return true;
    });
  }

  #observation(row: Row, through: number): Observation & { frozenQualification: BatchTrial['qualification'] } {
    const { trial } = row;
    const data = this.#db.prepare(`SELECT e.plan,j.data,o.result FROM trials t
      JOIN eval_runs e ON e.id=t.eval_id LEFT JOIN jobs j ON j.trial_id=t.id
      LEFT JOIN outcomes o ON o.trial_id=t.id WHERE t.id=?`).get(trial.trialId);
    const job = data?.data ? decode<Job>(data.data) : undefined;
    const result = data?.result ? decode<Result>(data.result) : undefined;
    const plan = data ? decode<Plan>(data.plan) : undefined;
    if (result?.outcome === 'solved') {
      const verified = job && plan && this.#db.prepare('SELECT received_at,data FROM receipts WHERE trial_id=? AND audit_only=0')
        .all(trial.trialId).some(r => confirmsPass({ job, plan, result, revealed: true }, Number(r.received_at), decode(r.data)));
      if (!verified) {
        result.outcome = 'judge_error';
        result.reason = 'unverified_acceptance';
      }
    }
    const worker = job && runtime(this.#db, job.jobId);
    const requests = worker && job ? runtimeUsage(this.#db, job.jobId) : job?.requests ?? [];
    const usage = usageSummary(requests);
    const quality = qualityCounts(job?.quality);
    const scope = worker?.plan;
    const { interventions } = participation(this.#db, { plan, job, result }, worker, row);
    const times = phaseTimes(job, result, { queuedAt: row.frozenAt, claimedAt: row.claimedAt, endedAt: row.endedAt });
    const eligible = qualification(this.#db, trial.family.id, trial.planId, row.knownFamily, through);
    return {
      trialId: trial.trialId, fingerprint: trial.fingerprint, ordinal: trial.ordinal, repetitions: trial.repetitions,
      family: trial.family.id, frozenQualification: trial.qualification, qualification: eligible,
      started: !!job, outcome: result?.outcome ?? (job?.stopped ? 'waiting' : row.phase === 'finished' ? 'interrupted' : row.phase),
      reason: result?.reason ?? job?.stopped ?? (row.phase === 'running' ? 'running' : row.reason),
      conditions: trial.contract ? trial.conditions : digest([trial.conditions, plan?.timing, plan?.model, plan?.judge.id, plan?.judge.version,
        scope?.limits, scope?.price, scope?.retry]),
      interventions, knownMicros: usage.knownMicros, pending: Math.max(usage.pending, +usage.unknownCost),
      availableMicros: row.available, cleanup: job?.cleanup ?? 'none', times, usage: usage.byPurpose,
      ...(quality && { quality }),
    };
  }

  plans() { return this.#db.prepare('SELECT id FROM batch_plans ORDER BY rowid').all().map(row => String(row.id)); }

  report(id: string) {
    return this.#transaction(() => {
      const { frozen, revealed } = this.#plan(id);
      const rows = this.#rows(id);
      for (const row of rows) {
        if (row.phase === 'waiting' && this.#db.prepare('SELECT 1 FROM outcomes WHERE trial_id=?').get(row.trial.trialId)) {
          row.phase = 'finished';
        }
      }
      const progress = {
        planned: rows.length, running: rows.filter(r => ['running', 'waiting'].includes(r.phase)).length,
        waiting: rows.filter(r => r.phase === 'waiting').length,
        finished: rows.filter(r => r.phase === 'finished').length, notStarted: rows.filter(r => r.phase === 'not_started').length,
        queued: rows.filter(r => r.phase === 'planned').length
      };
      if (!revealed) return { blind: true as const, progress };
      const completed = this.#db.prepare("SELECT details FROM batch_events WHERE plan=? AND name='completed'").get(id);
      const through = completed ? decode<{ through: number }>(completed.details).through : Number.MAX_SAFE_INTEGER;
      const variants = frozen.versions.map(version => {
        const selected = rows.filter(r => r.trial.version === version);
        const observations = selected.map(row => this.#observation(row, through));
        const trial = selected[0]!.trial;
        return {
          version, evalRunId: trial.evalRunId, settings: trial.settings, contract: trial.contract ?? 'unknown',
          maxMicros: trial.maxMicros,
          scores: summarize(observations), trials: observations
        };
      });
      return {
        blind: false as const, progress, plan: frozen, variants,
        comparison: variants.length === 2 ? compare(variants[0]!.trials, variants[1]!.trials, frozen.mode) : null,
      };
    }, false);
  }
}
