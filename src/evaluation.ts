import { createPublicKey, randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { deadlines, windowAt, type Timing } from './deadlines.js';
import type { Identity } from './identity.js';
import { prepareTask } from './material.js';
import {
  adjudicate, advance, authenticate, confirmsPass, register, stopSolving, submissionBudget, type StopCause,
  qualityCounts, type Action, type Binding, type Job, type Judge, type Plan, type Quality, type State, type Usage,
} from './judging.js';
import { closeWorker, participation, runtime, runtimeUsage, submissionOrigin, verifyEnrollment } from './batch/runtime.js';
import { registerFamily } from './batch/families.js';
import type { BatchTrial } from './batch/types.js';
import { purposes } from './runtime/policy.js';
import { beginPreparation } from './runtime/ledger.js';
import { checkStart } from './offline/start.js';
import { project } from './report.js';
import type { SignedReceipt } from './receipt.js';

type Options = { now?: () => number; auditGrant?: symbol; readOnly?: boolean };
type Enrollment = {
  providerTrial?:string;
  original?:{task:import('./material.js').PublicTask;family:string|null;raw?:Buffer};
  identity: Identity; judge: Judge; timing?: Timing; blind?: boolean; tools?: readonly string[];
  batch?: BatchTrial; model?: string; maxSubmissions?:number;
};
type StoredReceipt = { receivedAt: number; signed: SignedReceipt; auditOnly: boolean };
type StoredEvent = { at: number; name: string; details: object };
export type JudgeReview = (trialId:string, submissionId:string, now:number)=>SignedReceipt|undefined;

// Legacy single-trial records remain readable without rewriting the database.
export class Evaluation {
  readonly #db: DatabaseSync;
  readonly #now: () => number;
  readonly #grant: symbol | undefined;

  constructor(filename: string, options: Options = {}) {
    this.#now = options.now ?? Date.now;
    this.#grant = options.auditGrant;
    this.#db = new DatabaseSync(filename, { readOnly: options.readOnly ?? false });
    this.#db.exec('PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;');
    if (options.readOnly) return;
    this.#db.exec(`
      CREATE TABLE IF NOT EXISTS batch_alias(alias TEXT PRIMARY KEY, family TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS eval_runs(id TEXT PRIMARY KEY, plan TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS trials(
        id TEXT PRIMARY KEY, eval_id TEXT UNIQUE NOT NULL REFERENCES eval_runs,
        revealed INTEGER NOT NULL, last_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS jobs(
        trial_id TEXT PRIMARY KEY REFERENCES trials, id TEXT UNIQUE NOT NULL,
        run_id TEXT UNIQUE, data TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS outcomes(trial_id TEXT PRIMARY KEY REFERENCES trials, result TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS events(
        seq INTEGER PRIMARY KEY, trial_id TEXT NOT NULL REFERENCES trials,
        at INTEGER NOT NULL, name TEXT NOT NULL, details TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS receipts(
        trial_id TEXT NOT NULL REFERENCES trials, issuer TEXT NOT NULL, receipt_id TEXT NOT NULL,
        signature TEXT NOT NULL, received_at INTEGER NOT NULL, data TEXT NOT NULL, audit_only INTEGER NOT NULL,
        PRIMARY KEY(issuer,receipt_id,signature));
    `);
  }

  close() { this.#db.close(); }

  #transaction<T>(fn: () => T, mode: 'write' | 'read' = 'write') {
    this.#db.exec(mode === 'write' ? 'BEGIN IMMEDIATE' : 'BEGIN');
    try {
      const value = fn();
      this.#db.exec('COMMIT');
      return value;
    } catch (error) {
      this.#db.exec('ROLLBACK');
      throw error;
    }
  }

  #load(id: string) {
    const row = this.#db.prepare(`
      SELECT e.plan,t.revealed,t.last_at,j.data,o.result FROM trials t
      JOIN eval_runs e ON t.eval_id=e.id LEFT JOIN jobs j ON j.trial_id=t.id
      LEFT JOIN outcomes o ON o.trial_id=t.id WHERE t.id=?`).get(id);
    if (!row) throw new Error('Unknown trial');
    const state: State = {
      plan: JSON.parse(String(row.plan)), revealed: Boolean(row.revealed),
      ...(row.data ? { job: JSON.parse(String(row.data)) } : {}),
      ...(row.result ? { result: JSON.parse(String(row.result)) } : {}),
    };
    return { state, lastAt: Number(row.last_at) };
  }

  #event(id: string, now: number, name: string, details: object = {}) {
    this.#db.prepare('INSERT INTO events(trial_id,at,name,details) VALUES(?,?,?,?)')
      .run(id, now, name, JSON.stringify(details));
  }

  // Acquire the writer lock before sampling time. A replay cannot backdate a receipt.
  #change<T>(id: string, apply: (action: Action) => T) {
    return this.#transaction(() => {
      const { state, lastAt } = this.#load(id);
      const now = this.#now();
      if (!Number.isSafeInteger(now) || now < lastAt) throw new Error('Invalid or regressing clock');
      const finished = !!state.result;
      const action: Action = { state, now, log: (name, details) => this.#event(id, now, name, details) };
      advance(action);
      const value = apply(action);
      const job = state.job;
      this.#db.prepare('UPDATE trials SET revealed=?,last_at=? WHERE id=?').run(+state.revealed, now, id);
      if (job) this.#db.prepare(`
        INSERT INTO jobs VALUES(?,?,?,?) ON CONFLICT(trial_id) DO UPDATE SET
        run_id=excluded.run_id,data=excluded.data`).run(id, job.jobId, job.host?.runId ?? null, JSON.stringify(job));
      if (job && (state.result || job.stopped)) {
        closeWorker(this.#db, job.jobId, state.result?.outcome === 'cancelled' ? 'cancelled' : 'closed', now);
      }
      if (!finished && state.result) {
        if (state.result.outcome === 'solved' && !this.#receipts(id).some(row =>
            !row.auditOnly && confirmsPass(state, row.receivedAt, row.signed))) throw new Error('Missing acceptance');
        this.#db.prepare('INSERT INTO outcomes VALUES(?,?)').run(id, JSON.stringify(state.result));
      }
      return value;
    });
  }

  enroll(input: unknown, options: Enrollment) {
    const { task, fingerprint, manifest } = prepareTask(input);
    const { judge, identity, batch } = options;
    const original=options.original;
    if (original && (batch || original.task.id!==task.id || original.task.source!==task.source ||
        !task.prompt.startsWith(original.task.prompt) || task.materials.some(m=>
          !original.task.materials.some(source=>source.name===m.name && source.text===m.text))))
      throw new Error('Invalid source association');
    if (!judge.id.trim() || !judge.version.trim() || !judge.publicKey.startsWith('-----BEGIN PUBLIC KEY-----')) {
      throw new Error('Invalid judge');
    }
    const publicKey = createPublicKey(judge.publicKey);
    if (publicKey.asymmetricKeyType !== 'ed25519') throw new Error('Unsupported judge key');
    const timing = options.timing ?? {};
    if (Object.keys(timing).some(key => !['maxDurationSec', 'judgeWaitSec', 'totalSec'].includes(key))) {
      throw new Error('Unknown timing field');
    }
    deadlines(0, 0, timing);
    const tools = options.tools ?? ['ctf_submit'];
    const { maxSubmissions } = options;
    if (maxSubmissions !== undefined && (!Number.isSafeInteger(maxSubmissions) || maxSubmissions < 0))
      throw new Error('Invalid submission limit');
    if (!tools.length || tools.some(name => typeof name !== 'string' || !name.trim())) throw new Error('Invalid tool list');
    if (batch && (batch.original !== fingerprint || (options.blind !== undefined && options.blind !== batch.blind))) {
      throw new Error('Frozen plan mismatch');
    }
    if (options.providerTrial !== undefined && (batch || identity.mode !== 'pi/provider-check' ||
      !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(options.providerTrial))) throw new Error('Invalid provider trial');
    const plan: Plan = {
      evalRunId: batch?.evalRunId ?? randomUUID(), trialId: batch?.trialId ?? options.providerTrial ?? randomUUID(), simulated: true,
      ...(batch ? { batchId: batch.planId } : {}),
      fingerprint, manifest, source: task.source, taskId: task.id, ordinal: batch?.ordinal ?? 1, group: 'offline',
      identity: { host: identity.host, sdk: identity.sdk, mode: identity.mode,
        plugin: identity.plugin, digest: identity.digest },
      judge: { id: judge.id, version: judge.version,
        publicKey: publicKey.export({ format: 'pem', type: 'spki' }).toString() },
      timing: { maxDurationSec: timing.maxDurationSec ?? 900, judgeWaitSec: timing.judgeWaitSec ?? 0,
        ...(timing.totalSec === undefined ? {} : { totalSec: timing.totalSec }) },
      blind: batch?.blind ?? options.blind ?? false, model: options.model ?? 'faux/note@1', allowedTools: [...tools],
      ...(maxSubmissions !== undefined && {maxSubmissions}),
    };
    if (batch?.contract) verifyEnrollment(batch, plan);
    const family = this.#transaction(() => {
      const now = this.#now();
      deadlines(now, now, plan.timing);
      const family = batch?.family ?? {
        id: registerFamily(this.#db, original?.task??task, original?.family??null, original?.raw).id, plan: plan.evalRunId, freshOnly: false,
      };
      if (batch) {
        if (batch.contract) checkStart(this.#db, batch, now);
        const row = this.#db.prepare('SELECT trial,phase FROM batch_trials WHERE id=? AND plan=?')
          .get(batch.trialId, batch.planId);
        if (row?.phase !== 'running' || row.trial !== JSON.stringify(batch)) throw new Error('Inactive batch trial');
      }
      // The legacy foreign key is unique per row. Freeze the logical evalRunId
      // in the plan while keeping distinct storage keys for members of a batch.
      const key = batch ? plan.trialId : plan.evalRunId;
      this.#db.prepare('INSERT INTO eval_runs VALUES(?,?)').run(key, JSON.stringify(plan));
      this.#db.prepare('INSERT INTO trials VALUES(?,?,?,?)').run(plan.trialId, key, +!plan.blind, now);
      this.#event(plan.trialId, now, 'planned', { family });
      return family;
    });
    return { task, trialId: plan.trialId, family };
  }

  start(id: string, preparation?: string) {
    return this.#change(id, ({ state, now, log }) => {
      if (state.result) throw new Error('Trial already closed');
      if (!state.job) {
        state.job = { jobId: randomUUID(), workerId: randomUUID(), startedAt: now,
          cleanup: 'held', candidates: [], requests: [], blocked: [] };
        log('started', { jobId: state.job.jobId });
        if (preparation) beginPreparation(this.#db, state.job.jobId, now, preparation);
      }
      return state.job.jobId;
    });
  }

  ready(id: string) {
    return this.#change(id, action => {
      const { state, now, log } = action;
      const job = state.job;
      if (!job || state.result) return false;
      if (!job.limits) {
        job.limits = deadlines(job.startedAt, now, state.plan.timing);
        job.readyAt = now;
        log('ready', job.limits);
        advance(action);
      }
      return !state.result && !job.stopped;
    });
  }

  #bindEpoch(id: string, job: Job, host: Binding) {
    const worker = runtime(this.#db, job.jobId);
    if (!worker) return;
    if (worker.phase !== 'running' || worker.plan.trial !== id || worker.active.worker !== job.workerId ||
        worker.active.branch !== host.sessionId || worker.active.worker !== host.agentSessionId ||
        (job.host && worker.active.epoch <= (job.boundEpoch ?? 1))) throw new Error('Stale runtime binding');
    job.boundEpoch = worker.active.epoch;
  }

  // A takeover in the request ledger fences the old host immediately. In the
  // gap before rebind, neither host may submit or conclude the trial.
  #current(job: Job, phase: 'running' | 'paused' = 'running') {
    const worker = runtime(this.#db, job.jobId);
    return worker ? worker.active.epoch === (job.boundEpoch ?? 1) &&
      worker.active.worker === job.workerId && worker.phase === phase : phase === 'running' && job.boundEpoch === undefined;
  }

  bind(id: string, { runId, sessionId, agentSessionId }: Binding) {
    this.#change(id, ({ state, log }) => {
      const job = state.job;
      if (!job?.limits || state.result || job.stopped || !runId || !sessionId || !agentSessionId) {
        throw new Error('Cannot bind Host');
      }
      if (job.host) {
        if (job.host.runId !== runId || job.host.sessionId !== sessionId || job.host.agentSessionId !== agentSessionId) {
          throw new Error('Host binding changed');
        }
        return;
      }
      this.#bindEpoch(id, job, { runId, sessionId, agentSessionId });
      job.host = { runId, sessionId, agentSessionId };
      log('host_bound', job.host);
    });
  }

  rebind(id: string, previous: Binding, next: Binding) {
    this.#change(id, ({ state, log }) => {
      const job = state.job;
      if (!job?.host || job.stopped || state.result || !next.runId || !next.sessionId || !next.agentSessionId ||
          job.host.runId !== previous.runId || job.host.sessionId !== previous.sessionId ||
          job.host.agentSessionId !== previous.agentSessionId || previous.runId === next.runId ||
          job.retiredRuns?.includes(next.runId)) throw new Error('Stale execution binding');
      this.#bindEpoch(id, job, next);
      (job.retiredRuns ??= []).push(previous.runId);
      job.host = { runId: next.runId, sessionId: next.sessionId, agentSessionId: next.agentSessionId };
      log('rebound', job.host);
    });
  }

  timing(id: string) {
    return this.#transaction(() => {
      const { plan, job } = this.#load(id).state;
      if (!job?.limits || job.readyAt === undefined) throw new Error('Not ready');
      const totalAt = plan.timing.totalSec === undefined ? null : job.startedAt + plan.timing.totalSec * 1000;
      if (totalAt !== null && !Number.isSafeInteger(totalAt)) throw new Error('Invalid total deadline');
      return { ...job.limits, startedAt: job.startedAt, readyAt: job.readyAt, totalAt };
    }, 'read');
  }

  submit(id: string, origin: Binding, input: unknown, permitted = true, proof?: { action: string; round: string }) {
    return this.#change(id, action => {
      const job = action.state.job;
      if (job && !job.stopped && !action.state.result) {
        if (!this.#current(job)) return { status: 'closed' } as const;
      }
      const result = register(action, origin, input, permitted && action.state.plan.allowedTools.includes('ctf_submit'));
      if (proof && job && result.status === 'submitted' && result.fresh) {
        job.candidates.find(c => c.id === result.submission.id)!.origin = submissionOrigin(this.#db, job, input, proof);
      }
      return result;
    });
  }

  // Stable business identities for the evidence ledger. Neither grants any access by itself.
  worker(id: string) {
    return this.#transaction(() => {
      const { job } = this.#load(id).state;
      if (!job) throw new Error('Trial not started');
      return { jobId: job.jobId, workerId: job.workerId, host: job.host ? { ...job.host } : null };
    }, 'read');
  }

  // Read-only solving-window check against the current clock without mutating persisted trial state.
  #inWindow(id: string, phase: 'running' | 'paused') {
    return this.#transaction(() => {
      const { state, lastAt } = this.#load(id);
      const now = this.#now();
      if (!Number.isSafeInteger(now) || now < lastAt) throw new Error('Invalid or regressing clock');
      const { job, result } = state;
      return !result && !!job?.limits && !job.stopped && windowAt(job.limits, now) === 'solving' &&
        this.#current(job, phase);
    }, 'read');
  }

  acceptsRequests(id: string) { return this.#inWindow(id, 'running'); }

  submissionBudget(id:string) {
    return this.#transaction(()=>submissionBudget(this.#load(id).state),'read');
  }

  acceptsResumeRequest(id: string) { return this.#inWindow(id, 'paused'); }

  // A refused plugin request on an auxiliary channel, audited without its payload.
  refused(id: string, channel: 'memory', op: string, cause: string) {
    this.#change(id, ({ log }) => log('channel_refused', { channel, op: op.slice(0, 32), cause: cause.slice(0, 64) }));
  }

  // Non-refusal operational notices on an auxiliary channel, audited without payloads.
  channelEvent(id: string, name: 'capture_unavailable' | 'review_nonconforming',
    details: { channel: 'memory'; op: string; capture?: string; reason?: string }) {
    const clean = {
      channel: details.channel, op: details.op.slice(0, 32),
      ...(details.capture === undefined ? {} : { capture: details.capture.slice(0, 32) }),
      ...(details.reason === undefined ? {} : { reason: details.reason.slice(0, 64) }),
    };
    this.#change(id, ({ log }) => log(name, clean));
  }

  receive(id: string, input: unknown, review?:JudgeReview) {
    const conflicts=new Map<string,string>();
    const status=this.#change(id, action => {
      const { state, now, log } = action;
      if (!authenticate(state, now, input)) {
        log('unverified');
        return 'unverified';
      }
      const r = input.receipt;
      const rows = this.#db.prepare('SELECT signature,data FROM receipts WHERE issuer=? AND receipt_id=?')
        .all(r.judgeId, r.id);
      if (rows.some(row => row.signature === input.signature)) return 'duplicate';
      const auditOnly = !!state.result || now >= state.job!.limits!.judgeAt;
      this.#db.prepare('INSERT INTO receipts VALUES(?,?,?,?,?,?,?)')
        .run(id, r.judgeId, r.id, input.signature, now, JSON.stringify(input), +auditOnly);
      log('verified', { receiptId: r.id, verdict: r.verdict });
      const previous = rows.map(row => (JSON.parse(String(row.data)) as SignedReceipt).receipt.digest);
      adjudicate(action, r, previous);
      if (review && !state.result && r.kind==='decision') {
        for (const c of state.job!.candidates) if (c.state==='conflict' &&
            (c.digest===r.digest || previous.includes(c.digest))) conflicts.set(c.id,c.digest);
      }
      return rows.length ? 'id_conflict' : 'recorded';
    });
    // Persist the freeze before handing only opaque IDs back to the judge.
    // A review has to pass the same signature, timing and duplicate checks.
    if (review) for (const [submission,digest] of conflicts) {
      const now=this.#now();
      const eligible=this.#transaction(()=>{
        const {state}=this.#load(id);
        return !state.result && now<state.job!.limits!.judgeAt &&
          state.job!.candidates.some(c=>c.id===submission && c.state==='conflict');
      },'read');
      if (!eligible) continue;
      let check;
      try { check=review(id,submission,now); } catch { continue; }
      if (check?.receipt?.kind==='review' && check.receipt.digest===digest) this.receive(id,check);
    }
    return status;
  }

  tick(id: string) { this.#change(id, () => {}); }

  stop(id: string, reason: Exclude<StopCause, 'completed'>) {
    this.#change(id, action => stopSolving(action, reason));
  }

  finish(id: string, runId: string, cause: StopCause) {
    this.#change(id, action => {
      const { state, log } = action;
      const job = state.job;
      if (!job?.host || job.host.runId !== runId) throw new Error('Wrong execution');
      if (job.hostState) return;
      if (!state.result && !job.stopped && !this.#current(job)) throw new Error('Stale runtime binding');
      job.hostState = cause === 'completed' ? 'completed' : cause === 'cancelled' ? 'cancelled' : 'failed';
      log('loop_ended', { status: job.hostState, cause });
      stopSolving(action, cause);
    });
  }

  hostEnded(id: string, runId: string, status: NonNullable<Job['hostState']>) {
    this.finish(id, runId, status === 'failed' ? 'environment_error' : status);
  }

  recordUsage(id: string, item: Usage) {
    this.#change(id, ({ state, log }) => {
      const job = state.job;
      if (!job || !item.id || !purposes.some(p=>p===item.purpose)) throw new Error('Invalid usage');
      if (runtime(this.#db, job.jobId)) throw new Error('Use runtime settlement');
      const prior = job.requests.find(r => r.id === item.id);
      if (prior && prior.purpose !== item.purpose) throw new Error('Usage identity changed');
      const row: Usage = prior ?? { id: item.id, purpose: item.purpose, input: null, output: null };
      let changed = !prior;
      for (const field of ['input', 'output', 'cacheRead', 'cacheWrite', 'micros'] as const) {
        const value = item[field], current = row[field];
        if (value === undefined && field !== 'input' && field !== 'output') continue;
        if (value !== null && (value === undefined || !Number.isSafeInteger(value) || value < 0)) {
          throw new Error('Invalid usage');
        }
        if (current === value || (current != null && value === null)) continue;
        if (current != null) throw new Error('Usage conflict');
        row[field] = value;
        changed = true;
      }
      if (!changed) return;
      if (!prior) job.requests.push(row);
      log('usage', { id: item.id });
    });
  }

  cleanup(id: string, status: Exclude<Job['cleanup'], 'held'>, evidence?: Quality & { lastEvent: number }) {
    this.#change(id, ({ state, log }) => {
      if (!state.job || state.job.cleanup === status || state.job.cleanup === 'released') return;
      if (evidence) {
        const quality = qualityCounts(evidence);
        if (!quality || !Number.isSafeInteger(evidence.lastEvent) || evidence.lastEvent < 0 ||
            status === 'releasing' || !state.result) throw new Error('Invalid evidence summary');
        state.job.quality = quality;
        log('evidence_summary', { through: evidence.lastEvent, quality });
      }
      state.job.cleanup = status;
      log('cleanup', { status });
    });
  }

  reveal(id: string) {
    this.#change(id, ({ state, log }) => {
      if (state.plan.batchId) throw new Error('Reveal the comparison plan, not an individual trial');
      if (!state.result) throw new Error('Trial is not finished');
      if (!state.revealed) {
        state.revealed = true;
        log('revealed');
      }
    });
  }

  #receipts(id: string): StoredReceipt[] {
    return this.#db.prepare('SELECT received_at,data,audit_only FROM receipts WHERE trial_id=? ORDER BY rowid')
      .all(id).map(row => ({ receivedAt: Number(row.received_at), signed: JSON.parse(String(row.data)),
        auditOnly: Boolean(row.audit_only) }));
  }

  #report(id: string) {
    const { state } = this.#load(id);
    if (!state.revealed) return project(state, []);
    const receipts = this.#receipts(id).filter(row => {
      if (row.auditOnly) return false;
      try { return authenticate(state, row.receivedAt, row.signed); }
      catch { return false; }
    });
    if (state.result?.outcome === 'solved' &&
        !receipts.some(row => confirmsPass(state, row.receivedAt, row.signed))) {
      state.result = { outcome: 'judge_error', reason: 'unverified_acceptance', at: state.result.at };
    }
    if (!state.job) return project(state, []);
    const job = state.job;
    const worker = runtime(this.#db, job.jobId);
    if (worker) job.requests = runtimeUsage(this.#db, job.jobId);
    const clock = this.#db.prepare(`SELECT
      MIN(at) FILTER (WHERE name='planned') AS planned,
      MIN(at) FILTER (WHERE name='cleanup' AND
        json_extract(CASE WHEN json_valid(details) THEN details END,'$.status')='released') AS released
      FROM events WHERE trial_id=? AND name IN ('planned','cleanup')`).get(id);
    const completion = worker && this.#db.prepare(`SELECT details FROM rt_audit
      WHERE job=? AND epoch=? AND name='completion_check' ORDER BY seq DESC LIMIT 1`)
      .get(job.jobId, worker.active.epoch);
    return project(state, receipts.map(row => row.signed.receipt), worker, {
      ...(typeof clock?.planned === 'number' && { plannedAt: clock.planned }),
      ...(job.cleanup === 'released' && typeof clock?.released === 'number' && { releasedAt: clock.released }),
      completion: completion?.details,
      ...participation(this.#db, state, worker),
    });
  }

  report(id: string) {
    return this.#transaction(() => this.#report(id), 'read');
  }

  reports() {
    return this.#transaction(() => this.#db.prepare('SELECT id FROM trials ORDER BY rowid')
      .all().map(row => this.#report(String(row.id))), 'read');
  }

  audit(id: string, grant: symbol) {
    if (!this.#grant || grant !== this.#grant) throw new Error('Audit access denied');
    return this.#transaction(() => {
      const { state } = this.#load(id);
      if (!state.revealed) throw new Error('Blind trial');
      const events: StoredEvent[] = this.#db.prepare('SELECT at,name,details FROM events WHERE trial_id=? ORDER BY seq')
        .all(id).map(row => ({ at: Number(row.at), name: String(row.name), details: JSON.parse(String(row.details)) }));
      if (state.job && runtime(this.#db, state.job.jobId)) state.job.requests = runtimeUsage(this.#db, state.job.jobId);
      return { ...state, events, receipts: this.#receipts(id) };
    }, 'read');
  }
}
