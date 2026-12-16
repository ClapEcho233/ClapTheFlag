import { createPublicKey, randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { deadlines, windowAt, type Timing } from './deadlines.js';
import type { Identity } from './identity.js';
import { prepareTask } from './material.js';
import {
  adjudicate, advance, authenticate, register, terminal,
  type Action, type Binding, type Job, type Judge, type Plan, type State, type Usage,
} from './judging.js';
import { project } from './report.js';
import type { SignedReceipt } from './receipt.js';

type Options = { now?: () => number; auditGrant?: symbol; readOnly?: boolean };
type Enrollment = { identity: Identity; judge: Judge; timing?: Timing; blind?: boolean; tools?: readonly string[] };
type StoredReceipt = { receivedAt: number; signed: SignedReceipt; auditOnly: boolean };
type StoredEvent = { at: number; name: string; details: object };

// This database belongs to evaluation only. Never open Saturn's store here.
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
      if (!finished && state.result) {
        this.#db.prepare('INSERT INTO outcomes VALUES(?,?)').run(id, JSON.stringify(state.result));
      }
      return value;
    });
  }

  enroll(input: unknown, options: Enrollment) {
    const { task, fingerprint, manifest } = prepareTask(input);
    const { judge, identity } = options;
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
    if (!tools.length || tools.some(name => typeof name !== 'string' || !name.trim())) throw new Error('Invalid tool list');
    const plan: Plan = {
      evalRunId: randomUUID(), trialId: randomUUID(), simulated: true,
      fingerprint, manifest, source: task.source, taskId: task.id, ordinal: 1, group: 'offline',
      identity: { host: identity.host, sdk: identity.sdk, mode: identity.mode,
        plugin: identity.plugin, digest: identity.digest },
      judge: { id: judge.id, version: judge.version,
        publicKey: publicKey.export({ format: 'pem', type: 'spki' }).toString() },
      timing: { maxDurationSec: timing.maxDurationSec ?? 900, judgeWaitSec: timing.judgeWaitSec ?? 0,
        ...(timing.totalSec === undefined ? {} : { totalSec: timing.totalSec }) },
      blind: options.blind ?? false, model: 'loopback/fixed', allowedTools: [...tools],
    };
    this.#transaction(() => {
      const now = this.#now();
      deadlines(now, now, plan.timing);
      this.#db.prepare('INSERT INTO eval_runs VALUES(?,?)').run(plan.evalRunId, JSON.stringify(plan));
      this.#db.prepare('INSERT INTO trials VALUES(?,?,?,?)').run(plan.trialId, plan.evalRunId, +!plan.blind, now);
      this.#event(plan.trialId, now, 'planned');
    });
    return { task, trialId: plan.trialId };
  }

  start(id: string) {
    return this.#change(id, ({ state, now, log }) => {
      if (state.result) throw new Error('Trial already closed');
      if (!state.job) {
        state.job = { jobId: randomUUID(), workerId: randomUUID(), startedAt: now,
          cleanup: 'held', candidates: [], requests: [], blocked: [] };
        log('started', { jobId: state.job.jobId });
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
      job.host = { runId, sessionId, agentSessionId };
      log('host_bound', job.host);
    });
  }

  submit(id: string, origin: Binding, input: unknown, permitted = true) {
    return this.#change(id, action => register(action, origin, input, permitted));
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
  acceptsRequests(id: string) {
    return this.#transaction(() => {
      const { state, lastAt } = this.#load(id);
      const now = this.#now();
      if (!Number.isSafeInteger(now) || now < lastAt) throw new Error('Invalid or regressing clock');
      const { job, result } = state;
      return !result && !!job?.limits && !job.stopped && windowAt(job.limits, now) === 'solving';
    }, 'read');
  }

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

  receive(id: string, input: unknown) {
    return this.#change(id, action => {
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
      return rows.length ? 'id_conflict' : 'recorded';
    });
  }

  tick(id: string) { this.#change(id, () => {}); }

  stop(id: string, reason: 'cancelled' | 'environment_error' | 'permission_error' | 'interrupted') {
    this.#change(id, action => terminal(action, action.state.job ? reason : 'not_started', reason));
  }

  hostEnded(id: string, runId: string, status: NonNullable<Job['hostState']>) {
    this.#change(id, action => {
      const { state, log } = action;
      const job = state.job;
      if (!job?.host || job.host.runId !== runId) throw new Error('Wrong Host run');
      if (job.hostState) return;
      job.hostState = status;
      log('host_ended', { status });
      if (state.result || job.stopped) return;
      if (status !== 'completed') terminal(action, status === 'cancelled' ? 'cancelled' : 'environment_error', 'host_' + status);
      else {
        job.stopped = 'host_completed';
        advance(action);
      }
    });
  }

  recordUsage(id: string, item: Usage) {
    this.#change(id, ({ state, log }) => {
      const job = state.job;
      if (!job || !item.id || ![item.input, item.output].every(n => n === null || (Number.isSafeInteger(n) && n >= 0))) {
        throw new Error('Invalid usage');
      }
      const prior = job.requests.find(r => r.id === item.id);
      if (!prior) job.requests.push({ id: item.id, purpose: item.purpose, input: item.input, output: item.output });
      else {
        if (prior.purpose !== item.purpose) throw new Error('Usage identity changed');
        if (prior.input === item.input && prior.output === item.output) return;
        for (const field of ['input', 'output'] as const) {
          if (prior[field] !== null && prior[field] !== item[field]) throw new Error('Usage conflict');
          prior[field] = item[field];
        }
      }
      log('usage', { id: item.id });
    });
  }

  cleanup(id: string, status: Exclude<Job['cleanup'], 'held'>) {
    this.#change(id, ({ state, log }) => {
      if (!state.job || state.job.cleanup === status || state.job.cleanup === 'released') return;
      state.job.cleanup = status;
      log('cleanup', { status });
    });
  }

  reveal(id: string) {
    this.#change(id, ({ state, log }) => {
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
    const receipts = state.revealed ? this.#receipts(id).filter(row => !row.auditOnly) : [];
    return project(state, receipts.map(row => row.signed.receipt));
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
      return { ...state, events, receipts: this.#receipts(id) };
    }, 'read');
  }
}
