import { randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import {
  admit, CHANNEL_KINDS, isFact, isOperatorInfo, parseCitation, parseLocateCitation, parseProposal, restricted, traceKey,
  type Branch, type Entry, type GateContext, type Purpose, type Reader, type TraceStatus,
} from './ledger.js';
import type { ReviewPackage, ReviewRequest, ReviewState, ReviewTrigger, Verdict } from './review.js';
import {
  contextAround, FIELD_NAMES, findRanges, parseSnapshot, sha256, sliceBytes, snapshotDigest,
  type FieldName, type FieldMeta, type ToolTrace, type TraceCitation,
} from './traces.js';
import {
  DEFAULT_BUDGET, entryBlock, fit, header, noticeBlock, priorityOf, TOKEN_METHOD,
  type Block, type LivingBrief, type Notice, type Visibility,
} from './views.js';

type Options = { now?: () => number; readOnly?: boolean };
type Row = Record<string, unknown>;
type Ctx = {
  trialId: string; jobId: string; now: number; ledgerRev: number; bumped: boolean;
  branches: Map<string, Branch>; traces: Map<string, TraceStatus>; entries: Entry[];
  origins: Map<string, TraceCitation>; isolating: Set<string>; useUntil: Map<string, number>;
};
type Draft = Omit<Entry, 'id' | 'rev' | 'trialId' | 'ledgerRev' | 'at'>;
type Viewer = { reader: Reader; purpose: Purpose; gate: GateContext };
type ScrubCause = 'withdrawn' | 'expired';
type BriefSource = { traceId: string; version: number };
type ScrubPlan = {
  entryUpdates: { id: string; rev: number; entry: Entry }[];
  briefUpdates: { id: string; brief: LivingBrief }[];
};
type Located =
  | { ok: true; trace: TraceStatus; text: string; slice: string }
  | { ok: false; reason: string };
export type TraceRead =
  | {
      status: 'ok'; text: string; sha256: string; truncated: boolean; hostRedacted: boolean;
      modeRedactions: number; before: string | null; after: string | null;
    }
  | { status: 'denied' | 'missing' | 'restricted'; reason: string };
export type SearchResult = {
  entries: Entry[];
  slices: { citation: TraceCitation; before: string; after: string }[];
};
export type TraceRef = { traceId: string; version: number; field: FieldName };
export type IsolationRecord = {
  branchId: string; entryId: string | null; rev: number | null; trace: TraceRef | null; reason: string;
  requiredAt: number; confirmedAt: number | null; confirmedBy: string | null;
};

// Step one of §5.2 failed. Carries only non-sensitive pointer data so the rejection can be audited.
class CitationRejected extends Error {
  constructor(readonly op: string, readonly reason: string, readonly citation: TraceCitation) {
    super('Citation rejected: ' + reason);
  }
}

const CONTEXT_BYTES = 160;
const VISIBILITY_STEPS: Record<Visibility, Visibility[]> = {
  generated: ['submitted'], submitted: ['visible', 'unknown'], visible: [], unknown: [],
};
const noRelations = (): Entry['relations'] => ({
  reason: null, conflictsWith: [], supersededBy: null, restores: null, authorizedBy: null, submission: null,
});
const nonEmpty = (value: unknown, max = 200): value is string =>
  typeof value === 'string' && value.trim().length > 0 && value.length <= max;
const nullable = (value: unknown) => value === null || value === undefined ? null : String(value);

// Gate for quotes: a citation's pointer is always shown, its text only if this reader may read the trace
// and retention is not restricted (withdrawn, expired or purged; even audit readers cannot recover restricted excerpts).
function quotable(reader: Reader, purpose: Purpose, gate: GateContext, c: TraceCitation) {
  const trace = gate.traces.get(traceKey(c.traceId, c.version));
  return !!trace && !restricted(trace, c.field) &&
    admit(reader, purpose === 'audit' ? 'audit' : 'query', { type: 'trace', trace }, gate).ok;
}

// Fixed raw-free replacement for a program-generated observation whose origin trace was withdrawn or expired.
function scrubbedAssertion(origin: TraceCitation, trace: TraceStatus | undefined, cause: ScrubCause = 'withdrawn') {
  const reason = cause === 'expired' ? '已因留存到期清除' : '已因撤回留存授权清除';
  return origin.field === 'arguments'
    ? trace ? `调用 ${trace.tool}（${trace.callId}）的请求参数含原文（${reason}）`
      : `请求参数含原文（${reason}）`
    : trace ? `调用 ${trace.tool}（${trace.callId}）以 ${trace.exit} 结束，返回含原文（${reason}）`
      : `返回含原文（${reason}）`;
}

const SCHEMA = `
  CREATE TABLE IF NOT EXISTS ev_trials(id TEXT PRIMARY KEY, job_id TEXT UNIQUE NOT NULL,
    ledger_rev INTEGER NOT NULL, last_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS ev_branches(id TEXT PRIMARY KEY, trial_id TEXT NOT NULL REFERENCES ev_trials,
    worker_id TEXT NOT NULL, parent TEXT REFERENCES ev_branches, workspace TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS ev_bindings(run_id TEXT NOT NULL, agent_session_id TEXT NOT NULL,
    branch_id TEXT NOT NULL REFERENCES ev_branches, PRIMARY KEY(run_id, agent_session_id));
  CREATE TABLE IF NOT EXISTS ev_traces(id TEXT NOT NULL, version INTEGER NOT NULL,
    trial_id TEXT NOT NULL REFERENCES ev_trials, branch_id TEXT NOT NULL REFERENCES ev_branches,
    call_id TEXT NOT NULL, workspace TEXT NOT NULL, digest TEXT NOT NULL, meta TEXT NOT NULL,
    captured_at INTEGER NOT NULL, retain_until INTEGER, tainted TEXT, withdrawn TEXT,
    PRIMARY KEY(id, version), UNIQUE(trial_id, call_id, version));
  CREATE TABLE IF NOT EXISTS ev_fields(trace_id TEXT NOT NULL, version INTEGER NOT NULL, field TEXT NOT NULL,
    state TEXT NOT NULL, text TEXT, sha256 TEXT, bytes INTEGER, truncated INTEGER NOT NULL,
    host_redacted INTEGER NOT NULL, mode_redactions INTEGER NOT NULL, reason TEXT, purged_at INTEGER,
    PRIMARY KEY(trace_id, version, field), FOREIGN KEY(trace_id, version) REFERENCES ev_traces(id, version));
  CREATE TABLE IF NOT EXISTS ev_entries(id TEXT NOT NULL, rev INTEGER NOT NULL,
    trial_id TEXT NOT NULL REFERENCES ev_trials, ledger_rev INTEGER NOT NULL, data TEXT NOT NULL,
    PRIMARY KEY(id, rev));
  CREATE TABLE IF NOT EXISTS ev_grants(id TEXT PRIMARY KEY, trial_id TEXT NOT NULL REFERENCES ev_trials,
    reader_id TEXT NOT NULL, audit INTEGER NOT NULL, expires_at INTEGER, revoked_at INTEGER);
  CREATE TABLE IF NOT EXISTS ev_reviews(id TEXT PRIMARY KEY, trial_id TEXT NOT NULL REFERENCES ev_trials,
    dedupe TEXT UNIQUE NOT NULL, data TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS ev_briefs(id TEXT PRIMARY KEY, trial_id TEXT NOT NULL REFERENCES ev_trials,
    reader_id TEXT NOT NULL, data TEXT, visibility TEXT NOT NULL, deleted_at INTEGER);
  CREATE TABLE IF NOT EXISTS ev_consumption(trial_id TEXT NOT NULL, reader_id TEXT NOT NULL, worker_id TEXT,
    entry_id TEXT NOT NULL, rev INTEGER NOT NULL, brief_id TEXT NOT NULL REFERENCES ev_briefs,
    PRIMARY KEY(reader_id, entry_id, rev, brief_id));
  CREATE TABLE IF NOT EXISTS ev_notices(seq INTEGER PRIMARY KEY, trial_id TEXT NOT NULL REFERENCES ev_trials,
    reader_id TEXT NOT NULL, worker_id TEXT, entry_id TEXT NOT NULL, rev INTEGER NOT NULL, topic TEXT NOT NULL,
    reason TEXT NOT NULL, ledger_rev INTEGER NOT NULL, delivered_in TEXT);
  CREATE TABLE IF NOT EXISTS ev_cache(key TEXT PRIMARY KEY, trial_id TEXT NOT NULL,
    reader_id TEXT NOT NULL, brief_id TEXT NOT NULL REFERENCES ev_briefs);
  CREATE TABLE IF NOT EXISTS ev_events(seq INTEGER PRIMARY KEY, trial_id TEXT NOT NULL, at INTEGER NOT NULL,
    name TEXT NOT NULL, details TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS ev_brief_scope(brief_id TEXT PRIMARY KEY REFERENCES ev_briefs, branch_id TEXT, grant_id TEXT);
  CREATE TABLE IF NOT EXISTS ev_isolation(seq INTEGER PRIMARY KEY, trial_id TEXT NOT NULL REFERENCES ev_trials,
    branch_id TEXT NOT NULL REFERENCES ev_branches, entry_id TEXT NOT NULL, rev INTEGER NOT NULL, reason TEXT NOT NULL,
    required_at INTEGER NOT NULL, confirmed_at INTEGER, confirmed_by TEXT);
  CREATE TABLE IF NOT EXISTS ev_trace_consumption(trial_id TEXT NOT NULL REFERENCES ev_trials, reader_id TEXT NOT NULL,
    worker_id TEXT, branch_id TEXT NOT NULL REFERENCES ev_branches, trace_id TEXT NOT NULL, version INTEGER NOT NULL,
    field TEXT NOT NULL, source TEXT NOT NULL, grant_id TEXT NOT NULL DEFAULT '',
    PRIMARY KEY(branch_id, trace_id, version, field, source, grant_id),
    FOREIGN KEY(trace_id, version) REFERENCES ev_traces(id, version));
  CREATE TABLE IF NOT EXISTS ev_trace_isolation(seq INTEGER PRIMARY KEY, trial_id TEXT NOT NULL REFERENCES ev_trials,
    branch_id TEXT NOT NULL REFERENCES ev_branches, trace_id TEXT NOT NULL, version INTEGER NOT NULL, field TEXT NOT NULL,
    reason TEXT NOT NULL, required_at INTEGER NOT NULL, confirmed_at INTEGER, confirmed_by TEXT);
  CREATE TABLE IF NOT EXISTS ev_trace_usage(trace_id TEXT NOT NULL, version INTEGER NOT NULL,
    trial_id TEXT NOT NULL REFERENCES ev_trials, use_until INTEGER NOT NULL,
    PRIMARY KEY(trace_id, version), FOREIGN KEY(trace_id, version) REFERENCES ev_traces(id, version));
  CREATE TABLE IF NOT EXISTS ev_brief_raw(brief_id TEXT PRIMARY KEY REFERENCES ev_briefs,
    sources TEXT NOT NULL);
`;
// Any brief handed to a context, confirmed visible or not: that context may still hold the text.
const SUBMITTED_UNCONFIRMED = `('submitted','visible','unknown')`;

// Evidence ledger for one or more Jobs. Separate from Saturn's store; may share a file with Evaluation
// because every table is prefixed. Each change and its audit event commit in one transaction.
export class EvidenceStore {
  readonly #db: DatabaseSync;
  readonly #now: () => number;
  readonly #readOnly: boolean;
  readonly #isolation: boolean;
  readonly #traceConsumption: boolean;
  readonly #traceConsumptionGrant: boolean;
  readonly #traceIsolation: boolean;
  readonly #traceUsage: boolean;
  readonly #briefRaw: boolean;

  constructor(filename: string, options: Options = {}) {
    this.#now = options.now ?? Date.now;
    this.#readOnly = options.readOnly ?? false;
    this.#db = new DatabaseSync(filename, { readOnly: this.#readOnly });
    this.#db.exec('PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;');
    if (!options.readOnly) {
      // Zero freed cells and overflow pages so withdrawn raw text cannot be recovered from the file.
      this.#db.exec('PRAGMA secure_delete=ON;');
      this.#db.exec(SCHEMA);
    }
    // A read-only ledger written before these tables or columns existed simply has none recorded.
    const hasTable = (name: string) =>
      !!this.#db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name);
    const hasColumn = (table: string, column: string) =>
      this.#db.prepare(`PRAGMA table_info(${table})`).all().some(r => r.name === column);
    this.#isolation = hasTable('ev_isolation');
    this.#traceConsumption = hasTable('ev_trace_consumption');
    this.#traceConsumptionGrant = this.#traceConsumption && hasColumn('ev_trace_consumption', 'grant_id');
    this.#traceIsolation = hasTable('ev_trace_isolation');
    this.#traceUsage = hasTable('ev_trace_usage');
    this.#briefRaw = hasTable('ev_brief_raw');
  }

  close() { this.#db.close(); }

  #tx<T>(fn: () => T, mode: 'write' | 'read' = 'write') {
    if (mode === 'write' && this.#readOnly) throw new Error('Read-only evidence store');
    this.#db.exec(mode === 'write' ? 'BEGIN IMMEDIATE' : 'BEGIN');
    try {
      const value = fn();
      this.#db.exec('COMMIT');
      return value;
    } catch (error) {
      // A failed COMMIT may already have rolled back; the original error is the one to report.
      try {
        if (this.#db.isTransaction) this.#db.exec('ROLLBACK');
      } catch { /* keep the original error */ }
      throw error;
    }
  }

  #write<T>(trialId: string, fn: (ctx: Ctx) => T) {
    try {
      return this.#tx(() => fn(this.#load(trialId, true)));
    } catch (error) {
      if (error instanceof CitationRejected) this.#auditRejection(trialId, error);
      throw error;
    }
  }
  #read<T>(trialId: string, fn: (ctx: Ctx) => T) { return this.#tx(() => fn(this.#load(trialId, false)), 'read'); }

  // The rejected write rolled back; its audit event commits on its own, without the quote text.
  #auditRejection(trialId: string, error: CitationRejected) {
    const { traceId, version, field, start, end } = error.citation;
    this.#tx(() => this.#event({ trialId, now: this.#now() }, 'citation_rejected',
      { op: error.op, reason: error.reason, traceId, version, field, start, end }));
  }

  #event(ctx: Pick<Ctx, 'trialId' | 'now'>, name: string, details: object = {}) {
    this.#db.prepare('INSERT INTO ev_events(trial_id,at,name,details) VALUES(?,?,?,?)')
      .run(ctx.trialId, ctx.now, name, JSON.stringify(details));
  }

  // Every ledger-visible change advances the revision once per transaction and drops cached briefs.
  #bump(ctx: Ctx) {
    if (ctx.bumped) return ctx.ledgerRev;
    const row = this.#db.prepare('UPDATE ev_trials SET ledger_rev=ledger_rev+1 WHERE id=? RETURNING ledger_rev')
      .get(ctx.trialId) as Row;
    ctx.ledgerRev = Number(row.ledger_rev);
    ctx.bumped = true;
    this.#db.prepare('DELETE FROM ev_cache WHERE trial_id=?').run(ctx.trialId);
    return ctx.ledgerRev;
  }

  #load(trialId: string, write: boolean): Ctx {
    const trial = this.#db.prepare('SELECT job_id,ledger_rev,last_at FROM ev_trials WHERE id=?').get(trialId);
    if (!trial) throw new Error('Unknown evidence trial');
    const now = this.#now();
    if (!Number.isSafeInteger(now)) throw new Error('Invalid clock');
    if (write) {
      if (now < Number(trial.last_at)) throw new Error('Regressing clock');
      this.#db.prepare('UPDATE ev_trials SET last_at=? WHERE id=?').run(now, trialId);
    }
    const branches = new Map<string, Branch>();
    for (const r of this.#db.prepare('SELECT id,worker_id,parent,workspace FROM ev_branches WHERE trial_id=?').all(trialId)) {
      branches.set(String(r.id), {
        id: String(r.id), trialId, workerId: String(r.worker_id), parent: nullable(r.parent), workspace: String(r.workspace),
      });
    }
    const traces = new Map<string, TraceStatus>();
    for (const r of this.#db.prepare(`SELECT id,version,branch_id,workspace,call_id,meta,retain_until,tainted,withdrawn
        FROM ev_traces WHERE trial_id=? ORDER BY rowid`).all(trialId)) {
      const meta = JSON.parse(String(r.meta));
      const blank = { stored: false, purged: false, truncated: false, hostRedacted: false };
      traces.set(traceKey(String(r.id), Number(r.version)), {
        id: String(r.id), version: Number(r.version), trialId, branchId: String(r.branch_id),
        workerId: branches.get(String(r.branch_id))!.workerId, workspace: String(r.workspace),
        tool: meta.toolName, callId: String(r.call_id), exit: meta.exit,
        tainted: r.tainted !== null, withdrawn: r.withdrawn !== null,
        expired: r.retain_until !== null && now >= Number(r.retain_until),
        fields: { arguments: { ...blank }, result: { ...blank } },
      });
    }
    for (const f of this.#db.prepare(`SELECT f.trace_id,f.version,f.field,f.state,f.truncated,f.host_redacted,f.purged_at
        FROM ev_fields f JOIN ev_traces t ON t.id=f.trace_id AND t.version=f.version WHERE t.trial_id=?`).all(trialId)) {
      const trace = traces.get(traceKey(String(f.trace_id), Number(f.version)))!;
      trace.fields[String(f.field) as FieldName] = {
        stored: f.state === 'stored', purged: f.purged_at !== null,
        truncated: Boolean(f.truncated), hostRedacted: Boolean(f.host_redacted),
      };
    }
    const entries = this.#db.prepare(`SELECT data FROM ev_entries e WHERE trial_id=? AND
        rev=(SELECT MAX(rev) FROM ev_entries x WHERE x.id=e.id) ORDER BY ledger_rev, id`).all(trialId)
      .map(r => JSON.parse(String(r.data)) as Entry);
    // Program observations embed their rev-1 citation's raw excerpt in assertion even if restored onto another trace.
    const origins = new Map<string, TraceCitation>();
    for (const r of this.#db.prepare('SELECT data FROM ev_entries WHERE trial_id=? AND rev=1').all(trialId)) {
      const e = JSON.parse(String(r.data)) as Entry;
      if (e.author === 'program' && e.citations[0]) origins.set(e.id, e.citations[0]);
    }
    const isolating = new Set<string>([
      ...(!this.#isolation ? [] : this.#db.prepare(
        'SELECT DISTINCT branch_id FROM ev_isolation WHERE trial_id=? AND confirmed_at IS NULL').all(trialId).map(r => String(r.branch_id))),
      ...(!this.#traceIsolation ? [] : this.#db.prepare(
        'SELECT DISTINCT branch_id FROM ev_trace_isolation WHERE trial_id=? AND confirmed_at IS NULL').all(trialId).map(r => String(r.branch_id))),
    ]);
    const useUntil = new Map<string, number>();
    if (this.#traceUsage) {
      for (const r of this.#db.prepare('SELECT trace_id,version,use_until FROM ev_trace_usage WHERE trial_id=?').all(trialId)) {
        useUntil.set(traceKey(String(r.trace_id), Number(r.version)), Number(r.use_until));
      }
    }
    return {
      trialId, jobId: String(trial.job_id), now, ledgerRev: Number(trial.ledger_rev), bumped: false,
      branches, traces, entries, origins, isolating, useUntil,
    };
  }

  #gate(ctx: Ctx, reader: Reader, purpose: Purpose): GateContext {
    if (typeof reader !== 'object' || reader === null || !nonEmpty(reader.id)) throw new Error('Invalid reader');
    let raw = false;
    let audit = false;
    if (reader.grantId !== undefined) {
      const g = this.#db.prepare('SELECT trial_id,reader_id,audit,expires_at,revoked_at FROM ev_grants WHERE id=?')
        .get(reader.grantId);
      if (g && g.trial_id === ctx.trialId && g.reader_id === reader.id && g.revoked_at === null &&
          (g.expires_at === null || ctx.now < Number(g.expires_at))) {
        raw = true;
        audit = Number(g.audit) === 1;
      }
    }
    const branch = ctx.branches.get(reader.branchId ?? '');
    const identity = purpose === 'audit' ? (audit ? 'auditor' : null)
      : branch && branch.workerId === reader.workerId ? 'worker' : null;
    return {
      trialId: ctx.trialId, branches: ctx.branches, traces: ctx.traces, access: { identity, raw }, isolating: ctx.isolating,
      entries: ctx.entries, origins: ctx.origins,
    };
  }

  // Ledger writes locate citations as the entry's own branch would: its worker, no raw grant, its
  // current workspace. Nothing another Worker kept private or an older workspace produced gets in.
  #owner(ctx: Ctx, branchId: string): Viewer {
    const branch = ctx.branches.get(branchId);
    if (!branch) throw new Error('Unknown branch for this trial');
    return {
      reader: { trialId: ctx.trialId, id: `branch:${branch.id}`, workerId: branch.workerId, branchId: branch.id },
      purpose: 'query',
      gate: {
        trialId: ctx.trialId, branches: ctx.branches, traces: ctx.traces, access: { identity: 'worker', raw: false },
        isolating: ctx.isolating, entries: ctx.entries, origins: ctx.origins,
      },
    };
  }

  #text(trace: TraceStatus, field: FieldName) {
    const row = this.#db.prepare('SELECT text FROM ev_fields WHERE trace_id=? AND version=? AND field=?')
      .get(trace.id, trace.version, field);
    return row?.text === null || row?.text === undefined ? null : String(row.text);
  }

  // Step one of §5.2: trial, visibility, version, field, byte range and exact quote. 'owner' reads as
  // the trace's own branch, used where the trace itself decides which branch an entry belongs to.
  #locate(ctx: Ctx, c: TraceCitation, viewer: Viewer | 'owner'): Located {
    const trace = ctx.traces.get(traceKey(c.traceId, c.version));
    if (!trace) {
      const other = this.#db.prepare('SELECT trial_id FROM ev_traces WHERE id=? LIMIT 1').get(c.traceId);
      return { ok: false, reason: !other ? 'unknown_trace' : other.trial_id !== ctx.trialId ? 'foreign_trial' : 'unknown_version' };
    }
    const v = viewer === 'owner' ? this.#owner(ctx, trace.branchId) : viewer;
    const decision = admit(v.reader, v.purpose, { type: 'trace', trace }, v.gate);
    if (!decision.ok) {
      return { ok: false, reason: decision.reason === 'tainted' || decision.reason === 'stale_workspace' ? decision.reason : 'not_visible' };
    }
    if (!trace.fields[c.field].stored) return { ok: false, reason: 'field_missing' };
    if (restricted(trace, c.field)) return { ok: false, reason: 'review_restricted' };
    const text = this.#text(trace, c.field);
    if (text === null) return { ok: false, reason: 'review_restricted' };
    const slice = sliceBytes(text, c.start, c.end);
    if (slice === null) return { ok: false, reason: 'range_invalid' };
    if (slice !== c.quote) return { ok: false, reason: 'quote_mismatch' };
    return { ok: true, trace, text, slice };
  }

  #current(ctx: Ctx, entryId: string) {
    const entry = ctx.entries.find(e => e.id === entryId);
    if (entry) return entry;
    const other = this.#db.prepare('SELECT trial_id FROM ev_entries WHERE id=? LIMIT 1').get(entryId);
    throw new Error(other ? 'Entry belongs to another trial' : 'Unknown entry');
  }

  #origin(ctx: Ctx, entry: Entry): TraceCitation | null {
    return entry.author === 'program' ? ctx.origins.get(entry.id) ?? null : null;
  }

  #dependsOnTrace(ctx: Ctx, entry: Entry, traceId: string, versions?: ReadonlySet<number>): boolean {
    const match = (c: TraceCitation) => c.traceId === traceId && (versions === undefined || versions.has(c.version));
    const origin = this.#origin(ctx, entry);
    return entry.citations.some(match) || (origin !== null && match(origin));
  }

  // Entries leave the store as briefs show them: restricted quotes become empty, and a program
  // observation whose origin trace was withdrawn or expired uses the raw-free replacement even on unscrubbed legacy DBs.
  #redact(ctx: Ctx, entry: Entry, quoteOk: (c: TraceCitation) => boolean): Entry {
    const origin = this.#origin(ctx, entry);
    const originTrace = origin ? ctx.traces.get(traceKey(origin.traceId, origin.version)) : undefined;
    const cause = originTrace?.withdrawn ? 'withdrawn' : originTrace?.expired ? 'expired' : null;
    const assertion = origin && cause ? scrubbedAssertion(origin, originTrace, cause) : entry.assertion;
    const allOk = entry.citations.every(quoteOk);
    if (allOk && assertion === entry.assertion) return entry;
    return {
      ...entry,
      assertion,
      citations: allOk ? entry.citations : entry.citations.map(c => quoteOk(c) ? c : { ...c, quote: '' }),
    };
  }

  #shown(ctx: Ctx, reader: Reader, purpose: Purpose, gate: GateContext, entry: Entry): Entry {
    return this.#redact(ctx, entry, c => quotable(reader, purpose, gate, c));
  }

  #redactWithdrawn(ctx: Ctx, entry: Entry): Entry {
    return this.#redact(ctx, entry, c => {
      const t = ctx.traces.get(traceKey(c.traceId, c.version));
      return !!t && !restricted(t, c.field);
    });
  }

  #clean(ctx: Ctx, entry: Entry) {
    const origin = this.#origin(ctx, entry);
    const refs = origin ? [...entry.citations, origin] : entry.citations;
    return refs.every(c => {
      const trace = ctx.traces.get(traceKey(c.traceId, c.version));
      return trace && !trace.tainted && !trace.withdrawn && !trace.expired;
    });
  }

  #create(ctx: Ctx, draft: Draft): Entry {
    const entry: Entry = { ...draft, id: randomUUID(), rev: 1, trialId: ctx.trialId, ledgerRev: this.#bump(ctx), at: ctx.now };
    this.#append(ctx, entry);
    ctx.entries.push(entry);
    if (entry.author === 'program' && entry.citations[0]) ctx.origins.set(entry.id, entry.citations[0]);
    return entry;
  }

  #revise(ctx: Ctx, previous: Entry, patch: Partial<Draft>): Entry {
    const entry = this.#redactWithdrawn(ctx, {
      ...previous, ...patch, rev: previous.rev + 1, ledgerRev: this.#bump(ctx), at: ctx.now,
    });
    this.#append(ctx, entry);
    ctx.entries[ctx.entries.findIndex(e => e.id === previous.id)] = entry;
    if ((entry.status === 'contested' || entry.status === 'superseded') && entry.status !== previous.status) {
      this.#notify(ctx, entry);
    }
    return entry;
  }

  #append(ctx: Ctx, entry: Entry) {
    this.#db.prepare('INSERT INTO ev_entries VALUES(?,?,?,?,?)')
      .run(entry.id, entry.rev, ctx.trialId, entry.ledgerRev, JSON.stringify(entry));
    this.#event(ctx, 'entry_revised', {
      id: entry.id, rev: entry.rev, status: entry.status, kind: entry.kind, scope: entry.scope,
      reason: entry.relations.reason,
    });
  }

  // Everyone who was handed any earlier revision gets a revocation notice.
  #notify(ctx: Ctx, entry: Entry) {
    const readers = this.#db.prepare(`SELECT DISTINCT reader_id,worker_id FROM ev_consumption
      WHERE trial_id=? AND entry_id=? AND rev<?`).all(ctx.trialId, entry.id, entry.rev);
    for (const r of readers) {
      this.#db.prepare(`INSERT INTO ev_notices(trial_id,reader_id,worker_id,entry_id,rev,topic,reason,ledger_rev,delivered_in)
        VALUES(?,?,?,?,?,?,?,?,NULL)`).run(ctx.trialId, String(r.reader_id), nullable(r.worker_id), entry.id, entry.rev,
        entry.topic, entry.relations.reason ?? entry.status, ctx.ledgerRev);
    }
    this.#event(ctx, 'revocation_notified', { entryId: entry.id, rev: entry.rev, recipients: readers.length });
  }

  #invalidateCiting(ctx: Ctx, traceId: string, reason: string, versions?: ReadonlySet<number>) {
    const invalidated: Entry[] = [];
    for (const entry of [...ctx.entries]) {
      if (entry.status === 'contested' || entry.status === 'superseded') continue;
      if (!this.#dependsOnTrace(ctx, entry, traceId, versions)) continue;
      invalidated.push(this.#revise(ctx, entry, { status: 'contested', relations: { ...entry.relations, reason } }));
    }
    return invalidated;
  }

  // ---- identity and bindings -------------------------------------------------------------

  registerTrial({ trialId, jobId }: { trialId: string; jobId: string }) {
    if (!nonEmpty(trialId) || !nonEmpty(jobId)) throw new Error('Invalid trial binding');
    this.#tx(() => {
      const row = this.#db.prepare('SELECT job_id FROM ev_trials WHERE id=?').get(trialId);
      if (row) {
        if (row.job_id !== jobId) throw new Error('Trial already bound to another job');
        return;
      }
      const now = this.#now();
      if (!Number.isSafeInteger(now)) throw new Error('Invalid clock');
      this.#db.prepare('INSERT INTO ev_trials VALUES(?,?,0,?)').run(trialId, jobId, now);
      this.#event({ trialId, now }, 'trial_registered', { jobId });
    });
  }

  registerBranch(input: { trialId: string; workerId: string; branchId: string; workspace: string; parent?: string }) {
    const { workerId, branchId, workspace } = input;
    const parent = input.parent ?? null;
    if (!nonEmpty(workerId) || !nonEmpty(branchId) || !nonEmpty(workspace)) throw new Error('Invalid branch');
    this.#write(input.trialId, ctx => {
      const existing = ctx.branches.get(branchId);
      if (existing) {
        if (existing.workerId !== workerId || existing.parent !== parent) throw new Error('Branch identity changed');
        return;
      }
      if (this.#db.prepare('SELECT 1 FROM ev_branches WHERE id=?').get(branchId)) throw new Error('Branch belongs to another trial');
      if (parent !== null && ctx.branches.get(parent)?.workerId !== workerId) {
        throw new Error('Parent branch must belong to the same worker and trial');
      }
      this.#db.prepare('INSERT INTO ev_branches VALUES(?,?,?,?,?)').run(branchId, ctx.trialId, workerId, parent, workspace);
      this.#event(ctx, 'branch_registered', { branchId, workerId, parent, workspace });
    });
  }

  bindRun(input: { trialId: string; branchId: string; runId: string; agentSessionId: string }) {
    if (!nonEmpty(input.runId) || !nonEmpty(input.agentSessionId)) throw new Error('Invalid Host binding');
    this.#write(input.trialId, ctx => {
      if (!ctx.branches.has(input.branchId)) throw new Error('Unknown branch for this trial');
      const row = this.#db.prepare('SELECT branch_id FROM ev_bindings WHERE run_id=? AND agent_session_id=?')
        .get(input.runId, input.agentSessionId);
      if (row) {
        if (row.branch_id !== input.branchId) throw new Error('Host session bound to another branch');
        return;
      }
      this.#db.prepare('INSERT INTO ev_bindings VALUES(?,?,?)').run(input.runId, input.agentSessionId, input.branchId);
      this.#event(ctx, 'run_bound', { branchId: input.branchId, runId: input.runId, agentSessionId: input.agentSessionId });
    });
  }

  // A new workspace version takes every entry whose cited traces came from the old version out of the
  // effective set. Entries citing no trace (human information) do not depend on files and stay.
  setWorkspace(trialId: string, branchId: string, workspace: string) {
    if (!nonEmpty(workspace)) throw new Error('Invalid workspace');
    this.#write(trialId, ctx => {
      const branch = ctx.branches.get(branchId);
      if (!branch) throw new Error('Unknown branch for this trial');
      if (branch.workspace === workspace) return;
      this.#db.prepare('UPDATE ev_branches SET workspace=? WHERE id=?').run(workspace, branchId);
      this.#bump(ctx);
      this.#event(ctx, 'workspace_changed', { branchId, from: branch.workspace, to: workspace });
      branch.workspace = workspace;
      for (const entry of [...ctx.entries]) {
        if (entry.conditions.branchId !== branchId || entry.conditions.workspace === workspace) continue;
        if (entry.status === 'superseded' || !entry.citations.length) continue;
        this.#revise(ctx, entry, { status: 'superseded', relations: { ...entry.relations, reason: 'workspace_changed' } });
      }
    });
  }

  // ---- traces -------------------------------------------------------------------------------

  // Ownership comes from the caller's binding; the payload's own run and session must match it.
  putSnapshot(binding: { trialId: string; branchId: string }, input: unknown, options: { retainUntil?: number; useUntil?: number } = {}) {
    const snapshot = parseSnapshot(input);
    const digest = snapshotDigest(snapshot);
    return this.#write(binding.trialId, ctx => {
      const branch = ctx.branches.get(binding.branchId);
      if (!branch) throw new Error('Unknown branch for this trial');
      const bound = this.#db.prepare('SELECT branch_id FROM ev_bindings WHERE run_id=? AND agent_session_id=?')
        .get(snapshot.runId, snapshot.agentSessionId);
      if (bound?.branch_id !== branch.id) throw new Error('Snapshot is not bound to this branch');
      const retainUntil = options.retainUntil ?? null;
      if (retainUntil !== null && (!Number.isSafeInteger(retainUntil) || retainUntil <= ctx.now)) {
        throw new Error('Invalid retention deadline');
      }
      const useUntil = options.useUntil ?? null;
      if (useUntil !== null && (retainUntil === null || !Number.isSafeInteger(useUntil) || useUntil <= ctx.now)) {
        throw new Error('Invalid usage deadline');
      }
      const rows = this.#db.prepare(`SELECT id,version,digest,branch_id,tainted,withdrawn FROM ev_traces
        WHERE trial_id=? AND call_id=? ORDER BY version`).all(ctx.trialId, snapshot.callId);
      const same = rows.find(r => r.digest === digest);
      if (same) return { traceId: String(same.id), version: Number(same.version), fresh: false };
      const first = rows[0];
      if (first && first.branch_id !== branch.id) throw new Error('Call belongs to another branch');
      const traceId = first ? String(first.id) : randomUUID();
      const version = rows.length + 1;
      const { fields, ...meta } = snapshot;
      this.#db.prepare('INSERT INTO ev_traces VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').run(
        traceId, version, ctx.trialId, branch.id, snapshot.callId, branch.workspace, digest, JSON.stringify(meta),
        ctx.now, retainUntil, nullable(first?.tainted), nullable(first?.withdrawn));
      if (useUntil !== null) {
        this.#db.prepare('INSERT INTO ev_trace_usage VALUES(?,?,?,?)').run(traceId, version, ctx.trialId, useUntil);
      }
      for (const name of FIELD_NAMES) {
        const f = fields[name];
        const stored = f.state === 'stored' && first?.withdrawn == null;
        this.#db.prepare('INSERT INTO ev_fields VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').run(
          traceId, version, name, f.state, stored ? f.text : null, f.state === 'stored' ? f.sha256 : null,
          f.state === 'stored' ? f.bytes : null, f.state === 'stored' ? +f.truncated : 0,
          f.state === 'stored' ? +f.hostRedacted : 0, f.state === 'stored' ? f.modeRedactions : 0,
          f.state === 'missing' ? f.reason : null, f.state === 'stored' && !stored ? ctx.now : null);
      }
      this.#bump(ctx);
      this.#event(ctx, 'trace_recorded', { traceId, version, callId: snapshot.callId, tool: snapshot.toolName });
      return { traceId, version, fresh: true };
    });
  }

  #toolTrace(ctx: Ctx, status: TraceStatus): ToolTrace {
    const row = this.#db.prepare('SELECT digest,meta,captured_at,retain_until,tainted,withdrawn FROM ev_traces WHERE id=? AND version=?')
      .get(status.id, status.version) as Row;
    const meta = JSON.parse(String(row.meta));
    const fields = {} as Record<FieldName, FieldMeta>;
    for (const f of this.#db.prepare('SELECT * FROM ev_fields WHERE trace_id=? AND version=?').all(status.id, status.version)) {
      fields[String(f.field) as FieldName] = {
        state: f.state === 'stored' ? 'stored' : 'missing', purged: f.purged_at !== null,
        sha256: nullable(f.sha256), bytes: f.bytes === null ? null : Number(f.bytes), truncated: Boolean(f.truncated),
        hostRedacted: Boolean(f.host_redacted), modeRedactions: Number(f.mode_redactions), reason: nullable(f.reason),
      };
    }
    return {
      id: status.id, version: status.version, trialId: ctx.trialId, jobId: ctx.jobId, workerId: status.workerId,
      branchId: status.branchId, workspace: status.workspace, callId: status.callId, tool: meta.toolName,
      exit: meta.exit, effect: meta.effect, errorCode: meta.errorCode, durationMs: meta.durationMs,
      digest: String(row.digest), capturedAt: Number(row.captured_at),
      retainUntil: row.retain_until === null ? null : Number(row.retain_until), fields,
      risk: {
        tainted: nullable(row.tainted), withdrawn: nullable(row.withdrawn),
        truncated: Object.values(fields).some(f => f.truncated),
        hostRedacted: Object.values(fields).some(f => f.hostRedacted),
      },
    };
  }

  trace(reader: Reader, purpose: 'query' | 'audit', traceId: string, version: number): ToolTrace | null {
    return this.#read(reader.trialId, ctx => {
      const status = ctx.traces.get(traceKey(traceId, version));
      if (!status || !admit(reader, purpose, { type: 'trace', trace: status }, this.#gate(ctx, reader, purpose)).ok) return null;
      return this.#toolTrace(ctx, status);
    });
  }

  // read_trace: same gate as every other path, then retention checks against the archived version.
  readTrace(reader: Reader, purpose: 'query' | 'audit',
    ref: { traceId: string; version: number; field: FieldName; start?: number; end?: number }): TraceRead {
    return this.#read(reader.trialId, ctx => {
      const status = ctx.traces.get(traceKey(ref.traceId, ref.version));
      if (!status) return { status: 'denied', reason: 'unknown_trace' };
      const decision = admit(reader, purpose, { type: 'trace', trace: status }, this.#gate(ctx, reader, purpose));
      if (!decision.ok) return { status: 'denied', reason: decision.reason };
      const meta = this.#toolTrace(ctx, status).fields[ref.field];
      if (meta.state === 'missing') return { status: 'missing', reason: meta.reason ?? 'missing' };
      if (restricted(status, ref.field)) {
        return { status: 'restricted', reason: status.withdrawn ? 'access_withdrawn' : status.expired ? 'retention_expired' : 'purged' };
      }
      const text = this.#text(status, ref.field);
      if (text === null) return { status: 'restricted', reason: 'purged' };
      const base = { sha256: meta.sha256!, truncated: meta.truncated, hostRedacted: meta.hostRedacted, modeRedactions: meta.modeRedactions };
      if (ref.start === undefined && ref.end === undefined) return { status: 'ok', text, before: null, after: null, ...base };
      if (ref.start === undefined || ref.end === undefined) return { status: 'denied', reason: 'range_invalid' };
      const slice = sliceBytes(text, ref.start, ref.end);
      if (slice === null) return { status: 'denied', reason: 'range_invalid' };
      return { status: 'ok', text: slice, ...contextAround(text, ref.start, ref.end, CONTEXT_BYTES), ...base };
    });
  }

  locate(reader: Reader, purpose: 'query' | 'audit', input: unknown) {
    const citation = parseLocateCitation(input);
    return this.#read(reader.trialId, ctx => {
      const trace = ctx.traces.get(traceKey(citation.traceId, citation.version));
      if (!citation.quote && (!trace || !restricted(trace, citation.field))) {
        throw new Error('Invalid citation');
      }
      const located = this.#locate(ctx, citation, { reader, purpose, gate: this.#gate(ctx, reader, purpose) });
      if (!located.ok) return located;
      return { ok: true as const, ...contextAround(located.text, citation.start, citation.end, CONTEXT_BYTES) };
    });
  }

  // Normalized lookup only proposes ranges; the returned quote is the exact archived slice.
  suggest(reader: Reader, purpose: 'query' | 'audit', ref: { traceId: string; version: number; field: FieldName }, quote: string) {
    return this.#read(reader.trialId, ctx => {
      const status = ctx.traces.get(traceKey(ref.traceId, ref.version));
      if (!status || !admit(reader, purpose, { type: 'trace', trace: status }, this.#gate(ctx, reader, purpose)).ok) return [];
      if (!status.fields[ref.field].stored || restricted(status, ref.field)) return [];
      const text = this.#text(status, ref.field);
      return text === null ? [] : findRanges(text, quote).map(r => ({ ...ref, start: r.start, end: r.end, quote: r.exact }));
    });
  }

  // ---- ledger writes ------------------------------------------------------------------------

  // Program-generated direct observation: only "this field contains this text" and the call's exit.
  // The trace's own branch must still be able to read it in its current workspace.
  observe(trialId: string, input: unknown): Entry {
    const citation = parseCitation(input);
    return this.#write(trialId, ctx => {
      const located = this.#locate(ctx, citation, 'owner');
      if (!located.ok) throw new CitationRejected('observe', located.reason, citation);
      const { trace } = located;
      if (trace.tainted || trace.withdrawn) throw new Error('Tainted or withdrawn traces cannot yield observations');
      // The same citation cannot be observed again once any revision of its observation was revoked,
      // even if a restore later moved that entry onto other citations.
      const key = JSON.stringify([citation]);
      const ids = new Set(this.#db.prepare('SELECT id,data FROM ev_entries WHERE trial_id=?').all(ctx.trialId)
        .filter(r => {
          const e = JSON.parse(String(r.data)) as Entry;
          return e.author === 'program' && JSON.stringify(e.citations) === key;
        }).map(r => String(r.id)));
      const same = ctx.entries.find(e => ids.has(e.id));
      if (same?.status === 'observed' && JSON.stringify(same.citations) === key) return same;
      if (same) throw new Error('Observation was revoked; restoring needs new evidence');
      const assertion = citation.field === 'arguments'
        ? `调用 ${trace.tool}（${trace.callId}）的请求参数含原文「${citation.quote}」`
        : `调用 ${trace.tool}（${trace.callId}）以 ${trace.exit} 结束，返回含原文「${citation.quote}」`;
      return this.#create(ctx, {
        zone: 'ledger', scope: `branch:${trace.branchId}`, status: 'observed', kind: 'fact',
        topic: `${trace.tool}/${citation.field}`, assertion, citations: [citation],
        conditions: { branchId: trace.branchId, workspace: trace.workspace, appliesTo: null, reopenWhen: null },
        author: 'program', reviewer: null,
        verification: { method: 'program_quote', basis: 'exact quote of the archived field', requestId: null },
        relations: noRelations(),
      });
    });
  }

  // propose_note: proposal zone only, always inferred, current branch or worker scope.
  propose(reader: Reader, input: unknown): Entry {
    const proposal = parseProposal(input);
    return this.#write(reader.trialId, ctx => {
      const gate = this.#gate(ctx, reader, 'query');
      const branch = ctx.branches.get(reader.branchId ?? '');
      if (gate.access.identity !== 'worker' || !branch) throw new Error('Only a registered worker can propose');
      for (const citation of proposal.citations) {
        const located = this.#locate(ctx, citation, { reader, purpose: 'query', gate });
        if (!located.ok) throw new CitationRejected('propose', located.reason, citation);
      }
      // A retracted assertion returns only on evidence none of its revisions relied on, as restore requires.
      for (const old of ctx.entries) {
        if ((old.status !== 'contested' && old.status !== 'superseded') || old.conditions.branchId !== branch.id ||
            old.kind !== proposal.kind || old.topic !== proposal.topic || old.assertion !== proposal.assertion) continue;
        const used = new Set(this.#db.prepare('SELECT data FROM ev_entries WHERE id=?').all(old.id)
          .flatMap(r => (JSON.parse(String(r.data)) as Entry).citations.map(c => JSON.stringify(c))));
        if (proposal.citations.every(c => used.has(JSON.stringify(c)))) {
          throw new Error(`retracted_requires_new_evidence: entry ${old.id} was ${old.status}; cite evidence it has not used`);
        }
      }
      return this.#create(ctx, {
        zone: 'proposal', scope: proposal.scope === 'worker' ? `worker:${branch.workerId}` : `branch:${branch.id}`,
        status: 'inferred', kind: proposal.kind, topic: proposal.topic, assertion: proposal.assertion!,
        citations: proposal.citations,
        conditions: { branchId: branch.id, workspace: branch.workspace, appliesTo: proposal.appliesTo, reopenWhen: proposal.reopenWhen },
        author: `worker:${branch.workerId}`, reviewer: null, verification: null,
        relations: { ...noRelations(), submission: proposal.submission },
      });
    });
  }

  // Authorized human information is an intervention, shown as such and never as a fact.
  addOperatorNote(trialId: string, input: { branchId: string; operator: string; topic: string; text: string; authorization: string }) {
    if (![input.operator, input.topic, input.authorization].every(v => nonEmpty(v)) || !nonEmpty(input.text, 2000)) {
      throw new Error('Invalid operator note');
    }
    return this.#write(trialId, ctx => {
      const branch = ctx.branches.get(input.branchId);
      if (!branch) throw new Error('Unknown branch for this trial');
      this.#event(ctx, 'human_intervention', { branchId: branch.id, operator: input.operator, authorization: input.authorization });
      return this.#create(ctx, {
        zone: 'proposal', scope: `branch:${branch.id}`, status: 'inferred', kind: 'hint', topic: input.topic,
        assertion: input.text, citations: [],
        conditions: { branchId: branch.id, workspace: branch.workspace, appliesTo: null, reopenWhen: null },
        author: `operator:${input.operator}`, reviewer: null, verification: null,
        relations: { ...noRelations(), authorizedBy: input.authorization },
      });
    });
  }

  // Only applicable facts whose every citation can still be re-checked are shared, and never from a
  // branch whose old context still awaits isolation.
  share(trialId: string, entryId: string, by: string) {
    if (!nonEmpty(by)) throw new Error('Invalid share');
    return this.#write(trialId, ctx => {
      const entry = this.#current(ctx, entryId);
      if (!isFact(entry) || !this.#clean(ctx, entry) || this.#basis(ctx, entry) !== null ||
          ctx.branches.get(entry.conditions.branchId)?.workspace !== entry.conditions.workspace) {
        throw new Error('Only applicable, untainted facts can be shared');
      }
      if (ctx.isolating.has(entry.conditions.branchId)) throw new Error('Branch awaits isolation; sharing is stopped');
      if (entry.scope === 'shared_ground_truth') return entry;
      return this.#revise(ctx, entry, { scope: 'shared_ground_truth', relations: { ...entry.relations, reason: `shared by ${by}` } });
    });
  }

  contest(trialId: string, entryId: string, input: { by: string; reason: string; conflictsWith?: string[] }) {
    const named = input.conflictsWith ?? [];
    if (!nonEmpty(input.by) || !nonEmpty(input.reason, 500) || !Array.isArray(named) || !named.every(id => nonEmpty(id))) {
      throw new Error('Invalid contest');
    }
    return this.#write(trialId, ctx => {
      const entry = this.#current(ctx, entryId);
      // Named conflicts must be other entries of this trial; #current rejects foreign or unknown IDs.
      for (const id of named) if (id === entry.id || this.#current(ctx, id).trialId !== ctx.trialId) throw new Error('Invalid contest');
      if (entry.status === 'contested') return this.#redactWithdrawn(ctx, entry);
      if (entry.status === 'superseded') throw new Error('Superseded entries need restore, not contest');
      return this.#revise(ctx, entry, {
        status: 'contested',
        relations: { ...entry.relations, reason: input.reason, conflictsWith: [...new Set([...entry.relations.conflictsWith, ...named])] },
      });
    });
  }

  supersede(trialId: string, entryId: string, input: { by: string; reason: string; replacement?: string }) {
    if (!nonEmpty(input.by) || !nonEmpty(input.reason, 500)) throw new Error('Invalid supersede');
    return this.#write(trialId, ctx => {
      const entry = this.#current(ctx, entryId);
      if (entry.status === 'superseded') return this.#redactWithdrawn(ctx, entry);
      if (input.replacement !== undefined) this.#current(ctx, input.replacement);
      return this.#revise(ctx, entry, {
        status: 'superseded', relations: { ...entry.relations, reason: input.reason, supersededBy: input.replacement ?? null },
      });
    });
  }

  // Restoring needs a new revision and at least one citation that no earlier revision relied on.
  restore(trialId: string, entryId: string, input: { by: string; citations: unknown[] }) {
    if (!nonEmpty(input.by) || !Array.isArray(input.citations) || !input.citations.length) throw new Error('Invalid restore');
    const citations = input.citations.map(parseCitation);
    return this.#write(trialId, ctx => {
      const entry = this.#current(ctx, entryId);
      if (entry.status !== 'superseded') throw new Error('Only superseded entries can be restored');
      const origin = this.#origin(ctx, entry);
      if (origin) {
        const originTrace = ctx.traces.get(traceKey(origin.traceId, origin.version));
        if (!originTrace || originTrace.tainted || originTrace.withdrawn || originTrace.expired) {
          throw new Error('Cannot restore a program observation whose origin trace is tainted, withdrawn or expired');
        }
      }
      // New evidence is located as the entry's own branch sees it now, so the new workspace stamp is true.
      const viewer = this.#owner(ctx, entry.conditions.branchId);
      for (const c of citations) {
        const located = this.#locate(ctx, c, viewer);
        if (!located.ok) throw new CitationRejected('restore', located.reason, c);
      }
      const old = new Set(this.#db.prepare('SELECT data FROM ev_entries WHERE id=?').all(entryId)
        .flatMap(r => (JSON.parse(String(r.data)) as Entry).citations.map(c => JSON.stringify(c))));
      if (citations.every(c => old.has(JSON.stringify(c)))) throw new Error('Restore needs new evidence');
      const branch = ctx.branches.get(entry.conditions.branchId)!;
      return this.#revise(ctx, entry, {
        status: 'inferred', zone: 'proposal', scope: `branch:${branch.id}`, citations, reviewer: null, verification: null,
        conditions: { ...entry.conditions, workspace: branch.workspace },
        relations: { ...entry.relations, reason: `restored by ${input.by}`, restores: entry.rev, supersededBy: null },
      });
    });
  }

  // Contaminated traces stay locatable for audit but can no longer support anything.
  taintTrace(trialId: string, traceId: string, reason: string) {
    if (!nonEmpty(reason, 500)) throw new Error('Invalid taint reason');
    this.#write(trialId, ctx => {
      const versions = [...ctx.traces.values()].filter(t => t.id === traceId);
      if (!versions.length) throw new Error('Unknown trace for this trial');
      if (versions.every(t => t.tainted)) return;
      this.#db.prepare('UPDATE ev_traces SET tainted=? WHERE id=? AND trial_id=?').run(reason, traceId, ctx.trialId);
      for (const t of versions) t.tainted = true;
      this.#bump(ctx);
      this.#event(ctx, 'trace_tainted', { traceId, reason });
      this.#invalidateCiting(ctx, traceId, 'tainted_trace');
      this.#requireIsolation(ctx, 'tainted_trace', rev => this.#dependsOnTrace(ctx, rev, traceId), undefined, traceId);
      this.#isolateProducers(ctx, 'tainted_trace', traceId);
    });
  }

  // Permission to keep the evidence was withdrawn: purge the text, scrub copies, keep digests, contest dependents.
  // Calling again on an already-withdrawn trace idempotently backfills any leftover copies from older ledgers.
  withdrawTrace(trialId: string, traceId: string, reason: string) {
    if (!nonEmpty(reason, 500)) throw new Error('Invalid withdrawal reason');
    this.#tx(() => {
      const ctx = this.#load(trialId, false);
      const trial = this.#db.prepare('SELECT last_at FROM ev_trials WHERE id=?').get(trialId) as Row;
      if (ctx.now < Number(trial.last_at)) throw new Error('Regressing clock');
      const versions = [...ctx.traces.values()].filter(t => t.id === traceId);
      if (!versions.length) throw new Error('Unknown trace for this trial');
      const alreadyWithdrawn = versions.every(t => t.withdrawn);
      const hasRawFields = !!this.#db.prepare('SELECT 1 FROM ev_fields WHERE trace_id=? AND text IS NOT NULL LIMIT 1').get(traceId);
      const plan = this.#planScrub(ctx, traceId);
      const needsScrub = hasRawFields || plan.entryUpdates.length > 0 || plan.briefUpdates.length > 0;
      const pendingInvalidate = ctx.entries.some(e =>
        e.status !== 'contested' && e.status !== 'superseded' && this.#dependsOnTrace(ctx, e, traceId));
      const pendingProducer = this.#missingProducerTraces(ctx, 'basis_withdrawn', traceId).size > 0;
      if (alreadyWithdrawn && !needsScrub && !pendingInvalidate && !pendingProducer) return;
      this.#db.prepare('UPDATE ev_trials SET last_at=? WHERE id=?').run(ctx.now, trialId);
      if (alreadyWithdrawn) {
        if (hasRawFields) {
          this.#db.prepare('UPDATE ev_fields SET text=NULL,purged_at=? WHERE trace_id=? AND text IS NOT NULL').run(ctx.now, traceId);
        }
        if (needsScrub) this.#applyScrub(ctx, traceId, reason, plan);
        this.#bump(ctx);
        const invalidated = this.#invalidateCiting(ctx, traceId, 'basis_withdrawn');
        // Only isolate branches that consumed revisions of newly invalidated entries not already isolated,
        // so already-confirmed isolations on older entries or raw traces are never duplicated.
        if (invalidated.length) {
          const ids = new Set(invalidated.map(e => e.id));
          const recorded = new Set(this.#db.prepare(
            'SELECT branch_id,entry_id,rev FROM ev_isolation WHERE trial_id=? AND reason=?')
            .all(ctx.trialId, 'basis_withdrawn')
            .map(r => `${String(r.branch_id)}|${String(r.entry_id)}#${Number(r.rev)}`));
          this.#requireIsolation(ctx, 'basis_withdrawn', (rev, branch) =>
            ids.has(rev.id) && this.#dependsOnTrace(ctx, rev, traceId) &&
            !recorded.has(`${branch.id}|${rev.id}#${rev.rev}`));
        }
        if (pendingProducer) this.#isolateProducers(ctx, 'basis_withdrawn', traceId);
        return;
      }
      this.#db.prepare('UPDATE ev_traces SET withdrawn=? WHERE id=? AND trial_id=?').run(reason, traceId, ctx.trialId);
      this.#db.prepare('UPDATE ev_fields SET text=NULL,purged_at=? WHERE trace_id=? AND text IS NOT NULL').run(ctx.now, traceId);
      this.#applyScrub(ctx, traceId, reason, plan);
      for (const t of versions) t.withdrawn = true;
      this.#bump(ctx);
      this.#event(ctx, 'trace_withdrawn', { traceId, reason });
      this.#invalidateCiting(ctx, traceId, 'basis_withdrawn');
      this.#requireIsolation(ctx, 'basis_withdrawn', rev => this.#dependsOnTrace(ctx, rev, traceId), undefined, traceId);
      this.#isolateProducers(ctx, 'basis_withdrawn', traceId);
    });
  }

  // Compute which entry revisions and stored briefs still hold raw excerpts of traceId (optionally scoped by version).
  #planScrub(ctx: Ctx, traceId: string, versions?: ReadonlySet<number>, cause: ScrubCause = 'withdrawn'): ScrubPlan {
    const matches = (c: TraceCitation) => c.traceId === traceId && (versions === undefined || versions.has(c.version));
    const entryUpdates: { id: string; rev: number; entry: Entry }[] = [];
    const legacyRevs = new Set<string>();
    for (const row of this.#db.prepare('SELECT data FROM ev_entries WHERE trial_id=? ORDER BY id, rev').all(ctx.trialId)) {
      const entry = JSON.parse(String(row.data)) as Entry;
      const origin = this.#origin(ctx, entry);
      const originMatch = origin !== null && matches(origin);
      const replacement = originMatch
        ? scrubbedAssertion(origin, ctx.traces.get(traceKey(origin.traceId, origin.version)), cause)
        : undefined;
      if (entry.citations.some(matches) || originMatch) legacyRevs.add(`${entry.id}#${entry.rev}`);
      const hasQuote = entry.citations.some(c => matches(c) && c.quote !== '');
      const rewriteAssertion = replacement !== undefined && entry.assertion !== replacement;
      if (!hasQuote && !rewriteAssertion) continue;
      const scrubbed: Entry = {
        ...entry,
        ...(rewriteAssertion ? { assertion: replacement } : {}),
        citations: hasQuote ? entry.citations.map(c => matches(c) ? { ...c, quote: '' } : c) : entry.citations,
      };
      entryUpdates.push({ id: entry.id, rev: entry.rev, entry: scrubbed });
    }
    const briefUpdates: { id: string; brief: LivingBrief }[] = [];
    const rawByBrief = this.#briefRaw
      ? new Map(this.#db.prepare('SELECT r.brief_id,r.sources FROM ev_brief_raw r JOIN ev_briefs b ON b.id=r.brief_id WHERE b.trial_id=?')
          .all(ctx.trialId).map(r => [String(r.brief_id), JSON.parse(String(r.sources)) as BriefSource[]]))
      : new Map<string, BriefSource[]>();
    for (const row of this.#db.prepare('SELECT id,data FROM ev_briefs WHERE trial_id=? AND data IS NOT NULL').all(ctx.trialId)) {
      const briefId = String(row.id);
      const brief = JSON.parse(String(row.data)) as LivingBrief;
      if (brief.text === '') continue;
      const sources = rawByBrief.get(briefId);
      // New briefs record which (traceId, version) texts actually appeared in body; pre-table briefs fall back to entry refs.
      const hit = sources !== undefined
        ? sources.some(s => s.traceId === traceId && (versions === undefined || versions.has(s.version)))
        : brief.entries.some(ref => legacyRevs.has(`${ref.id}#${ref.rev}`));
      if (!hit) continue;
      briefUpdates.push({ id: briefId, brief: { ...brief, text: '' } });
    }
    return { entryUpdates, briefUpdates };
  }

  // Scrub raw excerpts of a withdrawn or expired trace from all entry revisions and stored briefs while keeping pointers and metadata.
  #applyScrub(ctx: Ctx, traceId: string, reason: string, plan: ScrubPlan, versions?: ReadonlySet<number>) {
    const updateEntry = this.#db.prepare('UPDATE ev_entries SET data=? WHERE id=? AND rev=? AND trial_id=?');
    for (const u of plan.entryUpdates) {
      updateEntry.run(JSON.stringify(u.entry), u.id, u.rev, ctx.trialId);
      const currentIdx = ctx.entries.findIndex(e => e.id === u.id && e.rev === u.rev);
      if (currentIdx !== -1) ctx.entries[currentIdx] = u.entry;
    }
    const updateBrief = this.#db.prepare('UPDATE ev_briefs SET data=? WHERE id=? AND trial_id=?');
    for (const u of plan.briefUpdates) {
      updateBrief.run(JSON.stringify(u.brief), u.id, ctx.trialId);
    }
    this.#event(ctx, 'trace_scrubbed', {
      traceId,
      ...(versions === undefined ? {} : { versions: [...versions].sort((a, b) => a - b) }),
      entries: plan.entryUpdates.map(u => ({ id: u.id, rev: u.rev })),
      briefs: plan.briefUpdates.length,
      reason,
    });
  }

  // Purge expired versions: clear fields, scrub copies across revisions & briefs, contest dependents,
  // and isolate consumers & producers only when an explicit useUntil deadline has also elapsed.
  purgeExpired(trialId: string) {
    return this.#tx(() => {
      const ctx = this.#load(trialId, false);
      const trial = this.#db.prepare('SELECT last_at FROM ev_trials WHERE id=?').get(trialId) as Row;
      if (ctx.now < Number(trial.last_at)) throw new Error('Regressing clock');
      const candidates = [...ctx.traces.values()].filter(t => t.expired && !t.withdrawn);
      if (!candidates.length) return 0;

      const hasRaw = this.#db.prepare('SELECT 1 FROM ev_fields WHERE trace_id=? AND version=? AND text IS NOT NULL LIMIT 1');
      const hasProdIso = this.#db.prepare(
        'SELECT 1 FROM ev_trace_isolation WHERE trial_id=? AND branch_id=? AND trace_id=? AND version=? AND reason=? LIMIT 1',
      );
      const usageIsoPending = (t: TraceStatus) => {
        const deadline = ctx.useUntil.get(traceKey(t.id, t.version));
        if (deadline === undefined || ctx.now < deadline) return false;
        if (!hasProdIso.get(ctx.trialId, t.branchId, t.id, t.version, 'usage_expired')) return true;
        const single = new Set([t.version]);
        return this.#isolationHits(
          ctx, 'usage_expired', rev => this.#dependsOnTrace(ctx, rev, t.id, single), undefined, t.id, single,
        ).size > 0;
      };

      const byTrace = new Map<string, { scrub: number[]; inv: number[]; usage: number[]; raw: number[] }>();
      let processed = 0;
      for (const t of candidates) {
        const single = new Set([t.version]);
        const rawPending = !!hasRaw.get(t.id, t.version);
        const plan = this.#planScrub(ctx, t.id, single, 'expired');
        const scrubPending = plan.entryUpdates.length > 0 || plan.briefUpdates.length > 0;
        const invPending = ctx.entries.some(e =>
          e.status !== 'contested' && e.status !== 'superseded' && this.#dependsOnTrace(ctx, e, t.id, single));
        const usePending = usageIsoPending(t);
        if (!rawPending && !scrubPending && !invPending && !usePending) continue;
        processed++;
        let bucket = byTrace.get(t.id);
        if (!bucket) {
          bucket = { scrub: [], inv: [], usage: [], raw: [] };
          byTrace.set(t.id, bucket);
        }
        if (rawPending) bucket.raw.push(t.version);
        if (scrubPending) bucket.scrub.push(t.version);
        if (invPending) bucket.inv.push(t.version);
        if (usePending) bucket.usage.push(t.version);
      }
      if (!processed) return 0;

      this.#db.prepare('UPDATE ev_trials SET last_at=? WHERE id=?').run(ctx.now, trialId);
      const purgedKeys: string[] = [];
      const clearFields = this.#db.prepare('UPDATE ev_fields SET text=NULL,purged_at=? WHERE trace_id=? AND version=? AND text IS NOT NULL');
      for (const [traceId, { raw }] of byTrace) {
        for (const version of raw) {
          clearFields.run(ctx.now, traceId, version);
          purgedKeys.push(traceKey(traceId, version));
        }
      }
      this.#bump(ctx);
      if (purgedKeys.length) this.#event(ctx, 'retention_purged', { traces: purgedKeys });

      for (const [traceId, { scrub, inv, usage }] of byTrace) {
        if (scrub.length) {
          const scrubSet = new Set(scrub);
          const plan = this.#planScrub(ctx, traceId, scrubSet, 'expired');
          if (plan.entryUpdates.length || plan.briefUpdates.length) {
            this.#applyScrub(ctx, traceId, 'retention_expired', plan, scrubSet);
          }
        }
        if (inv.length) this.#invalidateCiting(ctx, traceId, 'basis_expired', new Set(inv));
        if (usage.length) {
          const usageSet = new Set(usage);
          this.#requireIsolation(ctx, 'usage_expired', rev => this.#dependsOnTrace(ctx, rev, traceId, usageSet), undefined, traceId, usageSet);
          this.#isolateProducers(ctx, 'usage_expired', traceId, usage);
        }
      }
      return processed;
    });
  }

  grantAccess(trialId: string, input: { readerId: string; audit?: boolean; expiresAt?: number }) {
    if (!nonEmpty(input.readerId)) throw new Error('Invalid grant');
    return this.#write(trialId, ctx => {
      const expiresAt = input.expiresAt ?? null;
      if (expiresAt !== null && (!Number.isSafeInteger(expiresAt) || expiresAt <= ctx.now)) throw new Error('Invalid grant expiry');
      const id = randomUUID();
      this.#db.prepare('INSERT INTO ev_grants VALUES(?,?,?,?,?,NULL)').run(id, ctx.trialId, input.readerId, +!!input.audit, expiresAt);
      this.#bump(ctx);
      this.#event(ctx, 'access_granted', { grantId: id, readerId: input.readerId, audit: !!input.audit, expiresAt });
      return id;
    });
  }

  revokeAccess(trialId: string, grantId: string) {
    this.#write(trialId, ctx => {
      const row = this.#db.prepare('SELECT revoked_at FROM ev_grants WHERE id=? AND trial_id=?').get(grantId, ctx.trialId);
      if (!row) throw new Error('Unknown grant for this trial');
      if (row.revoked_at !== null) return;
      this.#db.prepare('UPDATE ev_grants SET revoked_at=? WHERE id=?').run(ctx.now, grantId);
      this.#bump(ctx);
      this.#event(ctx, 'access_revoked', { grantId });
      // Only raw text and quotes the grant itself made readable: traces of another Worker.
      this.#requireIsolation(ctx, 'access_revoked', (rev, branch) =>
        rev.citations.some(c => ctx.traces.get(traceKey(c.traceId, c.version))?.workerId !== branch.workerId), grantId);
    });
  }

  #isolationHits(
    ctx: Ctx, reason: string, affects: (rev: Entry, branch: Branch) => boolean,
    grantId?: string, traceId?: string, versions?: ReadonlySet<number>,
  ) {
    const existingEntries = grantId === undefined
      ? new Set(this.#db.prepare('SELECT branch_id,entry_id,rev FROM ev_isolation WHERE trial_id=? AND reason=?')
          .all(ctx.trialId, reason).map(r => `${String(r.branch_id)}|${String(r.entry_id)}#${Number(r.rev)}`))
      : null;
    const existingTraces = grantId === undefined
      ? new Set(this.#db.prepare('SELECT branch_id,trace_id,version FROM ev_trace_isolation WHERE trial_id=? AND reason=?')
          .all(ctx.trialId, reason).map(r => `${String(r.branch_id)}|${String(r.trace_id)}@${Number(r.version)}`))
      : null;
    const rows = this.#db.prepare(`SELECT DISTINCT c.entry_id,c.rev,COALESCE(s.branch_id,json_extract(b.data,'$.branchId')) AS branch_id
      FROM ev_consumption c JOIN ev_briefs b ON b.id=c.brief_id LEFT JOIN ev_brief_scope s ON s.brief_id=b.id
      WHERE c.trial_id=? AND b.visibility IN ${SUBMITTED_UNCONFIRMED}` + (grantId === undefined ? '' : ' AND s.grant_id=?'))
      .all(...(grantId === undefined ? [ctx.trialId] : [ctx.trialId, grantId]));
    const hits = new Map<string, { entries: { id: string; rev: number }[]; traces: TraceRef[] }>();
    const hitOf = (branchId: string) => {
      let hit = hits.get(branchId);
      if (!hit) {
        hit = { entries: [], traces: [] };
        hits.set(branchId, hit);
      }
      return hit;
    };
    for (const r of rows) {
      const branch = ctx.branches.get(String(r.branch_id ?? ''));
      const entryId = String(r.entry_id);
      const revNum = Number(r.rev);
      if (!branch || existingEntries?.has(`${branch.id}|${entryId}#${revNum}`)) continue;
      const data = this.#db.prepare('SELECT data FROM ev_entries WHERE id=? AND rev=?').get(entryId, revNum);
      if (!data || !affects(JSON.parse(String(data.data)) as Entry, branch)) continue;
      hitOf(branch.id).entries.push({ id: entryId, rev: revNum });
    }
    if (traceId !== undefined || (grantId !== undefined && this.#traceConsumptionGrant)) {
      const traceRows = grantId === undefined
        ? this.#db.prepare(`SELECT DISTINCT branch_id,trace_id,version,field FROM ev_trace_consumption
            WHERE trial_id=? AND trace_id=? ORDER BY branch_id, version, field`).all(ctx.trialId, traceId!)
        : this.#db.prepare(`SELECT DISTINCT branch_id,trace_id,version,field FROM ev_trace_consumption
            WHERE trial_id=? AND grant_id=? ORDER BY branch_id, trace_id, version, field`).all(ctx.trialId, grantId);
      for (const r of traceRows) {
        const branch = ctx.branches.get(String(r.branch_id ?? ''));
        if (!branch) continue;
        const trace: TraceRef = {
          traceId: String(r.trace_id), version: Number(r.version), field: String(r.field) as FieldName,
        };
        if (versions !== undefined && !versions.has(trace.version)) continue;
        if (existingTraces?.has(`${branch.id}|${trace.traceId}@${trace.version}`)) continue;
        const status = ctx.traces.get(traceKey(trace.traceId, trace.version));
        if (grantId !== undefined && (!status || status.workerId === branch.workerId)) continue;
        hitOf(branch.id).traces.push(trace);
      }
    }
    return hits;
  }

  // §5.4/§6.2: revoked material already handed to a branch (via a submitted/visible/unknown brief,
  // ask_memory reply or read_trace reply) that is not confirmed isolated. Records the need only;
  // starting a clean room is someone else's decision.
  #requireIsolation(
    ctx: Ctx, reason: string, affects: (rev: Entry, branch: Branch) => boolean,
    grantId?: string, traceId?: string, versions?: ReadonlySet<number>,
  ) {
    const hits = this.#isolationHits(ctx, reason, affects, grantId, traceId, versions);
    for (const [branchId, { entries, traces }] of hits) {
      for (const e of entries) {
        this.#db.prepare(`INSERT INTO ev_isolation(trial_id,branch_id,entry_id,rev,reason,required_at,confirmed_at,confirmed_by)
          VALUES(?,?,?,?,?,?,NULL,NULL)`).run(ctx.trialId, branchId, e.id, e.rev, reason, ctx.now);
      }
      for (const t of traces) {
        this.#db.prepare(`INSERT INTO ev_trace_isolation(trial_id,branch_id,trace_id,version,field,reason,required_at,confirmed_at,confirmed_by)
          VALUES(?,?,?,?,?,?,?,NULL,NULL)`).run(ctx.trialId, branchId, t.traceId, t.version, t.field, reason, ctx.now);
      }
      ctx.isolating.add(branchId);
      this.#bump(ctx);
      this.#event(ctx, 'isolation_required', { branchId, reason, entries, ...(traces.length ? { traces } : {}) });
    }
  }

  // Trace versions whose producing branch directly received the Host tool output without an
  // existing trace-level isolation record for this (branch, trace, version, reason).
  #missingProducerTraces(ctx: Ctx, reason: string, traceId: string, versions?: number[]) {
    const allow = versions ? new Set(versions) : null;
    const recorded = new Set(this.#db.prepare(
      'SELECT branch_id,version FROM ev_trace_isolation WHERE trial_id=? AND trace_id=? AND reason=?')
      .all(ctx.trialId, traceId, reason)
      .map(r => `${String(r.branch_id)}#${Number(r.version)}`));
    const hits = new Map<string, TraceRef[]>();
    const targets = [...ctx.traces.values()]
      .filter(t => t.id === traceId && (allow === null || allow.has(t.version)))
      .sort((a, b) => a.branchId.localeCompare(b.branchId) || a.version - b.version);
    for (const t of targets) {
      if (!ctx.branches.has(t.branchId)) continue;
      if (recorded.has(`${t.branchId}#${t.version}`)) continue;
      // Represent the whole tool call with one actually archived field (preferring result, which the Host
      // returned directly to the producing branch; fall back to result only if neither field was retained).
      const field: FieldName = t.fields.result.stored ? 'result'
        : t.fields.arguments.stored ? 'arguments' : 'result';
      let list = hits.get(t.branchId);
      if (!list) {
        list = [];
        hits.set(t.branchId, list);
      }
      list.push({ traceId: t.id, version: t.version, field });
    }
    return hits;
  }

  // §5.4/§6.2: the branch that executed the tool call directly received the raw Host output without
  // going through ledger delivery, so tainting or withdrawing the trace isolates that branch too.
  #isolateProducers(ctx: Ctx, reason: string, traceId: string, versions?: number[]) {
    const hits = this.#missingProducerTraces(ctx, reason, traceId, versions);
    for (const [branchId, traces] of hits) {
      for (const t of traces) {
        this.#db.prepare(`INSERT INTO ev_trace_isolation(trial_id,branch_id,trace_id,version,field,reason,required_at,confirmed_at,confirmed_by)
          VALUES(?,?,?,?,?,?,?,NULL,NULL)`).run(ctx.trialId, branchId, t.traceId, t.version, t.field, reason, ctx.now);
      }
      ctx.isolating.add(branchId);
      this.#bump(ctx);
      this.#event(ctx, 'isolation_required', { branchId, reason, entries: [], traces });
    }
  }

  // Called once the branch's old context is known to be gone (e.g. a clean room was built).
  confirmIsolation(trialId: string, branchId: string, by: string) {
    if (!nonEmpty(by)) throw new Error('Invalid isolation confirmation');
    return this.#write(trialId, ctx => {
      if (!ctx.branches.has(branchId)) throw new Error('Unknown branch for this trial');
      const entryDone = Number(this.#db.prepare(`UPDATE ev_isolation SET confirmed_at=?,confirmed_by=? WHERE trial_id=? AND branch_id=?
        AND confirmed_at IS NULL`).run(ctx.now, by, ctx.trialId, branchId).changes);
      const traceDone = Number(this.#db.prepare(`UPDATE ev_trace_isolation SET confirmed_at=?,confirmed_by=? WHERE trial_id=? AND branch_id=?
        AND confirmed_at IS NULL`).run(ctx.now, by, ctx.trialId, branchId).changes);
      const done = entryDone + traceDone;
      if (!done) return 0;
      ctx.isolating.delete(branchId);
      this.#bump(ctx);
      this.#event(ctx, 'isolation_confirmed', { branchId, by, records: done });
      return done;
    });
  }

  isolationPending(trialId: string, branchId: string) {
    return this.#read(trialId, ctx => ctx.isolating.has(branchId));
  }

  isolation(trialId: string): IsolationRecord[] {
    return this.#read(trialId, ctx => {
      const rows: { key: [number, number, number]; record: IsolationRecord }[] = [];
      if (this.#isolation) {
        for (const r of this.#db.prepare('SELECT * FROM ev_isolation WHERE trial_id=? ORDER BY seq').all(ctx.trialId)) {
          const requiredAt = Number(r.required_at);
          rows.push({
            key: [requiredAt, 0, Number(r.seq)],
            record: {
              branchId: String(r.branch_id), entryId: String(r.entry_id), rev: Number(r.rev), trace: null,
              reason: String(r.reason), requiredAt,
              confirmedAt: r.confirmed_at === null ? null : Number(r.confirmed_at), confirmedBy: nullable(r.confirmed_by),
            },
          });
        }
      }
      if (this.#traceIsolation) {
        for (const r of this.#db.prepare('SELECT * FROM ev_trace_isolation WHERE trial_id=? ORDER BY seq').all(ctx.trialId)) {
          const requiredAt = Number(r.required_at);
          rows.push({
            key: [requiredAt, 1, Number(r.seq)],
            record: {
              branchId: String(r.branch_id), entryId: null, rev: null,
              trace: { traceId: String(r.trace_id), version: Number(r.version), field: String(r.field) as FieldName },
              reason: String(r.reason), requiredAt,
              confirmedAt: r.confirmed_at === null ? null : Number(r.confirmed_at), confirmedBy: nullable(r.confirmed_by),
            },
          });
        }
      }
      return rows.sort((a, b) => a.key[0] - b.key[0] || a.key[1] - b.key[1] || a.key[2] - b.key[2]).map(x => x.record);
    });
  }

  // ---- reads ---------------------------------------------------------------------------------

  entry(reader: Reader, purpose: Purpose, entryId: string): Entry | null {
    return this.#read(reader.trialId, ctx => {
      const entry = ctx.entries.find(e => e.id === entryId);
      const gate = this.#gate(ctx, reader, purpose);
      return entry && admit(reader, purpose, { type: 'entry', entry }, gate).ok
        ? this.#shown(ctx, reader, purpose, gate, entry) : null;
    });
  }

  entries(reader: Reader, purpose: Purpose): Entry[] {
    return this.#read(reader.trialId, ctx => {
      const gate = this.#gate(ctx, reader, purpose);
      return ctx.entries.filter(entry => admit(reader, purpose, { type: 'entry', entry }, gate).ok)
        .map(entry => this.#shown(ctx, reader, purpose, gate, entry));
    });
  }

  facts(reader: Reader, purpose: Purpose) { return this.entries(reader, purpose).filter(isFact); }

  // ask_memory core: visible entries and raw slices with pointers. Never triggers review.
  search(reader: Reader, query: string, options: { purpose?: 'query' | 'audit'; limit?: number } = {}): SearchResult {
    const purpose = options.purpose ?? 'query';
    const limit = options.limit ?? 8;
    const fold = (s: string) => s.normalize('NFC').replace(/\s+/gu, ' ').trim().toLowerCase();
    if (!nonEmpty(query, 256) || !fold(query)) throw new Error('Invalid query');
    if (!Number.isSafeInteger(limit) || limit < 1) throw new Error('Invalid search limit');
    return this.#read(reader.trialId, ctx => {
      const gate = this.#gate(ctx, reader, purpose);
      const needle = fold(query);
      const entries: Entry[] = [];
      for (let i = ctx.entries.length - 1; i >= 0 && entries.length < limit; i--) {
        const entry = ctx.entries[i]!;
        if (!admit(reader, purpose, { type: 'entry', entry }, gate).ok) continue;
        // Match against the redacted view so an unscrubbed legacy DB cannot act as a search oracle.
        const view = this.#shown(ctx, reader, purpose, gate, entry);
        if (fold(`${view.topic} ${view.assertion}`).includes(needle)) entries.push(view);
      }
      const slices: SearchResult['slices'] = [];
      // Stop scanning archived text as soon as the limit is reached.
      scan: for (const trace of ctx.traces.values()) {
        if (!admit(reader, purpose, { type: 'trace', trace }, gate).ok) continue;
        for (const field of FIELD_NAMES) {
          if (slices.length >= limit) break scan;
          if (!trace.fields[field].stored || restricted(trace, field)) continue;
          const text = this.#text(trace, field);
          if (text === null) continue;
          for (const r of findRanges(text, query, limit - slices.length)) {
            slices.push({
              citation: { traceId: trace.id, version: trace.version, field, start: r.start, end: r.end, quote: r.exact },
              ...contextAround(text, r.start, r.end, 64),
            });
          }
        }
      }
      return { entries, slices };
    });
  }

  // Control plane only (the offline bridge's replay dedupe): every revision one author wrote in a trial.
  // Carries no reader and grants nothing; never reachable from the plugin or a Solver.
  revisionsBy(trialId: string, author: string): Entry[] {
    return this.#read(trialId, ctx => this.#db.prepare('SELECT data FROM ev_entries WHERE trial_id=? ORDER BY ledger_rev, id, rev')
      .all(ctx.trialId).map(r => JSON.parse(String(r.data)) as Entry).filter(e => e.author === author)
      .map(e => this.#redactWithdrawn(ctx, e)));
  }

  #recordTraces(ctx: Ctx, reader: Reader, branch: Branch, grantId: string | null, refs: readonly TraceRef[], source: 'ask' | 'read_trace') {
    let added = 0;
    for (const ref of refs) {
      if (!FIELD_NAMES.includes(ref.field)) continue;
      const trace = ctx.traces.get(traceKey(ref.traceId, ref.version));
      if (!trace || !trace.fields[ref.field].stored) continue;
      added += Number(this.#db.prepare(`INSERT OR IGNORE INTO ev_trace_consumption(
          trial_id,reader_id,worker_id,branch_id,trace_id,version,field,source,grant_id) VALUES(?,?,?,?,?,?,?,?,?)`)
        .run(ctx.trialId, reader.id, branch.workerId, branch.id, ref.traceId, ref.version, ref.field, source, grantId ?? '').changes);
    }
    return added;
  }

  // Records entries and raw slices actually placed in an ask_memory reply. Tool replies handed to
  // the Host have unknown visibility, so the per-branch pseudo-brief uses 'unknown': revocations
  // still notify, taint/withdrawal/grant revocation isolates the branch, and main-brief deltas
  // and brief counts stay untouched.
  recordQuery(
    reader: Reader, refs: readonly { id: string; rev: number }[],
    traces: readonly TraceRef[] = [], options: { purpose?: 'query' | 'audit' } = {},
  ) {
    if (options.purpose === 'audit') return 0;
    return this.#write(reader.trialId, ctx => {
      const gate = this.#gate(ctx, reader, 'query');
      const branch = ctx.branches.get(reader.branchId ?? '');
      if (gate.access.identity !== 'worker' || !branch) {
        throw new Error('Unknown reader for this trial');
      }
      const grantId = gate.access.raw ? reader.grantId ?? null : null;
      const valid = refs.filter(ref =>
        this.#db.prepare('SELECT 1 FROM ev_entries WHERE id=? AND rev=? AND trial_id=?').get(ref.id, ref.rev, ctx.trialId));
      let entriesAdded = 0;
      let briefId: string | null = null;
      if (valid.length) {
        briefId = 'query:' + sha256(JSON.stringify([ctx.trialId, reader.id, branch.id, grantId]));
        this.#db.prepare(`INSERT OR IGNORE INTO ev_briefs VALUES(?,?,?,NULL,'unknown',NULL)`).run(briefId, ctx.trialId, reader.id);
        this.#db.prepare('INSERT OR IGNORE INTO ev_brief_scope VALUES(?,?,?)').run(briefId, branch.id, grantId);
        for (const ref of valid) {
          entriesAdded += Number(this.#db.prepare('INSERT OR IGNORE INTO ev_consumption VALUES(?,?,?,?,?,?)')
            .run(ctx.trialId, reader.id, branch.workerId, ref.id, ref.rev, briefId).changes);
        }
      }
      const tracesAdded = this.#recordTraces(ctx, reader, branch, grantId, traces, 'ask');
      if (entriesAdded || tracesAdded) {
        this.#event(ctx, 'query_consumed', {
          readerId: reader.id, branchId: branch.id,
          ...(grantId ? { grantId } : {}),
          ...(briefId && entriesAdded ? { briefId } : {}),
          entries: entriesAdded, traces: tracesAdded,
        });
      }
      return entriesAdded + tracesAdded;
    });
  }

  // Records a successful read_trace reply so later taint, withdrawal or grant revocation isolates the reading branch.
  recordTraceRead(reader: Reader, ref: TraceRef, options: { purpose?: 'query' | 'audit' } = {}) {
    if (options.purpose === 'audit') return 0;
    return this.#write(reader.trialId, ctx => {
      const gate = this.#gate(ctx, reader, 'query');
      const branch = ctx.branches.get(reader.branchId ?? '');
      if (gate.access.identity !== 'worker' || !branch) {
        throw new Error('Unknown reader for this trial');
      }
      const grantId = gate.access.raw ? reader.grantId ?? null : null;
      const added = this.#recordTraces(ctx, reader, branch, grantId, [ref], 'read_trace');
      if (added) {
        this.#event(ctx, 'trace_consumed', {
          readerId: reader.id, branchId: branch.id,
          ...(grantId ? { grantId } : {}),
          traceId: ref.traceId, version: ref.version, field: ref.field, source: 'read_trace',
        });
      }
      return added;
    });
  }

  #reviewsOf(ctx: Ctx) {
    return this.#db.prepare('SELECT data FROM ev_reviews WHERE trial_id=? ORDER BY rowid').all(ctx.trialId)
      .map(r => JSON.parse(String(r.data)) as ReviewRequest);
  }

  #notices(ctx: Ctx, reader: Reader, purpose: Purpose): Notice[] {
    // Main and compaction carry only notices not yet confirmed delivered, so old ones cannot crowd the budget.
    const where = purpose === 'main' || purpose === 'compaction' ? 'reader_id=? AND delivered_in IS NULL'
      : purpose === 'cleanroom' ? 'worker_id=?' : 'reader_id=?';
    if (purpose === 'query' || purpose === 'audit') return [];
    const key = purpose === 'cleanroom' ? reader.workerId ?? '' : reader.id;
    return this.#db.prepare(`SELECT seq,entry_id,rev,topic,reason FROM ev_notices WHERE trial_id=? AND ${where} ORDER BY seq`)
      .all(ctx.trialId, key)
      .map(r => ({ seq: Number(r.seq), entryId: String(r.entry_id), rev: Number(r.rev), topic: String(r.topic), reason: String(r.reason) }));
  }

  #renderBrief(ctx: Ctx, reader: Reader, purpose: Purpose, options: { budget?: number; only?: { id: string; rev: number }[] }) {
    const budget = options.budget ?? DEFAULT_BUDGET;
    if (!Number.isSafeInteger(budget) || budget < 64 || budget > 100_000) throw new Error('Invalid brief budget');
    const gate = this.#gate(ctx, reader, purpose);
    if (gate.access.identity === null) throw new Error('Unknown reader for this trial');
    const branch = purpose === 'audit' ? null : ctx.branches.get(reader.branchId ?? '') ?? null;
    let pool = ctx.entries.filter(entry => admit(reader, purpose, { type: 'entry', entry }, gate).ok);
    if (options.only) {
      const keep = new Set(options.only.map(r => `${r.id}#${r.rev}`));
      pool = pool.filter(e => keep.has(`${e.id}#${e.rev}`));
    } else if (purpose === 'main') {
      // Delta: skip entry revisions already handed over in a submitted or visible brief.
      const seen = new Set(this.#db.prepare(`SELECT c.entry_id,c.rev FROM ev_consumption c JOIN ev_briefs b ON b.id=c.brief_id
        WHERE c.trial_id=? AND c.reader_id=? AND b.visibility IN ('submitted','visible') AND b.id NOT LIKE 'query:%'`).all(ctx.trialId, reader.id)
        .map(r => `${String(r.entry_id)}#${Number(r.rev)}`));
      pool = pool.filter(e => !seen.has(`${e.id}#${e.rev}`));
    }
    const lookup = purpose === 'audit' ? 'audit' : 'query';
    const visibleIds = new Set(ctx.entries.filter(entry => admit(reader, lookup, { type: 'entry', entry }, gate).ok).map(e => e.id));
    const pending = this.#reviewsOf(ctx)
      .filter(r => (r.state === 'pending' || r.state === 'reviewing') && visibleIds.has(r.entryId)).length;
    const notices = this.#notices(ctx, reader, purpose);
    const blocks: Block[] = notices.map(n => ({ priority: 0, text: noticeBlock(n), ref: null, notice: n.seq }));
    const blockSources = new Map<string, BriefSource[]>();
    for (const raw of pool) {
      const entry = this.#shown(ctx, reader, purpose, gate, raw);
      const operator = isOperatorInfo(entry);
      const sources: BriefSource[] = [];
      const citations = entry.citations.map(citation => {
        const trace = ctx.traces.get(traceKey(citation.traceId, citation.version))!;
        const quote = quotable(reader, purpose, gate, citation);
        if (quote && !trace.withdrawn && !trace.expired && citation.quote !== '') {
          sources.push({ traceId: citation.traceId, version: citation.version });
        }
        return {
          citation,
          quote,
          restricted: restricted(trace, citation.field),
          truncated: trace.fields[citation.field].truncated,
          withdrawn: trace.withdrawn,
          expired: trace.expired,
        };
      });
      const origin = this.#origin(ctx, entry);
      if (origin) {
        const originTrace = ctx.traces.get(traceKey(origin.traceId, origin.version));
        if (!originTrace?.withdrawn && !originTrace?.expired &&
            entry.assertion !== scrubbedAssertion(origin, originTrace, 'withdrawn') &&
            entry.assertion !== scrubbedAssertion(origin, originTrace, 'expired')) {
          sources.push({ traceId: origin.traceId, version: origin.version });
        }
      }
      blockSources.set(`${entry.id}#${entry.rev}`, sources);
      blocks.push({ priority: priorityOf(entry, operator), text: entryBlock(entry, citations, operator), ref: { id: entry.id, rev: entry.rev }, notice: null });
    }
    const fitted = fit(header(purpose, ctx.ledgerRev, pending), blocks, budget);
    const rawMap = new Map<string, BriefSource>();
    for (const ref of fitted.entries) {
      for (const s of blockSources.get(`${ref.id}#${ref.rev}`) ?? []) {
        rawMap.set(traceKey(s.traceId, s.version), s);
      }
    }
    const rawSources = [...rawMap.values()].sort((a, b) => a.traceId.localeCompare(b.traceId) || a.version - b.version);
    return {
      brief: {
        trialId: ctx.trialId, readerId: reader.id, purpose, branchId: branch?.id ?? null, workspace: branch?.workspace ?? null,
        ledgerRev: ctx.ledgerRev, budget, tokens: fitted.tokens, tokenMethod: TOKEN_METHOD,
        entries: fitted.entries, notices: fitted.notices, pendingReviews: pending, omitted: fitted.omitted, text: fitted.text,
      },
      rawSources,
    };
  }

  #brief(ctx: Ctx, reader: Reader, purpose: Purpose, options: { budget?: number; only?: { id: string; rev: number }[] }) {
    return this.#renderBrief(ctx, reader, purpose, options).brief;
  }

  // Keyed by everything that can change what this reader may see besides the ledger revision.
  #cacheKey(ctx: Ctx, reader: Reader, purpose: Purpose, budget: number, gate: GateContext) {
    const branch = ctx.branches.get(reader.branchId ?? '');
    return JSON.stringify([ctx.trialId, reader.id, reader.workerId ?? null, reader.branchId ?? null, reader.grantId ?? null,
      gate.access.identity, gate.access.raw, reader.topics ?? null, purpose, ctx.ledgerRev, branch?.workspace ?? null, budget]);
  }

  // Render only. Same ledger revision and reader give the same text; usable on a read-only store.
  render(reader: Reader, purpose: Purpose, options: { budget?: number } = {}): LivingBrief {
    return this.#read(reader.trialId, ctx => ({ id: null, ...this.#brief(ctx, reader, purpose, options), visibility: 'generated' }));
  }

  issueBrief(reader: Reader, purpose: Purpose, options: { budget?: number } = {}): LivingBrief {
    return this.#write(reader.trialId, ctx => {
      const { brief: body, rawSources } = this.#renderBrief(ctx, reader, purpose, options);
      const brief: LivingBrief = { id: randomUUID(), ...body, visibility: 'generated' };
      const gate = this.#gate(ctx, reader, purpose);
      this.#db.prepare('INSERT INTO ev_briefs VALUES(?,?,?,?,?,NULL)').run(brief.id, ctx.trialId, reader.id, JSON.stringify(brief), 'generated');
      this.#db.prepare('INSERT INTO ev_brief_raw VALUES(?,?)').run(brief.id, JSON.stringify(rawSources));
      // Kept after deletion: a submitted brief may still sit in a context that later needs isolating.
      this.#db.prepare('INSERT INTO ev_brief_scope VALUES(?,?,?)')
        .run(brief.id, brief.branchId, gate.access.raw ? reader.grantId ?? null : null);
      for (const ref of brief.entries) {
        this.#db.prepare('INSERT INTO ev_consumption VALUES(?,?,?,?,?,?)')
          .run(ctx.trialId, reader.id, reader.workerId ?? null, ref.id, ref.rev, brief.id);
      }
      this.#db.prepare('INSERT OR REPLACE INTO ev_cache VALUES(?,?,?,?)')
        .run(this.#cacheKey(ctx, reader, purpose, brief.budget, gate), ctx.trialId, reader.id, brief.id);
      this.#event(ctx, 'brief_generated', {
        briefId: brief.id, readerId: reader.id, purpose, ledgerRev: brief.ledgerRev, entries: brief.entries.length, omitted: brief.omitted,
      });
      return brief;
    });
  }

  // A hit must belong to this reader's branch and match exactly what the gate produces now: grants
  // and retention can expire without a ledger write, and that changes quotes and review limits.
  cachedBrief(reader: Reader, purpose: Purpose, options: { budget?: number } = {}): LivingBrief | null {
    return this.#read(reader.trialId, ctx => {
      const budget = options.budget ?? DEFAULT_BUDGET;
      const gate = this.#gate(ctx, reader, purpose);
      if (gate.access.identity === null) return null;
      const row = this.#db.prepare(`SELECT b.data,b.visibility FROM ev_cache c JOIN ev_briefs b ON b.id=c.brief_id
        WHERE c.key=? AND c.trial_id=? AND b.deleted_at IS NULL`).get(this.#cacheKey(ctx, reader, purpose, budget, gate), ctx.trialId);
      if (!row) return null;
      const brief = { ...JSON.parse(String(row.data)), visibility: String(row.visibility) } as LivingBrief;
      const branch = purpose === 'audit' ? null : ctx.branches.get(reader.branchId ?? '') ?? null;
      if (brief.readerId !== reader.id || brief.purpose !== purpose || brief.branchId !== (branch?.id ?? null) ||
          brief.workspace !== (branch?.workspace ?? null)) return null;
      const current = new Map(ctx.entries.map(e => [e.id, e]));
      if (!brief.entries.every(ref => {
        const entry = current.get(ref.id);
        return entry?.rev === ref.rev && admit(reader, purpose, { type: 'entry', entry }, gate).ok;
      })) return null;
      const now = this.#brief(ctx, reader, purpose, { budget });
      return now.text === brief.text && JSON.stringify(now.entries) === JSON.stringify(brief.entries) ? brief : null;
    });
  }

  // Re-render a stored brief or compaction record against the current ledger; nothing invalid returns.
  rerender(reader: Reader, briefId: string, options: { budget?: number } = {}) {
    return this.#read(reader.trialId, ctx => {
      const row = this.#db.prepare('SELECT reader_id,data FROM ev_briefs WHERE id=? AND trial_id=?').get(briefId, ctx.trialId);
      if (!row || row.reader_id !== reader.id) throw new Error('Unknown brief for this reader');
      if (row.data === null) throw new Error('Brief deleted; render from the ledger instead');
      const stored = JSON.parse(String(row.data)) as LivingBrief;
      const brief = this.#brief(ctx, reader, stored.purpose, { budget: options.budget ?? stored.budget, only: stored.entries });
      return { id: null, ...brief, visibility: 'generated' as const, dropped: stored.entries.length - brief.entries.length };
    });
  }

  // Submission is not proof of reading; visible and unknown are recorded separately.
  markBrief(trialId: string, briefId: string, visibility: Exclude<Visibility, 'generated'>) {
    this.#write(trialId, ctx => {
      const row = this.#db.prepare('SELECT reader_id,data,visibility FROM ev_briefs WHERE id=? AND trial_id=?').get(briefId, ctx.trialId);
      if (!row) throw new Error('Unknown brief for this trial');
      const from = String(row.visibility) as Visibility;
      if (from === visibility) return;
      if (!VISIBILITY_STEPS[from].includes(visibility) || row.data === null) throw new Error('Invalid brief visibility change');
      this.#db.prepare('UPDATE ev_briefs SET visibility=? WHERE id=?').run(visibility, briefId);
      // Only a brief confirmed visible delivers its revocation notices. Submitted ones keep repeating
      // in later briefs (a duplicate notice is safer than a lost one); unknown undoes any delivery.
      if (visibility === 'visible') {
        for (const seq of (JSON.parse(String(row.data)) as LivingBrief).notices) {
          this.#db.prepare('UPDATE ev_notices SET delivered_in=? WHERE seq=? AND delivered_in IS NULL').run(briefId, seq);
        }
      } else if (visibility === 'unknown') {
        this.#db.prepare('UPDATE ev_notices SET delivered_in=NULL WHERE trial_id=? AND delivered_in=?').run(ctx.trialId, briefId);
      }
      this.#db.prepare('DELETE FROM ev_cache WHERE trial_id=? AND reader_id=?').run(ctx.trialId, String(row.reader_id));
      this.#event(ctx, 'brief_' + visibility, { briefId });
    });
  }

  deleteBrief(trialId: string, briefId: string) {
    this.#write(trialId, ctx => {
      const row = this.#db.prepare('SELECT deleted_at FROM ev_briefs WHERE id=? AND trial_id=?').get(briefId, ctx.trialId);
      if (!row) throw new Error('Unknown brief for this trial');
      if (row.deleted_at !== null) return;
      this.#db.prepare('UPDATE ev_briefs SET data=NULL,deleted_at=? WHERE id=?').run(ctx.now, briefId);
      this.#db.prepare('DELETE FROM ev_cache WHERE brief_id=?').run(briefId);
      this.#event(ctx, 'brief_deleted', { briefId });
    });
  }

  notices(reader: Reader): (Notice & { delivered: boolean })[] {
    return this.#read(reader.trialId, ctx => {
      if (this.#gate(ctx, reader, 'query').access.identity === null) throw new Error('Unknown reader for this trial');
      return this.#db.prepare('SELECT seq,entry_id,rev,topic,reason,delivered_in FROM ev_notices WHERE trial_id=? AND reader_id=? ORDER BY seq')
        .all(ctx.trialId, reader.id).map(r => ({
          seq: Number(r.seq), entryId: String(r.entry_id), rev: Number(r.rev), topic: String(r.topic),
          reason: String(r.reason), delivered: r.delivered_in !== null,
        }));
    });
  }

  audit(reader: Reader) {
    return this.#read(reader.trialId, ctx => {
      const gate = this.#gate(ctx, reader, 'audit');
      if (gate.access.identity !== 'auditor') throw new Error('Audit access denied');
      return {
        ledgerRev: ctx.ledgerRev,
        events: this.#db.prepare('SELECT at,name,details FROM ev_events WHERE trial_id=? ORDER BY seq').all(ctx.trialId)
          .map(r => ({ at: Number(r.at), name: String(r.name), details: JSON.parse(String(r.details)) })),
        revisions: this.#db.prepare('SELECT data FROM ev_entries WHERE trial_id=? ORDER BY ledger_rev, id, rev').all(ctx.trialId)
          .map(r => this.#shown(ctx, reader, 'audit', gate, JSON.parse(String(r.data)) as Entry)),
        reviews: this.#reviewsOf(ctx),
        // Who was handed which revision, in which brief and with what visibility.
        consumption: this.#db.prepare(`SELECT c.reader_id,c.worker_id,c.entry_id,c.rev,c.brief_id,b.visibility FROM ev_consumption c
          JOIN ev_briefs b ON b.id=c.brief_id WHERE c.trial_id=? ORDER BY b.rowid, c.entry_id`).all(ctx.trialId).map(r => ({
          readerId: String(r.reader_id), workerId: nullable(r.worker_id), entryId: String(r.entry_id), rev: Number(r.rev),
          briefId: String(r.brief_id), visibility: String(r.visibility) as Visibility,
        })),
        traceConsumption: !this.#traceConsumption ? [] : this.#db.prepare(
          `SELECT reader_id,worker_id,branch_id,trace_id,version,field,source${this.#traceConsumptionGrant ? ',grant_id' : ''}
          FROM ev_trace_consumption WHERE trial_id=? ORDER BY rowid`).all(ctx.trialId).map(r => ({
          readerId: String(r.reader_id), workerId: nullable(r.worker_id), branchId: String(r.branch_id),
          traceId: String(r.trace_id), version: Number(r.version), field: String(r.field) as FieldName,
          source: String(r.source) as 'ask' | 'read_trace',
          grantId: this.#traceConsumptionGrant && r.grant_id ? String(r.grant_id) : null,
        })),
        notices: this.#db.prepare('SELECT * FROM ev_notices WHERE trial_id=? ORDER BY seq').all(ctx.trialId).map(r => ({
          seq: Number(r.seq), readerId: String(r.reader_id), workerId: nullable(r.worker_id), entryId: String(r.entry_id),
          rev: Number(r.rev), topic: String(r.topic), reason: String(r.reason), ledgerRev: Number(r.ledger_rev),
          deliveredIn: nullable(r.delivered_in), delivered: r.delivered_in !== null,
        })),
      };
    });
  }

  // ---- review bookkeeping (driven by MemoryAgent) -------------------------------------------

  // Counter-evidence the entry's own branch may read: same-scope entries on the topic, shared facts on
  // the topic and entries named in conflictsWith. Never another Worker's private inference.
  #conflicts(ctx: Ctx, entry: Entry) {
    const branch = ctx.branches.get(entry.conditions.branchId)!;
    const named = new Set(entry.relations.conflictsWith);
    const readable = (o: Entry) =>
      (o.scope === 'shared_ground_truth' || o.scope === `branch:${branch.id}` ||
        (o.scope === `worker:${branch.workerId}` && (branch.parent === null || o.conditions.branchId === branch.id))) &&
      (o.status !== 'inferred' || o.conditions.branchId === branch.id) &&
      (!ctx.isolating.has(o.conditions.branchId) || o.conditions.branchId === branch.id) &&
      (!o.citations.length || ctx.branches.get(o.conditions.branchId)?.workspace === o.conditions.workspace);
    return ctx.entries.filter(o => o.id !== entry.id && o.trialId === ctx.trialId && o.status !== 'superseded' &&
      o.kind !== 'candidate_flag' && this.#clean(ctx, o) && readable(o) &&
      (named.has(o.id) || (o.topic === entry.topic && (o.scope === entry.scope || (o.scope === 'shared_ground_truth' && isFact(o))))));
  }

  // Re-checks every citation (plus a program observation's origin trace) as the entry's branch sees it now.
  #basis(ctx: Ctx, entry: Entry) {
    if (!entry.citations.length) return 'basis_missing';
    const viewer = this.#owner(ctx, entry.conditions.branchId);
    for (const c of entry.citations) {
      const located = this.#locate(ctx, c, viewer);
      if (!located.ok) return located.reason === 'review_restricted' ? 'basis_restricted' : 'basis_' + located.reason;
      if (located.trace.tainted || located.trace.withdrawn) return 'basis_tainted';
      // The prefix stays locatable and observable, but the cut-off rest could change what it means.
      if (located.trace.fields[c.field].truncated) return 'basis_restricted';
    }
    const origin = this.#origin(ctx, entry);
    if (origin && !entry.citations.some(c => c.traceId === origin.traceId && c.version === origin.version && c.field === origin.field)) {
      const trace = ctx.traces.get(traceKey(origin.traceId, origin.version));
      if (!trace) return 'basis_unknown_trace';
      if (trace.tainted) return 'basis_tainted';
      if (restricted(trace, origin.field) || trace.fields[origin.field].truncated) return 'basis_restricted';
    }
    return null;
  }

  #loadReview(ctx: Ctx, id: string) {
    const row = this.#db.prepare('SELECT data FROM ev_reviews WHERE id=? AND trial_id=?').get(id, ctx.trialId);
    if (!row) throw new Error('Unknown review request for this trial');
    return JSON.parse(String(row.data)) as ReviewRequest;
  }

  #saveReview(ctx: Ctx, request: ReviewRequest, event: string) {
    this.#db.prepare('UPDATE ev_reviews SET data=? WHERE id=?').run(JSON.stringify(request), request.id);
    this.#bump(ctx);
    this.#event(ctx, event, { requestId: request.id, state: request.state, reason: request.reason });
    return request;
  }

  // Same trial, scope, evidence versions and target revision means the same request, so a
  // re-delivery naming the original revision returns the original request even after it was applied.
  openReview(input: {
    trialId: string; entryId: string; rev?: number; trigger: ReviewTrigger; requester: string; reviewer: string;
    timeoutMs: number; skip: string | null;
  }): { request: ReviewRequest; fresh: boolean } {
    if (!nonEmpty(input.requester) || !nonEmpty(input.reviewer) || !['assess', 'conflict'].includes(input.trigger) ||
        !Number.isSafeInteger(input.timeoutMs) || input.timeoutMs <= 0) {
      throw new Error('Invalid review request');
    }
    return this.#write(input.trialId, ctx => {
      const entry = this.#current(ctx, input.entryId);
      // Whatever the trigger, channel kinds never become facts; a contest first does not change that.
      if (CHANNEL_KINDS.includes(entry.kind)) throw new Error('hint, cve_lead and candidate_flag are never promoted; record a separate fact');
      const rev = input.rev ?? entry.rev;
      const row = this.#db.prepare('SELECT data FROM ev_entries WHERE id=? AND rev=? AND trial_id=?')
        .get(entry.id, rev, ctx.trialId);
      if (!row) throw new Error('Unknown entry revision');
      const target = JSON.parse(String(row.data)) as Entry;
      const evidence = target.citations.map(c => `${traceKey(c.traceId, c.version)}:${c.field}[${c.start},${c.end})`);
      const dedupe = sha256(JSON.stringify([ctx.trialId, target.scope, target.id, target.rev, input.trigger, evidence]));
      const found = this.#db.prepare('SELECT data FROM ev_reviews WHERE dedupe=?').get(dedupe);
      const existing = found ? JSON.parse(String(found.data)) as ReviewRequest : null;
      if (existing && existing.state !== 'skipped') return { request: existing, fresh: false };
      if (rev !== entry.rev) throw new Error('Review target is not the current revision');
      if (input.trigger === 'assess') {
        if (entry.status !== 'inferred') throw new Error('Only inferred entries can be promoted');
      } else if (entry.status !== 'contested') throw new Error('Conflict review needs a contested entry');
      const independent = input.reviewer !== entry.author && input.reviewer !== input.requester && !input.reviewer.startsWith('worker:');
      const reason = input.skip ?? (independent ? null : 'reviewer_not_independent') ?? this.#basis(ctx, entry);
      if (existing) {
        if (reason) {
          if (reason === existing.reason) return { request: existing, fresh: false };
          // Still skipped, but for today's reason, not the first one.
          const refreshed: ReviewRequest = { ...existing, reason, reviewer: input.reviewer, updatedAt: ctx.now };
          return { request: this.#saveReview(ctx, refreshed, 'review_skipped'), fresh: false };
        }
        const revived: ReviewRequest = { ...existing, state: 'pending', reason: null, reviewer: input.reviewer,
          updatedAt: ctx.now, deadline: ctx.now + input.timeoutMs };
        return { request: this.#saveReview(ctx, revived, 'review_requested'), fresh: true };
      }
      const request: ReviewRequest = {
        id: randomUUID(), trialId: ctx.trialId, entryId: entry.id, rev: entry.rev, trigger: input.trigger,
        scope: entry.scope, evidence, requester: input.requester, reviewer: input.reviewer,
        state: reason ? 'skipped' : 'pending', reason, createdAt: ctx.now, deadline: ctx.now + input.timeoutMs,
        updatedAt: ctx.now, outcome: null,
      };
      this.#db.prepare('INSERT INTO ev_reviews VALUES(?,?,?,?)').run(request.id, ctx.trialId, dedupe, JSON.stringify(request));
      this.#bump(ctx);
      this.#event(ctx, reason ? 'review_skipped' : 'review_requested', { requestId: request.id, entryId: entry.id, rev: entry.rev, reason });
      return { request, fresh: true };
    });
  }

  review(trialId: string, id: string) { return this.#read(trialId, ctx => this.#loadReview(ctx, id)); }
  reviews(trialId: string) { return this.#read(trialId, ctx => this.#reviewsOf(ctx)); }

  abortReview(trialId: string, id: string, state: Extract<ReviewState, 'timed_out' | 'failed' | 'skipped'>, reason: string) {
    return this.#write(trialId, ctx => {
      const request = this.#loadReview(ctx, id);
      if (request.state !== 'pending' && request.state !== 'reviewing') return request;
      return this.#saveReview(ctx, { ...request, state, reason, updatedAt: ctx.now }, 'review_' + state);
    });
  }

  // Builds the bounded package: target, exact slices with context, same-scope conflicts. Nothing else.
  beginReview(trialId: string, id: string): { request: ReviewRequest; pkg: ReviewPackage | null } {
    return this.#write(trialId, ctx => {
      const request = this.#loadReview(ctx, id);
      const stop = (state: ReviewState, reason: string) =>
        ({ request: this.#saveReview(ctx, { ...request, state, reason, updatedAt: ctx.now }, 'review_' + state), pkg: null });
      if (request.state !== 'pending') return { request, pkg: null };
      if (ctx.now >= request.deadline) return stop('timed_out', 'queue_timeout');
      const entry = this.#current(ctx, request.entryId);
      if (entry.rev !== request.rev) return stop('skipped', 'target_changed');
      const basis = this.#basis(ctx, entry);
      if (basis) return stop('skipped', basis);
      const evidence = entry.citations.map(citation => {
        const located = this.#locate(ctx, citation, this.#owner(ctx, entry.conditions.branchId)) as Extract<Located, { ok: true }>;
        const field = located.trace.fields[citation.field];
        return {
          citation: { ...citation }, tool: located.trace.tool, exit: located.trace.exit, slice: located.slice,
          ...contextAround(located.text, citation.start, citation.end, CONTEXT_BYTES),
          truncated: field.truncated, hostRedacted: field.hostRedacted,
        };
      });
      const pkg: ReviewPackage = {
        requestId: request.id, trigger: request.trigger,
        target: { entryId: entry.id, rev: entry.rev, kind: entry.kind, topic: entry.topic, assertion: entry.assertion,
          conditions: { ...entry.conditions } },
        evidence,
        conflicts: this.#conflicts(ctx, entry).map(o => ({
          entryId: o.id, rev: o.rev, status: o.status, assertion: o.assertion, citations: o.citations.map(c => ({ ...c })),
        })),
      };
      this.#saveReview(ctx, { ...request, state: 'reviewing', updatedAt: ctx.now }, 'review_started');
      return { request: { ...request, state: 'reviewing', updatedAt: ctx.now }, pkg };
    });
  }

  // The program, not the reviewer, writes the revision, after re-checking target and citations.
  finishReview(trialId: string, id: string, reply: {
    reviewer: string; simulated: boolean; verdict: unknown; citations: unknown; basis: unknown;
  }): ReviewRequest {
    return this.#write(trialId, ctx => {
      const request = this.#loadReview(ctx, id);
      const ignored = (why: string) => this.#event(ctx, 'review_result_ignored', { requestId: id, why, verdict: String(reply.verdict) });
      const save = (patch: Partial<ReviewRequest>, event: string) =>
        this.#saveReview(ctx, { ...request, ...patch, updatedAt: ctx.now }, event);
      if (request.state !== 'reviewing') {
        ignored('state_' + request.state);
        return request;
      }
      if (ctx.now >= request.deadline) {
        ignored('late_result');
        return save({ state: 'timed_out', reason: 'late_result' }, 'review_timed_out');
      }
      const verdict = reply.verdict as Verdict;
      if (reply.reviewer !== request.reviewer || !['supported', 'unsupported', 'contradicted'].includes(verdict) ||
          !nonEmpty(reply.basis, 2000)) {
        return save({ state: 'failed', reason: 'invalid_reply' }, 'review_failed');
      }
      let citations: TraceCitation[];
      try {
        citations = (Array.isArray(reply.citations) ? reply.citations : [null]).map(parseCitation);
      } catch {
        return save({ state: 'failed', reason: 'invalid_citations' }, 'review_failed');
      }
      const entry = this.#current(ctx, request.entryId);
      const expected = request.trigger === 'assess' ? 'inferred' : 'contested';
      const simulated = reply.simulated;
      if (entry.rev !== request.rev || entry.status !== expected) {
        ignored('target_changed');
        return save({ state: 'reviewed', outcome: { verdict, applied: false, simulated, rev: null, ignored: 'target_changed' } }, 'review_completed');
      }
      if (entry.author === request.reviewer) return save({ state: 'failed', reason: 'reviewer_not_independent' }, 'review_failed');
      // The basis may have been tainted, withdrawn, expired, purged or left behind by a workspace change
      // while the review was in flight, without the target revision changing. Then nothing is applied.
      const lost = this.#basis(ctx, entry);
      if (lost) {
        ignored(lost);
        return save({ state: 'reviewed', outcome: { verdict, applied: false, simulated, rev: null, ignored: lost } }, 'review_completed');
      }
      // Support may cite only the target's evidence; a contradiction may also cite the package's conflicts.
      const sources = verdict === 'contradicted' ? [entry, ...this.#conflicts(ctx, entry)] : [entry];
      const valid = (c: TraceCitation) => sources.some(s => s.citations.some(o => o.traceId === c.traceId &&
        o.version === c.version && o.field === c.field && o.start <= c.start && c.end <= o.end) &&
        this.#locate(ctx, c, this.#owner(ctx, s.conditions.branchId)).ok);
      if (!citations.every(valid)) return save({ state: 'failed', reason: 'invalid_citations' }, 'review_failed');
      if (verdict !== 'unsupported' && !citations.length) return save({ state: 'failed', reason: 'no_basis' }, 'review_failed');
      const method = simulated ? 'simulated_review' as const : 'independent_review' as const;
      let next: Entry | null = null;
      if (verdict === 'supported') {
        next = this.#revise(ctx, entry, {
          status: 'verified', zone: 'ledger', reviewer: request.reviewer, citations,
          verification: { method, basis: reply.basis as string, requestId: id },
          relations: { ...entry.relations, reason: request.trigger === 'conflict' ? 'conflict_resolved' : null },
        });
      } else if (verdict === 'contradicted') {
        next = this.#revise(ctx, entry, {
          status: request.trigger === 'conflict' ? 'superseded' : 'contested', reviewer: request.reviewer,
          relations: { ...entry.relations, reason: 'review_contradicted' },
        });
      }
      return save({ state: 'reviewed', outcome: { verdict, applied: next !== null, simulated, rev: next?.rev ?? null, ignored: null } },
        'review_completed');
    });
  }
}
