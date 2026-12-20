import type { Binding, Ledger, WorkSettlement } from '../runtime/ledger.js';
import { randomUUID } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { DatabaseSync } from 'node:sqlite';
import { dirname, basename, resolve } from 'node:path';
import { withdrawLocalTrace, type LocalTrace } from '../runtime/trace.js';
import { intentBlock, intentFacts, proposeIntent, type Intent, type IntentRecord } from './intents.js';
import { excerpt, matchesMaterial, segment, windows, type Material, type History, type HistoryFilter } from './materials.js';
import type { ArchivedField } from './capture.js';
import {
  admit, CHANNEL_KINDS, hasCitationSupport, isFact, isOperatorInfo, parseCitation, parseLocateCitation, parseProposal,
  privateHistory, restricted, traceKey, type Branch, type Entry, type GateContext, type Purpose, type Reader, type TraceStatus,
} from './ledger.js';
import type { ReviewPackage, ReviewRequest, ReviewState, ReviewTrigger, Verdict } from './review.js';
import {
  contextAround, FIELD_NAMES, findRanges, parseSnapshot, sha256, snapshotDigest,
  type FieldName, type FieldMeta, type ToolTrace, type TraceCitation,
} from './traces.js';
import {
  DEFAULT_BUDGET, entryBlock, estimateTokens, fit, header, lookupHeading, noticeBlock, priorityOf, TOKEN_METHOD,
  type Block, type LivingBrief, type Notice, type Visibility,
} from './views.js';

type Options = { now?: () => number; readOnly?: boolean };
export type ReadDeadline = {book:Ledger;binding:Binding;solveAt:number;expired:()=>void};
type Row = Record<string, unknown>;
type Ctx = {
  trialId: string; jobId: string; now: number; nextExpiry: number; ledgerRev: number; bumped: boolean;
  branches: Map<string, Branch>; traces: Map<string, TraceStatus>; entries: Entry[];
  origins: Map<string, TraceCitation>; isolating: Set<string>; useUntil: Map<string, number>;
  organizerInputs: Map<string, TraceRef[]>;
};
type Draft = Omit<Entry, 'id' | 'rev' | 'trialId' | 'ledgerRev' | 'at'>;
type Viewer = { reader: Reader; purpose: Purpose; gate: GateContext };
type ConflictSnapshot = { reader: Reader; pkg: ReviewPackage; versions: string[] };
type ScrubCause = 'withdrawn' | 'expired';
type BriefSource = { traceId: string; version: number };
type ScrubPlan = {
  entryUpdates: { id: string; rev: number; entry: Entry }[];
  briefUpdates: { id: string; brief: LivingBrief }[];
};
type Located =
  | { ok: true; trace: TraceStatus; text: string; offset: number; slice: string }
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
export type TraceRef = {
  traceId: string; version: number; field: FieldName; start?: number; end?: number; metadataOnly?: true;
};
export type Revision = { id: string; rev: number };
type Sources = { entries: Revision[]; traces: TraceRef[] };
type Organization = { entryId: string; traces: TraceRef[] };
export type Receipt = Sources & {
  name: string; review?: Revision[]; intents?: Revision[]; boardWork?: string[];
  partialTerms?: { omitted: number };
  // null records a verified response whose answers were all clipped.
  semantic?: Sources | null;
};
function pointers(sources: Sources) {
  return {
    entries: sources.entries.map(({ id, rev }) => ({ id, rev })),
    traces: sources.traces.map(({ traceId, version, field, start, end, metadataOnly }) =>
      ({ traceId, version, field, start, end, metadataOnly })),
  };
}
function dependencies(reply: Receipt): Sources {
  if (!reply.semantic) return reply;
  return {
    entries: [...reply.entries, ...reply.semantic.entries],
    traces: [...reply.traces, ...reply.semantic.traces],
  };
}
type BriefOptions = { workIndex?: boolean; budget?: number; only?: Revision[]; intentView?: boolean; sharedOnly?: boolean };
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
  generated: ['submitted', 'uncertain', 'unsent'], submitted: ['visible', 'unknown'],
  visible: [], unknown: ['visible'], uncertain: ['submitted', 'unsent'], unsent: [],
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
  if (trace?.material?.inline) return `材料 ${trace.material.name}@${trace.material.version} 含原文（${reason}）`;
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
  CREATE TABLE IF NOT EXISTS ev_notice_scope(seq INTEGER PRIMARY KEY REFERENCES ev_notices, branch_id TEXT);
  CREATE TABLE IF NOT EXISTS ev_actions(
    trial_id TEXT NOT NULL REFERENCES ev_trials, branch_id TEXT NOT NULL REFERENCES ev_branches,
    reader_id TEXT NOT NULL, purpose TEXT NOT NULL, action TEXT NOT NULL, digest TEXT NOT NULL,
    state TEXT NOT NULL, refs TEXT, PRIMARY KEY(trial_id,branch_id,purpose,action));
  CREATE TABLE IF NOT EXISTS ev_intents(
    id TEXT NOT NULL, rev INTEGER NOT NULL, trial_id TEXT NOT NULL REFERENCES ev_trials,
    branch_id TEXT NOT NULL REFERENCES ev_branches, action TEXT NOT NULL, data TEXT NOT NULL, invalid TEXT,
    PRIMARY KEY(id,rev), UNIQUE(trial_id,branch_id,action));
`;
// Any brief handed to a context, confirmed visible or not: that context may still hold the text.
const SUBMITTED_UNCONFIRMED = `('submitted','visible','unknown','uncertain')`;

// Each change and its audit event commit in one transaction. Tables are
// prefixed so an Evaluation ledger can use the same SQLite file.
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
  readonly #noticeScope: boolean;
  readonly #hasIntents: boolean;
  readonly #hasActions: boolean;

  readonly #traceDir: string | undefined;
  #local: LocalTrace | undefined;
  #changes: object[] = [];
  recordChanges(trace:LocalTrace) { this.#local=trace; }

  constructor(filename: string, options: Options = {}) {
    this.#traceDir=basename(filename)==='evidence.sqlite' ? dirname(resolve(filename)) : undefined;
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
    this.#noticeScope = hasTable('ev_notice_scope');
    this.#hasIntents = hasTable('ev_intents');
    this.#hasActions = hasTable('ev_actions');
  }

  close() { this.#db.close(); }

  // Only opted-in collaboration trials create this projection. All free text
  // inherits the full source set. Revocation invalidates the whole checkpoint.
  teamCheckpoint(trialId:string) {
    if (!this.#db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ev_team'").get()) return;
    const row=this.#db.prepare('SELECT revision,body,expires FROM ev_team WHERE trial_id=?').get(trialId);
    if (!row) return;
    if (!row.body || this.#now()>=Number(row.expires)) throw new Error('Collaboration checkpoint unavailable');
    return {revision:Number(row.revision),body:String(row.body)};
  }

  hasTeamCheckpoint(trialId:string) {
    if (!this.#db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ev_team'").get()) return false;
    return !!this.#db.prepare('SELECT 1 FROM ev_team WHERE trial_id=? AND body IS NOT NULL AND expires>?')
      .get(trialId,this.#now());
  }

  // Only the live request guard can stop a read at the original solve
  // boundary. Never infer a deadline from an unsuccessful evidence lookup.
  // This path reads metadata only, including after retention has ended.
  stopAtDeadline(trialId:string,at:number,clock:ReadDeadline,revision?:number) {
    if(at<clock.solveAt)return false;
    const {book,binding,solveAt}=clock;
    const w=book.state(binding.job);
    if(!Number.isSafeInteger(at) || w.phase!=='running' || w.plan.trial!==trialId ||
       w.plan.solveAt!==solveAt || !isDeepStrictEqual(w.active,binding) ||
       !isDeepStrictEqual(w.grants,w.plan.grants) || w.grants.some(g=>g.expires!==solveAt))return true;
    if(w.plan.team && (!Number.isSafeInteger(revision) || !revision))return true;
    // Earlier source expiry, withdrawal, or an isolation pending for any
    // branch precludes certifying the cutoff, even if the clocks coincide.
    const checkpoint=w.plan.team ? `AND EXISTS (SELECT 1 FROM ev_team WHERE trial_id=ev_trials.id
        AND body IS NOT NULL AND expires=? AND revision=?)` : '';
    if(this.#db.prepare(`SELECT 1 FROM ev_trials WHERE id=? AND job_id=? ${checkpoint}
        AND NOT EXISTS (SELECT 1 FROM ev_isolation WHERE trial_id=? AND confirmed_at IS NULL)
        AND NOT EXISTS (SELECT 1 FROM ev_trace_isolation WHERE trial_id=? AND confirmed_at IS NULL)
        AND NOT EXISTS (SELECT 1 FROM ev_traces WHERE trial_id=? AND
          (withdrawn IS NOT NULL OR tainted IS NOT NULL OR retain_until<?))
        AND NOT EXISTS (SELECT 1 FROM ev_grants WHERE trial_id=? AND (revoked_at IS NOT NULL OR expires_at<?))
        AND NOT EXISTS (SELECT 1 FROM ev_trace_usage WHERE trial_id=? AND use_until<?)`)
        .get(trialId,binding.job,...(w.plan.team?[solveAt,revision!]:[]),
          trialId,trialId,trialId,solveAt,trialId,solveAt,trialId,solveAt))clock.expired();
    return true;
  }

  validTeam(trialId:string,revision:number,clock?:ReadDeadline) {
    const at=this.#now();
    if(clock && this.stopAtDeadline(trialId,at,clock,revision))return false;
    return !!this.#db.prepare('SELECT 1 FROM ev_team WHERE trial_id=? AND revision=? AND body IS NOT NULL AND expires>?')
      .get(trialId,revision,at);
  }

  // The execution ledger commits the new binding before the evidence store
  // installs its first clean snapshot. A crash here leaves only the previous
  // revision, whose body may already have been withdrawn.
  pendingTeamReset(trialId:string,previous?:number) {
    return !!previous && !!this.#db.prepare('SELECT 1 FROM ev_team WHERE trial_id=? AND revision=? AND expires>?')
      .get(trialId,previous,this.#now());
  }

  // Only a committed change of root may replace a withdrawn checkpoint.
  // Do not deserialize the old body, even when it is still retained.
  startCleanTeam(book:Ledger,binding:Binding,body:string,expires:number,limit:number) {
    const w=book.state(binding.job);
    const previous=w.collaboration?.clean?.revision;
    if (!previous || !w.parent || !book.active(binding).ok || !w.plan.team ||
        w.plan.team.options.storageBytes!==limit || Buffer.byteLength(body)>limit ||
        this.#now()>=expires || JSON.parse(body).root!==binding.branch) throw new Error('Invalid team reset');
    return this.#tx(()=>{
      const row=this.#db.prepare('UPDATE ev_team SET revision=revision+1, body=? WHERE trial_id=? AND revision=? AND expires=?')
        .run(body,w.plan.trial,previous,expires);
      if (row.changes!==1) throw new Error('Stale team reset');
      return previous+1;
    });
  }

  saveTeam(trialId:string,previous:number,body:string,expires:number,limit:number) {
    if (Buffer.byteLength(body)>limit || this.#now()>=expires) throw new Error('Collaboration storage unavailable');
    return this.#tx(()=>{
      this.#db.exec('CREATE TABLE IF NOT EXISTS ev_team(trial_id TEXT PRIMARY KEY REFERENCES ev_trials,revision INTEGER NOT NULL,body TEXT,expires INTEGER NOT NULL)');
      const result=previous===0 ?
        this.#db.prepare('INSERT INTO ev_team VALUES(?,1,?,?)').run(trialId,body,expires) :
        this.#db.prepare('UPDATE ev_team SET revision=revision+1,body=? WHERE trial_id=? AND revision=? AND body IS NOT NULL AND expires=?')
          .run(body,trialId,previous,expires);
      if (result.changes!==1) throw new Error('Stale collaboration checkpoint');
      return previous+1;
    });
  }

  // Synthetic offline sessions have a fixed retention grant. Stage the next
  // sanitized continuation here, alongside its evidence, before changing the
  // pointer in the execution ledger. Only that pointer can select a generation.
  stageSolver(book:Ledger,binding:Binding,body:string,expires:number) {
    const w=book.state(binding.job);
    const trial=w.plan.trial;
    if (w.plan.team || !book.active(binding).ok || !Number.isSafeInteger(expires) || expires<=this.#now())
      throw new Error('Invalid solver checkpoint');
    const checksum=sha256(body);
    this.#tx(()=>{
      if(!this.#db.prepare('SELECT 1 FROM ev_branches WHERE id=? AND trial_id=? AND worker_id=?')
          .get(binding.branch,trial,binding.worker)) throw new Error('Missing solver branch');
      this.#db.exec('CREATE TABLE IF NOT EXISTS ev_solver(trial_id TEXT NOT NULL REFERENCES ev_trials, branch_id TEXT NOT NULL REFERENCES ev_branches, checksum TEXT NOT NULL, body TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(trial_id,branch_id,checksum))');
      // Keep the previous pointer valid if the process dies before commit.
      this.#db.prepare('DELETE FROM ev_solver WHERE trial_id=? AND (branch_id<>? OR checksum<>?)')
        .run(trial,binding.branch,w.checkpoint.history??'');
      this.#db.prepare('INSERT OR IGNORE INTO ev_solver VALUES(?,?,?,?,?)').run(trial,binding.branch,checksum,body,expires);
    });
  }

  solverCheckpoint(book:Ledger,binding:Binding) {
    const w=book.state(binding.job);
    if (w.plan.team || !w.checkpoint.history || w.active.branch!==binding.branch || w.active.epoch!==binding.epoch ||
        w.active.worker!==binding.worker || !this.#hasSolver()) return;
    const row=this.#db.prepare('SELECT body FROM ev_solver WHERE trial_id=? AND branch_id=? AND checksum=? AND expires>?')
      .get(w.plan.trial,binding.branch,w.checkpoint.history,this.#now());
    if (row && sha256(String(row.body))===w.checkpoint.history) return String(row.body);
  }

  #hasSolver() {
    return !!this.#db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ev_solver'").get();
  }

  clearSolver(trialId:string,now=Number.MAX_SAFE_INTEGER) {
    if (this.#hasSolver()) this.#db.prepare('DELETE FROM ev_solver WHERE trial_id=? AND expires<=?').run(trialId,now);
  }

  #clearSessions(trialId:string,now?:number) {
    this.clearSolver(trialId,now);
    if (this.#db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ev_team'").get())
      this.#db.prepare('UPDATE ev_team SET body=NULL WHERE trial_id=? AND expires<=?').run(trialId,now??Number.MAX_SAFE_INTEGER);
  }

  #tx<T>(fn: () => T, mode: 'write' | 'read' = 'write') {
    if (mode === 'write' && this.#readOnly) throw new Error('Read-only evidence store');
    this.#db.exec(mode === 'write' ? 'BEGIN IMMEDIATE' : 'BEGIN');
    try {
      const value = fn();
      this.#db.exec('COMMIT');
      // Never archive a revision or delivery that was rolled back.
      for (const change of this.#changes) this.#local?.write('memory',change);
      return value;
    } catch (error) {
      // A failed COMMIT may already have rolled back; the original error is the one to report.
      try {
        if (this.#db.isTransaction) this.#db.exec('ROLLBACK');
      } catch { /* keep the original error */ }
      throw error;
    } finally { this.#changes.length=0; }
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

  #event(ctx: Pick<Ctx, 'trialId' | 'now'>, name: string, details: object = {}, value?:object) {
    const row=this.#db.prepare('INSERT INTO ev_events(trial_id,at,name,details) VALUES(?,?,?,?)')
      .run(ctx.trialId, ctx.now, name, JSON.stringify(details));
    if (this.#local?.trialId===ctx.trialId)
      this.#changes.push({event:name,seq:Number(row.lastInsertRowid),details,value});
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
    // The team row survives expiry and revocation with a null body. Neither
    // event may broaden history access when this ledger is reopened.
    const team = this.#db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ev_team'").get() &&
      this.#db.prepare('SELECT expires FROM ev_team WHERE trial_id=?').get(trialId);
    let nextExpiry = team && Number(team.expires) > now ? Number(team.expires) : Infinity;
    const branches = new Map<string, Branch>();
    for (const r of this.#db.prepare('SELECT id,worker_id,parent,workspace FROM ev_branches WHERE trial_id=?').all(trialId)) {
      branches.set(String(r.id), {
        id: String(r.id), trialId, workerId: String(r.worker_id), parent: nullable(r.parent), workspace: String(r.workspace),
        ...(team && {team:true as const}),
      });
    }
    const traces = new Map<string, TraceStatus>();
    for (const r of this.#db.prepare(`SELECT id,version,branch_id,workspace,call_id,meta,retain_until,tainted,withdrawn
        FROM ev_traces WHERE trial_id=? ORDER BY rowid`).all(trialId)) {
      if (r.retain_until !== null && Number(r.retain_until) > now) nextExpiry = Math.min(nextExpiry, Number(r.retain_until));
      const meta = JSON.parse(String(r.meta));
      const blank = { stored: false, purged: false, truncated: false, hostRedacted: false };
      traces.set(traceKey(String(r.id), Number(r.version)), {
        id: String(r.id), version: Number(r.version), trialId, branchId: String(r.branch_id),
        workerId: branches.get(String(r.branch_id))!.workerId, workspace: String(r.workspace),
        tool: meta.toolName ?? '', callId: String(r.call_id), exit: meta.exit ?? '',
        ...(meta.material ? { material: meta.material } : {}),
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
    const organizerInputs = new Map<string, TraceRef[]>();
    if (this.#hasActions && entries.some(e => e.author === 'memory:organize')) {
      // Old reservations stored only an array of ranges. Without an explicit
      // link to a note we cannot infer which explanation used those ranges.
      for (const row of this.#db.prepare(`SELECT refs FROM ev_actions WHERE trial_id=? AND purpose='organize'
          AND state='applied' AND json_type(refs)='object'`).all(trialId)) {
        const { entryId, traces } = JSON.parse(String(row.refs)) as Organization;
        organizerInputs.set(entryId, traces);
      }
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
        const key = traceKey(String(r.trace_id), Number(r.version));
        useUntil.set(key, Number(r.use_until));
        if (Number(r.use_until) > now) nextExpiry = Math.min(nextExpiry, Number(r.use_until));
        const trace = traces.get(key);
        if (trace && now >= Number(r.use_until)) trace.usageExpired = true;
      }
    }
    return {
      trialId, jobId: String(trial.job_id), now, nextExpiry, ledgerRev: Number(trial.ledger_rev), bumped: false,
      branches, traces, entries, origins, isolating, useUntil, organizerInputs,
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
        if (g.expires_at !== null) ctx.nextExpiry = Math.min(ctx.nextExpiry, Number(g.expires_at));
      }
    }
    const branch = ctx.branches.get(reader.branchId ?? '');
    const identity = purpose === 'audit' ? (audit ? 'auditor' : null)
      : branch && branch.workerId === reader.workerId ? 'worker' : null;
    return {
      trialId: ctx.trialId, branches: ctx.branches, traces: ctx.traces, access: { identity, raw }, isolating: ctx.isolating,
      entries: ctx.entries, origins: ctx.origins, organizerInputs: ctx.organizerInputs,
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
        isolating: ctx.isolating, entries: ctx.entries, origins: ctx.origins, organizerInputs: ctx.organizerInputs,
      },
    };
  }

  #text(trace: TraceStatus, field: FieldName) {
    const row = this.#db.prepare('SELECT text FROM ev_fields WHERE trace_id=? AND version=? AND field=?')
      .get(trace.id, trace.version, field);
    return row?.text === null || row?.text === undefined ? null : String(row.text);
  }

  #windows(ctx: Ctx, v: Viewer, trace: TraceStatus, field: FieldName) {
    if (!admit(v.reader, v.purpose, { type: 'trace', trace }, v.gate).ok ||
        restricted(trace, field) || !trace.fields[field].stored) return [];
    const text = this.#text(trace, field);
    if (text === null) return [];
    const branch = v.purpose === 'audit' ? undefined : ctx.branches.get(v.reader.branchId ?? '');
    return windows(trace, field, text, branch, () => ctx.entries.filter(e =>
      e.scope === 'shared_ground_truth' && admit(v.reader, v.purpose, { type: 'entry', entry: e }, v.gate).ok));
  }

  #validRange(ctx: Ctx, viewer: Viewer, ref: TraceRef) {
    const trace = ctx.traces.get(traceKey(ref.traceId, ref.version));
    if (!trace || restricted(trace, ref.field) || !admit(viewer.reader, viewer.purpose, { type: 'trace', trace }, viewer.gate).ok) return false;
    const { start, end } = ref;
    if (start === undefined || end === undefined) return true;
    return this.#windows(ctx, viewer, trace, ref.field).some(w => segment(w, start, end) !== null);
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
    const ranges = this.#windows(ctx, v, trace, c.field);
    if (!ranges.length) return { ok: false, reason: 'review_restricted' };
    for (const w of ranges) {
      const slice = segment(w, c.start, c.end);
      if (slice === null) continue;
      if (slice !== c.quote) return { ok: false, reason: 'quote_mismatch' };
      return { ok: true, trace, text: w.text, offset: w.start, slice };
    }
    return { ok: false, reason: 'range_invalid' };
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

  #sources(ctx: Ctx, entry: Entry): TraceRef[] {
    const origin = this.#origin(ctx, entry);
    const inputs = ctx.organizerInputs.get(entry.id);
    return origin ? [...entry.citations, origin] : inputs ? [...entry.citations, ...inputs] : entry.citations;
  }

  #dependsOnTrace(ctx: Ctx, entry: Entry, traceId: string, versions?: ReadonlySet<number>): boolean {
    return this.#sources(ctx, entry).some(c => c.traceId === traceId && (!versions || versions.has(c.version)));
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
    if (entry.author === 'memory:organize' && !ctx.organizerInputs.has(entry.id)) return false;
    return this.#sources(ctx, entry).every(c => {
      const trace = ctx.traces.get(traceKey(c.traceId, c.version));
      return trace && !trace.tainted && !trace.withdrawn && !trace.expired && !trace.usageExpired;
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
    this.#invalidateIntents(ctx);
    return entry;
  }

  #append(ctx: Ctx, entry: Entry) {
    this.#db.prepare('INSERT INTO ev_entries VALUES(?,?,?,?,?)')
      .run(entry.id, entry.rev, ctx.trialId, entry.ledgerRev, JSON.stringify(entry));
    this.#event(ctx, 'entry_revised', {
      id: entry.id, rev: entry.rev, status: entry.status, kind: entry.kind, scope: entry.scope,
      reason: entry.relations.reason,
    },entry);
  }

  // Everyone who was handed any earlier revision gets a revocation notice.
  #notify(ctx: Ctx, entry: Pick<Entry, 'id' | 'rev' | 'topic' | 'status' | 'relations'>, exact = false) {
    const readers = this.#db.prepare(`SELECT DISTINCT c.reader_id,c.worker_id,s.branch_id FROM ev_consumption c
      JOIN ev_briefs b ON b.id=c.brief_id LEFT JOIN ev_brief_scope s ON s.brief_id=b.id
      WHERE c.trial_id=? AND c.entry_id=? AND c.rev${exact ? '=' : '<'}? AND (b.visibility IN ${SUBMITTED_UNCONFIRMED} OR b.id LIKE 'query:%')`)
      .all(ctx.trialId, entry.id, entry.rev);
    for (const { branch_id, reader_id, receipt } of this.#indirectContacts(ctx)) {
      if ([...receipt.entries, ...receipt.intents ?? []].some(e => e.id === entry.id && (exact ? e.rev === entry.rev : e.rev < entry.rev)) &&
          !readers.some(r => r.reader_id === reader_id && r.branch_id === branch_id)) {
        readers.push({ reader_id, branch_id, worker_id: ctx.branches.get(branch_id)!.workerId });
      }
    }
    for (const r of readers) {
      if (r.branch_id === null && readers.some(other => other.reader_id === r.reader_id && other.branch_id !== null)) continue;
      const notice = this.#db.prepare(`INSERT INTO ev_notices(trial_id,reader_id,worker_id,entry_id,rev,topic,reason,ledger_rev,delivered_in)
        VALUES(?,?,?,?,?,?,?,?,NULL)`).run(ctx.trialId, String(r.reader_id), nullable(r.worker_id), entry.id, entry.rev,
        entry.topic, entry.relations.reason ?? entry.status, ctx.ledgerRev);
      this.#db.prepare('INSERT INTO ev_notice_scope VALUES(?,?)').run(notice.lastInsertRowid, nullable(r.branch_id));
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

  #intentHistory(ctx: Ctx, branch?: string): IntentRecord[] {
    if (!this.#hasIntents) return [];
    return this.#db.prepare('SELECT data,invalid FROM ev_intents WHERE trial_id=? AND (? IS NULL OR branch_id=?) ORDER BY rowid')
      .all(ctx.trialId, branch ?? null, branch ?? null).map(row => ({
        ...JSON.parse(String(row.data)) as Intent, invalid: nullable(row.invalid),
      }));
  }

  #intentInvalid(ctx: Ctx, intent: IntentRecord) {
    if (intent.invalid) return intent.invalid;
    if (ctx.branches.get(intent.branchId)?.workspace !== intent.workspace) return 'workspace_changed';
    for (const ref of intentFacts(intent)) {
      const e = ctx.entries.find(e => e.id === ref.id);
      if (!e || e.rev !== ref.rev || !isFact(e)) return 'basis_revised';
      if (!this.#clean(ctx, e)) return 'basis_restricted';
    }
    return null;
  }

  #invalidateIntents(ctx: Ctx) {
    for (const intent of this.#intentHistory(ctx)) {
      if (intent.invalid) continue;
      const reason = this.#intentInvalid(ctx, intent);
      if (!reason) continue;
      this.#db.prepare('UPDATE ev_intents SET invalid=? WHERE id=? AND rev=? AND invalid IS NULL').run(reason, intent.id, intent.rev);
      this.#bump(ctx);
      this.#notify(ctx, {
        id: intent.id, rev: intent.rev, topic: '意图', status: 'inferred',
        relations: { ...noRelations(), reason: '依据失效' },
      }, true);
      this.#event(ctx, 'intent_invalidated', { id: intent.id, rev: intent.rev, reason });
    }
  }

  #intents(ctx: Ctx, reader: Reader, purpose: Purpose, includePrevious = false): Intent[] {
    if (!['main', 'compaction', 'query'].includes(purpose) || !reader.branchId) return [];
    const gate = this.#gate(ctx, reader, 'query');
    if (gate.access.identity !== 'worker' || ctx.isolating.has(reader.branchId)) return [];
    const history = this.#intentHistory(ctx, reader.branchId);
    const current = new Map(history.map(i => [i.id, i.rev]));
    return history.flatMap(record => {
      if (!includePrevious && current.get(record.id) !== record.rev || this.#intentInvalid(ctx, record)) return [];
      if (!intentFacts(record).every(r => ctx.entries.some(e => e.id === r.id && e.rev === r.rev &&
        admit(reader, 'query', { type: 'entry', entry: e }, gate).ok))) return [];
      const { invalid: _, ...i } = record;
      if (i.relation && !history.some(parent => parent.id === i.relation!.id && parent.rev === i.relation!.rev &&
          !this.#intentInvalid(ctx, parent))) delete i.relation;
      return [i];
    });
  }

  intents(reader: Reader, purpose: Purpose = 'query', includePrevious = false) {
    return this.#read(reader.trialId, ctx => this.#intents(ctx, reader, purpose, includePrevious));
  }

  // Only a tool action in progress can append an intent. It shares the
  // transaction with its checked fact revisions, edit conflict and audit.
  writeIntent(reader: Reader, action: string, input: Record<string, unknown>) {
    return this.#write(reader.trialId, ctx => {
      const gate = this.#gate(ctx, reader, 'query');
      const branch = ctx.branches.get(reader.branchId ?? '');
      if (!branch || gate.access.identity !== 'worker' || ctx.isolating.has(branch.id)) throw new Error('Intent writer unavailable');
      const claim = this.#db.prepare(`SELECT digest FROM ev_actions WHERE trial_id=? AND branch_id=? AND reader_id=?
        AND purpose='tool' AND action=? AND state='started'`).get(ctx.trialId, branch.id, reader.id, action);
      if (claim?.digest !== sha256(JSON.stringify(['propose_note', input]))) throw new Error('Unbound intent');
      this.#invalidateIntents(ctx);
      const visible = ctx.entries.filter(e => isFact(e) && (e.conditions.branchId === branch.id || e.scope === 'shared_ground_truth') &&
        admit(reader, 'query', { type: 'entry', entry: e }, gate).ok);
      const intent = proposeIntent(input, {
        reader, workspace: branch.workspace, action, ledgerRev: this.#bump(ctx), visible,
        history: this.#intentHistory(ctx, branch.id),
        resultAction: ref => visible.some(e => e.id === ref.id && e.rev === ref.rev &&
          e.conditions.branchId === branch.id && e.citations.some(c => {
            const t = ctx.traces.get(traceKey(c.traceId, c.version));
            return t?.branchId === branch.id && !!t.material && c.field === 'result' &&
              this.#locate(ctx, c, { reader, purpose: 'query', gate }).ok;
          })),
      });
      this.#db.prepare('INSERT INTO ev_intents VALUES(?,?,?,?,?,?,NULL)')
        .run(intent.id, intent.rev, ctx.trialId, branch.id, action, JSON.stringify(intent));
      this.#event(ctx, 'intent_revised', { id: intent.id, rev: intent.rev, action, state: intent.state },intent);
      return intent;
    });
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
        if (existing.workerId !== workerId || existing.parent !== parent || existing.workspace !== workspace) throw new Error('Branch identity changed');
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
        if (entry.status === 'superseded' || !entry.citations.length ||
            entry.citations.every(c => ctx.traces.get(traceKey(c.traceId, c.version))?.material?.inline)) continue;
        this.#revise(ctx, entry, { status: 'superseded', relations: { ...entry.relations, reason: 'workspace_changed' } });
      }
      this.#invalidateIntents(ctx);
    });
  }

  // ---- traces -------------------------------------------------------------------------------

  // Inline material is a versioned source in the same archive. It has no
  // tool invocation, tool status, execution record or trace_recorded event.
  putInline(reader: Reader, material: Material, field: ArchivedField, options: { retainUntil?: number; useUntil?: number }) {
    const origin = material.inline;
    if (!origin) throw new Error('Expected an inline origin');
    return this.#write(reader.trialId, ctx => {
      const branch = ctx.branches.get(reader.branchId ?? '');
      if (!branch || branch.workerId !== reader.workerId) throw new Error('Invalid reader');
      const storageKey = 'inline:' + sha256(JSON.stringify([branch.id, origin.requestId, material.name, material.version]));
      const digest = sha256(JSON.stringify([material, field]));
      const retainUntil = options.retainUntil;
      if (field.state === 'stored' && (!retainUntil || retainUntil <= ctx.now || origin.delivery !== 'submitted')) {
        throw new Error('Missing inline retention or submission');
      }
      const old = this.#db.prepare('SELECT id,digest,retain_until FROM ev_traces WHERE trial_id=? AND call_id=?')
        .get(ctx.trialId, storageKey);
      if (old) {
        const traceId = String(old.id);
        if (old.digest === digest) return { traceId, version: 1 };
        const key = traceKey(traceId, 1);
        const stored = ctx.traces.get(key)!;
        const expected = { ...material, inline: { ...origin, delivery: 'unknown' } };
        if (stored.tainted || stored.withdrawn || stored.expired || stored.usageExpired ||
            origin.delivery === 'unknown' || JSON.stringify(stored.material) !== JSON.stringify(expected) ||
            old.retain_until !== (retainUntil ?? null) || ctx.useUntil.get(key) !== options.useUntil) {
          throw new Error('Inline delivery changed');
        }
        this.#db.prepare('UPDATE ev_traces SET digest=?,meta=? WHERE id=? AND version=1')
          .run(digest, JSON.stringify({ material }), traceId);
        this.#db.prepare("DELETE FROM ev_fields WHERE trace_id=? AND version=1 AND field='result'").run(traceId);
        this.#putField(traceId, 1, 'result', field);
        this.#bump(ctx);
        this.#event(ctx, 'inline_reconciled', { traceId, delivery: origin.delivery });
        return { traceId, version: 1 };
      }
      const traceId = randomUUID();
      this.#db.prepare('INSERT INTO ev_traces VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').run(
        traceId, 1, ctx.trialId, branch.id, storageKey, branch.workspace, digest, JSON.stringify({ material }),
        ctx.now, retainUntil ?? null, null, null);
      if (options.useUntil !== undefined) {
        this.#db.prepare('INSERT INTO ev_trace_usage VALUES(?,?,?,?)').run(traceId, 1, ctx.trialId, options.useUntil);
      }
      this.#putField(traceId, 1, 'result', field);
      this.#putField(traceId, 1, 'arguments', { state: 'missing', reason: 'not_permitted_by_retention' });
      this.#bump(ctx);
      this.#event(ctx, 'inline_recorded', { traceId, ...material });
      return { traceId, version: 1 };
    });
  }

  #putField(traceId: string, version: number, name: FieldName, f: ArchivedField, withdrawnAt?: number) {
    this.#db.prepare('INSERT INTO ev_fields VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').run(
      traceId, version, name, f.state, f.state === 'stored' && withdrawnAt === undefined ? f.text : null,
      f.state === 'stored' ? f.sha256 : null, f.state === 'stored' ? f.bytes : null,
      f.state === 'stored' ? +f.truncated : 0, f.state === 'stored' ? +f.hostRedacted : 0,
      f.state === 'stored' ? f.modeRedactions : 0, f.state === 'missing' ? f.reason : null,
      f.state === 'stored' ? withdrawnAt ?? null : null);
  }

  // Ownership comes from the caller's binding; the payload's own run and session must match it.
  putSnapshot(binding: { trialId: string; branchId: string }, input: unknown, options: { retainUntil?: number; useUntil?: number; material?: Material } = {}) {
    const snapshot = parseSnapshot(input);
    if (snapshot.callId.startsWith('inline:') || options.material?.inline) throw new Error('Invalid tool source');
    const digest = options.material ? sha256(JSON.stringify([snapshot, options.material])) : snapshotDigest(snapshot);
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
        traceId, version, ctx.trialId, branch.id, snapshot.callId, branch.workspace, digest, JSON.stringify({ ...meta, material: options.material }),
        ctx.now, retainUntil, nullable(first?.tainted), nullable(first?.withdrawn));
      if (useUntil !== null) {
        this.#db.prepare('INSERT INTO ev_trace_usage VALUES(?,?,?,?)').run(traceId, version, ctx.trialId, useUntil);
      }
      for (const name of FIELD_NAMES) {
        this.#putField(traceId, version, name, fields[name], first?.withdrawn == null ? undefined : ctx.now);
      }
      this.#bump(ctx);
      this.#event(ctx, 'trace_recorded', { traceId, version, callId: snapshot.callId, tool: snapshot.toolName });
      return { traceId, version, fresh: true };
    });
  }

  // The snapshot digest stays immutable. Publish the separately verified
  // receipt only after the runtime journal has committed the effect.
  #publication(ctx: Ctx, trace: TraceStatus) {
    const row = this.#db.prepare(`SELECT details FROM ev_events WHERE trial_id=? AND name='work_settled'
      AND json_extract(details,'$.traceId')=? AND json_extract(details,'$.version')=? LIMIT 1`)
      .get(ctx.trialId, trace.id, trace.version);
    return row ? JSON.parse(String(row.details)) as WorkSettlement & { action: string; snapshot?: string } : undefined;
  }

  workReadable(reader: Reader, book: Ledger, binding: Binding, expired?:()=>void,revision?:number) {
    const branch=reader.branchId;
    if (!branch || !reader.workerId) return false;
    const gate=book.active(binding);
    if(!gate.ok){
      if(gate.reason==='deadline' && expired && book.workProof(binding,branch,reader.workerId))expired();
      return false;
    }
    const proof=book.workProof(binding,branch,reader.workerId);
    if (!proof) return false;
    const committed = book.effects(binding.job).filter(e => e.state === 'done' && e.work?.commit &&
      e.work.branch === branch);
    if (!committed.length) return true;
    return this.#read(reader.trialId, ctx => {
      const gate = this.#gate(ctx, reader, 'query');
      if(ctx.jobId!==binding.job || ctx.isolating.has(branch) || gate.access.identity!=='worker')return false;
      if(expired && [...ctx.traces.values()].some(t=>t.expired) &&
         this.stopAtDeadline(ctx.trialId,ctx.now,{book,binding,expired,solveAt:book.state(binding.job).plan.solveAt},revision))return false;
      return committed.every(e => {
        const ref = e.work!.settlement;
        const t = ref && ctx.traces.get(traceKey(ref.traceId, ref.version));
        return e.work!.workspace===proof && t && t.branchId === branch && t.callId === e.id && !restricted(t, 'result') &&
          admit(reader, 'query', { type: 'trace', trace: t }, gate).ok;
      });
    });
  }

  reconcileWork(reader: Reader, book: Ledger, binding: Binding, only?: string) {
    const w = book.state(binding.job);
    const branch=reader.branchId;
    const proof=branch && reader.workerId && book.workProof(binding,branch,reader.workerId);
    if (!proof || !branch || w.plan.trial !== reader.trialId ||
        !book.active(binding).ok || !book.verifyWork(binding)) throw new Error('Inactive work reconciliation');
    const effects = book.effects(binding.job).filter(e => e.state === 'done' && e.work?.settlement &&
      e.work.branch === branch && e.work.workspace === proof && (!only || e.id === only));
    if (only && effects.length !== 1) throw new Error('Unknown work receipt');
    if (!effects.length) return;
    this.#write(reader.trialId, ctx => {
      const gate = this.#gate(ctx, reader, 'query');
      for (const effect of effects) {
        const { commit, settlement } = effect.work!;
        const receipt = settlement!;
        const status = ctx.traces.get(traceKey(receipt.traceId, receipt.version));
        if (!status || restricted(status, 'result') || status.branchId !== branch || status.callId !== effect.id ||
            status.tool !== effect.kind || ctx.jobId !== binding.job || gate.access.identity !== 'worker' ||
            !admit(reader, 'query', { type: 'trace', trace: status }, gate).ok ||
            (receipt.publication === 'committed') !== !!commit) throw new Error('Work receipt not admissible');
        const previous = this.#publication(ctx, status);
        const value = { ...receipt, action: effect.id, ...(commit && { snapshot: commit.hash }) };
        if (previous) {
          if (JSON.stringify(previous) !== JSON.stringify(value)) throw new Error('Work receipt mismatch');
          continue;
        }
        this.#event(ctx, 'work_settled', value);
        this.#bump(ctx);
      }
    });
  }

  // Rebuild from admitted, settled attempts. No second copy of paths, code or output.
  #workIndex(ctx: Ctx, reader: Reader) {
    const gate = this.#gate(ctx, reader, 'query');
    if (!reader.branchId || gate.access.identity !== 'worker' || ctx.isolating.has(reader.branchId)) return [];
    const goals = this.#intents(ctx, reader, 'query', true);
    let liveBoard: boolean | undefined;
    return this.#db.prepare(`SELECT details FROM ev_events WHERE trial_id=? AND name='work_settled'
      ORDER BY seq DESC`).all(ctx.trialId).flatMap(row => {
      const r = JSON.parse(String(row.details)) as WorkSettlement & { action: string; snapshot?: string };
      const t = ctx.traces.get(traceKey(r.traceId, r.version));
      if (!r.index || !t || t.branchId !== reader.branchId || t.callId !== r.action || t.tainted ||
          t.usageExpired || restricted(t, 'result') || t.workspace !== ctx.branches.get(reader.branchId)?.workspace ||
          !admit(reader, 'query', { type: 'trace', trace: t }, gate).ok) return [];
      const { goal } = r.index;
      // A board link identifies the settled attempt, never a fact-backed intent.
      // Later assignment changes do not rewrite that historical reference.
      if (r.index.boardGoal) {
        if (!goal || !(liveBoard ??= this.hasTeamCheckpoint(ctx.trialId))) return [];
      } else if (goal && !goals.some(g => g.id === goal.id && g.rev === goal.rev)) return [];
      return [{ ...r, tool: t.tool, inputs: t.material?.versions, historical: true }];
    });
  }

  workFor(reader: Reader, id: string) {
    return this.#read(reader.trialId, ctx => this.#workIndex(ctx, reader).filter(r =>
      r.action === id || r.traceId === id || r.index?.goal?.id === id || r.index?.scriptVersion === id ||
      r.index?.changes.some(c => c.version === id)));
  }

  #toolTrace(ctx: Ctx, status: TraceStatus): ToolTrace {
    const row = this.#db.prepare('SELECT digest,meta,captured_at,retain_until,tainted,withdrawn FROM ev_traces WHERE id=? AND version=?')
      .get(status.id, status.version) as Row;
    const meta = JSON.parse(String(row.meta));
    const receipt = restricted(status, 'result') || status.tainted || status.usageExpired ? undefined : this.#publication(ctx, status);
    // Goal references need a separate same-branch admission, even on a raw grant.
    const { index: _index, ...publication } = receipt ?? {};
    const work = receipt && publication as Omit<typeof receipt, 'index'>;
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
      exit: meta.exit, effect: work?.publication === 'committed' ? 'applied' : meta.effect,
      ...(work && { work }), errorCode: meta.errorCode, durationMs: meta.durationMs,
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
      if (!status || status.material?.inline ||
          !admit(reader, purpose, { type: 'trace', trace: status }, this.#gate(ctx, reader, purpose)).ok) return null;
      return this.#toolTrace(ctx, status);
    });
  }

  source(reader: Reader, purpose: 'query' | 'audit', traceId: string, version: number) {
    return this.#read(reader.trialId, ctx => {
      const status = ctx.traces.get(traceKey(traceId, version));
      if (!status || !admit(reader, purpose, { type: 'trace', trace: status }, this.#gate(ctx, reader, purpose)).ok) return null;
      const { branchId, capturedAt, digest, fields, retainUntil, risk } = this.#toolTrace(ctx, status);
      const material = status.material;
      return {
        traceId, version, branchId, capturedAt, digest, retainUntil, risk,
        useUntil: ctx.useUntil.get(traceKey(traceId, version)) ?? null,
        ...(material?.inline ? { source: 'inline' as const, fields: { result: fields.result } } :
          { source: 'tool' as const, fields, action: status.callId }),
        ...(material && { material }),
      };
    });
  }

  // read_trace: same gate as every other path, then retention checks against the archived version.
  readTrace(reader: Reader, purpose: 'query' | 'audit',
    ref: { traceId: string; version: number; field: FieldName; start?: number; end?: number }): TraceRead {
    return this.#read(reader.trialId, ctx => {
      const status = ctx.traces.get(traceKey(ref.traceId, ref.version));
      if (!status) return { status: 'denied', reason: 'unknown_trace' };
      const gate = this.#gate(ctx, reader, purpose);
      const decision = admit(reader, purpose, { type: 'trace', trace: status }, gate);
      if (!decision.ok) return { status: 'denied', reason: decision.reason };
      const meta = this.#toolTrace(ctx, status).fields[ref.field];
      if (meta.state === 'missing') return { status: 'missing', reason: meta.reason ?? 'missing' };
      if (restricted(status, ref.field)) {
        return { status: 'restricted', reason: status.withdrawn ? 'access_withdrawn' : status.expired ? 'retention_expired' : 'purged' };
      }
      const ranges = this.#windows(ctx, { reader, purpose, gate }, status, ref.field);
      if (!ranges.length) return { status: 'denied', reason: 'range_invalid' };
      const base = { sha256: meta.sha256!, truncated: meta.truncated, hostRedacted: meta.hostRedacted, modeRedactions: meta.modeRedactions };
      if (ref.start === undefined && ref.end === undefined) return { status: 'ok', text: ranges[0]!.text, before: null, after: null, ...base };
      if (ref.start === undefined || ref.end === undefined) return { status: 'denied', reason: 'range_invalid' };
      for (const w of ranges) {
        const slice = segment(w, ref.start, ref.end);
        if (slice !== null) return { status: 'ok', text: slice,
          ...contextAround(w.text, ref.start - w.start, ref.end - w.start, CONTEXT_BYTES), ...base };
      }
      return { status: 'denied', reason: 'range_invalid' };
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
      return { ok: true as const, ...contextAround(located.text, citation.start - located.offset, citation.end - located.offset, CONTEXT_BYTES) };
    });
  }

  // Normalized lookup only proposes ranges; the returned quote is the exact archived slice.
  suggest(reader: Reader, purpose: 'query' | 'audit', ref: { traceId: string; version: number; field: FieldName }, quote: string) {
    return this.#read(reader.trialId, ctx => {
      const status = ctx.traces.get(traceKey(ref.traceId, ref.version));
      if (!status) return [];
      return this.#windows(ctx, { reader, purpose, gate: this.#gate(ctx, reader, purpose) }, status, ref.field).flatMap(w =>
        findRanges(w.text, quote).map(r => ({ ...ref, start: w.start + r.start, end: w.start + r.end, quote: r.exact })));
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
      const assertion = trace.material?.inline
        ? `材料 ${trace.material.name}@${trace.material.version} 含原文「${citation.quote}」`
        : citation.field === 'arguments'
        ? `调用 ${trace.tool}（${trace.callId}）的请求参数含原文「${citation.quote}」`
        : `调用 ${trace.tool}（${trace.callId}）以 ${trace.exit} 结束，返回含原文「${citation.quote}」`;
      return this.#create(ctx, {
        zone: 'ledger', scope: `branch:${trace.branchId}`, status: 'observed', kind: 'fact',
        topic: trace.material?.inline ? trace.material.name : `${trace.tool}/${citation.field}`, assertion, citations: [citation],
        conditions: { branchId: trace.branchId, workspace: trace.workspace, appliesTo: null, reopenWhen: null },
        author: 'program', reviewer: null,
        verification: { method: 'program_quote', basis: 'exact quote of the archived field', requestId: null },
        relations: noRelations(),
      });
    });
  }

  // A reviewer may keep just part of the cited text. Compare to revision 1
  // only for a direct proposal -> verification transition. A later contest,
  // change of scope or restoration cannot make an earlier basis reusable.
  #sameProposalBasis(entry: Entry, citations: TraceCitation[]) {
    const wanted = JSON.stringify(citations);
    if (JSON.stringify(entry.citations) === wanted) return true;
    if (entry.rev !== 2 || entry.status !== 'verified' || !entry.verification?.requestId) return false;
    const row = this.#db.prepare('SELECT data FROM ev_entries WHERE id=? AND rev=1').get(entry.id);
    if (!row) return false;
    const initial = JSON.parse(String(row.data)) as Entry;
    return initial.status === 'inferred' && initial.scope === entry.scope && JSON.stringify(initial.citations) === wanted;
  }

  // New propose_note writes are always inferred, current branch or worker scope.
  propose(reader: Reader, input: unknown, organizerAction?: string): Entry {
    const proposal = parseProposal(input);
    return this.#write(reader.trialId, ctx => {
      const gate = this.#gate(ctx, reader, 'query');
      const branch = ctx.branches.get(reader.branchId ?? '');
      if (gate.access.identity !== 'worker' || !branch) throw new Error('Only a registered worker can propose');
      let inputs: TraceRef[] | undefined;
      if (organizerAction !== undefined) {
        const row = this.#db.prepare(`SELECT refs FROM ev_actions WHERE trial_id=? AND branch_id=? AND reader_id=?
          AND purpose='organize' AND action=? AND state='started' AND json_type(refs)='array'`)
          .get(ctx.trialId, branch.id, reader.id, organizerAction);
        if (proposal.kind !== 'note' || proposal.scope !== 'branch' || !row) throw new Error('Invalid organizer proposal');
        inputs = JSON.parse(String(row.refs)) as TraceRef[];
        const viewer = this.#owner(ctx, branch.id);
        if (!inputs.length || !inputs.every(c => this.#validRange(ctx, viewer, c))) throw new Error('Stale organizer input');
      }
      for (const citation of proposal.citations) {
        const located = this.#locate(ctx, citation, { reader, purpose: 'query', gate });
        if (!located.ok) throw new CitationRejected('propose', located.reason, citation);
      }
      const scope: Entry['scope'] = proposal.scope === 'worker' ? `worker:${branch.workerId}` : `branch:${branch.id}`;
      if (organizerAction === undefined) {
        const existing = ctx.entries.find(e => e.conditions.branchId === branch.id && e.scope === scope &&
          e.author === `worker:${branch.workerId}` && e.kind === proposal.kind && e.topic === proposal.topic &&
          e.assertion === proposal.assertion && e.conditions.appliesTo === proposal.appliesTo &&
          e.conditions.reopenWhen === proposal.reopenWhen &&
          JSON.stringify(e.relations.submission) === JSON.stringify(proposal.submission) &&
          admit(reader, 'query', { type: 'entry', entry: e }, gate).ok && this.#sameProposalBasis(e, proposal.citations));
        if (existing) return this.#shown(ctx, reader, 'query', gate, existing);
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
      const entry = this.#create(ctx, {
        zone: 'proposal', scope,
        status: 'inferred', kind: proposal.kind, topic: proposal.topic, assertion: proposal.assertion!,
        citations: proposal.citations,
        conditions: { branchId: branch.id, workspace: branch.workspace, appliesTo: proposal.appliesTo, reopenWhen: proposal.reopenWhen },
        author: organizerAction === undefined ? `worker:${branch.workerId}` : 'memory:organize', reviewer: null, verification: null,
        relations: { ...noRelations(), submission: proposal.submission },
      });
      if (inputs && organizerAction !== undefined) {
        this.#db.prepare(`UPDATE ev_actions SET refs=? WHERE trial_id=? AND branch_id=? AND purpose='organize' AND action=?`)
          .run(JSON.stringify({ entryId: entry.id, traces: inputs }), ctx.trialId, branch.id, organizerAction);
      }
      return entry;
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
  share(trialId: string, entryId: string, by: string, proposal?:{reader:Reader;rev:number;originalSources?:readonly string[]}) {
    if (!nonEmpty(by)) throw new Error('Invalid share');
    return this.#write(trialId, ctx => {
      const entry = this.#current(ctx, entryId);
      if (proposal) {
        const {reader,rev,originalSources}=proposal;
        const gate=this.#gate(ctx,reader,'query');
        if (entry.rev!==rev || reader.branchId!==entry.conditions.branchId ||
            !admit(reader,'query',{type:'entry',entry},gate).ok) {
          throw new Error('Stale or unauthorized fact');
        }
        if (originalSources) {
          // A review can narrow a mixed basis. A restore can replace the
          // citations but retain the original assertion. Inspect pointers,
          // never archived text, for every revision before widening access.
          const pointers=this.#db.prepare(`SELECT e.rev, json_extract(c.value,'$.traceId') AS id,
            json_extract(c.value,'$.version') AS version, json_extract(c.value,'$.field') AS field
            FROM ev_entries e LEFT JOIN json_each(e.data,'$.citations') c
            WHERE e.trial_id=? AND e.id=?`).all(trialId,entryId);
          if (new Set(pointers.map(p=>p.rev)).size!==rev || entry.author==='memory:organize' ||
              pointers.some(p=>{
                const t=ctx.traces.get(traceKey(String(p.id),Number(p.version)));
                const m=t?.material;
                return p.field!=='result' || !t || !m || !t.fields.result.stored || restricted(t,'result') ||
                  !admit(reader,'query',{type:'trace',trace:t},gate).ok || !originalSources.includes(m.version) ||
                  !m.versions.every(v=>originalSources.includes(v)) ||
                  (m.inline ? m.inline.delivery!=='submitted' || !!t.tool : t.tool!=='ctf_material' || t.exit!=='success');
              })) throw new Error('Cannot publish private work evidence');
        }
      }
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
      if (entry.author === 'memory:organize' && !this.#validOrganizer(ctx, entry)) throw new Error('Stale organizer input');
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
      this.#clearSessions(trialId);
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
      this.#clearSessions(trialId);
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
    if (this.#traceDir) withdrawLocalTrace(this.#traceDir,trialId);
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
      if (this.#dependsOnTrace(ctx, entry, traceId, versions)) legacyRevs.add(`${entry.id}#${entry.rev}`);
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

  #retentionPlan(ctx: Ctx) {
    const candidates = [...ctx.traces.values()].filter(t => t.expired && !t.withdrawn);

    const hasRaw = this.#db.prepare('SELECT 1 FROM ev_fields WHERE trace_id=? AND version=? AND text IS NOT NULL LIMIT 1');
    const hasProdIso = this.#traceIsolation && this.#db.prepare(
      'SELECT 1 FROM ev_trace_isolation WHERE trial_id=? AND branch_id=? AND trace_id=? AND version=? AND reason=? LIMIT 1',
    );
    const usageIsoPending = (t: TraceStatus) => {
      const deadline = ctx.useUntil.get(traceKey(t.id, t.version));
      if (deadline === undefined || ctx.now < deadline || t.material?.inline?.delivery === 'unsent') return false;
      if (!hasProdIso || !hasProdIso.get(ctx.trialId, t.branchId, t.id, t.version, 'usage_expired')) return true;
      const single = new Set([t.version]);
      return this.#isolationHits(
        ctx, 'usage_expired', rev => this.#dependsOnTrace(ctx, rev, t.id, single), undefined, t.id, single,
      ).size > 0;
    };

    const byTrace = new Map<string, { scrub: number[]; inv: number[]; usage: number[]; raw: number[] }>();
    const outstanding: BriefSource[] = [];
    for (const t of candidates) {
      const single = new Set([t.version]);
      const rawPending = !!hasRaw.get(t.id, t.version);
      const plan = this.#planScrub(ctx, t.id, single, 'expired');
      const scrubPending = plan.entryUpdates.length > 0 || plan.briefUpdates.length > 0;
      const invPending = ctx.entries.some(e =>
        e.status !== 'contested' && e.status !== 'superseded' && this.#dependsOnTrace(ctx, e, t.id, single));
      const usePending = usageIsoPending(t);
      if (!rawPending && !scrubPending && !invPending && !usePending) continue;
      outstanding.push({ traceId: t.id, version: t.version });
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
    return { byTrace, outstanding };
  }

  // Read-only diagnostics use the same plan as cleanup and contain no raw
  // evidence. They remain available after a failed cleanup or a restart.
  outstandingRetention(trialId: string) {
    return this.#read(trialId, ctx => this.#retentionPlan(ctx).outstanding);
  }

  // Purge expired versions: clear fields, scrub copies across revisions & briefs, contest dependents,
  // and isolate consumers & producers only when an explicit useUntil deadline has also elapsed.
  purgeExpired(trialId: string) {
    return this.#tx(() => {
      const ctx = this.#load(trialId, false);
      const trial = this.#db.prepare('SELECT last_at FROM ev_trials WHERE id=?').get(trialId) as Row;
      if (ctx.now < Number(trial.last_at)) throw new Error('Regressing clock');
      this.#invalidateIntents(ctx);
      if (ctx.bumped) this.#db.prepare('UPDATE ev_trials SET last_at=? WHERE id=?').run(ctx.now, trialId);
      this.#clearSessions(trialId,ctx.now);
      const { byTrace, outstanding } = this.#retentionPlan(ctx);
      if (outstanding.length) this.#clearSessions(trialId);
      const processed = outstanding.length;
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
    const pending = this.#indirectContacts(ctx).filter(item => !grantId || item.receipt.grantId === grantId);
    for (const { branch_id, receipt } of pending) {
      for (const { id, rev } of [...receipt.entries, ...receipt.intents ?? []]) {
        if (!rows.some(r => r.branch_id === branch_id && r.entry_id === id && r.rev === rev)) rows.push({ branch_id, entry_id: id, rev });
      }
    }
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
      if (data) {
        if (!affects(JSON.parse(String(data.data)) as Entry, branch)) continue;
      } else {
        const row = this.#db.prepare('SELECT data FROM ev_intents WHERE id=? AND rev=?').get(entryId, revNum);
        if (!row || !intentFacts(JSON.parse(String(row.data)) as Intent).some(r => {
          const dep = this.#db.prepare('SELECT data FROM ev_entries WHERE id=? AND rev=?').get(r.id, r.rev);
          return dep && affects(JSON.parse(String(dep.data)) as Entry, branch);
        })) continue;
      }
      hitOf(branch.id).entries.push({ id: entryId, rev: revNum });
    }
    if (traceId !== undefined || (grantId !== undefined && this.#traceConsumptionGrant)) {
      const traceRows = grantId === undefined
        ? this.#db.prepare(`SELECT DISTINCT branch_id,trace_id,version,field FROM ev_trace_consumption
            WHERE trial_id=? AND trace_id=? ORDER BY branch_id, version, field`).all(ctx.trialId, traceId!)
        : this.#db.prepare(`SELECT DISTINCT branch_id,trace_id,version,field FROM ev_trace_consumption
            WHERE trial_id=? AND grant_id=? ORDER BY branch_id, trace_id, version, field`).all(ctx.trialId, grantId);
      for (const { branch_id, receipt } of pending) {
        for (const t of receipt.traces) {
          if (t.metadataOnly || traceId && t.traceId !== traceId) continue;
          if (!traceRows.some(r => r.branch_id === branch_id && r.trace_id === t.traceId && r.version === t.version && r.field === t.field)) {
            traceRows.push({ branch_id, trace_id: t.traceId, version: t.version, field: t.field });
          }
        }
      }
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
      if (!ctx.branches.has(t.branchId) || t.material?.inline?.delivery === 'unsent') continue;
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

  canRebuild(reader: Reader, versions: readonly string[]) {
    return this.#read(reader.trialId, ctx => {
      const gate = this.#gate(ctx, reader, 'query');
      if (!reader.branchId || gate.access.identity !== 'worker' || !versions.length) return false;
      const submitted = [...ctx.traces.values()].filter(t => t.branchId === reader.branchId &&
        t.material?.inline?.delivery === 'submitted');
      return versions.every(version => {
        const matches = submitted.filter(t => t.material!.version === version);
        return matches.length > 0 && matches.every(t =>
          !restricted(t, 'result') && admit(reader, 'query', { type: 'trace', trace: t }, gate).ok);
      });
    });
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

  // Distinguish a corrected conclusion from the loss of its source grant.
  // Only metadata about an already readable shared revision can cross this
  // boundary. A contaminated, expired or newly private basis still fences
  // every transcript that may contain the original text.
  sharedCorrection(reader:Reader,purpose:'cleanroom'|'peer',id:string,rev:number) {
    return this.#read(reader.trialId,ctx=>{
      const current=ctx.entries.find(e=>e.id===id);
      if(!current || current.rev<=rev || current.scope!=='shared_ground_truth' ||
          current.status!=='contested' && current.status!=='superseded')return;
      const row=this.#db.prepare('SELECT data FROM ev_entries WHERE trial_id=? AND id=? AND rev=?')
        .get(ctx.trialId,id,rev);
      if (!row) return;
      const prior=JSON.parse(String(row.data)) as Entry;
      if(prior.scope!=='shared_ground_truth' || !isFact(prior) || !this.#clean(ctx,prior) ||
          !admit(reader,purpose,{type:'entry',entry:prior},this.#gate(ctx,reader,purpose)).ok ||
          this.#basis(ctx,prior)!==null)return;
      return {id,rev:current.rev,status:current.status,previous:rev};
    });
  }

  // The material index is rebuilt directly from the permitted archive. The
  // index itself holds neither independent text nor stale access decisions.
  history(reader: Reader, filter: HistoryFilter, options?: {
    wordHits?: boolean|'scoped'; onlyTraces?: readonly TraceRef[]; pinTrace?: boolean;
  }): History & { match?: 'partial_terms' } {
    return this.#read(reader.trialId, ctx => {
      const gate = this.#gate(ctx, reader, 'query');
      const fold = (s: string) => s.normalize('NFC').replace(/\s+/gu, ' ').trim().toLowerCase();
      const query = fold(filter.query ?? '');
      const key = (c: BriefSource) => traceKey(c.traceId, c.version);
      const pinned = options?.onlyTraces && new Set(options.onlyTraces.map(key));
      const selected = new Map([...ctx.traces].filter(([id, trace]) => (!pinned || pinned.has(id)) &&
        !trace.expired && !trace.withdrawn && admit(reader, 'query', { type: 'trace', trace }, gate).ok));
      // A trace ID pins the source, including for literal matches. A note ID
      // may still refer to several traces. Inspect only admitted traces here.
      const scopedId = options?.pinTrace || options?.wordHits === 'scoped' ? filter.id : undefined;
      const direct = scopedId && [...selected.values()].some(t => t.id === scopedId);
      for (const [id,t] of selected) {
        if ((direct && t.id !== scopedId) || !matchesMaterial(t, filter)) selected.delete(id);
      }
      const scoped = pinned ? [] : ctx.entries.filter(entry => admit(reader, 'query', { type: 'entry', entry }, gate).ok)
        .map(e => this.#shown(ctx, reader, 'query', gate, e))
        .filter(e => (!filter.topic || e.topic === filter.topic || e.topic.startsWith(filter.topic + '/')) &&
          (!filter.id || e.id === filter.id || e.citations.some(c => c.traceId === filter.id)) &&
          (!direct || e.citations.every(c => c.traceId === scopedId)) &&
          (!(filter.name || filter.version) || e.citations.some(c => selected.has(key(c)))));
      // Entries select sources before text matching. An authorized result
      // may contain the literal outside its short observation or citation.
      const entries = !query ? scoped : scoped.filter(e =>
        fold([e.topic, e.assertion, ...e.citations.map(c => c.quote)].join(' ')).includes(query));
      const linked = new Set(entries.flatMap(e => e.citations.map(key)));
      const sources = query && (filter.topic || filter.id) ? new Set(scoped.flatMap(e => e.citations.map(key))) : linked;
      const result: History = { entries, attempts: [], slices: [] };
      // Only authorized presentation slices participate. Keep provisional
      // matches alongside the ordinary phrase scan, never a scan per word.
      const terms = options?.wordHits && query && !entries.length && Object.keys(filter).every(k =>
        k === 'query' || k === 'limit' || scopedId && k === 'id') ? [...new Set(query.split(' '))] : [];
      const ranked: { slice: TraceCitation; score: number }[] = [];
      const partialAttempts: History['attempts'] = [];
      for (const [k, t] of selected) {
        if ((filter.topic || filter.id && filter.id !== t.id) && !sources.has(k)) continue;
        const start = result.slices.length;
        const previous = ranked.length;
        for (const field of ['result', 'arguments'] as const) {
          const ref = { traceId: t.id, version: t.version, field };
          for (const w of this.#windows(ctx, { reader, purpose: 'query', gate }, t, field)) {
            const prior = result.slices.length;
            for (const slice of excerpt(ref, w)) {
              const text = query ? fold(slice.quote) : '';
              if (!query || text.includes(query)) result.slices.push(slice);
              else if (terms.length > 1 && !result.slices.length) {
                let score = 0;
                for (const term of terms) if (text.includes(term)) score++;
                if (score) ranked.push({ slice, score });
              }
            }
            // A keyword can straddle two presentation slices. Locate it in
            // this authorized window only, preserving the original bytes.
            if (query && result.slices.length === prior && fold(w.text).includes(query)) {
              const hit = findRanges(w.text, query, 1, true)[0];
              if (hit && hit.exact.length <= 2000) result.slices.push({
                ...ref, start: w.start + hit.start, end: w.start + hit.end, quote: hit.exact,
              });
            }
          }
        }
        const partial = !result.slices.length && ranked.length > previous;
        if (query && start === result.slices.length && !linked.has(k) && !partial) continue;
        (partial ? partialAttempts : result.attempts).push({
          traceId: t.id, version: t.version, name: t.material?.name ?? t.tool, materialVersion: t.material?.version ?? String(t.version),
          source: t.material?.inline ? 'inline' : 'tool',
          ...(!t.material?.inline && { action: t.callId, exit: t.exit }),
          truncated: t.fields.result.truncated, captured: t.fields.result.stored && !restricted(t, 'result'),
        });
      }
      if (ranked.length && !result.slices.length && !result.attempts.length && !entries.length) {
        return { entries, slices: ranked.sort((a,b) => b.score - a.score).map(r => r.slice),
          attempts: partialAttempts, match: 'partial_terms' };
      }
      return result;
    });
  }

  // A visible assertion still inherits its source permissions if the reader
  // can see only a citation pointer. Never widen that pointer to a raw grant.
  #sourceVersions(ctx: Ctx, entries: Entry[]) {
    const versions = new Set<string>();
    for (const entry of entries) {
      if (entry.author === 'memory:organize' && !ctx.organizerInputs.has(entry.id)) throw new Error('Stale organizer input');
      for (const c of this.#sources(ctx, entry)) {
        const t = ctx.traces.get(traceKey(c.traceId, c.version));
        if (!t || t.tainted || t.withdrawn || t.expired || t.usageExpired) throw new Error('Stale evidence basis');
        for (const version of t.material?.versions ?? []) versions.add(version);
      }
    }
    return versions;
  }

  versions(reader: Reader, refs?: readonly BriefSource[], entries: readonly Revision[] = []): string[] {
    return this.#read(reader.trialId, ctx => {
      const gate = this.#gate(ctx, reader, 'query');
      const selected = refs ? new Set(refs.map(c => traceKey(c.traceId, c.version))) : undefined;
      const versions = this.#sourceVersions(ctx, entries.map(ref => {
        const entry = this.#current(ctx, ref.id);
        if (entry.rev !== ref.rev || !admit(reader, 'query', { type: 'entry', entry }, gate).ok) {
          throw new Error('Stale evidence revision');
        }
        return entry;
      }));
      for (const [key, trace] of ctx.traces) {
        if (selected && !selected.has(key) || !trace.material || trace.withdrawn || trace.expired ||
            !admit(reader, 'query', { type: 'trace', trace }, gate).ok) continue;
        for (const version of trace.material.versions) versions.add(version);
      }
      return [...versions].sort();
    });
  }

  // Direct inline citations are resolved only in the actual receiving
  // branch, without relying on any previous material search or tool call.
  inlineCitation(reader: Reader, name: string, version: string, range: unknown): TraceCitation {
    return this.#read(reader.trialId, ctx => {
      const viewer: Viewer = { reader, purpose: 'query', gate: this.#gate(ctx, reader, 'query') };
      for (const trace of ctx.traces.values()) {
        if (trace.branchId !== reader.branchId || !trace.material?.inline || !matchesMaterial(trace, { name, version })) continue;
        const c = parseCitation({ ...range as object, traceId: trace.id, version: trace.version });
        if (c.field === 'result' && this.#locate(ctx, c, viewer).ok) return c;
      }
      throw new Error('No submitted, retained inline source supports this citation');
    });
  }

  nextExpiry(trialId: string) {
    const now = this.#now();
    const row = this.#db.prepare(`SELECT MIN(deadline) AS deadline FROM (
      SELECT retain_until AS deadline FROM ev_traces WHERE trial_id=? AND withdrawn IS NULL
      UNION ALL SELECT use_until FROM ev_trace_usage WHERE trial_id=?) WHERE deadline>?`).get(trialId, trialId, now);
    return row?.deadline == null ? null : Number(row.deadline);
  }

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
          for (const w of this.#windows(ctx, { reader, purpose, gate }, trace, field)) {
            if (slices.length >= limit) break scan;
            for (const r of findRanges(w.text, query, limit - slices.length)) {
              slices.push({
                citation: { traceId: trace.id, version: trace.version, field, start: w.start + r.start, end: w.start + r.end, quote: r.exact },
                ...contextAround(w.text, r.start, r.end, 64),
              });
            }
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
      if (ref.metadataOnly || !FIELD_NAMES.includes(ref.field)) continue;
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
    return this.#write(reader.trialId, ctx => this.#recordQuery(ctx, reader, refs, traces));
  }

  #recordQuery(ctx: Ctx, reader: Reader, refs: readonly Revision[], traces: readonly TraceRef[], intents: Revision[] = []) {
    const gate = this.#gate(ctx, reader, 'query');
    const branch = ctx.branches.get(reader.branchId ?? '');
    if (gate.access.identity !== 'worker' || !branch) {
      throw new Error('Unknown reader for this trial');
    }
    const grantId = gate.access.raw ? reader.grantId ?? null : null;
    const valid = refs.filter(ref =>
      this.#db.prepare('SELECT 1 FROM ev_entries WHERE id=? AND rev=? AND trial_id=?').get(ref.id, ref.rev, ctx.trialId));
    valid.push(...intents);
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

  // Ordinary confirmed reads live in ev_consumption. Derived dependencies
  // and uncertain deliveries matter for revocation, never for read counts.
  #indirectContacts(ctx: Ctx) {
    if (!this.#hasActions) return [];
    return this.#db.prepare(`SELECT branch_id,reader_id,refs,state FROM ev_actions
      WHERE trial_id=? AND purpose='tool' AND (state IN ('unknown','registered') OR
        state='delivered' AND json_type(refs,'$.semantic')='object')`).all(ctx.trialId).map(r => {
      const receipt = JSON.parse(String(r.refs)) as Receipt & { grantId?: string };
      const refs = r.state === 'delivered' ? receipt.semantic! : dependencies(receipt);
      return { branch_id: String(r.branch_id), reader_id: String(r.reader_id),
        receipt: { ...refs, intents: r.state === 'delivered' ? [] : receipt.intents, grantId: receipt.grantId } };
    });
  }

  // Only digests and controlled references enter the action journal. A lost
  // response cannot authorize a second side effect or auxiliary request.
  claim(reader: Reader, purpose: 'tool' | 'organize' | 'semantic' | 'organized', action: string, input: unknown) {
    if (!nonEmpty(action, 512)) throw new Error('Invalid action ID');
    const digest = sha256(JSON.stringify(input));
    return this.#write(reader.trialId, ctx => {
      if (this.#gate(ctx, reader, 'query').access.identity !== 'worker') throw new Error('Invalid reader');
      const branch = reader.branchId!;
      const old = this.#db.prepare(`SELECT reader_id,digest,state,refs FROM ev_actions
        WHERE trial_id=? AND branch_id=? AND purpose=? AND action=?`).get(ctx.trialId, branch, purpose, action);
      if (old) {
        if (old.reader_id !== reader.id || old.digest !== digest) throw new Error('Conflicting memory action replay');
        return { fresh: false, state: String(old.state), refs: old.refs ? JSON.parse(String(old.refs)) as Receipt : null };
      }
      this.#db.prepare("INSERT INTO ev_actions VALUES(?,?,?,?,?,?,'started',NULL)")
        .run(ctx.trialId, branch, reader.id, purpose, action, digest);
      this.#event(ctx, 'memory_action', { purpose, action, branchId: branch, digest });
      return { fresh: true, state: 'started', refs: null };
    });
  }

  // Claim a single action and just the bounded, previously unprocessed
  // ranges. Reservations for a lost send remain unresolved, never retried.
  organizeOnce(reader: Reader, action: string, candidates: TraceCitation[]) {
    return this.#write(reader.trialId, ctx => {
      const branch = ctx.branches.get(reader.branchId ?? '');
      if (!branch || branch.workerId !== reader.workerId || ctx.isolating.has(branch.id)) throw new Error('Unavailable branch');
      const claim = this.#db.prepare(`INSERT OR IGNORE INTO ev_actions VALUES(?,?,?,?,?,?,'started',?)`);
      const key = (c: TraceCitation) => sha256(JSON.stringify([c.traceId, c.version, c.field, c.start, c.end]));
      if (this.#db.prepare(`SELECT 1 FROM ev_actions WHERE trial_id=? AND branch_id=? AND purpose='organize' AND action=?`)
          .get(ctx.trialId, branch.id, action)) return [];
      const fresh = candidates.filter(c => {
        const trace = ctx.traces.get(traceKey(c.traceId, c.version));
        return trace?.branchId === branch.id && !trace.material?.inline && this.#locate(ctx, c, 'owner').ok &&
          !!claim.run(ctx.trialId, branch.id, reader.id, 'organized', key(c), sha256(c.quote), null).changes;
      });
      if (fresh.length) {
        const refs = fresh.map(({ traceId, version, field, start, end }) => ({ traceId, version, field, start, end }));
        claim.run(ctx.trialId, branch.id, reader.id, 'organize', action, sha256(JSON.stringify(refs)), JSON.stringify(refs));
        this.#event(ctx, 'organize_reserved', { action, branchId: branch.id, refs });
      }
      return fresh;
    });
  }

  finishAuxiliary(reader: Reader, purpose: 'organize' | 'semantic', action: string, state: 'applied' | 'invalid' | 'unavailable') {
    this.#write(reader.trialId, ctx => {
      const row = this.#db.prepare(`UPDATE ev_actions SET state=? WHERE trial_id=? AND branch_id=? AND action=? AND purpose=?
        AND state='started' RETURNING refs`).get(state, ctx.trialId, reader.branchId!, action, purpose);
      if (!row) return;
      if (purpose === 'organize') {
        const refs = JSON.parse(String(row.refs)) as TraceRef[] | Organization;
        for (const c of Array.isArray(refs) ? refs : refs.traces) {
          const key = sha256(JSON.stringify([c.traceId, c.version, c.field, c.start, c.end]));
          this.#db.prepare(`UPDATE ev_actions SET state=? WHERE trial_id=? AND branch_id=? AND action=? AND purpose='organized'`)
            .run(state, ctx.trialId, reader.branchId!, key);
        }
      }
      this.#event(ctx, purpose + '_' + state, { action, branchId: reader.branchId });
    });
  }

  #validBoardWork(ctx: Ctx, reader: Reader, refs: Receipt) {
    if (!refs.boardWork?.length) return true;
    const visible = this.#workIndex(ctx, reader);
    return refs.boardWork.every(id => visible.some(r => r.action === id && r.index?.boardGoal &&
      refs.traces.some(t => t.metadataOnly && t.traceId === r.traceId && t.version === r.version)));
  }

  registerReply(reader: Reader, action: string, refs: Receipt) {
    return this.#write(reader.trialId, ctx => {
      const gate = this.#gate(ctx, reader, 'query');
      const inputs = dependencies(refs);
      const valid = this.#validBoardWork(ctx, reader, refs) && (!refs.intents || refs.intents.every(ref =>
        this.#intents(ctx, reader, 'query', true).some(i => i.id === ref.id && i.rev === ref.rev))) &&
        inputs.entries.every(ref => ctx.entries.some(e => e.id === ref.id && e.rev === ref.rev &&
        admit(reader, 'query', { type: 'entry', entry: e }, gate).ok)) &&
        (!refs.semantic || refs.semantic.traces.every(ref => this.#validRange(ctx, { reader, purpose: 'query', gate }, ref))) &&
        refs.traces.every(ref => {
          if (refs.partialTerms) return this.#validRange(ctx, { reader, purpose: 'query', gate }, ref);
          const trace = ctx.traces.get(traceKey(ref.traceId, ref.version));
          return trace && !restricted(trace, ref.field) && admit(reader, 'query', { type: 'trace', trace }, gate).ok;
        });
      if (!valid || gate.access.identity !== 'worker' || ctx.isolating.has(reader.branchId!)) throw new Error('Memory evidence changed');
      const payload = {
        ...refs, ...pointers(refs),
        ...(refs.semantic && { semantic: pointers(refs.semantic) }),
        ...(gate.access.raw && { grantId: reader.grantId }),
      };
      const r = this.#db.prepare(`UPDATE ev_actions SET state='registered',refs=? WHERE trial_id=? AND branch_id=?
        AND purpose='tool' AND action=? AND reader_id=? AND state='started'`)
        .run(JSON.stringify(payload), ctx.trialId, reader.branchId!, action, reader.id);
      if (!r.changes) throw new Error('Unbound memory reply');
      this.#event(ctx, 'memory_registered', { action, readerId: reader.id, entries: refs.entries.length, traces: refs.traces.length });
    });
  }

  settleReply(reader: Reader, action: string, state: 'delivered' | 'unknown' | 'unsent'): Revision[] {
    return this.#write(reader.trialId, ctx => {
      const branch = ctx.branches.get(reader.branchId ?? '');
      if (!branch || branch.workerId !== reader.workerId) throw new Error('Unknown branch');
      const row = this.#db.prepare(`SELECT state,refs FROM ev_actions WHERE trial_id=? AND branch_id=?
        AND reader_id=? AND purpose='tool' AND action=?`).get(ctx.trialId, branch.id, reader.id, action);
      if (!row || !row.refs || row.state === 'unsent') return [];
      const refs = JSON.parse(String(row.refs)) as Receipt & { grantId?: string };
      if (row.state === 'delivered') return state === 'delivered' ? refs.review ?? [] : [];
      if (row.state === state) return [];
      if (state === 'delivered') {
        if (refs.name === 'read_trace') this.#recordTraces(ctx, reader, branch, refs.grantId ?? null, refs.traces, 'read_trace');
        else this.#recordQuery(ctx, reader, refs.entries, refs.traces, refs.intents);
        const gate = this.#gate(ctx, reader, 'query');
        refs.review = refs.name === 'ask_memory' ? refs.entries.filter(({ id, rev }) => ctx.entries.some(e =>
          e.id === id && e.rev === rev && e.conditions.branchId === branch.id && e.status === 'inferred' &&
          !CHANNEL_KINDS.includes(e.kind) && e.citations.length && admit(reader, 'query', { type: 'entry', entry: e }, gate).ok &&
          !this.#basis(ctx, e))) : [];
      }
      this.#db.prepare(`UPDATE ev_actions SET state=?,refs=? WHERE trial_id=? AND branch_id=? AND purpose='tool' AND action=?`)
        .run(state, JSON.stringify(refs), ctx.trialId, branch.id, action);
      this.#event(ctx, 'memory_' + state, { readerId: reader.id, action, review: refs.review });
      return refs.review ?? [];
    });
  }

  // Publication changes scope and revision, not what the originating branch
  // already saw. It cannot make an old reference current for any new request.
  #publishedByOwner(ctx:Ctx,reader:Reader,purpose:Purpose,gate:GateContext,current:Entry,rev:number) {
    if(current.rev!==rev+1 || current.scope!=='shared_ground_truth' || current.conditions.branchId!==reader.branchId ||
        !isFact(current) || !this.#clean(ctx,current) || this.#basis(ctx,current)!==null) return false;
    const row=this.#db.prepare('SELECT data FROM ev_entries WHERE trial_id=? AND id=? AND rev=?')
      .get(ctx.trialId,current.id,rev);
    if (!row) return false;
    const prior=JSON.parse(String(row.data)) as Entry;
    return prior.scope!=='shared_ground_truth' && admit(reader,purpose,{type:'entry',entry:prior},gate).ok &&
      isDeepStrictEqual(current,{...prior,scope:current.scope,rev:current.rev,ledgerRev:current.ledgerRev,at:current.at,
        relations:{...prior.relations,reason:current.relations.reason}});
  }

  // A receipt is a dependency manifest, never a credential. Resolve against
  // the current branch and archive immediately before reusing a tool result.
  validOutput(reader: Reader, action: string) {
    return this.validHistory(reader, [action], []);
  }

  // Share one snapshot within a check only. A deadline can pass while the
  // snapshot is being read. Recheck against fresh state in that case so an
  // unrelated expiry cannot invalidate otherwise usable history.
  validHistory(reader: Reader, outputs: readonly string[], briefs: readonly string[], pending?: string,clock?:ReadDeadline,revision?:number) {
    let floor = -Infinity;
    for (;;) {
      const snapshot = this.#read(reader.trialId, ctx => {
        const gate = this.#gate(ctx, reader, 'query');
        if (ctx.now < floor || !reader.branchId || gate.access.identity !== 'worker' ||
            ctx.isolating.has(reader.branchId)) return null;
        if(clock && this.stopAtDeadline(ctx.trialId,ctx.now,clock,revision))return null;
        if (!outputs.every(action => this.#validOutput(ctx, reader, gate, action)) ||
            !briefs.every(id => this.#validBrief(ctx, reader, id, true)) ||
            (pending !== undefined && !this.#validBrief(ctx, reader, pending, false))) return null;
        return { at: ctx.now, nextExpiry: ctx.nextExpiry };
      });
      if (!snapshot) return false;
      const now = this.#now();
      if (!Number.isSafeInteger(now) || now < snapshot.at) return false;
      if (now < snapshot.nextExpiry) return true;
      floor = now;
    }
  }

  #validOutput(ctx: Ctx, reader: Reader, gate: GateContext, action: string) {
    const branch = reader.branchId!;
    const row = this.#db.prepare(`SELECT state,refs FROM ev_actions WHERE trial_id=? AND branch_id=?
      AND purpose='tool' AND action=? AND reader_id=?`).get(ctx.trialId, branch, action, reader.id);
    if (!row) {
      const matches = [...ctx.traces.values()].filter(t => t.branchId === branch && t.callId === action && !t.material?.inline);
      const t = matches[0];
      return matches.length === 1 && !!t && t.fields.result.stored && !restricted(t, 'result') &&
        admit(reader, 'query', { type: 'trace', trace: t }, gate).ok;
    }
    if (!row.refs || row.state !== 'delivered') return false;
    const refs = JSON.parse(String(row.refs)) as Receipt & { grantId?: string };
    if (refs.grantId && (refs.grantId !== reader.grantId || !gate.access.raw)) return false;
    if (!this.#validBoardWork(ctx, reader, refs)) return false;
    if (refs.intents?.length) {
      // A private revision receipt is historical. A later progress edit
      // does not revoke the receipt unless its own basis became invalid.
      const visible = this.#intents(ctx, reader, 'query', true);
      if (!refs.intents.every(r => visible.some(i => i.id === r.id && i.rev === r.rev))) return false;
    }
    // Older successful semantic calls lack an input manifest. Their local
    // evidence remains searchable, but their old model text cannot be reused.
    if (refs.name === 'ask_memory' && refs.semantic === undefined &&
        this.#db.prepare(`SELECT 1 FROM ev_actions WHERE trial_id=? AND branch_id=? AND action=?
          AND purpose='semantic' AND state='applied'`).get(ctx.trialId, branch, action)) return false;
    const inputs = dependencies(refs);
    return inputs.entries.every(ref => {
      const e = ctx.entries.find(entry => entry.id === ref.id);
      if (!e || !admit(reader, 'query', { type: 'entry', entry: e }, gate).ok) return false;
      if (e.rev === ref.rev || this.#publishedByOwner(ctx,reader,'query',gate,e,ref.rev)) return true;
      // A pending assertion can be verified immediately after delivery.
      // Retain its historical receipt only for an unchanged basis and
      // statement, and never across a contest, restore or scope change.
      if (e.rev !== ref.rev + 1 || e.status !== 'verified') return false;
      const row = this.#db.prepare('SELECT data FROM ev_entries WHERE id=? AND rev=?').get(e.id, ref.rev);
      if (!row) return false;
      const old = JSON.parse(String(row.data)) as Entry;
      return old.status === 'inferred' && old.scope === e.scope && old.assertion === e.assertion &&
        JSON.stringify(old.citations) === JSON.stringify(e.citations) &&
        admit(reader, 'query', { type: 'entry', entry: old }, gate).ok;
    }) && inputs.traces.every(ref => this.#validRange(ctx, { reader, purpose: 'query', gate }, ref));
  }

  #notices(ctx: Ctx, reader: Reader, purpose: Purpose): Notice[] {
    // Main and compaction carry only notices not yet confirmed delivered, so old ones cannot crowd the budget.
    const where = purpose === 'main' || purpose === 'compaction' ? 'reader_id=? AND delivered_in IS NULL'
      : purpose === 'cleanroom' ? 'worker_id=?' : 'reader_id=?';
    if (purpose === 'query' || purpose === 'audit') return [];
    const key = purpose === 'cleanroom' ? reader.workerId ?? '' : reader.id;
    return this.#db.prepare(`SELECT seq,entry_id,rev,topic,reason FROM ev_notices WHERE trial_id=? AND ${where} ORDER BY seq`)
      .all(ctx.trialId, key)
      .filter(r => purpose === 'cleanroom' ? ctx.entries.some(e => e.id === r.entry_id && e.scope === 'shared_ground_truth') :
        this.#sameRecipient(reader, Number(r.seq)))
      .map(r => ({ seq: Number(r.seq), entryId: String(r.entry_id), rev: Number(r.rev), topic: String(r.topic),
        reason: purpose === 'cleanroom' ? '共享事实已撤销' : String(r.reason) }));
  }

  #sameRecipient(reader: Reader, seq: number) {
    if (!this.#noticeScope) return true;
    const branch = this.#db.prepare('SELECT branch_id FROM ev_notice_scope WHERE seq=?').get(seq)?.branch_id;
    return branch == null || branch === reader.branchId;
  }

  #renderBrief(ctx: Ctx, reader: Reader, purpose: Purpose, options: BriefOptions) {
    const budget = options.budget ?? DEFAULT_BUDGET;
    if (!Number.isSafeInteger(budget) || budget < 64 || budget > 100_000) throw new Error('Invalid brief budget');
    const gate = this.#gate(ctx, reader, purpose);
    if (gate.access.identity === null) throw new Error('Unknown reader for this trial');
    const branch = purpose === 'audit' ? null : ctx.branches.get(reader.branchId ?? '') ?? null;
    let pool = ctx.entries.filter(entry => admit(reader, purpose, { type: 'entry', entry }, gate).ok);
    if (options.sharedOnly) pool = pool.filter(e => e.scope === 'shared_ground_truth');
    const showIntents = !!options.intentView && (purpose === 'main' || purpose === 'compaction');
    let intents = showIntents ? this.#intents(ctx, reader, purpose) : [];
    if (options.only) {
      const keep = new Set(options.only.map(r => `${r.id}#${r.rev}`));
      pool = pool.filter(e => keep.has(`${e.id}#${e.rev}`));
      intents = intents.filter(e => keep.has(`${e.id}#${e.rev}`));
    } else if (purpose === 'main') {
      const uncertain = this.#db.prepare(`SELECT 1 FROM ev_briefs b JOIN ev_brief_scope s ON s.brief_id=b.id
        WHERE b.trial_id=? AND b.reader_id=? AND s.branch_id=? AND b.visibility='uncertain'`)
        .get(ctx.trialId, reader.id, branch!.id);
      if (uncertain) throw new Error('Brief submission requires reconciliation');
      // Delta: skip entry revisions already handed over in a submitted or visible brief.
      const seen = new Set(this.#db.prepare(`SELECT c.entry_id,c.rev FROM ev_consumption c JOIN ev_briefs b ON b.id=c.brief_id
        LEFT JOIN ev_brief_scope s ON s.brief_id=b.id
        WHERE c.trial_id=? AND c.reader_id=? AND COALESCE(s.branch_id,json_extract(b.data,'$.branchId'))=?
        AND b.visibility IN ('submitted','visible','unknown') AND b.id NOT LIKE 'query:%'`).all(ctx.trialId, reader.id, branch!.id)
        .map(r => `${String(r.entry_id)}#${Number(r.rev)}`));
      pool = pool.filter(e => !seen.has(`${e.id}#${e.rev}`));
      intents = intents.filter(e => !seen.has(`${e.id}#${e.rev}`));
    }
    const lookup = purpose === 'audit' ? 'audit' : 'query';
    const visibleIds = new Set(ctx.entries.filter(entry => admit(reader, lookup, { type: 'entry', entry }, gate).ok).map(e => e.id));
    const pending = this.#reviewsOf(ctx)
      .filter(r => (r.state === 'pending' || r.state === 'reviewing') && visibleIds.has(r.entryId)).length;
    const notices = this.#notices(ctx, reader, purpose);
    const blocks: Block[] = notices.map(n => ({ priority: 0, text: noticeBlock(n), ref: null, notice: n.seq }));
    const blockSources = new Map<string, BriefSource[]>();
    const anchored = new Set<string>();
    for (const intent of intents) {
      const text = intentBlock(intent);
      if (!text) continue;
      const sources = intentFacts(intent).flatMap(f => {
        anchored.add(f.id);
        const e = ctx.entries.find(e => e.id === f.id && e.rev === f.rev)!;
        return e.citations.map(c => ({ traceId: c.traceId, version: c.version }));
      });
      blockSources.set(`${intent.id}#${intent.rev}`, sources);
      blocks.push({ priority: 2, text, ref: { id: intent.id, rev: intent.rev }, notice: null, intent: true });
    }
    const anchors = new Set(pool.filter(e => e.status !== 'observed').flatMap(e => e.citations.map(c => JSON.stringify(c))));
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
          ...(trace.material && { material: trace.material }),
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
      for (const c of ctx.organizerInputs.get(entry.id) ?? []) sources.push({ traceId: c.traceId, version: c.version });
      blockSources.set(`${entry.id}#${entry.rev}`, sources);
      const supportsWork = anchored.has(entry.id) || entry.status === 'observed' && entry.citations.some(c => anchors.has(JSON.stringify(c)));
      blocks.push({ priority: priorityOf(entry, operator, supportsWork), text: quotes => entryBlock(entry, citations, operator, quotes),
        ref: { id: entry.id, rev: entry.rev }, notice: null });
    }
    const queryable = (purpose === 'main' || purpose === 'compaction') && !options.sharedOnly
      ? visibleIds : undefined;
    if (queryable && intents.length) {
      for (const intent of this.#intents(ctx, reader, 'query')) queryable.add(intent.id);
    }
    const heading = header(purpose, ctx.ledgerRev, pending);
    const fitted = fit(heading, blocks, budget, queryable);
    const rawMap = new Map<string, BriefSource>();
    for (const ref of [...fitted.entries, ...fitted.intents]) {
      for (const s of blockSources.get(`${ref.id}#${ref.rev}`) ?? []) {
        rawMap.set(traceKey(s.traceId, s.version), s);
      }
    }
    const workRefs: BriefSource[] = [];
    if (purpose === 'compaction' && fitted.intents.length && options.workIndex) {
      const attempts = this.#workIndex(ctx, reader);
      for (const goal of fitted.intents) {
        const last = attempts.find(r => r.index?.goal?.id === goal.id && r.index.goal.rev === goal.rev);
        if (!last) continue;
        const change = last.index!.changes.find(c => c.kind !== 'deleted');
        const line = '历史尝试 ' + goal.id + ' ' + last.action + ' ' + last.tool +
          ' exit=' + last.exit + ' ' + last.publication + ' ' + (last.publicationReason ?? last.reason ?? '') +
          (change ? ' 文件版本 ' + change.version + (change.incomplete ? ' 可能不完整' : '') : '') +
          '。用 ask_memory 查动作，list_files 核对现状。';
        const text = fitted.text + '\n' + line;
        if (estimateTokens(text) > budget) continue;
        fitted.text = text;
        fitted.tokens = estimateTokens(text);
        const ref = { traceId: last.traceId, version: last.version };
        workRefs.push(ref);
        rawMap.set(traceKey(ref.traceId, ref.version), ref);
      }
    }
    let hint: LivingBrief['lookup'];
    if (fitted.candidate) {
      const short = lookupHeading(purpose, ctx.ledgerRev, pending, fitted.candidate);
      if (Buffer.byteLength(short) <= Buffer.byteLength(heading) &&
          Buffer.byteLength(JSON.stringify(short)) <= Buffer.byteLength(JSON.stringify(heading))) {
        hint = fitted.candidate;
        fitted.text = short + fitted.text.slice(heading.length);
        fitted.tokens = estimateTokens(fitted.text);
      }
    }
    const rawSources = [...rawMap.values()].sort((a, b) => a.traceId.localeCompare(b.traceId) || a.version - b.version);
    return {
      brief: {
        trialId: ctx.trialId, readerId: reader.id, purpose, branchId: branch?.id ?? null, workspace: branch?.workspace ?? null,
        ledgerRev: ctx.ledgerRev, budget, tokens: fitted.tokens, tokenMethod: TOKEN_METHOD,
        ...(hint && { lookup: hint }),
        entries: fitted.entries, notices: fitted.notices, pendingReviews: pending, omitted: fitted.omitted, text: fitted.text,
        ...(showIntents && { intents: fitted.intents }), ...(workRefs.length && { workRefs }),
      },
      rawSources,
    };
  }

  #brief(ctx: Ctx, reader: Reader, purpose: Purpose, options: BriefOptions) {
    return this.#renderBrief(ctx, reader, purpose, options).brief;
  }

  // Keyed by everything that can change what this reader may see besides the ledger revision.
  #cacheKey(ctx: Ctx, reader: Reader, purpose: Purpose, budget: number, gate: GateContext) {
    const branch = ctx.branches.get(reader.branchId ?? '');
    return JSON.stringify([ctx.trialId, reader.id, reader.workerId ?? null, reader.branchId ?? null, reader.grantId ?? null,
      gate.access.identity, gate.access.raw, reader.topics ?? null, purpose, ctx.ledgerRev, branch?.workspace ?? null, budget]);
  }

  // Render only. Same ledger revision and reader give the same text; usable on a read-only store.
  render(reader: Reader, purpose: Purpose, options: Omit<BriefOptions, 'only'> = {}): LivingBrief {
    return this.#read(reader.trialId, ctx => ({ id: null, ...this.#brief(ctx, reader, purpose, options), visibility: 'generated' }));
  }

  issueBrief(reader: Reader, purpose: Purpose, options: Omit<BriefOptions, 'only'> = {}): LivingBrief {
    return this.#write(reader.trialId, ctx => {
      const { brief: body, rawSources } = this.#renderBrief(ctx, reader, purpose, options);
      const brief: LivingBrief = { id: randomUUID(), ...body, visibility: 'generated' };
      const gate = this.#gate(ctx, reader, purpose);
      this.#db.prepare('INSERT INTO ev_briefs VALUES(?,?,?,?,?,NULL)').run(brief.id, ctx.trialId, reader.id, JSON.stringify(brief), 'generated');
      this.#db.prepare('INSERT INTO ev_brief_raw VALUES(?,?)').run(brief.id, JSON.stringify(rawSources));
      // Kept after deletion: a submitted brief may still sit in a context that later needs isolating.
      this.#db.prepare('INSERT INTO ev_brief_scope VALUES(?,?,?)')
        .run(brief.id, brief.branchId, gate.access.raw ? reader.grantId ?? null : null);
      for (const ref of [...brief.entries, ...brief.intents ?? []]) {
        this.#db.prepare('INSERT INTO ev_consumption VALUES(?,?,?,?,?,?)')
          .run(ctx.trialId, reader.id, reader.workerId ?? null, ref.id, ref.rev, brief.id);
      }
      this.#db.prepare('INSERT OR REPLACE INTO ev_cache VALUES(?,?,?,?)')
        .run(this.#cacheKey(ctx, reader, purpose, brief.budget, gate), ctx.trialId, reader.id, brief.id);
      this.#event(ctx, 'brief_generated', {
        briefId: brief.id, readerId: reader.id, purpose, ledgerRev: brief.ledgerRev, entries: brief.entries.length, omitted: brief.omitted,
      },brief);
      return brief;
    });
  }

  // A hit must belong to this reader's branch and match exactly what the gate produces now: grants
  // and retention can expire without a ledger write, and that changes quotes and review limits.
  cachedBrief(reader: Reader, purpose: Purpose, options: Omit<BriefOptions, 'only'> = {}): LivingBrief | null {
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
      const now = this.#brief(ctx, reader, purpose, { ...options, budget });
      return now.text === brief.text && JSON.stringify(now.entries) === JSON.stringify(brief.entries) &&
        JSON.stringify(now.intents) === JSON.stringify(brief.intents) ? brief : null;
    });
  }

  // Re-render a stored brief or compaction record against the current ledger; nothing invalid returns.
  rerender(reader: Reader, briefId: string, options: Omit<BriefOptions, 'only'> = {}) {
    return this.#read(reader.trialId, ctx => {
      const row = this.#db.prepare('SELECT reader_id,data FROM ev_briefs WHERE id=? AND trial_id=?').get(briefId, ctx.trialId);
      if (!row || row.reader_id !== reader.id) throw new Error('Unknown brief for this reader');
      if (row.data === null) throw new Error('Brief deleted; render from the ledger instead');
      const stored = JSON.parse(String(row.data)) as LivingBrief;
      if (stored.branchId !== (reader.branchId ?? null) && stored.purpose !== 'audit') throw new Error('Unknown brief for this branch');
      const only = [...stored.entries, ...stored.intents ?? []];
      const brief = this.#brief(ctx, reader, stored.purpose, { ...options, budget: options.budget ?? stored.budget, only });
      return { id: null, ...brief, visibility: 'generated' as const, dropped: only.length - brief.entries.length - (brief.intents?.length ?? 0) };
    });
  }

  validBrief(reader: Reader, id: string, historical = false) {
    return historical ? this.validHistory(reader, [], [id]) : this.validHistory(reader, [], [], id);
  }

  #validBrief(ctx: Ctx, reader: Reader, id: string, historical: boolean) {
    const row = this.#db.prepare(`SELECT b.data,b.visibility,s.branch_id,s.grant_id FROM ev_briefs b
      JOIN ev_brief_scope s ON s.brief_id=b.id WHERE b.id=? AND b.reader_id=? AND b.trial_id=?`)
      .get(id, reader.id, ctx.trialId);
    if (!row?.data || row.branch_id !== reader.branchId || ctx.isolating.has(reader.branchId!) ||
        ['uncertain', 'unsent'].includes(String(row.visibility))) return false;
    const b = JSON.parse(String(row.data)) as LivingBrief;
    if (!b.text || b.workspace !== ctx.branches.get(reader.branchId!)?.workspace ||
        !['main', 'compaction', 'cleanroom'].includes(b.purpose)) return false;
    const gate = this.#gate(ctx, reader, b.purpose);
    if (gate.access.identity !== 'worker' || row.grant_id &&
        (row.grant_id !== reader.grantId || !gate.access.raw)) return false;
    // A new notice must be carried by the next dispatch. Only changes to
    // its actual basis invalidate a previous, already submitted turn.
    if (historical ? !['submitted', 'visible', 'unknown'].includes(String(row.visibility)) :
        this.#notices(ctx, reader, b.purpose).some(n => !b.notices.includes(n.seq))) return false;
    if (b.lookup && b.purpose === 'cleanroom') return false;
    if (b.workRefs?.length) {
      const attempts = this.#workIndex(ctx, reader);
      if (!b.workRefs.every(ref => attempts.some(r => r.traceId === ref.traceId && r.version === ref.version))) return false;
    }
    // A committed goal may advance during a tool call. Retain the old
    // reference only while its original facts and scope are still valid.
    const goals = b.lookup?.intent ? [...b.intents ?? [], b.lookup] : b.intents;
    if (goals?.length) {
      const intents = this.#intents(ctx, reader, b.purpose, row.visibility !== 'generated');
      if (!goals.every(r => intents.some(i => i.id === r.id && i.rev === r.rev))) return false;
    }
    const entries = b.lookup && !b.lookup.intent ? [...b.entries, b.lookup] : b.entries;
    return entries.every(r => ctx.entries.some(e => e.id === r.id &&
      admit(reader, b.purpose, { type: 'entry', entry: e }, gate).ok &&
      (r !== b.lookup || admit(reader, 'query', { type: 'entry', entry: e }, gate).ok) &&
      (e.rev===r.rev || historical && this.#publishedByOwner(ctx,reader,b.purpose,gate,e,r.rev))));
  }

  // Submission is not proof of reading; visible and unknown are recorded separately.
  markBrief(trialId: string, briefId: string, visibility: Exclude<Visibility, 'generated'>, reader?: Reader) {
    this.#write(trialId, ctx => {
      const row = this.#db.prepare(`SELECT b.reader_id,b.data,b.visibility,s.branch_id FROM ev_briefs b
        LEFT JOIN ev_brief_scope s ON s.brief_id=b.id WHERE b.id=? AND b.trial_id=?`).get(briefId, ctx.trialId);
      if (!row || reader && (reader.trialId !== trialId || reader.id !== row.reader_id || reader.branchId !== row.branch_id ||
          this.#gate(ctx, reader, 'query').access.identity !== 'worker')) throw new Error('Unknown brief for this trial');
      const from = String(row.visibility) as Visibility;
      if (visibility === 'unknown' && (from === 'generated' || from === 'uncertain')) visibility = 'uncertain';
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
        .all(ctx.trialId, reader.id).filter(r => this.#sameRecipient(reader, Number(r.seq))).map(r => ({
          seq: Number(r.seq), entryId: String(r.entry_id), rev: Number(r.rev), topic: String(r.topic),
          reason: String(r.reason), delivered: r.delivered_in !== null,
        }));
    });
  }

  // Trusted local controller only. Count historical decisions once per
  // event, independently of the number of recipients or affected records.
  // Review requests and unresolved inferences instead reflect this read.
  // A job operator can inspect how the board was used without receiving
  // raw fields, assertion text, candidate values or reviewer reasoning.
  activity(trialId: string, jobId: string) {
    return this.#read(trialId, ctx => {
      if (!jobId || jobId !== ctx.jobId) throw new Error('Evidence job mismatch');
      const tally = (names: string[]) => Object.fromEntries(
        Object.entries(Object.groupBy(names, n => n)).map(([k, v]) => [k, v!.length]));
      const intents = new Map(this.#intentHistory(ctx).map(i => [i.id, i]));
      return {
        traces: tally([...ctx.traces.values()].map(t => t.material?.inline ? 'inline' : t.tool)),
        entries: tally(ctx.entries.map(e => e.status)),
        intents: tally([...intents.values()].map(i => this.#intentInvalid(ctx, i) ? 'invalid' : i.state)),
        consumption: this.#db.prepare('SELECT COUNT(*) AS n FROM ev_consumption WHERE trial_id=?').get(trialId)!.n,
        reviewsByState: tally(this.#reviewsOf(ctx).map(r => r.state)),
        reviewsApplied: this.#reviewsOf(ctx).filter(r => r.outcome?.applied).length,
      };
    });
  }

  quality(trialId: string, jobId: string) {
    return this.#tx(() => {
      if (!nonEmpty(trialId) || !nonEmpty(jobId) ||
          !this.#db.prepare('SELECT 1 FROM ev_trials WHERE id=? AND job_id=?').get(trialId, jobId)) {
        throw new Error('Evidence trial/job binding mismatch');
      }
      const ctx = this.#load(trialId, false);
      const counts = this.#db.prepare(`SELECT
          COUNT(*) FILTER (WHERE name='citation_rejected') AS rejected,
          COUNT(*) FILTER (WHERE name='entry_revised' AND json_extract(details,'$.status')='contested') AS contested,
          COUNT(*) FILTER (WHERE name='revocation_notified') AS revoked,
          COUNT(*) FILTER (WHERE name='isolation_required') AS isolation,
          COUNT(*) FILTER (WHERE name='human_intervention') AS interventions,
          COALESCE(MAX(seq),0) AS latest,
          (SELECT COUNT(*) FROM ev_reviews WHERE trial_id=? AND json_extract(data,'$.state') IN ('pending','reviewing')) AS pending
        FROM ev_events WHERE trial_id=?`).get(trialId, trialId)!;
      const outstandingInferences = ctx.entries.filter(entry => {
        const { branchId } = entry.conditions;
        if (entry.status !== 'inferred' || CHANNEL_KINDS.includes(entry.kind) || ctx.isolating.has(branchId)) return false;
        const owner = this.#owner(ctx, branchId);
        return admit(owner.reader, owner.purpose, { type: 'entry', entry }, owner.gate).ok;
      }).length;
      return {
        rejectedCitations: Number(counts.rejected), contested: Number(counts.contested), revocations: Number(counts.revoked),
        pendingReviews: Number(counts.pending), outstandingInferences, isolationRequired: Number(counts.isolation),
        interventions: Number(counts.interventions), lastEvent: Number(counts.latest),
      };
    }, 'read');
  }

  audit(reader: Reader) {
    return this.#read(reader.trialId, ctx => {
      const gate = this.#gate(ctx, reader, 'audit');
      if (gate.access.identity !== 'auditor') throw new Error('Audit access denied');
      return {
        ledgerRev: ctx.ledgerRev,
        intents: this.#intentHistory(ctx).map(i => ({ ...i, invalid: this.#intentInvalid(ctx, i) })),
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
    const viewer = this.#owner(ctx, branch.id);
    const named = new Set(entry.relations.conflictsWith);
    const readable = (o: Entry) =>
      (o.scope === 'shared_ground_truth' || o.scope === `branch:${branch.id}` ||
        (o.scope === `worker:${branch.workerId}` && (!privateHistory(branch) || o.conditions.branchId === branch.id))) &&
      (o.status !== 'inferred' || o.conditions.branchId === branch.id) &&
      (!ctx.isolating.has(o.conditions.branchId) || o.conditions.branchId === branch.id) &&
      (!o.citations.length || ctx.branches.get(o.conditions.branchId)?.workspace === o.conditions.workspace);
    return ctx.entries.filter(o => o.id !== entry.id && o.trialId === ctx.trialId && o.status !== 'superseded' &&
      o.kind !== 'candidate_flag' && this.#clean(ctx, o) && readable(o) &&
      hasCitationSupport(viewer.reader, viewer.purpose, o, viewer.gate) &&
      (named.has(o.id) || (o.topic === entry.topic && (o.scope === entry.scope || (o.scope === 'shared_ground_truth' && isFact(o))))));
  }

  #conflictTarget(ctx: Ctx, reader: Reader, ref: Revision) {
    const entry = ctx.entries.find(e => e.id === ref.id && e.rev === ref.rev);
    if (!entry || entry.status !== 'contested' || CHANNEL_KINDS.includes(entry.kind) ||
        entry.conditions.branchId !== reader.branchId || ctx.isolating.has(entry.conditions.branchId) ||
        this.#gate(ctx, reader, 'query').access.identity !== 'worker' || this.#basis(ctx, entry)) return;
    if (this.#conflicts(ctx, entry).some(e => !!e.citations.length && !this.#basis(ctx, e))) return entry;
  }

  reviewableConflict(reader: Reader, ref: Revision) {
    return this.#read(reader.trialId, ctx => !!this.#conflictTarget(ctx, reader, ref));
  }

  // A newer contradiction may coexist with an old one. Only the revisions
  // actually packaged for this request can keep that snapshot admissible.
  #validConflict(ctx: Ctx, request: ReviewRequest, original: ConflictSnapshot) {
    const { reader, pkg, versions } = original;
    if (request.id !== pkg.requestId || request.requester !== reader.id || request.trigger !== 'conflict' ||
        request.state !== 'reviewing' || ctx.now >= request.deadline) return false;
    const entry = this.#conflictTarget(ctx, reader, { id: request.entryId, rev: request.rev });
    if (!entry) return false;
    const visible = new Map(this.#conflicts(ctx, entry).map(item => [item.id, item]));
    const selected: Entry[] = [];
    for (const ref of request.conflicts ?? []) {
      const item = visible.get(ref.id);
      if (!item || item.rev !== ref.rev) return false;
      selected.push(item);
    }
    if (!selected.some(item => item.citations.length && !this.#basis(ctx, item))) return false;
    const rebuilt = this.#reviewPacket(ctx, entry, request, selected);
    return JSON.stringify([rebuilt.pkg, rebuilt.versions]) === JSON.stringify([pkg, versions]);
  }

  validConflict(original: ConflictSnapshot) {
    return this.#read(original.reader.trialId, ctx =>
      this.#validConflict(ctx, this.#loadReview(ctx, original.pkg.requestId), original));
  }

  // For the controller's local cost and permission checks only. A UUID of the
  // same byte length stands in for a request that has not yet been created.
  previewConflict(reader: Reader, ref: Revision) {
    return this.#read(reader.trialId, ctx => {
      const entry = this.#conflictTarget(ctx, reader, ref);
      if (!entry || this.#reviewsOf(ctx).some(r => r.entryId === ref.id && r.rev === ref.rev &&
          r.trigger === 'conflict' && r.state !== 'skipped')) return;
      const { pkg, versions } = this.#reviewPacket(ctx, entry, {
        id: '00000000-0000-0000-0000-000000000000', trigger: 'conflict',
      });
      return { pkg, versions };
    });
  }

  #validOrganizer(ctx: Ctx, entry: Entry) {
    const inputs = ctx.organizerInputs.get(entry.id);
    const viewer = this.#owner(ctx, entry.conditions.branchId);
    return !!inputs?.length && inputs.every(c => this.#validRange(ctx, viewer, c));
  }

  // Re-checks every citation (plus a program observation's origin trace) as the entry's branch sees it now.
  #basis(ctx: Ctx, entry: Entry) {
    if (!entry.citations.length) return 'basis_missing';
    if (entry.author === 'memory:organize' && !this.#validOrganizer(ctx, entry)) return 'basis_restricted';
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
    this.#event(ctx, event, { requestId: request.id, state: request.state, reason: request.reason },request);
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
      this.#event(ctx, reason ? 'review_skipped' : 'review_requested', { requestId: request.id, entryId: entry.id, rev: entry.rev, reason },request);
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
  #reviewPacket(ctx: Ctx, entry: Entry, request: Pick<ReviewRequest, 'id' | 'trigger'>,
    conflicts = this.#conflicts(ctx, entry)) {
    const viewer = this.#owner(ctx, entry.conditions.branchId);
    const versions = [...this.#sourceVersions(ctx, [entry, ...conflicts])].sort();
    const evidence = entry.citations.map(citation => {
      const located = this.#locate(ctx, citation, viewer) as Extract<Located, { ok: true }>;
      const field = located.trace.fields[citation.field];
      const material = located.trace.material;
      return {
        citation: { ...citation }, slice: located.slice,
        ...(!material?.inline && { tool: located.trace.tool, exit: located.trace.exit }),
        ...(material && { material: { name: material.name, version: material.version } }),
        ...contextAround(located.text, citation.start - located.offset, citation.end - located.offset, CONTEXT_BYTES),
        truncated: field.truncated, hostRedacted: field.hostRedacted,
      };
    });
    const pkg: ReviewPackage = {
      requestId: request.id, trigger: request.trigger,
      target: { entryId: entry.id, rev: entry.rev, kind: entry.kind, topic: entry.topic, assertion: entry.assertion,
        conditions: { ...entry.conditions } },
      evidence,
      conflicts: conflicts.map(item => {
        const o = this.#shown(ctx, viewer.reader, viewer.purpose, viewer.gate, item);
        return { entryId: o.id, rev: o.rev, status: o.status, assertion: o.assertion, citations: o.citations };
      }),
    };
    return { pkg, versions, conflicts };
  }

  beginReview(trialId: string, id: string): { request: ReviewRequest; pkg: ReviewPackage | null; versions: string[] } {
    return this.#write(trialId, ctx => {
      const request = this.#loadReview(ctx, id);
      const stop = (state: ReviewState, reason: string) =>
        ({ request: this.#saveReview(ctx, { ...request, state, reason, updatedAt: ctx.now }, 'review_' + state), pkg: null, versions: [] });
      if (request.state !== 'pending') return { request, pkg: null, versions: [] };
      if (ctx.now >= request.deadline) return stop('timed_out', 'queue_timeout');
      const entry = this.#current(ctx, request.entryId);
      if (entry.rev !== request.rev) return stop('skipped', 'target_changed');
      const basis = this.#basis(ctx, entry);
      if (basis) return stop('skipped', basis);
      const { pkg, versions, conflicts } = this.#reviewPacket(ctx, entry, request);
      const started = this.#saveReview(ctx, {
        ...request, state: 'reviewing', updatedAt: ctx.now, conflicts: conflicts.map(({ id, rev }) => ({ id, rev })),
      }, 'review_started');
      return { request: started, pkg, versions };
    });
  }

  // The program, not the reviewer, writes the revision, after re-checking target and citations.
  finishReview(trialId: string, id: string, reply: {
    reviewer: string; simulated: boolean; verdict: unknown; citations: unknown; basis: unknown;
  }, original?: ConflictSnapshot): ReviewRequest {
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
      if (original && !this.#validConflict(ctx, request, original)) {
        ignored('conflict_changed');
        return save({ state: 'failed', reason: 'conflict_changed' }, 'review_failed');
      }
      const verdict = reply.verdict as Verdict;
      if (reply.reviewer !== request.reviewer || !['supported', 'unsupported', 'contradicted'].includes(verdict) ||
          !nonEmpty(reply.basis, 2000)) {
        return save({ state: 'failed', reason: 'invalid_reply' }, 'review_failed');
      }
      let citations: TraceCitation[];
      try {
        citations = (Array.isArray(reply.citations) ? reply.citations : [null])
          .map(verdict === 'contradicted' ? parseLocateCitation : parseCitation);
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
      const viewer = this.#owner(ctx, entry.conditions.branchId);
      const sources = verdict === 'contradicted' ? [entry, ...this.#conflicts(ctx, entry).filter(e =>
        request.conflicts?.some(r => r.id === e.id && r.rev === e.rev))] : [entry];
      const valid = (c: TraceCitation) => sources.some(s => s.citations.some(o => {
        if (o.traceId !== c.traceId || o.version !== c.version || o.field !== c.field ||
            o.start > c.start || c.end > o.end) return false;
        if (quotable(viewer.reader, viewer.purpose, viewer.gate, o)) return this.#locate(ctx, c, viewer).ok;
        // A reviewer can point at an independently shared fact by the
        // exact pointer it received. Only its owner may re-check the bytes.
        return !c.quote && s.id !== entry.id && isFact(s) && s.scope === 'shared_ground_truth' &&
          o.start === c.start && c.end === o.end && this.#locate(ctx, o, this.#owner(ctx, s.conditions.branchId)).ok;
      }));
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
