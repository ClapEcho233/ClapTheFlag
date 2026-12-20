import type { Material } from './materials.js';
import { FIELD_NAMES, type TraceCitation } from './traces.js';

export const STATUSES = ['inferred', 'observed', 'verified', 'contested', 'superseded'] as const;
export const KINDS = ['fact', 'note', 'hint', 'cve_lead', 'candidate_flag', 'attempt_failed', 'ruled_out'] as const;
export type Status = typeof STATUSES[number];
export type Kind = typeof KINDS[number];
export type Scope = `worker:${string}` | `branch:${string}` | 'shared_ground_truth';
export type Purpose = 'main' | 'compaction' | 'cleanroom' | 'peer' | 'subtask' | 'query' | 'audit';
export type Reader = {
  readonly trialId: string; readonly id: string;
  readonly workerId?: string; readonly branchId?: string;
  readonly topics?: readonly string[]; readonly grantId?: string;
};
// These travel in their own channel and never become facts by kind alone.
export const CHANNEL_KINDS: readonly Kind[] = ['hint', 'cve_lead', 'candidate_flag'];

export type Entry = {
  id: string; rev: number; trialId: string; ledgerRev: number; at: number;
  zone: 'proposal' | 'ledger';
  scope: Scope; status: Status; kind: Kind; topic: string; assertion: string;
  citations: TraceCitation[];
  conditions: { branchId: string; workspace: string; appliesTo: string | null; reopenWhen: string | null };
  author: string; reviewer: string | null;
  verification: {
    method: 'program_quote' | 'independent_review' | 'simulated_review';
    basis: string; requestId: string | null;
  } | null;
  relations: {
    reason: string | null; conflictsWith: string[]; supersededBy: string | null;
    restores: number | null; authorizedBy: string | null;
    submission: { id: string; digest: string } | null;
  };
};

export type Branch = { id: string; trialId: string; workerId: string; parent: string | null; workspace: string; team?: true };

// A logical Worker can take another turn in a fresh team branch, even with
// the same immutable materials. Only a private checkpoint resumes its history.
export const privateHistory = (branch: Branch) => branch.parent !== null || !!branch.team;
export type TraceStatus = {
  id: string; version: number; trialId: string; workerId: string; branchId: string; workspace: string;
  material?: Material; usageExpired?: boolean;
  tool: string; callId: string; exit: string; tainted: boolean; withdrawn: boolean; expired: boolean;
  fields: Record<'arguments' | 'result', { stored: boolean; purged: boolean; truncated: boolean; hostRedacted: boolean }>;
};
export type Access = { identity: 'worker' | 'auditor' | null; raw: boolean };
export type GateContext = {
  trialId: string;
  branches: ReadonlyMap<string, Branch>;
  traces: ReadonlyMap<string, TraceStatus>;
  access: Access;
  // Branches whose old context may still hold revoked material (§5.4, §6.2) until isolation is confirmed.
  isolating?: ReadonlySet<string>;
  // Current entries, so a clean-room branch may re-check the traces behind the shared facts it can see.
  entries?: readonly Entry[];
  // Rev-1 origin citations of program observations, whose raw excerpt stays embedded in assertion across restores.
  origins?: ReadonlyMap<string, TraceCitation>;
  // Full input of a model-written explanation. Separate from the citations displayed to a Solver.
  organizerInputs?: ReadonlyMap<string, readonly Pick<TraceCitation, 'traceId' | 'version' | 'field'>[]>;
};
export type Item = { type: 'entry'; entry: Entry } | { type: 'trace'; trace: TraceStatus };
export type Decision = { ok: true } | { ok: false; reason: string };

export const traceKey = (id: string, version: number) => `${id}@${version}`;
export const isFact = (entry: Entry) =>
  (entry.status === 'observed' || entry.status === 'verified') && !CHANNEL_KINDS.includes(entry.kind);
export const isOperatorInfo = (entry: Entry) => entry.kind === 'hint' && entry.status === 'inferred' &&
  entry.author.startsWith('operator:') && entry.relations.authorizedBy !== null;
export const restricted = (trace: TraceStatus, field: 'arguments' | 'result') =>
  trace.withdrawn || trace.expired || trace.fields[field].purged;

function inScope(reader: Reader, purpose: Purpose, entry: Entry, branch: Branch) {
  // A reader narrowed to topics sees shared entries only within them, whatever the read path.
  const onTopic = (reader.topics ?? []).some(t => entry.topic === t || entry.topic.startsWith(t + '/'));
  if (purpose === 'peer' || purpose === 'subtask') {
    if (entry.scope !== 'shared_ground_truth') return false;
    return purpose === 'peer' && reader.topics === undefined ? true : onTopic;
  }
  if (entry.scope === 'shared_ground_truth') return reader.topics === undefined || onTopic;
  if (entry.scope === `branch:${branch.id}`) return true;
  // A clean room starts from shared facts and its own entries: nothing private from the old branch or worker.
  if (entry.scope !== `worker:${branch.workerId}`) return false;
  // A clean-room branch stays that way after the handoff, in main, compaction and query reads too.
  return privateHistory(branch) ? entry.conditions.branchId === branch.id : purpose !== 'cleanroom';
}

function statusAllowed(purpose: Purpose, entry: Entry, branch: Branch) {
  if (isFact(entry)) return true;
  // Speculation and human information stay in the branch they were written in, whatever their scope.
  const local = entry.conditions.branchId === branch.id &&
    (entry.scope === `branch:${branch.id}` || entry.scope === `worker:${branch.workerId}`);
  if (purpose === 'main') return local && isOperatorInfo(entry);
  if (purpose === 'compaction' || purpose === 'query') return local && entry.status === 'inferred';
  return false;
}

// Another branch's trace is open to a clean room only as the basis of a shared fact it may read now.
function backsShared(reader: Reader, purpose: Purpose, trace: TraceStatus, ctx: GateContext) {
  return (ctx.entries ?? []).some(entry => entry.scope === 'shared_ground_truth' &&
    entry.citations.some(c => c.traceId === trace.id && c.version === trace.version) &&
    admit(reader, purpose, { type: 'entry', entry }, ctx).ok);
}

// A clean room can quote another branch only within shared evidence. Such
// a quote remains dependent on that grant even if its own claim is verified
// and shared. The same restriction applies to foreign inline material.
function borrowed(entry: Entry, ctx: GateContext) {
  const branch = ctx.branches.get(entry.conditions.branchId);
  const origin = ctx.origins?.get(entry.id);
  return (origin ? [...entry.citations, origin] : entry.citations).filter(c => {
    const trace = ctx.traces.get(traceKey(c.traceId, c.version));
    return trace && trace.branchId !== branch?.id && (!branch || privateHistory(branch) || trace.material?.inline);
  });
}

export function hasCitationSupport(reader: Reader, purpose: Purpose, entry: Entry, ctx: GateContext) {
  const needed = borrowed(entry, ctx);
  if (!needed.length) return true;
  const available: TraceCitation[] = [];
  const covered = (c: TraceCitation) => available.some(s => s.traceId === c.traceId && s.version === c.version &&
    s.field === c.field && s.start <= c.start && c.end <= s.end);
  // Start with independent shares and add only claims already supported
  // by those ranges. A cycle without an independent source grants nothing.
  let pending = (ctx.entries ?? []).filter(e => e.id !== entry.id && e.scope === 'shared_ground_truth' &&
    isFact(e) && baseAdmission(reader, purpose, { type: 'entry', entry: e }, ctx).ok)
    .map(e => ({ citations: e.citations, requires: borrowed(e, ctx) }));
  while (pending.length) {
    const size = pending.length;
    pending = pending.filter(({ citations, requires }) => {
      if (!requires.every(covered)) return true;
      available.push(...citations);
      return false;
    });
    if (needed.every(covered)) return true;
    if (pending.length === size) break;
  }
  return false;
}

// The single permission check behind every read path. Order: trial and provenance, reader,
// scope, workspace version, source risk, then status and purpose. Ranking happens only afterwards.
export function admit(reader: Reader, purpose: Purpose, item: Item, ctx: GateContext): Decision {
  const access = baseAdmission(reader, purpose, item, ctx);
  if (!access.ok || purpose === 'audit' || item.type === 'trace') return access;
  return hasCitationSupport(reader, purpose, item.entry, ctx) ? access : { ok: false, reason: 'cleanroom_lineage' };
}

function baseAdmission(reader: Reader, purpose: Purpose, item: Item, ctx: GateContext): Decision {
  const deny = (reason: string): Decision => ({ ok: false, reason });
  const trial = item.type === 'entry' ? item.entry.trialId : item.trace.trialId;
  if (reader.trialId !== ctx.trialId || trial !== ctx.trialId) return deny('foreign_trial');
  const origin = item.type === 'entry' && item.entry.author === 'program' ? ctx.origins?.get(item.entry.id) : undefined;
  const organized = item.type === 'entry' && item.entry.author === 'memory:organize';
  const inputs = organized ? ctx.organizerInputs?.get(item.entry.id) : undefined;
  if (organized && !inputs?.length && purpose !== 'audit') return deny('missing_organizer_input');
  const sources = item.type === 'entry'
    ? (origin ? [...item.entry.citations, origin] : item.entry.citations).map(c => ctx.traces.get(traceKey(c.traceId, c.version)))
    : [item.trace];
  if (sources.some(source => source?.trialId !== ctx.trialId)) return deny('foreign_source');
  if (purpose === 'audit') return ctx.access.identity === 'auditor' ? { ok: true } : deny('audit_grant_required');
  if (inputs?.some(c => {
    const t = ctx.traces.get(traceKey(c.traceId, c.version));
    return !t || t.trialId !== ctx.trialId || t.tainted || t.usageExpired || restricted(t, c.field) ||
      !t.fields[c.field].stored || item.type !== 'entry' || t.branchId !== item.entry.conditions.branchId ||
      t.workspace !== item.entry.conditions.workspace;
  })) return deny('tainted_source');
  const branch = ctx.branches.get(reader.branchId ?? '');
  if (ctx.access.identity !== 'worker' || !branch || branch.workerId !== reader.workerId) return deny('unknown_reader');
  if (item.type === 'trace') {
    if (item.trace.tainted) return deny('tainted');
    if (item.trace.usageExpired && !item.trace.expired) return deny('usage_expired');
    if (item.trace.material?.inline && item.trace.material.inline.delivery !== 'submitted') return deny('not_submitted');
    if (ctx.isolating?.has(item.trace.branchId) && item.trace.branchId !== branch.id) return deny('isolation_pending');
    if (item.trace.workerId !== branch.workerId && !ctx.access.raw) return deny('raw_not_authorized');
    if ((privateHistory(branch) || item.trace.material?.inline) && item.trace.branchId !== branch.id &&
        !backsShared(reader, purpose, item.trace, ctx)) {
      return deny(branch.team && !branch.parent ? 'raw_not_authorized' : 'cleanroom_lineage');
    }
    return item.trace.material?.inline || item.trace.workspace === branch.workspace ? { ok: true } : deny('stale_workspace');
  }
  const { entry } = item;
  if (!inScope(reader, purpose, entry, branch)) return deny('out_of_scope');
  // Until isolation is confirmed nothing from that branch reaches any other branch, clean rooms included.
  if (ctx.isolating?.has(entry.conditions.branchId) && entry.conditions.branchId !== branch.id) return deny('isolation_pending');
  // Workspace versions bind trace evidence; entries citing nothing (human information) do not go stale.
  const bound = sources.some(s => !s?.material?.inline);
  if (bound && ctx.branches.get(entry.conditions.branchId)?.workspace !== entry.conditions.workspace) return deny('stale_workspace');
  if (bound && purpose === 'cleanroom' && branch.workspace !== entry.conditions.workspace) return deny('stale_workspace');
  if (sources.some(source => source!.tainted || source!.withdrawn || source!.expired || source!.usageExpired)) return deny('tainted_source');
  return statusAllowed(purpose, entry, branch) ? { ok: true } : deny('status_not_allowed');
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const bounded = (value: unknown, max: number): value is string =>
  typeof value === 'string' && value.trim().length > 0 && value.length <= max;

function parseCitationInput(input: unknown, allowEmptyQuote: boolean): TraceCitation {
  if (!isObject(input)) throw new Error('Invalid citation');
  const keys = Object.keys(input);
  const expected = ['traceId', 'version', 'field', 'start', 'end', 'quote'];
  if (keys.length !== expected.length || keys.some(k => !expected.includes(k))) throw new Error('Invalid citation');
  const { traceId, version, field, start, end, quote } = input;
  if (!bounded(traceId, 128) || !Number.isSafeInteger(version) || (version as number) < 1 ||
      !FIELD_NAMES.includes(field as never) || !Number.isSafeInteger(start) || !Number.isSafeInteger(end) ||
      typeof quote !== 'string' || (!allowEmptyQuote && !quote) || quote.length > 2000) {
    throw new Error('Invalid citation');
  }
  return { traceId, version: version as number, field: field as TraceCitation['field'],
    start: start as number, end: end as number, quote };
}

export function parseCitation(input: unknown): TraceCitation { return parseCitationInput(input, false); }

// Scrubbed citations from withdrawn or expired traces carry quote === ''; locate checks trace state before accepting them.
export function parseLocateCitation(input: unknown): TraceCitation { return parseCitationInput(input, true); }

export type Proposal = {
  kind: Kind; topic: string; assertion: string | null; citations: TraceCitation[];
  scope: 'branch' | 'worker'; appliesTo: string | null; reopenWhen: string | null;
  submission: { id: string; digest: string } | null;
};
const PROPOSAL_KEYS = ['kind', 'topic', 'assertion', 'citations', 'scope', 'appliesTo', 'reopenWhen', 'submission'];

// propose_note input. Status, author and shared scope are never caller-controlled.
export function parseProposal(input: unknown): Proposal {
  if (!isObject(input)) throw new Error('Invalid proposal');
  for (const key of Object.keys(input)) if (!PROPOSAL_KEYS.includes(key)) throw new Error('Proposal cannot set ' + key);
  const { kind, topic, assertion, citations = [], scope = 'branch', appliesTo = null, reopenWhen = null, submission = null } = input;
  if (!KINDS.includes(kind as Kind) || !bounded(topic, 200)) throw new Error('Invalid proposal');
  if (scope !== 'branch' && scope !== 'worker') throw new Error('Proposals are limited to the current branch or worker');
  if (!Array.isArray(citations) || citations.length > 16) throw new Error('Invalid proposal citations');
  if ((appliesTo !== null && !bounded(appliesTo, 500)) || (reopenWhen !== null && !bounded(reopenWhen, 500))) {
    throw new Error('Invalid proposal conditions');
  }
  const proposal: Proposal = {
    kind: kind as Kind, topic, assertion: null, citations: citations.map(parseCitation), scope,
    appliesTo: appliesTo as string | null, reopenWhen: reopenWhen as string | null, submission: null,
  };
  if (kind === 'candidate_flag') {
    // Only a submission reference and digest; the candidate itself never enters the ledger.
    if (assertion !== undefined || !isObject(submission) || !bounded(submission.id, 128) ||
        typeof submission.digest !== 'string' || !/^[0-9a-f]{64}$/.test(submission.digest)) {
      throw new Error('candidate_flag takes a submission reference and digest, not the candidate');
    }
    return { ...proposal, submission: { id: submission.id, digest: submission.digest },
      assertion: `已提交候选（引用 ${submission.id}）` };
  }
  if (submission !== null || !bounded(assertion, 2000)) throw new Error('Invalid proposal assertion');
  if (kind === 'ruled_out' && (!proposal.citations.length || !proposal.appliesTo || !proposal.reopenWhen)) {
    throw new Error('ruled_out needs evidence, a scope and a reopen condition; record attempt_failed instead');
  }
  return { ...proposal, assertion };
}
