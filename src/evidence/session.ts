import { observationRanges } from './regions.js';
import type { FileTool } from '../runtime/work-policy.js';
import { MAX_FIELD_BYTES, withinCapture, type SettledToolExecution } from './capture.js';
import { intentFacts } from './intents.js';
import { omitted, organizerReply, semanticReply, semanticSnapshot } from './experiments.js';
import { CHANNEL_KINDS, parseCitation, traceKey, type Entry, type Reader } from './ledger.js';
import { inlineRange, retention, type History, type HistoryFilter, type Inline, type RetentionPolicy } from './materials.js';
import { EvidenceStore, type Receipt, type Revision, type ReadDeadline } from './store.js';
import { byteLength, byteSpan, PAGE_BYTES, sliceBytes, type TraceCitation } from './traces.js';
import { DEFAULT_BUDGET, estimateTokens, type LivingBrief } from './views.js';

export type MemoryPurpose = 'review' | 'organize' | 'semantic';
export type ReviewLimit = { maxMicros: number; authorized: () => boolean };
export type MemoryOptions = RetentionPolicy & {
  trialId: string; jobId: string; workerId: string; branchId: string; workspace: string; runId: string;
  parent?: string; now?: () => number; active: () => boolean; readerId?: string; grantId?: string;
  sourcePolicies?: Readonly<Record<string, RetentionPolicy>>;
  memoryAgent?: boolean; intentView?: boolean; organize?: boolean; semantic?: boolean; wordHits?: boolean|'scoped';
  semanticHints?: boolean;
  teamRevision?:()=>number;
  work?: { book: import('../runtime/ledger.js').Ledger; binding: import('../runtime/ledger.js').Binding };
  regional?: boolean; alreadyVisible?: (hit: TraceCitation, inline: boolean) => boolean;
  queryRoom?: (brief: string) => number; rangeReads?: boolean; simulated?: boolean; deadline?: number;
  call?: (purpose: MemoryPurpose, action: string, value: unknown, versions: string[], signal: AbortSignal,
    limit?: ReviewLimit, protectInput?: number) => Promise<unknown>;
};
type Tool = 'propose_note' | 'ask_memory' | 'read_trace';
type Submission = 'submitted' | 'unknown' | 'unsent';
type Capture = {
  tool?: 'run_command' | 'inherit_work' | FileTool; staged?: boolean;
  name: string; version: string; versions?: string[]; args: unknown; result: string;
  exit: 'success' | 'error'; durationMs?: number;
};
type Ref = Pick<TraceCitation, 'traceId' | 'version'>;
type Response = Omit<Receipt, 'name' | 'review'> & { body: object };

const revision = ({ id, rev }: Revision) => ({ id, rev });
function briefText(brief: LivingBrief, budget: number) {
  return brief.tokens <= budget && (brief.entries.length || brief.intents?.length || brief.notices.length || brief.omitted || brief.pendingReviews)
    ? brief.text : '';
}

const wireSize = (text: string) => byteLength(JSON.stringify(text)) - 2;

// Fit each excerpt together with the first occurrence of its source. Never
// send a partial result without the marker, or a source with no delivered hit.
function partialResult(found: History, replay: Receipt | null, limit: number, room: number, intents: boolean): Response {
  const key = (r: Ref) => traceKey(r.traceId, r.version);
  const range = (r: Receipt['traces'][number]) => JSON.stringify([key(r),r.field,r.start,r.end]);
  const prior = replay && new Map(replay.traces.map((r,i) => [r.metadataOnly ? key(r) : range(r),i]));
  const sources = new Map(found.attempts.filter(a => !prior || prior.has(key(a))).map(a => [key(a),a]));
  // Multiple authorized windows may contain the very same excerpt.
  const unique = new Map<string, TraceCitation>();
  for (const c of found.slices) {
    const id = range(c);
    if (!prior || prior.has(id) && sources.has(key(c))) unique.set(id,c);
  }
  const candidates = [...unique.values()];
  if (prior) candidates.sort((a,b) => prior.get(range(a))! - prior.get(range(b))!);
  const attempts: History['attempts'] = [], slices: TraceCitation[] = [];
  const used = new Set<string>();
  // Another shared excerpt can keep a trace visible after its old hit
  // disappears. Count only surviving pairs, dropping stale omission totals.
  const total = candidates.length + (prior ? new Set(candidates.map(key)).size : sources.size);
  const omitted = total + (replay?.partialTerms && total === replay.traces.length ? replay.partialTerms.omitted : 0);
  const body = { entries: [], slices, attempts, omitted, status: 'found', match: 'partial_terms',
    ...(intents && { intents: [] }) };
  const header = JSON.stringify(body);
  let bytes = MAX_FIELD_BYTES - byteLength(header);
  let wire = room - wireSize(header);
  for (const c of candidates.slice(0,limit)) {
    const source = sources.get(key(c))!;
    const first = !used.has(key(c));
    const left = body.omitted - 1 - Number(first);
    const delta = Number(slices.length > 0) + Number(first && attempts.length > 0) +
      String(left).length - String(body.omitted).length;
    const json = JSON.stringify(c) + (first ? JSON.stringify(source) : '');
    const n = byteLength(json) + delta, cost = wireSize(json) + delta;
    if (n > bytes || cost > wire) continue;
    bytes -= n;
    wire -= cost;
    body.omitted = left;
    slices.push(c);
    if (first) { used.add(key(c)); attempts.push(source); }
  }
  let output: object = body;
  if (!slices.length) {
    const status = omitted ? 'omitted' : 'no_visible_match';
    output = { entries: [], slices, attempts, omitted, status, ...(intents && { intents: [] }) };
    if (wireSize(JSON.stringify(output)) > room) output = { status };
    if (wireSize(JSON.stringify(output)) > room) throw new Error('No memory reply space');
  }
  return { body: output, partialTerms: { omitted: body.omitted }, entries: [],
    traces: [...slices, ...attempts.map(({ traceId, version }) => ({
      traceId, version, field: 'result' as const, metadataOnly: true as const,
    }))] };
}

// Only a lower bound for sizing, never a generated answer or a citation.
// Nonempty text and quote each require at least one byte. A conflict
// requires at least two answers and therefore cannot have a smaller cost.
function answerFits(local: Response, room: number, slices: TraceCitation[]) {
  const header = JSON.stringify({ ...local.body, answers: [], conflict: false, omittedAnswers: 0 });
  const bytes = MAX_FIELD_BYTES - byteLength(header) - 2;
  const wire = room - wireSize(header) - 2;
  return slices.some(({traceId, version, field, start}) => {
    const minimal = JSON.stringify({ text: '', status: 'inferred',
      citations: [{ traceId, version, field, start, end: start + 1, quote: '' }] });
    return byteLength(minimal) <= bytes && wireSize(minimal) <= wire;
  });
}

// Keep the local reply first. Charge the complete envelope once, then each
// whole answer with its citations, before registering anything for delivery.
function semanticResult(local: Response, room: number, result: string | ReturnType<typeof semanticReply>, limit = Infinity): Response {
  const fits = (json: string) => byteLength(json) <= MAX_FIELD_BYTES && wireSize(json) <= room;
  const annotate = (extra: object) => {
    const body = { ...local.body, ...extra };
    if (fits(JSON.stringify(body))) return { ...local, body };
    // Empty optional views may make room for a warning without dropping a hit.
    const compact = Object.fromEntries(Object.entries(body).filter(([key, value]) =>
      !((key === 'intents' || key === 'work') && Array.isArray(value) && !value.length)));
    return fits(JSON.stringify(compact)) ? { ...local, body: compact } : local;
  };
  if (typeof result === 'string') return annotate({ limitation: result });
  const { conflict } = result;
  const total = result.answers.length;
  const answers: typeof result.answers = [];
  const body = { ...local.body, answers, conflict, omittedAnswers: total };
  const header = JSON.stringify(body);
  let bytes = MAX_FIELD_BYTES - byteLength(header);
  let wire = room - wireSize(header);
  if (bytes < 0 || wire < 0) return annotate({ omittedAnswers: total });
  for (let i = 0; i < Math.min(limit, total); i++) {
    const item = result.answers[i]!;
    const json = JSON.stringify(item);
    // A comma between answers and any change in the omission count are ASCII.
    const left = total - answers.length;
    const delta = Number(answers.length > 0) + String(left - 1).length - String(left).length;
    const size = byteLength(json) + delta;
    if (size > bytes) continue;
    const cost = wireSize(json) + delta;
    if (cost > wire) continue;
    bytes -= size;
    wire -= cost;
    answers.push(item);
  }
  if (conflict && answers.length !== total) answers.length = 0;
  body.omittedAnswers = total - answers.length;
  return { ...local, body, traces: [...local.traces, ...answers.flatMap(a => a.citations)] };
}

function object(value: unknown, permitted?: string[]): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      permitted && Object.keys(value).some(k => !permitted.includes(k))) throw new Error('Invalid memory input');
  return value as Record<string, unknown>;
}

function filterInput(input: unknown): HistoryFilter {
  const fields = object(input, ['query', 'id', 'name', 'version', 'topic', 'limit']);
  for (const [key, value] of Object.entries(fields)) {
    if (key === 'limit' ? !Number.isSafeInteger(value) || Number(value) < 1 :
      typeof value !== 'string' || !value.trim() || value.length > 2000) throw new Error('Invalid query');
  }
  return fields;
}

// A bound facade over the one Job ledger. The injected transport is the only
// path to a model and controls authorization, shared reservations and aborts.
export class SolverMemory {
  readonly reader: Reader;
  readonly #clock: () => number;
  readonly #lifetime = new AbortController();
  #timer?: NodeJS.Timeout;
  #deadline: number | null = null;

  constructor(readonly store: EvidenceStore, readonly options: MemoryOptions) {
    const { trialId, workerId, branchId, runId, readerId, grantId } = options;
    this.reader = Object.freeze({ trialId, workerId, branchId, id: readerId ?? 'solver:' + branchId, ...(grantId && { grantId }) });
    this.#clock = options.now ?? Date.now;
    retention(this.#clock(), [options]);
    store.registerTrial(options);
    store.registerBranch(options);
    store.bindRun({ trialId, branchId, runId, agentSessionId: branchId });
    this.#cleanup();
  }

  #policy(versions: string[]) {
    const policies = this.options.sourcePolicies;
    return retention(this.#clock(), [this.options, ...(!policies ? [] : versions.map(v =>
      Object.hasOwn(policies, v) ? policies[v]! : {}))]);
  }

  #schedule() {
    const deadline = this.store.nextExpiry(this.options.trialId);
    if (this.#deadline === deadline) return;
    clearTimeout(this.#timer);
    this.#deadline = deadline;
    if (deadline === null) return;
    // Node timers take signed 32-bit milliseconds. Recompute a distant
    // deadline at that boundary. There is no polling task.
    this.#timer = setTimeout(() => {
      this.#deadline = null;
      try { this.#cleanup(); } catch { this.#deadline = this.#clock(); }
    }, Math.min(2 ** 31 - 1, Math.max(1, deadline - this.#clock()))).unref();
  }

  #cleanup() {
    this.store.purgeExpired(this.options.trialId);
    this.#schedule();
  }

  isolated(expired?:()=>void) {
    if (this.#deadline !== null && this.#clock() >= this.#deadline) this.#cleanup();
    const w = this.options.work;
    let deadline=false;
    if(w && !this.store.workReadable(this.reader,w.book,w.binding,expired && (()=>{deadline=true;}),
        this.options.teamRevision?.())){
      // Still inaccessible. A genuine isolation has priority over the clock.
      if(deadline && !this.store.isolationPending(this.options.trialId,this.options.branchId))expired?.();
      return true;
    }
    return this.store.isolationPending(this.options.trialId, this.options.branchId);
  }

  isolationReasons() {
    const { trialId, branchId } = this.options;
    if (!this.isolated()) return [];
    return [...new Set(this.store.isolation(trialId).filter(i => i.branchId === branchId && i.confirmedAt === null)
      .map(i => i.reason))];
  }

  #indexed() {
    const w = this.options.work;
    if (!w || !w.book.state(w.binding.job).plan.workIndex) return false;
    if (!w.book.active(w.binding).ok || !w.book.verifyWork(w.binding)) throw new Error('Work unavailable');
    return true;
  }

  workGoal(input: unknown, currentBoardGoal?: (ref: Revision) => boolean) {
    if (!this.#indexed() || !this.options.intentView || !input || typeof input !== 'object') return;
    const ref = input as Revision;
    const goal = this.store.intents(this.reader).find(i => i.id === ref.id && i.rev === ref.rev);
    if (goal && ['open', 'testing'].includes(goal.state)) return revision(goal);
    if (!goal && currentBoardGoal && typeof ref.id === 'string' && Number.isSafeInteger(ref.rev) && ref.rev > 0 &&
        !this.#lifetime.signal.aborted && this.options.active() && !this.isolated() &&
        this.store.hasTeamCheckpoint(this.reader.trialId) && currentBoardGoal(revision(ref))) {
      return { ...revision(ref), boardGoal: true as const };
    }
  }

  reconcileWork(action?: string) {
    const w = this.options.work;
    if (!w) throw new Error('No work binding');
    this.store.reconcileWork(this.reader, w.book, w.binding, action);
  }

  validHistory(outputs: readonly string[], briefs: readonly string[], pending?: string,clock?:ReadDeadline) {
    return !this.#lifetime.signal.aborted && this.store.validHistory(this.reader, outputs, briefs, pending,clock,
      this.options.teamRevision?.());
  }

  validOutput(action: string) {
    return !this.#lifetime.signal.aborted && this.store.validOutput(this.reader, action);
  }

  validBrief(id: string, historical = false) {
    return !this.#lifetime.signal.aborted && this.store.validBrief(this.reader, id, historical);
  }

  canRebuild(versions: string[]) {
    const known = ['tainted_trace', 'basis_withdrawn', 'usage_expired', 'access_revoked'];
    return !this.#lifetime.signal.aborted && this.isolationReasons().every(reason => known.includes(reason)) &&
      this.store.canRebuild(this.reader, versions);
  }

  #active(signal?: AbortSignal) {
    this.#lifetime.signal.throwIfAborted();
    signal?.throwIfAborted();
    if (!this.options.active() || this.isolated()) throw new Error('Inactive memory binding');
  }

  #signal(signal?: AbortSignal) {
    return signal ? AbortSignal.any([signal, this.#lifetime.signal]) : this.#lifetime.signal;
  }

  versions(refs?: readonly Ref[]) {
    return this.store.versions(this.reader, refs);
  }

  inline(requestId: string, parts: Inline[], status: Submission) {
    const records = parts.map(part => {
      const policy = this.#policy([part.version]);
      const { material, field } = inlineRange(part, requestId, status, policy);
      return this.store.putInline(this.reader, material, field, policy);
    });
    this.#schedule();
    return records;
  }

  capture(action: string, input: Capture): Ref {
    this.#active();
    const { runId, branchId, trialId } = this.options;
    const versions = [...new Set(input.versions ?? [input.version])];
    const policy = this.#policy(versions);
    const execution: SettledToolExecution = {
      runId, agentSessionId: branchId, toolCallId: action, toolName: input.tool ?? 'ctf_material', role: 'main', position: action,
      status: 'settled', ...(input.durationMs !== undefined && { durationMs: input.durationMs }),
      arguments: { kind: 'json', value: input.args },
      result: { effect: input.staged ? 'unknown' : 'none', displayed: input.result, outcome: input.exit === 'success'
        ? { status: 'success', content: [{ type: 'text', text: input.result }] }
        : { status: 'error', error: { message: input.result, code: 'read_error' } } },
    };
    const material = { name: input.name, version: input.version, versions, authorization: policy.authorization };
    const ref = withinCapture(execution, this.options.active, { [execution.toolName]: policy.fields }, read => {
      const snapshot = read(runId, branchId, action);
      if (!snapshot) throw new Error('Tool snapshot unavailable');
      const source = this.store.putSnapshot({ trialId, branchId }, snapshot, { ...policy, material });
      const field = snapshot.fields.result;
      if (field.state === 'stored' && !(input.staged && input.tool !== 'run_command')) {
        const ranges = observationRanges(field.text, field.truncated, !!this.options.regional);
        for (const span of ranges) {
          const c = { traceId: source.traceId, version: source.version, field: 'result', ...span };
          const observation = this.store.observe(trialId, c);
          // One failed action, even when more than one excerpt is useful.
          if (input.exit === 'error' && source.fresh && span === ranges.at(-1)) this.store.propose(this.reader, {
            kind: 'attempt_failed', topic: observation.topic, assertion: input.tool ? '本次执行失败' : '本次读取失败', citations: [c],
            appliesTo: input.name + '@' + input.version,
          });
        }
      }
      return { traceId: source.traceId, version: source.version };
    });
    this.#schedule();
    return ref;
  }

  #versions(entries: Revision[], traces: Ref[], intents: Revision[] = []) {
    const facts = intents.flatMap(ref => {
      const intent = this.store.intents(this.reader, 'query', true).find(i => i.id === ref.id && i.rev === ref.rev);
      if (!intent) throw new Error('Stale intent revision');
      return intentFacts(intent);
    });
    return this.store.versions(this.reader, traces, [...entries, ...facts]);
  }

  // Only the controller can submit a contested revision. Solver tools do
  // not authorize a dispute or gain read access to a withdrawn assertion.
  async reviewConflict(ref: Revision, signal?: AbortSignal, limit?: ReviewLimit) {
    return !!await this.#review(ref, this.#signal(signal), 'conflict', limit);
  }

  async #review(ref: Revision, signal: AbortSignal, trigger: 'assess' | 'conflict' = 'assess', limit?: ReviewLimit,
    protectInput?:number) {
    const { call, trialId, branchId, memoryAgent, deadline = Number.MAX_SAFE_INTEGER } = this.options;
    if (!call || memoryAgent === false || !this.options.active() || signal.aborted || this.isolated()) return;
    if (deadline <= this.#clock() || (limit && !limit.authorized())) return;
    if (trigger === 'conflict') {
      if (!this.store.reviewableConflict(this.reader, ref)) return;
    } else {
      const entry = this.store.entry(this.reader, 'query', ref.id);
      if (!entry || entry.rev !== ref.rev || entry.status !== 'inferred' || CHANNEL_KINDS.includes(entry.kind) ||
          entry.conditions.branchId !== branchId || !entry.citations.length) return;
    }
    const reviewer = 'independent:review';
    const { request } = this.store.openReview({
      trialId, entryId: ref.id, rev: ref.rev, trigger, requester: this.reader.id, reviewer,
      timeoutMs: deadline - this.#clock(), skip: null,
    });
    if (request.state !== 'pending') return;
    const { pkg, versions } = this.store.beginReview(trialId, request.id);
    if (!pkg) return;
    const original = limit && { reader: this.reader, ...structuredClone({ pkg, versions }) };
    let answer;
    try {
      const scope = limit && original && { maxMicros: limit.maxMicros,
        authorized: () => limit.authorized() && this.store.validConflict(original) };
      answer = object(await call('review', request.id, pkg, versions, signal, scope, protectInput));
      this.#active(signal);
      if (scope && !scope.authorized()) throw new Error('Review authority lost');
    } catch {
      this.store.abortReview(trialId, request.id, this.#clock() >= deadline ? 'timed_out' : 'failed', 'unavailable');
      return;
    }
    const result = this.store.finishReview(trialId, request.id, {
      reviewer, simulated: this.options.simulated ?? true, verdict: answer.verdict, basis: answer.basis, citations: answer.citations,
    }, original);
    return result.state === 'reviewed' && result.outcome?.ignored === null;
  }

  async #propose(action: string, input: Record<string, unknown>, signal: AbortSignal, replay: Receipt | null): Promise<Response> {
    if (input.kind === 'intent') {
      if (!this.options.intentView) throw new Error('Unknown proposal');
      const intent = replay ? this.store.intents(this.reader, 'query', true).find(i => i.action === action)
        : this.store.writeIntent(this.reader, action, input);
      if (!intent) throw new Error('Stale intent proposal');
      return { body: { ...revision(intent), status: intent.status, state: intent.state },
        entries: [], traces: [], intents: [revision(intent)] };
    }
    let entry: Entry;
    if (replay) {
      const ref = replay.entries[0];
      const old = ref && this.store.entry(this.reader, 'query', ref.id);
      if (!old || old.rev !== ref.rev) throw new Error('Stale proposal');
      entry = old;
    } else if (input.kind === 'observe') {
      object(input, ['kind', 'citation']);
      const raw = object(input.citation);
      const { name, version, ...range } = raw;
      const citation = typeof name === 'string' && typeof version === 'string'
        ? this.store.inlineCitation(this.reader, name, version, range) : parseCitation(raw);
      const trace = this.store.source(this.reader, 'query', citation.traceId, citation.version);
      if (!trace || trace.branchId !== this.reader.branchId || !this.store.locate(this.reader, 'query', citation).ok) {
        throw new Error('Observation requires current branch evidence');
      }
      entry = this.store.observe(this.reader.trialId, citation);
    } else {
      const { verify, ...note } = input;
      if (verify !== undefined && typeof verify !== 'boolean') throw new Error('Invalid verification request');
      entry = this.store.propose(this.reader, note);
      if (verify) {
        await this.#review(entry, signal);
        const current = this.store.entry(this.reader, 'query', entry.id);
        if (!current) throw new Error('Proposal unavailable');
        entry = current;
      }
    }
    const ref = revision(entry);
    if (input.verify === true && entry.status === 'inferred') {
      const request = this.store.reviews(this.reader.trialId).find(r => r.entryId === entry.id && r.rev === entry.rev);
      const review = request ? { state: request.state, reason: request.reason ?? request.outcome?.verdict ?? 'pending' } :
        { state: 'skipped', reason: this.options.memoryAgent === false ? 'memory_agent_disabled' :
          !entry.citations.length ? 'basis_missing' : 'unavailable' };
      return { body: { ...ref, status: entry.status, review }, entries: [ref], traces: [] };
    }
    return { body: { ...ref, status: entry.status }, entries: [ref], traces: [] };
  }

  #queryRoom() {
    if (!this.options.queryRoom) return Infinity;
    const view = { intentView: !!this.options.intentView, workIndex: this.#indexed() };
    const brief = this.store.render(this.reader, 'compaction', view);
    const room = this.options.queryRoom(brief.text);
    if (this.options.wordHits !== 'scoped') return room;
    // The next main turn can downsize its optional brief before paginating.
    // When the full brief consumes over half the remaining bytes, try an
    // even split at the loop's four bytes/token and remeasure the actual text.
    const free = this.options.queryRoom('');
    if (!Number.isFinite(free) || free <= 0 || room >= free / 2) return room;
    const budget = Math.min(DEFAULT_BUDGET, Math.floor(free / 8));
    if (budget < 64) return room;
    const small = this.store.render(this.reader, 'main', { ...view, budget });
    const text = briefText(small, budget);
    if (JSON.stringify(small.notices) !== JSON.stringify(brief.notices)) return room;
    if (!text) {
      // A genuinely empty increment has no outgoing message. A brief that
      // failed to fit must never be priced as empty.
      return small.entries.length || small.intents?.length || small.notices.length || small.omitted ||
        small.pendingReviews ? room : free;
    }
    return Math.max(room, this.options.queryRoom(text));
  }

  #query(input: unknown, replay: Receipt | null, semanticRoom?: number, wordHits: MemoryOptions['wordHits'] = false): Response {
    const filter = filterInput(input);
    // Replay checks the original pointers against today's authorized windows.
    // A newly added exact hit must not replace or expand the registered reply.
    if (replay?.partialTerms) {
      if (!wordHits) throw new Error('Partial query unavailable');
      const room = semanticRoom ?? this.#queryRoom();
      const original = wordHits === 'scoped' && filter.id
        ? this.store.history(this.reader, { id: filter.id }, { pinTrace: true })
        : this.store.history(this.reader, {}, { onlyTraces: replay.traces });
      return partialResult(original, replay, filter.limit ?? Infinity, room, !!this.options.intentView);
    }
    // The source restriction also applies to literal matches and semantic
    // fallbacks. Partial terms are local excerpts, never semantic answers.
    const found = this.store.history(this.reader, filter, {
      wordHits: replay ? false : wordHits, pinTrace: this.options.wordHits === 'scoped',
    });
    const visible = this.options.intentView ? this.store.intents(this.reader) : [];
    const intentHit = (i: typeof visible[number]) =>
      !filter.query || [i.goal, i.condition, i.method].some(s => s?.includes(filter.query!));
    if (found.match === 'partial_terms') {
      if (!visible.some(i => (!filter.id || i.id === filter.id) && intentHit(i))) return partialResult(found, null, filter.limit ?? Infinity,
        semanticRoom ?? this.#queryRoom(), !!this.options.intentView);
      found.slices = [];
      found.attempts = [];
    }
    const target = visible.find(i => i.id === filter.id);
    if (target) {
      for (const ref of intentFacts(target)) {
        const group = this.store.history(this.reader, { ...filter, id: ref.id });
        found.entries.push(...group.entries);
        found.attempts.push(...group.attempts.filter(a => !found.attempts.some(t => t.traceId === a.traceId && t.version === a.version)));
        found.slices.push(...group.slices.filter(c => !found.slices.some(s => JSON.stringify(c) === JSON.stringify(s))));
      }
    }
    const limit = filter.limit ?? Infinity;
    // Bound both the tool's JSON and the escaped string on the wire.
    // Never trim an already registered reply or split an evidence item.
    let room = semanticRoom ?? this.#queryRoom();
    const indexed = this.#indexed() && !!filter.id && Object.keys(filter).every(k => k === 'id' || k === 'limit');
    const related = indexed ? this.store.workFor(this.reader, filter.id!) : [];
    const total = related.length + found.entries.length + found.slices.length + found.attempts.length + visible.length;
    let size = 0;
    if (Number.isFinite(room) || semanticRoom !== undefined) {
      const envelope = JSON.stringify({
        entries: [], slices: [], attempts: [], ...(indexed && { work: [] }), omitted: total, status: 'no_visible_match',
        ...(this.options.intentView && { intents: [] }),
      });
      room -= wireSize(envelope);
      if (semanticRoom !== undefined) {
        if (room < 0) {
          const body = { status: 'omitted' };
          if (wireSize(JSON.stringify(body)) > semanticRoom) throw new Error('No memory reply space');
          return { body, entries: [], traces: [] };
        }
        size = byteLength(envelope);
      }
    }
    const fits = (item: object) => {
      const json = JSON.stringify(item);
      const n = byteLength(json) + 1;
      if (size + n > MAX_FIELD_BYTES) return false;
      if (Number.isFinite(room)) {
        const cost = wireSize(json) + 1;
        if (cost > room) return false;
        room -= cost;
      }
      size += n;
      return true;
    };
    const permitted = (t: Ref | TraceCitation) => !replay || replay.traces.some(r =>
      r.traceId === t.traceId && r.version === t.version && ('field' in t ?
        r.field === t.field && r.start === t.start && r.end === t.end : r.metadataOnly));
    const matching = visible.filter(i => {
      if (replay && !replay.intents?.some(r => r.id === i.id && r.rev === i.rev)) return false;
      const linked = intentFacts(i).some(r => found.entries.some(e => r.id === e.id && r.rev === e.rev));
      if ((filter.name || filter.version || filter.topic) && !linked) return false;
      if (filter.id && i.id !== filter.id && (target || !linked)) return false;
      return linked || intentHit(i);
    });
    // On an explicit ID lookup the goal itself is the requested item.
    // Reserve it before the evidence excerpts, without bypassing filters.
    const selected = matching.slice(0, limit);
    const exact = target && selected.includes(target) && fits(target) ? [target] : [];
    const work = related.filter(r => permitted(r) && (!r.index?.goal || !replay ||
      (r.index.boardGoal ? replay.boardWork?.includes(r.action) :
        replay.intents?.some(i => i.id === r.index!.goal!.id && i.rev === r.index!.goal!.rev)))).slice(0, limit).filter(fits);
    const boardWork = work.filter(r => r.index?.boardGoal).map(r => r.action);
    const entries = found.entries.filter(e => !replay || replay.entries.some(r => r.id === e.id && r.rev === e.rev))
      .slice(0, limit).filter(fits);
    let candidates = found.slices.filter(permitted);
    const sources = found.attempts.filter(permitted);
    const visibleNow = this.options.alreadyVisible;
    // Only broad recall changes. Explicit source, topic, version, ID and
    // replay preserve their original contract. Never hide all matches.
    let preferred: Set<string> | undefined;
    if (visibleNow && !replay && filter.query && !filter.id && !filter.topic && !filter.name && !filter.version) {
      const inline = new Set(sources.filter(a => a.source === 'inline').map(a => a.traceId));
      const missing = candidates.filter(c => !visibleNow(c, inline.has(c.traceId)));
      if (missing.length && missing.length < candidates.length) {
        preferred = new Set(missing.map(c => JSON.stringify([c.traceId,c.version])));
        candidates = missing;
      }
    }
    let slices = candidates.slice(0, limit).filter(fits);
    if (preferred && !slices.length) {
      slices = found.slices.filter(permitted).slice(0, limit).filter(fits);
    } else if (preferred) {
      const rank = (a:Ref) => Number(!preferred.has(JSON.stringify([a.traceId,a.version])));
      sources.sort((a,b) => rank(a)-rank(b));
    } else if (replay && visibleNow) {
      const order = new Map(replay.traces.filter(t => t.metadataOnly).map((t,i) => [t.traceId,i]));
      sources.sort((a,b) => order.get(a.traceId)! - order.get(b.traceId)!);
    }
    const attempts = sources.slice(0, limit).filter(fits);
    const intents = target ? exact : selected.filter(fits);
    const count = work.length + entries.length + slices.length + attempts.length + intents.length;
    const omitted = related.length + found.entries.length + found.slices.length + found.attempts.length + matching.length - count;
    return {
      body: { entries, slices, attempts, ...(indexed && { work }), omitted, status: count ? 'found' : omitted ? 'omitted' : 'no_visible_match',
        ...(this.options.intentView && { intents }) },
      ...(boardWork.length && { boardWork }),
      ...(this.options.intentView && { intents: [...intents.map(revision),
        ...work.flatMap(r => r.index?.goal && !r.index.boardGoal ? [r.index.goal] : [])] }),
      entries: entries.map(revision), traces: [...slices, ...[...attempts, ...work].map(t => ({
        traceId: t.traceId, version: t.version, field: 'result' as const, metadataOnly: true as const,
      }))],
    };
  }

  #read(input: Record<string, unknown>, replay: Receipt | null): Response {
    if (this.options.rangeReads && !Object.hasOwn(input, 'quote')) {
      const { traceId, version, field, start, end } = object(input, ['traceId', 'version', 'field', 'start', 'end']);
      if (typeof traceId !== 'string' || typeof version !== 'number' || !Number.isSafeInteger(version) || version < 1 ||
          field !== 'result' || typeof start !== 'number' || typeof end !== 'number' ||
          !Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || end <= start || end - start > PAGE_BYTES) {
        throw new Error('Invalid page');
      }
      const trace = this.store.trace(this.reader, 'query', traceId, version);
      if (!trace || trace.branchId !== this.reader.branchId || !['run_command', 'ctf_material'].includes(trace.tool)) {
        throw new Error('Page unavailable');
      }
      const ref = { traceId, version, field: 'result' as const };
      const source = this.store.readTrace(this.reader, 'query', ref);
      if (source.status !== 'ok' || end > byteLength(source.text)) throw new Error('Page unavailable');
      const page = byteSpan(Buffer.from(source.text), start, end);
      const range = { ...ref, start: page.start, end: page.end };
      const old = replay?.traces[0];
      if (!page.text || (replay && (!old || old.traceId !== traceId || old.version !== version ||
          old.field !== field || old.start !== page.start || old.end !== page.end))) throw new Error('Invalid page');
      return { body: { ...source, ...range, text: page.text }, entries: [], traces: [range] };
    }
    const c = parseCitation(input);
    if (!this.store.locate(this.reader, 'query', c).ok) throw new Error('Citation not readable');
    const result = this.store.readTrace(this.reader, 'query', c);
    if (result.status !== 'ok') throw new Error('Citation not readable');
    // Both sides of the quote are disclosed. Bind them to the receipt so a
    // narrower grant invalidates the old output and a wider grant never
    // expands this action on replay.
    const start = c.start - byteLength(result.before ?? '');
    const end = c.end + byteLength(result.after ?? '');
    if (replay) {
      const old = replay.traces[0];
      if (!old || old.traceId !== c.traceId || old.version !== c.version || old.field !== c.field ||
          old.start === undefined || old.start > c.start || old.end === undefined || old.end < c.end) {
        throw new Error('Missing read receipt');
      }
      if (old.start > start) result.before = sliceBytes(result.before ?? '', old.start - start, c.start - start) ?? '';
      if (old.end < end) result.after = sliceBytes(result.after ?? '', 0, old.end - c.end) ?? '';
    }
    return { body: result, entries: [], traces: [{ traceId: c.traceId, version: c.version, field: c.field, start, end }] };
  }

  async #ask(action: string, input: Record<string, unknown>, replay: Receipt | null, signal: AbortSignal): Promise<Response> {
    if (!Object.hasOwn(input, 'semantic')) return this.#query(input, replay, undefined, this.options.wordHits);
    const { semantic, ...raw } = input;
    if (!this.options.semantic || this.options.memoryAgent === false || typeof semantic !== 'boolean') {
      throw new Error('Semantic lookup unavailable');
    }
    const { query, ...scope } = filterInput(raw);
    if (!semantic) return this.#query(raw, replay);
    if (!query) throw new Error('Semantic lookup needs an explicit question');
    const broad = !(scope.name || scope.version || scope.id || scope.topic);
    const hints = broad && this.options.semanticHints === true && this.options.wordHits === 'scoped';
    const room = this.#queryRoom();
    const localHints = () => {
      const local = this.#query(raw, replay, room, 'scoped');
      return local.partialTerms && local.traces.length ? semanticResult(local, room, 'specify_source') : local;
    };
    // The delivered pointers, not today's source count or new hits, govern replay.
    if (hints && replay?.partialTerms) return localHints();
    const exact = this.#query(raw, replay, room);
    if (exact.entries.length || exact.traces.length || exact.intents?.length ||
        'status' in exact.body && exact.body.status === 'omitted') return exact;
    const candidates = this.store.history(this.reader, scope, { pinTrace: this.options.wordHits === 'scoped' });
    if (broad) {
      const versions = new Set(candidates.attempts.map(t => t.materialVersion)).size;
      if (versions !== 1) return hints && versions > 1 && !replay ? localHints() : exact;
    }
    const packet = semanticSnapshot(query, candidates);
    if (!packet.slices.length) return exact;
    const finish = (result: string | ReturnType<typeof semanticReply>) => {
      const room = this.#queryRoom();
      return semanticResult(this.#query(scope, replay, room), room, result, scope.limit);
    };
    const { call } = this.options;
    if (this.options.wordHits === 'scoped' && !replay && call) {
      const room = this.#queryRoom();
      const local = this.#query(scope, null, room);
      if (!answerFits(local, room, packet.slices)) return semanticResult(local, room, 'answer_space');
    }
    if (replay || !call || !this.store.claim(this.reader, 'semantic', action, packet).fresh) return finish('local_only');
    let answer;
    try {
      answer = await call('semantic', action, structuredClone(packet), this.#versions(packet.entries, packet.slices), signal);
    } catch {
      this.store.finishAuxiliary(this.reader, 'semantic', action, 'unavailable');
      this.#active(signal);
      return finish('unavailable');
    }
    this.#active(signal);
    let verified;
    try {
      if (packet.entries.some(e => this.store.entry(this.reader, 'query', e.id)?.rev !== e.rev) ||
          packet.slices.some(c => !this.store.locate(this.reader, 'query', c).ok)) throw new Error('Stale evidence');
      verified = semanticReply(answer, packet, this);
    } catch {
      this.store.finishAuxiliary(this.reader, 'semantic', action, 'invalid');
      return finish('unverified_answer');
    }
    const result = finish(verified);
    this.store.finishAuxiliary(this.reader, 'semantic', action, 'applied');
    const retained = 'answers' in result.body && Array.isArray(result.body.answers) && result.body.answers.length;
    return { ...result, semantic: retained ? { entries: packet.entries.map(revision), traces: packet.slices } : null };
  }

  async tool(action: string, name: Tool, raw: unknown, signal?: AbortSignal) {
    this.#active(signal);
    const input = object(raw);
    const claim = this.store.claim(this.reader, 'tool', action, [name, input]);
    if (!claim.fresh && (!claim.refs || claim.state === 'unsent')) throw new Error('Unresolved memory action');
    const result = name === 'propose_note' ? await this.#propose(action, input, this.#signal(signal), claim.refs) :
      name === 'ask_memory' ? await this.#ask(action, input, claim.refs, this.#signal(signal)) :
      name === 'read_trace' ? this.#read(input, claim.refs) : null;
    if (!result) throw new Error('Unknown memory tool');
    this.#active(signal);
    const { body, ...receipt } = result;
    const { entries, traces, intents, semantic } = receipt;
    const versions = this.#versions([...entries, ...semantic?.entries ?? []], [...traces, ...semantic?.traces ?? []], intents);
    if (claim.fresh) this.store.registerReply(this.reader, action, { name, ...receipt });
    return { text: JSON.stringify(body), versions };
  }

  async delivered(action: string, status: 'delivered' | 'unknown' | 'unsent', signal?: AbortSignal) {
    const demand = this.store.settleReply(this.reader, action, status);
    for (const ref of demand) await this.#review(ref, this.#signal(signal));
  }

  // Budget the same pending delta as brief(), without issuing a receipt,
  // acknowledging a notice or advancing a paused reader's position.
  previewBrief(reader: Reader, purpose: 'main' | 'compaction') {
    return briefText(this.store.render(reader, purpose, {
      budget: DEFAULT_BUDGET, workIndex: this.#indexed(), intentView: !!this.options.intentView,
    }), DEFAULT_BUDGET);
  }

  brief(purpose: 'main' | 'compaction' | 'cleanroom' = 'main', budget: number = DEFAULT_BUDGET) {
    const allowed = Math.min(DEFAULT_BUDGET, Math.max(64, budget));
    const brief = this.store.issueBrief(this.reader, purpose, {
      budget: allowed, workIndex: this.#indexed(), intentView: !!this.options.intentView, sharedOnly: purpose === 'cleanroom',
    });
    if (brief.notices.length < this.store.render(this.reader, purpose, { budget: DEFAULT_BUDGET }).notices.length) {
      throw new Error('Mandatory notices do not fit');
    }
    const text = briefText(brief, budget);
    // A lookup handle carries the source's outbound restrictions without
    // counting the omitted assertion as delivered.
    const refs = brief.lookup && !brief.lookup.intent ? [...brief.entries, brief.lookup] : brief.entries;
    const goals = brief.lookup?.intent ? [...brief.intents ?? [], brief.lookup] : brief.intents;
    return { id: brief.id!, text, versions: text ? this.#versions(refs, brief.workRefs ?? [], goals) : [] };
  }

  markBrief(id: string, status: Submission | 'visible') {
    this.store.markBrief(this.reader.trialId, id, status, this.reader);
  }

  async #organize(action: string, dropping: string[], signal: AbortSignal) {
    const { call, trialId, intentView } = this.options;
    const preview = this.store.render(this.reader, 'compaction', { intentView: !!intentView });
    const candidates = omitted(this, dropping, preview);
    if (!candidates.length) return true;
    if (!call) return false;
    const slices = this.store.organizeOnce(this.reader, action, candidates);
    if (!slices.length) return true;
    let raw;
    try {
      raw = await call('organize', action, structuredClone({ slices }), this.versions(slices), signal);
    } catch {
      this.store.finishAuxiliary(this.reader, 'organize', action, 'unavailable');
      this.#active(signal);
      return false;
    }
    this.#active(signal);
    let accepted;
    try { accepted = organizerReply(raw, slices, this); } catch {
      this.store.finishAuxiliary(this.reader, 'organize', action, 'invalid');
      return false;
    }
    for (const c of accepted.observations) this.store.observe(trialId, c);
    if (accepted.explanation && accepted.observations.length) {
      try {
        this.store.propose(this.reader, {
          kind: 'note', topic: '整理建议', assertion: accepted.explanation, citations: accepted.observations.slice(0, 16),
        }, action);
      } catch {
        // Independently checked observations survive an ineligible explanation.
        this.store.finishAuxiliary(this.reader, 'organize', action, 'invalid');
        return false;
      }
    }
    this.store.finishAuxiliary(this.reader, 'organize', action, 'applied');
    return true;
  }

  async handoff(action: string, purpose: 'compaction' | 'cleanroom', dropping: string[], signal?: AbortSignal,
    required: Revision[] = [], protectInput?:number) {
    this.#active(signal);
    for (const ref of required) {
      await this.#review(ref, this.#signal(signal),'assess',undefined,protectInput);
      this.#active(signal);
    }
    if (purpose === 'compaction' && this.options.organize && this.options.memoryAgent !== false && dropping.length &&
        !await this.#organize(action, dropping, this.#signal(signal))) {
      const notice = '\n主动整理不可用，仅保留获准的本地记录。';
      const local = this.brief(purpose, DEFAULT_BUDGET - estimateTokens(notice));
      return { ...local, text: local.text + notice };
    }
    return this.brief(purpose);
  }

  close() {
    if (this.#lifetime.signal.aborted) return;
    this.#lifetime.abort();
    clearTimeout(this.#timer);
    this.store.purgeExpired(this.options.trialId);
  }
}
