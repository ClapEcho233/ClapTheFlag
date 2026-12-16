import { CHANNEL_KINDS, parseCitation, type Entry, type Reader } from './ledger.js';
import type { EvidenceStore, SearchResult } from './store.js';
import type { TraceCitation } from './traces.js';
import type { LivingBrief } from './views.js';

export type ReviewTrigger = 'assess' | 'conflict';
export type ReviewState = 'pending' | 'reviewing' | 'reviewed' | 'timed_out' | 'skipped' | 'failed';
export type Verdict = 'supported' | 'unsupported' | 'contradicted';
export type Usage = { input: number; output: number };
export type ReviewRequest = {
  id: string; trialId: string; entryId: string; rev: number; trigger: ReviewTrigger; scope: string;
  evidence: string[]; requester: string; reviewer: string; state: ReviewState; reason: string | null;
  createdAt: number; deadline: number; updatedAt: number;
  outcome: {
    verdict: Verdict; applied: boolean; simulated: boolean; rev: number | null; ignored: string | null;
  } | null;
};
// Everything the reviewer may see. No store handle, workspace, quota, judging data or candidate text.
export type ReviewPackage = {
  requestId: string; trigger: ReviewTrigger;
  target: {
    entryId: string; rev: number; kind: string; topic: string; assertion: string; conditions: Entry['conditions'];
  };
  evidence: {
    citation: TraceCitation; tool: string; exit: string; slice: string; before: string; after: string;
    truncated: boolean; hostRedacted: boolean;
  }[];
  conflicts: { entryId: string; rev: number; status: string; assertion: string; citations: TraceCitation[] }[];
};
export type ReviewReply = {
  verdict: Verdict; citations: TraceCitation[]; basis: string; usage: Usage | null; simulated: boolean;
};
export interface Reviewer {
  readonly id: string;
  readonly simulated: boolean;
  review(pkg: ReviewPackage, signal: AbortSignal): Promise<ReviewReply>;
}
// Injected by the caller; shares the task budget with the main session. null usage means unknown.
export interface ReviewMeter {
  reserve(call: { id: string; trialId: string; purpose: 'review'; upperBound: Usage }): boolean;
  settle(id: string, usage: Usage | null): void;
  release(id: string): void;
}
export type ReviewConfig = {
  memoryAgent?: boolean;
  isolation: boolean; cancellation: boolean; metering: boolean;
  authorized: { review: boolean; dataUse: boolean };
  requireIndependentReview?: boolean;
};
export type Gate = { ok: true } | { ok: false; reason: string; nonconforming: boolean };
export type AskReview = {
  entryId: string; requestId: string; state: ReviewState; reason: string | null;
  fresh: boolean; nonconforming: boolean;
};
export type AskResult = SearchResult & { reviews: AskReview[] };

// §5.1: an omitted switch means enabled; every other condition must hold or nothing is sent.
export function reviewGate(config: ReviewConfig, reviewer?: Reviewer, meter?: ReviewMeter): Gate {
  const reason = config.memoryAgent === false ? 'memory_agent_disabled'
    : !config.isolation ? 'isolation_unavailable'
    : !config.cancellation ? 'cancellation_unavailable'
    : !config.metering || !meter ? 'metering_unavailable'
    : !config.authorized.review ? 'review_not_authorized'
    : !config.authorized.dataUse ? 'data_use_not_authorized'
    : !reviewer ? 'reviewer_unavailable'
    : null;
  return reason === null ? { ok: true } : { ok: false, reason, nonconforming: config.requireIndependentReview === true };
}

const MAX_TIMER_MS = 2_147_483_647;
const VERDICTS: readonly Verdict[] = ['supported', 'unsupported', 'contradicted'];
// Per-store attempt counters so revived skipped requests never reuse an earlier meter callId.
const storeAttempts = new WeakMap<EvidenceStore, Map<string, number>>();

type Inflight = {
  controller: AbortController;
  cleanups: Set<() => void>;
  signals: Set<AbortSignal>;
  promise: Promise<ReviewRequest>;
};

function untilAborted<T>(work: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) {
    void work.catch(() => {});
    return Promise.reject(signal.reason);
  }
  const aborted = Promise.withResolvers<never>();
  const abort = () => aborted.reject(signal.reason);
  signal.addEventListener('abort', abort, { once: true });
  return Promise.race([work, aborted.promise]).finally(() => signal.removeEventListener('abort', abort));
}

function linkSignal(entry: Inflight, signal: AbortSignal) {
  if (entry.signals.has(signal) || entry.controller.signal.aborted) return;
  entry.signals.add(signal);
  const forward = () => {
    if (!entry.controller.signal.aborted) entry.controller.abort(signal.reason);
  };
  if (signal.aborted) {
    forward();
    return;
  }
  signal.addEventListener('abort', forward, { once: true });
  entry.cleanups.add(() => signal.removeEventListener('abort', forward));
}

const abortState = (signal: AbortSignal): ['timed_out' | 'failed', string] =>
  signal.reason instanceof DOMException && signal.reason.name === 'TimeoutError'
    ? ['timed_out', 'review_timeout'] : ['failed', 'cancelled'];

function parseUsage(value: unknown): { ok: true; usage: Usage | null } | { ok: false } {
  if (value === null) return { ok: true, usage: null };
  if (typeof value !== 'object' || Array.isArray(value)) return { ok: false };
  const keys = Object.keys(value);
  if (keys.length !== 2 || !keys.includes('input') || !keys.includes('output')) return { ok: false };
  const { input, output } = value as Record<string, unknown>;
  if (typeof input !== 'number' || typeof output !== 'number' ||
      !Number.isSafeInteger(input) || input < 0 || !Number.isSafeInteger(output) || output < 0) {
    return { ok: false };
  }
  return { ok: true, usage: { input: input || 0, output: output || 0 } };
}

type ParsedReply =
  | { ok: true; reply: ReviewReply; usage: Usage | null }
  | { ok: false; reason: string; usage: Usage | null };

function parseReply(value: unknown): ParsedReply {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return { ok: false, reason: 'invalid_reply', usage: null };
  }
  let usage: Usage | null = null;
  try {
    const raw = value as Record<string, unknown>;
    const parsedUsage = parseUsage(raw.usage);
    if (!parsedUsage.ok) return { ok: false, reason: 'invalid_reply', usage: null };
    usage = parsedUsage.usage;
    const { verdict, basis, simulated, citations } = raw;
    if (typeof verdict !== 'string' || !VERDICTS.includes(verdict as Verdict) ||
        typeof basis !== 'string' || !basis.trim() || basis.length > 2000 ||
        typeof simulated !== 'boolean') {
      return { ok: false, reason: 'invalid_reply', usage };
    }
    if (!Array.isArray(citations)) return { ok: false, reason: 'invalid_citations', usage };
    let parsedCitations: TraceCitation[];
    try {
      parsedCitations = citations.map(parseCitation);
    } catch {
      return { ok: false, reason: 'invalid_citations', usage };
    }
    return {
      ok: true, usage,
      reply: { verdict: verdict as Verdict, citations: parsedCitations, basis, usage, simulated },
    };
  } catch {
    return { ok: false, reason: 'invalid_reply', usage };
  }
}

// Memory Agent: on-demand, independent review. It never touches the ledger directly; the store
// re-validates the target and citations before writing a revision.
export class MemoryAgent {
  readonly #store: EvidenceStore;
  readonly #config: ReviewConfig;
  readonly #reviewer: Reviewer | undefined;
  readonly #meter: ReviewMeter | undefined;
  readonly #timeoutMs: number;
  readonly #upperBound: Usage;
  readonly #inflight = new Map<string, Inflight>();
  #disposed = false;

  constructor(store: EvidenceStore, options: {
    config: ReviewConfig; reviewer?: Reviewer; meter?: ReviewMeter; timeoutMs?: number; upperBound?: Usage;
  }) {
    this.#store = store;
    this.#config = options.config;
    this.#reviewer = options.reviewer;
    this.#meter = options.meter;
    this.#timeoutMs = options.timeoutMs ?? 120_000;
    this.#upperBound = options.upperBound ?? { input: 8_000, output: 1_000 };
    if (!Number.isSafeInteger(this.#timeoutMs) || this.#timeoutMs <= 0) throw new Error('Invalid review timeout');
  }

  // Only promotion, conflict, handoff and inferred-query needs call this. Ordinary queries never do.
  request(trialId: string, entryId: string, options: { requester: string; trigger?: ReviewTrigger; rev?: number }) {
    const gate = reviewGate(this.#config, this.#reviewer, this.#meter);
    const result = this.#store.openReview({
      trialId, entryId, trigger: options.trigger ?? 'assess', requester: options.requester,
      ...(options.rev === undefined ? {} : { rev: options.rev }),
      reviewer: this.#reviewer?.id ?? 'memory-agent:unavailable', timeoutMs: this.#timeoutMs,
      skip: gate.ok ? null : gate.reason,
    });
    return { ...result, nonconforming: !gate.ok && gate.nonconforming };
  }

  process(trialId: string, requestId: string, signal?: AbortSignal) {
    const key = JSON.stringify([trialId, requestId]);
    const running = this.#inflight.get(key);
    if (running) {
      if (signal) linkSignal(running, signal);
      return running.promise;
    }
    const controller = new AbortController();
    const cleanups = new Set<() => void>();
    const signals = new Set<AbortSignal>();
    const done = Promise.withResolvers<ReviewRequest>();
    const entry: Inflight = { controller, cleanups, signals, promise: done.promise };
    if (this.#disposed) controller.abort(new DOMException('MemoryAgent disposed', 'AbortError'));
    else if (signal) linkSignal(entry, signal);
    this.#inflight.set(key, entry);
    const cleanup = () => {
      this.#inflight.delete(key);
      for (const fn of entry.cleanups) fn();
      entry.cleanups.clear();
      entry.signals.clear();
    };
    this.#run(trialId, requestId, entry).then(
      value => { cleanup(); done.resolve(value); },
      error => { cleanup(); done.reject(error); },
    );
    return entry.promise;
  }

  #nextCallId(trialId: string, request: ReviewRequest) {
    let counts = storeAttempts.get(this.#store);
    if (!counts) {
      counts = new Map();
      storeAttempts.set(this.#store, counts);
    }
    const key = JSON.stringify([trialId, request.id]);
    const attempt = (counts.get(key) ?? 0) + 1;
    counts.set(key, attempt);
    const revived = request.updatedAt !== request.createdAt;
    if (attempt === 1 && !revived) return `review:${request.id}`;
    return revived ? `review:${request.id}:${request.updatedAt}:${attempt}` : `review:${request.id}:${attempt}`;
  }

  async #run(trialId: string, id: string, entry: Inflight): Promise<ReviewRequest> {
    const current = this.#store.review(trialId, id);
    if (current.state !== 'pending') return current;
    const gate = reviewGate(this.#config, this.#reviewer, this.#meter);
    if (!gate.ok) return this.#store.abortReview(trialId, id, 'skipped', gate.reason);
    const reviewer = this.#reviewer!;
    const meter = this.#meter!;
    const runSignal = entry.controller.signal;
    if (runSignal.aborted) return this.#store.abortReview(trialId, id, ...abortState(runSignal));
    const callId = this.#nextCallId(trialId, current);
    if (!meter.reserve({ id: callId, trialId, purpose: 'review', upperBound: this.#upperBound })) {
      return this.#store.abortReview(trialId, id, 'skipped', 'insufficient_quota');
    }
    let started: ReturnType<EvidenceStore['beginReview']>;
    try {
      started = this.#store.beginReview(trialId, id);
    } catch (error) {
      meter.release(callId);
      throw error;
    }
    if (!started.pkg || runSignal.aborted) {
      meter.release(callId);
      return started.pkg ? this.#store.abortReview(trialId, id, ...abortState(runSignal)) : started.request;
    }
    let pkg: ReviewPackage;
    try {
      pkg = structuredClone(started.pkg);
    } catch {
      meter.release(callId);
      return this.#store.abortReview(trialId, id, 'failed', 'package_error');
    }
    // Always bound in-flight review time with timeoutMs; unref so it never pins the process.
    const timer = setTimeout(() => {
      if (!entry.controller.signal.aborted) {
        entry.controller.abort(new DOMException('Review timeout', 'TimeoutError'));
      }
    }, Math.min(this.#timeoutMs, MAX_TIMER_MS));
    timer.unref?.();
    entry.cleanups.add(() => clearTimeout(timer));

    let settled = false;
    const settle = (usage: Usage | null) => {
      if (settled) return;
      settled = true;
      meter.settle(callId, usage);
    };
    const abortSafe = (state: 'timed_out' | 'failed', reason: string) => {
      try { return this.#store.abortReview(trialId, id, state, reason); } catch { return undefined; }
    };
    let rawReply: unknown;
    try {
      const work = Promise.resolve(reviewer.review(pkg, runSignal));
      rawReply = await untilAborted(work, runSignal);
    } catch {
      // Sent but no reply: usage is unknown and stays pending reconciliation, never zero.
      const [state, reason] = runSignal.aborted ? abortState(runSignal) : ['failed' as const, 'reviewer_error'];
      try {
        settle(null);
      } catch (error) {
        abortSafe(state, reason);
        throw error;
      }
      return this.#store.abortReview(trialId, id, state, reason);
    }
    const parsed = parseReply(rawReply);
    try {
      settle(parsed.usage);
    } catch (error) {
      abortSafe('failed', 'meter_error');
      throw error;
    }
    if (!parsed.ok) return this.#store.abortReview(trialId, id, 'failed', parsed.reason);
    try {
      return this.#store.finishReview(trialId, id, {
        reviewer: reviewer.id,
        simulated: reviewer.simulated || parsed.reply.simulated,
        verdict: parsed.reply.verdict,
        citations: parsed.reply.citations,
        basis: parsed.reply.basis,
      });
    } catch {
      return this.#store.abortReview(trialId, id, 'failed', 'finish_error');
    }
  }

  // §5.4: return visible slices and entries; only initiate on-demand assess reviews for matched
  // cited inferred entries on the reader's branch (never for facts, slices or channel kinds).
  ask(reader: Reader, query: string, options: {
    purpose?: 'query' | 'audit'; limit?: number; signal?: AbortSignal;
  } = {}): AskResult {
    const purpose = options.purpose ?? 'query';
    const found = this.#store.search(reader, query, {
      purpose, ...(options.limit === undefined ? {} : { limit: options.limit }),
    });
    if (purpose === 'audit' || !reader.workerId || !reader.branchId || this.#disposed) {
      return { ...found, reviews: [] };
    }
    const requester = `worker:${reader.workerId}`;
    const reviews: AskReview[] = [];
    for (const entry of found.entries) {
      if (entry.status !== 'inferred' || CHANNEL_KINDS.includes(entry.kind) ||
          !entry.citations.length || entry.conditions.branchId !== reader.branchId) {
        continue;
      }
      const opened = this.request(reader.trialId, entry.id, { requester, trigger: 'assess', rev: entry.rev });
      let current = opened.request;
      if (current.state === 'pending') {
        const task = this.process(reader.trialId, current.id, options.signal);
        void task.catch(() => {});
        try { current = this.#store.review(reader.trialId, current.id); } catch { /* keep opened state */ }
      }
      reviews.push({
        entryId: entry.id, requestId: current.id, state: current.state, reason: current.reason,
        fresh: opened.fresh, nonconforming: opened.nonconforming,
      });
    }
    return { ...found, reviews };
  }

  // Wait only for the listed reviews until the deadline signal, then hand off the latest valid ledger.
  async handoff(reader: Reader, purpose: 'compaction' | 'cleanroom', options: {
    requests: readonly string[]; deadline: AbortSignal; budget?: number;
  }): Promise<{ brief: LivingBrief; unreviewed: string[] }> {
    const ids = [...new Set(options.requests)];
    // Reaching the handoff deadline is a timeout for these reviews, whatever the caller's abort reason.
    const timeout = new AbortController();
    const expire = () => {
      if (!timeout.signal.aborted) {
        timeout.abort(new DOMException('Handoff deadline', 'TimeoutError'));
      }
    };
    if (options.deadline.aborted) expire();
    else options.deadline.addEventListener('abort', expire, { once: true });
    try {
      await Promise.allSettled(ids.map(id => this.process(reader.trialId, id, timeout.signal)));
    } finally {
      options.deadline.removeEventListener('abort', expire);
    }
    const unreviewed: string[] = [];
    for (const id of ids) {
      let request = this.#store.review(reader.trialId, id);
      if (request.state === 'pending' || request.state === 'reviewing') {
        request = this.#store.abortReview(reader.trialId, id, 'timed_out', 'handoff_deadline');
      }
      if (request.state !== 'reviewed') unreviewed.push(id);
    }
    const brief = this.#store.issueBrief(reader, purpose, options.budget === undefined ? {} : { budget: options.budget });
    return { brief, unreviewed };
  }

  async settled(): Promise<void> {
    while (this.#inflight.size > 0) {
      await Promise.allSettled([...this.#inflight.values()].map(e => e.promise));
    }
  }

  async dispose(): Promise<void> {
    this.#disposed = true;
    while (this.#inflight.size > 0) {
      const active = [...this.#inflight.values()];
      for (const entry of active) {
        if (!entry.controller.signal.aborted) {
          entry.controller.abort(new DOMException('MemoryAgent disposed', 'AbortError'));
        }
      }
      await Promise.allSettled(active.map(e => e.promise));
    }
  }
}
