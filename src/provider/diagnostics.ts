import { archive, MAX_FIELD_BYTES, MODE_PLACEHOLDER } from '../evidence/capture.js';
import type { Attempt } from '../runtime/ledger.js';
import type { HistoryFilter, History } from '../evidence/materials.js';
import type { Progress } from './study.js';

// No excerpts, assertions, filenames, model reasoning, or free-form errors
// from the tool reply can cross this boundary.
function resultMetadata(text: string) {
  const reply = JSON.parse(text) as History & { status: string; omitted: number; work?: unknown[]; intents?: unknown[] };
  if (!['found', 'omitted', 'no_visible_match'].includes(reply.status)) throw new Error('Invalid query result');
  return { status: reply.status, omitted: reply.omitted, entries: reply.entries.length,
    intents: reply.intents?.length ?? 0, work: reply.work?.length ?? 0,
    attempts: reply.attempts.map(({ traceId, version, source }) => ({ traceId, version, source })),
    slices: reply.slices.map(({ traceId, version, field, start, end }) => ({ traceId, version, field, start, end })) };
}

type Query = { request: string; filter: HistoryFilter; result?: ReturnType<typeof resultMetadata>; presented?: string };
const keys = ['query', 'topic', 'name', 'id', 'version'] as const;

// This object lives only for this authorized check. Arguments and free text
// must not be copied into SQLite, the general trace, or another branch.
export class SolverDiagnostics {
  #queries = new Map<string, Query>();
  #final: { request: string; text?: string } | undefined;
  #masks = new Set<string>();
  [Symbol.dispose]() { this.#masks.clear(); this.#queries.clear(); this.#final = undefined; }
  #end?: Progress;
  #readableEpoch = 0;
  constructor(credential: string) { this.#masks.add(credential); }

  candidate(value: string) {
    this.#masks.add(value);
    if (value.trim()) this.#masks.add(value.trim());
  }

  #sanitize(value: string) {
    // Never retain parts of truncated tokens. Remove whole opaque regions
    // before applying the ordinary archive filter to the rest.
    if (Buffer.byteLength(value) > MAX_FIELD_BYTES || !value.isWellFormed() ||
        /<\/?(?:think|analysis|reasoning)\b|-----BEGIN .*PRIVATE KEY/i.test(value))
      return MODE_PLACEHOLDER;
    for (const mask of this.#masks) {
      if (mask && value.includes(mask)) value = value.replaceAll(mask, MODE_PLACEHOLDER);
      if (value.length > MAX_FIELD_BYTES) return MODE_PLACEHOLDER;
    }
    const safe = archive(value.replace(/(?:\b[\w.-]+)?\{[^}]*\}?/gu, MODE_PLACEHOLDER)
      .replace(/\b(?:Bearer|Basic)\s+\S+|\b(?:sk|rk)-[\w-]+/gi, MODE_PLACEHOLDER)
      .replace(/(?:\b(?:flag|candidate|answer)\b|候选(?:答案)?|答案)\s*[:=：]\s*[^\r\n]*/gi, MODE_PLACEHOLDER), MAX_FIELD_BYTES);
    return safe.state === 'stored' && !safe.truncated ? safe.text : MODE_PLACEHOLDER;
  }

  query(id: string, request: string, input: Record<string, unknown>) {
    const filter: HistoryFilter = {};
    for (const key of keys) if (typeof input[key] === 'string') filter[key] = this.#sanitize(input[key]);
    if (typeof input.limit === 'number' && Number.isSafeInteger(input.limit)) filter.limit = input.limit;
    this.#queries.set(id, { request, filter });
  }

  result(id: string, text: string) {
    const query = this.#queries.get(id);
    if (!query) return;
    try { query.result = resultMetadata(text); } catch { /* Never infer a hit from a bad reply. */ }
  }

  presented(id: string, request: string) {
    const query = this.#queries.get(id);
    if (query?.result) query.presented ??= request;
  }

  final(request: string, text: string | undefined) {
    this.#final = { request, ...(text && { text: this.#sanitize(text) }) };
  }

  end(value: Progress, epoch: number) {
    this.#end = value;
    this.#readableEpoch = epoch;
  }

  metadata(requests: Attempt[]) {
    const { remaining, queries } = this.report(requests, '', '', false, Infinity);
    return { remaining, queries, hasFinal: !!this.#final && requests.some(a =>
      a.id === this.#final?.request && a.delivered && a.stage === 'settled') };
  }

  report(requests: Attempt[], outcome: string, reason: string, permitted: boolean, minimum: number) {
    const main = requests.filter(a => a.purpose === 'main');
    const rounds = new Map(main.map((a,i) => [a.id, { ...a, round:i+1 }]));
    const final = this.#final && rounds.get(this.#final.request);
    const stopped = final?.delivered && final.stage === 'settled' && reason === 'completed';
    const stop = stopped && outcome === 'unsolved' && this.#end?.secondsLeft && this.#end.availableMicros >= minimum
      ? 'early_unsolved' : reason;
    const queries = [...this.#queries.values()].flatMap(q => {
      const source = rounds.get(q.request);
      if (!source?.delivered) return [];
      const next = q.presented && rounds.get(q.presented);
      const filter = { ...q.filter };
      for (const key of keys) if (filter[key] !== undefined) filter[key] = this.#sanitize(filter[key]!);
      return [{ epoch: source.epoch, round: source.round, fields: Object.keys(filter), ...(permitted && source.epoch === this.#readableEpoch && { filter }),
        result: q.result ?? null, presentedAt: next && next.submitted && next.delivered ? next.round : null }];
    });
    const text = stopped && permitted && final.epoch === this.#readableEpoch ? this.#final?.text : undefined;
    return { stop, remaining: this.#end, queries,
      final: stopped ? { round: final.round, epoch: final.epoch, ...(text !== undefined && { text }) } : null };
  }
}
