import { MAX_FIELD_BYTES } from './capture.js';
import { parseCitation, type Entry, type Reader } from './ledger.js';
import { byteLength, sliceBytes, type TraceCitation } from './traces.js';
import type { EvidenceStore } from './store.js';
import type { LivingBrief } from './views.js';

type Binding = { reader: Reader; store: EvidenceStore };
const sameField = (a: TraceCitation, b: TraceCitation) =>
  a.traceId === b.traceId && a.version === b.version && a.field === b.field;
const includes = (a: TraceCitation, b: TraceCitation) => sameField(a, b) && a.start <= b.start && b.end <= a.end &&
  sliceBytes(a.quote, b.start - a.start, b.end - a.start) === b.quote;

// A model is never a source. A selected subrange must be inside the actual
// packet and pass the current ledger gate even if the packet was once valid.
function checked(raw: unknown, sent: TraceCitation[], { reader, store }: Binding) {
  const c = parseCitation(raw);
  if (!sent.some(s => includes(s, c)) || !store.locate(reader, 'query', c).ok) throw new Error('Invalid model citation');
  return c;
}

// Bound each auxiliary snapshot by the existing archive field ceiling.
// The shared call layer may impose a smaller limit or deny the whole request.
export function bounded<T>(items: T[], bytes = MAX_FIELD_BYTES) {
  const kept: T[] = [];
  let used = 2;
  for (const item of items) {
    const size = byteLength(JSON.stringify(item)) + 1;
    if (used + size > bytes) continue;
    kept.push(item);
    used += size;
  }
  return kept;
}

export function omitted({ store, reader }: Binding, dropping: string[], local: LivingBrief) {
  const anchors = local.entries.flatMap(ref => store.entry(reader, 'query', ref.id)?.citations ?? []);
  const candidates: TraceCitation[] = [];
  for (const id of new Set(dropping)) {
    const { slices } = store.history(reader, { id });
    for (const c of slices) {
      if (c.field !== 'result' || c.traceId !== id || anchors.some(a => includes(a, c))) continue;
      const source = store.trace(reader, 'query', c.traceId, c.version);
      if (source && source.branchId === reader.branchId && source.tool) candidates.push(c);
    }
  }
  return bounded(candidates);
}

export function organizerReply(input: unknown, sent: TraceCitation[], context: Binding) {
  if (!input || typeof input !== 'object' || !('observations' in input) || !Array.isArray(input.observations) ||
      input.observations.length > sent.length) throw new Error('Invalid selection');
  const observations = input.observations.map(raw => checked(raw, sent, context));
  const text = 'explanation' in input ? input.explanation : undefined;
  const explanation = typeof text === 'string' && text.trim() && text.length <= 2000 ? text : null;
  return { observations, explanation };
}

export type SemanticSnapshot = { question: string; slices: TraceCitation[]; entries: Entry[] };
export type Answer = { text: string; citations: TraceCitation[]; status: 'inferred' | 'quoted' };
export function semanticSnapshot(question: string, sources: { entries: Entry[]; slices: TraceCitation[] }): SemanticSnapshot {
  const slices = bounded(sources.slices.filter(c => c.field === 'result'));
  const entries = bounded(sources.entries.filter(e => e.citations.length > 0 && e.citations.every(c =>
    c.quote && slices.some(s => includes(s, c)))), MAX_FIELD_BYTES - byteLength(JSON.stringify(slices)));
  return { question, slices, entries };
}

export function semanticReply(input: unknown, sent: SemanticSnapshot, context: Binding) {
  if (!input || typeof input !== 'object' || !('answers' in input) || !Array.isArray(input.answers) || !input.answers.length ||
      ('conflict' in input && typeof input.conflict !== 'boolean')) throw new Error('Invalid answer');
  const conflict = 'conflict' in input && input.conflict;
  const answers: Answer[] = [];
  for (const item of input.answers) {
    if (!item || typeof item.text !== 'string' || !item.text.trim() || item.text.length > 2000 ||
        !Array.isArray(item.citations) || !item.citations.length) throw new Error('Missing support');
    const citations = item.citations.map((c: unknown) => checked(c, sent.slices, context)) as TraceCitation[];
    if (conflict) {
      // No unverified tie-breaker is allowed to ride along with a conflict.
      for (const c of citations) answers.push({ text: c.quote, status: 'quoted', citations: [c] });
    } else {
      answers.push({ text: item.text, status: 'inferred', citations });
    }
  }
  if (conflict && new Set(answers.map(a => a.text)).size < 2) throw new Error('Insufficient competing evidence');
  return { answers, conflict: Boolean(conflict) };
}
