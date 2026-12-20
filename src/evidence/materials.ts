import { archive, MAX_FIELD_BYTES, type ArchivedField, type FieldName } from './capture.js';
import { byteLength, sha256, sliceBytes, type TraceCitation } from './traces.js';
import { privateHistory, type Branch, type Entry, type TraceStatus } from './ledger.js';

export type Material = {
  name: string; version: string; versions: string[]; authorization: string;
  inline?: { requestId: string; start: number; end: number; fingerprint: string; delivery: 'submitted' | 'unknown' | 'unsent' };
};

export type RetentionPolicy = {
  retainUntil?: number;
  useUntil?: number;
  fields?: readonly FieldName[];
  offlineDeletion?: boolean;
  removeAuthorCopies?: boolean;
  authorization?: string;
};
export type Retain = { retainUntil?: number; useUntil?: number; fields: FieldName[]; authorization: string };

export function retention(now: number, policies: readonly RetentionPolicy[]): Retain {
  let retain = Infinity;
  let use = Infinity;
  let fields: FieldName[] = ['arguments', 'result'];
  const authorizations = [];
  for (const p of policies) {
    if (p.useUntil !== undefined) {
      if (!p.retainUntil || !Number.isSafeInteger(p.useUntil)) throw new Error('Invalid usage deadline');
      use = Math.min(use, p.useUntil);
    }
    if (p.retainUntil !== undefined && !Number.isSafeInteger(p.retainUntil)) throw new Error('Invalid retention deadline');
    if (!p.retainUntil || p.offlineDeletion || p.removeAuthorCopies) fields = [];
    if (p.fields) fields = fields.filter(f => p.fields!.includes(f));
    retain = Math.min(retain, p.retainUntil ?? 0);
    authorizations.push(p.authorization ?? 'frozen-plan');
  }
  const authorization = sha256(JSON.stringify(authorizations));
  if (!fields.length || retain <= now || use <= now) return { fields: [], authorization };
  return { fields, authorization, retainUntil: retain, ...(Number.isFinite(use) ? { useUntil: use } : {}) };
}

export type Inline = { field: string; text: string; version: string; start?: number; end?: number };
export function inlineRange(part: Inline, requestId: string, delivery: NonNullable<Material['inline']>['delivery'], policy: Retain) {
  const start = part.start ?? 0, end = part.end ?? byteLength(part.text);
  // An empty file has a complete delivery record but cannot supply a quotation.
  const text = part.text === '' && start === 0 && end === 0 ? '' : sliceBytes(part.text, start, end);
  if (!part.field?.trim() || !part.version?.trim() || !requestId?.trim() || !part.text.isWellFormed() || text === null) {
    throw new Error('Invalid inline source');
  }
  const material: Material = {
    name: part.field, version: part.version, authorization: policy.authorization, versions: [part.version],
    inline: { requestId, delivery, start, end, fingerprint: sha256(part.text) },
  };
  const body = archive(text, MAX_FIELD_BYTES);
  // A redaction would move the original byte offsets. Such text cannot be
  // replayed as a verbatim inline field.
  const field: ArchivedField = delivery === 'submitted' && policy.fields.includes('result') &&
      body.state === 'stored' && !body.modeRedactions ? body : { state: 'missing', reason: 'not_permitted_by_retention' };
  return { material, field };
}

export type Window = { start: number; text: string };
export function segment(w: Window, from: number, to: number) {
  return sliceBytes(w.text, from - w.start, to - w.start);
}

// Narrow the bytes before normalization or ranking. Never return surrounding
// text outside an old branch's independently shared citations.
export function windows(trace: TraceStatus, field: FieldName, text: string,
  branch: Branch | undefined, shares: () => Entry[]): Window[] {
  const start = trace.material?.inline?.start ?? 0;
  const source = { text, start };
  if (!branch || trace.branchId === branch.id || !privateHistory(branch) && !trace.material?.inline) return [source];
  const selected = new Map<string, Window>();
  for (const e of shares()) {
    for (const c of e.citations) {
      if (c.traceId !== trace.id || c.version !== trace.version || c.field !== field) continue;
      const exact = segment(source, c.start, c.end);
      if (exact !== null && exact === c.quote) selected.set([c.start, c.end].join(':'), { text: exact, start: c.start });
    }
  }
  return Array.from(selected.values()).sort((a, b) => a.start - b.start);
}

export type SourceRef = Pick<TraceCitation, 'traceId' | 'version' | 'field'>;
export type HistoryFilter = { query?: string; name?: string; version?: string; id?: string; topic?: string; limit?: number };
export type AttemptView = {
  traceId: string; version: number; name: string; materialVersion: string;
  source: 'inline' | 'tool'; action?: string; exit?: string; truncated: boolean; captured: boolean;
};
export type History = { entries: Entry[]; slices: TraceCitation[]; attempts: AttemptView[] };

export function matchesMaterial(trace: TraceStatus, filter: HistoryFilter) {
  return (filter.version === undefined || trace.material?.version === filter.version) &&
    (filter.name === undefined || trace.material?.name === filter.name);
}

export function excerpt(ref: SourceRef, window: Window): TraceCitation[] {
  const slices: TraceCitation[] = [];
  let start = window.start;
  for (const line of window.text.split(/(?<=\n)/u)) {
    const content = line.replace(/\r?\n$/u, '');
    let offset = start;
    // Each item is an exact, independently readable excerpt. No split UTF-8.
    for (const [quote] of content.matchAll(/.{1,1000}/gsu)) {
      const end = offset + byteLength(quote);
      if (quote.trim()) slices.push({ ...ref, start: offset, end, quote });
      offset = end;
    }
    start += byteLength(line);
  }
  return slices;
}
