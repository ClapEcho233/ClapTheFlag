import { createHash } from 'node:crypto';
import {
  MAX_FIELD_BYTES, SNAPSHOT_FORMAT, SUBMIT_TOOL, DRAFT_TOOL, type ArchivedField, type FieldName, type MissingReason, type Snapshot,
} from './capture.js';

export type { FieldName, Snapshot };
export const FIELD_NAMES: readonly FieldName[] = ['arguments', 'result'];
// A missing field records only why; free text here would be an unchecked channel into the archive.
const MISSING_REASONS: Record<MissingReason, true> = {
  candidate_plaintext_never_retained: true,
  not_permitted_by_retention: true,
  host_reported_invalid_arguments: true,
  arguments_value_missing: true,
};
export type TraceCitation = {
  traceId: string; version: number; field: FieldName; start: number; end: number; quote: string;
};
export type FieldMeta = {
  state: 'stored' | 'missing'; purged: boolean; sha256: string | null; bytes: number | null;
  truncated: boolean; hostRedacted: boolean; modeRedactions: number; reason: string | null;
};
export type ToolTrace = {
  work?: import('../runtime/ledger.js').WorkSettlement & { action: string; snapshot?: string };
  id: string; version: number; trialId: string; jobId: string; workerId: string; branchId: string;
  workspace: string; callId: string; tool: string; exit: Snapshot['exit']; effect: Snapshot['effect'];
  errorCode: string | null; durationMs: number | null; digest: string;
  capturedAt: number; retainUntil: number | null;
  fields: Record<FieldName, FieldMeta>;
  risk: { tainted: string | null; withdrawn: string | null; truncated: boolean; hostRedacted: boolean };
};

const encoder = new TextEncoder();
const strict = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const lenient = new TextDecoder('utf-8', { ignoreBOM: true });
const segmenter = new Intl.Segmenter(undefined, { granularity: 'grapheme' });

export const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');
export const byteLength = (value: string) => encoder.encode(value).byteLength;

// Left-closed, right-open byte range over the archived UTF-8. Ranges that split a code point fail.
export function sliceBytes(text: string, start: number, end: number): string | null {
  const bytes = encoder.encode(text);
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || end <= start || end > bytes.length) {
    return null;
  }
  try {
    return strict.decode(bytes.subarray(start, end));
  } catch {
    return null;
  }
}

export function contextAround(text: string, start: number, end: number, radius: number) {
  const bytes = encoder.encode(text);
  let from = Math.max(0, start - radius);
  let to = Math.min(bytes.length, end + radius);
  while (from < start && (bytes[from]! & 0xc0) === 0x80) from++;
  while (to > end && to < bytes.length && (bytes[to]! & 0xc0) === 0x80) to--;
  return { before: lenient.decode(bytes.subarray(from, start)), after: lenient.decode(bytes.subarray(end, to)) };
}

// Normalization only proposes candidate ranges. Callers must cite the exact archived slice it returns.
export function findRanges(text: string, quote: string, limit = 8, ignoreCase = false) {
  const normalize = (s: string) => ignoreCase ? s.normalize('NFC').toLowerCase() : s.normalize('NFC');
  const needle = normalize(quote).replace(/\s+/gu, ' ').trim();
  if (!needle) return [];
  let hay = '';
  const from: number[] = [];
  const to: number[] = [];
  let offset = 0;
  let space = false;
  for (const { segment } of segmenter.segment(text)) {
    const size = byteLength(segment);
    if (/^\s+$/u.test(segment)) {
      if (space) to[to.length - 1] = offset + size;
      else {
        hay += ' ';
        from.push(offset);
        to.push(offset + size);
      }
      space = true;
    } else {
      const unit = normalize(segment);
      for (let i = 0; i < unit.length; i++) {
        from.push(offset);
        to.push(offset + size);
      }
      hay += unit;
      space = false;
    }
    offset += size;
  }
  const ranges: { start: number; end: number; exact: string }[] = [];
  for (let at = hay.indexOf(needle); at >= 0 && ranges.length < limit; at = hay.indexOf(needle, at + 1)) {
    const start = from[at]!;
    const end = to[at + needle.length - 1]!;
    const exact = sliceBytes(text, start, end);
    if (exact !== null && !ranges.some(r => r.start === start && r.end === end)) ranges.push({ start, end, exact });
  }
  return ranges;
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const text = (value: unknown, max = 512): value is string => typeof value === 'string' && value.length > 0 && value.length <= max;
const count = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;

function exactKeys(value: Record<string, unknown>, keys: readonly string[], what: string) {
  const actual = Object.keys(value);
  if (actual.length !== keys.length || actual.some(key => !keys.includes(key))) throw new Error('Invalid snapshot ' + what);
}

function parseField(input: unknown, name: FieldName): ArchivedField {
  if (!isObject(input)) throw new Error('Invalid snapshot field ' + name);
  if (input.state === 'missing') {
    exactKeys(input, ['state', 'reason'], name);
    if (typeof input.reason !== 'string' || !Object.hasOwn(MISSING_REASONS, input.reason)) {
      throw new Error('Invalid snapshot field ' + name);
    }
    return { state: 'missing', reason: input.reason as MissingReason };
  }
  exactKeys(input, ['state', 'text', 'sha256', 'bytes', 'sourceBytes', 'truncated', 'hostRedacted', 'modeRedactions'], name);
  const { text: body, bytes, sourceBytes, truncated, hostRedacted, modeRedactions } = input;
  // Size is bounded before hashing: the plugin truncates to MAX_FIELD_BYTES, so anything larger is forged.
  if (input.state !== 'stored' || typeof body !== 'string' || body.length > MAX_FIELD_BYTES || bytes !== byteLength(body) ||
      (bytes as number) > MAX_FIELD_BYTES || input.sha256 !== sha256(body) || !count(sourceBytes) || typeof truncated !== 'boolean' ||
      typeof hostRedacted !== 'boolean' || !count(modeRedactions)) {
    throw new Error('Invalid snapshot field ' + name);
  }
  return { state: 'stored', text: body, sha256: input.sha256, bytes, sourceBytes, truncated, hostRedacted, modeRedactions };
}

// Payloads come from the plugin and are untrusted; rebuild them in a fixed key order.
export function parseSnapshot(input: unknown): Snapshot {
  if (!isObject(input)) throw new Error('Invalid snapshot');
  exactKeys(input, ['format', 'callId', 'toolName', 'runId', 'agentSessionId', 'position', 'role', 'memberId',
    'exit', 'effect', 'errorCode', 'durationMs', 'fields'], 'shape');
  const { callId, toolName, runId, agentSessionId, position, role, memberId, exit, effect, errorCode, durationMs, fields } = input;
  if (input.format !== SNAPSHOT_FORMAT || !text(callId) || !text(toolName, 128) || !text(runId) ||
      !text(agentSessionId) || !text(position) || !text(role, 64) || (memberId !== null && !text(memberId)) ||
      !['success', 'error', 'denied', 'cancelled'].includes(exit as string) ||
      !['none', 'applied', 'unknown'].includes(effect as string) ||
      (errorCode !== null && !text(errorCode, 128)) || (durationMs !== null && !count(durationMs)) || !isObject(fields)) {
    throw new Error('Invalid snapshot metadata');
  }
  exactKeys(fields, FIELD_NAMES, 'fields');
  const parsed: Snapshot = {
    format: SNAPSHOT_FORMAT, callId, toolName, runId, agentSessionId, position, role, memberId,
    exit: exit as Snapshot['exit'], effect: effect as Snapshot['effect'], errorCode, durationMs,
    fields: { arguments: parseField(fields.arguments, 'arguments'), result: parseField(fields.result, 'result') },
  };
  const args = parsed.fields.arguments;
  if ((toolName === SUBMIT_TOOL || toolName === DRAFT_TOOL) && (args.state !== 'missing' || args.reason !== 'candidate_plaintext_never_retained')) {
    throw new Error('Candidate plaintext cannot be retained');
  }
  if (toolName === DRAFT_TOOL && (parsed.fields.result.state !== 'missing' ||
      parsed.fields.result.reason !== 'candidate_plaintext_never_retained')) throw new Error('Draft result cannot be retained');
  return parsed;
}

export const snapshotDigest = (snapshot: Snapshot) => sha256(JSON.stringify(snapshot));

// A page may start/end in a multibyte character. Move only inward and
// report the actual offsets. Citations still require exact boundaries.
export function byteSpan(bytes: Buffer, start: number, end: number) {
  while (start < end && (bytes[start]! & 0xc0) === 0x80) start++;
  while (end > start && end < bytes.length && (bytes[end]! & 0xc0) === 0x80) end--;
  return { start, end, text: bytes.toString('utf8', start, end) };
}

// A page always fits a single 2,000 UTF-16 unit citation, even for ASCII.
export const PAGE_BYTES = 2000;
