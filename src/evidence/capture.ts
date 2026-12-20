import { createHash } from 'node:crypto';

export function publicResult(raw: string, tool = 'ctf_material') {
  const field = archiveResult(tool, raw, MAX_FIELD_BYTES);
  if (field.state !== 'stored') throw new Error('Unverified result');
  return field.text;
}

// A settled record is supplied by the project's tool adapter. Its scope expires
// at the end of the action. Long-term reads use only archived, permitted fields.
export type SettledToolExecution = {
  runId: string; agentSessionId: string; toolCallId: string; toolName: string;
  position: string; role: string; memberId?: string; status: 'settled'; durationMs?: number;
  arguments: { kind: 'json'; value: unknown } | { kind: 'invalid' };
  result: {
    effect: 'none' | 'applied' | 'unknown';
    displayed?: string;
    outcome: ({ status: 'success'; content: { type: 'text'; text: string }[] }
      | { status: 'error' | 'denied' | 'cancelled'; error: { code: string; message: string; retryable?: boolean } }) &
      { data?: unknown };
  };
};
export type FieldName = 'arguments' | 'result';
export type MissingReason =
  | 'candidate_plaintext_never_retained' | 'not_permitted_by_retention'
  | 'host_reported_invalid_arguments' | 'arguments_value_missing';
export type ArchivedField =
  | {
      state: 'stored'; text: string; sha256: string; bytes: number; sourceBytes: number;
      truncated: boolean; hostRedacted: boolean; modeRedactions: number;
    }
  | { state: 'missing'; reason: MissingReason };
export type Snapshot = {
  format: 'claptheflag.snapshot/1';
  callId: string; toolName: string; runId: string; agentSessionId: string;
  position: string; role: string; memberId: string | null;
  exit: 'success' | 'error' | 'denied' | 'cancelled';
  effect: 'none' | 'applied' | 'unknown';
  errorCode: string | null;
  durationMs: number | null;
  fields: { arguments: ArchivedField; result: ArchivedField };
};
export type Retention = Readonly<Record<string, readonly FieldName[]>>;
export const SNAPSHOT_FORMAT = 'claptheflag.snapshot/1';
export const SUBMIT_TOOL = 'ctf_submit';
export const DRAFT_TOOL = 'ctf_draft';
export const HOST_PLACEHOLDER = '[REDACTED]';
export const MODE_PLACEHOLDER = '[MODE-REDACTED]';
export const MAX_FIELD_BYTES = 64 * 1024;

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const secretKeys = 'password|passwd|secret|token|api[_-]?key|private[_-]?key';
// Match visible ASCII non-delimiters like pairSecret so colons, brackets and short Basic tokens
// are redacted in full; in unstructured prose, leave plain words untouched for readability.
const authSecret = /\b(Bearer|Basic)([ \t]+)((?:(?![,;&"'}])[\x21-\x7e])+)/gi;
const secretLabel = new RegExp(`^(?:${secretKeys})[:=]$`, 'i');
const plainWord = /^[A-Za-z][a-z]*[.,;:!?]?$/;
const jsonSecret = new RegExp(`("(?:${secretKeys})"\\s*:\\s*)"((?:\\\\[\\s\\S]|[^"\\\\])*)"`, 'gi');
const pairSecret = new RegExp(
  `\\b(${secretKeys})(\\s*[:=]\\s*)("(?:\\\\[^\\n]|[^"\\\\\\n])*"|'(?:\\\\[^\\n]|[^'\\\\\\n])*'|[^\\s,;&"'}]+)`,
  'gi',
);
const tokenSecret = /\b(?:sk|rk)-[A-Za-z0-9_-]{16,}|\b(?:ghp|gho|ghs|ghu)_[A-Za-z0-9]{20,}|\bAKIA[0-9A-Z]{16}\b|\bxox[abprs]-[A-Za-z0-9-]{10,}/g;
const keyBlock = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g;

const isPlaceholder = (value: string) => value === HOST_PLACEHOLDER || value === MODE_PLACEHOLDER;
const unquote = (value: string) =>
  value.length >= 2 && ((value[0] === '"' && value.at(-1) === '"') || (value[0] === "'" && value.at(-1) === "'"))
    ? value.slice(1, -1) : value;

function validMaxBytes(max: number): number {
  if (!Number.isSafeInteger(max) || max < 0) throw new RangeError('maxFieldBytes must be a non-negative safe integer');
  return max === 0 ? 0 : max;
}

// Mode rules run before truncation so no partial credential survives the cut.
// Only exact Host or Mode placeholders are skipped; other '['-prefixed values are still redacted.
// For file ranges collect the union of matches on the unmodified text.
// In that mode every rule sees the same source offsets, even on overlaps.
function applyRedaction(text: string, mark?: (start: number, end: number) => void) {
  let count = 0;
  const hide = (match: string, at: number, prefix = '', suffix = '') => {
    count++;
    if (mark) {
      mark(at + prefix.length, at + match.length - suffix.length);
      return match;
    }
    return prefix + MODE_PLACEHOLDER + suffix;
  };
  const out = text
    .replace(keyBlock, (match, at: number) => hide(match, at))
    .replace(tokenSecret, (match, at: number) => hide(match, at))
    .replace(authSecret, (match, scheme: string, space: string, value: string, offset: number, full: string) => {
      if (isPlaceholder(value) || secretLabel.test(value)) return match;
      let i = offset;
      while (i > 0 && (full[i - 1] === ' ' || full[i - 1] === '\t')) i--;
      const structured = i === 0 || /[\r\n:=,"'{(\[;]/.test(full[i - 1]!);
      if (!structured && plainWord.test(value)) return match;
      return hide(match, offset, scheme + space);
    })
    .replace(jsonSecret, (match, prefix: string, value: string, at: number) =>
      isPlaceholder(value) ? match : hide(match, at, prefix + '"', '"'))
    .replace(pairSecret, (match, key: string, sep: string, value: string, at: number) =>
      isPlaceholder(unquote(value)) ? match : hide(match, at, key + sep));
  return { text: out, count };
}

export function redactForArchive(text: string) {
  return applyRedaction(text);
}

// Scan before slicing. The caller supplies a validated UTF-8 span. For a
// mixed binary file keep invalid bytes outside the span at their byte offsets.
export function fileDisplay(bytes: Buffer, span: { start: number; end: number; text: string }) {
  const { start, end } = span;
  const decoded = bytes.toString('utf8');
  const source = Buffer.from(decoded).equals(bytes) ? decoded : bytes.toString('latin1').replace(/[\x80-\xff]/g, '~');
  const mask = new Uint8Array(source.length);
  applyRedaction(source, (a, b) => mask.fill(1, a, b));
  const redactions: [number, number][] = [];
  let pos = 0, offset = 0, cursor = start, text = '';
  while (pos < source.length) {
    const left = mask.indexOf(1, pos);
    if (left < 0) break;
    const stop = mask.indexOf(0, left);
    const right = stop < 0 ? source.length : stop;
    offset += Buffer.byteLength(source.slice(pos, left));
    const a = Math.max(start, offset);
    offset += Buffer.byteLength(source.slice(left, right));
    const b = Math.min(end, offset);
    if (b > a) {
      text += bytes.toString('utf8', cursor, a) + MODE_PLACEHOLDER;
      redactions.push([a, b]);
      cursor = b;
    }
    pos = right;
  }
  if (!redactions.length) return span;
  text += bytes.toString('utf8', cursor, end);
  return { start, end, text, displayBytes: Buffer.byteLength(text), redactions };
}

// File fields are strings before JSON escaping. A regex over the serialized
// envelope can consume delimiters, backslashes or part of a sibling field.
export function fileJSON(value: unknown, page = false) {
  let count = 0;
  const text = JSON.stringify(value, function (key, field) {
    if (typeof field !== 'string') return field;
    if (page && key === 'text' && this === value && Array.isArray(this.redactions)) {
      count += this.redactions.length;
      return field; // fileDisplay already projected the full-file mask.
    }
    const filtered = redactForArchive(field);
    count += filtered.count;
    return filtered.text;
  });
  return { text, count };
}

function truncate(text: string, max: number) {
  const bytes = encoder.encode(text);
  if (bytes.length <= max) return { text, truncated: false };
  if (max === 0) return { text: '', truncated: true };
  let end = max;
  while (end > 0 && (bytes[end]! & 0xc0) === 0x80) end--;
  return { text: decoder.decode(bytes.subarray(0, end)), truncated: true };
}

// Host-redacted text is kept as received; only the marker is recorded, never a guess at the original.
export function archive(raw: string, max: number): ArchivedField {
  return storedField(raw, max, redactForArchive(raw));
}

export function archiveResult(tool: string, raw: string, max: number): ArchivedField {
  if (tool !== 'read_file') return archive(raw, max);
  let page: unknown;
  try { page = JSON.parse(raw); } catch { return archive(raw, max); }
  return storedField(raw, max, fileJSON(page, true));
}

function storedField(raw: string, max: number, redacted: { text: string; count: number }): ArchivedField {
  const hostRedacted = raw.includes(HOST_PLACEHOLDER);
  const { text, truncated } = truncate(redacted.text, max);
  return {
    state: 'stored', text, sha256: createHash('sha256').update(text).digest('hex'),
    bytes: encoder.encode(text).byteLength, sourceBytes: encoder.encode(raw).byteLength,
    truncated, hostRedacted, modeRedactions: redacted.count,
  };
}

function archiveArguments(record: SettledToolExecution, allowed: readonly FieldName[], max: number): ArchivedField {
  if (record.toolName === SUBMIT_TOOL || record.toolName === DRAFT_TOOL) return { state: 'missing', reason: 'candidate_plaintext_never_retained' };
  if (!allowed.includes('arguments')) return { state: 'missing', reason: 'not_permitted_by_retention' };
  if (record.arguments.kind !== 'json') return { state: 'missing', reason: 'host_reported_invalid_arguments' };
  const serialized = JSON.stringify(record.arguments.value);
  if (serialized !== undefined && (record.toolName === 'write_file' || record.toolName === 'edit_file'))
    return storedField(serialized, max, fileJSON(record.arguments.value));
  return serialized === undefined ? { state: 'missing', reason: 'arguments_value_missing' } : archive(serialized, max);
}

export function resultText(result: SettledToolExecution['result']) {
  if (result.displayed !== undefined) return result.displayed;
  const { outcome } = result;
  const parts = outcome.status === 'success'
    ? outcome.content.map(part => part.text)
    : [`${outcome.error.code}: ${outcome.error.message}`];
  if (outcome.data !== undefined) {
    const data = JSON.stringify(outcome.data);
    if (data !== undefined) parts.push(data);
  }
  return parts.join('\n');
}

export function toSnapshot(record: SettledToolExecution, allowed: readonly FieldName[], max = MAX_FIELD_BYTES): Snapshot {
  const limit = validMaxBytes(max);
  const outcome = record.result.outcome;
  return {
    format: SNAPSHOT_FORMAT,
    callId: String(record.toolCallId), toolName: record.toolName,
    runId: String(record.runId), agentSessionId: String(record.agentSessionId),
    position: String(record.position), role: String(record.role), memberId: record.memberId ?? null,
    exit: outcome.status, effect: record.result.effect,
    errorCode: outcome.status === 'success' ? null : outcome.error.code,
    durationMs: record.durationMs ?? null,
    fields: {
      arguments: archiveArguments(record, allowed, limit),
      result: record.toolName === DRAFT_TOOL ? {state:'missing',reason:'candidate_plaintext_never_retained'} :
        allowed.includes('result') ? archiveResult(record.toolName, resultText(record.result), limit)
        : { state: 'missing', reason: 'not_permitted_by_retention' },
    },
  };
}

// A callback cannot retain a live reader or switch execution identities.
export function withinCapture<T>(record: SettledToolExecution | undefined, active: () => boolean,
  policy: Retention, use: (read: (run: string, session: string, action: string) => Snapshot | null) => T): T {
  let open = true;
  try {
    return use((run, session, action) => {
      if (!open || !active() || !record || record.status !== 'settled' || run !== record.runId ||
          session !== record.agentSessionId || action !== record.toolCallId || !Object.hasOwn(policy, record.toolName)) return null;
      return toSnapshot(record, policy[record.toolName]!);
    });
  } finally { open = false; }
}
