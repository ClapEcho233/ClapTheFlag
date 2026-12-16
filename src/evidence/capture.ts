import { createHash } from 'node:crypto';
import type { SaturnPluginRegistrarV1, SettledToolExecution } from '@saturn-universe/plugin-sdk';
import { withRecords } from '../records.js';

// Plugin side: no evidence store, no SQLite. Only turns settled Host records into JSON payloads.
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
  durationMs: number | null; // settled pages carry no timing, so it stays unknown
  fields: { arguments: ArchivedField; result: ArchivedField };
};
export type Retention = Readonly<Record<string, readonly FieldName[]>>;
export type CaptureResult =
  | { status: 'captured'; snapshots: Snapshot[] }
  | {
      status: 'unavailable';
      reason: 'query_api_missing' | 'cancelled' | 'invalid_scope' | 'cross_run' | 'callback_ended' | 'host_refused';
    };

export const SNAPSHOT_FORMAT = 'claptheflag.snapshot/1';
export const SUBMIT_TOOL = 'ctf_submit';
export const HOST_PLACEHOLDER = '[REDACTED]';
export const MODE_PLACEHOLDER = '[MODE-REDACTED]';
export const MAX_FIELD_BYTES = 64 * 1024;

const PAGE_LIMIT = 50;
const MAX_PAGES = 200;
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
export function redactForArchive(text: string) {
  let count = 0;
  const hide = (prefix = '', suffix = '') => { count++; return prefix + MODE_PLACEHOLDER + suffix; };
  const out = text
    .replace(keyBlock, () => hide())
    .replace(tokenSecret, () => hide())
    .replace(authSecret, (match, scheme: string, space: string, value: string, offset: number, full: string) => {
      if (isPlaceholder(value) || secretLabel.test(value)) return match;
      let i = offset;
      while (i > 0 && (full[i - 1] === ' ' || full[i - 1] === '\t')) i--;
      const structured = i === 0 || /[\r\n:=,"'{(\[;]/.test(full[i - 1]!);
      if (!structured && plainWord.test(value)) return match;
      return hide(scheme + space);
    })
    .replace(jsonSecret, (match, prefix: string, value: string) =>
      isPlaceholder(value) ? match : hide(prefix + '"', '"'))
    .replace(pairSecret, (match, key: string, sep: string, value: string) =>
      isPlaceholder(unquote(value)) ? match : hide(key + sep));
  return { text: out, count };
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
function archive(raw: string, max: number): ArchivedField {
  const hostRedacted = raw.includes(HOST_PLACEHOLDER);
  const redacted = redactForArchive(raw);
  const { text, truncated } = truncate(redacted.text, max);
  return {
    state: 'stored', text, sha256: createHash('sha256').update(text).digest('hex'),
    bytes: encoder.encode(text).byteLength, sourceBytes: encoder.encode(raw).byteLength,
    truncated, hostRedacted, modeRedactions: redacted.count,
  };
}

function archiveArguments(record: SettledToolExecution, allowed: readonly FieldName[], max: number): ArchivedField {
  if (record.toolName === SUBMIT_TOOL) return { state: 'missing', reason: 'candidate_plaintext_never_retained' };
  if (!allowed.includes('arguments')) return { state: 'missing', reason: 'not_permitted_by_retention' };
  if (record.arguments.kind !== 'json') return { state: 'missing', reason: 'host_reported_invalid_arguments' };
  const serialized = JSON.stringify(record.arguments.value);
  return serialized === undefined ? { state: 'missing', reason: 'arguments_value_missing' } : archive(serialized, max);
}

export function resultText(result: SettledToolExecution['result']) {
  const { outcome } = result;
  const parts = outcome.status === 'success'
    ? outcome.content.map(part => part.type === 'text' ? part.text
      : part.type === 'file' ? `[file ${part.name}]` : `[image${part.alt ? ' ' + part.alt : ''}]`)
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
    durationMs: null,
    fields: {
      arguments: archiveArguments(record, allowed, limit),
      result: allowed.includes('result') ? archive(resultText(record.result), limit)
        : { state: 'missing', reason: 'not_permitted_by_retention' },
    },
  };
}

function classify(error: unknown, signal: AbortSignal, hasApi: boolean): Extract<CaptureResult, { status: 'unavailable' }>['reason'] {
  if (!hasApi) return 'query_api_missing';
  if (signal.aborted) return 'cancelled';
  const message = error instanceof Error ? error.message : '';
  if (/Cross-run/.test(message)) return 'cross_run';
  if (/Invalid record scope/.test(message)) return 'invalid_scope';
  if (/callback ended/i.test(message)) return 'callback_ended';
  return 'host_refused';
}

// Shared paged reader for captureSnapshots and the memory plugin: guards against cursor cycles,
// page-cap truncation, mid-flight aborts and advancing past unsettled in-scope records.
export async function readRecordPages(
  api: Pick<SaturnPluginRegistrarV1, 'queryToolExecutions'>,
  scope: {
    runId: SettledToolExecution['runId'];
    agentSessionId: SettledToolExecution['agentSessionId'];
    signal: AbortSignal;
    targetRunId?: SettledToolExecution['runId'];
  },
  allowedTools: readonly string[],
  options: { after?: SettledToolExecution['position']; maxPages?: number } = {},
): Promise<{ records: SettledToolExecution[]; last: SettledToolExecution['position'] | undefined }> {
  const maxPages = options.maxPages ?? MAX_PAGES;
  if (!Number.isSafeInteger(maxPages) || maxPages < 1) throw new RangeError('maxPages must be a positive safe integer');
  return withRecords(api, {
    runId: scope.runId, agentSessionId: scope.agentSessionId, signal: scope.signal, allowedTools,
  }, async (_, page) => {
    const target = scope.targetRunId ?? scope.runId;
    const seen = new Set<string>();
    const cursors = new Set<SettledToolExecution['position']>(options.after === undefined ? [] : [options.after]);
    const records: SettledToolExecution[] = [];
    let after = options.after;
    let last = after;
    let blocked = false;
    for (let i = 0; i < maxPages; i++) {
      scope.signal.throwIfAborted();
      const next = await page(target, { ...(after === undefined ? {} : { after }), limit: PAGE_LIMIT });
      for (const record of next.records) {
        const id = String(record.toolCallId);
        if (seen.has(id)) continue;
        seen.add(id);
        records.push(record);
      }
      if (!blocked) {
        if (next.last !== undefined) last = next.last;
        if (next.hasUnsettled) blocked = true;
      }
      if (next.nextAfter === undefined) return { records, last };
      if (cursors.has(next.nextAfter)) throw new Error('Pagination cursor repeated');
      cursors.add(next.nextAfter);
      after = next.nextAfter;
    }
    throw new Error('Pagination limit exceeded');
  });
}

// Call only while handling a Host callback for the same Run. Any failure yields no snapshot at all.
export async function captureSnapshots(
  api: Pick<SaturnPluginRegistrarV1, 'queryToolExecutions'>,
  scope: {
    runId: SettledToolExecution['runId'];
    agentSessionId: SettledToolExecution['agentSessionId'];
    signal: AbortSignal;
    targetRunId?: SettledToolExecution['runId'];
  },
  retention: Retention,
  options: { maxFieldBytes?: number } = {},
): Promise<CaptureResult> {
  const maxFieldBytes = validMaxBytes(options.maxFieldBytes ?? MAX_FIELD_BYTES);
  const policy = new Map(Object.entries(retention));
  try {
    const { records } = await readRecordPages(api, scope, [...policy.keys()]);
    return {
      status: 'captured',
      snapshots: records.map(record => toSnapshot(record, policy.get(record.toolName) ?? [], maxFieldBytes)),
    };
  } catch (error) {
    return { status: 'unavailable', reason: classify(error, scope.signal, !!api.queryToolExecutions) };
  }
}
