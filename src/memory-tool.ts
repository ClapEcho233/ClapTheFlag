import type {
  SaturnPluginRegistrarV1, SettledToolExecution, ToolContext,
} from '@saturn-universe/plugin-sdk';
import { readRecordPages, toSnapshot, type Retention } from './evidence/capture.js';
import { callMemory, MAX_FRAME_BYTES, type MemoryOp } from './memory-channel.js';

type Position = SettledToolExecution['position'];
type Api = Pick<SaturnPluginRegistrarV1, 'workspaceRoot' | 'queryToolExecutions' | 'registerTool' | 'registerContextProvider'>;
type Scope = { runId: SettledToolExecution['runId']; agentSessionId: SettledToolExecution['agentSessionId']; sessionId: string };
type Cursor = { after?: Position; sent: Set<string>; queue: Promise<unknown> };
export type CaptureStatus = 'ingested' | 'unbound' | 'refused' | 'unavailable';

// Only material reads and the submission acknowledgement become ToolTraces. Memory tools are left
// out so that a brief or an earlier quote can never be cited as the source of a new fact.
export const RETENTION: Retention = { ctf_material: ['arguments', 'result'], ctf_submit: ['result'] };
// Mirrors ledger KINDS without bundling the ledger; a unit test keeps the two lists equal.
export const NOTE_KINDS = ['fact', 'note', 'hint', 'cve_lead', 'candidate_flag', 'attempt_failed', 'ruled_out'] as const;
export const BRIEF_PROVIDER = 'claptheflag-brief';
const MAX_TRACKED_RUNS = 32;
const main = { scope: { kind: 'role', roles: ['main'] } } as const;
const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const text = (max: number) => ({ type: 'string', minLength: 1, maxLength: max });
const citation = {
  type: 'object',
  properties: {
    traceId: text(128), version: { type: 'integer', minimum: 1 }, field: { type: 'string', enum: ['arguments', 'result'] },
    start: { type: 'integer', minimum: 0 }, end: { type: 'integer', minimum: 1 }, quote: text(2000),
  },
  required: ['traceId', 'version', 'field', 'start', 'end', 'quote'],
  additionalProperties: false,
};
// No trial, job, run, session, worker, branch, reader or endpoint field: the controller derives them.
export const SCHEMAS = {
  ctf_material: { type: 'object', properties: { name: text(200) }, required: ['name'], additionalProperties: false },
  ask_memory: { type: 'object', properties: { query: text(256) }, required: ['query'], additionalProperties: false },
  read_trace: {
    type: 'object',
    properties: {
      traceId: text(128), version: { type: 'integer', minimum: 1 }, field: { type: 'string', enum: ['arguments', 'result'] },
      start: { type: 'integer', minimum: 0 }, end: { type: 'integer', minimum: 1 },
    },
    required: ['traceId', 'version', 'field'],
    additionalProperties: false,
  },
  propose_note: {
    type: 'object',
    properties: {
      kind: { type: 'string', enum: [...NOTE_KINDS] }, topic: text(200), assertion: text(2000),
      citations: { type: 'array', items: citation, maxItems: 16 },
      scope: { type: 'string', enum: ['branch', 'worker'] }, appliesTo: text(500), reopenWhen: text(500),
      submission: {
        type: 'object', properties: { id: text(128), digest: { type: 'string', pattern: '^[0-9a-f]{64}$' } },
        required: ['id', 'digest'], additionalProperties: false,
      },
      verify: { type: 'boolean' },
    },
    required: ['kind', 'topic'],
    additionalProperties: false,
  },
} as const;

const success = (value: unknown, effect: 'none' | 'applied' = 'none') =>
  ({ effect, outcome: { status: 'success', content: [{ type: 'text', text: JSON.stringify(value) }] } } as const);
const failure = (code: string, message: string) =>
  ({ effect: 'none', outcome: { status: 'error', error: { code, message, retryable: false } } } as const);

// Group snapshots so that every ingest frame stays under the channel limit.
function batches<T>(items: readonly T[]) {
  const out: T[][] = [];
  let current: T[] = [];
  let size = 0;
  for (const item of items) {
    const bytes = Buffer.byteLength(JSON.stringify(item)) + 1;
    if (current.length && size + bytes > MAX_FRAME_BYTES - 4096) {
      out.push(current);
      current = [];
      size = 0;
    }
    current.push(item);
    size += bytes;
  }
  if (current.length) out.push(current);
  return out;
}

export function registerMemory(api: Api, lifetime: AbortSignal) {
  const root = api.workspaceRoot;
  // Per Run and AgentSession: Host cursor, call IDs already accepted and a queue that keeps
  // collect and tool-entry captures from racing each other.
  const cursors = new Map<string, Cursor>();
  lifetime.addEventListener('abort', () => cursors.clear(), { once: true });

  async function captureOnce(scope: Scope, cursor: Cursor, signal: AbortSignal): Promise<CaptureStatus> {
    let pages: { records: SettledToolExecution[]; last: Position | undefined };
    try {
      pages = await readRecordPages(
        api,
        { runId: scope.runId, agentSessionId: scope.agentSessionId, signal },
        Object.keys(RETENTION),
        cursor.after === undefined ? {} : { after: cursor.after },
      );
    } catch {
      // Outside a callback, another Run, cancellation, cursor cycle, page cap or missing API: no snapshot, no guess.
      return 'unavailable';
    }
    // The Host cursor already skips old pages; call IDs also guard against overlap and repeats.
    const fresh = pages.records.filter(r => !cursor.sent.has(String(r.toolCallId)));
    const items = fresh.map(r => ({ status: r.status, snapshot: toSnapshot(r, RETENTION[r.toolName] ?? []) }));
    const origin = { runId: scope.runId, sessionId: scope.sessionId, agentSessionId: scope.agentSessionId };
    for (const batch of batches(items)) {
      const reply = await callMemory(root, 'ingest', origin, { records: batch }, signal);
      if (!reply.ok) return reply.error.code === 'unbound' ? 'unbound' : 'refused';
    }
    for (const r of fresh) cursor.sent.add(String(r.toolCallId));
    if (pages.last !== undefined) cursor.after = pages.last;
    return 'ingested';
  }

  function capture(scope: Scope, signal: AbortSignal): Promise<CaptureStatus> {
    const key = scope.runId + '\0' + scope.agentSessionId;
    let cursor = cursors.get(key);
    if (!cursor) {
      if (cursors.size >= MAX_TRACKED_RUNS) cursors.delete(cursors.keys().next().value!);
      cursor = { sent: new Set(), queue: Promise.resolve() };
      cursors.set(key, cursor);
    }
    // Pass the cursor object directly so mid-flight eviction or disposal never hits an undefined map entry.
    const entry = cursor;
    const task = entry.queue.then(() => captureOnce(scope, entry, signal)).catch(() => 'unavailable' as const);
    entry.queue = task;
    return task;
  }

  async function call(op: MemoryOp, payload: unknown, ctx: ToolContext, ingest: boolean) {
    const signal = AbortSignal.any([ctx.signal, lifetime]);
    signal.throwIfAborted();
    // Solver inputs cannot forge plugin-added capture status even if Host schema checks are bypassed.
    if (isObject(payload) && Object.hasOwn(payload, 'capture')) {
      return { ok: false as const, error: { code: 'invalid_input', message: '不支持的参数 capture' } };
    }
    const scope = { runId: ctx.runId, sessionId: ctx.sessionId, agentSessionId: ctx.agentSessionId };
    try {
      const status = ingest ? await capture(scope, signal) : 'ingested';
      const body = status !== 'ingested' && isObject(payload) ? { ...payload, capture: status } : payload;
      return await callMemory(root, op, scope, body, signal);
    } catch {
      if (signal.aborted) throw signal.reason;
      return { ok: false as const, error: { code: 'memory_unavailable', message: '离线记忆服务不可用' } };
    }
  }

  const tool = (name: keyof typeof SCHEMAS, description: string, effects: 'read' | 'idempotent_write',
    invoke: (input: unknown, ctx: ToolContext) => Promise<ReturnType<typeof success> | ReturnType<typeof failure>>) =>
    api.registerTool({
      name, description, inputSchema: SCHEMAS[name], effects, supportsIdempotencyKey: true, timeoutMs: 5000,
      concurrency: effects === 'read' ? 'parallel' : 'serial_per_run',
    }, { invoke }, main);

  tool('ctf_material', 'Read one public task material by file name.', 'read', async (input, ctx) => {
    const reply = await call('material', input, ctx, false);
    if (!reply.ok) return failure(reply.error.code, reply.error.message);
    const result = reply.result as { text?: unknown };
    return typeof result?.text === 'string' ? { effect: 'none', outcome: { status: 'success',
      content: [{ type: 'text', text: result.text }] } } : failure('invalid_reply', '离线记忆服务返回无效结果');
  });
  tool('ask_memory', 'Search archived tool output and visible ledger entries. Returns raw slices with evidence pointers. Hitting an unverified branch inference may start one independent review.',
    'read', async (input, ctx) => {
      const reply = await call('ask', input, ctx, true);
      return reply.ok ? success(reply.result) : failure(reply.error.code, reply.error.message);
    });
  tool('read_trace', 'Read an archived trace field or byte range [start, end) that you are permitted to see.',
    'read', async (input, ctx) => {
      const reply = await call('read_trace', input, ctx, true);
      return reply.ok ? success(reply.result) : failure(reply.error.code, reply.error.message);
    });
  tool('propose_note', 'Propose a note for the ledger proposal zone. Set verify when you intend to rely on it as a fact.',
    'idempotent_write', async (input, ctx) => {
      const reply = await call('propose', input, ctx, true);
      if (!reply.ok) return failure(reply.error.code, reply.error.message);
      const { entryId, review, written } = reply.result as { entryId: string; review: unknown; written: boolean };
      return success({ entryId, review }, written ? 'applied' : 'none');
    });

  api.registerContextProvider({
    id: BRIEF_PROVIDER, version: '1', phase: 'extensions', priority: 50, required: false, timeoutMs: 5000,
    async collect(input) {
      const contribution = { providerId: BRIEF_PROVIDER, version: '1', prompt: [], tools: [], relevantTurnIds: [] };
      const signal = AbortSignal.any([input.signal, lifetime]);
      const scope = { runId: input.runId, sessionId: input.sessionId, agentSessionId: input.agentSessionId };
      try {
        signal.throwIfAborted();
        const status = await capture(scope, signal);
        const body = status === 'ingested' ? {} : { capture: status };
        const brief = await callMemory(root, 'brief', scope, body, signal);
        const { briefId, text } = (brief.ok ? brief.result : {}) as { briefId?: unknown; text?: unknown };
        if (typeof briefId !== 'string' || typeof text !== 'string') return { ...contribution, background: [] };
        // Recorded as submitted just before handing it to the Host. Optional sections can still be
        // trimmed, so the controller never marks a brief as visible from here.
        const ack = await callMemory(root, 'brief_submitted', scope, { briefId }, signal);
        if (!ack.ok) return { ...contribution, background: [] };
        return { ...contribution, background: [{
          id: BRIEF_PROVIDER, source: 'claptheflag', priority: 50, text, required: false, placement: 'suffix',
        }] };
      } catch {
        return { ...contribution, background: [] };
      }
    },
  }, main);
}
