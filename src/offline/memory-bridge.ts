import { once } from 'node:events';
import { createServer, type Socket } from 'node:net';
import type { Evaluation } from '../evaluation.js';
import type { Retention } from '../evidence/capture.js';
import { CHANNEL_KINDS, parseProposal, type Entry, type Proposal, type Reader } from '../evidence/ledger.js';
import { MemoryAgent, type ReviewConfig, type ReviewMeter, type Reviewer } from '../evidence/review.js';
import type { EvidenceStore } from '../evidence/store.js';
import { FIELD_NAMES } from '../evidence/traces.js';
import type { Binding } from '../judging.js';
import { encodeFrame, MAX_FRAME_BYTES, MEMORY_OPS, memorySocket, readFrame, type MemoryOp } from '../memory-channel.js';
import { RETENTION } from '../memory-tool.js';

// Real workspace generations belong to stage 4 (isolation and recovery). Until then every
// offline trial runs in one fixed generation, so no entry can go stale through a workspace change.
export const OFFLINE_WORKSPACE = 'offline-g1';
// The simulated reviewer runs only inside this controller process and receives only the review
// package, so the offline demo treats isolation, cancellation, metering and authorization as met.
export const OFFLINE_REVIEW: ReviewConfig = {
  isolation: true, cancellation: true, metering: true, authorized: { review: true, dataUse: true },
};

const CAPTURE_OPS = new Set<MemoryOp>(['ask', 'brief', 'read_trace', 'propose', 'material']);
const CAPTURE_FAILURES = ['unavailable', 'refused', 'unbound'] as const;
type CaptureFailure = typeof CAPTURE_FAILURES[number];

class Refusal extends Error {
  constructor(readonly code: string, readonly audited: boolean, message = code) { super(message); }
}
const refuse = (code: string) => new Refusal(code, true);
const reject = (code: string, message: string) => new Refusal(code, false, message);

type Payload = Record<string, unknown>;
const isObject = (value: unknown): value is Payload =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

function fields(value: unknown, required: readonly string[], optional: readonly string[] = []): Payload {
  if (!isObject(value)) throw reject('invalid_input', '参数必须是对象');
  for (const key of Object.keys(value)) {
    if (!required.includes(key) && !optional.includes(key)) throw reject('invalid_input', '不支持的参数 ' + key.slice(0, 40));
  }
  for (const key of required) if (!(key in value)) throw reject('invalid_input', '缺少参数 ' + key);
  return value;
}

function envelope(frame: unknown) {
  let parts: Payload;
  let o: Payload;
  try {
    parts = fields(frame, ['op', 'origin', 'payload']);
    o = fields(parts.origin, ['runId', 'sessionId', 'agentSessionId']);
  } catch {
    throw refuse('invalid_envelope');
  }
  const { op, payload } = parts;
  if (!MEMORY_OPS.includes(op as MemoryOp)) throw refuse('unknown_op');
  if (![o.runId, o.sessionId, o.agentSessionId].every(v => typeof v === 'string' && v && v.length <= 256)) {
    throw refuse('invalid_origin');
  }
  return { op: op as MemoryOp, origin: o as Binding, payload };
}

function stripCapture(op: MemoryOp, rawPayload: unknown): { payload: unknown; capture: CaptureFailure | undefined } {
  if (!CAPTURE_OPS.has(op) || !isObject(rawPayload) || !('capture' in rawPayload)) {
    return { payload: rawPayload, capture: undefined };
  }
  const value = rawPayload.capture;
  if (typeof value !== 'string' || !CAPTURE_FAILURES.includes(value as CaptureFailure)) {
    throw reject('invalid_input', 'capture 取值无效');
  }
  const { capture: _c, ...rest } = rawPayload;
  return { payload: rest, capture: value as CaptureFailure };
}

// Trim whole entries (inferred first) then whole slices so an ask reply stays within the frame limit.
function fitAsk<S, E extends { status: string }, R>(
  allSlices: readonly S[], allEntries: readonly E[], reviews: readonly R[], capture: CaptureFailure | undefined,
) {
  const slices = [...allSlices];
  const entries = [...allEntries];
  let omitted = 0;
  const build = () => ({ slices, entries, reviews, omitted, ...(capture ? { capture } : {}) });
  const fits = () => Buffer.byteLength(JSON.stringify({ ok: true, result: build() })) + 1 <= MAX_FRAME_BYTES;
  while (!fits()) {
    const inferred = entries.findLastIndex(e => e.status === 'inferred');
    if (inferred !== -1) { entries.splice(inferred, 1); omitted++; }
    else if (entries.length) { entries.pop(); omitted++; }
    else if (slices.length) { slices.pop(); omitted++; }
    else break;
  }
  return build();
}

// Review requests share the task's request ledger. No separate quota; unknown usage stays pending.
function evaluationMeter(evaluation: Evaluation, trialId: string): ReviewMeter {
  return {
    reserve: call => call.trialId === trialId && evaluation.acceptsRequests(trialId),
    settle(id, usage) {
      evaluation.recordUsage(trialId, { id, purpose: 'review', input: usage?.input ?? null, output: usage?.output ?? null });
    },
    // Released calls were never sent and leave no usage row.
    release() {},
  };
}

export async function listenForMemory(options: {
  root: string; evaluation: Evaluation; evidence: EvidenceStore; trialId: string;
  materials: readonly { name: string; text: string }[];
  review: ReviewConfig; reviewer?: Reviewer;
  retention?: Retention; idleMs?: number;
}) {
  const { evaluation, evidence, trialId, materials } = options;
  const retention = options.retention ?? RETENTION;
  const idleMs = options.idleMs ?? 5000;
  const { jobId, workerId } = evaluation.worker(trialId);
  const branchId = `${jobId}:main`;
  evidence.registerTrial({ trialId, jobId });
  evidence.registerBranch({ trialId, workerId, branchId, workspace: OFFLINE_WORKSPACE });
  // The only reader this channel serves: the trial's main Worker on its main branch.
  const reader: Reader = { trialId, id: `solver:${workerId}`, workerId, branchId };
  const requester = `worker:${workerId}`;
  const agent = new MemoryAgent(evidence, {
    config: options.review, meter: evaluationMeter(evaluation, trialId),
    ...(options.reviewer ? { reviewer: options.reviewer } : {}),
  });
  const lifetime = new AbortController();
  const reviews = new Set<Promise<unknown>>();
  const issued = new Set<string>();
  const submitted: string[] = [];
  let binding: Binding | null = null;
  let failure = false;

  function startReview(requestId: string) {
    const task = agent.process(trialId, requestId, lifetime.signal).catch(() => { failure = true; });
    reviews.add(task);
    void task.finally(() => reviews.delete(task));
  }

  function noteCapture(op: MemoryOp, capture: CaptureFailure | undefined) {
    if (capture !== undefined) {
      evaluation.channelEvent(trialId, 'capture_unavailable', { channel: 'memory', op, capture });
    }
  }

  type ReviewOutcome = {
    review: { state: string; reason: string | null; nonconforming?: true };
    fresh: boolean;
  };

  // §5.4: assess only inferred notes the Solver intends to rely on. Already-verified entries report
  // their recorded review directly without opening another request.
  function review(entry: Entry): ReviewOutcome {
    if (CHANNEL_KINDS.includes(entry.kind)) {
      return { review: { state: 'skipped', reason: 'channel_kind_not_promoted' }, fresh: false };
    }
    if (entry.status === 'verified' && entry.verification?.requestId) {
      const existing = evidence.review(trialId, entry.verification.requestId);
      return { review: { state: existing.state, reason: existing.reason }, fresh: false };
    }
    if (entry.status !== 'inferred') {
      return { review: { state: 'skipped', reason: 'not_inferred' }, fresh: false };
    }
    const { request, fresh, nonconforming } = agent.request(trialId, entry.id, { requester, rev: entry.rev });
    let current = request;
    if (current.state === 'pending') {
      startReview(current.id);
      try { current = evidence.review(trialId, current.id); } catch { /* keep opened state */ }
    }
    return {
      review: { state: current.state, reason: current.reason, ...(nonconforming ? { nonconforming: true as const } : {}) },
      fresh,
    };
  }

  const scopeOf = (p: Proposal) => p.scope === 'worker' ? `worker:${workerId}` : `branch:${branchId}`;
  const sameRevision = (e: Entry, latest: Entry, p: Proposal) =>
    e.author === requester && e.conditions.branchId === branchId && e.kind === p.kind && e.topic === p.topic &&
    e.assertion === p.assertion &&
    (e.scope === scopeOf(p) || e.scope === 'shared_ground_truth' || latest.scope === 'shared_ground_truth') &&
    e.conditions.appliesTo === p.appliesTo && e.conditions.reopenWhen === p.reopenWhen &&
    (e.relations.submission?.id ?? null) === (p.submission?.id ?? null) &&
    (e.relations.submission?.digest ?? null) === (p.submission?.digest ?? null) &&
    JSON.stringify(e.citations) === JSON.stringify(p.citations);

  // Match against the current revision lineage (starting from rev 1 or the latest restore) so replays
  // still dedupe after review narrows citations, after sharing, or after retraction.
  function findExisting(p: Proposal): Entry | undefined {
    const grouped = new Map<string, Entry[]>();
    for (const rev of evidence.revisionsBy(trialId, requester)) {
      const list = grouped.get(rev.id);
      if (list) list.push(rev);
      else grouped.set(rev.id, [rev]);
    }
    let retracted: Entry | undefined;
    for (const revs of grouped.values()) {
      revs.sort((a, b) => a.rev - b.rev);
      const latest = revs.at(-1)!;
      const start = revs.findLastIndex(r => r.rev === 1 || r.relations.restores !== null);
      const lineage = start === -1 ? revs : revs.slice(start);
      if (!lineage.some(r => sameRevision(r, latest, p))) continue;
      if (latest.status === 'inferred' || latest.status === 'verified') return latest;
      if (latest.status === 'contested' || latest.status === 'superseded') retracted ??= latest;
    }
    return retracted;
  }

  const handlers: Record<MemoryOp, (payload: unknown, capture: CaptureFailure | undefined) => unknown> = {
    ingest(payload) {
      const { records } = fields(payload, ['records']);
      if (!Array.isArray(records) || records.length > 10_000) throw reject('invalid_input', '记录批次无效');
      const counts = { stored: 0, duplicate: 0, rejected: 0 };
      for (const item of records) {
        try {
          const { status, snapshot } = fields(item, ['status', 'snapshot']);
          // Ownership, settlement and per-field retention are checked before the store parses the snapshot.
          if (status !== 'settled' || !isObject(snapshot) || snapshot.runId !== binding!.runId ||
              snapshot.agentSessionId !== binding!.agentSessionId ||
              typeof snapshot.toolName !== 'string' || !Object.hasOwn(retention, snapshot.toolName) ||
              !isObject(snapshot.fields)) {
            throw new Error('record outside the bound run or retention policy');
          }
          const allowed = retention[snapshot.toolName]!;
          for (const name of FIELD_NAMES) {
            const field = snapshot.fields[name];
            if (!isObject(field) || (!allowed.includes(name) && field.state !== 'missing')) {
              throw new Error('field outside retention policy');
            }
          }
          counts[evidence.putSnapshot({ trialId, branchId }, snapshot).fresh ? 'stored' : 'duplicate']++;
        } catch {
          counts.rejected++;
        }
      }
      if (counts.rejected) evaluation.refused(trialId, 'memory', 'ingest', 'record_rejected');
      return counts;
    },
    brief(payload, capture) {
      fields(payload, []);
      noteCapture('brief', capture);
      const draft = evidence.render(reader, 'main');
      if (!draft.entries.length && !draft.notices.length) return { briefId: null };
      const brief = evidence.issueBrief(reader, 'main');
      issued.add(brief.id!);
      return { briefId: brief.id, text: brief.text };
    },
    brief_submitted(payload) {
      const { briefId } = fields(payload, ['briefId']);
      if (typeof briefId !== 'string' || !issued.delete(briefId)) throw refuse('unknown_brief');
      // Submitted to the Host only. Optional sections may be trimmed, so nothing here means visible.
      evidence.markBrief(trialId, briefId, 'submitted');
      submitted.push(briefId);
      return {};
    },
    material(payload, capture) {
      const { name } = fields(payload, ['name']);
      noteCapture('material', capture);
      const found = materials.find(m => m.name === name);
      if (!found) throw reject('material_not_found', '文件不存在');
      const result = { text: found.text };
      if (Buffer.byteLength(JSON.stringify({ ok: true, result })) + 1 > MAX_FRAME_BYTES) {
        throw reject('material_too_large', '材料超过单帧传输上限');
      }
      return result;
    },
    ask(payload, capture) {
      const { query } = fields(payload, ['query']);
      if (typeof query !== 'string') throw reject('invalid_input', 'query 必须是字符串');
      noteCapture('ask', capture);
      let found: ReturnType<MemoryAgent['ask']>;
      try {
        found = agent.ask(reader, query, { signal: lifetime.signal });
      } catch (error) {
        if (error instanceof Error && error.message === 'Invalid query') throw reject('invalid_query', '查询无效');
        throw error;
      }
      for (const item of found.reviews) {
        // Attach to every review started or still in flight (including sync failures still in MemoryAgent.#inflight).
        if (item.state === 'pending' || item.state === 'reviewing' || item.state === 'failed' || item.state === 'timed_out') {
          startReview(item.requestId);
        }
      }
      const nonconforming = found.reviews.find(r => r.nonconforming);
      if (nonconforming) {
        evaluation.channelEvent(trialId, 'review_nonconforming', {
          channel: 'memory', op: 'ask', reason: nonconforming.reason ?? 'review_nonconforming',
        });
      }
      const slices = found.slices.map(s => ({ ...s.citation, before: s.before, after: s.after }));
      const entries = found.entries.map(({ id, rev, status, kind, topic, assertion, citations }) =>
        ({ id, rev, status, kind, topic, assertion, citations }));
      const reviewList = found.reviews.map(({ entryId, requestId, state, reason, nonconforming: nc }) =>
        ({ entryId, requestId, state, reason, ...(nc ? { nonconforming: true as const } : {}) }));
      const reply = fitAsk(slices, entries, reviewList, capture);
      // Record only what actually fit in the reply, before writing the frame to the socket.
      if (reply.entries.length || reply.slices.length) {
        evidence.recordQuery(
          reader,
          reply.entries.map(({ id, rev }) => ({ id, rev })),
          reply.slices.map(({ traceId, version, field }) => ({ traceId, version, field })),
        );
      }
      return reply;
    },
    read_trace(payload, capture) {
      const ref = fields(payload, ['traceId', 'version', 'field'], ['start', 'end']);
      const { traceId, version, field, start, end } = ref;
      if (typeof traceId !== 'string' || !Number.isSafeInteger(version) || (field !== 'arguments' && field !== 'result') ||
          [start, end].some(n => n !== undefined && !Number.isSafeInteger(n))) {
        throw reject('invalid_input', '轨迹引用无效');
      }
      noteCapture('read_trace', capture);
      const read = evidence.readTrace(reader, 'query', {
        traceId, version: version as number, field,
        ...(start === undefined ? {} : { start: start as number }), ...(end === undefined ? {} : { end: end as number }),
      });
      if (read.status !== 'ok') throw reject('trace_' + read.status, read.reason);
      // Record before writing the reply frame so a write failure errs on the side of isolating.
      evidence.recordTraceRead(reader, { traceId, version: version as number, field });
      return { traceId, version, field, ...(start === undefined ? {} : { start, end }), ...read };
    },
    propose(payload, capture) {
      const { verify, ...input } = fields(payload, ['kind', 'topic'],
        ['assertion', 'citations', 'scope', 'appliesTo', 'reopenWhen', 'submission', 'verify']);
      if (verify !== undefined && typeof verify !== 'boolean') throw reject('invalid_input', 'verify 必须是布尔值');
      let proposal: Proposal;
      try { proposal = parseProposal(input); } catch (error) { throw reject('invalid_proposal', String((error as Error).message)); }
      noteCapture('propose', capture);
      // Identical proposals from the same Worker merge into one entry (§5.4).
      let entry = findExisting(proposal);
      if (entry && (entry.status === 'contested' || entry.status === 'superseded')) {
        return { entryId: entry.id, status: entry.status, review: null, written: false, retracted: true };
      }
      const created = !entry;
      if (!entry) {
        try {
          entry = evidence.propose(reader, input);
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error);
          if (message.startsWith('retracted_requires_new_evidence')) {
            throw reject('retracted_requires_new_evidence', '该断言已被撤回，需要新的证据');
          }
          throw reject('proposal_rejected', message);
        }
      }
      // Step one has passed for every citation; record the direct observations it supports.
      for (const citation of proposal.citations) {
        try { evidence.observe(trialId, citation); } catch { /* revoked observations need new evidence */ }
      }
      let state: ReviewOutcome['review'] | null = null;
      let reviewWritten = false;
      if (verify === true) {
        let nonconformingReason: string | null = null;
        try {
          const out = review(entry);
          state = out.review;
          reviewWritten = out.fresh;
          if (out.review.nonconforming) nonconformingReason = out.review.reason ?? 'review_nonconforming';
        } catch {
          state = { state: 'skipped', reason: 'review_unavailable' };
        }
        if (nonconformingReason !== null) {
          evaluation.channelEvent(trialId, 'review_nonconforming', {
            channel: 'memory', op: 'propose', reason: nonconformingReason,
          });
        }
      }
      return { entryId: entry.id, review: state, written: created || reviewWritten };
    },
  };

  const active = new Set<Socket>();
  const pending = new Set<Promise<void>>();
  let closing = false;

  async function handle(socket: Socket) {
    let op = 'unknown';
    try {
      let frame: unknown;
      try {
        frame = await readFrame(socket);
      } catch (error) {
        if (closing) return;
        if (error instanceof SyntaxError || (error instanceof Error && error.message === 'Frame too large')) {
          throw refuse('invalid_frame');
        }
        return;
      }
      if (closing) return;
      const request = envelope(frame);
      op = request.op;
      if (!binding) throw refuse('unbound');
      const { runId, sessionId, agentSessionId } = request.origin;
      if (runId !== binding.runId || sessionId !== binding.sessionId || agentSessionId !== binding.agentSessionId) {
        throw refuse('binding_mismatch');
      }
      const { payload, capture } = stripCapture(request.op, request.payload);
      const encoded = encodeFrame({ ok: true, result: handlers[request.op](payload, capture) });
      if (!socket.destroyed && socket.writable) socket.end(encoded);
    } catch (error) {
      if (closing) return;
      const known = error instanceof Refusal;
      if (!known) failure = true;
      const code = known ? error.code : 'internal_error';
      try {
        if (!known || error.audited) evaluation.refused(trialId, 'memory', op, code);
      } catch { failure = true; }
      if (!socket.destroyed && socket.writable) {
        socket.end(encodeFrame({ ok: false, error: { code, message: known ? error.message : '离线记忆服务错误' } }));
      }
    }
  }

  const server = createServer(socket => {
    if (closing) { socket.destroy(); return; }
    active.add(socket);
    socket.on('error', () => {});
    socket.once('close', () => active.delete(socket));
    socket.setTimeout(idleMs, () => socket.destroy());
    const task = handle(socket).finally(() => pending.delete(task));
    pending.add(task);
  });
  server.listen(memorySocket(options.root));
  await once(server, 'listening');
  return {
    reader, branchId,
    get failed() { return failure; },
    get submittedBriefs() { return [...submitted]; },
    // Called once the Host Run is bound in the evaluation store; requests before this are refused.
    bind(host: Binding) {
      evidence.bindRun({ trialId, branchId, runId: host.runId, agentSessionId: host.agentSessionId });
      binding = { ...host };
    },
    async settled() {
      do {
        await Promise.allSettled([...reviews]);
        await agent.settled();
      } while (reviews.size);
    },
    async close() {
      closing = true;
      if (server.listening) {
        const closed = once(server, 'close');
        server.close();
        for (const socket of active) socket.destroy();
        await closed;
      } else {
        for (const socket of active) socket.destroy();
      }
      await Promise.allSettled([...pending]);
      lifetime.abort();
      await agent.dispose();
      await Promise.allSettled([...reviews]);
    },
  };
}
