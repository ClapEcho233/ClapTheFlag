import { connect, type Socket } from 'node:net';
import { dirname, join } from 'node:path';

// Plugin-to-controller channel for the offline memory profile. Same shape as the submission
// socket: a private file in the workspace parent, one request and one reply per connection.
// Snapshot fields are capped at 64 KiB each, so even fully escaped JSON for one record stays
// well below the frame limit; larger frames are refused rather than split or truncated.
export const MAX_FRAME_BYTES = 1024 * 1024;
export const MEMORY_OPS = ['ingest', 'brief', 'brief_submitted', 'material', 'ask', 'read_trace', 'propose'] as const;
export type MemoryOp = typeof MEMORY_OPS[number];
// Taken only from the Host callback context, never from tool arguments.
export type Origin = { runId: string; sessionId: string; agentSessionId: string };
export type Reply = { ok: true; result: unknown } | { ok: false; error: { code: string; message: string } };

export function memorySocket(root: string) {
  return join(dirname(root), 'memory.sock');
}

export function encodeFrame(value: unknown, max = MAX_FRAME_BYTES) {
  const line = JSON.stringify(value);
  if (Buffer.byteLength(line) + 1 > max) throw new Error('Frame too large');
  return line + '\n';
}

// One newline-terminated JSON value. Counting stops at the limit, before parsing anything.
export async function readFrame(socket: Socket, max = MAX_FRAME_BYTES): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of socket.iterator({ destroyOnReturn: false })) {
    const buffer = chunk as Buffer;
    const end = buffer.indexOf(0x0a);
    const part = end === -1 ? buffer : buffer.subarray(0, end);
    size += part.length;
    if (size + 1 > max) throw new Error('Frame too large');
    chunks.push(part);
    if (end !== -1) return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  }
  throw new Error('Incomplete frame');
}

function parseReply(value: unknown): Reply {
  if (typeof value === 'object' && value !== null) {
    const reply = value as Record<string, unknown>;
    if (reply.ok === true && 'result' in reply) return { ok: true, result: reply.result };
    const error = reply.error as Record<string, unknown> | undefined;
    if (reply.ok === false && typeof error?.code === 'string' && typeof error.message === 'string') {
      return { ok: false, error: { code: error.code, message: error.message } };
    }
  }
  throw new Error('Invalid memory reply');
}

export async function callMemory(root: string, op: MemoryOp, origin: Origin, payload: unknown, signal: AbortSignal) {
  signal.throwIfAborted();
  const frame = encodeFrame({ op, origin, payload });
  const socket = connect({ path: memorySocket(root), signal });
  try {
    socket.write(frame);
    const reply = parseReply(await readFrame(socket));
    signal.throwIfAborted();
    return reply;
  } finally {
    socket.destroy();
  }
}
