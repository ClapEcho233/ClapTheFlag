import type { ProtocolCode } from './protocol.js';

// Decoded body bytes, independent of HTTP chunking. See DESIGN §4.3.
export const responseLimits = Object.freeze({ eventBytes: 1 << 20, streamBytes: 16 << 20 });
export type TransportFault = 'network' | 'protocol' | 'response_limit' | 'incomplete' | 'aborted';
type Meter = { responseBytes?: number; sseEvents?: number; limit?: 'event' | 'stream' | 'body' };

class ReceptionError extends Error {
  constructor(readonly fault: TransportFault, readonly code?: ProtocolCode) { super(fault); }
}

// Cancel even a stalled transport that does not itself honor fetch's signal.
async function* chunks(response: Response, signal: AbortSignal, meter: Meter, streaming: boolean) {
  meter.responseBytes = 0;
  const reader = response.body?.getReader();
  if (!reader) throw new ReceptionError('incomplete');
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener('abort', cancel, { once: true });
  const limit = streaming ? responseLimits.streamBytes : responseLimits.eventBytes;
  try {
    for (;;) {
      signal.throwIfAborted();
      const { value, done } = await reader.read().catch(() => { throw new ReceptionError('network'); });
      signal.throwIfAborted();
      if (done) return;
      const available = limit - meter.responseBytes;
      meter.responseBytes += value.byteLength;
      if (value.byteLength <= available) yield value;
      else {
        // A final usage record may precede the overflow in this very chunk.
        if (available) yield value.subarray(0, available);
        meter.limit = streaming ? 'stream' : 'body';
        throw new ReceptionError('response_limit');
      }
    }
  } finally {
    signal.removeEventListener('abort', cancel);
    cancel();
    reader.releaseLock();
  }
}

export async function errorBody(response: Response, signal: AbortSignal, meter: Meter) {
  if (!response.body) return '';
  const buffer = Buffer.allocUnsafe(responseLimits.eventBytes);
  let offset = 0;
  for await (const bytes of chunks(response, signal, meter, false)) {
    buffer.set(bytes, offset);
    offset += bytes.byteLength;
  }
  return buffer.toString('utf8', 0, offset);
}

export function receptionFault(error: unknown, signal: AbortSignal): TransportFault {
  return signal.aborted ? 'aborted' : error instanceof ReceptionError ? error.fault : 'protocol';
}

// Keep at most one unfinished event. CR, LF and CRLF are line endings even
// across reads. Decode UTF-8 only after the whole record has arrived.
async function* records(response: Response, signal: AbortSignal, meter: Meter) {
  const buffer = Buffer.allocUnsafe(responseLimits.eventBytes);
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  function decode(bytes:Uint8Array) {
    try { return decoder.decode(bytes); }
    catch { throw new ReceptionError('protocol','invalid_utf8'); }
  }
  let size = 0, lineStart = 0, cr = false, first = true;
  for await (const chunk of chunks(response, signal, meter, true)) {
    for (const byte of chunk) {
      if (cr && byte === 10) { cr = false; continue; }
      cr = byte === 13;
      const newline = cr || byte === 10;
      if (newline && size === lineStart) {
        if (size) {
          const text = decode(buffer.subarray(0, size));
          yield first ? text.replace(/^\uFEFF/, '') : text;
        }
        first = false;
        size = lineStart = 0;
        continue;
      }
      if (size === buffer.length) {
        meter.limit = 'event';
        throw new ReceptionError('response_limit');
      }
      buffer[size++] = newline ? 10 : byte;
      if (newline) lineStart = size;
    }
  }
  // Preserve the SDK's EOF compatibility for an exact final sentinel,
  // never for a partial JSON object or an unterminated tool event.
  if (size) {
    const tail = decode(buffer.subarray(0, size));
    if (!/^data: ?\[DONE\]\n?$/.test(tail)) throw new ReceptionError('incomplete');
    yield 'data: [DONE]\n';
  }
}

// Pi owns model decoding. Check framing and accounting envelopes before its
// SDK can swallow errors or stop at the first sentinel. Don't pass through
// any data after a sentinel, even when the transport coalesces records.
export function eventResponse(response: Response, signal: AbortSignal, meter: Meter,
  inspect: (event: unknown, error: boolean, trailing: boolean) => void, finish: () => void,
  fail: (fault: TransportFault, code?:ProtocolCode) => void) {
  meter.sseEvents = 0;
  async function* events() {
    let done = false;
    try {
      for await (const text of records(response, signal, meter)) {
        signal.throwIfAborted();
        const data: string[] = [];
        let type = '';
        for (const line of text.split('\n')) {
          if (line === 'data') data.push('');
          else if (line.startsWith('data:')) data.push(line.slice(5).replace(/^ /, ''));
          else if (line.startsWith('event:')) type = line.slice(6).replace(/^ /, '');
        }
        if (!data.length) continue;
        meter.sseEvents!++;
        const value = data.join('\n');
        if (value === '[DONE]') {
          if (done) throw new ReceptionError('protocol','duplicate_sentinel');
          done = true;
          continue;
        }
        let event: unknown;
        try { event = JSON.parse(value); }
        catch { throw new ReceptionError('protocol','invalid_json'); }
        inspect(event, type === 'error' || type === 'response.failed', done);
        if (done) throw new ReceptionError('protocol','after_sentinel');
        yield Buffer.from(text + '\n');
      }
      if (done) {
        finish();
        yield Buffer.from('data: [DONE]\n\n');
      }
    } catch (error) {
      fail(receptionFault(error, signal), error instanceof ReceptionError ? error.code : undefined);
      throw new Error('Invalid or interrupted event stream');
    }
  }
  const source = events();
  return new Response(new ReadableStream<Uint8Array>({
    async pull(controller) {
      const next = await source.next();
      if (next.done) controller.close();
      else controller.enqueue(next.value);
    },
    async cancel() { await source.return(undefined); },
  }, { highWaterMark: 0 }), { headers: { 'Content-Type': 'text/event-stream' } });
}
