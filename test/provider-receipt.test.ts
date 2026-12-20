import assert from 'node:assert/strict';
import { test } from 'node:test';
import { diagnosticAdapter, type Observation } from '../src/provider/adapter.js';
import { profile } from '../src/provider/plan.js';
import { eventResponse, responseLimits } from '../src/provider/sse.js';

const plan = profile('raccoon');
const envelope = { model: plan.preview.model, id: 'synthetic' };
const counters = { prompt_tokens: 35, completion_tokens: 9, total_tokens: 44 };
const expected = { input: 35, output: 9, cacheRead: 0, cacheWrite: 0 };
const data = (value: object) => 'data: ' + JSON.stringify({ ...envelope, ...value }) + '\n\n';
const tool = data({ choices: [{ index: 0, delta: { tool_calls: [{ id: 'call-a', index: 0, type: 'function',
  function: { name: 'ctf_submit', arguments: JSON.stringify({ candidate: 'SAMPLE' }) } }] }, finish_reason: null }] });
const terminal = data({ choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }] });
const invoice = { choices: [{ index: 0, delta: {}, finish_reason: null }], usage: counters };
const bill = data(invoice);
const conflict = data({ ...invoice, usage: { prompt_tokens: 35, completion_tokens: 10, total_tokens: 45 } });
const done = 'data: [DONE]\n\n';

// Real Pi decoder, deterministic local transport. Stop between two events in
// the same read. Any demand for another chunk after cancellation is a failure.
async function run(wire: string, after: number, unread = '', route = plan) {
  const observations: Observation[] = [];
  const signal = new AbortController();
  let pulls = 0, cancelled = 0, ticks = 0, bytesAtAbort = 0, eventsAtAbort = 0, hits = 0;
  const adapter = diagnosticAdapter(route, 'synthetic-only', observations, async () => {
    hits++;
    return new Response(new ReadableStream<Uint8Array>({
      pull(controller) {
        if (++pulls !== 1) {
          if (unread && pulls === 2) controller.enqueue(Buffer.from(unread));
          else controller.close();
          return;
        }
        controller.enqueue(Buffer.from(wire));
        if (after) queueMicrotask(function poll() {
          const observed = observations[0]!;
          if ((observed.sseEvents ?? 0) >= after) {
            bytesAtAbort = observed.responseBytes!;
            eventsAtAbort = observed.sseEvents!;
            signal.abort();
          } else if (++ticks < 500) queueMicrotask(poll);
        });
      },
      cancel() { cancelled++; },
    }, { highWaterMark: 0 }), { headers: { 'Content-Type': 'text/event-stream' } });
  });
  const quote = adapter.authorize(route.context, route.preview.capMicros, 'main');
  const result = await adapter.send(route.context, { ...quote, id: 'offline', purpose: 'main',
    job: 'job', epoch: 0, branch: 'branch', index: 0, revision: 'test', upper: route.preview.reserve,
    at: 0, until: 1000, stage: 'permitted', action: 'test', manifest: [] }, signal.signal, () => {});
  assert.equal(hits, 1);
  if (after) {
    assert.equal(eventsAtAbort, after);
    assert.equal(bytesAtAbort, Buffer.byteLength(wire));
    assert.equal(pulls, 1);
    assert.equal(cancelled, 1);
    assert.equal(observations[0]!.fault, 'aborted');
    assert.equal(result.reply.stopReason, 'error');
    assert.deepEqual(result.reply.content, []);
  }
  return result;
}

test('T07 T44 ordinary Pi completion still delivers the verified tool', async () => {
  const normal = await run(tool + terminal + bill + done, 0);
  assert.deepEqual(normal.usage, expected);
  assert.equal(normal.reply.stopReason, 'toolUse');
  assert.equal(normal.reply.content.length, 1);
});

for (const after of [1, 2, 3]) {
  test('T07 T44 complete invoice already in the cancelled read / after event ' + after, async () => {
    const result = await run(tool + terminal + bill + done, after);
    assert.deepEqual(result.usage, expected);
  });
}

test('T07 T44 coalesced conflicting invoice invalidates an earlier receipt even on cancellation', async () => {
  const result = await run(tool + terminal + bill + conflict + done, 3);
  assert.equal(result.usage, null);
});

test('T07 T44 an ordinary empty choices invoice remains valid after cancellation', async () => {
  const result = await run(tool + terminal + data({ ...invoice, choices: [] }) + done, 2);
  assert.deepEqual(result.usage, expected);
});

test('T07 T44 identical coalesced invoices still count once on cancellation', async () => {
  assert.deepEqual((await run(tool + terminal + bill + bill + done, 1)).usage, expected);
});

test('T07 T44 cancelled suffix cannot create an identity or bypass a missing terminal', async () => {
  const anonymous = 'data: ' + JSON.stringify({ choices: [{ index: 0, delta: {}, finish_reason: null }] }) + '\n\n';
  const missing = await run(anonymous + terminal + bill + done, 1);
  assert.equal(missing.confirmed, false);
  assert.equal(missing.usage, null);
  assert.equal((await run(tool + bill + done, 1)).usage, null);
});

test('T07 T44 cancellation cannot skip the record between framing and Pi delivery', async () => {
  for (let offset = 0; offset <= 6; offset++) {
    const seen: number[] = [];
    const controller = new AbortController();
    const response = eventResponse(new Response('data: 1\n\ndata: 2\n\ndata: 3\n\n'),
      controller.signal, {}, value => seen.push(Number(value)), () => {}, () => {});
    const reader = response.body!.getReader();
    await reader.read();
    const pending = reader.read().catch(() => undefined);
    for (let tick = 0; tick < offset; tick++) await Promise.resolve();
    controller.abort();
    await pending;
    await reader.cancel().catch(() => {});
    assert.deepEqual(seen, [1, 2, 3], 'offset ' + offset);
  }
});

for (const [name, suffix] of [
  ['invalid JSON', 'data: {\n\n'], ['event limit', ':'.repeat(responseLimits.eventBytes + 1)],
] as const) {
  test('T07 T44 ' + name + ' leaves a previously known bill intact but blocks new recovery', async () => {
    const body = tool + terminal + bill + suffix;
    assert.deepEqual((await run(body, 3)).usage, expected);
    assert.equal((await run(body, 2)).usage, null);
  });
}

test('T07 T44 cancelled Responses verifies only an identified completion envelope', async () => {
  const other = profile('luna-responses');
  const identity = { id: 'r1', model: other.preview.model };
  const start = data({ type: 'response.created', response: { ...identity, status: 'in_progress' } });
  const end = { ...identity, status: 'completed', output: [], usage: { input_tokens: 35, output_tokens: 9, total_tokens: 44 } };
  const pending = (response: object) => run(start + data({ type: 'response.completed', response }), 1, '', other);
  assert.deepEqual((await pending(end)).usage, expected);
  assert.equal((await pending({ ...end, id: 'r2' })).usage, null);
  assert.equal((await pending({ ...end, status: 'failed' })).usage, null);
});

for (const [name, tail] of [
  ['next read', ''], ['partial', bill.slice(0, -1)], ['after sentinel', done + bill],
  ['bad JSON', 'data: {\n\n' + bill], ['different ID', data({ ...invoice, id: 'another' })],
  ['different model', data({ ...invoice, model: 'another' })], ['conflict', bill + conflict],
  ['conflict after sentinel', bill + done + conflict], ['provider failure', data({ error: true }) + bill],
  ['partial suffix', bill + conflict.slice(0, -1)], ['business action after bill', bill + tool],
  ['late business action', tool + bill], ['malformed choices', data({ ...invoice, choices: [false] })],
  ['invalid count', data({ ...invoice, usage: { ...counters, total_tokens: 45 } })],
  ['empty count despite tool', data({ ...invoice, usage: { prompt_tokens: 35, completion_tokens: 0, total_tokens: 35 } })],
  ['oversize record', ':'.repeat(responseLimits.eventBytes + 1) + '\n\n' + bill],
  ['oversize chunk', bill + ' '.repeat(responseLimits.streamBytes)],
] as const) {
  test('T07 T44 cancellation cannot establish usage from ' + name, async () => {
    const result = await run(tool + terminal + tail, 1, bill + done);
    assert.equal(result.usage, null);
  });
}
