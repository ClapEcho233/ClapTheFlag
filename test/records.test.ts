import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { SaturnPluginRegistrarV1, SettledToolExecution } from '@saturn-universe/plugin-sdk';
import { withRecords } from '../src/records.js';

type RunId = SettledToolExecution['runId'];
type Reader = (runId: RunId) => Promise<readonly SettledToolExecution[]>;
type Query = NonNullable<SaturnPluginRegistrarV1['queryToolExecutions']>;

const runId = 'alpha' as RunId;
const otherRun = 'beta' as RunId;
const agentSessionId = 'session-a' as SettledToolExecution['agentSessionId'];
const scope = { runId, agentSessionId, signal: new AbortController().signal, allowedTools: ['status'] };
const redacted = Object.freeze({ runId, agentSessionId, toolName: 'status', status: 'settled' }) as SettledToolExecution;
const readCurrent = (read: Reader) => read(runId);
const empty = { queryToolExecutions: async () => ({ records: [] }) };

test('T17 only first-page settled records for the exact run, session and tool are returned unmodified', async () => {
  let calls = 0;
  const queryToolExecutions: Query = async query => {
    assert.deepEqual(query, { runId, agentSessionId });
    calls++;
    const records = [
      redacted,
      { ...redacted, runId: otherRun },
      { ...redacted, agentSessionId: 'other' },
      { ...redacted, status: 'pending' },
      { ...redacted, toolName: 'status_extra' },
      { ...redacted, toolName: 'STATUS' },
    ] as SettledToolExecution[];
    return { records, nextAfter: '6' as SettledToolExecution['position'] };
  };
  const rows = await withRecords({ queryToolExecutions }, scope, readCurrent);
  assert.deepEqual(rows, [redacted]);
  assert.equal(calls, 1);
  assert.deepEqual(await withRecords({ queryToolExecutions }, { ...scope, allowedTools: [] }, readCurrent), []);
});

test('T17 reject missing API, empty scope, pre-cancellation and cross-run requests before Host access', async () => {
  let calls = 0;
  const api = { queryToolExecutions: async () => { calls++; return { records: [] }; } };
  await assert.rejects(withRecords({}, scope, readCurrent), /unavailable/);
  for (const override of [{ runId: '' as RunId }, { agentSessionId: '' as typeof agentSessionId },
    { signal: AbortSignal.abort() }]) {
    await assert.rejects(withRecords(api, { ...scope, ...override }, readCurrent));
  }
  await assert.rejects(withRecords(api, scope, read => read(otherRun)), /Cross-run/);
  assert.equal(calls, 0);
});

test('T17 revoke captured and pending reads when a callback returns or throws', async () => {
  for (const fail of [false, true]) {
    const page = Promise.withResolvers<Awaited<ReturnType<Query>>>();
    let leaked!: Reader;
    let pending!: Promise<void>;
    const task = withRecords({ queryToolExecutions: () => page.promise }, scope, async read => {
      leaked = read;
      pending = assert.rejects(read(runId), /ended/);
      if (fail) throw new Error('callback failure');
    });
    if (fail) await assert.rejects(task, /callback failure/);
    else await task;
    await pending;
    page.resolve({ records: [redacted] });
    await assert.rejects(leaked(runId), /ended/);
  }
});

test('T17 cancellation before, during and after a read invalidates the callback result', async () => {
  for (const when of ['before', 'during', 'after']) {
    const controller = new AbortController();
    const api = when === 'during' ? { queryToolExecutions: () => new Promise<never>(() => {}) } : empty;
    await assert.rejects(withRecords(api, { ...scope, signal: controller.signal }, async read => {
      if (when === 'before') controller.abort();
      const pending = read(runId);
      if (when === 'during') controller.abort();
      await pending;
      controller.abort();
    }), { name: 'AbortError' });
  }
});

test('T17 query failures propagate and consecutive reads do not reuse cached rows', async () => {
  let calls = 0;
  const api = { async queryToolExecutions() {
    if (++calls === 3) throw new Error('Host unavailable');
    return { records: calls === 1 ? [redacted] : [] };
  } };
  await withRecords(api, scope, async read => {
    assert.deepEqual(await read(runId), [redacted]);
    assert.deepEqual(await read(runId), []);
  });
  await assert.rejects(withRecords(api, scope, readCurrent), /Host unavailable/);
});

test('T17 concurrent callbacks do not share scope', async () => {
  const other = { ...redacted, runId: otherRun };
  const api = { queryToolExecutions: async () => ({ records: [redacted, other] }) };
  await Promise.all([runId, otherRun].map(id =>
    withRecords(api, { ...scope, runId: id }, async read => {
      const rows = await read(id);
      assert.deepEqual(rows, [id === runId ? redacted : other]);
      await assert.rejects(read(id === runId ? otherRun : runId));
    })));
});

test('T17 paged reads pass the cursor and limit, report nextAfter and the last raw position, and stay in scope', async () => {
  const [, p2, p3] = ['1', '2', '3'] as [SettledToolExecution['position'], SettledToolExecution['position'], SettledToolExecution['position']];
  const seen: unknown[] = [];
  const api = { async queryToolExecutions(query?: Parameters<Query>[0]) {
    seen.push(query);
    return query?.after === undefined
      ? { records: [redacted, { ...redacted, toolName: 'other', position: p2 }] as SettledToolExecution[], nextAfter: p2 }
      : { records: [{ ...redacted, position: p3 }] as SettledToolExecution[] };
  } };
  await withRecords(api, scope, async (_, page) => {
    const first = await page(runId, { limit: 2 });
    assert.deepEqual(first, { records: [redacted], nextAfter: p2, last: p2 });
    const second = await page(runId, { after: first.nextAfter!, limit: 2 });
    assert.deepEqual([second.records.length, second.nextAfter, second.last], [1, undefined, p3]);
    await assert.rejects(page(otherRun), /Cross-run/);
    await assert.rejects(page(runId, { limit: 51 }), /limit/);
  });
  assert.deepEqual(seen, [{ runId, agentSessionId, limit: 2 }, { runId, agentSessionId, after: p2, limit: 2 }]);
});
