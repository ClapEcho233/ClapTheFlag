import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import type { SaturnPluginRegistrarV1, SettledToolExecution, ToolContext } from '@saturn-universe/plugin-sdk';
import { HOST_PLACEHOLDER, MODE_PLACEHOLDER, redactForArchive } from '../src/evidence/capture.js';
import { registerMemory, SCHEMAS } from '../src/memory-tool.js';
import { withRecords } from '../src/records.js';
import { NOTE, settled } from './evidence-lab.js';
import { fakeController, fakeHost, HOST, tempRoot } from './memory-lab.js';

type RunId = SettledToolExecution['runId'];
type SessionId = SettledToolExecution['agentSessionId'];
type Position = SettledToolExecution['position'];
type Query = NonNullable<SaturnPluginRegistrarV1['queryToolExecutions']>;
type BundleModule = {
  ALLOWED_EXTERNAL: Set<string>;
  extractSpecifiers: (label: string, code: string) => string[];
  scanPluginGraph: (sourceDir: string, entry?: string) => Promise<{ file: string; rel: string }[]>;
  bundlePlugin: (sourceDir?: string, bundleDir?: string, manifest?: string) => Promise<string[]>;
};

const loadBundle = () =>
  import(new URL('../../scripts/bundle.mjs', import.meta.url).href) as Promise<BundleModule>;

function customMemoryPlugin(root: string, queryToolExecutions?: Query) {
  const tools = new Map<string, Parameters<SaturnPluginRegistrarV1['registerTool']>[1]>();
  const providers: Parameters<SaturnPluginRegistrarV1['registerContextProvider']>[0][] = [];
  const lifetime = new AbortController();
  registerMemory({
    workspaceRoot: root,
    ...(queryToolExecutions ? { queryToolExecutions } : {}),
    registerTool(def, handler) { tools.set(def.name, handler); return () => {}; },
    registerContextProvider(provider) { providers.push(provider); return () => {}; },
  }, lifetime.signal);
  const context = (overrides: Partial<typeof HOST & { signal: AbortSignal }> = {}) =>
    ({ ...HOST, signal: new AbortController().signal, ...overrides }) as unknown as ToolContext;
  return {
    invoke(name: string, input: unknown, overrides: Parameters<typeof context>[0] = {}) {
      return tools.get(name)!.invoke(input as never, context(overrides));
    },
    collect(overrides: Parameters<typeof context>[0] = {}) {
      return providers[0]!.collect(context(overrides) as never) as Promise<{ background: readonly unknown[] }>;
    },
    abort: () => lifetime.abort(),
  };
}

// --- C1: capture failure propagation ---

test('C1 T17 capture failures attach capture status to ask, brief, read_trace and propose, never on success or material', async t => {
  const { root } = tempRoot(t);
  let ingestReply: unknown = { ok: true, result: { stored: 1, duplicate: 0, rejected: 0 } };
  const frames = await fakeController(t, root, op => {
    if (op === 'ingest') return ingestReply;
    if (op === 'brief') return { ok: true, result: { briefId: null } };
    if (op === 'material') return { ok: true, result: { text: NOTE } };
    if (op === 'propose') return { ok: true, result: { entryId: 'e1', review: null, written: true } };
    return { ok: true, result: { slices: [], entries: [], reviews: [] } };
  });

  // 1. unavailable (outside callback) on ask, read_trace, propose, brief; material has ingest=false so no capture field.
  const host = fakeHost(root);
  host.add('c1', 'ctf_material', { name: 'note.txt' }, NOTE);
  await host.invoke('ask_memory', { query: 'B 室' });
  await host.invoke('read_trace', { traceId: 't1', version: 1, field: 'result' });
  await host.invoke('propose_note', { kind: 'note', topic: 'room', assertion: 'x' });
  await host.collect();
  await host.invoke('ctf_material', { name: 'note.txt' });

  const byOp = (op: string) => frames.filter(f => f.op === op);
  assert.equal(byOp('ask').at(-1)?.payload.capture, 'unavailable');
  assert.equal(byOp('read_trace').at(-1)?.payload.capture, 'unavailable');
  assert.equal(byOp('propose').at(-1)?.payload.capture, 'unavailable');
  assert.equal(byOp('brief').at(-1)?.payload.capture, 'unavailable');
  assert.equal('capture' in byOp('material').at(-1)!.payload, false);

  // 2. unavailable when Host lacks queryToolExecutions API entirely.
  const noQuery = customMemoryPlugin(root);
  await noQuery.invoke('ask_memory', { query: 'B 室' });
  await noQuery.collect();
  assert.equal(byOp('ask').at(-1)?.payload.capture, 'unavailable');
  assert.equal(byOp('brief').at(-1)?.payload.capture, 'unavailable');

  // 3. unbound from ingest reply
  ingestReply = { ok: false, error: { code: 'unbound', message: 'unbound' } };
  await host.within(HOST.runId, () => host.invoke('ask_memory', { query: 'B 室' }));
  await host.within(HOST.runId, () => host.collect());
  assert.equal(byOp('ask').at(-1)?.payload.capture, 'unbound');
  assert.equal(byOp('brief').at(-1)?.payload.capture, 'unbound');

  // 4. refused from ingest reply
  ingestReply = { ok: false, error: { code: 'binding_mismatch', message: 'mismatch' } };
  await host.within(HOST.runId, () => host.invoke('ask_memory', { query: 'B 室' }));
  await host.within(HOST.runId, () => host.collect());
  assert.equal(byOp('ask').at(-1)?.payload.capture, 'refused');
  assert.equal(byOp('brief').at(-1)?.payload.capture, 'refused');

  // 5. Solver cannot submit capture via tool schema or direct invocation.
  for (const [name, schema] of Object.entries(SCHEMAS)) {
    assert.equal(schema.additionalProperties, false, name);
    assert.equal('capture' in schema.properties, false, name);
  }
  const forged = await host.within(HOST.runId, () => host.invoke('ask_memory', { query: 'B 室', capture: 'unavailable' }));
  assert.equal(forged.outcome.status, 'error');
  if (forged.outcome.status === 'error') assert.equal(forged.outcome.error.code, 'invalid_input');

  // 6. Control: successful capture omits capture field completely on all ops.
  ingestReply = { ok: true, result: { stored: 1, duplicate: 0, rejected: 0 } };
  await host.within(HOST.runId, () => host.invoke('ask_memory', { query: 'B 室' }));
  await host.within(HOST.runId, () => host.invoke('read_trace', { traceId: 't1', version: 1, field: 'result' }));
  await host.within(HOST.runId, () => host.invoke('propose_note', { kind: 'note', topic: 'room', assertion: 'x' }));
  await host.within(HOST.runId, () => host.collect());
  for (const op of ['ask', 'read_trace', 'propose', 'brief']) {
    assert.equal('capture' in byOp(op).at(-1)!.payload, false, op);
  }
});

// --- C2(a): records.ts cursor stops at unsettled / ignores foreign scope ---

test('C2a T17 withRecords advances last only through contiguous settled in-scope prefix', async () => {
  const runId = 'run-1' as RunId;
  const agentSessionId = 'agent-1' as SessionId;
  const base = settled('c1', 'ctf_material', { name: 'a.txt' }, 'ok', { runId, agentSessionId });
  const rec = (pos: string, overrides: Partial<SettledToolExecution> = {}) =>
    ({ ...base, toolCallId: ('id-' + pos) as SettledToolExecution['toolCallId'], position: pos as Position, ...overrides }) as SettledToolExecution;
  const scope = { runId, agentSessionId, signal: new AbortController().signal, allowedTools: ['ctf_material'] };

  // Unsettled in-scope record in the middle stops last at the preceding settled record.
  const midPending: Query = async () => ({
    records: [
      rec('1'),
      rec('2', { status: 'pending' as unknown as 'settled' }),
      rec('3'),
    ],
    nextAfter: '3' as Position,
  });
  await withRecords({ queryToolExecutions: midPending }, scope, async (_, page) => {
    const p = await page(runId, { limit: 50 });
    assert.equal(p.last, '1');
    assert.equal(p.hasUnsettled, true);
    assert.equal(p.records.length, 2);
  });

  // Unsettled first in-scope record leaves last undefined.
  const leadPending: Query = async () => ({
    records: [rec('1', { status: 'pending' as unknown as 'settled' }), rec('2')],
  });
  await withRecords({ queryToolExecutions: leadPending }, scope, async (_, page) => {
    const p = await page(runId, { limit: 50 });
    assert.equal(p.last, undefined);
    assert.equal(p.hasUnsettled, true);
    assert.equal(p.records.length, 1);
  });

  // Trailing foreign-run / foreign-session records do not advance last.
  const trailingForeign: Query = async () => ({
    records: [
      rec('1'),
      rec('2', { runId: 'run-2' as RunId }),
      rec('3', { agentSessionId: 'agent-2' as SessionId }),
    ],
  });
  await withRecords({ queryToolExecutions: trailingForeign }, scope, async (_, page) => {
    const p = await page(runId, { limit: 50 });
    assert.equal(p.last, '1');
    assert.equal(p.hasUnsettled, undefined);
  });

  // Control: settled in-scope disallowed tool IS crossed; foreign unsettled record does NOT block.
  const control: Query = async () => ({
    records: [
      rec('1', { runId: 'run-2' as RunId, status: 'pending' as unknown as 'settled' }),
      rec('2'),
      rec('3', { toolName: 'ask_memory' }),
    ],
  });
  await withRecords({ queryToolExecutions: control }, scope, async (_, page) => {
    const p = await page(runId, { limit: 50 });
    assert.equal(p.last, '3');
    assert.equal(p.hasUnsettled, undefined);
    assert.equal(p.records.length, 1);
  });
});

test('C2a T17 multi-page incremental capture does not advance cursor past an unsettled page-1 record', async t => {
  const { root } = tempRoot(t);
  const frames = await fakeController(t, root, () => ({ ok: true, result: { slices: [], entries: [], reviews: [] } }));
  let c2Settled = false;
  const queries: Array<string | undefined> = [];
  const p = customMemoryPlugin(root, async query => {
    queries.push(query?.after);
    const make = (pos: string, id: string, status: 'settled' | 'pending' = 'settled') => ({
      ...settled(id, 'ctf_material', { name: id + '.txt' }, 'body-' + id, HOST),
      position: pos as Position,
      status: status as 'settled',
    });
    const all = [make('1', 'c1'), make('2', 'c2', c2Settled ? 'settled' : 'pending'), make('3', 'c3')];
    const start = query?.after === undefined ? 0 : all.findIndex(r => r.position === query.after) + 1;
    const slice = all.slice(start, start + 2);
    return { records: slice, ...(start + 2 < all.length ? { nextAfter: slice.at(-1)!.position } : {}) };
  });

  await p.invoke('ask_memory', { query: 'body' });
  const ingestedIds = () => frames.filter(f => f.op === 'ingest')
    .flatMap(f => f.payload.records as { snapshot: { callId: string } }[])
    .map(r => r.snapshot.callId);
  assert.deepEqual(ingestedIds(), ['c1', 'c3']);

  // Once c2 settles, the next capture resumes after pos '1', picks up c2 and deduplicates c3.
  c2Settled = true;
  await p.invoke('ask_memory', { query: 'body' });
  assert.equal(queries[2], '1', 'second capture must resume after position 1, not skip past unsettled 2');
  assert.deepEqual(ingestedIds(), ['c1', 'c3', 'c2']);
});

// --- C2(b): memory-tool pagination cycle, page cap, mid-flight eviction & control ---

test('C2b T17 memory-tool rejects cyclic nextAfter, page overflow, aborts between pages and survives mid-flight eviction', async t => {
  // 1. Cyclic nextAfter fails fast with zero ingest and reports capture: unavailable.
  {
    const { root } = tempRoot(t);
    const frames = await fakeController(t, root, () => ({ ok: true, result: { slices: [], entries: [], reviews: [] } }));
    let calls = 0;
    const p = customMemoryPlugin(root, async () => {
      calls++;
      return {
        records: [{ ...settled('c1', 'ctf_material', { name: 'a.txt' }, 'ok', HOST), position: '1' as Position }],
        nextAfter: '1' as Position,
      };
    });
    await p.invoke('ask_memory', { query: 'ok' });
    assert.equal(calls, 2);
    assert.equal(frames.filter(f => f.op === 'ingest').length, 0);
    assert.equal(frames.find(f => f.op === 'ask')?.payload.capture, 'unavailable');
  }

  // 2. Exceeding 200 pages fails cleanly with zero partial ingest and does not advance cursor.
  {
    const { root } = tempRoot(t);
    const frames = await fakeController(t, root, () => ({ ok: true, result: { slices: [], entries: [], reviews: [] } }));
    let calls = 0;
    let firstQueryAfter: string | undefined = 'unset';
    const p = customMemoryPlugin(root, async query => {
      calls++;
      if (calls === 201) firstQueryAfter = query?.after;
      const n = query?.after === undefined ? 1 : Number(query.after) + 1;
      return {
        records: [{ ...settled('c-' + n, 'ctf_material', { name: 'a.txt' }, 'ok', HOST), position: String(n) as Position }],
        ...(calls <= 200 ? { nextAfter: String(n) as Position } : {}),
      };
    });
    await p.invoke('ask_memory', { query: 'ok' });
    assert.equal(calls, 200);
    assert.equal(frames.filter(f => f.op === 'ingest').length, 0);
    assert.equal(frames.find(f => f.op === 'ask')?.payload.capture, 'unavailable');
    // Subsequent call must still start from undefined (cursor was never advanced on overflow).
    await p.invoke('ask_memory', { query: 'ok' });
    assert.equal(firstQueryAfter, undefined);
  }

  // 3. Mid-pagination abort stops before requesting page 2 and sends zero ingest.
  {
    const { root } = tempRoot(t);
    const frames = await fakeController(t, root, () => ({ ok: true, result: { slices: [], entries: [], reviews: [] } }));
    const controller = new AbortController();
    let calls = 0;
    const p = customMemoryPlugin(root, async () => {
      calls++;
      controller.abort();
      return {
        records: [{ ...settled('c1', 'ctf_material', { name: 'a.txt' }, 'ok', HOST), position: '1' as Position }],
        nextAfter: '1' as Position,
      };
    });
    await assert.rejects(p.invoke('ask_memory', { query: 'ok' }, { signal: controller.signal }), { name: 'AbortError' });
    assert.equal(calls, 1);
    assert.equal(frames.length, 0);
  }

  // 4. Cursor evicted mid-flight while a second capture for the same run is queued does not fail or throw TypeError.
  {
    const { root } = tempRoot(t);
    const frames = await fakeController(t, root, () => ({ ok: true, result: { slices: [], entries: [], reviews: [] } }));
    const gate = Promise.withResolvers<void>();
    let run1Calls = 0;
    const p = customMemoryPlugin(root, async query => {
      if (query?.runId === HOST.runId) {
        run1Calls++;
        if (run1Calls === 1) {
          await gate.promise;
          return { records: [{ ...settled('c1', 'ctf_material', { name: '1.txt' }, 'one', HOST), position: '1' as Position }] };
        }
        return { records: [{ ...settled('c2', 'ctf_material', { name: '2.txt' }, 'two', HOST), position: '2' as Position }] };
      }
      return { records: [] };
    });
    const first = p.invoke('ask_memory', { query: 'one' });
    const second = p.invoke('ask_memory', { query: 'two' });
    for (let i = 1; i <= 32; i++) {
      await p.invoke('ask_memory', { query: 'other' }, { runId: 'other-' + i });
    }
    gate.resolve();
    await Promise.all([first, second]);
    const ingested = frames.filter(f => f.op === 'ingest')
      .flatMap(f => f.payload.records as { snapshot: { callId: string } }[])
      .map(r => r.snapshot.callId);
    assert.deepEqual(ingested, ['c1', 'c2']);
    const run1Asks = frames.filter(f => f.op === 'ask' && (f.origin as typeof HOST).runId === HOST.runId);
    assert.equal(run1Asks.length, 2);
    assert.ok(run1Asks.every(f => !('capture' in f.payload)));
  }

  // 5. Lifetime abort clears cursors while a capture is queued: rejects with AbortError, never TypeError.
  {
    const { root } = tempRoot(t);
    await fakeController(t, root, () => ({ ok: true, result: { slices: [], entries: [], reviews: [] } }));
    const gate = Promise.withResolvers<void>();
    const p = customMemoryPlugin(root, async () => {
      await gate.promise;
      return { records: [] };
    });
    const first = p.invoke('ask_memory', { query: 'a' });
    const second = p.invoke('ask_memory', { query: 'b' });
    p.abort();
    gate.resolve();
    await assert.rejects(first, { name: 'AbortError' });
    await assert.rejects(second, { name: 'AbortError' });
  }

  // 6. Control: normal multi-page incremental capture works unchanged without capture error flag.
  {
    const { root } = tempRoot(t);
    const frames = await fakeController(t, root, () => ({ ok: true, result: { slices: [], entries: [], reviews: [] } }));
    const host = fakeHost(root);
    for (let i = 1; i <= 5; i++) host.add('m' + i, 'ctf_material', { name: `m${i}.txt` }, 'val ' + i);
    await host.within(HOST.runId, () => host.invoke('ask_memory', { query: 'val' }));
    host.add('m6', 'ctf_material', { name: 'm6.txt' }, 'val 6');
    await host.within(HOST.runId, () => host.invoke('ask_memory', { query: 'val' }));
    const sent = frames.filter(f => f.op === 'ingest')
      .flatMap(f => f.payload.records as { snapshot: { callId: string } }[])
      .map(r => r.snapshot.callId);
    assert.deepEqual(sent, ['m1', 'm2', 'm3', 'm4', 'm5', 'm6']);
    assert.ok(frames.filter(f => f.op === 'ask').every(f => !('capture' in f.payload)));
  }
});

// --- C3: Bearer/Basic auth value redaction ---

test('C3 T17 auth redaction covers colons, short Basic tokens and mid-token brackets while keeping prose and placeholders', () => {
  const cases = [
    ['Authorization: Bearer token_prefix:secret_suffix', `Authorization: Bearer ${MODE_PLACEHOLDER}`, 1],
    ['Authorization: Basic YTpi', `Authorization: Basic ${MODE_PLACEHOLDER}`, 1],
    ['Bearer abc[secret]', `Bearer ${MODE_PLACEHOLDER}`, 1],
    ['{"Authorization":"Bearer token_prefix:secret_suffix","ok":true}', `{"Authorization":"Bearer ${MODE_PLACEHOLDER}","ok":true}`, 1],
    ['sent Bearer token_prefix:secret_suffix and Basic YTpi and Bearer abc[secret]',
      `sent Bearer ${MODE_PLACEHOLDER} and Basic ${MODE_PLACEHOLDER} and Bearer ${MODE_PLACEHOLDER}`, 3],
    ['Bearer token: mysecret123', `Bearer token: ${MODE_PLACEHOLDER}`, 1],
    [`Authorization: Bearer ${HOST_PLACEHOLDER}`, `Authorization: Bearer ${HOST_PLACEHOLDER}`, 0],
    [`Authorization: Basic ${MODE_PLACEHOLDER}`, `Authorization: Basic ${MODE_PLACEHOLDER}`, 0],
    [`Authorization: Bearer ${HOST_PLACEHOLDER}:tail`, `Authorization: Bearer ${MODE_PLACEHOLDER}`, 1],
    ['Authorization: Bearer token_prefix:secret_suffix，已记录', `Authorization: Bearer ${MODE_PLACEHOLDER}，已记录`, 1],
  ] as const;
  for (const [input, expected, count] of cases) {
    const out = redactForArchive(input);
    assert.deepEqual(out, { text: expected, count }, input);
    assert.deepEqual(redactForArchive(out.text), { text: out.text, count: 0 }, 'idempotent: ' + input);
  }
  // Control: unstructured English/Chinese prose with "bearer"/"basic" stays readable.
  const prose = 'The bearer of this note confirmed room B. This is a basic check using bearer tokens.';
  assert.deepEqual(redactForArchive(prose), { text: prose, count: 0 });
  const zhProse = '文档说明 bearer 认证需要单独授权，会议在 B 室。';
  assert.deepEqual(redactForArchive(zhProse), { text: zhProse, count: 0 });
  // Trade-off: line-start "Bearer <word>" masks only that single token, preserving the rest of the sentence.
  assert.deepEqual(
    redactForArchive('Bearer of the badge confirmed room B.'),
    { text: `Bearer ${MODE_PLACEHOLDER} the badge confirmed room B.`, count: 1 },
  );
});

// --- C4: bundle script AST import scanning ---

function makeFakeDist(t: TestContext, files: Record<string, string>) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'bundle-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, 'mode.toml'), 'id = "claptheflag"\n');
  for (const [rel, content] of Object.entries(files)) {
    const full = join(dir, 'dist/src', rel);
    mkdirSync(join(full, '..'), { recursive: true });
    writeFileSync(full, content);
  }
  return { dir, src: join(dir, 'dist/src'), out: join(dir, 'dist/claptheflag'), manifest: join(dir, 'mode.toml') };
}

test('C4 AST bundle scanner blocks bypasses and loaders without comment false positives or ..foo misdetection', async t => {
  const { scanPluginGraph, bundlePlugin } = await loadBundle();

  // 1. Double-quoted forbidden external import
  const d1 = makeFakeDist(t, { 'plugin.js': 'import { DatabaseSync } from "node:sqlite";\nexport default DatabaseSync;\n' });
  await assert.rejects(scanPluginGraph(d1.src), /node:sqlite/);

  // 2. Non-whitelisted external imports (node:module, node:fs)
  const d2 = makeFakeDist(t, { 'plugin.js': 'import { createRequire } from "node:module";\nexport default createRequire;\n' });
  await assert.rejects(scanPluginGraph(d2.src), /createRequire|node:module/);
  const d2b = makeFakeDist(t, { 'plugin.js': 'import { readFileSync } from "node:fs";\nexport default readFileSync;\n' });
  await assert.rejects(scanPluginGraph(d2b.src), /node:fs/);

  // 3. export * from forbidden local module
  const d3 = makeFakeDist(t, {
    'plugin.js': 'export * from "./evidence/store.js";\n',
    'evidence/store.js': 'export const x = 1;\n',
  });
  await assert.rejects(scanPluginGraph(d3.src), /evidence\/store\.js/);

  // 4. Query-string, hash-fragment and backslash relative imports of forbidden local module
  for (const spec of ['./evidence/store.js?v=1', './evidence/store.js#frag', './evidence\\store.js']) {
    const d4 = makeFakeDist(t, {
      'plugin.js': `import ${JSON.stringify(spec)};\n`,
      'evidence/store.js': 'export const x = 1;\n',
    });
    await assert.rejects(scanPluginGraph(d4.src), /evidence\/store\.js/, spec);
  }

  // 5. Non-literal dynamic import(), require(), and createRequire()
  for (const code of [
    'export const load = name => import(name);\n',
    'export const load = name => import(`./${name}.js`);\n',
    'export const load = () => require("node:sqlite");\n',
    'export const load = m => m.createRequire(import.meta.url);\n',
    'export const load = () => globalThis["require"]("node:sqlite");\n',
    'const r = require;\nexport default r;\n',
  ]) {
    const d5 = makeFakeDist(t, { 'plugin.js': code });
    await assert.rejects(scanPluginGraph(d5.src), /forbidden/, code);
  }

  // 6. Escaping source root via '../outside.js' is rejected
  const d6 = makeFakeDist(t, { 'plugin.js': 'import "../outside.js";\n' });
  await assert.rejects(scanPluginGraph(d6.src), /escapes source root/);

  // 7. Comment and string literals mentioning imports/require do NOT false-positive
  const d7 = makeFakeDist(t, {
    'plugin.js': [
      "// import './nonexistent.js'",
      "/* export * from './evidence/store.js'; require('node:sqlite') */",
      'export const s = "from \'node:sqlite\' import(\'./missing.js\') createRequire";',
    ].join('\n') + '\n',
  });
  assert.deepEqual((await scanPluginGraph(d7.src)).map(f => f.rel), ['plugin.js']);

  // 8. Control: '..foo.js', whitelisted externals and literal dynamic import() succeed
  const d8 = makeFakeDist(t, {
    'plugin.js': [
      'import { createHash } from "node:crypto";',
      'import { connect } from "node:net";',
      'import { join } from "node:path";',
      'import { text } from "node:stream/consumers";',
      'import { ok } from "./..foo.js";',
      'export const load = () => import("./helper.js");',
      'export default { createHash, connect, join, text, ok };',
    ].join('\n') + '\n',
    '..foo.js': 'export const ok = true;\n',
    'helper.js': 'export const h = 1;\n',
  });
  const bundled = await bundlePlugin(d8.src, d8.out, d8.manifest);
  assert.deepEqual(bundled, ['..foo.js', 'helper.js', 'plugin.js']);
});
