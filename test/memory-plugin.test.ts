import assert from 'node:assert/strict';
import { resolve } from 'node:path';
import { test } from 'node:test';
import type { SaturnPluginRegistrarV1 } from '@saturn-universe/plugin-sdk';
import { KINDS } from '../src/evidence/ledger.js';
import { encodeFrame, MAX_FRAME_BYTES } from '../src/memory-channel.js';
import { BRIEF_PROVIDER, NOTE_KINDS, RETENTION } from '../src/memory-tool.js';
import plugin from '../src/plugin.js';
import { preview } from '../src/preview.js';
import { NOTE } from './evidence-lab.js';
import { fakeController, fakeHost, HOST, PAGE, tempRoot } from './memory-lab.js';

const FORBIDDEN = /^(trial|job|run|session|agentSession|worker|branch|reader|endpoint)(id)?$/i;

// Every property name and every object schema in a tool input schema.
function walk(schema: unknown, visit: (node: Record<string, unknown>) => void) {
  if (typeof schema !== 'object' || schema === null) return;
  const node = schema as Record<string, unknown>;
  visit(node);
  for (const value of Object.values(node)) walk(value, visit);
}

test('T21 default configuration registers only ctf_status: no memory tool, provider, hook or background task', async () => {
  for (const config of [undefined, {}, { offlineMemory: false, offlineSubmission: false }]) {
    const calls: string[] = [];
    const before = process.getActiveResourcesInfo().sort();
    const api = new Proxy({ workspaceRoot: '/nonexistent/work' }, {
      get(target, key) {
        if (key === 'workspaceRoot') return target.workspaceRoot;
        if (key === 'queryToolExecutions' || key === 'then') return undefined;
        return (...args: { name?: string; id?: string }[]) => {
          calls.push(String(key) + (args[0]?.name ? ':' + args[0].name : args[0]?.id ? ':' + args[0].id : ''));
          return () => {};
        };
      },
    });
    plugin.setup(api as unknown as SaturnPluginRegistrarV1, config as never);
    assert.deepEqual(calls.sort(), ['onDispose', 'registerTool:ctf_status']);
    assert.deepEqual(process.getActiveResourcesInfo().sort(), before);
  }
  assert.equal(preview().plannedPermissions.mode, 'strict');
  assert.equal(preview().realRunAllowed, false);
});

test('offline memory declares read tools, one serialized proposal tool and a main-role optional suffix brief', t => {
  const { root } = tempRoot(t);
  const host = fakeHost(root);
  assert.deepEqual([...host.tools.keys()].sort(), ['ask_memory', 'ctf_material', 'propose_note', 'read_trace']);
  for (const [name, { definition, options }] of host.tools) {
    assert.equal(definition.effects, name === 'propose_note' ? 'idempotent_write' : 'read', name);
    assert.equal(definition.concurrency, name === 'propose_note' ? 'serial_per_run' : 'parallel', name);
    assert.deepEqual(options?.scope, { kind: 'role', roles: ['main'] });
    walk(definition.inputSchema, node => {
      if (node.type === 'object') assert.equal(node.additionalProperties, false, name);
      for (const key of Object.keys((node.properties ?? {}) as object)) assert.doesNotMatch(key, FORBIDDEN, name);
    });
  }
  assert.ok('verify' in (host.tools.get('propose_note')!.definition.inputSchema.properties as object));
  assert.deepEqual([...NOTE_KINDS], [...KINDS]);
  assert.equal(host.providers.length, 1);
  const { provider, options } = host.providers[0]!;
  assert.deepEqual([provider.id, provider.phase, provider.required], [BRIEF_PROVIDER, 'extensions', false]);
  assert.deepEqual(options, { scope: { kind: 'role', roles: ['main'] } });
  // Memory tools are never archived as traces; submissions keep only the acknowledgement.
  assert.deepEqual(RETENTION, { ctf_material: ['arguments', 'result'], ctf_submit: ['result'] });
  const both = fakeHost(root, { offlineMemory: true, offlineSubmission: true });
  assert.deepEqual([...both.tools.keys()].sort(), ['ask_memory', 'ctf_material', 'ctf_submit', 'propose_note', 'read_trace']);
  const offline = preview({}, true, true);
  assert.deepEqual(offline.plannedPermissions.tools, ['ctf_submit', 'ctf_material', 'ask_memory', 'read_trace', 'propose_note']);
  assert.equal(offline.realRunAllowed, false);
  assert.match(offline.reviewStatus, /模拟审校器/);
  assert.match(preview().reviewStatus, /没有获准的独立审校，推论保持未审/);
});

test('T17 paged incremental capture sends each settled call once and resumes after the last cursor', async t => {
  const { root } = tempRoot(t);
  const frames = await fakeController(t, root, op => ({ ok: true, result: op === 'brief' ? { briefId: null } : {} }));
  const host = fakeHost(root);
  for (let i = 1; i <= 5; i++) host.add('c' + i, 'ctf_material', { name: `n${i}.txt` }, 'line ' + i);
  host.add('c-ask', 'ask_memory', { query: 'q' }, 'not archived');
  host.add('c3', 'ctf_material', { name: 'n3.txt' }, 'line 3'); // repeated call ID across pages
  host.add('c-submit', 'ctf_submit', { candidate: 'synthetic-candidate-not-public' }, 'submitted');
  const first = await host.within(HOST.runId, () => host.collect());
  assert.deepEqual(first.background, []);
  const sent = () => frames.filter(f => f.op === 'ingest').flatMap(f => f.payload.records as { status: string; snapshot: { callId: string } }[]);
  assert.deepEqual(sent().map(r => r.snapshot.callId), ['c1', 'c2', 'c3', 'c4', 'c5', 'c-submit']);
  assert.ok(sent().every(r => r.status === 'settled'));
  assert.ok(!JSON.stringify(frames).includes('synthetic-candidate-not-public'));
  const pages = host.queries.length;
  assert.equal(pages, Math.ceil(host.records.length / PAGE));
  assert.ok(host.queries.every(q => q.limit === 50 && q.agentSessionId === HOST.agentSessionId));

  host.add('c6', 'ctf_material', { name: 'n6.txt' }, 'line 6');
  await host.within(HOST.runId, () => host.invoke('ask_memory', { query: 'line' }));
  assert.equal(host.queries[pages]?.after, String(host.records.length - 1), 'resumes after the previous last position');
  assert.deepEqual(sent().map(r => r.snapshot.callId).slice(6), ['c6']);
  await host.within(HOST.runId, () => host.collect());
  assert.equal(sent().length, 7, 'nothing new, nothing resent');
});

test('T17 outside a callback, across Runs or after cancellation the plugin captures nothing and returns no brief', async t => {
  const { root } = tempRoot(t);
  const frames = await fakeController(t, root, op => ({ ok: true, result: op === 'brief' ? { briefId: null } : {} }));
  const host = fakeHost(root);
  host.add('c1', 'ctf_material', { name: 'note.txt' }, NOTE);
  const outside = await host.collect();
  const cross = await host.within(HOST.runId, () => host.collect({ runId: 'run-2' }));
  const cancelled = await host.within(HOST.runId, () => host.collect({ signal: AbortSignal.abort() }));
  for (const result of [outside, cross, cancelled]) assert.deepEqual(result.background, []);
  assert.equal(frames.filter(f => f.op === 'ingest').length, 0);
  // Outside and across Runs the Host refused; after cancellation the plugin did not even ask.
  assert.deepEqual(host.queries.map(q => q.runId), [HOST.runId, 'run-2']);
  await host.dispose();
  await assert.rejects(host.within(HOST.runId, () => host.invoke('ask_memory', { query: 'x' })), { name: 'AbortError' });
});

test('brief is handed to the Host as an optional suffix section and only acknowledged as submitted', async t => {
  const { root } = tempRoot(t);
  let ack = true;
  const frames = await fakeController(t, root, op => op === 'brief'
    ? { ok: true, result: { briefId: 'brief-1', text: 'ClapTheFlag 证据简报 · 用途 main' } }
    : op === 'brief_submitted' && !ack ? { ok: false, error: { code: 'unknown_brief', message: 'x' } }
    : { ok: true, result: {} });
  const host = fakeHost(root);
  const result = await host.within(HOST.runId, () => host.collect());
  assert.deepEqual(result.background, [{
    id: BRIEF_PROVIDER, source: 'claptheflag', priority: 50, text: 'ClapTheFlag 证据简报 · 用途 main',
    required: false, placement: 'suffix',
  }]);
  assert.deepEqual(frames.map(f => f.op), ['brief', 'brief_submitted']);
  assert.deepEqual(frames.at(-1)?.payload, { briefId: 'brief-1' });
  assert.ok(frames.every(f => JSON.stringify(f.origin) === JSON.stringify(HOST)));
  ack = false;
  assert.deepEqual((await host.within(HOST.runId, () => host.collect())).background, []);
});

test('frames above the channel limit are refused before any write', () => {
  assert.throws(() => encodeFrame({ text: 'x'.repeat(MAX_FRAME_BYTES) }), /too large/);
  assert.ok(encodeFrame({ text: 'x' }).endsWith('\n'));
});

test('the Mode bundle contains every plugin import and no store, SQLite or controller module', async () => {
  const { scanPluginGraph } = await import(new URL('../../scripts/bundle.mjs', import.meta.url).href) as {
    scanPluginGraph: (sourceDir: string, entry?: string) => Promise<{ file: string; rel: string }[]>;
  };
  const files = await scanPluginGraph(resolve('dist/claptheflag'));
  assert.deepEqual(files.map(f => f.rel).sort(),
    ['evidence/capture.js', 'memory-channel.js', 'memory-tool.js', 'plugin.js', 'preview.js', 'records.js', 'submit-tool.js']);
});
