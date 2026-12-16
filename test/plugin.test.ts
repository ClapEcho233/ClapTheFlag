import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { SaturnPluginRegistrarV1, ToolContext } from '@saturn-universe/plugin-sdk';
import plugin from '../src/plugin.js';

test('T17 T19 missing query is explicit and stale tool references stop on disposal', async () => {
  let handler!: Parameters<SaturnPluginRegistrarV1['registerTool']>[1];
  let dispose!: () => void | Promise<void>;
  const registrar: Pick<SaturnPluginRegistrarV1, 'registerTool' | 'onDispose'> = {
    registerTool(definition, value, options) {
      assert.equal(definition.name, 'ctf_status');
      assert.equal(definition.effects, 'read');
      assert.deepEqual(options?.scope, { kind: 'role', roles: ['main'] });
      handler = value;
      return () => {};
    },
    onDispose(cleanup) { dispose = cleanup; },
  };
  plugin.setup(registrar as SaturnPluginRegistrarV1);
  const context = { signal: new AbortController().signal } as ToolContext;
  const result = await handler.invoke({}, context);
  assert.partialDeepStrictEqual(result, { outcome: {
    status: 'success', content: [{ text: JSON.stringify({ offline: true, settled: 'unavailable' }) }],
  } });
  await dispose();
  await assert.rejects(handler.invoke({}, context), { name: 'AbortError' });
});
