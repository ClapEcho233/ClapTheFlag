// Loaded only by the integration lab. No import of this file enters the Mode bundle.
import { appendFile } from 'node:fs/promises';
import { AsyncLocalStorage } from 'node:async_hooks';
import type { SaturnPluginV1, SettledToolExecution } from '@saturn-universe/plugin-sdk';

export default {
  id: 'lab',
  version: '1.0.0',
  kind: 'saturn-registrar',
  apiVersion: 1,
  setup(api, config) {
    const stamps = new Set<string>();
    const query = api.queryToolExecutions;
    if (!query) throw new Error('queryToolExecutions missing');
    async function check(runId: SettledToolExecution['runId']) {
      try {
        await query!({ runId });
        return 'allowed';
      } catch (error) {
        return String((error as { code?: string }).code);
      }
    }
    let expired: (() => Promise<string>) | undefined;
    let cross: string | undefined;
    api.registerTool({
      name: 'note_stamp',
      description: 'Mark the mock note in process memory.',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
      effects: 'idempotent_write', concurrency: 'serial_per_run', timeoutMs: 10000, supportsIdempotencyKey: true,
    }, {
      async invoke(_, { runId, signal }) {
        if (config?.waitForCancel) {
          const file = new URL('./cancel.txt', import.meta.url);
          const cancelled = Promise.withResolvers<void>();
          signal.addEventListener('abort', () => cancelled.resolve(), { once: true });
          await appendFile(file, 'entered\n');
          if (!signal.aborted) await cancelled.promise;
          await appendFile(file, await check(runId));
          signal.throwIfAborted();
        }
        stamps.add(runId);
        const restore = AsyncLocalStorage.snapshot();
        expired = () => restore(() => check(runId));
        cross = await check(('other-' + runId) as typeof runId);
        return { effect: 'applied', outcome: { status: 'success', content: [{ type: 'text', text: 'Marked' }] } };
      },
    });
    api.registerHook({
      id: 'meter',
      async beforeModelRequest(request) {
        const probe = JSON.stringify({
          id: request.id, attempt: request.attempt, cross, expired: await expired?.(),
        });
        expired = undefined;
        cross = undefined;
        await appendFile(new URL('./observations.jsonl', import.meta.url), probe + '\n');
      },
    });
    api.onDispose(() => stamps.clear());
  },
} satisfies SaturnPluginV1<{ waitForCancel?: boolean }>;
