import type { SaturnPluginV1 } from '@saturn-universe/plugin-sdk';
import { registerMemory } from './memory-tool.js';
import { preview } from './preview.js';
import { registerSubmit } from './submit-tool.js';
import { withRecords } from './records.js';

// Both switches exist only in temporary offline demo and test configurations.
type Config = { offlineSubmission?: boolean; offlineMemory?: boolean };

export default {
  id: 'claptheflag',
  version: '0.1.0',
  kind: 'saturn-registrar',
  apiVersion: 1,
  sdkVersion: '0.1.5-dev.8' as const,
  setupCommands(api, config?: Config) {
    api.registerCommand('ctf-preview', async ({ args, ui }) => {
      try {
        const plan = preview(JSON.parse(args || '{}'), config?.offlineSubmission === true, config?.offlineMemory === true);
        await ui.page('ClapTheFlag', JSON.stringify(plan, null, 2));
      } catch (error) {
        await ui.notify(error instanceof SyntaxError ? '预览选项不是有效 JSON' : String(error));
      }
    });
  },
  setup(api, config?: Config) {
    const lifetime = new AbortController();
    api.onDispose(() => lifetime.abort());
    const submission = config?.offlineSubmission === true;
    const memory = config?.offlineMemory === true;
    if (submission) registerSubmit(api, lifetime.signal);
    if (memory) registerMemory(api, lifetime.signal);
    if (submission || memory) return;
    const main = { scope: { kind: 'role', roles: ['main'] } } as const;
    api.registerTool({
      name: 'ctf_status',
      description: 'Read offline status and the number of prior settled status calls on the first page.',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
      effects: 'read',
      concurrency: 'parallel',
      timeoutMs: 1000,
      supportsIdempotencyKey: true,
    }, {
      async invoke(_, { runId, agentSessionId, signal }) {
        const active = AbortSignal.any([signal, lifetime.signal]);
        active.throwIfAborted();
        const settled = api.queryToolExecutions
          ? await withRecords(api, { runId, agentSessionId, signal: active, allowedTools: ['ctf_status'] },
              async read => (await read(runId)).length)
          : 'unavailable';
        return {
          effect: 'none',
          outcome: { status: 'success', content: [{ type: 'text', text: JSON.stringify({ offline: true, settled }) }] },
        };
      },
    }, main);
  },
} satisfies SaturnPluginV1<Config>;
