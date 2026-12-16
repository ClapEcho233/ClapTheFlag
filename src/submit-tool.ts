import { connect } from 'node:net';
import { dirname, join } from 'node:path';
import { text } from 'node:stream/consumers';
import type { SaturnPluginRegistrarV1 } from '@saturn-universe/plugin-sdk';

// The controller owns the socket in the private parent of the temporary workspace.
// Neither the model nor the tool arguments select an endpoint, trial, or judge.
export function submissionSocket(root: string) {
  return join(dirname(root), 'submit.sock');
}

export function registerSubmit(api: SaturnPluginRegistrarV1, lifetime: AbortSignal) {
  api.registerTool({
    name: 'ctf_submit', description: 'Submit a candidate for independent offline evaluation.',
    inputSchema: { type: 'object', properties: { candidate: { type: 'string' } },
      required: ['candidate'], additionalProperties: false },
    effects: 'idempotent_write', supportsIdempotencyKey: true,
    concurrency: 'serial_per_run', timeoutMs: 5000,
  }, {
    async invoke(input, { runId, sessionId, agentSessionId, signal }) {
      const active = AbortSignal.any([signal, lifetime]);
      active.throwIfAborted();
      const socket = connect({ path: submissionSocket(api.workspaceRoot), signal: active });
      try {
        // Keep the connection open for the acknowledgement. One JSON line per socket.
        socket.write(JSON.stringify({ runId, sessionId, agentSessionId, input }) + '\n');
        const status = await text(socket);
        active.throwIfAborted();
        if (status !== 'submitted' && status !== 'blocked' && status !== 'closed') {
          throw new Error('Submission not confirmed');
        }
        return {
          effect: status === 'submitted' ? 'applied' : 'none',
          outcome: { status: 'success', content: [{ type: 'text', text: status }] },
        };
      } catch {
        throw new Error('Offline submission not confirmed');
      } finally {
        socket.destroy();
      }
    },
  }, { scope: { kind: 'role', roles: ['main'] } });
}
