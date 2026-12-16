import { mkdirSync, mkdtempSync, realpathSync, rmSync } from 'node:fs';
import { once } from 'node:events';
import { createServer, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import type {
  SaturnPluginRegistrarV1, SettledToolExecution, ToolContext, ToolExecutionQuery,
} from '@saturn-universe/plugin-sdk';
import { Evaluation } from '../src/evaluation.js';
import type { Retention } from '../src/evidence/capture.js';
import type { ReviewConfig, Reviewer } from '../src/evidence/review.js';
import { EvidenceStore } from '../src/evidence/store.js';
import { memorySocket, readFrame } from '../src/memory-channel.js';
import { meetingJudge } from '../src/offline/judge.js';
import { listenForMemory, OFFLINE_REVIEW } from '../src/offline/memory-bridge.js';
import plugin from '../src/plugin.js';
import { NOTE, settled } from './evidence-lab.js';

type Handler = Parameters<SaturnPluginRegistrarV1['registerTool']>[1];
type Definition = Parameters<SaturnPluginRegistrarV1['registerTool']>[0];
type Options = Parameters<SaturnPluginRegistrarV1['registerTool']>[2];
type ContextProvider = Parameters<SaturnPluginRegistrarV1['registerContextProvider']>[0];
type Query = ToolExecutionQuery & { runId?: string };
export const HOST = { runId: 'run-1', sessionId: 'session-1', agentSessionId: 'agent-1' };
export const PAGE = 2;

export function tempRoot(t: TestContext) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'mem-')));
  const root = join(dir, 'work');
  mkdirSync(root);
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return { dir, root };
}

// Mimics the Host: queries succeed only inside an open callback for the same Run, in small pages.
export function fakeHost(root: string, config: { offlineMemory?: boolean; offlineSubmission?: boolean } = { offlineMemory: true }) {
  const records: SettledToolExecution[] = [];
  const queries: Query[] = [];
  const tools = new Map<string, { definition: Definition; handler: Handler; options: Options }>();
  const providers: { provider: ContextProvider; options: unknown }[] = [];
  let open: string | null = null;
  let dispose: (() => void | Promise<void>) | undefined;
  const api = {
    pluginId: 'claptheflag', pluginVersion: '0.1.0', workspaceRoot: root,
    async queryToolExecutions(query?: Query) {
      queries.push({ ...query });
      if (open === null || query?.runId !== open) {
        throw Object.assign(new Error('Plugin run scope required'), { code: 'PLUGIN_RUN_SCOPE_REQUIRED' });
      }
      const after = query.after === undefined ? -1 : Number(query.after);
      const rows = records.filter(r => r.runId === query.runId && r.agentSessionId === query.agentSessionId &&
        Number(r.position) > after);
      const page = rows.slice(0, PAGE);
      return { records: page, ...(rows.length > page.length ? { nextAfter: page.at(-1)!.position } : {}) };
    },
    registerTool(definition: Definition, handler: Handler, options: Options) {
      tools.set(definition.name, { definition, handler, options });
      return () => {};
    },
    registerContextProvider(provider: ContextProvider, options: unknown) {
      providers.push({ provider, options });
      return () => {};
    },
    onDispose(cleanup: () => void | Promise<void>) { dispose = cleanup; },
  };
  plugin.setup(api as unknown as SaturnPluginRegistrarV1, config);
  const context = (overrides: Partial<typeof HOST & { signal: AbortSignal }> = {}) =>
    ({ ...HOST, signal: new AbortController().signal, ...overrides }) as unknown as ToolContext;
  return {
    api, records, queries, tools, providers,
    add(callId: string, tool: string, args: unknown, outcome: Parameters<typeof settled>[3], host = HOST) {
      const record = settled(callId, tool, args, outcome, host);
      records.push({ ...record, position: String(records.length + 1) } as SettledToolExecution);
    },
    async within<T>(runId: string, fn: () => Promise<T>) {
      open = runId;
      try { return await fn(); } finally { open = null; }
    },
    invoke(name: string, input: unknown, overrides: Parameters<typeof context>[0] = {}) {
      return tools.get(name)!.handler.invoke(input as never, context(overrides));
    },
    collect(overrides: Parameters<typeof context>[0] = {}) {
      return providers[0]!.provider.collect(context(overrides) as never) as Promise<{ background: readonly unknown[] }>;
    },
    dispose: () => dispose?.(),
  };
}

// Stands in for the controller to observe exactly what the plugin sends.
export async function fakeController(t: TestContext, root: string,
  reply: (op: string, payload: Record<string, unknown>) => unknown = () => ({ ok: true, result: {} })) {
  const frames: { op: string; origin: unknown; payload: Record<string, unknown> }[] = [];
  const server = createServer(async (socket: Socket) => {
    const frame = await readFrame(socket) as (typeof frames)[number];
    frames.push(frame);
    socket.end(JSON.stringify(reply(frame.op, frame.payload)) + '\n');
  });
  server.listen(memorySocket(root));
  await once(server, 'listening');
  t.after(() => { server.close(); });
  return frames;
}

export const note = {
  source: 'synthetic', id: 'meeting-note', prompt: '写出笔记中最后一次确认的会议室。',
  materials: [{ name: 'note.txt', text: NOTE }],
};
const identity = { host: '0.1.5-dev.8', sdk: '0.1.5-dev.8', plugin: '0.1.0', mode: 'claptheflag@1', digest: 'bundle-sha' } as const;

// Plugin and real controller bridge, no Host.
export async function memoryLab(t: TestContext, options: {
  review?: ReviewConfig; reviewer?: Reviewer; now?: () => number;
  materials?: readonly { name: string; text: string }[];
  retention?: Retention; idleMs?: number;
} = {}) {
  const { dir, root } = tempRoot(t);
  const grant = Symbol();
  const evaluation = new Evaluation(join(dir, 'evaluation.sqlite'), { auditGrant: grant, ...(options.now ? { now: options.now } : {}) });
  const { trialId, task } = evaluation.enroll(note, { identity, judge: meetingJudge().identity });
  evaluation.start(trialId);
  evaluation.ready(trialId);
  const evidence = new EvidenceStore(join(dir, 'evidence.sqlite'), options.now ? { now: options.now } : {});
  const bridge = await listenForMemory({
    root, evaluation, evidence, trialId, materials: options.materials ?? task.materials, review: options.review ?? OFFLINE_REVIEW,
    ...(options.reviewer ? { reviewer: options.reviewer } : {}),
    ...(options.retention ? { retention: options.retention } : {}),
    ...(options.idleMs ? { idleMs: options.idleMs } : {}),
  });
  const host = fakeHost(root);
  t.after(async () => {
    await host.dispose();
    await bridge.close();
    evidence.close();
    evaluation.close();
  });
  return {
    root, trialId, evaluation, evidence, bridge, host,
    bind() {
      evaluation.bind(trialId, HOST);
      bridge.bind(HOST);
    },
    audit: () => evaluation.audit(trialId, grant),
  };
}

export function text(result: Awaited<ReturnType<Handler['invoke']>>) {
  const { outcome } = result;
  if (outcome.status !== 'success') return null;
  const [part] = outcome.content;
  return part?.type === 'text' ? part.text : null;
}
