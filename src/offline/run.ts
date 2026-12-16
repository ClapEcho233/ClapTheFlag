import { dirname, join } from 'node:path';
import { Evaluation } from '../evaluation.js';
import type { Reader } from '../evidence/ledger.js';
import type { ReviewConfig } from '../evidence/review.js';
import { EvidenceStore } from '../evidence/store.js';
import { inspectMode } from '../host.js';
import { bundleDigest, type Identity } from '../identity.js';
import plugin from '../plugin.js';
import { listenForSubmissions } from './bridge.js';
import { evidenceScript, memoryConfig, memoryTools, noteReviewer } from './evidence-scenario.js';
import type { fakeModel } from './fake-model.js';
import { meetingJudge } from './judge.js';
import { openLab, until } from './lab.js';
import { listenForMemory, OFFLINE_REVIEW } from './memory-bridge.js';

const note = {
  source: 'synthetic', id: 'meeting-note',
  prompt: '写出笔记中最后一次确认的会议室。',
  materials: [{ name: 'note.txt', text: '拟用 A 室\n确认改用 B 室' }],
};

export const submissionConfig = `
[modes."claptheflag@1".tools]
permission_mode = "default"
allowed_tools = ["ctf_submit"]
[modes."claptheflag@1".plugins.claptheflag]
allowed_tools = ["ctf_submit"]
read_only_tools = []
auto_approve_tools = ["ctf_submit"]
[modes."claptheflag@1".plugins.claptheflag.config]
offlineSubmission = true
`;

export const scenarios = ['accepted', 'no-candidate', 'timeout'] as const;
export const checks = ['cancel', 'rejected', 'solve-deadline', 'evidence'] as const;
export type Scenario = typeof scenarios[number] | typeof checks[number];
// The evidence ledger lives in its own file next to the evaluation database.
export const evidencePath = (filename: string) => join(dirname(filename), 'evidence.sqlite');
export const AUDITOR = 'offline-auditor';

type Model = Awaited<ReturnType<typeof fakeModel>>;
export type NoteOptions = {
  // Evidence scenario only. Defaults to the offline conditions with the simulated reviewer.
  review?: ReviewConfig;
  // Test seam: runs in the controller just before the scripted submission is answered.
  beforeSubmit?: (evidence: { store: EvidenceStore; trialId: string; reader: Reader }) => void;
  // Test seam: re-submit the verified claim via propose_note after beforeSubmit runs.
  reproposeAfterBeforeSubmit?: boolean;
  // Non-sensitive request flags and Host tool results, read before the lab closes.
  observe?: (seen: { requests: Model['requests']; tools: unknown }) => void;
};

// A single synthetic run. The fixture supplies responses, never drives model turns.
export async function runNote(filename: string, scenario: Scenario, options: NoteOptions = {}) {
  let now = 0;
  const memory = scenario === 'evidence';
  const tools: readonly string[] = memory ? memoryTools : ['ctf_submit'];
  const store = new Evaluation(filename, { now: () => now });
  const evidence = memory ? new EvidenceStore(evidencePath(filename), { now: () => now }) : undefined;
  try {
    const judge = meetingJudge();
    const identity: Identity = {
      host: plugin.sdkVersion, sdk: plugin.sdkVersion, mode: 'claptheflag@1',
      plugin: plugin.version, digest: await bundleDigest('dist/claptheflag'),
    };
    const { trialId, task } = store.enroll(note, { identity, judge: judge.identity, ...(memory ? { tools } : {}) });
    store.start(trialId);
    let lab: Awaited<ReturnType<typeof openLab>> | undefined;
    let bridge: Awaited<ReturnType<typeof listenForSubmissions>> | undefined;
    let recall: Awaited<ReturnType<typeof listenForMemory>> | undefined;
    const gate = Promise.withResolvers<void>();
    try {
      lab = await openLab();
      await lab.install();
      await lab.start(identity.mode, memory ? memoryConfig : submissionConfig);
      const { status } = await inspectMode(lab.root, lab.bundle, identity);
      if (status.profiles?.length !== 1 || status.profiles[0]?.baseURL !== lab.model.url ||
          status.selectedProfile !== 'loopback/fixed') throw new Error('Expected isolated loopback model');
      bridge = await listenForSubmissions(lab.root, store, trialId, judge.acceptSubmission);
      if (evidence) {
        recall = await listenForMemory({
          root: lab.root, evaluation: store, evidence, trialId, materials: task.materials,
          review: options.review ?? OFFLINE_REVIEW, reviewer: noteReviewer(),
        });
      }
      const done = { text: '模拟任务已结束。' };
      if (scenario === 'cancel' || scenario === 'solve-deadline') lab.model.answers.push('hold');
      else if (scenario === 'no-candidate') lab.model.answers.push(done);
      else if (evidence && recall) {
        const { reader } = recall;
        lab.model.answers.push(...evidenceScript(
          () => options.beforeSubmit?.({ store: evidence, trialId, reader }),
          options.reproposeAfterBeforeSubmit ? { reproposeAfterBeforeSubmit: true } : {},
        ));
      } else lab.model.answers.push(
        { tool: 'ctf_submit', args: { candidate: scenario === 'rejected' ? 'A 室' : 'B 室' } },
        done,
        { text: JSON.stringify({ goalAchieved: true, isGenuineExternalBlocker: false }) },
      );
      // Bind the Host run before the fake provider can deliver a tool call.
      lab.model.holdUntil(gate.promise);
      if (!store.ready(trialId)) throw new Error('Trial expired during setup');
      const { runId, sessionId, turnId } = await lab.submit(JSON.stringify(task), task.id);
      const turn = (await lab.send({ type: 'run.query', runId })).turns?.find(t => t.id === turnId);
      if (!turn || !('agentSessionId' in turn) || typeof turn.agentSessionId !== 'string') {
        throw new Error('Main agent binding unavailable');
      }
      store.bind(trialId, { runId, sessionId, agentSessionId: turn.agentSessionId });
      recall?.bind({ runId, sessionId, agentSessionId: turn.agentSessionId });
      gate.resolve();
      if (scenario === 'cancel' || scenario === 'solve-deadline') {
        const { model } = lab;
        await until(() => model.requests[0]?.state, state => state === 'pending');
        if (scenario === 'cancel') store.stop(trialId, 'cancelled');
        else {
          const current = store.report(trialId);
          if (current.blind || !current.limits) throw new Error('Missing deadline');
          now = current.limits.solveAt;
          store.tick(trialId);
        }
        await lab.send({ type: 'run.cancel', runId, reason: scenario });
      }
      const { run } = await lab.finish(runId);
      await recall?.settled();
      options.observe?.({ requests: lab.model.requests.map(row => ({ ...row })), tools: run.tools });
      const expected = [...tools].sort().join();
      const unexpectedTools = lab.model.requests.some(r => !r.review && [...r.tools].sort().join() !== expected);
      // The only scripted tool error is the evidence run's read of a file that does not exist.
      const failedTool = run.tools?.some(tool => !tools.includes(tool.call.toolName) ||
        (tool.result?.outcome.status !== 'success' && !(memory && tool.call.toolName === 'ctf_material' &&
          tool.result?.outcome.status === 'error' && tool.result.outcome.error?.code === 'material_not_found')));
      if (bridge.failed || recall?.failed || unexpectedTools || failedTool || !['completed', 'cancelled'].includes(run.status)) {
        store.stop(trialId, 'environment_error');
        store.hostEnded(trialId, runId, run.status === 'completed' ? 'completed' : 'failed');
        throw new Error('Offline Host or submission failed');
      }
      store.hostEnded(trialId, runId, run.status === 'cancelled' ? 'cancelled' : 'completed');
      // Delayed delivery makes the pending state observable after Host completion.
      if (scenario !== 'timeout') {
        for (const reply of judge.deliver(now)) store.receive(trialId, reply);
      }
      const waiting = store.report(trialId);
      if (waiting.phase === 'waiting' && !waiting.blind) {
        now = waiting.limits!.judgeAt;
        store.tick(trialId);
      }
    } catch (error) {
      store.stop(trialId, 'environment_error');
      throw error;
    } finally {
      gate.resolve();
      store.cleanup(trialId, 'releasing');
      const closed = await Promise.allSettled([bridge?.close(), recall?.close(), lab?.close()]);
      store.cleanup(trialId, closed.some(item => item.status === 'rejected') ? 'outstanding' : 'released');
      for (const row of lab?.model.requests ?? []) {
        store.recordUsage(trialId, {
          id: row.id, purpose: row.review ? 'completion' : 'main',
          input: row.usage?.input_tokens ?? null, output: row.usage?.output_tokens ?? null,
        });
      }
      // The local operator's read-only review of this demo uses an explicit, audited grant.
      if (recall) evidence!.grantAccess(trialId, { readerId: AUDITOR, audit: true });
    }
    return store.report(trialId);
  } finally {
    store.close();
    evidence?.close();
  }
}
