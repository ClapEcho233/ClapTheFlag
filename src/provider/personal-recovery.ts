import { randomUUID } from 'node:crypto';
import { SolverMemory } from '../evidence/session.js';
import type { EvidenceStore } from '../evidence/store.js';
import type { Binding, Ledger, Scope } from '../runtime/ledger.js';
import { digest, firstTurnParts } from '../runtime/policy.js';
import { resumeWorker } from '../runtime/recovery.js';
import { loadWork, performWork, stageCommand } from '../runtime/work.js';
import { inspectWorkspace, type Workspace } from '../runtime/workspace.js';
import { isolation } from './plan.js';
import type { PersonalCase } from './personal.js';
import type { LocalTrace } from '../runtime/trace.js';

// Trusted, pre-registered fixture construction. No solver, assistant message,
// paid request, candidate, or instruction to retrieve the seed is simulated.
export async function recoverFixture(c: PersonalCase, book: Ledger, binding: Binding, scope: Scope,
  ws: Workspace, evidence: EvidenceStore, signal: AbortSignal, local?:LocalTrace) {
  const { seed, plan: { task } } = c;
  if (!seed || !scope.workIndex || !ws.workOwner) throw new Error('Missing fixture authorization');
  const proof = inspectWorkspace(ws);
  const tools: { action: string; tool: string; result: string }[] = [];
  const memory = new SolverMemory(evidence, {
    trialId: scope.trial, jobId: binding.job, workerId: binding.worker, branchId: binding.branch,
    workspace: ws.generation, runId: randomUUID(), active: () => book.active(binding).ok && !signal.aborted,
    work: { book, binding }, deadline: scope.solveAt, retainUntil: scope.judgeAt, simulated: c.mock,
    memoryAgent: true, intentView: true,
  });
  async function publish(tool: 'write_file' | 'run_command', args: Record<string, unknown>, path: string, hash: string) {
    const { head, versions } = book.workState(binding, proof);
    const action = randomUUID();
    if (!versions.includes(seed!.programHash) || book.beginEffect(binding, action, tool, args, head) !== 'execute')
      throw new Error('Invalid setup action');
    const started = performance.now();
    let receipt = await performWork(book, binding, ws, action, tool, args, signal);
    if (tool === 'run_command') receipt = stageCommand(ws, receipt);
    const { exit, reason, output, change, summary } = receipt;
    if (!change || exit !== 0 || reason !== null || summary?.changes?.length !== 1 || summary.changes[0]!.path !== path)
      throw new Error('Fixture setup failed');
    const trace = memory.capture(action, { tool, staged: true, name: task.materials[0]!.name,
      version: firstTurnParts(task).at(-1)!.versions![0]!, versions, args, result: output,
      exit: 'success', durationMs: Math.ceil(performance.now() - started) });
    const result = digest({ output, versions, trace });
    const version = summary.changes[0]!.version;
    signal.throwIfAborted();
    if (!book.endEffect(binding, action, result, change, { ...trace, publication: 'committed', exit, reason,
      index: { base: head.base, ...(tool === 'run_command' && { scriptVersion: String(args.version) }),
        changes: [{ kind: 'added', version, incomplete: false }] } })) throw new Error('Uncommitted fixture');
    memory.reconcileWork(action);
    local?.write('fixture',{action,tool,args,output,exit,reason,snapshot:summary.snapshot,delta:receipt.delta});
    const file = loadWork(ws, book.workState(binding, proof)).files.get(path);
    if (file?.sha256 !== hash || file.version !== version || file.incomplete) throw new Error('Fixture digest mismatch');
    tools.push({ action, tool, result });
    return version;
  }
  try {
    const version = await publish('write_file', { path: seed.script, text: seed.program }, seed.script, seed.programHash);
    await publish('run_command', { command: 'python3', script: seed.script, version, writes: [{ path: seed.artifact }] },
      seed.artifact, seed.artifactHash);
    book.checkpoint(binding, proof, { tools });
  } finally { memory.close(); }
  signal.throwIfAborted();
  book.stop(binding.job, 'pausing', binding);
  book.paused(binding.job, true, binding);
  const restored = resumeWorker(book, binding, { task, workspace: ws, identity: scope.identity,
    stopped: true, now: Date.now(), isolated: () => digest(isolation(false)) === digest(c.proof), reconstruct: true });
  if (restored.decision !== 'resume' || restored.tools?.length !== tools.length || restored.binding.epoch !== binding.epoch + 1)
    throw new Error('Checkpoint unavailable');
  return { binding: restored.binding, tools: restored.tools };
}
