import { fileTools } from './work-policy.js';
import { digest, composeFirstTurn, planOutbound } from './policy.js';
import { join } from 'node:path';
import { realpathSync } from 'node:fs';
import type { Calls } from './calls.js';
import { requireExited, type Ledger, type Binding } from './ledger.js';
import type { PublicTask } from '../material.js';
import type { Continuation } from './loop.js';
import { inspectWorkspace, matchesTask, type Workspace } from './workspace.js';

// Commands are authorized and deduplicated by Controls. This gate belongs to
// exactly one execution. It cannot transfer a resume command to another epoch.
export class PauseGate {
  #pause?: string;
  #resume?: string;
  #wake?: () => void;
  #offer: { eligible: () => boolean; command?: string } | undefined;
  constructor(private readonly calls: Calls, private readonly now: () => number) {}
  get requested() { return !!this.#pause; }
  get canRequestRoom() {
    return !!this.#offer && !this.#offer.command && !this.#pause && this.#offer.eligible();
  }
  requestRoom(id: string) {
    if (!id || !this.canRequestRoom) throw new Error('Manual room unavailable');
    this.calls.book.notice(this.calls.binding, 'manual_room_requested', { command: digest(id), intervention: true });
    this.#offer!.command = id;
  }
  // A human request may replace the next decision only after Pi has
  // confirmed the completed round. Never carry it into a later generation.
  async boundary(eligible: () => boolean, handle: () => void | Promise<void>) {
    if (this.#offer) throw new Error('Overlapping boundaries');
    this.#offer = { eligible };
    try {
      await handle();
      return this.#offer.command;
    } finally { this.#offer = undefined; }
  }
  pause(id: string) {
    const { book, binding } = this.calls;
    if (!id || this.#pause || this.#offer?.command || !book.active(binding).ok) throw new Error('Invalid pause');
    book.stop(binding.job, 'pausing', binding);
    this.#pause = id;
    book.notice(binding, 'pause_requested', { command: digest(id) });
    void this.calls.retire();
  }
  resume(id: string) {
    const { book, binding } = this.calls;
    const state = book.state(binding.job);
    if (!id || id === this.#pause || !this.#pause || this.#resume || state.phase !== 'paused' ||
        state.active.epoch !== binding.epoch || this.now() >= state.plan.solveAt) throw new Error('Invalid resume');
    this.#resume = id;
    book.notice(binding, 'resume_requested', { command: digest(id) });
    this.#wake?.();
  }
  // Called only after Pi has returned, so a stopped stream alone can never
  // acknowledge a pause while a tool or its cancellation is still running.
  async wait(workspace: Workspace, paused: () => void | Promise<void>, stop: () => void) {
    const { book, binding } = this.calls;
    await this.calls.retire();
    const state = book.state(binding.job);
    if (state.phase !== 'pausing' || state.active.epoch !== binding.epoch) return false;
    book.notice(binding, 'pause_checkpoint', { workspaceVerified: inspectWorkspace(workspace) === state.workspace,
      effects: book.effects(binding.job).filter(e => e.state === 'started').map(e => e.id),
      resources: book.resources(binding.job).filter(r => r.state !== 'released').map(r => r.id) });
    book.paused(binding.job, true, binding);
    const changed = new Promise<void>(resolve => { this.#wake = resolve; });
    const timer = setInterval(() => {
      try {
        const current = book.state(binding.job);
        if (current.phase !== 'paused' || current.active.epoch !== binding.epoch || this.now() >= state.plan.solveAt) {
          this.#wake?.();
        }
      } catch { this.#wake?.(); }
    }, Math.min(100, Math.max(1, state.plan.solveAt - this.now())));
    try {
      await Promise.race([Promise.resolve(paused()).then(() => changed), changed]);
      stop();
      return !!this.#resume && book.state(binding.job).phase === 'paused';
    } finally { clearInterval(timer); }
  }
}

// Validate immutable files and the execution generation before inspecting
// a single past message. A checkpoint stores digests, never another copy of
// retained evidence. An unavailable continuation cannot be reconstructed by
// guessing what the supplier or tool might have returned.
export function resumeWorker(book: Ledger, binding: Binding, input: {
  task: PublicTask; workspace: Workspace; identity: string; stopped: boolean;
  now: number; isolated: () => boolean; history?: Continuation;
  loadHistory?:()=>Continuation|undefined;
  reconstruct?: boolean; teamCheckpoint?:boolean;
}) {
  const { job, epoch } = binding;
  const w = book.state(job);
  if (w.active.epoch !== epoch || w.active.branch !== binding.branch || w.active.worker !== binding.worker) {
    throw new Error('Stale recovery');
  }
  const resource = book.resources(job).find(r => r.id === input.workspace.id);
  const proof = resource?.state === 'held' && resource.proof === JSON.stringify(input.workspace) &&
    resource.handle === input.workspace.root && input.workspace.job === job ? inspectWorkspace(input.workspace) : '';
  const checked = !!proof && proof === w.workspace && (!w.plan.offlineWork || book.verifyWork(binding));
  const unfinished = book.unfinished(job);
  const action = unfinished[0];
  const last = action ? book.attempts(job).filter(r => r.action === action).at(-1) : undefined;
  const recoverable = !unfinished.length || (unfinished.length === 1 && last?.branch === binding.branch &&
    (last.stage === 'reserved' || last.fault === 'interrupted_unsent' ||
     (last.stage === 'settled' && last.retryAt !== undefined && !last.delivered)));
  const steps = w.checkpoint.tools;
  const effects = book.effects(job);
  const restored = checked && input.reconstruct && !unfinished.length && !!steps?.length &&
    steps.every(s => effects.some(e => e.id === s.action && e.kind === s.tool && e.state === 'done' && e.result === s.result &&
      (['ctf_material', 'ask_memory', 'read_trace', 'propose_note', 'ctf_submit'].includes(s.tool) ||
        (w.plan.offlineWork && [...fileTools, 'run_command'].includes(s.tool) && e.work?.settlement &&
          e.work.workspace === proof && e.work.branch === binding.branch))));
  const isolated=!checked || input.isolated();
  const history=input.history ?? (checked && isolated && recoverable && !w.plan.team && w.checkpoint.history &&
    input.stopped && input.identity===w.plan.identity && input.now<w.plan.solveAt ? input.loadHistory?.() : undefined);
  const historyAvailable = checked && (w.plan.team ? !!input.teamCheckpoint && (!unfinished.length || !!last?.agent && !last.submitted) : history ? digest(history) === w.checkpoint.history :
    !w.checkpoint.history || !input.loadHistory && !!restored);
  const grant = w.grants.find(g => g.purpose === 'main');
  const authorized = matchesTask(input.workspace, input.task, w.plan.taskHash ?? '') &&
    composeFirstTurn(input.task, grant, w.plan.recipient, input.now).ok &&
    (!checked || !history || planOutbound([...history.sources,
      { category: 'history', versions: history.versions }], grant, w.plan.recipient, 'main', input.now).ok);
  const result = book.resume(job, epoch, {
    workspace: proof, identity: input.identity, stopped: input.stopped, authorized,
    isolated, contextAvailable: historyAvailable && recoverable,
  });
  return { ...result, ...(action ? { action } : {}), ...(restored ? { tools: steps.map(s => s.tool) } : {}),
    ...(result.decision==='resume' && history && !input.history && {history}) };
}

export function previousExecution(book: Ledger, job: string, epoch: number, directory: string) {
  const w = book.state(job);
  if (epoch !== w.active.epoch) throw new Error('Not recoverable');
  requireExited(w.ownerPid);
  const finishing = !!w.checkpoint.concluded || w.phase === 'closed' || w.phase === 'cancelled';
  const workspaces = book.resources(job).filter(r => r.state === 'held' || r.state === 'outstanding').map(r => {
    if (!r.proof || r.kind !== 'workspace' || !/^[0-9a-f-]{36}$/.test(r.id) ||
        r.handle !== join(realpathSync(directory), 'workspace-' + r.id)) throw new Error('Unrecognized resource');
    const ws = JSON.parse(r.proof) as Workspace;
    if (ws.job !== job || ws.root !== r.handle || ws.id !== r.id) throw new Error('Workspace ownership changed');
    return ws;
  });
  const current = workspaces.find(ws => digest(ws) === w.workspace);
  if (!current && !finishing) throw new Error('Workspace proof unavailable');
  return { state: w, workspace: current, workspaces, finishing };
}

// The evidence database and the request ledger have separate owners. The
// supplier acknowledgement is durable before archiving. Replay only its
// exact metadata, never infer a submission from an unused send permit.
export function reconcileArchive(book: Ledger, binding: Binding, task: PublicTask,
  memory: Pick<import('./loop.js').MemoryPort, 'markBrief' | 'inline'>) {
  const available = [{ field: 'prompt', text: task.prompt, version: digest(task.prompt) },
    ...task.materials.map(m => ({ field: m.name, text: m.text, version: digest([m.name, m.text]) }))];
  for (const row of book.attempts(binding.job)) {
    if (!row.delivery || row.branch !== binding.branch || row.agent && row.agent.branch!==binding.branch) continue;
    const { brief, inline } = row.delivery;
    if (row.archived) {
      if (brief && row.visible) memory.markBrief(brief, 'visible');
      continue;
    }
    if (!row.submitted) {
      if (brief && ['pending_reconciliation', 'permitted'].includes(row.stage)) memory.markBrief(brief, 'unknown');
      continue;
    }
    if (inline) {
      const parts = inline.map(s => {
        const m = available.find(item => item.version === s.version && digest(item.field) === s.fieldHash);
        if (!m || s.start !== 0 || s.end !== Buffer.byteLength(m.text)) throw new Error('Unverified submission');
        return m;
      });
      memory.inline(row.id, parts, 'submitted');
    }
    if (brief) memory.markBrief(brief, 'submitted');
    book.archived(binding.job, row.id);
  }
}
