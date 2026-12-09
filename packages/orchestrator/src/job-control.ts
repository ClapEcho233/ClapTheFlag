import type { AgentSession, SessionManager } from "@earendil-works/pi-coding-agent";
import type {
  ClapEventBus,
  SolveBudget,
  WorkerRole,
} from "@claptheflag/core";
import type { MemoryAgentRuntime } from "@claptheflag/memory";
import type { SandboxHandle } from "@claptheflag/sandbox";
import type { ResolvedModelSelection } from "./model-factory.js";

export type PendingWorkerControlAction =
  | { type: "switch_model"; selection: ResolvedModelSelection; actor: string }
  | { type: "branch_and_retry"; targetNodeId?: string; guidance?: string; actor: string }
  | { type: "escalate_racing"; racingWorkers?: number; actor: string };

export interface LiveWorkerBinding {
  workerId: string;
  role: WorkerRole;
  session: AgentSession;
  sessionManager: SessionManager;
  sandbox: SandboxHandle;
  getModelLabel: () => string;
  setModelLabel: (label: string) => void;
  onInterrupt?: () => void;
}

/**
 * Coordinates live runtime interventions (pause/resume, cancel, model switching,
 * Session Tree branch-and-retry, escalation to Racing, dynamic budget updates,
 * Memory Agent access, and sandbox artifact inspection) for a running challenge job.
 */
export class LiveJobControl {
  private readonly cancelController = new AbortController();
  private readonly workers = new Map<string, LiveWorkerBinding>();
  private readonly pendingByWorker = new Map<string, PendingWorkerControlAction[]>();
  private pauseWaiters: Array<() => void> = [];
  private budgetListeners: Array<(budget: SolveBudget) => void> = [];
  private _paused = false;
  private _cancelled = false;
  private _cancelReason?: string;
  private _cancelActor?: string;
  private _memory?: MemoryAgentRuntime;
  private _budget?: SolveBudget;
  private _startedAtMs = Date.now();
  private _getCostUsd: () => number = () => 0;

  constructor(
    readonly jobId: string,
    private readonly eventBus: ClapEventBus,
  ) {}

  get signal(): AbortSignal {
    return this.cancelController.signal;
  }

  get paused(): boolean {
    return this._paused;
  }

  get cancelled(): boolean {
    return this._cancelled;
  }

  get cancelReason(): string | undefined {
    return this._cancelReason;
  }

  get memory(): MemoryAgentRuntime | undefined {
    return this._memory;
  }

  get budget(): SolveBudget | undefined {
    return this._budget;
  }

  get startedAtMs(): number {
    return this._startedAtMs;
  }

  getCurrentCostUsd(): number {
    return this._getCostUsd();
  }

  bindRuntime(params: {
    memory?: MemoryAgentRuntime;
    budget: SolveBudget;
    startedAtMs: number;
    getCostUsd: () => number;
  }): void {
    if (params.memory) this._memory = params.memory;
    this._budget = params.budget;
    this._startedAtMs = params.startedAtMs;
    this._getCostUsd = params.getCostUsd;
  }

  onBudgetUpdated(listener: (budget: SolveBudget) => void): () => void {
    this.budgetListeners.push(listener);
    return () => {
      this.budgetListeners = this.budgetListeners.filter((l) => l !== listener);
    };
  }

  registerWorker(binding: LiveWorkerBinding): void {
    this.workers.set(binding.workerId, binding);
  }

  unregisterWorker(workerId: string): void {
    this.workers.delete(workerId);
    this.pendingByWorker.delete(workerId);
  }

  listWorkers(): LiveWorkerBinding[] {
    return [...this.workers.values()];
  }

  getWorker(workerId?: string): LiveWorkerBinding | undefined {
    if (workerId) return this.workers.get(workerId);
    // Default to primary solver or first active worker
    for (const w of this.workers.values()) {
      if (w.role === "solver") return w;
    }
    return this.workers.values().next().value;
  }

  hasPendingAction(workerId: string): boolean {
    const q = this.pendingByWorker.get(workerId);
    return Boolean(q && q.length > 0);
  }

  shiftPendingAction(workerId: string): PendingWorkerControlAction | undefined {
    const q = this.pendingByWorker.get(workerId);
    if (!q || q.length === 0) return undefined;
    return q.shift();
  }

  private enqueueAction(workerId: string, action: PendingWorkerControlAction): void {
    const q = this.pendingByWorker.get(workerId) ?? [];
    q.push(action);
    this.pendingByWorker.set(workerId, q);
    const binding = this.workers.get(workerId);
    if (binding) {
      binding.onInterrupt?.();
      try {
        void binding.session.abort();
      } catch {
        // ignore abort errors if already idle
      }
    }
    // If job was paused, wake loop so action can be processed cleanly (or keep paused after)
    if (this._paused) {
      this.resume("system");
    }
  }

  cancel(reason = "Cancelled by operator", actor = "human"): void {
    if (this._cancelled) return;
    this._cancelled = true;
    this._cancelReason = reason;
    this._cancelActor = actor;
    this._paused = false;
    this.wakePauseWaiters();
    this.cancelController.abort(reason);
    for (const w of this.workers.values()) {
      w.onInterrupt?.();
      try {
        void w.session.abort();
      } catch {
        // ignore
      }
    }
    this.eventBus.emit("job.cancelled", { jobId: this.jobId, reason, actor });
  }

  pause(actor = "human"): boolean {
    if (this._cancelled || this._paused) return false;
    this._paused = true;
    for (const w of this.workers.values()) {
      w.onInterrupt?.();
      try {
        void w.session.abort();
      } catch {
        // ignore
      }
      this.eventBus.emit("worker.paused", { jobId: this.jobId, workerId: w.workerId, actor });
    }
    return true;
  }

  resume(actor = "human"): boolean {
    if (!this._paused) return false;
    this._paused = false;
    this.wakePauseWaiters();
    for (const w of this.workers.values()) {
      this.eventBus.emit("worker.resumed", { jobId: this.jobId, workerId: w.workerId, actor });
    }
    return true;
  }

  async waitIfPaused(): Promise<void> {
    if (!this._paused || this._cancelled) return;
    await new Promise<void>((resolve) => {
      this.pauseWaiters.push(resolve);
    });
  }

  private wakePauseWaiters(): void {
    const waiters = this.pauseWaiters.splice(0, this.pauseWaiters.length);
    for (const w of waiters) w();
  }

  requestSwitchModel(
    workerId: string | undefined,
    selection: ResolvedModelSelection,
    actor = "human",
  ): { workerId: string } {
    const worker = this.getWorker(workerId);
    if (!worker) {
      throw new Error(`No active worker found for job '${this.jobId}'`);
    }
    this.enqueueAction(worker.workerId, { type: "switch_model", selection, actor });
    return { workerId: worker.workerId };
  }

  requestBranchAndRetry(
    workerId: string | undefined,
    targetNodeId: string | undefined,
    guidance: string | undefined,
    actor = "human",
  ): { workerId: string } {
    const worker = this.getWorker(workerId);
    if (!worker) {
      throw new Error(`No active worker found for job '${this.jobId}'`);
    }
    this.enqueueAction(worker.workerId, {
      type: "branch_and_retry",
      targetNodeId,
      guidance,
      actor,
    });
    return { workerId: worker.workerId };
  }

  requestEscalateToRacing(racingWorkers?: number, actor = "human"): { workerId: string } {
    const worker = this.getWorker();
    if (!worker) {
      throw new Error(`No active worker found for job '${this.jobId}'`);
    }
    if (worker.role === "racer") {
      throw new Error(`Job '${this.jobId}' is already running in Racing mode`);
    }
    this.enqueueAction(worker.workerId, {
      type: "escalate_racing",
      racingWorkers,
      actor,
    });
    return { workerId: worker.workerId };
  }

  updateBudget(patch: Partial<SolveBudget>, actor = "human"): SolveBudget {
    if (!this._budget) {
      throw new Error(`Job '${this.jobId}' has not bound a live budget yet`);
    }
    if (patch.maxCostUsd !== undefined && patch.maxCostUsd > 0) {
      this._budget.maxCostUsd = patch.maxCostUsd;
    }
    if (patch.maxDurationSec !== undefined && patch.maxDurationSec > 0) {
      this._budget.maxDurationSec = patch.maxDurationSec;
    }
    if (patch.maxTurnsPerWorker !== undefined && patch.maxTurnsPerWorker > 0) {
      this._budget.maxTurnsPerWorker = Math.floor(patch.maxTurnsPerWorker);
    }
    if (patch.maxSubagentCalls !== undefined && patch.maxSubagentCalls >= 0) {
      this._budget.maxSubagentCalls = Math.floor(patch.maxSubagentCalls);
    }
    if (patch.subagentMaxCostUsd !== undefined && patch.subagentMaxCostUsd > 0) {
      this._budget.subagentMaxCostUsd = patch.subagentMaxCostUsd;
    }
    const snapshot = { ...this._budget };
    for (const listener of this.budgetListeners) {
      listener(snapshot);
    }
    this.eventBus.emit("job.budget_updated", {
      jobId: this.jobId,
      budget: snapshot,
      actor,
    });
    return snapshot;
  }

  /**
   * Immediately steers active streaming workers with a high-priority hint/correction note.
   */
  steerActiveWorkers(text: string): number {
    let steered = 0;
    for (const w of this.workers.values()) {
      try {
        if (w.session.isStreaming) {
          void w.session.steer(text);
          steered += 1;
        }
      } catch {
        // Non-fatal: before_agent_start will still deliver persisted ledger alerts
      }
    }
    return steered;
  }

  getCancelActor(): string | undefined {
    return this._cancelActor;
  }
}

function extractAssistantTextAndTools(message: unknown): { text: string; toolNames: string[] } {
  if (!message || typeof message !== "object") return { text: "", toolNames: [] };
  const content = (message as { content?: unknown }).content;
  if (typeof content === "string") return { text: content, toolNames: [] };
  if (!Array.isArray(content)) return { text: "", toolNames: [] };
  const textParts: string[] = [];
  const toolNames: string[] = [];
  for (const block of content) {
    if (!block || typeof block !== "object") continue;
    const b = block as { type?: string; text?: string; name?: string };
    if (b.type === "text" && typeof b.text === "string" && b.text.trim()) {
      textParts.push(b.text.trim());
    } else if (b.type === "toolCall" && typeof b.name === "string") {
      toolNames.push(b.name);
    }
  }
  return { text: textParts.join("\n"), toolNames };
}

/**
 * Subscribes to a Pi `AgentSession` and emits lightweight live streaming events
 * (`worker.text_delta` throttled + `worker.message` on message end) for the Dashboard.
 */
export function attachSessionStreamEvents(params: {
  session: AgentSession;
  eventBus: ClapEventBus;
  jobId: string;
  workerId: string;
  onStats?: (costUsd: number) => void;
}): () => void {
  const { session, eventBus, jobId, workerId, onStats } = params;
  let pendingDelta = "";
  let flushTimer: NodeJS.Timeout | undefined;

  const flushDelta = () => {
    if (flushTimer) {
      clearTimeout(flushTimer);
      flushTimer = undefined;
    }
    if (!pendingDelta) return;
    const chunk = pendingDelta;
    pendingDelta = "";
    eventBus.emit("worker.text_delta", { jobId, workerId, delta: chunk });
  };

  const unsub = session.subscribe((event) => {
    if (onStats) {
      try {
        const st = session.getSessionStats();
        onStats(st.cost ?? 0);
      } catch {
        // ignore stats read error
      }
    }

    const ev = event as {
      type?: string;
      message?: { role?: string; content?: unknown };
      assistantMessageEvent?: { type?: string; delta?: string };
    };

    if (ev.type === "message_update" && ev.assistantMessageEvent?.type === "text_delta") {
      const delta = ev.assistantMessageEvent.delta ?? "";
      if (delta) {
        pendingDelta += delta;
        if (!flushTimer) {
          flushTimer = setTimeout(flushDelta, 150);
          flushTimer.unref?.();
        }
      }
    } else if (ev.type === "message_end" && ev.message?.role === "assistant") {
      flushDelta();
      const { text, toolNames } = extractAssistantTextAndTools(ev.message);
      if (text || toolNames.length > 0) {
        eventBus.emit("worker.message", {
          jobId,
          workerId,
          role: "assistant",
          text: text.slice(0, 4000),
          toolNames: toolNames.length > 0 ? toolNames : undefined,
        });
      }
    }
  });

  return () => {
    flushDelta();
    unsub();
  };
}
