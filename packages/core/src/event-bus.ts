import type {
  ChallengeSource,
  CommanderApprovalRecord,
  CommanderMessageRecord,
  CommanderMode,
  GuardrailEventRecord,
  JobStatus,
  MemoryAuditEventRecord,
  MemoryLedgerEntry,
  ReconReport,
  SolveBudget,
  SolveStrategyMode,
} from "./types.js";

export interface ClapEventMap {
  "job.status": { jobId: string; status: JobStatus; detail?: string };
  "job.recon_completed": { jobId: string; report: ReconReport };
  "job.solved": { jobId: string; flag: string; workerId: string; costUsd: number };
  "job.failed": { jobId: string; reason: string; costUsd: number };
  "job.cancelled": { jobId: string; reason: string; actor: string };
  "job.stalled": { jobId: string; workerId: string; reason: string };
  "job.budget_updated": { jobId: string; budget: SolveBudget; actor: string };
  "worker.turn": { jobId: string; workerId: string; turnIndex: number; toolCount: number };
  "worker.tool_call": { jobId: string; workerId: string; toolName: string; summary: string };
  "worker.message": {
    jobId: string;
    workerId: string;
    role: "assistant" | "user" | "system";
    text: string;
    toolNames?: string[];
  };
  "worker.text_delta": { jobId: string; workerId: string; delta: string };
  "worker.paused": { jobId: string; workerId: string; actor: string };
  "worker.resumed": { jobId: string; workerId: string; actor: string };
  "worker.model_switched": {
    jobId: string;
    workerId: string;
    fromModel: string;
    toModel: string;
    thinkingLevel?: string;
    actor: string;
  };
  "worker.branched": {
    jobId: string;
    workerId: string;
    targetNodeId: string;
    newLeafId?: string;
    reason: string;
    actor: string;
  };
  "worker.escalated": {
    jobId: string;
    workerId: string;
    level: 1 | 2 | 3;
    action: "clean_room_rollback" | "model_upgrade" | "frontier_oracle" | "escalate_racing";
    detail: string;
  };
  "worker.subagent_started": {
    jobId: string;
    parentWorkerId: string;
    subWorkerId: string;
    goal: string;
    modelId: string;
  };
  "worker.subagent_finished": {
    jobId: string;
    parentWorkerId: string;
    subWorkerId: string;
    status: "completed" | "failed" | "aborted";
    costUsd: number;
    turns: number;
  };
  "memory.curated": { jobId: string; curatedTraceCount: number; ledgerRevision: number };
  "memory.contested": { jobId: string; entry: MemoryLedgerEntry };
  "memory.contested_loop": { jobId: string; workerId: string; contestedCount: number };
  "memory.audit": { jobId: string; event: Omit<MemoryAuditEventRecord, "seq"> };
  "guardrail.event": { jobId: string; event: Omit<GuardrailEventRecord, "seq"> };
  "guardrail.tainted_rollback": {
    jobId: string;
    workerId: string;
    fromLeafId?: string;
    toLeafId?: string;
    taintedTraceId?: string;
    reason: string;
  };
  "eval_run.started": {
    evalRunId: string;
    name: string;
    source: ChallengeSource;
    strategyMode: SolveStrategyMode;
    totalChallenges: number;
  };
  "eval_run.completed": { evalRunId: string; solved: number; total: number; totalCostUsd: number };
  "commander.mode_changed": { mode: CommanderMode; patrolEnabled: boolean };
  "commander.message": { message: CommanderMessageRecord };
  "commander.delta": { sessionId: string; delta: string };
  "commander.status": { sessionId: string; busy: boolean; reason?: string };
  "commander.approval_requested": { approval: CommanderApprovalRecord };
  "commander.approval_decided": { approval: CommanderApprovalRecord };
}

export type ClapEventType = keyof ClapEventMap;

export type ClapEventEnvelope<K extends ClapEventType = ClapEventType> = {
  type: K;
  timestamp: string;
  payload: ClapEventMap[K];
};

type Listener<K extends ClapEventType> = (payload: ClapEventMap[K]) => void;
type AnyListener = (envelope: ClapEventEnvelope) => void;

export class ClapEventBus {
  private readonly listeners = new Map<ClapEventType, Set<Listener<any>>>();
  private readonly anyListeners = new Set<AnyListener>();

  on<K extends ClapEventType>(type: K, listener: Listener<K>): () => void {
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(listener);
    return () => {
      set?.delete(listener);
    };
  }

  onAny(listener: AnyListener): () => void {
    this.anyListeners.add(listener);
    return () => {
      this.anyListeners.delete(listener);
    };
  }

  emit<K extends ClapEventType>(type: K, payload: ClapEventMap[K]): void {
    const set = this.listeners.get(type);
    if (set) {
      for (const listener of set) {
        listener(payload);
      }
    }
    if (this.anyListeners.size > 0) {
      const envelope: ClapEventEnvelope<K> = {
        type,
        timestamp: new Date().toISOString(),
        payload,
      };
      for (const listener of this.anyListeners) {
        listener(envelope);
      }
    }
  }
}
