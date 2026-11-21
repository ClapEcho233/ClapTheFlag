import type {
  GuardrailEventRecord,
  JobStatus,
  MemoryAuditEventRecord,
  MemoryLedgerEntry,
  ReconReport,
} from "./types.js";

export interface ClapEventMap {
  "job.status": { jobId: string; status: JobStatus; detail?: string };
  "job.recon_completed": { jobId: string; report: ReconReport };
  "job.solved": { jobId: string; flag: string; workerId: string; costUsd: number };
  "job.failed": { jobId: string; reason: string; costUsd: number };
  "job.stalled": { jobId: string; workerId: string; reason: string };
  "worker.turn": { jobId: string; workerId: string; turnIndex: number; toolCount: number };
  "worker.tool_call": { jobId: string; workerId: string; toolName: string; summary: string };
  "worker.escalated": {
    jobId: string;
    workerId: string;
    level: 1 | 2 | 3;
    action: "clean_room_rollback" | "model_upgrade" | "escalate_racing";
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
  "eval_run.completed": { evalRunId: string; solved: number; total: number; totalCostUsd: number };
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
