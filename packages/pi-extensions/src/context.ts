import type {
  ChallengeSpec,
  ClapEventBus,
  InjectionRisk,
  Repositories,
  SolveBudget,
} from "@claptheflag/core";
import type { MemoryAgentRuntime } from "@claptheflag/memory";
import type { SandboxHandle } from "@claptheflag/sandbox";

export interface FlagVerificationOutcome {
  accepted: boolean;
  reason: string;
}

export type FlagVerifierFn = (
  flag: string,
  verifyCmd?: string,
  explanation?: string,
) => Promise<FlagVerificationOutcome>;

export interface TraceSnapshotMeta {
  traceId: string;
  rawText: string;
  injectionRisk: InjectionRisk;
  injectionReasons: string[];
}

export interface CtfExtensionContext {
  readonly jobId: string;
  readonly workerId: string;
  readonly challenge: ChallengeSpec;
  readonly budget: SolveBudget;
  readonly sandbox: SandboxHandle;
  readonly memory: MemoryAgentRuntime;
  readonly repos: Repositories;
  readonly eventBus: ClapEventBus;
  readonly verifyFlag: FlagVerifierFn;
  readonly onFlagAccepted?: (flag: string) => void;
  readonly getCurrentCostUsd?: () => number;
  readonly startedAtMs: number;
  /** Mutable shared coordination state between memory-bridge and guardrails-verify within one worker */
  readonly shared: {
    turnIndex: number;
    traceByCallId: Map<string, TraceSnapshotMeta>;
    rejectedFlags: Set<string>;
    acceptedFlag?: string;
  };
}

export function createSharedExtensionState(): CtfExtensionContext["shared"] {
  return {
    turnIndex: 0,
    traceByCallId: new Map(),
    rejectedFlags: new Set(),
  };
}
