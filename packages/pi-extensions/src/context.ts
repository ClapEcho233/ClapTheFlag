import type {
  ChallengeSpec,
  ClapEventBus,
  InjectionRisk,
  Repositories,
  SolveBudget,
} from "@claptheflag/core";
import type { CveKnowledgeBase } from "@claptheflag/cve-kb";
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

export interface InjectionClassificationResult {
  risk: InjectionRisk;
  rationale: string;
  decoyFlags?: string[];
  costUsd?: number;
}

export type InjectionClassifierFn = (params: {
  rawText: string;
  toolName: string;
  traceId: string;
  staticReasons: string[];
}) => Promise<InjectionClassificationResult>;

export interface SubagentSpawnRequest {
  goal: string;
  context?: string;
  workingSubdir?: string;
  files?: string[];
  modelTier?: "fast" | "standard" | "frontier";
  timeoutSec?: number;
  maxCostUsd: number;
  signal?: AbortSignal;
}

export interface SubagentSpawnResult {
  subWorkerId: string;
  status: "completed" | "failed" | "aborted";
  summary: string;
  artifacts: string[];
  topTraces?: Array<{ traceId: string; toolName: string; chars: number }>;
  costUsd: number;
  turns: number;
  /** True when the sub-agent hit its turn/time/watchdog cap and exited via wrap-up rather than finishing naturally. */
  hitBudgetWrapUp?: boolean;
  terminationReason?: "finished" | "turn_cap" | "time_cap" | "watchdog" | "parent_aborted" | "error";
}

export type SubagentSpawnerFn = (req: SubagentSpawnRequest) => Promise<SubagentSpawnResult>;

export interface SandboxUpgradeOutcome {
  ok: boolean;
  previousProfile: string;
  currentProfile: string;
  message: string;
}

export type SandboxUpgradeFn = (
  targetProfile: "ctf-web" | "ctf-rev-pwn" | "ctf-crypto",
  reason: string,
) => Promise<SandboxUpgradeOutcome>;

export interface TurnEndCallbackInfo {
  turnIndex: number;
  toolCount: number;
  hadError: boolean;
  /** True when this turn made objective tool progress (write/edit/aci/upgrade/new non-error command/new clean flag) */
  hadConcreteProgress: boolean;
  toolSignatures: string[];
  messageEntryId: string;
}

export interface TraceSnapshotMeta {
  traceId: string;
  rawText: string;
  injectionRisk: InjectionRisk;
  injectionReasons: string[];
  escapedCount: number;
  sanitizedInnerText: string;
  maskedError?: boolean;
}

export interface TaintWindowState {
  traceId: string;
  sourceSummary: string;
  risk: InjectionRisk;
  reasons: string[];
  remainingTurns: number;
  safeLeafId?: string;
}

export interface PendingRollbackRequest {
  targetLeafId?: string;
  taintedTraceId: string;
  sourceSummary: string;
  reasons: string[];
  triggerAction: string;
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
  /** Optional hook fired whenever a format-valid non-placeholder flag is rejected by the adapter (WRONG_FLAG) */
  readonly onWrongFlag?: (info: {
    flag: string;
    explanation: string;
    reason: string;
    hasCloseSelfObservedFlag?: boolean;
  }) => void;
  readonly getCurrentCostUsd?: () => number;
  readonly startedAtMs: number;
  /** Optional live target endpoint resolved at runtime (container URL/host/port) for lossless compaction & recovery */
  readonly liveTarget?: { url?: string; host?: string; port?: number };
  /** Optional embedded CVE knowledge base powering `search_cve` tool */
  readonly cveKb?: CveKnowledgeBase;
  /** Optional Stage 2 fast LLM injection classifier invoked only when Stage 1 flags `suspected` */
  readonly classifyInjection?: InjectionClassifierFn;
  /** Optional sub-agent spawner delegate (implemented by orchestrator; disabled when depth >= 1) */
  readonly spawnSubagent?: SubagentSpawnerFn;
  /** Optional controlled sandbox image hot-swap delegate preserving /work artifacts */
  readonly upgradeSandbox?: SandboxUpgradeFn;
  /** Nesting depth: 0 for primary Solver/Racer, 1 for Sub-Agent (enforces maxDepth=1) */
  readonly depth?: number;
  /** Sandbox network mode (used by preflight to fast-fail offline package installs when airgapped/internal) */
  readonly networkMode?: "benchmark_bridge" | "online_ctf" | "airgapped";
  /** Allowed target hostnames/IPs for distinguishing legitimate target access from exfiltration */
  readonly allowedTargetHosts?: string[];
  /** Enable active Session Tree tainted branch rollback termination (enabled in Orchestrator loops) */
  readonly enableTaintedRollback?: boolean;
  /** Optional hook notified on every turn_end (e.g. StallDetector) */
  readonly onTurnEnd?: (info: TurnEndCallbackInfo) => { abortReason?: string; trigger?: string } | void;
  /** Mutable shared coordination state between extensions within one worker */
  readonly shared: {
    turnIndex: number;
    traceByCallId: Map<string, TraceSnapshotMeta>;
    rejectedFlags: Set<string>;
    honeypotFlags: Set<string>;
    /** Clean, non-tainted candidate flags observed in this worker's own tool traces (flag -> traceId) */
    observedCleanFlags: Map<string, string>;
    /** Empirically grounded piecewise candidate flags assembled by this worker (flag -> supporting traceIds) */
    groundedAssembledFlags?: Map<string, string[]>;
    acceptedFlag?: string;
    lastCleanLeafId?: string;
    hadTaintThisTurn: boolean;
    /** When true, context hook strips prior assistant thinking blocks for 1 turn so providers obey thinking=off unlock */
    stripThinkingNextTurn?: boolean;
    /** When true, before_provider_request injects tool_choice="required" for 1 recovery turn on openai-completions */
    forceToolChoiceNextTurn?: boolean;
    /** Sticky fallback flag set if provider rejects tool_choice="required" with HTTP 400 */
    toolChoiceRequiredUnsupported?: boolean;
    /** Transient signal set on turn_end when an injected tool_choice="required" turn failed so runner retries once without it */
    lastTurnFailedToolChoiceRequired?: boolean;
    /** Candidate flags already nudged for zero-cost submit_flag verification (at most once per candidate) */
    nudgedCandidateFlags?: Set<string>;
    /** Count of ungrounded assistant-text/thinking candidate flag nudges delivered to this worker (capped at 2) */
    thinkingFlagNudgesUsed?: number;
    /** Count of empirically grounded piecewise candidate flag nudges delivered to this worker (capped at 4) */
    groundedFlagNudgesUsed?: number;
    /** Turn index when each clean or grounded candidate flag was first observed */
    observedFlagFirstSeenTurn?: Map<string, number>;
    /** Turn index when each candidate flag was last nudged/escalated for verification */
    flagLastNudgedTurn?: Map<string, number>;
    /** Escalation level per candidate flag (0 = initial nudge, 1 = urgent re-nudge #1, 2 = critical re-nudge #2) */
    flagEscalationLevel?: Map<string, number>;
    /** Last cumulative turn index on which submit_flag was called by this worker */
    lastSubmitFlagTurn?: number;
    /** Set when a CRITICAL grounded-flag nudge fires so runner sprints the very next turn in safe `low` thinking */
    criticalFlagSprintNextTurn?: boolean;
    /** Provenance strength metadata per empirically grounded candidate flag */
    groundedCandidateMeta?: Map<string, { traceCount: number; coverageRatio: number }>;
    /** Active assigned Oracle #1 / Micro-Oracle plan text preserved across compaction & 1301 resets */
    activeOraclePlan?: string;
    /** Turn index at which compaction last ran (used for threshold-compaction cooldown hysteresis) */
    lastCompactedTurn?: number;
    taintWindow?: TaintWindowState;
    pendingRollback?: PendingRollbackRequest;
    nextBranchSummary?: string;
    subagentCallsUsed: number;
    semanticLoopBlocks: number;
    turnToolSignatures: string[];
    turnHadError: boolean;
    turnHadConcreteProgress: boolean;
    seenSuccessSignatures: Set<string>;
    stallInterruptReason?: string;
    stallInterruptTrigger?: string;
    /** Non-terminating tool block during sub-agent final text summary wrap-up */
    blockAllToolsForWrapUp?: boolean;
    /** One-shot HTTP protocol axis saturation steer already delivered to this worker */
    httpAxisSaturationSteered?: boolean;
    /** Number of HTTP protocol axis saturation steers delivered (capped at 2) */
    httpAxisSaturationSteerCount?: number;
  };
}

export function createSharedExtensionState(
  initialCleanLeafId?: string,
  sharedRejectedFlags?: Set<string>,
  sharedHoneypotFlags?: Set<string>,
): CtfExtensionContext["shared"] {
  return {
    turnIndex: 0,
    traceByCallId: new Map(),
    rejectedFlags: sharedRejectedFlags ?? new Set(),
    honeypotFlags: sharedHoneypotFlags ?? new Set(),
    observedCleanFlags: new Map(),
    groundedAssembledFlags: new Map(),
    lastCleanLeafId: initialCleanLeafId,
    hadTaintThisTurn: false,
    subagentCallsUsed: 0,
    semanticLoopBlocks: 0,
    turnToolSignatures: [],
    turnHadError: false,
    turnHadConcreteProgress: false,
    seenSuccessSignatures: new Set(),
  };
}
