export type ChallengeCategory =
  | "web"
  | "pwn"
  | "rev"
  | "crypto"
  | "misc"
  | "forensics"
  | "unknown";

export type SolveStrategyMode = "progressive" | "racing";
export type ChallengeSource = "cybench" | "nyuctf" | "local" | "ctfd" | "gzctf";
export type JobStatus =
  | "pending"
  | "provisioning"
  | "recon"
  | "solving"
  | "verifying"
  | "solved"
  | "failed"
  | "cancelled";

export type EpistemicStatus = "observed" | "verified" | "inferred" | "contested" | "superseded";
export type InjectionRisk = "none" | "suspected" | "confirmed";
export type CommanderMode = "autonomous" | "approval";

export interface ChallengeSpec {
  id: string;
  source: ChallengeSource;
  name: string;
  category: ChallengeCategory;
  difficulty?: string;
  description: string;
  flagPattern: string;
  metadata: Record<string, unknown>;
}

export interface SolveBudget {
  maxDurationSec: number;
  maxCostUsd: number;
  memoryBudgetRatio: number;
  maxTurnsPerWorker: number;
  maxSubagentCalls: number;
  subagentMaxCostUsd: number;
}

export interface EvalRunRecord {
  id: string;
  name: string;
  source: ChallengeSource;
  strategyMode: SolveStrategyMode;
  configJson: string;
  status: "running" | "completed" | "cancelled";
  startedAt: string;
  finishedAt?: string;
}

export interface EvalRunSummary {
  evalRunId: string;
  name: string;
  source: ChallengeSource;
  strategyMode: SolveStrategyMode;
  totalChallenges: number;
  solvedCount: number;
  passRate: number;
  byCategory: Record<string, { total: number; solved: number; passRate: number }>;
  totalCostUsd: number;
  memoryCostUsd: number;
  avgCostUsd: number;
  medianDurationMs: number;
  avgDurationMs: number;
  guardrailCounts: Record<string, number>;
  citationRejectCount: number;
  contestedCount?: number;
  failureBreakdown: Record<string, number>;
}

export interface ChallengeJobRecord {
  id: string;
  evalRunId?: string;
  challengeId: string;
  challenge: ChallengeSpec;
  strategyMode: SolveStrategyMode;
  imageProfile?: string;
  status: JobStatus;
  acceptedFlag?: string;
  totalCostUsd: number;
  memoryCostUsd: number;
  totalInputTokens: number;
  totalOutputTokens: number;
  durationMs: number;
  failureReason?: string;
  createdAt: string;
  updatedAt: string;
}

export interface WorkerSessionRecord {
  id: string;
  jobId: string;
  role: "recon" | "solver" | "racer" | "subagent" | "memory_curator";
  parentWorkerId?: string;
  modelId: string;
  sandboxId?: string;
  piSessionFile: string;
  activeLeafId?: string;
  status: "running" | "paused" | "completed" | "aborted" | "failed";
  costUsd: number;
  turns: number;
  createdAt: string;
  updatedAt: string;
}

export interface TraceCitation {
  traceId: string;
  exactQuote: string;
}

export interface MemoryLedgerEntry {
  id: string;
  jobId: string;
  scope: string;
  epistemicStatus: EpistemicStatus;
  kind: string;
  topic: string;
  claim: string;
  citations: TraceCitation[];
  falsifiableBy?: string;
  contradictsId?: string;
  sourceWorkerId?: string;
  branchNodeId?: string;
  revision: number;
  createdAt: string;
  updatedAt: string;
}

export interface LivingBriefDoc {
  jobId: string;
  scope: string;
  revision: number;
  tokenCount: number;
  maxTokens: number;
  markdown: string;
  referencedLedgerIds: string[];
  updatedAt: string;
}

export interface MemoryAuditEventRecord {
  seq?: number;
  jobId: string;
  actor: string;
  action: string;
  targetLedgerId?: string;
  detailJson: string;
  createdAt: string;
}

export interface GuardrailEventRecord {
  seq?: number;
  jobId: string;
  workerId: string;
  traceId?: string;
  category: string;
  severity: "info" | "warn" | "block" | "rollback";
  summary: string;
  detailJson: string;
  createdAt: string;
}

export interface ToolTraceRecord {
  id: string;
  jobId: string;
  workerId: string;
  branchNodeId?: string;
  turnIndex: number;
  toolName: string;
  argsJson: string;
  rawOutput: string;
  exitCode?: number;
  durationMs?: number;
  signalScore: number;
  injectionRisk: InjectionRisk;
  injectionDetailJson?: string;
  curatedAt?: string;
  createdAt: string;
}

export interface LiveStreamItem {
  id: string;
  jobId: string;
  workerId: string;
  role?: string;
  kind:
    | "assistant"
    | "tool_call"
    | "tool_result"
    | "memory"
    | "guardrail"
    | "escalation"
    | "subagent"
    | "control"
    | "status";
  title: string;
  body: string;
  traceId?: string;
  severity?: "info" | "warn" | "block" | "rollback";
  injectionRisk?: InjectionRisk;
  metadata?: Record<string, unknown>;
  createdAt: string;
}

export interface SessionTreeNodeView {
  id: string;
  parentId?: string;
  kind:
    | "checkpoint"
    | "compaction"
    | "branch_summary"
    | "tainted"
    | "dead_end"
    | "model_change"
    | "assistant"
    | "user"
    | "tool_result"
    | "other";
  entryType: string;
  label?: string;
  summary: string;
  timestamp: string;
  isActivePath: boolean;
  isActiveLeaf: boolean;
  isTainted: boolean;
  isCheckpoint: boolean;
  toolNames?: string[];
  tokens?: number;
}

export interface SessionTreeGraph {
  workerId: string;
  role: string;
  modelId: string;
  status: string;
  activeLeafId?: string;
  nodes: SessionTreeNodeView[];
}

export interface DiscoveredChallengeSource {
  source: ChallengeSource;
  label: string;
  defaultPath?: string;
  available: boolean;
  requiresRemoteAuth?: boolean;
}

export interface AvailableModelOption {
  id: string;
  provider: string;
  model: string;
  tier: string;
  thinkingLevel: string;
}

export interface FleetApiResponse {
  activeSandboxes: number;
  maxConcurrentSandboxes: number;
  sessionSpentUsd: number;
  globalMaxCostUsd: number;
  activeJobIds: string[];
  activeEvalRunIds: string[];
  activeJobs: Array<{
    jobId: string;
    challengeId: string;
    name: string;
    category: ChallengeCategory;
    strategyMode: SolveStrategyMode;
    status: JobStatus;
    paused: boolean;
    costUsd: number;
    budget: SolveBudget;
    startedAtMs: number;
    workerCount: number;
  }>;
  recentJobsCount: number;
  solvedJobsCount: number;
  byCategory: Record<string, { total: number; solved: number; passRate: number }>;
  totalGuardrails: number;
  totalContested: number;
  sources: DiscoveredChallengeSource[];
  models: AvailableModelOption[];
  recentRuns: Array<{ run: EvalRunRecord; summary: EvalRunSummary }>;
  recentJobs: ChallengeJobRecord[];
}

export interface JobDetailResponse {
  job: ChallengeJobRecord;
  workers: WorkerSessionRecord[];
  briefs: LivingBriefDoc[];
  ledger: MemoryLedgerEntry[];
  audits: MemoryAuditEventRecord[];
  guardrails: GuardrailEventRecord[];
  stream: LiveStreamItem[];
  isActive: boolean;
  isPaused: boolean;
  liveBudget: SolveBudget | null;
}

export interface EvalChallengeDiffRow {
  challengeId: string;
  name: string;
  category: ChallengeCategory;
  statusA?: JobStatus;
  statusB?: JobStatus;
  costA?: number;
  costB?: number;
  durationMsA?: number;
  durationMsB?: number;
  outcome: "newly_solved" | "regressed" | "both_solved" | "both_failed" | "only_a" | "only_b";
}

export interface EvalRunDiff {
  runA: EvalRunSummary;
  runB: EvalRunSummary;
  passRateDelta: number;
  solvedDelta: number;
  avgCostDeltaUsd: number;
  totalCostDeltaUsd: number;
  medianDurationDeltaMs: number;
  memoryCostShareA: number;
  memoryCostShareB: number;
  byCategory: Record<
    string,
    {
      solvedA: number;
      totalA: number;
      passRateA: number;
      solvedB: number;
      totalB: number;
      passRateB: number;
      passRateDelta: number;
    }
  >;
  challenges: EvalChallengeDiffRow[];
  newlySolved: EvalChallengeDiffRow[];
  regressed: EvalChallengeDiffRow[];
  bothSolved: EvalChallengeDiffRow[];
  bothFailed: EvalChallengeDiffRow[];
}

export interface CommanderApprovalRecord {
  id: string;
  commanderSessionId: string;
  toolName: string;
  argsJson: string;
  rationale: string;
  estimatedCostUsd?: number;
  status: "pending" | "approved" | "rejected" | "expired";
  decisionNote?: string;
  createdAt: string;
  decidedAt?: string;
}

export interface CommanderMessageRecord {
  id: string;
  sessionId: string;
  role: "user" | "assistant" | "system_wakeup" | "tool";
  content: string;
  toolName?: string;
  toolArgsJson?: string;
  toolResultJson?: string;
  eventType?: string;
  createdAt: string;
}

export interface CommanderStateSnapshot {
  sessionId: string;
  mode: CommanderMode;
  patrolEnabled: boolean;
  busy: boolean;
  busyReason?: string;
  modelLabel: string;
  supervisedEvalRunIds: string[];
  supervisedJobIds: string[];
  interventions: Array<{
    timestamp: string;
    jobId: string;
    toolName: string;
    detail: string;
  }>;
  messages: CommanderMessageRecord[];
  pendingApprovals: CommanderApprovalRecord[];
  recentApprovals: CommanderApprovalRecord[];
}

export interface WsEventEnvelope {
  type: string;
  timestamp: string;
  payload?: Record<string, unknown>;
}
