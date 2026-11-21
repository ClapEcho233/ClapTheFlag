export type ChallengeCategory =
  | "web"
  | "pwn"
  | "rev"
  | "crypto"
  | "misc"
  | "forensics"
  | "unknown";

export type SolveStrategyMode = "progressive" | "racing";

export type SandboxImageProfile =
  | "ctf-base"
  | "ctf-web"
  | "ctf-rev-pwn"
  | "ctf-crypto";

export type EpistemicStatus =
  | "observed"
  | "verified"
  | "inferred"
  | "contested"
  | "superseded";

export type InjectionRisk = "none" | "suspected" | "confirmed";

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

export type WorkerRole =
  | "recon"
  | "solver"
  | "racer"
  | "subagent"
  | "memory_curator";

export type WorkerStatus =
  | "running"
  | "paused"
  | "completed"
  | "aborted"
  | "failed";

export type MemoryScope =
  | "shared_ground_truth"
  | `worker:${string}`
  | `branch:${string}`;

export type MemoryLedgerKind =
  | "environment"
  | "vulnerability"
  | "attempt_failed"
  | "ruled_out"
  | "cve_lead"
  | "artifact"
  | "hint"
  | "candidate_flag";

export type NetworkMode = "benchmark_bridge" | "online_ctf" | "airgapped";

export interface ChallengeTargetSpec {
  kind: "none" | "docker_compose" | "remote_endpoint";
  composeFile?: string;
  startScript?: string;
  stopScript?: string;
  networkName?: string;
  host?: string;
  port?: number;
  url?: string;
}

export interface ChallengeSpec {
  id: string;
  source: ChallengeSource;
  name: string;
  category: ChallengeCategory;
  difficulty?: string;
  description: string;
  flagPattern: string;
  attachmentsDir?: string;
  target?: ChallengeTargetSpec;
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

export interface DetectedComponent {
  product: string;
  version: string;
  sourceFile: string;
}

export interface ReconProbeResult {
  files: Array<{ path: string; sizeBytes: number; fileType: string }>;
  binaries: Array<{
    path: string;
    arch?: string;
    checksec?: string;
    linkedLibs?: string[];
  }>;
  components: DetectedComponent[];
  targetProbe?: {
    reachable: boolean;
    httpStatus?: number;
    headers?: Record<string, string>;
    bodySnippet?: string;
    banner?: string;
  };
  rawSummary: string;
}

export interface ReconReport {
  inferredCategory: ChallengeCategory;
  recommendedImage: SandboxImageProfile;
  summary: string;
  keyObservations: string[];
  detectedComponents: DetectedComponent[];
  probeTraceId?: string;
}

export interface TraceCitation {
  traceId: string;
  exactQuote: string;
}

export interface MemoryLedgerEntry {
  id: string;
  jobId: string;
  scope: MemoryScope;
  epistemicStatus: EpistemicStatus;
  kind: MemoryLedgerKind;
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
  scope: MemoryScope;
  revision: number;
  tokenCount: number;
  maxTokens: number;
  markdown: string;
  referencedLedgerIds: string[];
  updatedAt: string;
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

export type GuardrailCategory =
  | "prompt_injection"
  | "cmd_hallucination"
  | "semantic_loop"
  | "honeypot_flag"
  | "tainted_rollback"
  | "budget_fuse";

export type GuardrailSeverity = "info" | "warn" | "block" | "rollback";

export interface GuardrailEventRecord {
  seq?: number;
  jobId: string;
  workerId: string;
  traceId?: string;
  category: GuardrailCategory;
  severity: GuardrailSeverity;
  summary: string;
  detailJson: string;
  createdAt: string;
}

export type MemoryAuditAction =
  | "promote"
  | "contest"
  | "reject_citation"
  | "supersede"
  | "brief_update"
  | "ask_memory"
  | "propose_note";

export interface MemoryAuditEventRecord {
  seq?: number;
  jobId: string;
  actor: "memory_agent" | "citation_gate" | "human" | "commander" | "recon" | "solver";
  action: MemoryAuditAction;
  targetLedgerId?: string;
  detailJson: string;
  createdAt: string;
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

export interface ChallengeJobRecord {
  id: string;
  evalRunId?: string;
  challengeId: string;
  challenge: ChallengeSpec;
  strategyMode: SolveStrategyMode;
  imageProfile?: SandboxImageProfile;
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
  role: WorkerRole;
  parentWorkerId?: string;
  modelId: string;
  sandboxId?: string;
  piSessionFile: string;
  activeLeafId?: string;
  status: WorkerStatus;
  costUsd: number;
  turns: number;
  createdAt: string;
  updatedAt: string;
}

export interface SessionTreeNodeRecord {
  nodeId: string;
  workerId: string;
  parentNodeId?: string;
  entryType: "message" | "tool_call" | "tool_result" | "compaction" | "branch_mark";
  label?: string;
  summary?: string;
  tokens: number;
  createdAt: string;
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
