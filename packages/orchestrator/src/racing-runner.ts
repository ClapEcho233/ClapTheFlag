import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createAgentSession,
  DefaultResourceLoader,
  SessionManager,
  SettingsManager,
  type AgentSession,
} from "@earendil-works/pi-coding-agent";
import {
  createId,
  nowIso,
  type AppConfig,
  type ChallengeSpec,
  type ClapEventBus,
  type ReconReport,
  type Repositories,
  type SandboxImageProfile,
  type SolveBudget,
} from "@claptheflag/core";
import type {
  ChallengeSourceAdapter,
  PreparedChallenge,
  RunningTargetHandle,
} from "@claptheflag/adapters";
import type { CveKnowledgeBase } from "@claptheflag/cve-kb";
import { MemoryAgentRuntime } from "@claptheflag/memory";
import {
  createPhase2ExtensionFactories,
  createSandboxTools,
  createSharedExtensionState,
  isSubsumedByStrongerUnrejected,
  normFlagInner,
  type CtfExtensionContext,
  type UnrejectedCandidateInfo,
} from "@claptheflag/pi-extensions";
import {
  SwappableSandboxHandle,
  type SandboxHandle,
  type SandboxProvider,
} from "@claptheflag/sandbox";
import { createFastInjectionClassifier } from "./injection-classifier.js";
import {
  buildDeterministicL0DeadEndSummary,
  buildInspectedArtifactsSummary,
  buildTestedHttpProbeMatrix,
  capOracleThinkingLevel,
  consultAntiConvergenceBrief,
  consultMidRaceMicroOracle,
  distillAbortedThinkingCheckpoint,
  formatOraclePlanForRacer,
  harvestRecentTraces,
  harvestWorkerLatestScripts,
  type AntiConvergenceBrief,
  type DeterministicL0DeadEndSummary,
  type FrontierOracleBrief,
  type FrontierOracleResult,
} from "./frontier-oracle.js";
import { attachSessionStreamEvents, type LiveJobControl } from "./job-control.js";
import type { ModelPool, ResolvedModelSelection, ThinkingLevel } from "./model-factory.js";
import { runPhase0Recon } from "./recon.js";
import {
  attachLlmTurnWatchdog,
  buildCompactionSettingsForModels,
  buildInitialUserPrompt,
  buildWatchdogRecoveryPrompt,
  computeWatchdogTurnLimits,
  createSandboxUpgrader,
  extractAllowedTargetHosts,
  formatThinkingSalvageBlock,
  isContentFilterProviderError,
  isDistinctModelTier,
  isTransientProviderError,
  isTruncatedToolArgsError,
  performTaintedBranchRollback,
  raceWithHardAbort,
  recoverFromContentFilterReset,
  resolveSafeLowThinking,
  sliceCleanThinkingTail,
  sleepWithAbort,
  SOLVER_SYSTEM_PROMPT,
  type PriorGroundedFlagCandidate,
  type SolveChallengeOptions,
  type SolveChallengeResult,
} from "./solver-common.js";
import { createSubagentSpawner } from "./subagent-runner.js";

export interface PendingFrontierOracleHandle {
  promise: Promise<FrontierOracleResult>;
  abort: () => void;
  /** Gate Turn-0 of ALL racers (after container/session pre-boot) on Oracle #1 — used on low-code L0 watchdog spirals. */
  waitForBeforeTurn0: boolean;
  /** Gate Turn-0 of clean-room racers (`racerIdx > 0`, after container/session pre-boot) on Oracle #1 (default: true). */
  waitCleanRacersForOracle?: boolean;
}

export interface EscalatedRaceOptions {
  jobId: string;
  control?: LiveJobControl;
  prepared: PreparedChallenge;
  targetHandle?: RunningTargetHandle;
  reconReport: ReconReport;
  imageProfile: SandboxImageProfile;
  networkMode: "benchmark_bridge" | "online_ctf" | "airgapped";
  adapter: ChallengeSourceAdapter;
  sandboxProvider: SandboxProvider;
  modelPool: ModelPool;
  repos: Repositories;
  eventBus: ClapEventBus;
  appConfig: AppConfig;
  memory: MemoryAgentRuntime;
  cveKb?: CveKnowledgeBase;
  budget: SolveBudget;
  startedAtMs: number;
  sessionDir: string;
  racingWorkers?: number;
  /** "hybrid_frontier": interactive Frontier Racer #1 (warm) + clean-room Flash Racer #2; "flash_swarm": Kx Flash; "heterogeneous": mix frontier pool */
  racerMode?: "hybrid_frontier" | "flash_swarm" | "heterogeneous";
  /** Allow `flash_swarm` to dynamically promote warm Racer #1 in-place to interactive Frontier (`low`) when spiraling/stalled (gated by ModelPool lease). */
  enableAdaptiveFrontierPromotion?: boolean;
  /** Optional 1-shot restrained Flagship Oracle consultation brief with orthogonal blueprints */
  oracleBrief?: FrontierOracleBrief;
  /** Compact original challenge source snippets cached from Oracle #1 for 0ms Mid-Race Micro-Oracle reuse */
  oracleSourceSnippets?: string;
  /** Optional in-flight async Oracle #1 handle pipelined across the L0 -> Racing handoff (Option B2) */
  pendingOracle?: PendingFrontierOracleHandle;
  /** Worker ID to attribute the deferred `level: 2, action: "frontier_oracle"` escalation event to */
  oracleWorkerId?: string;
  /** Actual stall reason reported by L0 when escalating to Racing */
  l0StallReason?: string;
  /** Number of tool turns completed by L0 before escalating (0 = pure-CoT Turn-0 spiral) */
  l0ToolTurns?: number;
  /** Whether L0 escalated due to a single-turn watchdog abort */
  l0EscalatedFromWatchdog?: boolean;
  /** Salvaged thinking notes from L0's interrupted turn when L0 made 0 tool calls */
  l0SalvagedTail?: string;
  /** Distilled <=160-word Anti-Amnesia checkpoint from L0's interrupted non-looping reasoning */
  l0AbortedCheckpoint?: string;
  /** Unsubmitted empirically grounded/clean candidate flags carried over from L0 */
  priorUnsubmittedCandidates?: PriorGroundedFlagCandidate[];
  /** Optional warm L0 container transferred directly to Racer #1 (0s boot, preserves /work, /tmp, Ghidra cache) */
  reuseSandboxForFirstRacer?: SwappableSandboxHandle;
  /** Shared rejected flag set across L0 and all racers so peers never resubmit already-rejected flags */
  sharedRejectedFlags?: Set<string>;
  /** Shared honeypot flag set across L0 and all racers so cross-worker provenance never nudges a known honeypot */
  sharedHoneypotFlags?: Set<string>;
  priorWorkTar?: Buffer;
  /** Clean-room-safe `/tmp/pwn_env` archive packed separately so Clean Racer #2 never uploads L0's `/work` scripts */
  priorPwnEnvTar?: Buffer;
  /** Clean-room-safe Ghidra project/results cache packed from L0 (`/tmp/ghidra_cache`) */
  priorGhidraCacheTar?: Buffer;
  priorCostUsd?: number;
  priorInputTokens?: number;
  priorOutputTokens?: number;
  /** Live callback reporting total racer spend delta so MemoryAgent proportional budget stays accurate */
  onRacerCostUpdate?: (totalRacerCostUsd: number) => void;
}

export interface RaceExecutionOutcome {
  solved: boolean;
  flag?: string;
  winningWorkerId?: string;
  racerCostUsd: number;
  racerInputTokens: number;
  racerOutputTokens: number;
  failureReason?: string;
}

function capInteractiveFrontierThinking(
  sel: ResolvedModelSelection,
  stdSel?: ResolvedModelSelection,
): ThinkingLevel {
  // When frontier shares the same model as standard at a higher thinking tier (e.g. DeepSeek-Flash high -> xhigh),
  // preserve the configured tier instead of collapsing it back down to `low`.
  if (stdSel && sel.label === stdSel.label && sel.thinkingLevel !== stdSel.thinkingLevel) {
    return sel.thinkingLevel === "off" ? resolveSafeLowThinking(sel) : sel.thinkingLevel;
  }
  // Empirically probed on BigModel glm-5.3: "low" finishes cleanly (~15-28s) whereas "medium" frequently
  // exceeds 45s+ per turn, and "off" omits `reasoning_effort` (upgrading Z.AI models to unbounded "max").
  if (sel.thinkingLevel === "off") return resolveSafeLowThinking(sel);
  if (sel.thinkingLevel === "medium" || sel.thinkingLevel === "high" || sel.thinkingLevel === "xhigh") {
    return "low";
  }
  return sel.thinkingLevel;
}

function selectHybridFrontierModels(
  modelPool: ModelPool,
  desiredCount: number,
): ResolvedModelSelection[] {
  const frontier = modelPool.getFrontierPool();
  const std = modelPool.getTier("standard");
  const chosen: ResolvedModelSelection[] = [];
  const stdLevel =
    std.thinkingLevel === "high" || std.thinkingLevel === "xhigh"
      ? std.thinkingLevel
      : resolveSafeLowThinking(std);

  // Racer #1: Interactive Frontier inheriting L0's warm container & verified traces!
  if (frontier[0]) {
    chosen.push({
      model: frontier[0].model,
      thinkingLevel: capInteractiveFrontierThinking(frontier[0], std),
      label: frontier[0].label,
    });
  }

  // Racer #2: Clean-room orthogonal standard worker exploring an independent vector!
  if (chosen.length < desiredCount) {
    chosen.push({
      model: std.model,
      thinkingLevel: stdLevel,
      label: std.label,
    });
  }

  // Racer #3+: additional unique Frontier models (if configured) or standard
  for (let i = 1; i < frontier.length && chosen.length < desiredCount; i++) {
    const f = frontier[i]!;
    chosen.push({
      model: f.model,
      thinkingLevel: capInteractiveFrontierThinking(f, std),
      label: f.label,
    });
  }
  while (chosen.length < desiredCount) {
    chosen.push({
      model: std.model,
      thinkingLevel: stdLevel,
      label: std.label,
    });
  }
  return chosen;
}

function selectFlashSwarmModels(
  modelPool: ModelPool,
  desiredCount: number,
): ResolvedModelSelection[] {
  const std = modelPool.getTier("standard");
  // Honor explicit strong-thinking standard tiers (`high`/`xhigh`, e.g. 201 tok/s DeepSeek-Flash) so workers
  // keep full reasoning fidelity and avoid low-thinking hallucinations; keep legacy `low`/`medium` at safe low.
  const targetLevel: ThinkingLevel =
    std.thinkingLevel === "high" || std.thinkingLevel === "xhigh"
      ? std.thinkingLevel
      : resolveSafeLowThinking(std);
  const chosen: ResolvedModelSelection[] = [];
  for (let i = 0; i < desiredCount; i++) {
    chosen.push({
      model: std.model,
      thinkingLevel: targetLevel,
      label: std.label,
    });
  }
  return chosen;
}

function selectHeterogeneousModels(
  modelPool: ModelPool,
  desiredCount: number,
): ResolvedModelSelection[] {
  const frontier = modelPool.getFrontierPool();
  const chosen: ResolvedModelSelection[] = [];
  const seenLabels = new Set<string>();

  for (const m of frontier) {
    if (chosen.length >= desiredCount) break;
    if (!seenLabels.has(m.label)) {
      seenLabels.add(m.label);
      chosen.push(m);
    }
  }

  if (chosen.length < desiredCount) {
    const std = modelPool.getTier("standard");
    if (!seenLabels.has(std.label)) {
      chosen.push(std);
      seenLabels.add(std.label);
    }
  }

  // If user only configured 1 unique model, still honor desiredCount with distinct worker instances
  while (chosen.length < desiredCount && frontier.length > 0) {
    chosen.push(frontier[chosen.length % frontier.length]!);
  }

  return chosen;
}

/**
 * Multi-model heterogeneous Racing strategy (DESIGN.md §6.4):
 * - Dedicated container per Racing worker (prevents script collisions)
 * - Shared MemoryAgentRuntime with strict anti-contagion isolation:
 *   private `worker:<id>` hypotheses never leak; only citation-verified `shared_ground_truth` broadcasts across peers
 * - First-to-verify-wins stop-loss: immediately aborts all peer racers and reclaims containers
 */
export class RacingSolverRunner {
  async runRace(opts: EscalatedRaceOptions): Promise<RaceExecutionOutcome> {
    const {
      jobId,
      prepared,
      targetHandle,
      reconReport,
      imageProfile,
      networkMode,
      adapter,
      sandboxProvider,
      modelPool,
      repos,
      eventBus,
      appConfig,
      memory,
      cveKb,
      budget,
      startedAtMs,
      sessionDir,
    } = opts;

    const spec: ChallengeSpec = prepared.spec;
    const requestedK = opts.racingWorkers ?? appConfig.models.defaults.racingWorkers ?? 2;
    const workerCount = Math.max(2, Math.min(requestedK, appConfig.maxConcurrentSandboxes));
    const racerMode = opts.racerMode ?? "heterogeneous";
    const models =
      racerMode === "hybrid_frontier"
        ? selectHybridFrontierModels(modelPool, workerCount)
        : racerMode === "flash_swarm"
          ? selectFlashSwarmModels(modelPool, workerCount)
          : selectHeterogeneousModels(modelPool, workerCount);
    let hasInteractiveFrontierRacer =
      racerMode === "hybrid_frontier" || racerMode === "heterogeneous";
    const allowedHosts = extractAllowedTargetHosts(spec, targetHandle);
    const classifyInjection = createFastInjectionClassifier({ jobId, repos, modelPool });

    const control = opts.control;
    const raceAbort = new AbortController();
    let acceptedFlag: string | undefined;
    let winningWorkerId: string | undefined;
    let timedOut = false;

    const onExternalCancel = () => raceAbort.abort("cancelled");
    if (control?.cancelled) {
      raceAbort.abort("cancelled");
    } else {
      control?.signal.addEventListener("abort", onExternalCancel, { once: true });
    }
    const onRaceAbortForOracle = () => opts.pendingOracle?.abort();
    if (opts.pendingOracle) {
      if (raceAbort.signal.aborted) {
        opts.pendingOracle.abort();
      } else {
        raceAbort.signal.addEventListener("abort", onRaceAbortForOracle, { once: true });
      }
    }

    const sharedRejectedFlags = opts.sharedRejectedFlags ?? new Set<string>();
    const sharedHoneypotFlags = opts.sharedHoneypotFlags ?? new Set<string>();
    const workerCosts = new Map<string, number>();
    const workerInTokens = new Map<string, number>();
    const workerOutTokens = new Map<string, number>();
    const activeRacerSessions = new Map<string, AgentSession>();
    const activeRacerIndex = new Map<string, number>();
    const activeRacerIsFrontier = new Map<string, boolean>();
    const activeRacerWatchdogs = new Map<
      string,
      {
        didFire: () => boolean;
        getCurrentTurnStats: () => {
          active: boolean;
          elapsedMs: number;
          thinkingChars: number;
          hasToolCall: boolean;
          thinkingEnded: boolean;
          inFlightToolCalls: number;
          inToolPhase: boolean;
          toolExecCount: number;
          isCompacting: boolean;
          isRetrying: boolean;
          promptSawToolExec: boolean;
        };
      }
    >();
    const activeRacerSharedStates = new Map<string, ReturnType<typeof createSharedExtensionState>>();
    const activeRacerWatchdogCaps = new Map<string, { baseChars: number; recoveryChars: number }>();
    const racerWatchdogStreaks = new Map<string, number>();
    const racerWatchdogTotalAborts = new Map<string, number>();
    const racerInPromptCall = new Map<string, boolean>();
    const racerInWatchdogPrompt = new Map<string, boolean>();
    const oracle1DeliveredWorkers = new Set<string>();
    const pendingIdleOraclePrompt = new Map<string, string>();
    const microOracleFollowThrough = new Map<
      string,
      { deliveredTurn: number; priorTraceIds: Set<string>; novelTargets: string[]; reminded: boolean }
    >();
    const GENERIC_FOLLOWTHROUGH_TOKENS = new Set([
      "submit_flag",
      "bash",
      "read",
      "write",
      "edit",
      "http_probe",
      "gdb_probe",
      "ghidra_decompile",
      "browser_eval",
      "ask_memory",
      "read_trace",
      "propose_note",
      "search_cve",
      "spawn_subagent",
      "upgrade_sandbox",
      "tty_open",
      "tty_send",
      "tty_read",
      "tty_close",
      "diff_from_first",
      "wire_mode",
      "keep_alive",
      "raw_path",
      "raw_http",
      "overview",
      "decompile",
      "disasm",
      "xrefs",
      "true",
      "false",
      "none",
      "null",
      "http/1.0",
      "http/1.1",
      "http/2",
      "http/0.9",
      "get",
      "post",
      "put",
      "head",
      "options",
      "delete",
      "patch",
      "content-length",
      "transfer-encoding",
      "host",
      "cookie",
      "user-agent",
      "authorization",
      "x-forwarded-for",
      "application/json",
      "text/html",
      "text/plain",
      "utf-8",
      "ascii",
      "chunked",
      "close",
      "keep-alive",
    ]);
    const PRESCRIPTIVE_ORACLE_LINE_RE =
      /\b(?:immediate|fix|check|run|probe|decompile|test|inspect|verify|trace|read|decode|dump|execute|call|try|parse|use|break|attach|patch|submit|pivot|switch|send|compare|extract)\b/i;
    const PROHIBITION_ORACLE_LINE_RE =
      /\b(?:stop|exhausted|already\s+(?:tried|checked|parsed|extracted|read|tested|ran|verified)|do not|don't|never|avoid|re-ran|re-pars|re-extract|dead-end|discard|ruled out|saturated|rabbit hole|redundant)\b/i;
    const extractNovelMicroOracleTargets = (
      correction: string,
      racerId: string,
      excludeSourceContext = false,
    ): string[] => {
      const priorArgs = repos.toolTraces
        .listRecentByJob(jobId, 20, racerId)
        .slice(-10)
        .map((t) => (t.argsJson ?? "").toLowerCase())
        .join("\n");
      const sourceCtxLow = excludeSourceContext
        ? `${resolvedOracleSourceSnippets ?? ""}\n${reconReport.summary}`.toLowerCase()
        : "";
      const out: string[] = [];
      const seen = new Set<string>();
      for (const rawLine of correction.split(/\n+/)) {
        const line = rawLine.trim();
        if (!line) continue;
        // Split multi-sentence and contrast clauses so "STOP re-parsing `foo` — immediately inspect `bar`" keeps `bar`!
        for (const clause of line.split(/(?<=[.!;])\s+|\s+[—–-]\s+|\s*,\s*(?:and\s+)?(?=instead\b|now\b|immediately\b)/i)) {
          if (PROHIBITION_ORACLE_LINE_RE.test(clause)) continue;
          if (!PRESCRIPTIVE_ORACLE_LINE_RE.test(clause)) continue;
          for (const m of clause.matchAll(/`([^`\n]{3,60})`/g)) {
            const raw = m[1]!.trim();
            const low = raw.toLowerCase();
            if (!raw || seen.has(low)) continue;
            if (/\s|[()]/.test(raw)) continue;
            if (GENERIC_FOLLOWTHROUGH_TOKENS.has(low)) continue;
            if (/^#?tc_[a-z0-9_]+$/i.test(raw)) continue;
            if (/^\[hypothesis/i.test(raw) || /^timeout=/i.test(raw) || /^\d+$/.test(raw)) continue;
            // Reject JS/PCRE regex literals (`/flag\{[^}\s]+\}/`, NOT normal multi-segment paths like `/api/admin`!),
            // inline assignment/register expressions (`buf=rbp-0x3`), and raw hex byte blobs (`31c031...`).
            const mRegexLit = /^\/(.+)\/([gimsuvy]*)$/.exec(raw);
            if ((mRegexLit && /[\\^$*+?()[\]{}|]/.test(mRegexLit[1]!)) || /\\[{}\[\]sSdDwW]/.test(raw)) continue;
            if (/[=<>+]/.test(raw) || /^(?:0x)?[0-9a-f]{12,}$/i.test(raw)) continue;
            // Must look like a concrete file/path/symbol/command/flag/endpoint target
            if (!/[/.:_@-]|[A-Z0-9]{3,}/.test(raw)) continue;
            if (priorArgs && priorArgs.includes(low)) continue;
            if (sourceCtxLow && sourceCtxLow.includes(low)) continue;
            seen.add(low);
            out.push(raw);
            if (out.length >= 4) return out;
          }
        }
      }
      return out;
    };
    const getActiveUnrejectedPriorCandidates = (): PriorGroundedFlagCandidate[] =>
      (opts.priorUnsubmittedCandidates ?? []).filter(
        (c) => !sharedRejectedFlags.has(c.flag) && !sharedHoneypotFlags.has(c.flag),
      );
    const collectAllUnrejectedGroundedAcrossSwarm = (): PriorGroundedFlagCandidate[] => {
      const byFlag = new Map<string, PriorGroundedFlagCandidate & { directClean: boolean }>();
      const addCand = (cand: PriorGroundedFlagCandidate & { directClean: boolean }) => {
        if (sharedRejectedFlags.has(cand.flag) || sharedHoneypotFlags.has(cand.flag)) return;
        const prev = byFlag.get(cand.flag);
        if (!prev) {
          byFlag.set(cand.flag, { ...cand, traceIds: [...new Set(cand.traceIds)] });
          return;
        }
        const mergedDirectClean = prev.directClean || cand.directClean;
        byFlag.set(cand.flag, {
          flag: cand.flag,
          source: mergedDirectClean ? "clean_trace" : prev.source,
          traceIds: [...new Set([...prev.traceIds, ...cand.traceIds])],
          firstSeenTurn: Math.min(prev.firstSeenTurn, cand.firstSeenTurn),
          ignoredTurns: Math.max(prev.ignoredTurns, cand.ignoredTurns),
          coverageRatio: Math.max(prev.coverageRatio, cand.coverageRatio),
          directClean: mergedDirectClean,
        });
      };
      for (const p of getActiveUnrejectedPriorCandidates()) {
        const maxRacerTurn = [...racerTurnCounts.values()].reduce((m, v) => Math.max(m, v), 0);
        addCand({
          ...p,
          ignoredTurns: p.ignoredTurns + maxRacerTurn,
          directClean: p.source === "clean_trace",
        });
      }
      for (const st of activeRacerSharedStates.values()) {
        for (const [flag, traceId] of st.observedCleanFlags.entries()) {
          const firstSeen = st.observedFlagFirstSeenTurn?.get(flag) ?? st.turnIndex;
          addCand({
            flag,
            source: "clean_trace",
            traceIds: [traceId],
            firstSeenTurn: firstSeen,
            ignoredTurns: Math.max(0, st.turnIndex - firstSeen),
            coverageRatio: 1,
            directClean: true,
          });
        }
        if (st.groundedAssembledFlags) {
          for (const [flag, traceIds] of st.groundedAssembledFlags.entries()) {
            const firstSeen = st.observedFlagFirstSeenTurn?.get(flag) ?? st.turnIndex;
            const meta = st.groundedCandidateMeta?.get(flag);
            addCand({
              flag,
              source: "grounded_assembly",
              traceIds: [...traceIds],
              firstSeenTurn: firstSeen,
              ignoredTurns: Math.max(0, st.turnIndex - firstSeen),
              coverageRatio: meta?.coverageRatio ?? 0.95,
              directClean: false,
            });
          }
        }
      }
      const all = [...byFlag.values()];
      const pool: UnrejectedCandidateInfo[] = all.map((c) => ({
        flag: c.flag,
        coverageRatio: c.coverageRatio,
        directClean: c.directClean,
      }));
      const filtered = all.filter(
        (c) => !isSubsumedByStrongerUnrejected(c.flag, c.coverageRatio, pool, c.directClean),
      );
      const rankCmp = (
        a: PriorGroundedFlagCandidate & { directClean: boolean },
        b: PriorGroundedFlagCandidate & { directClean: boolean },
      ) => {
        const tc = b.traceIds.length - a.traceIds.length;
        if (tc !== 0) return tc;
        const il = normFlagInner(b.flag).length - normFlagInner(a.flag).length;
        if (il !== 0) return il;
        return b.coverageRatio - a.coverageRatio;
      };
      // Cap single-trace `directClean` candidates to <=2 per traceId so a single probe batch cannot
      // flood all slots and evict longer multi-stage `grounded_assembly` flags!
      const perTraceCleanCount = new Map<string, number>();
      const cleanCands: Array<PriorGroundedFlagCandidate & { directClean: boolean }> = [];
      for (const c of filtered.filter((x) => x.directClean).sort(rankCmp)) {
        const primaryTid = c.traceIds[0] ?? "";
        if (c.traceIds.length <= 1 && primaryTid) {
          const seen = perTraceCleanCount.get(primaryTid) ?? 0;
          if (seen >= 2) continue;
          perTraceCleanCount.set(primaryTid, seen + 1);
        }
        cleanCands.push(c);
      }
      const groundedCands = filtered.filter((x) => !x.directClean).sort(rankCmp);
      // Always reserve up to 2 slots for the strongest `grounded_assembly` candidates alongside `directClean`!
      const reservedGrounded = groundedCands.slice(0, 2);
      const maxCleanSlots = Math.max(4, 6 - reservedGrounded.length);
      const pickedClean = cleanCands.slice(0, maxCleanSlots);
      const pickedSet = new Set([...pickedClean, ...reservedGrounded].map((x) => x.flag));
      const remainder = [...cleanCands, ...groundedCands]
        .filter((x) => !pickedSet.has(x.flag))
        .slice(0, Math.max(0, 6 - pickedClean.length - reservedGrounded.length));
      return [...pickedClean, ...reservedGrounded, ...remainder]
        .slice(0, 6)
        .map(({ directClean: _dc, ...rest }) => rest);
    };
    const preemptedForOracleWorkers = new Set<string>();
    const preemptPulseTimers = new Map<string, NodeJS.Timeout>();
    const deferredPreemptWatchers = new Map<string, NodeJS.Timeout>();
    const inFlightOracleSteers = new Map<string, Promise<void>>();
    const parkedAwaitingOracleWorkers = new Set<string>();
    let pendingWrongFlagTrigger:
      | {
          reason: string;
          opts: {
            focusWorkerId?: string;
            wrongFlagExplanation?: string;
            skipFlush?: boolean;
            isWrongFlag?: boolean;
          };
        }
      | undefined;
    let raceExited = false;
    let resolvedOracleBrief: FrontierOracleBrief | undefined = opts.oracleBrief;
    let resolvedOracleSourceSnippets: string | undefined = opts.oracleSourceSnippets;
    let oracle1InFlight = Boolean(opts.pendingOracle && !opts.oracleBrief);
    let oracle1CostUsd = 0;
    let oracle1InTokens = 0;
    let oracle1OutTokens = 0;
    let midRaceOracleCostUsd = 0;
    let midRaceOracleInTokens = 0;
    let midRaceOracleOutTokens = 0;
    let midRaceOracleSucceeded = false;
    let midRaceOracleDeliveries = 0;
    let wrongFlagOracleSucceeded = false;
    let midRaceOracleInFlight = false;
    let midRaceOracleAttempts = 0;
    let midRaceOraclePromise: Promise<void> = Promise.resolve();
    const SHARED_NEG_MEASUREMENT_RE =
      /\b(?:0\s+(?:hits|matches|results|bytes|non-ascii|embedded|hidden|trailing)|no\s+(?:hits|matches|non-ascii|trailing|embedded|hidden|stego|secret|flag|payload|extra)|negative\s+measurement|ruled\s+out|exhausted|empty\s+(?:output|result|match))\b/i;
    const isPositiveSharedFact = (e: { kind?: string; claim?: string }): boolean =>
      e.kind !== "attempt_failed" &&
      e.kind !== "ruled_out" &&
      e.kind !== "hint" &&
      !SHARED_NEG_MEASUREMENT_RE.test(e.claim ?? "");
    const countPositiveSharedFacts = (): number =>
      repos.memory
        .listLedgerByJob(jobId, {
          scopes: ["shared_ground_truth"],
          statuses: ["observed", "verified"],
        })
        .filter((e) => isPositiveSharedFact(e)).length;
    let lastSharedFactCount = countPositiveSharedFacts();
    let lastSharedFactGrowthAtMs = Date.now();
    let lastSubmitFlagAtMs = 0;
    let totalRacerTurnsAtLastGrowth = 0;
    let antiConvergenceCostUsd = 0;
    let antiConvergenceInTokens = 0;
    let antiConvergenceOutTokens = 0;
    let antiConvergenceInFlight = false;
    const antiConvDeliveredWorkers = new Set<string>();
    let resolvedAntiConvergenceBrief: AntiConvergenceBrief | undefined;
    let resolvedDeterministicDeadEnd: DeterministicL0DeadEndSummary | undefined;
    const racerErrorStreaks = new Map<string, number>();
    const racerTurnCounts = new Map<string, number>();
    const racerTurnsAtMicroOracle = new Map<string, number>();
    let midRaceOracleAtMs = 0;
    let semanticLoopsAtMicroOracle = 0;
    let swarmSemanticLoopBlocks = 0;
    let swarmWatchdogAborts = 0;
    let reusedSandboxClaimed = false;
    let frontierPromotedInRace = false;
    let pendingFrontierPromotion: { reason: string; targetWorkerId?: string } | undefined;
    let racer0WorkerId: string | undefined;
    let racer0Alive = true;
    const raceStartedAtMs = Date.now();
    let oracle1ResolvedAtMs = opts.oracleBrief ? raceStartedAtMs : 0;
    const raceStartTraceCount = repos.toolTraces.countByJob(jobId);
    const minMicroOracleRemainingSec = Math.min(60, budget.maxDurationSec * 0.22);
    const frontierCandidate = modelPool.getFrontierPool()[0];
    const stdTierSel = modelPool.getTier("standard");
    const hasToollessOracleAdvantage = Boolean(
      frontierCandidate &&
        (frontierCandidate.label !== stdTierSel.label ||
          capOracleThinkingLevel(frontierCandidate, stdTierSel) !== stdTierSel.thinkingLevel),
    );
    const adaptiveFrontierEnabled = Boolean(
      opts.enableAdaptiveFrontierPromotion &&
        racerMode === "flash_swarm" &&
        frontierCandidate &&
        isDistinctModelTier(frontierCandidate, stdTierSel),
    );
    let oracleUsedFallback = Boolean(
      racerMode === "flash_swarm" &&
        frontierCandidate &&
        hasToollessOracleAdvantage &&
        !oracle1InFlight &&
        (!resolvedOracleBrief ||
          resolvedOracleBrief.rawFallback ||
          resolvedOracleBrief.modelLabel !== frontierCandidate.label),
    );
    const maxFrontierRacerDeltaUsd = Math.min(0.25, Math.max(0.08, budget.maxCostUsd * 0.3));

    const totalRacerAndMicroOracleCost = () => {
      let sum = oracle1CostUsd + antiConvergenceCostUsd + midRaceOracleCostUsd;
      for (const c of workerCosts.values()) sum += c;
      return sum;
    };
    const totalCurrentCost = () =>
      (opts.priorCostUsd ?? 0) + totalRacerAndMicroOracleCost() + memory.getCostUsd();
    control?.bindRuntime({ memory, budget, startedAtMs, getCostUsd: totalCurrentCost });

    const appendPendingIdleOracle = (racerId: string, text: string) => {
      const existing = pendingIdleOraclePrompt.get(racerId);
      pendingIdleOraclePrompt.set(racerId, existing ? `${existing}\n\n${text}` : text);
    };

    const isOracleSteerText = (s: string): boolean =>
      s.startsWith("[ASYNC ORACLE #1 BLUEPRINT ARRIVED]") ||
      s.startsWith("[EARLY L0 SNAPSHOT") ||
      s.startsWith("[ANTI-CONVERGENCE ") ||
      s.startsWith("[URGENT SUBMIT DIRECTIVE") ||
      s.startsWith("[MICRO-ORACLE FOLLOW-THROUGH]") ||
      s.includes("[MID-RACE ORACLE CORRECTION") ||
      s.includes("[MID-RACE ORACLE DIAGNOSTIC");

    const clearPreemptPulseTimer = (racerId: string) => {
      const pt = preemptPulseTimers.get(racerId);
      if (pt) {
        clearInterval(pt);
        preemptPulseTimers.delete(racerId);
      }
    };

    const clearDeferredPreemptWatcher = (racerId: string) => {
      const wt = deferredPreemptWatchers.get(racerId);
      if (wt) {
        clearInterval(wt);
        deferredPreemptWatchers.delete(racerId);
      }
    };

    const shouldPreemptFlashTurnNow = (
      racerId: string,
      stats:
        | {
            active: boolean;
            elapsedMs: number;
            thinkingChars: number;
            hasToolCall: boolean;
            thinkingEnded: boolean;
            inFlightToolCalls: number;
            inToolPhase: boolean;
            toolExecCount: number;
            isCompacting: boolean;
            isRetrying: boolean;
            promptSawToolExec: boolean;
          }
        | undefined,
    ): boolean => {
      const remSecForPreempt = budget.maxDurationSec - (Date.now() - startedAtMs) / 1000;
      const minPreemptRemSec = Math.min(22, budget.maxDurationSec * 0.12);
      if (remSecForPreempt < minPreemptRemSec) {
        return false;
      }
      const isFrontier = activeRacerIsFrontier.get(racerId) ?? false;
      if (
        isFrontier ||
        !stats ||
        stats.hasToolCall ||
        stats.thinkingEnded ||
        stats.inFlightToolCalls > 0 ||
        stats.inToolPhase ||
        stats.isCompacting ||
        stats.isRetrying
      ) {
        return false;
      }
      // 1) Any pre-slot queued Flash turn (`!stats.active`, 0 tokens spent yet) -> abort & re-prompt with Oracle
      if (!stats.active) {
        return true;
      }
      const wdStreak = racerWatchdogStreaks.get(racerId) ?? 0;
      const inWatchdogPrompt = racerInWatchdogPrompt.get(racerId) === true;
      const caps = activeRacerWatchdogCaps.get(racerId);
      const isStrongRacerCap = Boolean(caps && caps.baseChars >= 20_000);
      const postWdPreemptChars = caps ? Math.max(2_500, Math.round(caps.recoveryChars * 0.4)) : 2_500;
      const isTurn0Racer = (racerTurnCounts.get(racerId) ?? 0) === 0;
      const isHealthyTurn0Strong = isTurn0Racer && isStrongRacerCap && wdStreak === 0 && !inWatchdogPrompt;
      const regularPreemptChars = caps
        ? isHealthyTurn0Strong
          ? Math.max(18_000, Math.round(caps.baseChars * 0.8))
          : isTurn0Racer && isStrongRacerCap
            ? Math.max(12_000, Math.round(caps.baseChars * 0.55))
            : Math.max(5_000, Math.round(caps.baseChars * 0.45))
        : 5_000;
      // Protect nearly-complete strong-thinking mid-solve turns (>=60% of base char cap on turns >= 1):
      // let the imminent tool call emit cleanly and deliver the Oracle via `session.steer()` right after.
      if (
        isStrongRacerCap &&
        (racerTurnCounts.get(racerId) ?? 0) >= 1 &&
        stats.thinkingChars >= Math.round(caps!.baseChars * 0.6)
      ) {
        return false;
      }
      // 2) Early into a `[TURN WATCHDOG]` post-spiral pure-thinking turn
      if (
        inWatchdogPrompt &&
        !stats.promptSawToolExec &&
        wdStreak >= 1 &&
        (stats.elapsedMs >= 10_000 || stats.thinkingChars >= postWdPreemptChars)
      ) {
        return true;
      }
      // 3) Deep in a regular pure-thinking turn (scaled to active thinking tier so healthy Turn-0 strong-thinking isn't chopped at 19s)
      const regularElapsedMs = isHealthyTurn0Strong ? 32_000 : isStrongRacerCap ? 24_000 : 16_000;
      return stats.elapsedMs >= regularElapsedMs || stats.thinkingChars >= regularPreemptChars;
    };

    const safeAbortRacerSession = (racerSession: AgentSession) => {
      try {
        void Promise.resolve(racerSession.abort()).catch(() => {});
      } catch {
        // ignore if session just disposed
      }
    };

    const startPreemptAbortPulse = (
      racerId: string,
      racerSession: AgentSession,
      baseToolExecCount: number,
    ) => {
      clearDeferredPreemptWatcher(racerId);
      preemptedForOracleWorkers.add(racerId);
      safeAbortRacerSession(racerSession);
      // Re-pulse abort briefly in case `session.prompt()` was still inside async `_preparePrompt()`
      // before Pi set `_isAgentRunActive = true`. Re-check live turn state on every tick so we NEVER
      // kill a live tool call, multi-tool batch, compaction, retry, or promoted Frontier turn mid-flight!
      if (!preemptPulseTimers.has(racerId)) {
        let pulses = 0;
        const pulseTimer = setInterval(() => {
          pulses += 1;
          if (
            pulses > 12 ||
            raceExited ||
            raceAbort.signal.aborted ||
            acceptedFlag ||
            !preemptedForOracleWorkers.has(racerId) ||
            !racerInPromptCall.get(racerId) ||
            activeRacerSessions.get(racerId) !== racerSession
          ) {
            clearPreemptPulseTimer(racerId);
            return;
          }
          const liveIsFrontier = activeRacerIsFrontier.get(racerId) ?? false;
          const liveStats = activeRacerWatchdogs.get(racerId)?.getCurrentTurnStats();
          if (
            liveIsFrontier ||
            (liveStats &&
              (liveStats.hasToolCall ||
                liveStats.thinkingEnded ||
                liveStats.inFlightToolCalls > 0 ||
                liveStats.inToolPhase ||
                liveStats.toolExecCount > baseToolExecCount ||
                liveStats.isCompacting ||
                liveStats.isRetrying))
          ) {
            // The turn already advanced into productive tool execution/compaction/retry before abort took hold;
            // cancel preemption and gracefully hand any buffered Oracle text over to `session.steer()`.
            clearPreemptPulseTimer(racerId);
            preemptedForOracleWorkers.delete(racerId);
            const buffered = pendingIdleOraclePrompt.get(racerId);
            if (buffered) {
              pendingIdleOraclePrompt.delete(racerId);
              enqueueOracleSteer(racerId, racerSession, buffered, false);
            }
            return;
          }
          safeAbortRacerSession(racerSession);
        }, 250);
        pulseTimer.unref?.();
        preemptPulseTimers.set(racerId, pulseTimer);
      }
    };

    const armDeferredOraclePreemptWatcher = (racerId: string, racerSession: AgentSession) => {
      if (
        deferredPreemptWatchers.has(racerId) ||
        raceExited ||
        raceAbort.signal.aborted ||
        acceptedFlag ||
        (activeRacerIsFrontier.get(racerId) ?? false)
      ) {
        return;
      }
      // If Oracle arrived early (<8s post-WD / <16s regular) and fell back to passive `session.steer()`,
      // keep watching the active turn so if it subsequently spirals with 0 tool calls we upgrade it to
      // non-penalizing preemption instead of burning +30..44s all the way to the watchdog ceiling!
      const watchTimer = setInterval(() => {
        if (
          raceExited ||
          raceAbort.signal.aborted ||
          acceptedFlag ||
          !racerInPromptCall.get(racerId) ||
          activeRacerSessions.get(racerId) !== racerSession ||
          preemptedForOracleWorkers.has(racerId) ||
          (activeRacerIsFrontier.get(racerId) ?? false)
        ) {
          clearDeferredPreemptWatcher(racerId);
          return;
        }
        const queuedSteers = racerSession.getSteeringMessages();
        if (!queuedSteers.some(isOracleSteerText)) {
          // Already drained and delivered cleanly by Pi!
          clearDeferredPreemptWatcher(racerId);
          return;
        }
        const liveStats = activeRacerWatchdogs.get(racerId)?.getCurrentTurnStats();
        // When `!liveStats?.active`, verify the Oracle steer is STILL sitting inside `agent.steeringQueue`
        // (Pi drains `agent.steeringQueue` right after `turn_end`, before splicing `_steeringMessages` on `message_start`!).
        if (liveStats && !liveStats.active) {
          const agentQueued = racerSession.agent.peekQueuedMessages();
          const stillInAgentQueue = agentQueued.some((m) => {
            if (!m || m.role !== "user") return false;
            const c = m.content;
            if (typeof c === "string") return isOracleSteerText(c);
            if (Array.isArray(c)) {
              return c.some(
                (p) => p && typeof p === "object" && typeof (p as { text?: unknown }).text === "string" && isOracleSteerText((p as { text: string }).text),
              );
            }
            return false;
          });
          if (!stillInAgentQueue) {
            // Already drained for the imminent assistant turn — do NOT abort the turn that is about to read it!
            clearDeferredPreemptWatcher(racerId);
            return;
          }
        }
        if (shouldPreemptFlashTurnNow(racerId, liveStats)) {
          startPreemptAbortPulse(racerId, racerSession, liveStats?.toolExecCount ?? 0);
        }
      }, 500);
      watchTimer.unref?.();
      deferredPreemptWatchers.set(racerId, watchTimer);
    };

    const enqueueOracleSteer = (
      racerId: string,
      racerSession: AgentSession,
      steerText: string,
      markOracle1Delivered: boolean,
      armPreemptWatch = true,
    ) => {
      // AgentSession.steer() always awaits input handlers before mutating steeringQueue;
      // track the promise chain so loop boundaries never race past it into `break` / `dispose()`.
      const prev = inFlightOracleSteers.get(racerId);
      const steerPromise: Promise<void> = (prev ? prev.catch(() => {}) : Promise.resolve())
        .then(() => {
          if (
            raceExited ||
            raceAbort.signal.aborted ||
            acceptedFlag ||
            activeRacerSessions.get(racerId) !== racerSession
          ) {
            return undefined;
          }
          if (!racerInPromptCall.get(racerId) || preemptedForOracleWorkers.has(racerId)) {
            appendPendingIdleOracle(racerId, steerText);
            return undefined;
          }
          return Promise.resolve(racerSession.steer(steerText)).then(() => {
            if (
              armPreemptWatch &&
              !raceExited &&
              !raceAbort.signal.aborted &&
              !acceptedFlag &&
              racerInPromptCall.get(racerId) &&
              activeRacerSessions.get(racerId) === racerSession &&
              !preemptedForOracleWorkers.has(racerId)
            ) {
              armDeferredOraclePreemptWatcher(racerId, racerSession);
            }
            return undefined;
          });
        })
        .catch(() => {
          if (
            !raceExited &&
            !raceAbort.signal.aborted &&
            !acceptedFlag &&
            activeRacerSessions.has(racerId)
          ) {
            if (markOracle1Delivered) oracle1DeliveredWorkers.delete(racerId);
            appendPendingIdleOracle(racerId, steerText);
          }
        })
        .finally(() => {
          if (inFlightOracleSteers.get(racerId) === steerPromise) {
            inFlightOracleSteers.delete(racerId);
          }
        });
      inFlightOracleSteers.set(racerId, steerPromise);
    };

    const deliverOrPreemptOracleText = (
      racerId: string,
      racerSession: AgentSession,
      steerText: string,
      markOracle1Delivered = false,
    ) => {
      if (markOracle1Delivered) {
        oracle1DeliveredWorkers.add(racerId);
      }
      if (!racerInPromptCall.get(racerId) || preemptedForOracleWorkers.has(racerId)) {
        appendPendingIdleOracle(racerId, steerText);
        return;
      }
      const stats = activeRacerWatchdogs.get(racerId)?.getCurrentTurnStats();
      if (shouldPreemptFlashTurnNow(racerId, stats)) {
        appendPendingIdleOracle(racerId, steerText);
        startPreemptAbortPulse(racerId, racerSession, stats?.toolExecCount ?? 0);
        return;
      }
      enqueueOracleSteer(racerId, racerSession, steerText, markOracle1Delivered);
    };

    const formatAsyncOracleSteer = (brief: FrontierOracleBrief, rIdx: number): string =>
      `[ASYNC ORACLE #1 BLUEPRINT ARRIVED]\n` +
      `${formatOraclePlanForRacer(brief, rIdx)}\n` +
      `Integrate this blueprint with your empirical observations so far — adopt any concrete fix/lead immediately on your next tool call.`;

    const oracle1SettledPromise: Promise<void> =
      opts.pendingOracle && !opts.oracleBrief
        ? opts.pendingOracle.promise
            .then((consultRes) => {
              oracle1CostUsd += consultRes.costUsd;
              oracle1InTokens += consultRes.inputTokens;
              oracle1OutTokens += consultRes.outputTokens;
              if (consultRes.originalSourceSnippets && !resolvedOracleSourceSnippets) {
                resolvedOracleSourceSnippets = consultRes.originalSourceSnippets;
              }
              if (consultRes.brief) {
                resolvedOracleBrief = consultRes.brief;
                oracle1ResolvedAtMs = Date.now();
              }
              oracle1InFlight = false;
              oracleUsedFallback = Boolean(
                racerMode === "flash_swarm" &&
                  frontierCandidate &&
                  (!resolvedOracleBrief ||
                    resolvedOracleBrief.rawFallback ||
                    resolvedOracleBrief.modelLabel !== frontierCandidate.label),
              );
              if (!raceExited) {
                opts.onRacerCostUpdate?.(totalRacerAndMicroOracleCost());
                eventBus.emit("worker.escalated", {
                  jobId,
                  workerId: opts.oracleWorkerId ?? "race_coordinator",
                  level: 2,
                  action: "frontier_oracle",
                  detail: consultRes.brief
                    ? `1-shot Oracle (${consultRes.modelLabel}, $${consultRes.costUsd.toFixed(4)}, ${Math.round(consultRes.elapsedMs / 1000)}s, async) produced ${consultRes.brief.plans.length} orthogonal blueprints`
                    : `1-shot Oracle skipped/fallback (${consultRes.skippedReason ?? "none"}, async)`,
                });
              }

              if (consultRes.brief && !raceExited && !raceAbort.signal.aborted && !acceptedFlag) {
                // Fresh Oracle #1 blueprints supersede any pre-Oracle-1 deferred WRONG_FLAG consultation
                pendingWrongFlagTrigger = undefined;
                const raceAgeSinceEscalSec = (Date.now() - raceStartedAtMs) / 1000;
                for (const [racerId, racerSession] of activeRacerSessions.entries()) {
                  if (oracle1DeliveredWorkers.has(racerId)) continue;
                  const rIdx = activeRacerIndex.get(racerId) ?? 0;
                  const rShared = activeRacerSharedStates.get(racerId);
                  if (rShared) {
                    rShared.activeOraclePlan = formatOraclePlanForRacer(consultRes.brief, rIdx).slice(0, 1000);
                  }
                  if (consultRes.ledgerEntry) {
                    memory.markAlertEntrySeen(racerId, consultRes.ledgerEntry);
                  }
                  const rTurns = racerTurnCounts.get(racerId) ?? 0;
                  const isStaleForWarmRacer = rIdx === 0 && raceAgeSinceEscalSec > 55 && rTurns >= 10;
                  const steerText = isStaleForWarmRacer
                    ? `[EARLY L0 SNAPSHOT — VERIFY AGAINST YOUR CURRENT WORKSPACE]\n${formatAsyncOracleSteer(consultRes.brief, rIdx)}`
                    : formatAsyncOracleSteer(consultRes.brief, rIdx);
                  if (isStaleForWarmRacer) {
                    oracle1DeliveredWorkers.add(racerId);
                    enqueueOracleSteer(racerId, racerSession, steerText, true, false);
                  } else {
                    deliverOrPreemptOracleText(racerId, racerSession, steerText, true);
                  }
                }
              } else if (
                !consultRes.brief &&
                pendingWrongFlagTrigger &&
                !raceExited &&
                !raceAbort.signal.aborted &&
                !acceptedFlag
              ) {
                const deferred = pendingWrongFlagTrigger;
                pendingWrongFlagTrigger = undefined;
                void maybeTriggerMidRaceOracle(deferred.reason, deferred.opts);
              }
            })
            .catch(() => {
              oracle1InFlight = false;
              oracleUsedFallback = Boolean(
                racerMode === "flash_swarm" && frontierCandidate && !resolvedOracleBrief,
              );
              if (pendingWrongFlagTrigger && !raceExited && !raceAbort.signal.aborted && !acceptedFlag) {
                const deferred = pendingWrongFlagTrigger;
                pendingWrongFlagTrigger = undefined;
                void maybeTriggerMidRaceOracle(deferred.reason, deferred.opts);
              }
            })
        : Promise.resolve();

    // Calibrated `low`-thinking Anti-Convergence Pivot Brief when same-tier Oracle #1 was skipped after L0 ran >=1 tool turn:
    // Warm Racer #1 launches immediately at t=0s, while Clean Racer #2 boots its container in parallel and waits
    // at most 18s (with late-arrival async steer if brief finishes after 18s!) so racers actively invert L0's blind spot.
    const priorL0WorkerIds = repos.workers
      .listByJob(jobId)
      .filter((w) => w.role === "solver")
      .map((w) => w.id);
    const effectiveL0StallReason =
      opts.l0StallReason?.trim() || "L0 solver stalled before recovering verified flag";
    if (priorL0WorkerIds.length > 0 && !opts.oracleBrief && !opts.pendingOracle) {
      const deadEndCandidate = buildDeterministicL0DeadEndSummary(
        repos,
        jobId,
        opts.oracleWorkerId ?? priorL0WorkerIds[priorL0WorkerIds.length - 1],
        effectiveL0StallReason,
        [...sharedRejectedFlags],
        { omitPrivateScriptNames: true },
      );
      // Only attach a dead-end fingerprint when L0 actually executed >=1 non-recon tool turn;
      // when L0 had 0 tool turns, there is no L0 path to invert and Clean Racer #2 should start immediately!
      if (deadEndCandidate.l0Turns > 0) {
        resolvedDeterministicDeadEnd = deadEndCandidate;
      }
    }
    const shouldLaunchAntiConvergence = Boolean(
      !opts.oracleBrief &&
        !opts.pendingOracle &&
        racerMode === "flash_swarm" &&
        priorL0WorkerIds.length > 0 &&
        (resolvedDeterministicDeadEnd?.l0Turns ?? 0) > 0 &&
        budget.maxDurationSec > 0 &&
        (budget.maxDurationSec - (Date.now() - startedAtMs) / 1000) / budget.maxDurationSec >= 0.25 &&
        (budget.maxCostUsd <= 0 ||
          (budget.maxCostUsd - (opts.priorCostUsd ?? 0)) / budget.maxCostUsd >= 0.22),
    );
    const antiConvergenceSettledPromise: Promise<void> = shouldLaunchAntiConvergence
      ? (() => {
          antiConvergenceInFlight = true;
          return consultAntiConvergenceBrief({
            jobId,
            spec,
            reconReport,
            memory,
            repos,
            modelPool,
            l0WorkerId: opts.oracleWorkerId ?? priorL0WorkerIds[priorL0WorkerIds.length - 1],
            stallReason: effectiveL0StallReason,
            rejectedFlags: [...sharedRejectedFlags],
            sourceSnippets: resolvedOracleSourceSnippets,
            priorUnsubmittedCandidates: getActiveUnrejectedPriorCandidates(),
            signal: raceAbort.signal,
          })
            .then((res) => {
              antiConvergenceCostUsd += res.costUsd;
              antiConvergenceInTokens += res.inputTokens;
              antiConvergenceOutTokens += res.outputTokens;
              if (res.deterministicFallback.l0Turns > 0) {
                resolvedDeterministicDeadEnd = buildDeterministicL0DeadEndSummary(
                  repos,
                  jobId,
                  opts.oracleWorkerId ?? priorL0WorkerIds[priorL0WorkerIds.length - 1],
                  effectiveL0StallReason,
                  [...sharedRejectedFlags],
                  { omitPrivateScriptNames: true },
                );
              }
              if (res.brief) {
                resolvedAntiConvergenceBrief = res.brief;
              }
              antiConvergenceInFlight = false;
              if (!raceExited) {
                opts.onRacerCostUpdate?.(totalRacerAndMicroOracleCost());
                eventBus.emit("worker.escalated", {
                  jobId,
                  workerId: opts.oracleWorkerId ?? "race_coordinator",
                  level: 3,
                  action: "frontier_oracle",
                  detail: res.brief
                    ? `Anti-convergence pivot brief (low, $${res.costUsd.toFixed(4)}, ${Math.round(res.elapsedMs / 1000)}s) partitioned Racer #1 vs Clean Racer #2`
                    : `Anti-convergence brief fell back to deterministic L0 dead-end fingerprint (${Math.round(res.elapsedMs / 1000)}s, reason=${res.fallbackReason ?? "unknown"}, th=${res.thinkingChars ?? 0}c, reply=${res.rawReplyChars ?? 0}c)`,
                });
              }
              // Late-arrival async delivery to ALL active racers that launched before the brief finished:
              // - Warm Racer #1 (`rIdx === 0`): deliver via `deliverOrPreemptOracleText` so spiraling Warm #1 preempts cleanly
              // - Clean Racer #2+ (`rIdx > 0`): deliver orthogonal pivot via `deliverOrPreemptOracleText`
              // - NEVER wrap LLM-paraphrased `untestedRecoveries` in `submit_flag` directives — use strictly deterministic prior candidates!
              if (res.brief && !raceExited && !raceAbort.signal.aborted && !acceptedFlag) {
                const deterministicPriorFlags = getActiveUnrejectedPriorCandidates().map((c) => c.flag);
                for (const [racerId, racerSession] of activeRacerSessions.entries()) {
                  if (antiConvDeliveredWorkers.has(racerId)) continue;
                  const rIdx = activeRacerIndex.get(racerId) ?? 0;
                  if (rIdx === 0) {
                    if (!res.brief.racer1Fix && deterministicPriorFlags.length === 0) continue;
                    antiConvDeliveredWorkers.add(racerId);
                    const noFlagTestedYet = sharedRejectedFlags.size === 0;
                    const parts: string[] = ["[ANTI-CONVERGENCE DIAGNOSTIC FOR WARM RACER #1]"];
                    if (deterministicPriorFlags.length > 0) {
                      parts.push(
                        `UNTESTED EMPIRICAL RECOVERIES IN L0 TRACES (TEST VIA zero-cost submit_flag FIRST before discarding or hunting extra layers): ${deterministicPriorFlags.join(" | ")}`,
                      );
                    }
                    if (res.brief.racer1Fix) {
                      parts.push(`Immediate Action: ${res.brief.racer1Fix}`);
                    }
                    parts.push(
                      noFlagTestedYet && deterministicPriorFlags.length > 0
                        ? `Hypothesized Prior Stall Cause (verify untested recoveries above via submit_flag FIRST): ${res.brief.l0Trap}`
                        : `Prior Solver Blind Spot: ${res.brief.l0Trap}`,
                    );
                    const warmWdStreak = racerWatchdogStreaks.get(racerId) ?? 0;
                    const warmHealthy =
                      warmWdStreak === 0 &&
                      !racerInWatchdogPrompt.get(racerId) &&
                      deterministicPriorFlags.length === 0;
                    if (warmHealthy || ((racerTurnCounts.get(racerId) ?? 0) >= 1 && !racerInWatchdogPrompt.get(racerId))) {
                      // Never preempt a healthy 0-abort Warm Racer #1 (including Turn 0!) with an advisory
                      // low-thinking Anti-Convergence note — queue passively so Turn 0's tool call completes cleanly!
                      enqueueOracleSteer(racerId, racerSession, parts.join("\n"), false, false);
                    } else {
                      deliverOrPreemptOracleText(racerId, racerSession, parts.join("\n"), false);
                    }
                  } else {
                    antiConvDeliveredWorkers.add(racerId);
                    const parts: string[] = [
                      `[ANTI-CONVERGENCE ORTHOGONAL PIVOT ARRIVED]`,
                      `- Prior Solver Blind Spot: ${res.brief.l0Trap}`,
                      deterministicPriorFlags.length > 0
                        ? `- Untested Grounded Candidate(s) from L0: ${deterministicPriorFlags.join(" | ")} (test via submit_flag if empirically valid!)`
                        : "",
                      res.brief.forbiddenMethods.length > 0
                        ? `- Already Tried by L0 (prefer orthogonal path first): ${res.brief.forbiddenMethods.join("; ")}`
                        : "",
                      `- Assigned Orthogonal Plan (${res.brief.racer2Plan.title}): ${res.brief.racer2Plan.angle}`,
                      res.brief.racer2Plan.step1Probe && res.brief.racer2Plan.step1Probe !== res.brief.racer2Plan.angle
                        ? `- Immediate Probe: ${res.brief.racer2Plan.step1Probe}`
                        : "",
                      `- Verification Signal: ${res.brief.racer2Plan.verifyCheck}`,
                    ].filter(Boolean);
                    const pivotText = parts.join("\n");
                    const rShared = activeRacerSharedStates.get(racerId);
                    if (rShared) {
                      rShared.activeOraclePlan = pivotText.slice(0, 1000);
                    }
                    deliverOrPreemptOracleText(racerId, racerSession, pivotText, false);
                  }
                }
              }
            })
            .catch(() => {
              antiConvergenceInFlight = false;
            });
        })()
      : Promise.resolve();

    const awaitAntiConvergenceOrAbort = async (maxWaitMs: number): Promise<void> => {
      if (!antiConvergenceInFlight || raceAbort.signal.aborted || maxWaitMs <= 0) return;
      await new Promise<void>((resolve) => {
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          clearTimeout(t);
          raceAbort.signal.removeEventListener("abort", finish);
          resolve();
        };
        raceAbort.signal.addEventListener("abort", finish, { once: true });
        const t = setTimeout(finish, maxWaitMs);
        t.unref?.();
        void antiConvergenceSettledPromise.finally(finish);
      });
    };

    const awaitOracle1OrAbort = async (maxWaitMs?: number): Promise<void> => {
      if (!oracle1InFlight || raceAbort.signal.aborted) return;
      if (maxWaitMs !== undefined && Number.isFinite(maxWaitMs) && maxWaitMs <= 0) return;
      await new Promise<void>((resolve) => {
        let done = false;
        let waitTimer: NodeJS.Timeout | undefined;
        const finish = () => {
          if (done) return;
          done = true;
          if (waitTimer) clearTimeout(waitTimer);
          raceAbort.signal.removeEventListener("abort", finish);
          resolve();
        };
        raceAbort.signal.addEventListener("abort", finish, { once: true });
        if (maxWaitMs !== undefined && Number.isFinite(maxWaitMs) && maxWaitMs > 0) {
          waitTimer = setTimeout(finish, maxWaitMs);
          waitTimer.unref?.();
        }
        void oracle1SettledPromise.finally(finish);
      });
    };

    /**
     * Atomically reserves a fleet-wide Frontier racer lease for dynamic in-place promotion of warm Racer #1
     * (or Racer #2 if Racer #1 has already exited). Flips `hasInteractiveFrontierRacer = true` synchronously so
     * concurrent Mid-Race Micro-Oracle triggers never double-spend `glm-5.3` slots.
     */
    const maybeReserveFrontierPromotion = (
      reason: string,
      kind: "spiral" | "fallback_stall" | "post_micro_stall",
      callerWorkerId: string,
    ): boolean => {
      if (!adaptiveFrontierEnabled || !frontierCandidate) return false;
      if (
        oracle1InFlight ||
        hasInteractiveFrontierRacer ||
        frontierPromotedInRace ||
        midRaceOracleInFlight ||
        raceAbort.signal.aborted ||
        acceptedFlag
      ) {
        return false;
      }
      const now = Date.now();
      const remainingSec = budget.maxDurationSec - (now - startedAtMs) / 1000;
      const raceElapsedSec = (now - raceStartedAtMs) / 1000;
      const minPromoteRemSec = Math.min(75, budget.maxDurationSec * 0.22);
      if (remainingSec < minPromoteRemSec) return false;
      if (kind !== "spiral" && raceElapsedSec < 25) return false;
      const remainingCostUsd = budget.maxCostUsd - totalCurrentCost();
      const remainingCostRatio = budget.maxCostUsd > 0 ? remainingCostUsd / budget.maxCostUsd : 0;
      if (remainingCostRatio < 0.25 || remainingCostUsd < 0.12) return false;
      const acquired = modelPool.tryAcquireFrontierRacerLease(
        jobId,
        frontierCandidate.label,
        appConfig.models.defaults.maxConcurrentFrontierRacers,
      );
      if (!acquired) return false;
      hasInteractiveFrontierRacer = true;
      pendingFrontierPromotion = {
        reason,
        targetWorkerId: racer0Alive && racer0WorkerId ? racer0WorkerId : callerWorkerId,
      };
      return true;
    };

    const maybeTriggerMidRaceOracle = async (
      triggerReason: string,
      triggerOpts?: {
        focusWorkerId?: string;
        wrongFlagExplanation?: string;
        skipFlush?: boolean;
        isWrongFlag?: boolean;
      },
    ): Promise<void> => {
      const isWrongFlag = Boolean(triggerOpts?.isWrongFlag);
      if (oracle1InFlight || midRaceOracleInFlight) {
        if (isWrongFlag && triggerOpts && !raceExited && !raceAbort.signal.aborted && !acceptedFlag) {
          pendingWrongFlagTrigger = { reason: triggerReason, opts: triggerOpts };
        }
        return;
      }
      if (
        raceExited ||
        hasInteractiveFrontierRacer ||
        raceAbort.signal.aborted ||
        acceptedFlag
      ) {
        return;
      }
      // Allow 1 dedicated high-signal WRONG_FLAG debugging consultation AND up to 2 general
      // (midpoint / rc=0 stagnation / stall) deliveries separated by >= 55s cooldown (45s after stale deferral).
      if (isWrongFlag) {
        if (wrongFlagOracleSucceeded) return;
      } else {
        if (midRaceOracleDeliveries >= 2 || midRaceOracleAttempts >= 4) return;
        const cooldownMs = midRaceOracleDeliveries > 0 ? 55_000 : 35_000;
        if (midRaceOracleAttempts >= 1 && midRaceOracleAtMs > 0 && Date.now() - midRaceOracleAtMs < cooldownMs) {
          return;
        }
      }
      const frontierSel = modelPool.getFrontierPool()[0];
      const stdSel = modelPool.getTier("standard");
      if (!frontierSel) return;
      const effectiveMicroTier = capOracleThinkingLevel(frontierSel, stdSel);
      const isSameTierMicro =
        frontierSel.label === stdSel.label && effectiveMicroTier === stdSel.thinkingLevel;
      const activeRacersWithProgress = [...racerTurnCounts.values()].filter((cnt) => cnt >= 1).length;
      // When Frontier resolves to the same model & thinking tier as Racers, allow Micro-Oracle ONLY for:
      // (a) WRONG_FLAG near-miss debugging, or (b) non-blocking cross-racer synthesis once >=2 racers have trace activity.
      // Do NOT bypass this guard on 0-tool watchdog deadlocks — a tool-less 30s copy of the exact same model cannot
      // resolve a reasoning stall that two active copies hit, and only triggers harmful preemptions!
      if (isSameTierMicro && !isWrongFlag && activeRacersWithProgress < 2) {
        return;
      }
      const remainingSec = budget.maxDurationSec - (Date.now() - startedAtMs) / 1000;
      const remainingCostRatio =
        budget.maxCostUsd > 0 ? (budget.maxCostUsd - totalCurrentCost()) / budget.maxCostUsd : 0;
      const minRemSec = isWrongFlag
        ? Math.min(35, minMicroOracleRemainingSec)
        : midRaceOracleDeliveries >= 1
          ? Math.min(45, minMicroOracleRemainingSec)
          : minMicroOracleRemainingSec;
      const minCostRatio = isWrongFlag ? 0.12 : midRaceOracleDeliveries >= 1 ? 0.18 : 0.20;
      if (remainingSec < minRemSec || remainingCostRatio < minCostRatio) return;

      const dynamicMicroTimeoutMs = Math.min(
        !isWrongFlag && frontierSel.label === stdSel.label ? 30_000 : 50_000,
        Math.max(15_000, Math.floor((remainingSec - 18) * 1000)),
      );

      // Snapshot active racer turn counts, trace watermark, timestamp, AND already-known clean flags BEFORE calling Micro-Oracle
      const microSnapshotAtIso = nowIso();
      const microSnapshotTraceIds = new Set(repos.toolTraces.listRecentByJob(jobId, 200).map((t) => t.id));
      const microSnapshotTurns = new Map<string, number>();
      for (const [id, cnt] of racerTurnCounts.entries()) {
        microSnapshotTurns.set(id, cnt);
      }
      const microSnapshotFlags = new Set<string>();
      const microSnapshotPool: UnrejectedCandidateInfo[] = [];
      for (const p of getActiveUnrejectedPriorCandidates()) {
        microSnapshotFlags.add(p.flag);
        microSnapshotPool.push({
          flag: p.flag,
          coverageRatio: p.coverageRatio,
          directClean: p.source === "clean_trace",
        });
      }
      for (const st of activeRacerSharedStates.values()) {
        for (const cand of st.observedCleanFlags.keys()) {
          if (!sharedRejectedFlags.has(cand) && !sharedHoneypotFlags.has(cand)) {
            if (!microSnapshotFlags.has(cand)) {
              microSnapshotFlags.add(cand);
              microSnapshotPool.push({ flag: cand, coverageRatio: 1, directClean: true });
            }
          }
        }
        if (st.groundedAssembledFlags) {
          for (const cand of st.groundedAssembledFlags.keys()) {
            if (!sharedRejectedFlags.has(cand) && !sharedHoneypotFlags.has(cand)) {
              if (!microSnapshotFlags.has(cand)) {
                microSnapshotFlags.add(cand);
                const meta = st.groundedCandidateMeta?.get(cand);
                microSnapshotPool.push({
                  flag: cand,
                  coverageRatio: meta?.coverageRatio ?? 0.95,
                  directClean: false,
                });
              }
            }
          }
        }
      }
      const unsubmittedForMicro = collectAllUnrejectedGroundedAcrossSwarm();

      midRaceOracleInFlight = true;
      if (!isWrongFlag) {
        midRaceOracleAttempts += 1;
      }
      const runMicro = (async () => {
      try {
        // Refresh deterministic brief in 0ms; Micro-Oracle already reads raw tool traces,
        // latest worker scripts, and source snippets directly without a blocking LLM flush.
        if (!triggerOpts?.skipFlush) {
          memory.refreshDeterministicBriefs();
        }
        if (raceExited || raceAbort.signal.aborted || acceptedFlag) return;
        const hasRelocatableBinary = /\bET_REL\b|\brelocatable ELF\b|\.(?:ko|o)\b/i.test(
          `${reconReport.summary}\n${reconReport.keyObservations.join("\n")}`,
        );
        const res = await consultMidRaceMicroOracle({
          jobId,
          spec,
          timeoutMs: dynamicMicroTimeoutMs,
          memory,
          repos,
          modelPool,
          triggerReason,
          priorDiagnosis: resolvedOracleBrief?.diagnosis,
          sourceSnippets: resolvedOracleSourceSnippets,
          rejectedFlags: [...sharedRejectedFlags],
          focusWorkerId: triggerOpts?.focusWorkerId,
          wrongFlagExplanation: triggerOpts?.wrongFlagExplanation,
          signal: raceAbort.signal,
          skipLedgerWrite: true,
          backgroundPriority: !isWrongFlag,
          hasRelocatableBinary,
          allowSameTier: isWrongFlag || activeRacersWithProgress >= 2,
          unsubmittedGroundedFlags: unsubmittedForMicro.length > 0 ? unsubmittedForMicro : undefined,
        });
        midRaceOracleCostUsd += res.costUsd;
        midRaceOracleInTokens += res.inputTokens;
        midRaceOracleOutTokens += res.outputTokens;
        if (!raceExited) {
          opts.onRacerCostUpdate?.(totalRacerAndMicroOracleCost());
        }
        if (raceExited || raceAbort.signal.aborted || acceptedFlag) return;
        if (res.correction) {
          // Stale Micro-Oracle gate (distinguishing genuinely fresh discoveries from ignored-flag paralysis!):
          // 1) `hasFreshlyDiscoveredUnsubmittedFlag`: new since snapshot, NOT subsumed by any unrejected
          //    snapshot candidate, and discovered <=2 turns ago.
          // 2) `ignoredGroundedFlags`: unrejected, non-subsumed candidates ignored for >=3 turns with 0 submits
          //    (overrides stale-drop so Micro-Oracle NEVER silently drops when workers are paralyzed!).
          const currentSwarmGrounded = collectAllUnrejectedGroundedAcrossSwarm();
          const ignoredGroundedFlags = currentSwarmGrounded.filter((cand) => {
            if (sharedRejectedFlags.has(cand.flag) || sharedHoneypotFlags.has(cand.flag)) return false;
            for (const st of activeRacerSharedStates.values()) {
              const hasCand = st.observedCleanFlags.has(cand.flag) || Boolean(st.groundedAssembledFlags?.has(cand.flag));
              if (!hasCand) continue;
              const firstSeen = st.observedFlagFirstSeenTurn?.get(cand.flag) ?? st.turnIndex;
              // Do NOT wipe `ignoredGroundedFlags` just because a worker submitted some OTHER wrong stub!
              if (st.turnIndex - firstSeen >= 3) {
                return true;
              }
            }
            // Also count L0-carried candidates when any racer reached >=3 turns without submitting this flag
            const carriedFromL0 = getActiveUnrejectedPriorCandidates().some((p) => p.flag === cand.flag);
            const anyRacerReached3 = [...racerTurnCounts.values()].some((cnt) => cnt >= 3);
            if (carriedFromL0 && anyRacerReached3) {
              return true;
            }
            return false;
          });

          const liveSnapshotUnrejected = microSnapshotPool.filter(
            (p) => !sharedRejectedFlags.has(p.flag) && !sharedHoneypotFlags.has(p.flag),
          );
          // Restrict stale-deferral strictly to genuinely NEW clean tool-output flags (`observedCleanFlags`),
          // NEVER thinking-only permutations in `groundedAssembledFlags`!
          const hasFreshlyDiscoveredUnsubmittedFlag = [...activeRacerSharedStates.values()].some((st) => {
            for (const cand of st.observedCleanFlags.keys()) {
              if (microSnapshotFlags.has(cand) || st.rejectedFlags.has(cand) || st.honeypotFlags.has(cand)) continue;
              if (isSubsumedByStrongerUnrejected(cand, 1, liveSnapshotUnrejected, true)) continue;
              const firstSeen = st.observedFlagFirstSeenTurn?.get(cand) ?? st.turnIndex;
              if (st.turnIndex - firstSeen <= 2) return true;
            }
            return false;
          });

          // Per-worker substantive-progress staleness gate (distinguishing real breakthroughs from fast-spinning
          // read-only `sed`/`grep`/failing-script churn, AND NEVER locking out Attempt #2 on stale drop!):
          const postSnapshotTraces = repos.toolTraces
            .listRecentByJob(jobId, 100)
            .filter((t) => !microSnapshotTraceIds.has(t.id));
          const READONLY_TOOL_NAMES = new Set(["read", "read_trace", "ask_memory", "propose_note", "recon_probe"]);
          const READONLY_BASH_ONLY_RE =
            /^\s*(?:ls|ll|find|rg|grep|egrep|fgrep|objdump|readelf|strings|binwalk|xxd|hexdump|wc|file|stat|head|tail|sed\s+-n|nl|cat\s+[^<>]|checksec|nm)\b/i;
          const EXEC_BASH_SEG_RE =
            /(?:&&|\|\||;|\n)\s*(?:python3?|sage|node|ruby|perl|gcc|g\+\+|clang|\.\.?\/|\/(?:work|tmp)\/)/i;
          const isSubstantivePostTrace = (t: (typeof postSnapshotTraces)[number]): boolean => {
            if (t.exitCode !== 0 || (t.signalScore ?? 0) < 3) return false;
            if (READONLY_TOOL_NAMES.has(t.toolName)) return false;
            if (t.toolName === "bash") {
              try {
                const cmd = String((JSON.parse(t.argsJson ?? "{}") as { command?: unknown }).command ?? "").trim();
                if (READONLY_BASH_ONLY_RE.test(cmd) && !EXEC_BASH_SEG_RE.test(cmd)) return false;
              } catch {
                // ignore
              }
            }
            return true;
          };
          const substantiveTurnsByWorker = new Map<string, Set<number>>();
          for (const t of postSnapshotTraces) {
            if (!isSubstantivePostTrace(t)) continue;
            let s = substantiveTurnsByWorker.get(t.workerId);
            if (!s) {
              s = new Set<number>();
              substantiveTurnsByWorker.set(t.workerId, s);
            }
            s.add(t.turnIndex);
          }
          // Count ONLY genuine positive post-snapshot shared facts (excluding attempt_failed, ruled_out,
          // and negative-measurement summaries so Memory Rule 4's negative sharing never trips stale-drop!),
          // using exact post-snapshot trace ID membership (`postSnapshotTraceIds`) to avoid >200-trace false positives.
          const postSnapshotTraceIds = new Set(postSnapshotTraces.map((t) => t.id));
          const sharedEntriesNow = repos.memory.listLedgerByJob(jobId, {
            scopes: ["shared_ground_truth"],
            statuses: ["observed", "verified"],
          });
          let postSnapshotBreakthroughFacts = 0;
          let hasPostSnapshotVerifiedFact = false;
          for (const e of sharedEntriesNow) {
            if (e.updatedAt < microSnapshotAtIso) continue;
            if (!isPositiveSharedFact(e)) continue;
            const cits = e.citations ?? [];
            const citesPostSnapshot = cits.some((c) => postSnapshotTraceIds.has(c.traceId));
            const uncitedPostSnapshot = cits.length === 0 && e.createdAt >= microSnapshotAtIso;
            if (e.epistemicStatus === "verified" && (citesPostSnapshot || uncitedPostSnapshot)) {
              hasPostSnapshotVerifiedFact = true;
              postSnapshotBreakthroughFacts += 1;
            } else if (citesPostSnapshot) {
              postSnapshotBreakthroughFacts += 1;
            }
          }

          const preSnapshotTraces = repos.toolTraces
            .listRecentByJob(jobId, 200)
            .filter((t) => microSnapshotTraceIds.has(t.id) && t.exitCode === 0);
          // Generic dynamic breakthrough/flag banner detector (strictly excludes static reads, `flag[0]`/`flag = False`,
          // CSS rules like `body{margin:0}` via `[^}\s:]`, and previously rejected/honeypot flags!)
          const BREAKTHROUGH_BANNER_RE =
            /(?:here\s+is\s+(?:the\s+|your\s+)?flag|flag\s*[:=]\s*(?:["']?[A-Za-z][A-Za-z0-9_-]{1,15}\{[^}\s:]{4,}\}|[A-Za-z0-9+/=_-]{16,})|\b[A-Za-z][A-Za-z0-9_-]{1,15}\{[^}\s:]{4,}\}|congratulations|you\s+win|access\s+granted|decrypted\s+(?:flag|secret|message))/i;
          const matchesLiveUnrejectedBanner = (out: string): boolean => {
            if (!BREAKTHROUGH_BANNER_RE.test(out)) return false;
            // If the ONLY match is a flag token that was already rejected or marked honeypot, do NOT treat as active breakthrough!
            const flagMatches = [...out.matchAll(/\b[A-Za-z][A-Za-z0-9_-]{1,15}\{[^}\s:]{4,}\}/g)].map((m) => m[0]!);
            const hasNonFlagBanner =
              /(?:here\s+is\s+(?:the\s+|your\s+)?flag|congratulations|you\s+win|access\s+granted|decrypted\s+(?:flag|secret|message))/i.test(
                out,
              );
            if (hasNonFlagBanner) return true;
            return flagMatches.some((f) => !sharedRejectedFlags.has(f) && !sharedHoneypotFlags.has(f));
          };
          const isDynamicExecTrace = (t: (typeof postSnapshotTraces)[number]): boolean => {
            if (t.toolName === "http_probe" || t.toolName === "gdb_probe" || t.toolName === "browser_eval") return true;
            if (t.toolName !== "bash") return false;
            try {
              const cmd = String((JSON.parse(t.argsJson ?? "{}") as { command?: unknown }).command ?? "").trim();
              if (!cmd || (READONLY_BASH_ONLY_RE.test(cmd) && !EXEC_BASH_SEG_RE.test(cmd))) return false;
              return true;
            } catch {
              return false;
            }
          };
          const isDirectBinaryBashExec = (t: (typeof postSnapshotTraces)[number]): boolean => {
            if (t.toolName !== "bash") return false;
            try {
              const cmd = String((JSON.parse(t.argsJson ?? "{}") as { command?: unknown }).command ?? "").trim();
              const strippedCmd = cmd
                .replace(/(^|[;&|\n]\s*)(?:(?:\/usr\/bin\/)?timeout\s+(?:-[a-zA-Z]+\s+\S+\s+|\d+(?:\.\d+)?[smh]?\s+)+|env\s+(?:[A-Za-z_]\w*=\S+\s+)*)+/g, "$1")
                .trim();
              const mBin =
                /(?:^|[;&|\n]\s*)(?:\.\/|\/work\/)([A-Za-z0-9_.-]+)(?:\s|$)/.exec(strippedCmd) ??
                /subprocess\.(?:run|Popen|check_output)\s*\(\s*\[\s*['"](?:\.\/|\/work\/)([A-Za-z0-9_.-]+)['"]/.exec(cmd);
              return Boolean(mBin?.[1] && !/\.(?:py|sh|sage|pl|rb|js|ts|c|cpp)$/i.test(mBin[1]));
            } catch {
              return false;
            }
          };
          const preSnapshotHadBanner = preSnapshotTraces.some(
            (t) => isDynamicExecTrace(t) && matchesLiveUnrejectedBanner(t.rawOutput ?? ""),
          );
          const preSnapshotMaxDirectBinOutLen = preSnapshotTraces.reduce(
            (mx, t) => (isDirectBinaryBashExec(t) ? Math.max(mx, (t.rawOutput ?? "").length) : mx),
            0,
          );
          const workerUnlockedNewRuntimeBranch = new Set<string>();
          for (const t of postSnapshotTraces) {
            if (t.exitCode !== 0 || t.injectionRisk !== "none") continue;
            const out = t.rawOutput ?? "";
            if (!preSnapshotHadBanner && isDynamicExecTrace(t) && matchesLiveUnrejectedBanner(out)) {
              workerUnlockedNewRuntimeBranch.add(t.workerId);
              continue;
            }
            if (
              isDirectBinaryBashExec(t) &&
              preSnapshotMaxDirectBinOutLen > 0 &&
              out.length >= Math.max(120, Math.round(preSnapshotMaxDirectBinOutLen * 1.35))
            ) {
              workerUnlockedNewRuntimeBranch.add(t.workerId);
            }
          }

          // Active-Breakthrough Protection: if a racer hit a live unrejected flag-emission banner in a
          // RECENT dynamic exec trace (within the last 3 turns), do not let a same-tier background
          // Micro-Oracle derail it onto speculative unread line spans!
          const workerActiveLiveBanner = new Set<string>();
          if (isSameTierMicro && !isWrongFlag && ignoredGroundedFlags.length === 0) {
            const allRecentDyn = repos.toolTraces
              .listRecentByJob(jobId, 200)
              .filter((t) => t.exitCode === 0 && t.injectionRisk === "none" && isDynamicExecTrace(t));
            for (const rid of activeRacerSessions.keys()) {
              const curTurn = racerTurnCounts.get(rid) ?? 0;
              const hitRecentBanner = allRecentDyn.some(
                (t) =>
                  t.workerId === rid &&
                  curTurn - t.turnIndex <= 3 &&
                  matchesLiveUnrejectedBanner(t.rawOutput ?? ""),
              );
              if (hitRecentBanner) {
                workerActiveLiveBanner.add(rid);
              }
            }
          }

          const eligibleRacerIds: string[] = [];
          const staleSkippedRacers: string[] = [];
          for (const racerId of activeRacerSessions.keys()) {
            const subDelta = substantiveTurnsByWorker.get(racerId)?.size ?? 0;
            const unlockedNewBranch = workerUnlockedNewRuntimeBranch.has(racerId);
            const hasActiveBanner = workerActiveLiveBanner.has(racerId);
            const isWorkerBreakthroughStale =
              !isWrongFlag &&
              (unlockedNewBranch ||
                hasActiveBanner ||
                subDelta >= 5 ||
                (subDelta >= 3 && postSnapshotBreakthroughFacts >= 2) ||
                (subDelta >= 2 && hasPostSnapshotVerifiedFact));
            if (unlockedNewBranch) {
              // Cancel any stale follow-through reminder when a racer just unlocked a brand-new runtime branch/flag banner!
              microOracleFollowThrough.delete(racerId);
            }
            // NEVER defer a `WRONG_FLAG` Micro-Oracle as stale!
            if (!isWrongFlag && ignoredGroundedFlags.length === 0 && (hasFreshlyDiscoveredUnsubmittedFlag || isWorkerBreakthroughStale)) {
              staleSkippedRacers.push(racerId);
            } else {
              eligibleRacerIds.push(racerId);
            }
          }

          // Rule B — Defer ONLY when NO active racer is eligible (every racer had a genuine breakthrough or fresh flag).
          // NEVER exhaust `midRaceOracleAttempts` on deferral so retry / Slot #2 remains available after cooldown!
          if (eligibleRacerIds.length === 0) {
            midRaceOracleAtMs = Date.now();
            eventBus.emit("worker.escalated", {
              jobId,
              workerId: "race_coordinator",
              level: 3,
              action: "frontier_oracle",
              detail: `Mid-race micro-Oracle deferred as stale (${hasFreshlyDiscoveredUnsubmittedFlag ? "fresh unsubmitted candidate flag observed; retry preserved" : `all racers made substantive progress (+${postSnapshotBreakthroughFacts} post-snapshot shared facts); retry preserved`})`,
            });
            return;
          }

          const maxSubAdvance = eligibleRacerIds.reduce(
            (best, id) => Math.max(best, substantiveTurnsByWorker.get(id)?.size ?? 0),
            0,
          );
          const dropStaleLlmProseOnly = ignoredGroundedFlags.length > 0 && !isWrongFlag && maxSubAdvance >= 5;
          // Fair urgent-submit directive: once `ignoredGroundedFlags.length > 0` proves workers are stalling on
          // unsubmitted grounded flags, pick top candidates from the FULL ranked `currentSwarmGrounded` pool
          // (so an older shorter permutation aged 3t never eclipses a stronger longer assembly aged 2t!).
          const urgentPool = ignoredGroundedFlags.length > 0 ? currentSwarmGrounded : [];
          const urgentPicks = (() => {
            const firstClean = urgentPool.find((c) => c.source === "clean_trace");
            const firstGrounded = urgentPool.find((c) => c.source === "grounded_assembly");
            if (firstClean && firstGrounded) return [firstClean, firstGrounded];
            return urgentPool.slice(0, 2);
          })();
          const urgentSubmitPrefix =
            urgentPicks.length > 0
              ? `[URGENT SUBMIT DIRECTIVE — IGNORED EMPIRICALLY GROUNDED FLAG(S)]\n` +
                `Active workers have unsubmitted empirically grounded candidate flag(s) while stalling >=3 turns without submitting: ${urgentPicks
                  .map((c) => `\`${c.flag}\` (${c.traceIds.map((id) => `#${id}`).join(", ") || c.source})`)
                  .join(", ")}. ` +
                `MANDATORY FIRST ACTION: Call \`submit_flag\` on \`${urgentPicks[0]!.flag}\` verbatim on your VERY NEXT turn (zero-cost, non-destructive) BEFORE any further investigation!\n\n`
              : "";
          // Same-tier distiller fallback guard: if a same-tier Micro-Oracle fell back to distiller (`->`) and
          // explicitly admits non-executability OR has ZERO novel concrete targets outside pre-loaded source/recon,
          // skip injecting vague prose that only adds context clutter without an actionable pivot!
          const correctionText = res.correction;
          const admitsNonExecutable =
            /\b(?:not yet executable|no concrete derivation|unresolved:|no executable payload)\b/i.test(
              correctionText,
            );
          const isLowSignalSameTierFallback =
            isSameTierMicro &&
            !isWrongFlag &&
            urgentPicks.length === 0 &&
            (res.modelLabel ?? "").includes("->") &&
            (admitsNonExecutable ||
              eligibleRacerIds.every((rid) => extractNovelMicroOracleTargets(correctionText, rid, true).length === 0));
          if (isLowSignalSameTierFallback) {
            midRaceOracleAtMs = Date.now();
            eventBus.emit("worker.escalated", {
              jobId,
              workerId: "race_coordinator",
              level: 3,
              action: "frontier_oracle",
              detail: `Mid-race micro-Oracle skipped (${res.modelLabel}, $${res.costUsd.toFixed(4)}, ${Math.round(res.elapsedMs / 1000)}s): low-signal same-tier distiller fallback (${admitsNonExecutable ? "admitted non-executable" : "0 novel concrete targets"})`,
            });
            return;
          }
          let persistedLedgerEntry: { id: string; revision: number; epistemicStatus: "inferred" } | undefined;
          if (!dropStaleLlmProseOnly) {
            try {
              const upserted = memory.ledger.upsertEntry({
                jobId,
                scope: "shared_ground_truth",
                epistemicStatus: "inferred",
                kind: "hint",
                topic: "oracle:mid_race_correction",
                claim: `[MID-RACE ORACLE CORRECTION via ${res.modelLabel}] ${res.correction}`,
                citations: [],
                actor: "memory_agent",
              });
              if (upserted.ok) {
                persistedLedgerEntry = {
                  id: upserted.entry.id,
                  revision: upserted.entry.revision,
                  epistemicStatus: "inferred",
                };
              }
            } catch {
              // Non-fatal
            }
          }
          if (isWrongFlag) {
            wrongFlagOracleSucceeded = true;
          } else {
            midRaceOracleSucceeded = true;
            midRaceOracleDeliveries += 1;
          }
          midRaceOracleAtMs = Date.now();
          lastSharedFactCount = sharedEntriesNow.filter((e) => isPositiveSharedFact(e)).length;
          lastSharedFactGrowthAtMs = Date.now();
          totalRacerTurnsAtLastGrowth = [...racerTurnCounts.values()].reduce((s, v) => s + v, 0);
          semanticLoopsAtMicroOracle = swarmSemanticLoopBlocks;
          for (const [id, cnt] of racerTurnCounts.entries()) {
            racerTurnsAtMicroOracle.set(id, cnt);
          }
          for (const racerId of eligibleRacerIds) {
            const racerSession = activeRacerSessions.get(racerId);
            if (!racerSession) continue;
            try {
              const rIdx = activeRacerIndex.get(racerId) ?? 0;
              const rawAdvance = Math.max(0, (racerTurnCounts.get(racerId) ?? 0) - (microSnapshotTurns.get(racerId) ?? 0));
              const isAgingForRacer = !isWrongFlag && !dropStaleLlmProseOnly && rawAdvance >= 4;
              const freshnessCaveat = isAgingForRacer
                ? `[VERIFY AGAINST YOUR LATEST WORKSPACE STATE — generated while you ran ${rawAdvance} inspection/probe turns]\n`
                : "";
              const roleLine =
                rIdx === 0
                  ? `Warm Racer #1 Focus: execute immediate check #1/#2 directly in your warm workspace before returning to prior threads.`
                  : `Clean Racer #${rIdx + 1} Focus: break out of the shared dead-end via this diagnostic's redirect using the cleanest native tool/probe.`;
              const steerText = dropStaleLlmProseOnly
                ? urgentSubmitPrefix.trim()
                : `${urgentSubmitPrefix}${freshnessCaveat}[MID-RACE ORACLE DIAGNOSTIC via ${res.modelLabel} — EXECUTE CHECKS ON NEXT TURN]\n` +
                  `${res.correction}\n` +
                  `ACTION PROTOCOL:\n` +
                  `1) Call \`submit_flag\` FIRST if any untested grounded candidate is listed above.\n` +
                  `2) Execute ALL concrete inspection/probe checks prescribed above on your VERY NEXT turn before returning to any previous investigation (if a probe script hits a syntax/input error, fix & rerun it cleanly rather than abandoning the lead).\n` +
                  `3) Verify any \`[HYPOTHESIS — UNVERIFIED]\` offset/formula empirically against actual binary/files/output; pivot away ONLY after a clean empirical check genuinely falsifies it.\n` +
                  `${roleLine}`;
              const rShared = activeRacerSharedStates.get(racerId);
              if (rShared) {
                rShared.activeOraclePlan = [
                  rShared.activeOraclePlan?.slice(0, 650),
                  `[MID-RACE DIAGNOSTIC] ${(dropStaleLlmProseOnly ? urgentSubmitPrefix : res.correction).slice(0, 400)}`,
                ]
                  .filter(Boolean)
                  .join("\n\n");
              }
              if (persistedLedgerEntry) {
                memory.markAlertEntrySeen(racerId, persistedLedgerEntry);
              }
              // Non-preemptive delivery for same-tier general Micro-Oracles (never abort an actively streaming
              // worker mid-thought for a same-tier background diagnostic or distiller fallback unless it's a
              // WRONG_FLAG or ignored grounded flag!).
              const isDistillerFallbackReply = (res.modelLabel ?? "").includes("->");
              const avoidPreempt =
                (isAgingForRacer || isSameTierMicro || isDistillerFallbackReply) &&
                !isWrongFlag &&
                ignoredGroundedFlags.length === 0;
              if (!dropStaleLlmProseOnly) {
                const novelTargets = extractNovelMicroOracleTargets(res.correction, racerId);
                if (novelTargets.length > 0) {
                  const priorTraceIds = new Set(
                    repos.toolTraces.listRecentByJob(jobId, 40, racerId).map((t) => t.id),
                  );
                  // Under passive delivery while a prompt turn is already in flight, that turn will finish
                  // and increment turnIndex BEFORE the racer ever sees the message — offset by +1 so the
                  // follow-through check truly waits 2 post-delivery turns!
                  const baseTurn = racerTurnCounts.get(racerId) ?? 0;
                  const effectiveDeliveredTurn =
                    avoidPreempt && racerInPromptCall.get(racerId) ? baseTurn + 1 : baseTurn;
                  microOracleFollowThrough.set(racerId, {
                    deliveredTurn: effectiveDeliveredTurn,
                    priorTraceIds,
                    novelTargets,
                    reminded: false,
                  });
                }
              }
              if (avoidPreempt) {
                enqueueOracleSteer(racerId, racerSession, steerText, false, false);
              } else {
                deliverOrPreemptOracleText(racerId, racerSession, steerText, false);
              }
            } catch {
              // ignore if session just disposed
            }
          }
          eventBus.emit("worker.escalated", {
            jobId,
            workerId: "race_coordinator",
            level: 3,
            action: "frontier_oracle",
            detail: `Mid-race micro-Oracle #${isWrongFlag ? "WF" : midRaceOracleDeliveries} (${res.modelLabel}, $${res.costUsd.toFixed(4)}, ${Math.round(res.elapsedMs / 1000)}s) steered ${eligibleRacerIds.length}/${activeRacerSessions.size} racer(s)${staleSkippedRacers.length > 0 ? ` (skipped ${staleSkippedRacers.length} breakthrough racer)` : ""} on: ${triggerReason.slice(0, 80)}`,
          });
        } else if (!isWrongFlag) {
          // Stamp cooldown on empty/timed-out attempts so 8s poll doesn't fire back-to-back retry bursts
          midRaceOracleAtMs = Date.now();
          eventBus.emit("worker.escalated", {
            jobId,
            workerId: "race_coordinator",
            level: 3,
            action: "frontier_oracle",
            detail: `Mid-race micro-Oracle returned empty (${res.modelLabel ?? "unknown"}, $${res.costUsd.toFixed(4)}, ${Math.round(res.elapsedMs / 1000)}s) on: ${triggerReason.slice(0, 72)}`,
          });
        }
      } catch {
        // Non-fatal; stamp cooldown before retrying on non-WRONG_FLAG triggers
        if (!isWrongFlag) {
          midRaceOracleAtMs = Date.now();
        }
      } finally {
        midRaceOracleInFlight = false;
        const queuedWrongFlag = pendingWrongFlagTrigger;
        if (queuedWrongFlag && !raceExited && !oracle1InFlight && !raceAbort.signal.aborted && !acceptedFlag) {
          pendingWrongFlagTrigger = undefined;
          void maybeTriggerMidRaceOracle(queuedWrongFlag.reason, queuedWrongFlag.opts);
        }
      }
      })();
      midRaceOraclePromise = runMicro;
      await runMicro;
    };

    let wallTimer: NodeJS.Timeout | undefined;
    const armWallTimer = () => {
      if (wallTimer) clearTimeout(wallTimer);
      const remainingMs = Math.max(100, startedAtMs + budget.maxDurationSec * 1000 - Date.now());
      wallTimer = setTimeout(() => {
        timedOut = true;
        raceAbort.abort();
      }, remainingMs);
      wallTimer.unref?.();
    };
    armWallTimer();
    const unsubBudget = control?.onBudgetUpdated(() => armWallTimer());

    const midpointRatio = 0.55;
    const checkMidpointMicroOracle = () => {
      if (raceAbort.signal.aborted || acceptedFlag || hasInteractiveFrontierRacer || oracle1InFlight) return;
      if (midRaceOracleDeliveries >= 2 || midRaceOracleInFlight || midRaceOracleAttempts >= 4) return;
      const now = Date.now();
      const curSharedCount = countPositiveSharedFacts();
      if (curSharedCount > lastSharedFactCount) {
        lastSharedFactCount = curSharedCount;
        lastSharedFactGrowthAtMs = now;
        totalRacerTurnsAtLastGrowth = [...racerTurnCounts.values()].reduce((s, v) => s + v, 0);
      }
      const cooldownMs = midRaceOracleDeliveries > 0 ? 55_000 : 35_000;
      if (midRaceOracleAttempts >= 1 && midRaceOracleAtMs > 0 && now - midRaceOracleAtMs < cooldownMs) return;
      const elapsedSec = (now - startedAtMs) / 1000;
      const raceElapsedSec = (now - raceStartedAtMs) / 1000;
      const sinceOracle1Sec = oracle1ResolvedAtMs > 0 ? (now - oracle1ResolvedAtMs) / 1000 : raceElapsedSec;
      const remainingSec = budget.maxDurationSec - elapsedSec;

      // Trigger A: First midpoint checkpoint (unchanged >= 55% elapsed, >= 40s in Racing, >= 25s post-Oracle #1)
      if (
        midRaceOracleDeliveries === 0 &&
        elapsedSec >= budget.maxDurationSec * midpointRatio &&
        raceElapsedSec >= 40 &&
        sinceOracle1Sec >= 25 &&
        remainingSec >= minMicroOracleRemainingSec
      ) {
        const curTraceCount = repos.toolTraces.countByJob(jobId);
        if (curTraceCount - raceStartTraceCount >= 3) {
          void maybeTriggerMidRaceOracle(
            `Mid-race checkpoint (${Math.round(elapsedSec)}s / ${budget.maxDurationSec}s, ${curTraceCount - raceStartTraceCount} racer traces) without accepted flag`,
          );
          return;
        }
      }

      // Trigger B: Error-free (`rc=0`) Swarm Progress-Stagnation trigger (catches exploratory rabbit holes
      // where both racers run rc=0 scripts with 0 errors, 0 semantic loops, 0 new shared facts, and 0 submit_flag calls!)
      const totalRacerTurnsNow = [...racerTurnCounts.values()].reduce((s, v) => s + v, 0);
      const turnsSinceGrowth = totalRacerTurnsNow - totalRacerTurnsAtLastGrowth;
      const staleDurationSec = (now - Math.max(lastSharedFactGrowthAtMs, midRaceOracleAtMs, lastSubmitFlagAtMs, raceStartedAtMs)) / 1000;
      if (
        raceElapsedSec >= 55 &&
        sinceOracle1Sec >= 35 &&
        remainingSec >= 45 &&
        turnsSinceGrowth >= 6 &&
        staleDurationSec >= 45
      ) {
        void maybeTriggerMidRaceOracle(
          `Swarm rc=0 stagnation: +${turnsSinceGrowth} racer turns / ${Math.round(staleDurationSec)}s with 0 new positive shared facts and ${lastSubmitFlagAtMs > 0 ? "0 recent" : "0"} submit_flag attempts`,
        );
      }
    };

    const midpointTargetMs = Math.max(
      startedAtMs + budget.maxDurationSec * 1000 * midpointRatio - Date.now(),
      raceStartedAtMs + 40_000 - Date.now(),
    );
    const midpointTimer =
      midpointTargetMs > 0
        ? setTimeout(() => checkMidpointMicroOracle(), midpointTargetMs)
        : setTimeout(() => checkMidpointMicroOracle(), 10_000);
    midpointTimer.unref?.();

    // Decoupled timers: 0ms midpoint & rc=0 stagnation check every 8s; 25s async memory checkpoint (zero-cost skip when <3 uncurated).
    const midpointPollInterval = setInterval(() => {
      checkMidpointMicroOracle();
    }, 8_000);
    midpointPollInterval.unref?.();
    const syncInterval = setInterval(() => {
      if (raceAbort.signal.aborted || acceptedFlag) return;
      void memory.flushSharedGroundTruth("racing_checkpoint");
    }, 25_000);
    syncInterval.unref?.();
    const racerSandboxes = new Set<SandboxHandle>();
    const trackSandbox = (sb: SandboxHandle | undefined) => {
      if (sb) racerSandboxes.add(sb);
    };

    const runSingleRacer = async (
      racerIdx: number,
      modelSel: ResolvedModelSelection,
    ): Promise<{ costUsd: number; inputTokens: number; outputTokens: number }> => {
      const workerId = createId("racer");
      if (racerIdx === 0) {
        racer0WorkerId = workerId;
      }
      workerCosts.set(workerId, 0);
      workerInTokens.set(workerId, 0);
      workerOutTokens.set(workerId, 0);
      racerTurnCounts.set(workerId, 0);
      let promotedToFrontier = false;

      let sandbox: SandboxHandle | undefined;
      let swappableSandbox: SwappableSandboxHandle | undefined;
      let isWarmReusedContainer = false;
      let racerSubagentInTokens = 0;
      let racerSubagentOutTokens = 0;
      try {
        if (raceAbort.signal.aborted) {
          return { costUsd: 0, inputTokens: 0, outputTokens: 0 };
        }

        if (racerIdx === 0 && opts.reuseSandboxForFirstRacer && !reusedSandboxClaimed) {
          reusedSandboxClaimed = true;
          isWarmReusedContainer = true;
          swappableSandbox = opts.reuseSandboxForFirstRacer;
          sandbox = swappableSandbox;
          trackSandbox(sandbox);
        } else {
          sandbox = await sandboxProvider.create({
            jobId,
            workerId,
            imageProfile,
            networkMode,
            targetNetworkName: targetHandle?.networkName,
            targetEnv: targetHandle?.env,
          });
          trackSandbox(sandbox);
          if (raceAbort.signal.aborted) {
            return { costUsd: 0, inputTokens: 0, outputTokens: 0 };
          }

          if (prepared.attachmentsDir) {
            await sandbox.uploadDirectory(prepared.attachmentsDir, "/work");
          }
          if (raceAbort.signal.aborted) {
            return { costUsd: 0, inputTokens: 0, outputTokens: 0 };
          }
        }
        const isCleanOrthogonalRacer =
          (racerMode === "flash_swarm" || racerMode === "hybrid_frontier") && racerIdx > 0;
        // Strict clean-room isolation for Clean Racer #2+ in direct Flash Swarm / Anti-Convergence mode:
        // do NOT unpack L0's scripts into `/work/.prior_solver/` (otherwise Clean Racer #2 reads them and
        // repeats L0's exact dead end!). Extract ONLY `/tmp/pwn_env` (binary toolchain) + L0's Ghidra cache.
        const suppressPriorWorkForCleanRoom =
          isCleanOrthogonalRacer && !opts.oracleBrief && !opts.pendingOracle;
        const shouldMountPriorWork =
          !isWarmReusedContainer &&
          !suppressPriorWorkForCleanRoom &&
          Boolean(opts.priorWorkTar && opts.priorWorkTar.length > 0);
        if (shouldMountPriorWork && opts.priorWorkTar) {
          try {
            await sandbox.writeFile("/tmp/_ctf_work_l3.tar.gz", opts.priorWorkTar);
            await sandbox.exec(
              "mkdir -p /work/.prior_solver && tar --no-same-owner -C /work/.prior_solver -xzf /tmp/_ctf_work_l3.tar.gz 2>/dev/null; rc=$?; rm -f /tmp/_ctf_work_l3.tar.gz; if [ \"$rc\" -eq 0 ]; then if [ -d /work/.prior_solver/_tmp/pwn_env ] && [ ! -d /tmp/pwn_env ]; then cp -a /work/.prior_solver/_tmp/pwn_env /tmp/pwn_env 2>/dev/null || true; fi; chmod -R a-w /work/.prior_solver 2>/dev/null || true; fi; exit $rc",
              { timeoutMs: 15_000, signal: raceAbort.signal },
            );
          } catch {
            // Non-fatal on mock sandboxes
          }
        } else if (
          !isWarmReusedContainer &&
          suppressPriorWorkForCleanRoom &&
          opts.priorPwnEnvTar &&
          opts.priorPwnEnvTar.length > 0
        ) {
          // Extract ONLY `/tmp/pwn_env` (patched binary+libc harness) so `/work` stays 100% clean-room
          try {
            await sandbox.writeFile("/tmp/_ctf_pwn_l3.tar.gz", opts.priorPwnEnvTar);
            await sandbox.exec(
              "tar --no-same-owner -C /tmp -xzf /tmp/_ctf_pwn_l3.tar.gz 2>/dev/null; rc=$?; rm -f /tmp/_ctf_pwn_l3.tar.gz; exit $rc",
              { timeoutMs: 10_000, signal: raceAbort.signal },
            );
          } catch {
            // Non-fatal
          }
        }
        // Restore L0's analyzed Ghidra project cache (`/tmp/ghidra_cache`) into non-warm racers so Clean Racer #2
        // skips 25-31s cold `analyzeHeadless -import` while keeping `/work` 100% clean-room, and list any
        // already-mounted exported `.c` files with line counts in the same single exec (0 extra roundtrips).
        const restoredGhidraExports: Array<{ path: string; lines: number }> = [];
        if (!isWarmReusedContainer && opts.priorGhidraCacheTar && opts.priorGhidraCacheTar.length > 0) {
          try {
            await sandbox.writeFile("/tmp/_ctf_ghidra_l3.tar.gz", opts.priorGhidraCacheTar);
            const gUnpackRes = await sandbox.exec(
              "mkdir -p /tmp/ghidra_cache && tar --no-same-owner -C /tmp/ghidra_cache -xzf /tmp/_ctf_ghidra_l3.tar.gz 2>/dev/null; rc=$?; rm -f /tmp/_ctf_ghidra_l3.tar.gz; find /tmp/ghidra_cache -path '*/exports/*' -type f -exec wc -l {} + 2>/dev/null | grep -v ' total$' | sort -nr | head -10; exit $rc",
              { timeoutMs: 12_000, signal: raceAbort.signal },
            );
            for (const ln of (gUnpackRes.stdout ?? "").split("\n")) {
              const m = /^\s*(\d+)\s+(\/tmp\/ghidra_cache\/.+)$/.exec(ln.trim());
              if (m?.[1] && m[2]) {
                restoredGhidraExports.push({ path: m[2].trim(), lines: Number.parseInt(m[1], 10) });
              }
            }
          } catch {
            // Non-fatal
          }
        }
        if (raceAbort.signal.aborted) {
          return { costUsd: 0, inputTokens: 0, outputTokens: 0 };
        }

        const racerSessionDir = join(sessionDir, workerId);
        mkdirSync(racerSessionDir, { recursive: true });
        const sessionManager = SessionManager.create("/work", racerSessionDir);
        const anchorId = sessionManager.appendCustomEntry("ctf_checkpoint", {
          label: "checkpoint:post-recon",
          racerIndex: racerIdx,
        });
        sessionManager.appendLabelChange(anchorId, "checkpoint:post-recon");

        repos.workers.create({
          id: workerId,
          jobId,
          role: "racer",
          modelId: modelSel.label,
          sandboxId: sandbox.id,
          piSessionFile: sessionManager.getSessionFile() ?? join(racerSessionDir, `${workerId}.jsonl`),
          status: "running",
          costUsd: 0,
          turns: 0,
          createdAt: nowIso(),
          updatedAt: nowIso(),
        });

        if (!swappableSandbox) {
          racerSandboxes.delete(sandbox);
          swappableSandbox = new SwappableSandboxHandle(sandbox);
          sandbox = swappableSandbox;
          trackSandbox(sandbox);
        }

        const sharedState = createSharedExtensionState(anchorId, sharedRejectedFlags, sharedHoneypotFlags);
        if (racerIdx === 0) {
          const priorCandsForWarm = getActiveUnrejectedPriorCandidates();
          if (priorCandsForWarm.length > 0) {
            sharedState.observedFlagFirstSeenTurn ??= new Map();
            sharedState.nudgedCandidateFlags ??= new Set();
            sharedState.flagLastNudgedTurn ??= new Map();
            sharedState.flagEscalationLevel ??= new Map();
            sharedState.groundedCandidateMeta ??= new Map();
            for (const c of priorCandsForWarm) {
              if (c.source === "clean_trace") {
                sharedState.observedCleanFlags.set(c.flag, c.traceIds[0] ?? "prior");
              } else {
                sharedState.groundedAssembledFlags ??= new Map();
                sharedState.groundedAssembledFlags.set(c.flag, [...c.traceIds]);
                sharedState.groundedCandidateMeta.set(c.flag, {
                  traceCount: Math.max(1, c.traceIds.length),
                  coverageRatio: c.coverageRatio,
                });
              }
              sharedState.observedFlagFirstSeenTurn.set(c.flag, 0);
              sharedState.nudgedCandidateFlags.add(c.flag);
              sharedState.flagLastNudgedTurn.set(c.flag, 0);
              sharedState.flagEscalationLevel.set(c.flag, 0);
            }
          }
        }
        const upgradeSandbox = createSandboxUpgrader({
          jobId,
          workerId,
          swappable: swappableSandbox,
          sandboxProvider,
          prepared,
          networkMode,
          targetHandle,
          repos,
        });
        let racerSubagentCostUsd = 0;
        const spawnSubagent = createSubagentSpawner({
          jobId,
          parentWorkerId: workerId,
          challenge: spec,
          sandbox: swappableSandbox,
          memory,
          repos,
          eventBus,
          modelPool,
          appConfig,
          budget,
          startedAtMs,
          sessionDir: racerSessionDir,
          cveKb,
          classifyInjection,
          allowedTargetHosts: allowedHosts,
          networkMode,
          targetHandle,
          parentSignal: raceAbort.signal,
          onSubagentCost: (delta, tokens) => {
            racerSubagentCostUsd += delta;
            if (tokens) {
              racerSubagentInTokens += tokens.inputTokens;
              racerSubagentOutTokens += tokens.outputTokens;
              workerInTokens.set(workerId, (workerInTokens.get(workerId) ?? 0) + tokens.inputTokens);
              workerOutTokens.set(workerId, (workerOutTokens.get(workerId) ?? 0) + tokens.outputTokens);
            }
            workerCosts.set(workerId, (workerCosts.get(workerId) ?? 0) + delta);
            opts.onRacerCostUpdate?.(totalRacerAndMicroOracleCost());
          },
        });

        let activeModelSel: ResolvedModelSelection = modelSel;
        let effectiveBaselineThinking: typeof modelSel.thinkingLevel = modelSel.thinkingLevel;
        let restoreRacerThinking: typeof modelSel.thinkingLevel | undefined;
        let unlockToolTurnsRemaining = 0;
        let racerSessionRef: { setThinkingLevel: (level: typeof modelSel.thinkingLevel) => void } | undefined;
        let racerWatchdogRef:
          | {
              updateLimits: (l: {
                maxSingleTurnNoToolMs?: number;
                maxThinkingCharsNoTool?: number;
                firstDeltaTimeoutMs?: number;
                nonLoopCharExtension?: number;
                nonLoopMsExtension?: number;
              }) => void;
              getObservedCharsPerSec?: () => number;
              getLastAbortedThinkingChars?: () => number;
            }
          | undefined;
        let consecutiveRacerWatchdogs = 0;
        let lastRacerAbortWasLoop = false;
        let racerAbortedCheckpoint = racerIdx === 0 ? (opts.l0AbortedCheckpoint ?? "") : "";
        let racerDistilledThisStreak = false;
        let racerHadHighTurn0Attempt = false;
        let racerLastAbortedThinkingChars = 0;
        let racer1DeepContinuationPending = false;
        let frontierWatchdogAborts = 0;
        let frontierConsecutiveErrors = 0;
        let frontierPromotedBaseCostUsd = 0;
        let keepThinkingStripped = false;
        let prevSemanticLoopBlocks = 0;
        let isFrontierRacer =
          isDistinctModelTier(modelSel, stdTierSel) ||
          (racerMode === "hybrid_frontier" && racerIdx === 0) ||
          racerMode === "heterogeneous";
        let activeRacerThinkingLevel: ThinkingLevel = modelSel.thinkingLevel;
        const setRacerThinkingSafe = (
          sess: { setThinkingLevel: (level: ThinkingLevel) => void } | undefined,
          level: ThinkingLevel,
        ) => {
          if (!sess) return;
          try {
            sess.setThinkingLevel(level);
            activeRacerThinkingLevel = level;
          } catch {
            // ignore
          }
        };
        const isStrongWorkerThinking = () =>
          activeRacerThinkingLevel === "high" || activeRacerThinkingLevel === "xhigh";
        const isStrongBaselineThinking = () =>
          effectiveBaselineThinking === "high" || effectiveBaselineThinking === "xhigh";
        const isCryptoMathTask =
          spec.category === "crypto" || reconReport.inferredCategory === "crypto";
        const isHeavyReasoningTask =
          isCryptoMathTask ||
          imageProfile === "ctf-crypto" ||
          reconReport.recommendedImage === "ctf-crypto" ||
          spec.category === "pwn" ||
          spec.category === "rev" ||
          (spec.category as string) === "reverse" ||
          imageProfile === "ctf-rev-pwn";
        const computeRacerTurnLimits = (frontier: boolean, consecutive: number, wasLoop: boolean) => {
          const isUnlock = Boolean(
            restoreRacerThinking === "high" || restoreRacerThinking === "xhigh",
          );
          const remainingWallMs = Math.max(0, startedAtMs + budget.maxDurationSec * 1000 - Date.now());
          // Preserve Racer #1's deep `44k/105s` Turn-0 checkpoint continuation instead of letting `beginPrompt`
          // overwrite it with standard Turn-0 `24k/65s`!
          const useDeepCont =
            racer1DeepContinuationPending && sharedState.turnIndex === 0 && consecutive === 0 && !wasLoop;
          // Pass ONLY `criticalFlagSprintNextTurn` as `endgameSprint` so `computeWatchdogTurnLimits`'s internal
          // `isEndgameWall` handles wall-clock endgame AND preserves `isDeepPostBreakthrough` protection!
          const endgameSprint = Boolean(sharedState.criticalFlagSprintNextTurn);
          return computeWatchdogTurnLimits({
            isStrongThinking: useDeepCont ? true : isStrongWorkerThinking(),
            isStrongBaseline: isStrongBaselineThinking(),
            isFrontier: frontier,
            isHeavyLegacy: isHeavyReasoningTask,
            consecutiveAborts: useDeepCont ? 1 : consecutive,
            lastAbortWasLoop: wasLoop,
            remainingWallMs,
            completedToolTurns: useDeepCont ? 1 : sharedState.turnIndex,
            isUnlockTurn: useDeepCont ? false : isUnlock,
            lastAbortedThinkingChars: racerLastAbortedThinkingChars,
            observedCharsPerSec: racerWatchdogRef?.getObservedCharsPerSec?.() ?? 0,
            endgameSprint,
          });
        };
        const getRacerWatchdogLimits = (frontier: boolean) => {
          const base = computeRacerTurnLimits(frontier, 0, false);
          const rec1 = computeRacerTurnLimits(frontier, 1, false);
          return {
            baseMs: base.maxSingleTurnNoToolMs,
            baseChars: base.maxThinkingCharsNoTool,
            recoveryMs: rec1.maxSingleTurnNoToolMs,
            recoveryChars: rec1.maxThinkingCharsNoTool,
            firstDeltaMs: base.firstDeltaTimeoutMs,
            charExt: base.nonLoopCharExtension,
            msExt: base.nonLoopMsExtension,
          };
        };
        const initialLimits = getRacerWatchdogLimits(isFrontierRacer);
        let racerWatchdogMs = initialLimits.baseMs;
        let racerWatchdogChars = initialLimits.baseChars;
        let racerRecoveryMs = initialLimits.recoveryMs;
        let racerRecoveryChars = initialLimits.recoveryChars;
        let racerFirstDeltaMs = initialLimits.firstDeltaMs;
        let racerCharExt = initialLimits.charExt;
        let racerMsExt = initialLimits.msExt;
        const syncWatchdogLimitsForRole = (frontier: boolean) => {
          const lim = getRacerWatchdogLimits(frontier);
          racerWatchdogMs = lim.baseMs;
          racerWatchdogChars = lim.baseChars;
          racerRecoveryMs = lim.recoveryMs;
          racerRecoveryChars = lim.recoveryChars;
          racerFirstDeltaMs = lim.firstDeltaMs;
          racerCharExt = lim.charExt;
          racerMsExt = lim.msExt;
          activeRacerWatchdogCaps.set(workerId, { baseChars: racerWatchdogChars, recoveryChars: racerRecoveryChars });
          racerWatchdogRef?.updateLimits({
            maxSingleTurnNoToolMs: racerWatchdogMs,
            maxThinkingCharsNoTool: racerWatchdogChars,
            firstDeltaTimeoutMs: racerFirstDeltaMs,
            nonLoopCharExtension: racerCharExt,
            nonLoopMsExtension: racerMsExt,
          });
        };
        const isTargetOfPendingPromotion = () =>
          Boolean(pendingFrontierPromotion && pendingFrontierPromotion.targetWorkerId === workerId);

        const racerLiveTarget = targetHandle
          ? { url: targetHandle.url, host: targetHandle.host, port: targetHandle.port }
          : undefined;
        const extCtx: CtfExtensionContext = {
          jobId,
          workerId,
          challenge: spec,
          liveTarget: racerLiveTarget,
          budget,
          sandbox: swappableSandbox,
          memory,
          repos,
          eventBus,
          cveKb,
          classifyInjection,
          spawnSubagent,
          upgradeSandbox,
          depth: 0,
          networkMode,
          allowedTargetHosts: allowedHosts,
          enableTaintedRollback: true,
          startedAtMs,
          shared: sharedState,
          getCurrentCostUsd: totalCurrentCost,
          verifyFlag: async (flag) => adapter.verifyFlag(prepared, flag),
          onFlagAccepted: (flag) => {
            if (!acceptedFlag) {
              acceptedFlag = flag;
              winningWorkerId = workerId;
              repos.jobs.update(jobId, { status: "solved", acceptedFlag: flag });
              memory.dispose();
              raceAbort.abort();
            }
          },
          onWrongFlag: ({ flag, explanation, reason, hasCloseSelfObservedFlag }) => {
            lastSubmitFlagAtMs = Date.now();
            // Skip burning the single WRONG_FLAG Micro-Oracle slot on 1-4 char transcription typos
            // when guardrails already pointed the worker straight at the closer self-observed flag!
            if (hasCloseSelfObservedFlag) return;
            void maybeTriggerMidRaceOracle(
              `WRONG_FLAG submitted by ${workerId}: '${flag}' (${reason})`,
              {
                focusWorkerId: workerId,
                wrongFlagExplanation: explanation,
                skipFlush: true,
                isWrongFlag: true,
              },
            );
          },
          onTurnEnd: (turnInfo) => {
            racerTurnCounts.set(workerId, sharedState.turnIndex);
            const hadNonEditExecution = turnInfo.toolSignatures.some(
              (s) => !s.startsWith("write(") && !s.startsWith("edit:"),
            );
            if (turnInfo.hadError) {
              racerErrorStreaks.set(workerId, (racerErrorStreaks.get(workerId) ?? 0) + 1);
            } else if (turnInfo.hadConcreteProgress && hadNonEditExecution) {
              // Do NOT wipe error streaks on bare `write`/`edit` turns (prevents `edit -> fail -> edit -> fail` blindness)
              racerErrorStreaks.set(workerId, 0);
            }
            if (sharedState.semanticLoopBlocks > prevSemanticLoopBlocks) {
              swarmSemanticLoopBlocks += sharedState.semanticLoopBlocks - prevSemanticLoopBlocks;
              prevSemanticLoopBlocks = sharedState.semanticLoopBlocks;
            }
            if (turnInfo.toolCount > 0) {
              // Any turn executing a real tool clears consecutive watchdog & Frontier error streaks;
              // always restore `thinkingLevel` once unlock completes (independently of `keepThinkingStripped`).
              consecutiveRacerWatchdogs = 0;
              lastRacerAbortWasLoop = false;
              racerAbortedCheckpoint = "";
              racerDistilledThisStreak = false;
              racerLastAbortedThinkingChars = 0;
              racer1DeepContinuationPending = false;
              racerWatchdogStreaks.set(workerId, 0);
              lastWatchdogSalvage = "";
              frontierConsecutiveErrors = 0;
              racerConsecutiveProviderRetries = 0;
              if (unlockToolTurnsRemaining > 0) {
                unlockToolTurnsRemaining -= 1;
              }
              if (unlockToolTurnsRemaining === 0) {
                if (restoreRacerThinking && racerSessionRef) {
                  const safeRestore =
                    restoreRacerThinking === "off"
                      ? resolveSafeLowThinking(activeModelSel)
                      : restoreRacerThinking;
                  setRacerThinkingSafe(racerSessionRef, safeRestore);
                  restoreRacerThinking = undefined;
                }
                if (!keepThinkingStripped) {
                  sharedState.stripThinkingNextTurn = false;
                }
              }
              // Endgame `"low"`-thinking sprint:
              // - Final `<=35s` (and `>15s`): step down to safe `"low"` for the endgame.
              // - Mid-solve `criticalFlagSprintNextTurn` (with >35s left): step down to safe `"low"` for 1 turn
              //   AND arm `restoreRacerThinking` so `"high"`/`"xhigh"` restores automatically if WRONG_FLAG!
              const remWallSprintMs = Math.max(0, startedAtMs + budget.maxDurationSec * 1000 - Date.now());
              const inFinalWallSprint = sharedState.turnIndex >= 1 && remWallSprintMs > 0 && remWallSprintMs <= 35_000;
              const wantsCriticalSprint = Boolean(sharedState.criticalFlagSprintNextTurn);
              if ((wantsCriticalSprint || inFinalWallSprint) && racerSessionRef && isStrongWorkerThinking()) {
                if (wantsCriticalSprint && !inFinalWallSprint) {
                  if (!restoreRacerThinking) restoreRacerThinking = effectiveBaselineThinking;
                  unlockToolTurnsRemaining = Math.max(unlockToolTurnsRemaining, 1);
                }
                setRacerThinkingSafe(racerSessionRef, resolveSafeLowThinking(activeModelSel));
              }
              // Always re-sync watchdog caps & `activeRacerWatchdogCaps` after every tool turn!
              syncWatchdogLimitsForRole(isFrontierRacer);
              if (sharedState.criticalFlagSprintNextTurn) {
                sharedState.criticalFlagSprintNextTurn = false;
              }
            }

            // Zero-cost 1-shot Micro-Oracle follow-through check: fires at most ONCE at deliveredTurn + 2
            // if the racer ran 2 turns after Micro-Oracle without any clean (rc=0) check on its novel concrete leads.
            const ft = microOracleFollowThrough.get(workerId);
            if (
              ft &&
              !ft.reminded &&
              ft.novelTargets.length > 0 &&
              !acceptedFlag &&
              !sharedState.acceptedFlag &&
              sharedState.turnIndex === ft.deliveredTurn + 2
            ) {
              const postMicroCleanTraces = repos.toolTraces
                .listRecentByJob(jobId, 40, workerId)
                .filter(
                  (t) =>
                    !ft.priorTraceIds.has(t.id) &&
                    t.turnIndex >= ft.deliveredTurn &&
                    t.turnIndex <= ft.deliveredTurn + 2 &&
                    t.exitCode === 0,
                );
              const checkedAnyTarget = postMicroCleanTraces.some((t) => {
                const argsLow = (t.argsJson ?? "").toLowerCase();
                return ft.novelTargets.some((tgt) => argsLow.includes(tgt.toLowerCase()));
              });
              // Suppress nagging follow-through if the worker already executed a clean dynamic verification tool
              // (`gdb_probe`/`http_probe`/`browser_eval`) or inspected a large Ghidra export in this window,
              // preventing an imperfect same-tier Micro-Oracle from dragging a racer off productive dynamic tracing.
              const ranProductiveDynamicCheck = postMicroCleanTraces.some(
                (t) =>
                  t.toolName === "gdb_probe" ||
                  t.toolName === "http_probe" ||
                  t.toolName === "browser_eval" ||
                  (t.toolName === "bash" && /decompile_[A-Za-z0-9_.-]+(?:\.skel)?\.c/.test(t.argsJson ?? "")) ||
                  (t.toolName === "read" && /decompile_[A-Za-z0-9_.-]+(?:\.skel)?\.c/.test(t.argsJson ?? "")) ||
                  (t.toolName === "bash" &&
                    /(?:here\s+is\s+(?:the\s+|your\s+)?flag|\b[A-Za-z][A-Za-z0-9_-]{1,15}\{[^}\s]{4,}\}|congratulations|you\s+win)/i.test(
                      t.rawOutput ?? "",
                    )),
              );
              ft.reminded = true;
              if (!checkedAnyTarget && !ranProductiveDynamicCheck) {
                const liveSess = activeRacerSessions.get(workerId);
                if (liveSess) {
                  enqueueOracleSteer(
                    workerId,
                    liveSess,
                    `[MICRO-ORACLE FOLLOW-THROUGH] You have run 2 turns since the Mid-Race Oracle diagnostic without a clean empirical check on its concrete lead(s) (${ft.novelTargets.map((t) => `\`${t}\``).join(", ")}). ` +
                      `Execute the diagnostic's immediate check cleanly on your NEXT turn before continuing your prior thread.`,
                    false,
                    false,
                  );
                }
              }
            }

            // Adaptive Frontier soft-cap demotion check (keeps per-job spend bounded cleanly)
            if (promotedToFrontier) {
              const frontierDeltaUsd = (workerCosts.get(workerId) ?? 0) - frontierPromotedBaseCostUsd;
              if (frontierDeltaUsd >= maxFrontierRacerDeltaUsd) {
                return {
                  abortReason: `Adaptive Frontier spend soft-cap reached ($${frontierDeltaUsd.toFixed(4)} >= $${maxFrontierRacerDeltaUsd.toFixed(2)})`,
                  trigger: "demote_frontier_racer",
                };
              }
              return undefined;
            }

            // Execute any already-reserved promotion assigned to this worker cleanly at turn boundary
            if (isTargetOfPendingPromotion() && pendingFrontierPromotion) {
              return {
                abortReason: pendingFrontierPromotion.reason,
                trigger: "promote_frontier_racer",
              };
            }

            const thisStreak = racerErrorStreaks.get(workerId) ?? 0;
            const activeIds = [...activeRacerSessions.keys()];
            const allActiveStuck =
              activeIds.length >= 2 &&
              activeIds.every((id) => (racerErrorStreaks.get(id) ?? 0) >= 3);
            const raceElapsedSecNow = (Date.now() - raceStartedAtMs) / 1000;
            const sinceOracle1SecNow =
              oracle1ResolvedAtMs > 0 ? (Date.now() - oracle1ResolvedAtMs) / 1000 : raceElapsedSecNow;

            // Path 2: Oracle #1 hit distiller/raw fallback (strong task-agnostic difficulty signal) + Flash stall
            if (
              adaptiveFrontierEnabled &&
              !hasInteractiveFrontierRacer &&
              oracleUsedFallback &&
              (swarmSemanticLoopBlocks >= 2 ||
                allActiveStuck ||
                thisStreak >= 4 ||
                (raceElapsedSecNow >= 45 &&
                  sharedState.turnIndex >= 4 &&
                  (!resolvedOracleBrief || sinceOracle1SecNow >= 25)))
            ) {
              const reason =
                swarmSemanticLoopBlocks >= 2
                  ? `Oracle #1 fallback + ${swarmSemanticLoopBlocks} semantic loop blocks`
                  : allActiveStuck
                    ? `Oracle #1 fallback + all ${activeIds.length} racers stuck (>=3 errors)`
                    : thisStreak >= 4
                      ? `Oracle #1 fallback + ${workerId} hit ${thisStreak} consecutive error turns`
                      : `Oracle #1 fallback + ${sharedState.turnIndex} Flash turns (${Math.round(raceElapsedSecNow)}s) without flag`;
              if (maybeReserveFrontierPromotion(reason, "fallback_stall", workerId)) {
                if (isTargetOfPendingPromotion()) {
                  return { abortReason: reason, trigger: "promote_frontier_racer" };
                }
                return undefined;
              }
            }

            // Path 3: Post-Mid-Race Micro-Oracle execution stall -> promote warm Racer #1 to interactive Frontier
            if (
              adaptiveFrontierEnabled &&
              !hasInteractiveFrontierRacer &&
              (midRaceOracleSucceeded || wrongFlagOracleSucceeded) &&
              midRaceOracleAtMs > 0
            ) {
              const baseTurns = racerTurnsAtMicroOracle.get(workerId) ?? sharedState.turnIndex;
              const turnsSinceMicro = Math.max(0, sharedState.turnIndex - baseTurns);
              const elapsedSinceMicroMs = Date.now() - midRaceOracleAtMs;
              const newLoopPostMicro = swarmSemanticLoopBlocks > semanticLoopsAtMicroOracle;
              if (
                (turnsSinceMicro >= 5 && elapsedSinceMicroMs >= 45_000 && thisStreak >= 1) ||
                (turnsSinceMicro >= 2 && (thisStreak >= 3 || newLoopPostMicro))
              ) {
                const reason = newLoopPostMicro
                  ? `Post-Micro-Oracle semantic loop block without flag`
                  : thisStreak >= 3
                    ? `Post-Micro-Oracle ${thisStreak} consecutive error turns`
                    : `Post-Micro-Oracle stall (${turnsSinceMicro} turns, ${Math.round(elapsedSinceMicroMs / 1000)}s) without flag`;
                if (maybeReserveFrontierPromotion(reason, "post_micro_stall", workerId)) {
                  if (isTargetOfPendingPromotion()) {
                    return { abortReason: reason, trigger: "promote_frontier_racer" };
                  }
                  return undefined;
                }
              }
            }

            if (
              !hasInteractiveFrontierRacer &&
              midRaceOracleDeliveries < 2 &&
              !midRaceOracleInFlight &&
              midRaceOracleAttempts < 4 &&
              (swarmSemanticLoopBlocks >= 2 || thisStreak >= 5 || allActiveStuck)
            ) {
              void maybeTriggerMidRaceOracle(
                swarmSemanticLoopBlocks >= 2
                  ? `Swarm hit ${swarmSemanticLoopBlocks} semantic loop blocks without flag`
                  : allActiveStuck
                    ? `All ${activeIds.length} active racers hit >=3 consecutive error turns`
                    : `Racer ${workerId} hit ${thisStreak} consecutive error turns without clean progress`,
                { focusWorkerId: workerId },
              );
            }
            return undefined;
          },
        };

        const loader = new DefaultResourceLoader({
          cwd: process.cwd(),
          agentDir: process.cwd(),
          noExtensions: true,
          noSkills: true,
          noPromptTemplates: true,
          noThemes: true,
          noContextFiles: true,
          systemPrompt: SOLVER_SYSTEM_PROMPT,
          extensionFactories: createPhase2ExtensionFactories(extCtx),
        });
        await loader.reload();

        const { session } = await createAgentSession({
          cwd: "/work",
          modelRuntime: modelPool.runtime,
          model: modelSel.model,
          thinkingLevel: modelSel.thinkingLevel,
          noTools: "builtin",
          customTools: createSandboxTools(sandbox, {
            defaultTimeoutSec: Math.min(30, Math.ceil(appConfig.sandbox.limits.defaultExecTimeoutMs / 1000)),
            maxTimeoutSec: Math.max(90, Math.ceil(appConfig.sandbox.limits.defaultExecTimeoutMs / 1000)),
            maxOutputBytes: appConfig.sandbox.limits.maxOutputBytes,
            getRemainingBudgetSec: () => Math.max(0, budget.maxDurationSec - (Date.now() - startedAtMs) / 1000),
            // Keep any active racer responsive while async Oracle #1 streams, on cold blind Turn-0 probes,
            // AND bound Turn 1+ Racing bash timeouts proportionally to remaining wall-clock (25..60s) so one
            // unbenchmarked script never burns 85s / 24% of total job wall in a single timeout!
            getDynamicMaxTimeoutSec: () => {
              if (oracle1InFlight) return 25;
              if (sharedState.turnIndex === 0 && (racerIdx > 0 || (opts.l0ToolTurns ?? 0) === 0)) return 30;
              const remSec = Math.max(0, budget.maxDurationSec - (Date.now() - startedAtMs) / 1000);
              return Math.min(60, Math.max(25, Math.floor(remSec * 0.25)));
            },
          }),
          resourceLoader: loader,
          sessionManager,
          settingsManager: SettingsManager.inMemory({
            steeringMode: "all",
            compaction: buildCompactionSettingsForModels([
              modelSel.model,
              ...modelPool.getFrontierPool().map((s) => s.model),
              stdTierSel.model,
              modelPool.getTier("fast").model,
            ]),
            retry: {
              enabled: true,
              maxRetries: 8,
              baseDelayMs: 2500,
              maxAgentDelayMs: 25_000,
              provider: { maxRetries: 0, maxRetryDelayMs: 0 },
            },
          }),
        });
        racerSessionRef = session;

        const onRaceAbort = () => {
          try {
            void session.abort();
          } catch {
            // ignore
          }
        };
        if (raceAbort.signal.aborted) {
          session.dispose();
          repos.workers.update(workerId, { status: "aborted" });
          return { costUsd: 0, inputTokens: 0, outputTokens: 0 };
        }
        raceAbort.signal.addEventListener("abort", onRaceAbort, { once: true });

        let currentModelLabel = modelSel.label;
        control?.registerWorker({
          workerId,
          role: "racer",
          session,
          sessionManager,
          sandbox: swappableSandbox,
          getModelLabel: () => currentModelLabel,
          setModelLabel: (l) => {
            currentModelLabel = l;
          },
        });

        const unsub = attachSessionStreamEvents({
          session,
          eventBus,
          jobId,
          workerId,
          onStats: (cost) => {
            const curStats = session.getSessionStats();
            workerCosts.set(workerId, cost + racerSubagentCostUsd);
            workerInTokens.set(workerId, (curStats.tokens.input ?? 0) + racerSubagentInTokens);
            workerOutTokens.set(workerId, (curStats.tokens.output ?? 0) + racerSubagentOutTokens);
            opts.onRacerCostUpdate?.(totalRacerAndMicroOracleCost());
          },
        });

        // Attach the shared LLM-only Turn Watchdog to EVERY racer:
        // - flash_swarm: tight fast-iteration ceilings (55s / 9k -> 75s / 13k on recovery)
        // - heterogeneous (frontier): generous 70s / 13k -> 95s / 20k ceilings
        const watchdog = attachLlmTurnWatchdog({
          session,
          maxSingleTurnNoToolMs: racerWatchdogMs,
          maxThinkingCharsNoTool: racerWatchdogChars,
          firstDeltaTimeoutMs: racerFirstDeltaMs,
          nonLoopCharExtension: racerCharExt,
          nonLoopMsExtension: racerMsExt,
          getRemainingWallMs: () => Math.max(0, startedAtMs + budget.maxDurationSec * 1000 - Date.now()),
          shouldSuppress: () => Boolean(raceAbort.signal.aborted || acceptedFlag || sharedState.acceptedFlag || control?.paused),
        });
        racerWatchdogRef = watchdog;

        const applyFrontierPromotion = async (reason: string, salvagedBlock = ""): Promise<boolean> => {
          const claimedPending = pendingFrontierPromotion?.targetWorkerId === workerId;
          if (claimedPending) {
            pendingFrontierPromotion = undefined;
          }
          if (
            !frontierCandidate ||
            promotedToFrontier ||
            frontierPromotedInRace ||
            raceAbort.signal.aborted ||
            acceptedFlag
          ) {
            if (claimedPending && !frontierPromotedInRace) {
              hasInteractiveFrontierRacer = false;
              modelPool.releaseFrontierRacerLease(jobId);
            }
            return false;
          }
          // Claim race-wide promotion synchronously BEFORE any await so concurrent racers can never double-promote
          frontierPromotedInRace = true;
          hasInteractiveFrontierRacer = true;
          await session.waitForIdle().catch(() => {});
          if (raceAbort.signal.aborted || acceptedFlag) {
            modelPool.releaseFrontierRacerLease(jobId);
            return false;
          }
          // Pre-promotion compaction while STILL on cheap Flash slashes cold-cache Frontier Turn-1 input cost!
          try {
            const ctxUsage = session.getContextUsage();
            if (typeof ctxUsage?.tokens === "number" && ctxUsage.tokens >= 40_000) {
              await session.compact();
            }
          } catch {
            // Non-fatal
          }
          if (raceAbort.signal.aborted || acceptedFlag) {
            modelPool.releaseFrontierRacerLease(jobId);
            return false;
          }
          const fromModel = currentModelLabel;
          const safeLevel = capInteractiveFrontierThinking(frontierCandidate, stdTierSel);
          try {
            await session.setModel(frontierCandidate.model);
            setRacerThinkingSafe(session, safeLevel);
          } catch {
            hasInteractiveFrontierRacer = false;
            modelPool.releaseFrontierRacerLease(jobId);
            return false;
          }
          activeModelSel = {
            model: frontierCandidate.model,
            thinkingLevel: safeLevel,
            label: frontierCandidate.label,
          };
          currentModelLabel = frontierCandidate.label;
          isFrontierRacer = true;
          activeRacerIsFrontier.set(workerId, true);
          promotedToFrontier = true;
          effectiveBaselineThinking = safeLevel;
          restoreRacerThinking = undefined;
          consecutiveRacerWatchdogs = 0;
          racerDistilledThisStreak = false;
          racerWatchdogStreaks.set(workerId, 0);
          lastWatchdogSalvage = "";
          frontierWatchdogAborts = 0;
          frontierConsecutiveErrors = 0;
          frontierPromotedBaseCostUsd = workerCosts.get(workerId) ?? 0;
          // Strip old spiraling Flash thinking blocks for Turn 0 only, then restore clean Frontier thinking
          keepThinkingStripped = false;
          sharedState.stripThinkingNextTurn = true;
          unlockToolTurnsRemaining = 1;
          syncWatchdogLimitsForRole(true);
          repos.workers.update(workerId, { modelId: frontierCandidate.label });
          eventBus.emit("worker.model_switched", {
            jobId,
            workerId,
            fromModel,
            toModel: frontierCandidate.label,
            thinkingLevel: safeLevel,
            actor: "adaptive_hybrid",
          });
          eventBus.emit("worker.escalated", {
            jobId,
            workerId,
            level: 3,
            action: "model_upgrade",
            detail: `Adaptive hybrid_frontier promoted ${workerId} (${fromModel} -> ${frontierCandidate.label}, thinking=${safeLevel}, lease=${modelPool.getActiveFrontierRacerLeaseCount()}): ${reason.slice(0, 100)}`,
          });
          const remSecNow = Math.max(0, Math.round(budget.maxDurationSec - (Date.now() - startedAtMs) / 1000));
          nextPrompt =
            `[ADAPTIVE FRONTIER TAKEOVER -> ${frontierCandidate.label}, thinking=${safeLevel}, ~${remSecNow}s left]\n` +
            `Promoted because: ${reason}.${salvagedBlock}` +
            `Critically re-check the key assumption/bug empirically against existing scripts and tool outputs above. ` +
            `Keep internal reasoning concise (<400 words) and emit ONE concrete tool call immediately.`;
          return true;
        };

        const demoteFrontierToFlash = async (reason: string): Promise<void> => {
          if (!promotedToFrontier) return;
          sharedState.stallInterruptReason = undefined;
          sharedState.stallInterruptTrigger = undefined;
          await session.waitForIdle().catch(() => {});
          const fromModel = currentModelLabel;
          const safeFlashLevel =
            stdTierSel.thinkingLevel === "high" || stdTierSel.thinkingLevel === "xhigh"
              ? stdTierSel.thinkingLevel
              : resolveSafeLowThinking(stdTierSel);
          try {
            await session.setModel(stdTierSel.model);
            setRacerThinkingSafe(session, safeFlashLevel);
          } catch {
            // Best effort
          }
          activeModelSel = {
            model: stdTierSel.model,
            thinkingLevel: safeFlashLevel,
            label: stdTierSel.label,
          };
          currentModelLabel = stdTierSel.label;
          isFrontierRacer = false;
          activeRacerIsFrontier.set(workerId, false);
          promotedToFrontier = false;
          frontierPromotedInRace = true;
          // Keep `hasInteractiveFrontierRacer = true` so we never trigger redundant Micro-Oracle right after demotion
          hasInteractiveFrontierRacer = true;
          effectiveBaselineThinking = safeFlashLevel;
          restoreRacerThinking = undefined;
          unlockToolTurnsRemaining = 0;
          sharedState.stripThinkingNextTurn = false;
          sharedState.forceToolChoiceNextTurn = false;
          consecutiveRacerWatchdogs = 0;
          racerDistilledThisStreak = false;
          racerWatchdogStreaks.set(workerId, 0);
          lastWatchdogSalvage = "";
          frontierConsecutiveErrors = 0;
          syncWatchdogLimitsForRole(false);
          modelPool.releaseFrontierRacerLease(jobId);
          repos.workers.update(workerId, { modelId: stdTierSel.label });
          eventBus.emit("worker.model_switched", {
            jobId,
            workerId,
            fromModel,
            toModel: stdTierSel.label,
            thinkingLevel: safeFlashLevel,
            actor: "adaptive_hybrid",
          });
          nextPrompt =
            `[FRONTIER -> FLASH HANDOFF (${reason.slice(0, 120)})] ` +
            `Switched back to ${stdTierSel.label} (thinking=${safeFlashLevel}). Continue executing the verified exploit path empirically via tools.`;
        };

        let nextPrompt = "";
        let lastWatchdogSalvage = "";
        let rollbacks = 0;
        let watchdogRecoveries = 0;
        let racerEarlyGiveupNudges = 0;
        let racerProviderRetries = 0;
        let racerConsecutiveProviderRetries = 0;
        let racerContentFilterRecoveries = 0;
        let awaitedAsyncOracleOnce = false;

        try {
          // Container + session are now fully pre-booted in parallel (`0ms` boot latency once Oracle #1 resolves!).
          // Clean-room racers (`racerIdx > 0`) and low-code watchdog-spiral racers wait briefly for Oracle #1 so
          // their Turn-0 gets pristine blueprint salience without spiraling blind, while active warm Racer #1 starts immediately.
          const shouldWaitForOracle1 = Boolean(
            oracle1InFlight &&
              opts.pendingOracle &&
              (opts.pendingOracle.waitForBeforeTurn0 ||
                (opts.pendingOracle.waitCleanRacersForOracle !== false && racerIdx > 0)),
          );
          // Clean-room racers (`racerIdx > 0`) wait briefly for Oracle #1 OR our fast 6-12s Anti-Convergence Pivot Brief
          // (bounded at 14s AFTER container boot in parallel!) so they launch with a genuine orthogonal hypothesis!
          if (shouldWaitForOracle1) {
            const remMsForPark = Math.max(0, startedAtMs + budget.maxDurationSec * 1000 - Date.now());
            const maxParkMs = Math.min(45_000, Math.max(15_000, Math.floor(remMsForPark * 0.25)));
            await awaitOracle1OrAbort(maxParkMs);
            if (raceAbort.signal.aborted || acceptedFlag || sharedState.acceptedFlag) {
              repos.workers.update(workerId, { status: "aborted" });
              session.dispose();
              return { costUsd: 0, inputTokens: 0, outputTokens: 0 };
            }
          } else if (racerIdx > 0 && antiConvergenceInFlight) {
            const remMsForAntiConv = Math.max(0, startedAtMs + budget.maxDurationSec * 1000 - Date.now());
            const remRatioForAntiConv =
              budget.maxDurationSec > 0 ? remMsForAntiConv / (budget.maxDurationSec * 1000) : 0;
            // Never stall Clean Racer #2 when <30% wall-clock remains; slim router finishes in ~4-10s!
            const maxAntiConvWaitMs =
              remRatioForAntiConv >= 0.30
                ? Math.min(10_000, Math.max(5_000, Math.floor(remMsForAntiConv * 0.07)))
                : 0;
            if (maxAntiConvWaitMs > 0) {
              await awaitAntiConvergenceOrAbort(maxAntiConvWaitMs);
            }
            if (raceAbort.signal.aborted || acceptedFlag || sharedState.acceptedFlag) {
              repos.workers.update(workerId, { status: "aborted" });
              session.dispose();
              return { costUsd: 0, inputTokens: 0, outputTokens: 0 };
            }
          }

          // Clean-room decontamination: Warm Racer #1 inherits L0's worker-private scopes + scripts;
          // Clean Racer #2+ receives ONLY `shared_ground_truth` (Phase-0 recon, shared breakthroughs, WRONG_FLAGs)
          // so L0's private exploratory rabbit holes never anchor Clean Racer #2!
          const priorWorkerScopes = repos.workers
            .listByJob(jobId)
            .filter((w) => w.id !== workerId && w.role === "solver")
            .map((w) => `worker:${w.id}` as const);
          const handoffScopes: Array<"shared_ground_truth" | `worker:${string}`> = isCleanOrthogonalRacer
            ? ["shared_ground_truth"]
            : ["shared_ground_truth", ...priorWorkerScopes];
          const briefAtTurn0 = resolvedOracleBrief;
          if (briefAtTurn0) {
            oracle1DeliveredWorkers.add(workerId);
          }
          const briefTokenCap = briefAtTurn0 ? 650 : isCleanOrthogonalRacer ? 850 : 1200;
          const deterministicBrief = memory.ledger.renderDeterministicBrief(jobId, handoffScopes, briefTokenCap, {
            excludeInferred: Boolean(briefAtTurn0) || isCleanOrthogonalRacer,
            excludeTopics: briefAtTurn0 || oracle1InFlight ? ["oracle:diagnosis"] : undefined,
          });
          const persistedBrief = repos.memory.getBrief(jobId, "shared_ground_truth");
          const initialBrief =
            Boolean(briefAtTurn0) ||
            isCleanOrthogonalRacer ||
            priorWorkerScopes.length > 0 ||
            !persistedBrief?.markdown ||
            persistedBrief.revision <= 1
              ? deterministicBrief || persistedBrief?.markdown || ""
              : persistedBrief.markdown;

          // Mark pre-race ledger entries seen for this racer since they are already embedded in `initialBrief`;
          // subsequent live peer discoveries, WRONG_FLAG alerts, and mid-race Oracle corrections will stream automatically.
          memory.markCurrentAlertsSeen(workerId);

          const antiConvAtTurn0 = !briefAtTurn0 ? resolvedAntiConvergenceBrief : undefined;
          const activePriorCandidatesAtTurn0 = getActiveUnrejectedPriorCandidates();
          const antiConvSection = (() => {
            if (briefAtTurn0) return "";
            const detPriorFlags = activePriorCandidatesAtTurn0.map((c) => c.flag);
            const httpMatrixCompact = buildTestedHttpProbeMatrix(repos, jobId, {
              maxOutcomeRows: 6,
              maxChars: 700,
            });
            const httpMatrixBlock = httpMatrixCompact
              ? `\n### Tested vs. Untested HTTP Probe Axes (Do NOT Re-Sweep Saturated Axes)\n${httpMatrixCompact}\n`
              : "";
            if (
              racerIdx === 0 &&
              antiConvAtTurn0 &&
              !antiConvDeliveredWorkers.has(workerId) &&
              (antiConvAtTurn0.racer1Fix || detPriorFlags.length > 0)
            ) {
              antiConvDeliveredWorkers.add(workerId);
              const noFlagTestedYet = sharedRejectedFlags.size === 0;
              const lines = [
                `## [ANTI-CONVERGENCE DIAGNOSTIC FOR WARM RACER #1]`,
                detPriorFlags.length > 0
                  ? `- **Untested Empirical Recoveries in L0 Traces (TEST VIA zero-cost \`submit_flag\` FIRST)**: ${detPriorFlags.join(" | ")}`
                  : "",
                antiConvAtTurn0.racer1Fix ? `- **Immediate Action**: ${antiConvAtTurn0.racer1Fix}` : "",
                noFlagTestedYet && detPriorFlags.length > 0
                  ? `- **Hypothesized Prior Stall Cause (verify untested recoveries above via \`submit_flag\` FIRST)**: ${antiConvAtTurn0.l0Trap}`
                  : `- **Prior Solver Blind Spot**: ${antiConvAtTurn0.l0Trap}`,
              ].filter(Boolean);
              return `${lines.join("\n")}${httpMatrixBlock}\n`;
            }
            if (!isCleanOrthogonalRacer) {
              return httpMatrixBlock ? `${httpMatrixBlock}\n` : "";
            }
            if (antiConvAtTurn0) {
              antiConvDeliveredWorkers.add(workerId);
              const lines = [
                `## Anti-Convergence Orthogonal Pivot Brief (Clean Racer #${racerIdx + 1})`,
                `- **Prior Solver Blind Spot**: ${antiConvAtTurn0.l0Trap}`,
                detPriorFlags.length > 0
                  ? `- **Untested Grounded Candidate(s) in L0 Traces**: ${detPriorFlags.join(" | ")} (test via \`submit_flag\` if empirically valid!)`
                  : "",
                antiConvAtTurn0.forbiddenMethods.length > 0
                  ? `- **Already Tried by L0 (Warm Racer #1 owns these — prefer a different hypothesis first)**: ${antiConvAtTurn0.forbiddenMethods.join("; ")}`
                  : "",
                `- **Your Assigned Orthogonal Plan — ${antiConvAtTurn0.racer2Plan.title}**: ${antiConvAtTurn0.racer2Plan.angle}`,
                antiConvAtTurn0.racer2Plan.step1Probe && antiConvAtTurn0.racer2Plan.step1Probe !== antiConvAtTurn0.racer2Plan.angle
                  ? `- **Immediate Turn-1 Empirical Probe**: ${antiConvAtTurn0.racer2Plan.step1Probe}`
                  : "",
                `- **Verification Signal**: ${antiConvAtTurn0.racer2Plan.verifyCheck}`,
              ].filter(Boolean);
              return `${lines.join("\n")}${httpMatrixBlock}\n`;
            }
            if (resolvedDeterministicDeadEnd && resolvedDeterministicDeadEnd.l0Turns > 0 && !oracle1InFlight) {
              return `${resolvedDeterministicDeadEnd.markdown}${httpMatrixBlock}\n`;
            }
            return httpMatrixBlock ? `${httpMatrixBlock}\n` : "";
          })();
          const inspectedCoverageAtTurn0 =
            priorWorkerScopes.length > 0
              ? buildInspectedArtifactsSummary(
                  repos,
                  jobId,
                  imageProfile === "ctf-rev-pwn" || spec.category === "rev" || (spec.category as string) === "reverse" || spec.category === "pwn",
                  { cleanRoom: isCleanOrthogonalRacer },
                )
              : "";
          const cleanRoomReDeanchorNote =
            isCleanOrthogonalRacer &&
            inspectedCoverageAtTurn0 &&
            /Large Ghidra exports partially read|Ghidra auto-exports NOT YET INSPECTED/i.test(inspectedCoverageAtTurn0) &&
            /Dynamic binary probes: \d+ live runs, [01] gdb_probe/i.test(inspectedCoverageAtTurn0)
              ? `\n### Clean-Room RE De-Anchoring Mandate\n` +
                `The prior solver left large decompiled dispatcher code mostly unread with minimal dynamic debugger traces. ` +
                `Treat any prior static-table/encoding hypotheses as UNVERIFIED: on Turn 1, inspect the compact \`.handlers.txt\` / \`.tables.json\` / \`.skel.c\` exports directly OR run \`gdb_probe(action='trace')\` on a top comparator / I/O call-site VA (\`start_after_bp='*0x...'\`) listed above!\n`
              : "";
          const coverageHeader = isCleanOrthogonalRacer
            ? `### Prior Solver Coverage Gaps (0ms Ground Truth — Inspect Unread/Needed Files Directly)`
            : `### Prior Solver Artifact & Coverage Summary (0ms Ground Truth — Do NOT Repeat Already-Read Files)`;
          const coverageSection = inspectedCoverageAtTurn0
            ? `\n${coverageHeader}\n${inspectedCoverageAtTurn0}\n${cleanRoomReDeanchorNote}`
            : "";
          const oracleSection = briefAtTurn0
            ? `${formatOraclePlanForRacer(briefAtTurn0, racerIdx)}${coverageSection}\n\n`
            : `${antiConvSection}${coverageSection}`;
          if (briefAtTurn0) {
            sharedState.activeOraclePlan = formatOraclePlanForRacer(briefAtTurn0, racerIdx).slice(0, 1000);
          } else if (antiConvSection) {
            sharedState.activeOraclePlan = antiConvSection.slice(0, 1000);
          }
          // Inline priority-budgeted original challenge source snippets (`<= 7.5KB`) from Oracle #1 into
          // racers' initial context so BOTH single-file AND multi-file challenges (e.g. Spring/Web repos)
          // skip redundant Turn-0..N `cat`/`ls` re-reads (fixes the old all-or-nothing `<= 5.5KB` drop cliff!).
          const inlineSourceSection = (() => {
            const raw = resolvedOracleSourceSnippets?.trim();
            if (!raw) return "";
            const INLINE_MAX = 7_500;
            if (raw.length <= INLINE_MAX) {
              return `\n\n## Original Workspace Source (Pre-Loaded — Skip Redundant Read)\n${raw}`;
            }
            // Split strictly on `harvestWorkspaceSourceSnippets` section headers (sorted Tier 0 -> 3)
            const sections = raw
              .split(/(?=^=== (?:Workspace Files|\/work\/[^\n]+) ===\s*$)/m)
              .filter((s) => s.trim().length > 0);
            const kept: string[] = [];
            const omittedHeaders: string[] = [];
            let used = 0;
            for (const sec of sections) {
              const header = sec.split("\n", 1)[0]?.trim() ?? "section";
              if (used + sec.length <= INLINE_MAX) {
                kept.push(sec.trimEnd());
                used += sec.length + 2;
              } else if (INLINE_MAX - used >= 700) {
                const room = INLINE_MAX - used - 90;
                kept.push(`${sec.slice(0, room).trimEnd()}\n... [truncated for prompt budget; use read() for rest]`);
                used = INLINE_MAX;
              } else {
                omittedHeaders.push(header.replace(/^===\s*|\s*===$/g, ""));
              }
            }
            const body = kept.length > 0 ? kept.join("\n\n") : raw.slice(0, INLINE_MAX);
            const omittedNote =
              omittedHeaders.length > 0
                ? `\n\n_Additional files omitted for budget (use \`read\` if needed): ${omittedHeaders.slice(0, 12).join(", ")}${omittedHeaders.length > 12 ? ` (+${omittedHeaders.length - 12} more)` : ""}_`
                : "";
            return `\n\n## Original Workspace Source (Priority-Budgeted Pre-Load — Skip Redundant Read)\n${body}${omittedNote}`;
          })();
          // Hand warm Racer #1 compact L0 scripts + high-signal traces; NEVER dump raw L0 failed scripts/stdout
          // into Clean Racer #2+ (avoids pink-elephant cognitive anchoring; Clean Racer #2 gets the structured
          // Anti-Convergence Pivot Brief / abstract dead-end fingerprint above!).
          const priorTracesSection =
            racerIdx === 0 && priorWorkerScopes.length > 0 && (racerMode === "hybrid_frontier" || racerMode === "flash_swarm")
              ? (() => {
                  const isHybrid = racerMode === "hybrid_frontier";
                  const scripts = harvestWorkerLatestScripts(repos, jobId, undefined, isHybrid ? 3_200 : 2_600);
                  const priorPrioIds = activePriorCandidatesAtTurn0.flatMap((c) => c.traceIds);
                  const digest = harvestRecentTraces(
                    repos,
                    jobId,
                    isHybrid ? 4_800 : 3_600,
                    undefined,
                    priorPrioIds,
                  );
                  const blocks: string[] = [];
                  if (scripts) {
                    blocks.push(
                      `## Prior Solver Script(s) (Run the latest prior script directly FIRST to observe its live output/error before rewriting from scratch)\n${scripts}`,
                    );
                  }
                  if (digest) blocks.push(`## Prior Solver High-Signal Tool Outputs (Empirical Evidence — Verify & Fix Root Bug)\n${digest}`);
                  return blocks.length > 0 ? `\n\n${blocks.join("\n\n")}` : "";
                })()
              : "";
          const hasActualPriorL0Work =
            Boolean(opts.priorWorkTar && opts.priorWorkTar.length > 0) || Boolean(priorTracesSection);
          const isZeroToolL0Bootstrap = Boolean(
            priorWorkerScopes.length > 0 && opts.l0ToolTurns === 0 && !briefAtTurn0,
          );
          // Asymmetric Post-0-Tool Racing Bootstrap:
          // - Racer #1 (`racerIdx === 0`) when L0 produced a distilled checkpoint: stay at baseline `high`
          //   thinking with L0's Anti-Amnesia checkpoint & deep `44k/105s` cap so it finishes deriving/coding
          //   without re-proving L0's ruled-out paths!
          // - Racer #2 (`racerIdx > 0`), or Racer #1 without a checkpoint: launch in fast empirical-probe unlock
          //   (`low`, `forceToolChoiceNextTurn=true`) with a compact closing probe directive so real I/O hits
          //   `shared_ground_truth` within 5-15s!
          const useRacer1DeepCheckpointContinuation = Boolean(
            (isZeroToolL0Bootstrap || (opts.l0EscalatedFromWatchdog && (opts.l0ToolTurns ?? 0) <= 2 && !briefAtTurn0)) &&
              racerIdx === 0 &&
              opts.l0AbortedCheckpoint &&
              isStrongBaselineThinking(),
          );
          const isWatchdogWarmBootstrap = Boolean(
            opts.l0EscalatedFromWatchdog &&
              (opts.l0ToolTurns ?? 0) <= 2 &&
              !briefAtTurn0 &&
              !useRacer1DeepCheckpointContinuation,
          );
          const useTurn0BootstrapUnlock =
            (isZeroToolL0Bootstrap && !useRacer1DeepCheckpointContinuation) || isWatchdogWarmBootstrap;
          const fallbackRoleAngles = [
            racerMode === "hybrid_frontier"
              ? `You are Frontier Lead Racer #1 (${modelSel.label}, thinking=${modelSel.thinkingLevel}): the faster solver stalled or failed. Keep initial reasoning brief and emit a concrete tool call IMMEDIATELY on Turn 1 (never spend >30s reasoning in your head without calling tools). Critically verify the actual source/binary/target empirically, fix the root bug, and submit the verified flag.`
              : isCryptoMathTask
                ? hasActualPriorL0Work
                  ? `You are Swarm Worker #1 (${modelSel.label}, thinking=${modelSel.thinkingLevel}): refine any existing solver harness in \`/work\`, verify your primary algebraic/reduction attack on a fast scaled-down toy instance with an \`assert\` if non-trivial, then scale to the live target or challenge ciphertext.`
                  : `You are Swarm Worker #1 (${modelSel.label}, thinking=${modelSel.thinkingLevel}): immediately probe the live target or local parameters via a compact script, verify your primary algebraic/reduction attack on a fast scaled-down toy instance with an \`assert\` if non-trivial, then scale to recover the flag.`
                : `You are Swarm Worker #1 (${modelSel.label}, thinking=${modelSel.thinkingLevel}): keep Turn-1 reasoning brief (<300 words) and emit ONE concrete empirical tool call immediately; if L0's traces already hit a dead-end wall (e.g. uniform 403/404 across one probe family), immediately test an orthogonal protocol/representation layer rather than re-simulating L0's failing layer in your head.`,
            isCryptoMathTask
              ? `You are Swarm Worker #2 (${modelSel.label}, thinking=${modelSel.thinkingLevel}): start completely FRESH on an ORTHOGONAL mathematical attack family (e.g., SMT/Z3, meet-in-the-middle, lattice/LLL/Babai, chosen-ciphertext/oracle queries, or statistical/crib cryptanalysis) — test a quick local verifier before scaling to the live target or challenge ciphertext.`
              : `You are Swarm Worker #2 (${modelSel.label}, thinking=${modelSel.thinkingLevel}): start completely FRESH on an ORTHOGONAL attack surface / bug class — avoid repeating dead ends tried by the prior solver.`,
            `You are Swarm Worker #3 (${modelSel.label}, thinking=${modelSel.thinkingLevel}): take an independent deep-analysis / automation angle (e.g., symbolic/algebraic solver, decompilation/binary trace, protocol/edge-case fuzzing, or parallel \`spawn_subagent\` fan-out).`,
          ];
          const racerDiversityNote = useTurn0BootstrapUnlock
            ? racerIdx > 0
              ? `\n\n_Swarm Assignment: You are Clean Swarm Worker #${racerIdx + 1} (${modelSel.label}) — pursue an orthogonal angle rather than repeating the prior solver's path. Verified ground-truth facts from peers arrive automatically via [MEMORY AGENT UPDATE]._`
              : `\n\n_Swarm Assignment: You are Swarm Worker #${racerIdx + 1} (${modelSel.label}). Verified ground-truth facts from peers arrive automatically via [MEMORY AGENT UPDATE]._`
            : racerMode === "flash_swarm" || racerMode === "hybrid_frontier"
              ? `\n\n_Swarm Assignment: ${fallbackRoleAngles[racerIdx % fallbackRoleAngles.length]} Verified ground-truth facts from peers arrive automatically via [MEMORY AGENT UPDATE]._`
              : racerIdx === 0
                ? ""
                : `\n\n_Note: You are Racing Worker #${racerIdx + 1} (${modelSel.label}) running in your own isolated container. Verified ground-truth discoveries from peers arrive automatically via [MEMORY AGENT UPDATE]; pursue an independent, creative angle._`;

          const restoredGhidraNote =
            restoredGhidraExports.length > 0
              ? ` Pre-analyzed Ghidra cache & exported pseudo-C files are already mounted (0ms grep/sed/read; run \`tail -n 45 <file>\` for the structural outline on >250L files): ${restoredGhidraExports
                  .slice(0, 6)
                  .map((e) => `\`${e.path}\` (${e.lines}L)`)
                  .join(", ")}.`
              : "";
          const priorFilesNote =
            isWarmReusedContainer && hasActualPriorL0Work
              ? `\n\n_Note: You inherited the prior solver's warm container — all files/scripts already created in \`/work\` and \`/tmp\` (plus Ghidra cache) are live in place._`
              : shouldMountPriorWork && (!isCleanOrthogonalRacer || oracleSection.includes(".prior_solver"))
                ? `\n\n_Note: Scripts/files created by the prior solver are preserved read-only at \`/work/.prior_solver/\` for reference.${restoredGhidraNote}_`
                : isCleanOrthogonalRacer
                  ? `\n\n_Note: You are running in a CLEAN isolated container starting strictly from the original unextracted \`/work\` attachments (prior solver scripts are NOT mounted here — do NOT \`cat\`/\`read\` prior scripts; any unpacked subdirs mentioned in shared ledger notes were created in another container and must be extracted locally first if needed).${restoredGhidraNote}_`
                  : restoredGhidraNote
                    ? `\n\n_Note:${restoredGhidraNote}_`
                    : "";
          const provisionalOracleNote =
            !briefAtTurn0 && oracle1InFlight
              ? `\n\n_Note: Senior Architect Oracle #1 is streaming an orthogonal blueprint in parallel and will inject automatically once ready. Keep initial reasoning brief (<250 words) and run a concrete empirical tool call immediately._`
              : "";
          const useCryptoPhase1 =
            isCryptoMathTask &&
            Boolean(targetHandle) &&
            !priorTracesSection &&
            !briefAtTurn0 &&
            Boolean(resolvedOracleSourceSnippets?.trim());
          const priorFlagTopBanner =
            racerIdx === 0 && activePriorCandidatesAtTurn0.length > 0
              ? `[PRIORITY TURN-1 ACTION — UNTESTED EMPIRICALLY GROUNDED FLAG FROM PRIOR SOLVER]\n` +
                `The prior solver empirically derived unsubmitted candidate flag(s) grounded in clean tool traces: ${activePriorCandidatesAtTurn0
                  .slice(0, 2)
                  .map((c) => `\`${c.flag}\` (${c.traceIds.map((id) => `#${id}`).join(", ") || c.source})`)
                  .join(", ")}. ` +
                `MANDATORY FIRST ACTION ON TURN 1: Call \`submit_flag\` on \`${activePriorCandidatesAtTurn0[0]!.flag}\` verbatim immediately (zero-cost and non-destructive; optionally in parallel with another tool) BEFORE hunting auxiliary files or rewriting scripts!\n\n`
              : "";
          const bootstrapSuffix = useRacer1DeepCheckpointContinuation
            ? `\n\n[CUMULATIVE ANTI-AMNESIA CHECKPOINT FROM PRIOR SOLVER — DO NOT RE-DERIVE RULED-OUT PATHS]\n` +
              `${opts.l0AbortedCheckpoint!.trim()}\n\n` +
              `Continue directly from the highest-leverage untested idea above in \`high\` thinking: write & run ONE concrete verification/exploit script via \`write\`/\`bash\` or \`http_probe\` before the ~105s / ~44k char cutoff.`
            : useTurn0BootstrapUnlock
              ? (() => {
                  const toolHint = priorFlagTopBanner
                    ? `\`submit_flag\` on \`${activePriorCandidatesAtTurn0[0]!.flag}\` FIRST (optionally paired with a quick empirical probe)`
                    : targetHandle?.url
                      ? "`http_probe` (with `diff_from_first=true`) or a <=20-line `bash`/`write` script"
                      : "a <=20-line `bash`/`write` empirical probe script (e.g. connect once with `timeout=5` or run a tiny local toy instance)";
                  const stallDesc =
                    (opts.l0ToolTurns ?? 0) > 0
                      ? `Prior solver hit a reasoning watchdog abort after ${opts.l0ToolTurns} tool turn(s).`
                      : `Prior solver stalled in pure reasoning without completing a tool call.`;
                  const capStr = isStrongBaselineThinking() ? "~60s / ~24k" : "~45s / ~11k";
                  return (
                    `\n\n[EMPIRICAL BOOTSTRAP — TURN 1] ${stallDesc} ` +
                    `DO NOT derive the full solution in your head on Turn 1. Hard cutoff armed (${capStr} thinking chars): in <120 words of reasoning, immediately emit ONLY a minimal empirical observation harness (${toolHint}) and save full derivation for Turn 2+ with real stdout.`
                  );
                })()
              : "";
          if (useRacer1DeepCheckpointContinuation) {
            // Give Racer #1 immediate deep `high`-thinking headroom (44k/105s) on Turn 0 from L0's checkpoint!
            racer1DeepContinuationPending = true;
            sharedState.forceToolChoiceNextTurn = true;
            syncWatchdogLimitsForRole(isFrontierRacer);
          } else if (useTurn0BootstrapUnlock) {
            // Arm a 1-turn post-spiral safe `low` empirical unlock (`tool_choice="required"`) that restores
            // full `high` thinking automatically right after Turn 0's tool call finishes!
            if (!restoreRacerThinking) restoreRacerThinking = effectiveBaselineThinking;
            unlockToolTurnsRemaining = 1;
            sharedState.forceToolChoiceNextTurn = true;
            setRacerThinkingSafe(session, resolveSafeLowThinking(activeModelSel));
            syncWatchdogLimitsForRole(isFrontierRacer);
          }
          // Place Oracle blueprint BEFORE Living Memory Brief, and for Warm Racer #1 place L0's empirical
          // scripts/traces BEFORE raw original source so breakthroughs aren't buried under cold source dumps;
          // keep `[EMPIRICAL BOOTSTRAP — TURN 1]` at the VERY END (suffix) for maximal recency salience!
          const orderedContextSections =
            racerIdx === 0
              ? `${priorTracesSection}${inlineSourceSection}`
              : `${inlineSourceSection}${priorTracesSection}`;
          nextPrompt = `${priorFlagTopBanner}${buildInitialUserPrompt(spec, reconReport.summary, `${oracleSection}${initialBrief}`, targetHandle, undefined, { cryptoMathPhase1: useCryptoPhase1, webInteractivePhase1: Boolean(targetHandle?.url && !isHeavyReasoningTask), imageProfile: sandbox.imageProfile })}${priorFilesNote}${provisionalOracleNote}${orderedContextSections}${racerDiversityNote}${bootstrapSuffix}`;

          // Register in `activeRacerSessions` RIGHT AFTER Turn-0 `nextPrompt` assembly so async Oracle #1 steering
          // never fires prematurely before Turn-0 or double-delivers a blueprint already embedded above.
          activeRacerSessions.set(workerId, session);
          activeRacerSharedStates.set(workerId, sharedState);
          activeRacerWatchdogCaps.set(workerId, { baseChars: racerWatchdogChars, recoveryChars: racerRecoveryChars });
          activeRacerIndex.set(workerId, racerIdx);
          activeRacerIsFrontier.set(workerId, isFrontierRacer);
          activeRacerWatchdogs.set(workerId, watchdog);
          racerWatchdogStreaks.set(workerId, 0);
          racerInPromptCall.set(workerId, false);

          while (!raceAbort.signal.aborted && !acceptedFlag && !sharedState.acceptedFlag) {
            if (control?.paused) {
              repos.workers.update(workerId, { status: "paused" });
              await control.waitIfPaused();
              if (raceAbort.signal.aborted) break;
              repos.workers.update(workerId, { status: "running" });
            }

            const pendingSteerTop = inFlightOracleSteers.get(workerId);
            if (pendingSteerTop) {
              await pendingSteerTop;
              if (raceAbort.signal.aborted || acceptedFlag || sharedState.acceptedFlag) break;
            }
            const idleOracle = pendingIdleOraclePrompt.get(workerId);
            if (idleOracle) {
              pendingIdleOraclePrompt.delete(workerId);
              oracle1DeliveredWorkers.add(workerId);
              lastWatchdogSalvage = "";
              nextPrompt = `${idleOracle}\n\n${nextPrompt}`;
            }

            const msgCountBefore = session.state.messages.length;
            const turnLimits = computeRacerTurnLimits(
              isFrontierRacer,
              consecutiveRacerWatchdogs,
              lastRacerAbortWasLoop,
            );
            const promptGuard = watchdog.beginPrompt({
              maxSingleTurnNoToolMs: turnLimits.maxSingleTurnNoToolMs,
              maxThinkingCharsNoTool: turnLimits.maxThinkingCharsNoTool,
              firstDeltaTimeoutMs: turnLimits.firstDeltaTimeoutMs,
              nonLoopCharExtension: turnLimits.nonLoopCharExtension,
              nonLoopMsExtension: turnLimits.nonLoopMsExtension,
            });
            let promptThrew = false;
            const prevWasWatchdogPrompt = nextPrompt.trimStart().startsWith("[TURN WATCHDOG]");
            racerInWatchdogPrompt.set(workerId, prevWasWatchdogPrompt);
            racerInPromptCall.set(workerId, true);
            try {
              const promptRes = await raceWithHardAbort(session.prompt(nextPrompt), {
                signal: raceAbort.signal,
                abortGraceMs: 8_000,
                onAbort: () => {
                  try {
                    void session.abort();
                  } catch {
                    // ignore
                  }
                },
              });
              if (promptRes.forcedAbort) {
                break;
              }
            } catch (err) {
              sharedState.forceToolChoiceNextTurn = false;
              if (
                !raceAbort.signal.aborted &&
                !acceptedFlag &&
                !preemptedForOracleWorkers.has(workerId) &&
                !watchdog.didFire() &&
                !sharedState.pendingRollback &&
                !sharedState.stallInterruptReason &&
                !control?.paused &&
                !control?.hasPendingAction(workerId)
              ) {
                const errText = err instanceof Error ? err.message : String(err);
                if (isContentFilterProviderError(errText) && racerContentFilterRecoveries < 2) {
                  racerContentFilterRecoveries += 1;
                  const cfRes = await recoverFromContentFilterReset({
                    session,
                    sessionManager,
                    sharedState,
                    anchorId,
                    jobId,
                    workerId,
                    spec,
                    memory,
                    liveTarget: racerLiveTarget,
                  });
                  if (cfRes.recovered) {
                    lastWatchdogSalvage = "";
                    nextPrompt = cfRes.nextPrompt;
                    promptThrew = true;
                  } else if (promotedToFrontier) {
                    promptThrew = true;
                    await demoteFrontierToFlash(`content filter error: ${errText}`);
                  } else {
                    throw err;
                  }
                } else if (
                  isTransientProviderError(errText) &&
                  racerConsecutiveProviderRetries < 5 &&
                  racerProviderRetries < 8
                ) {
                  if (promotedToFrontier) {
                    frontierConsecutiveErrors += 1;
                    if (frontierConsecutiveErrors >= 2) {
                      promptThrew = true;
                      await demoteFrontierToFlash(`provider error: ${errText}`);
                    }
                  }
                  if (!promptThrew) {
                    racerProviderRetries += 1;
                    racerConsecutiveProviderRetries += 1;
                    await session.waitForIdle().catch(() => {});
                    const isTruncArgs = isTruncatedToolArgsError(errText);
                    const backoffMs = isTruncArgs
                      ? Math.min(4_000, 1_500 * racerConsecutiveProviderRetries)
                      : Math.min(12_000, 3_000 * racerConsecutiveProviderRetries);
                    const slept = await sleepWithAbort(backoffMs, [
                      raceAbort.signal,
                    ]);
                    if (!slept || raceAbort.signal.aborted || acceptedFlag || sharedState.acceptedFlag) {
                      break;
                    }
                    const userMsgPushed = session.state.messages
                      .slice(msgCountBefore)
                      .some((m) => m?.role === "user");
                    if (userMsgPushed) {
                      const compactHint = isTruncArgs
                        ? " Keep tool arguments compact; use write() for multi-line scripts instead of large inline bash arguments."
                        : "";
                      nextPrompt = `[API RETRY] Previous API call hit a transient network/provider error (${errText.slice(0, 120)}).${compactHint} Continue executing your assigned exploit plan empirically right now.`;
                    }
                    promptThrew = true;
                  }
                } else if (promotedToFrontier) {
                  promptThrew = true;
                  await demoteFrontierToFlash(`provider error: ${errText}`);
                } else {
                  throw err;
                }
              }
            } finally {
              racerInPromptCall.set(workerId, false);
              racerInWatchdogPrompt.set(workerId, false);
              clearPreemptPulseTimer(workerId);
              clearDeferredPreemptWatcher(workerId);
              promptGuard.stopTimer();
            }
            if (promptThrew) {
              continue;
            }

            if (raceAbort.signal.aborted || acceptedFlag || sharedState.acceptedFlag) {
              break;
            }

            // Non-penalizing preemption: Oracle #1 or Micro-Oracle interrupted a stuck pure-thinking turn early
            // (defer to actionable tainted rollback first if a hostile injection fired on the same turn; idle prompt remains queued).
            const wasPreemptedForOracle = preemptedForOracleWorkers.delete(workerId);
            const hasActionableRollback = Boolean(sharedState.pendingRollback && rollbacks < 3);
            if (wasPreemptedForOracle && !hasActionableRollback) {
              await session.waitForIdle().catch(() => {});
              sharedState.stallInterruptReason = undefined;
              sharedState.stallInterruptTrigger = undefined;
              const pendingSteerAfterPreempt = inFlightOracleSteers.get(workerId);
              if (pendingSteerAfterPreempt) {
                await pendingSteerAfterPreempt;
              }
              // Preserve any queued `custom` messages (e.g. `memory_alert` sent via `pi.sendMessage`) across
              // `session.clearQueue()`, which calls `agent.clearAllQueues()` while returning only string user inputs!
              const customQueued =
                session.pendingMessageCount > 0
                  ? session.agent.peekQueuedMessages().filter((m) => m && m.role === "custom")
                  : [];
              const poppedQueues =
                session.pendingMessageCount > 0
                  ? session.clearQueue()
                  : { steering: [], followUp: [] };
              for (const cm of customQueued) {
                session.agent.steer(cm);
              }
              const idleOracleText = pendingIdleOraclePrompt.get(workerId);
              pendingIdleOraclePrompt.delete(workerId);
              const combinedParts = [
                ...poppedQueues.steering,
                ...poppedQueues.followUp,
                ...(idleOracleText ? [idleOracleText] : []),
              ]
                .map((s) => s.trim())
                .filter(Boolean);
              const dedupedParts = [...new Set(combinedParts)];
              const arrivedOracle = dedupedParts.join("\n\n");
              const freshTail = watchdog.getLastThinkingTail(1_200, msgCountBefore);
              const carryPriorWatchdogSalvage =
                prevWasWatchdogPrompt && !watchdog.getCurrentTurnStats().promptSawToolExec
                  ? lastWatchdogSalvage
                  : "";
              const carryCheckpoint = racerAbortedCheckpoint
                ? `\n[CUMULATIVE ANTI-AMNESIA CHECKPOINT — DO NOT RE-DERIVE RULED-OUT PATHS]\n${racerAbortedCheckpoint}\n`
                : "";
              const salvagedBlock =
                consecutiveRacerWatchdogs >= 3
                  ? carryCheckpoint
                  : `${carryCheckpoint}${formatThinkingSalvageBlock(freshTail) || formatThinkingSalvageBlock(carryPriorWatchdogSalvage)}`;
              const armPreemptUnlockTurn = () => {
                // Only step down into unlock mode when preempting an ALREADY-spiraling or post-watchdog turn
                // (never downgrade a healthy 0-abort Turn-0 racer when Anti-Convergence arrives early!).
                if (prevWasWatchdogPrompt || consecutiveRacerWatchdogs >= 1) {
                  sharedState.forceToolChoiceNextTurn = true;
                  if (!restoreRacerThinking) restoreRacerThinking = effectiveBaselineThinking;
                  unlockToolTurnsRemaining = Math.max(unlockToolTurnsRemaining, 1);
                  setRacerThinkingSafe(session, resolveSafeLowThinking(activeModelSel));
                }
              };
              if (arrivedOracle) {
                lastWatchdogSalvage = "";
                armPreemptUnlockTurn();
                // If abort fired during async `_preparePrompt()` before `runAgentLoop` pushed the non-watchdog
                // `nextPrompt` (e.g. Turn-0 initial challenge prompt), preserve `nextPrompt` below Oracle!
                const pushedUserMsg = session.state.messages
                  .slice(msgCountBefore)
                  .some((m) => m && m.role === "user");
                if (!pushedUserMsg && !prevWasWatchdogPrompt) {
                  nextPrompt = `${arrivedOracle}\n\n${nextPrompt}`;
                } else {
                  nextPrompt = `${arrivedOracle}${salvagedBlock}\nAct on this guidance immediately with ONE concise empirical tool call (keep reasoning <250 words).`;
                }
                continue;
              }
              // Deferred preemption race safeguard: if Pi already drained and committed the Oracle steer
              // into `session.state.messages` right as `abort()` landed (`arrivedOracle === ""`), never fall
              // through to `break` and silently kill the racer!
              const newMsgsAfterPreempt = session.state.messages.slice(msgCountBefore) as Array<{
                role?: string;
                stopReason?: string;
              }>;
              const lastNewAsst = [...newMsgsAfterPreempt].reverse().find((m) => m?.role === "assistant");
              if (lastNewAsst?.stopReason === "aborted") {
                lastWatchdogSalvage = "";
                armPreemptUnlockTurn();
                nextPrompt = `Continue executing the architect guidance above immediately with ONE concise tool call.${salvagedBlock}`;
                continue;
              }
            }

            if (
              sharedState.lastTurnFailedToolChoiceRequired &&
              !watchdog.didFire() &&
              !sharedState.pendingRollback &&
              !sharedState.stallInterruptReason &&
              !control?.hasPendingAction(workerId)
            ) {
              sharedState.lastTurnFailedToolChoiceRequired = false;
              await session.waitForIdle().catch(() => {});
              continue;
            }

            const resolvedProviderErr = watchdog.getResolvedProviderError(msgCountBefore);
            const isContentFilterErr = isContentFilterProviderError(resolvedProviderErr);
            if (
              isContentFilterErr &&
              !watchdog.didFire() &&
              !sharedState.pendingRollback &&
              !sharedState.stallInterruptReason &&
              !control?.hasPendingAction(workerId) &&
              racerContentFilterRecoveries < 2
            ) {
              racerContentFilterRecoveries += 1;
              const cfRes = await recoverFromContentFilterReset({
                session,
                sessionManager,
                sharedState,
                anchorId,
                jobId,
                workerId,
                spec,
                memory,
                liveTarget: racerLiveTarget,
              });
              if (cfRes.recovered) {
                lastWatchdogSalvage = "";
                nextPrompt = cfRes.nextPrompt;
                continue;
              }
            }
            const isTransientProviderErr = isTransientProviderError(resolvedProviderErr);
            if (
              promotedToFrontier &&
              resolvedProviderErr &&
              !watchdog.didFire() &&
              !sharedState.pendingRollback &&
              !sharedState.stallInterruptReason &&
              !control?.hasPendingAction(workerId)
            ) {
              frontierConsecutiveErrors += 1;
              if (
                !isTransientProviderErr ||
                frontierConsecutiveErrors >= 2 ||
                racerConsecutiveProviderRetries >= 5 ||
                racerProviderRetries >= 8
              ) {
                await demoteFrontierToFlash(resolvedProviderErr);
                continue;
              }
            }
            if (
              isTransientProviderErr &&
              resolvedProviderErr &&
              !watchdog.didFire() &&
              !sharedState.pendingRollback &&
              !sharedState.stallInterruptReason &&
              !control?.hasPendingAction(workerId) &&
              racerConsecutiveProviderRetries < 5 &&
              racerProviderRetries < 8
            ) {
              racerProviderRetries += 1;
              racerConsecutiveProviderRetries += 1;
              await session.waitForIdle().catch(() => {});
              const isTruncArgs = isTruncatedToolArgsError(resolvedProviderErr);
              const backoffMs = isTruncArgs
                ? Math.min(4_000, 1_500 * racerConsecutiveProviderRetries)
                : Math.min(12_000, 3_000 * racerConsecutiveProviderRetries);
              const slept = await sleepWithAbort(backoffMs, [
                raceAbort.signal,
              ]);
              if (!slept || raceAbort.signal.aborted || acceptedFlag || sharedState.acceptedFlag) break;
              // Guard against duplicating the Turn-0 prompt when Pi already pushed the user message before failing,
              // while preserving unpushed Turn-0/Oracle prompts when failure occurred pre-push!
              const userMsgPushed = session.state.messages
                .slice(msgCountBefore)
                .some((m) => m?.role === "user");
              if (userMsgPushed) {
                const compactHint = isTruncArgs
                  ? " Keep tool arguments compact; use write() for multi-line scripts instead of large inline bash arguments."
                  : "";
                nextPrompt = `[API RETRY] Previous API call hit a transient error (${resolvedProviderErr.slice(0, 120)}).${compactHint} Continue executing your assigned exploit plan empirically right now.`;
              }
              continue;
            }

            const racerLengthNoTool =
              !watchdog.didFire() && watchdog.wasLengthTruncatedNoTool(msgCountBefore);
            const racerWatchdogTripped =
              !wasPreemptedForOracle &&
              !hasActionableRollback &&
              (watchdog.didFire() || racerLengthNoTool);
            if (racerWatchdogTripped) {
              // Update streak synchronously BEFORE `await session.waitForIdle()` so peers never observe a stale 0-streak
              watchdogRecoveries += 1;
              consecutiveRacerWatchdogs += 1;
              lastRacerAbortWasLoop = watchdog.getReason() === "thinking_loop";
              racerWatchdogStreaks.set(workerId, consecutiveRacerWatchdogs);
              racerWatchdogTotalAborts.set(workerId, (racerWatchdogTotalAborts.get(workerId) ?? 0) + 1);
              swarmWatchdogAborts += 1;
              await session.waitForIdle().catch(() => {});
              const pendingSteerOnWd = inFlightOracleSteers.get(workerId);
              if (pendingSteerOnWd) {
                await pendingSteerOnWd;
              }
              sharedState.stallInterruptReason = undefined;
              sharedState.stallInterruptTrigger = undefined;
              sharedState.pendingRollback = undefined;
              const salvagedBlock = lastRacerAbortWasLoop
                ? ""
                : formatThinkingSalvageBlock(watchdog.getLastThinkingTail(2_400, msgCountBefore));
              const compactSalvage = lastRacerAbortWasLoop
                ? ""
                : watchdog.getLastThinkingTail(1_200, msgCountBefore);
              if (compactSalvage) {
                lastWatchdogSalvage = compactSalvage;
              }
              racer1DeepContinuationPending = false;
              const abortedRacerDraft = lastRacerAbortWasLoop
                ? ""
                : watchdog.getLastThinkingDraft(msgCountBefore);
              racerLastAbortedThinkingChars = Math.max(
                watchdog.getLastAbortedThinkingChars(),
                abortedRacerDraft.length,
              );
              const otherUnparkedIds = [...activeRacerSessions.keys()].filter(
                (id) => id !== workerId && !parkedAwaitingOracleWorkers.has(id),
              );
              let hasHealthyPeerForCap = false;
              if (sharedState.turnIndex === 0 && isStrongWorkerThinking()) {
                racerHadHighTurn0Attempt = true;
              }
              const turn0NeedsHighBudgetFirst =
                sharedState.turnIndex === 0 && isStrongBaselineThinking() && !racerHadHighTurn0Attempt;
              if (promotedToFrontier) {
                frontierWatchdogAborts += 1;
                if (frontierWatchdogAborts >= 3) {
                  await demoteFrontierToFlash(`hit ${frontierWatchdogAborts} Frontier watchdog aborts`);
                  nextPrompt = `${nextPrompt}${salvagedBlock}`;
                  continue;
                }
              } else {
                // Path 1: Repeated Flash thinking spiral -> promote warm Racer #1 to interactive Frontier
                // (replaces redundant Micro-Oracle; falls back to Micro-Oracle if fleet lease is busy).
                if (isTargetOfPendingPromotion() && pendingFrontierPromotion) {
                  if (await applyFrontierPromotion(pendingFrontierPromotion.reason, salvagedBlock)) {
                    continue;
                  }
                } else if (
                  swarmWatchdogAborts >= 2 ||
                  (racerIdx === 0 && watchdogRecoveries >= 2)
                ) {
                  const spiralReason = `Swarm hit ${swarmWatchdogAborts} thinking/no-tool watchdog aborts without flag`;
                  if (maybeReserveFrontierPromotion(spiralReason, "spiral", workerId)) {
                    if (isTargetOfPendingPromotion()) {
                      if (await applyFrontierPromotion(spiralReason, salvagedBlock)) {
                        continue;
                      }
                    }
                  } else if (
                    !hasInteractiveFrontierRacer &&
                    midRaceOracleDeliveries < 2 &&
                    !midRaceOracleInFlight &&
                    midRaceOracleAttempts < 4
                  ) {
                    void maybeTriggerMidRaceOracle(spiralReason, { focusWorkerId: workerId });
                  }
                }
                // Evict chronically spiraling Flash racer ONLY when another unparked peer is proven healthier:
                // - `hasHealthyPeer` requires at least 1 completed empirical turn AND 0 watchdog streak!
                // - Non-lead (`racerIdx > 0`): evict at >= 3 consecutive spirals if another peer has >=1 turn or lower streak
                // - Lead (`racerIdx === 0`): evict at >= 4 consecutive spirals ONLY if another peer is proven healthy
                const isPeerProvenActive = (id: string): boolean => {
                  const turns = racerTurnCounts.get(id) ?? 0;
                  const errStreak = racerErrorStreaks.get(id) ?? 0;
                  if (errStreak > 0) return false;
                  const st = activeRacerWatchdogs.get(id)?.getCurrentTurnStats();
                  // Peer already burning deep no-tool thinking (>=14k) is NOT safely healthy for eviction!
                  if (st && !st.hasToolCall && st.inFlightToolCalls === 0 && st.thinkingChars >= 14_000) {
                    return false;
                  }
                  if (turns >= 2) return true;
                  const totalAborts = racerWatchdogTotalAborts.get(id) ?? 0;
                  if (turns >= 1 && totalAborts === 0) return true;
                  return Boolean(st && totalAborts === 0 && (st.inFlightToolCalls > 0 || st.hasToolCall));
                };
                const hasHealthyPeer = otherUnparkedIds.some(
                  (id) =>
                    isPeerProvenActive(id) &&
                    (racerWatchdogStreaks.get(id) ?? 0) === 0 &&
                    !activeRacerWatchdogs.get(id)?.didFire(),
                );
                hasHealthyPeerForCap = hasHealthyPeer;
                const remSecForEvict = budget.maxDurationSec - (Date.now() - startedAtMs) / 1000;
                const minEvictRemSec = Math.min(45, budget.maxDurationSec * 0.15);
                const hasUnreadOracleSteer =
                  pendingIdleOraclePrompt.has(workerId) ||
                  session.getSteeringMessages().some(isOracleSteerText);
                const shouldEvictFlashSpiral =
                  !isFrontierRacer &&
                  !isTargetOfPendingPromotion() &&
                  !hasUnreadOracleSteer &&
                  !turn0NeedsHighBudgetFirst &&
                  remSecForEvict >= minEvictRemSec &&
                  hasHealthyPeer &&
                  ((racerIdx > 0 && consecutiveRacerWatchdogs >= 3) ||
                    (racerIdx === 0 && consecutiveRacerWatchdogs >= 4));
                if (shouldEvictFlashSpiral) {
                  break;
                }
              }
              const remTimeForSurvivorSec = budget.maxDurationSec - (Date.now() - startedAtMs) / 1000;
              const remCostForSurvivorRatio =
                budget.maxCostUsd > 0 ? (budget.maxCostUsd - totalCurrentCost()) / budget.maxCostUsd : 1;
              const isLastAliveWithBudget =
                otherUnparkedIds.length === 0 && remTimeForSurvivorSec >= 35 && remCostForSurvivorRatio >= 0.1;
              const noHealthyPeerWithBudget =
                !hasHealthyPeerForCap && remTimeForSurvivorSec >= 35 && remCostForSurvivorRatio >= 0.1;
              // Bounded survivor caps: never prematurely kill a racer at 5 aborts when NO peer is healthy and
              // >=35s of wall budget remains — keep climbing the monotonic ladder up to wall/cost budget!
              const maxWatchdogRecoveries = isLastAliveWithBudget || noHealthyPeerWithBudget ? 14 : 10;
              const maxTurn0Recoveries = isLastAliveWithBudget || noHealthyPeerWithBudget ? 8 : 5;
              const maxConsecutiveWatchdogs = isLastAliveWithBudget || noHealthyPeerWithBudget ? 8 : 5;
              if (
                watchdogRecoveries >= maxWatchdogRecoveries ||
                consecutiveRacerWatchdogs >= maxConsecutiveWatchdogs ||
                (sharedState.turnIndex === 0 && watchdogRecoveries >= maxTurn0Recoveries)
              ) {
                break;
              }
              // Anti-Amnesia Checkpoint Distiller: compress long non-looping interrupted thinking into a
              // <=160-word grounded checkpoint (`fast` tier, strictly `low` thinking, <=7s), skipping low-unlock
              // Turn-0 aborts <28k AND capping at <=1 LLM distillation per consecutive abort streak to cut
              // synchronous dead-air by ~70%!
              let racerCheckpointUpdatedThisTurn = false;
              const skipTurn0LowUnlockDistill =
                sharedState.turnIndex === 0 &&
                !isStrongWorkerThinking() &&
                racerLastAbortedThinkingChars < 28_000;
              if (
                !lastRacerAbortWasLoop &&
                !racerDistilledThisStreak &&
                !skipTurn0LowUnlockDistill &&
                racerLastAbortedThinkingChars >= 18_000 &&
                abortedRacerDraft.length >= 4_000 &&
                !raceAbort.signal.aborted &&
                !acceptedFlag &&
                remTimeForSurvivorSec >= 25
              ) {
                racerDistilledThisStreak = true;
                const distRes = await distillAbortedThinkingCheckpoint({
                  modelPool,
                  abortedThinkingDraft: abortedRacerDraft,
                  priorCheckpoint: racerAbortedCheckpoint || undefined,
                  category: spec.category,
                  timeoutMs: 7_000,
                  signal: raceAbort.signal,
                });
                midRaceOracleCostUsd += distRes.costUsd;
                midRaceOracleInTokens += distRes.inputTokens;
                midRaceOracleOutTokens += distRes.outputTokens;
                if (!raceExited) {
                  opts.onRacerCostUpdate?.(totalRacerAndMicroOracleCost());
                }
                if (!distRes.usedFallback && distRes.checkpoint) {
                  racerAbortedCheckpoint = distRes.checkpoint;
                  racerCheckpointUpdatedThisTurn = true;
                }
              }
              // Permanently step down baseline from "medium" -> "low" after 2 watchdog aborts so legacy medium
              // racers never bounce back into spirals (never permanently downgrade explicit `high` baseline!).
              if (watchdogRecoveries >= 2 && effectiveBaselineThinking === "medium") {
                effectiveBaselineThinking = "low";
              }
              if (!isFrontierRacer && !isStrongBaselineThinking() && watchdogRecoveries >= 2) {
                // Sticky thinking-strip strictly on legacy low-tier Flash racers after 2 total spirals
                keepThinkingStripped = true;
              }
              // Mid-solve strong-thinking (`high`/`xhigh`) workers STAY at `high` on Abort #1 (`stepDownThreshold = 2`)
              // to eliminate the `34k -> 24k` regression cliff; NEVER promote `low -> high` during final <=35s endgame!
              const inEndgameWallNow = sharedState.turnIndex >= 1 && remTimeForSurvivorSec <= 35;
              const stepDownThreshold =
                isStrongBaselineThinking() && sharedState.turnIndex > 0 && !lastRacerAbortWasLoop ? 2 : 1;
              if (inEndgameWallNow) {
                restoreRacerThinking = undefined;
                unlockToolTurnsRemaining = 0;
                sharedState.forceToolChoiceNextTurn = true;
                setRacerThinkingSafe(session, resolveSafeLowThinking(activeModelSel));
              } else if (
                (isLastAliveWithBudget || noHealthyPeerWithBudget || turn0NeedsHighBudgetFirst) &&
                consecutiveRacerWatchdogs >= 3 &&
                isStrongBaselineThinking() &&
                !lastRacerAbortWasLoop
              ) {
                restoreRacerThinking = undefined;
                unlockToolTurnsRemaining = 0;
                sharedState.stripThinkingNextTurn = true;
                sharedState.forceToolChoiceNextTurn = true;
                setRacerThinkingSafe(session, effectiveBaselineThinking);
              } else if (consecutiveRacerWatchdogs >= stepDownThreshold || Boolean(restoreRacerThinking)) {
                if (!restoreRacerThinking) restoreRacerThinking = effectiveBaselineThinking;
                unlockToolTurnsRemaining = Math.max(
                  unlockToolTurnsRemaining,
                  isStrongBaselineThinking() ? 1 : 2,
                );
                sharedState.forceToolChoiceNextTurn = true;
                setRacerThinkingSafe(session, resolveSafeLowThinking(activeModelSel));
              } else {
                sharedState.forceToolChoiceNextTurn = true;
                if (effectiveBaselineThinking !== activeRacerThinkingLevel && !restoreRacerThinking) {
                  setRacerThinkingSafe(session, effectiveBaselineThinking);
                }
              }
              const nextRacerRecLimits = computeRacerTurnLimits(
                isFrontierRacer,
                consecutiveRacerWatchdogs,
                lastRacerAbortWasLoop,
              );
              if (nextRacerRecLimits.stripThinkingNextTurn || keepThinkingStripped) {
                sharedState.stripThinkingNextTurn = true;
              }
              // De-stack queued steering/idle Oracle prompts on watchdog recovery so a worker never
              // receives 3 stacked user messages simultaneously; preserve Oracle #1 / Micro-Oracle blueprints
              // ahead of shorter reminders, and ALWAYS place `[TURN WATCHDOG]` FIRST so prefix invariants hold!
              const queuedCustomOnWd =
                session.pendingMessageCount > 0
                  ? session.agent.peekQueuedMessages().filter((m) => m && m.role === "custom")
                  : [];
              const poppedOnWd =
                session.pendingMessageCount > 0 ? session.clearQueue() : { steering: [], followUp: [] };
              for (const cm of queuedCustomOnWd) {
                session.agent.steer(cm);
              }
              const idleOnWd = pendingIdleOraclePrompt.get(workerId);
              pendingIdleOraclePrompt.delete(workerId);
              const queuedCandidatesOnWd = [
                ...poppedOnWd.steering,
                ...poppedOnWd.followUp,
                ...(idleOnWd ? [idleOnWd] : []),
              ]
                .map((s) => s.trim())
                .filter(Boolean);
              const oracleCandidateOnWd = [...queuedCandidatesOnWd]
                .reverse()
                .find((s) => /\[(?:ASYNC ORACLE|EARLY L0 SNAPSHOT|ORACLE|MID-RACE ORACLE|ANTI-CONVERGENCE|URGENT SUBMIT DIRECTIVE|SENIOR ARCHITECT|OPERATOR)/i.test(s));
              const latestQueuedDiag = oracleCandidateOnWd ?? queuedCandidatesOnWd.slice(-1)[0];
              const diagCap = oracleCandidateOnWd ? 3_200 : 1_400;

              const activeLimits = watchdog.getActiveLimits();
              const detail =
                watchdog.getReason() === "thinking_loop"
                  ? `entered a repetitive reasoning loop without a tool call`
                  : racerLengthNoTool || watchdog.getReason() === "thinking_spiral"
                    ? `exceeded ${activeLimits.maxThinkingCharsNoTool} thinking chars without a tool call`
                    : `exceeded ${Math.round(activeLimits.maxSingleTurnNoToolMs / 1000)}s without executing a tool`;
              // Use fresh distilled Anti-Amnesia checkpoint when updated this turn, AND ALWAYS preserve a compact
              // `~550c` verbatim concluding tail on Turn 1+ even when distilled so a distiller summary can NEVER
              // wipe a last-second breakthrough right before interrupt!
              const effectiveSalvageCap =
                lastRacerAbortWasLoop || sharedState.turnIndex === 0
                  ? 0
                  : racerCheckpointUpdatedThisTurn
                    ? 550
                    : Math.max(nextRacerRecLimits.salvageMaxChars, 1_400);
              const racerSalvageText =
                effectiveSalvageCap > 0
                  ? watchdog.getLastThinkingTail(effectiveSalvageCap, msgCountBefore)
                  : "";
              const recBasePrompt = buildWatchdogRecoveryPrompt({
                detail,
                salvageText: racerSalvageText,
                checkpointBlock: lastRacerAbortWasLoop ? undefined : (racerAbortedCheckpoint || undefined),
                consecutiveAborts: consecutiveRacerWatchdogs,
                isLoop: lastRacerAbortWasLoop,
                target: racerLiveTarget,
                completedToolTurns: sharedState.turnIndex,
                hardCapHint: {
                  chars: nextRacerRecLimits.maxThinkingCharsNoTool,
                  sec: nextRacerRecLimits.maxSingleTurnNoToolMs / 1000,
                },
              });
              nextPrompt = latestQueuedDiag
                ? `${recBasePrompt}\n\n${latestQueuedDiag.slice(0, diagCap)}`
                : recBasePrompt;
              continue;
            }
            consecutiveRacerWatchdogs = 0;
            lastRacerAbortWasLoop = false;
            racerDistilledThisStreak = false;
            racerWatchdogStreaks.set(workerId, 0);
            lastWatchdogSalvage = "";
            if (unlockToolTurnsRemaining === 0) {
              if (restoreRacerThinking) {
                const safeRestore =
                  restoreRacerThinking === "off"
                    ? resolveSafeLowThinking(activeModelSel)
                    : restoreRacerThinking;
                setRacerThinkingSafe(session, safeRestore);
                restoreRacerThinking = undefined;
              }
              if (!keepThinkingStripped) {
                sharedState.stripThinkingNextTurn = false;
              }
            }

            // Always drain & clear `stallInterruptReason`/`stallInterruptTrigger` so guardrails-verify never jams tool calls
            const pendingInterruptTrigger = sharedState.stallInterruptTrigger;
            const pendingInterruptReason = sharedState.stallInterruptReason;
            sharedState.stallInterruptReason = undefined;
            sharedState.stallInterruptTrigger = undefined;
            if (
              (pendingInterruptTrigger === "promote_frontier_racer" || isTargetOfPendingPromotion()) &&
              !promotedToFrontier
            ) {
              const reason = pendingFrontierPromotion?.reason ?? pendingInterruptReason ?? "adaptive promotion";
              if (await applyFrontierPromotion(reason)) {
                continue;
              }
              if (pendingInterruptTrigger === "promote_frontier_racer" && !raceAbort.signal.aborted && !acceptedFlag) {
                nextPrompt =
                  `[CONTINUE ON ${currentModelLabel}] Adaptive promotion unavailable; keep testing your assigned exploit plan empirically via tools right now.`;
                continue;
              }
            } else if (pendingInterruptTrigger === "demote_frontier_racer" && promotedToFrontier) {
              await demoteFrontierToFlash(pendingInterruptReason ?? "spend soft-cap");
              continue;
            }

            const pendingAction = control?.shiftPendingAction(workerId);
            if (pendingAction) {
              await session.waitForIdle().catch(() => {});
              if (pendingAction.type === "switch_model") {
                const fromModel = currentModelLabel;
                const safeOpThinking =
                  pendingAction.selection.thinkingLevel === "off"
                    ? resolveSafeLowThinking(pendingAction.selection)
                    : pendingAction.selection.thinkingLevel;
                await session.setModel(pendingAction.selection.model);
                setRacerThinkingSafe(session, safeOpThinking);
                activeModelSel = { ...pendingAction.selection, thinkingLevel: safeOpThinking };
                currentModelLabel = pendingAction.selection.label;
                isFrontierRacer = isDistinctModelTier(pendingAction.selection, stdTierSel);
                activeRacerIsFrontier.set(workerId, isFrontierRacer);
                if (isFrontierRacer) {
                  hasInteractiveFrontierRacer = true;
                } else if (promotedToFrontier) {
                  promotedToFrontier = false;
                  modelPool.releaseFrontierRacerLease(jobId);
                }
                effectiveBaselineThinking = safeOpThinking;
                restoreRacerThinking = undefined;
                unlockToolTurnsRemaining = 0;
                syncWatchdogLimitsForRole(isFrontierRacer);
                repos.workers.update(workerId, { modelId: pendingAction.selection.label });
                eventBus.emit("worker.model_switched", {
                  jobId,
                  workerId,
                  fromModel,
                  toModel: pendingAction.selection.label,
                  thinkingLevel: safeOpThinking,
                  actor: pendingAction.actor,
                });
                nextPrompt = `[OPERATOR MODEL SWITCH] Model switched to ${pendingAction.selection.label}. Continue solving empirically.`;
                lastWatchdogSalvage = "";
                continue;
              }
              if (pendingAction.type === "branch_and_retry") {
                const abandonedLeafId = sessionManager.getLeafId() ?? undefined;
                const { brief } = await memory.flushAndRenderCleanRoomBrief(
                  workerId,
                  pendingAction.guidance || "operator_branch_retry",
                  abandonedLeafId,
                );
                const resolvedTarget =
                  pendingAction.targetNodeId && sessionManager.getEntry(pendingAction.targetNodeId)
                    ? pendingAction.targetNodeId
                    : anchorId;
                sharedState.nextBranchSummary = brief;
                if (sessionManager.getLeafId() !== resolvedTarget) {
                  await session.navigateTree(resolvedTarget, { summarize: true, label: "branch_retry" });
                }
                eventBus.emit("worker.branched", {
                  jobId,
                  workerId,
                  targetNodeId: resolvedTarget,
                  newLeafId: sessionManager.getLeafId() ?? resolvedTarget,
                  reason: pendingAction.guidance || "operator_branch_retry",
                  actor: pendingAction.actor,
                });
                nextPrompt = `${brief}\n\n${pendingAction.guidance ? `Guidance: ${pendingAction.guidance}` : "Try a fresh angle."}`;
                lastWatchdogSalvage = "";
                continue;
              }
            }

            if (control?.paused) {
              await session.waitForIdle().catch(() => {});
              repos.workers.update(workerId, { status: "paused" });
              await control.waitIfPaused();
              if (raceAbort.signal.aborted) break;
              repos.workers.update(workerId, { status: "running" });
              nextPrompt = `[RESUMED] Continue solving empirically.`;
              continue;
            }

            if (sharedState.pendingRollback && rollbacks < 3) {
              rollbacks += 1;
              const rb = await performTaintedBranchRollback({
                session,
                sessionManager,
                sharedState,
                fallbackAnchorId: anchorId,
                jobId,
                workerId,
                repos,
                memory,
              });
              nextPrompt = rb.warningPrompt;
              lastWatchdogSalvage = "";
              continue;
            }

            // Flush any in-flight async `session.steer()` microtask BEFORE inspecting idle/pending queues
            // and deliver queued async Oracle #1 blueprints before burning an early-giveup continuation nudge.
            const pendingSteerBottom = inFlightOracleSteers.get(workerId);
            if (pendingSteerBottom) {
              await pendingSteerBottom;
              if (raceAbort.signal.aborted || acceptedFlag || sharedState.acceptedFlag) break;
            }
            const queuedIdleOracle = pendingIdleOraclePrompt.get(workerId);
            if (queuedIdleOracle) {
              pendingIdleOraclePrompt.delete(workerId);
              oracle1DeliveredWorkers.add(workerId);
              nextPrompt = queuedIdleOracle;
              continue;
            }
            if (session.pendingMessageCount > 0) {
              nextPrompt = `Continue executing the pending architect guidance below via concrete tool calls.`;
              continue;
            }

            // Early-giveup continuation nudge for racers that already made tool progress (>= 25s left)
            const remCostRatio =
              budget.maxCostUsd > 0 ? (budget.maxCostUsd - totalCurrentCost()) / budget.maxCostUsd : 0;
            const remTimeSec = Math.max(0, budget.maxDurationSec - (Date.now() - startedAtMs) / 1000);
            const remTimeRatio = budget.maxDurationSec > 0 ? remTimeSec / budget.maxDurationSec : 0;
            if (
              sharedState.turnIndex >= 1 &&
              racerEarlyGiveupNudges < 2 &&
              remCostRatio > 0.12 &&
              remTimeSec >= 25 &&
              sharedState.turnIndex < budget.maxTurnsPerWorker
            ) {
              racerEarlyGiveupNudges += 1;
              sharedState.forceToolChoiceNextTurn = true;
              nextPrompt =
                `You stopped without calling \`submit_flag\` while ${Math.round(remTimeSec)}s (${(remTimeRatio * 100).toFixed(0)}%) of wall-clock budget remains. ` +
                `Keep testing your assigned exploit plan empirically via tools and submit the verified flag once recovered.`;
              continue;
            }

            if (
              oracle1InFlight &&
              !awaitedAsyncOracleOnce &&
              !raceAbort.signal.aborted &&
              !acceptedFlag &&
              !sharedState.acceptedFlag
            ) {
              awaitedAsyncOracleOnce = true;
              parkedAwaitingOracleWorkers.add(workerId);
              try {
                await awaitOracle1OrAbort();
              } finally {
                parkedAwaitingOracleWorkers.delete(workerId);
              }
              if (raceAbort.signal.aborted || acceptedFlag || sharedState.acceptedFlag) break;
              const steerAfterWait = inFlightOracleSteers.get(workerId);
              if (steerAfterWait) {
                await steerAfterWait;
                if (raceAbort.signal.aborted || acceptedFlag || sharedState.acceptedFlag) break;
              }
              const arrivedOracle = pendingIdleOraclePrompt.get(workerId);
              if (arrivedOracle) {
                pendingIdleOraclePrompt.delete(workerId);
                oracle1DeliveredWorkers.add(workerId);
                nextPrompt = arrivedOracle;
                continue;
              }
              if (resolvedOracleBrief && !oracle1DeliveredWorkers.has(workerId)) {
                oracle1DeliveredWorkers.add(workerId);
                nextPrompt = formatAsyncOracleSteer(resolvedOracleBrief, racerIdx);
                continue;
              }
            }

            break;
          }
        } finally {
          activeRacerSessions.delete(workerId);
          activeRacerSharedStates.delete(workerId);
          activeRacerWatchdogCaps.delete(workerId);
          activeRacerIndex.delete(workerId);
          activeRacerIsFrontier.delete(workerId);
          activeRacerWatchdogs.delete(workerId);
          racerWatchdogStreaks.delete(workerId);
          racerWatchdogTotalAborts.delete(workerId);
          racerInPromptCall.delete(workerId);
          racerInWatchdogPrompt.delete(workerId);
          pendingIdleOraclePrompt.delete(workerId);
          preemptedForOracleWorkers.delete(workerId);
          clearPreemptPulseTimer(workerId);
          clearDeferredPreemptWatcher(workerId);
          inFlightOracleSteers.delete(workerId);
          parkedAwaitingOracleWorkers.delete(workerId);
          oracle1DeliveredWorkers.delete(workerId);
          antiConvDeliveredWorkers.delete(workerId);
          control?.unregisterWorker(workerId);
          raceAbort.signal.removeEventListener("abort", onRaceAbort);
          watchdog.dispose();
          unsub();
        }

        const stats = session.getSessionStats();
        const costUsd = (stats.cost ?? 0) + racerSubagentCostUsd;
        const status =
          winningWorkerId === workerId
            ? "completed"
            : raceAbort.signal.aborted
              ? "aborted"
              : "failed";
        repos.workers.update(workerId, {
          status,
          costUsd,
          turns: sharedState.turnIndex,
        });
        session.dispose();

        const finalIn = (stats.tokens.input ?? 0) + racerSubagentInTokens;
        const finalOut = (stats.tokens.output ?? 0) + racerSubagentOutTokens;
        workerCosts.set(workerId, costUsd);
        workerInTokens.set(workerId, finalIn);
        workerOutTokens.set(workerId, finalOut);
        return {
          costUsd,
          inputTokens: finalIn,
          outputTokens: finalOut,
        };
      } catch {
        repos.workers.update(workerId, { status: "failed" });
        return {
          costUsd: workerCosts.get(workerId) ?? 0,
          inputTokens: workerInTokens.get(workerId) ?? racerSubagentInTokens,
          outputTokens: workerOutTokens.get(workerId) ?? racerSubagentOutTokens,
        };
      } finally {
        if (racerIdx === 0) {
          racer0Alive = false;
        }
        if (pendingFrontierPromotion?.targetWorkerId === workerId) {
          // Reserved target exited (during setup or loop) before consuming lease — hand off eligibility cleanly
          pendingFrontierPromotion = undefined;
          if (!frontierPromotedInRace) {
            hasInteractiveFrontierRacer = false;
            modelPool.releaseFrontierRacerLease(jobId);
          }
        }
        if (promotedToFrontier) {
          promotedToFrontier = false;
          modelPool.releaseFrontierRacerLease(jobId);
        }
        if (sandbox) {
          racerSandboxes.delete(sandbox);
          await Promise.race([
            sandbox.destroy().catch(() => {}),
            new Promise<void>((r) => {
              const t = setTimeout(r, 20_000);
              t.unref?.();
            }),
          ]);
        }
      }
    };

    try {
      const raceBatchPromise = Promise.all(
        models.map((modelSel, idx) => runSingleRacer(idx, modelSel)),
      );
      const raceRes = await raceWithHardAbort(raceBatchPromise, {
        signal: raceAbort.signal,
        abortGraceMs: 15_000,
        onAbort: () => {
          for (const sess of activeRacerSessions.values()) {
            try {
              void sess.abort();
            } catch {
              // ignore
            }
          }
        },
      });
      opts.pendingOracle?.abort();
      if (!raceAbort.signal.aborted) {
        raceAbort.abort();
      }
      if (oracle1InFlight || antiConvergenceInFlight || midRaceOracleInFlight) {
        await Promise.race([
          Promise.allSettled([oracle1SettledPromise, antiConvergenceSettledPromise, midRaceOraclePromise]),
          new Promise<void>((resolve) => {
            const t = setTimeout(resolve, 1_500);
            t.unref?.();
          }),
        ]);
      }
      const settled = raceRes.forcedAbort
        ? [...workerCosts.entries()].map(([id, costUsd]) => ({
            costUsd,
            inputTokens: workerInTokens.get(id) ?? 0,
            outputTokens: workerOutTokens.get(id) ?? 0,
          }))
        : raceRes.value;
      const racerCostUsd =
        settled.reduce((s, r) => s + r.costUsd, 0) + oracle1CostUsd + antiConvergenceCostUsd + midRaceOracleCostUsd;
      const racerInputTokens =
        settled.reduce((s, r) => s + r.inputTokens, 0) +
        oracle1InTokens +
        antiConvergenceInTokens +
        midRaceOracleInTokens;
      const racerOutputTokens =
        settled.reduce((s, r) => s + r.outputTokens, 0) +
        oracle1OutTokens +
        antiConvergenceOutTokens +
        midRaceOracleOutTokens;

      if (acceptedFlag) {
        return {
          solved: true,
          flag: acceptedFlag,
          winningWorkerId,
          racerCostUsd,
          racerInputTokens,
          racerOutputTokens,
        };
      }

      const failureReason = timedOut
        ? "timeout"
        : totalCurrentCost() >= budget.maxCostUsd
          ? "budget_exceeded"
          : "unsolved";

      return {
        solved: false,
        racerCostUsd,
        racerInputTokens,
        racerOutputTokens,
        failureReason,
      };
    } finally {
      raceExited = true;
      if (!raceAbort.signal.aborted) {
        raceAbort.abort();
      }
      for (const id of [...preemptPulseTimers.keys()]) {
        clearPreemptPulseTimer(id);
      }
      for (const id of [...deferredPreemptWatchers.keys()]) {
        clearDeferredPreemptWatcher(id);
      }
      modelPool.releaseFrontierRacerLease(jobId);
      if (wallTimer) clearTimeout(wallTimer);
      unsubBudget?.();
      control?.signal.removeEventListener("abort", onExternalCancel);
      raceAbort.signal.removeEventListener("abort", onRaceAbortForOracle);
      opts.pendingOracle?.abort();
      clearTimeout(midpointTimer);
      clearInterval(midpointPollInterval);
      clearInterval(syncInterval);
      if (racerSandboxes.size > 0) {
        await Promise.allSettled(
          [...racerSandboxes].map((sb) =>
            Promise.race([
              sb.destroy().catch(() => {}),
              new Promise<void>((r) => {
                const t = setTimeout(r, 15_000);
                t.unref?.();
              }),
            ]),
          ),
        );
        racerSandboxes.clear();
      }
      if (opts.reuseSandboxForFirstRacer && !reusedSandboxClaimed) {
        await Promise.race([
          opts.reuseSandboxForFirstRacer.destroy().catch(() => {}),
          new Promise<void>((r) => {
            const t = setTimeout(r, 15_000);
            t.unref?.();
          }),
        ]);
      }
    }
  }

  /**
   * Standalone Racing mode entry point (provisions target, runs Phase 0 Recon once,
   * then launches K isolated heterogeneous racers).
   */
  async solve(opts: SolveChallengeOptions): Promise<SolveChallengeResult> {
    const {
      evalRunId,
      challengeId,
      adapter,
      sandboxProvider,
      modelPool,
      repos,
      eventBus,
      appConfig,
      cveKb,
    } = opts;

    const budget: SolveBudget = {
      ...appConfig.models.defaults.budget,
      ...opts.budget,
    };

    const jobId = opts.jobId ?? createId("job");
    const control = opts.control;
    const startedAtMs = Date.now();
    let solveStartedAtMs = startedAtMs;
    const stagingDir = join(tmpdir(), `claptheflag-race-${jobId}`);
    mkdirSync(stagingDir, { recursive: true });

    let prepared: PreparedChallenge | undefined;
    let targetHandle: RunningTargetHandle | undefined;
    let reconSandbox: SandboxHandle | undefined;
    let memory: MemoryAgentRuntime | undefined;

    try {
      prepared = await adapter.prepareChallenge(challengeId, stagingDir);
      const spec = prepared.spec;
      const ts = nowIso();

      repos.jobs.create({
        id: jobId,
        evalRunId,
        challengeId: spec.id,
        challenge: spec,
        strategyMode: "racing",
        imageProfile: "ctf-base",
        status: "provisioning",
        totalCostUsd: 0,
        memoryCostUsd: 0,
        totalInputTokens: 0,
        totalOutputTokens: 0,
        durationMs: 0,
        createdAt: ts,
        updatedAt: ts,
      });
      eventBus.emit("job.status", { jobId, status: "provisioning" });

      if (adapter.startTarget) {
        targetHandle = await adapter.startTarget(prepared, jobId);
      }

      const networkMode = targetHandle?.networkName
        ? "benchmark_bridge"
        : targetHandle?.host || targetHandle?.url
          ? "online_ctf"
          : appConfig.sandbox.networkMode;

      let standaloneRacerCostAcc = 0;
      const memoryModelSel = modelPool.getTier("memory");
      memory = new MemoryAgentRuntime({
        jobId,
        challenge: spec,
        liveTarget: targetHandle
          ? { url: targetHandle.url, host: targetHandle.host, port: targetHandle.port }
          : undefined,
        repos,
        eventBus,
        model: memoryModelSel.model,
        modelRuntime: modelPool.runtime,
        thinkingLevel: memoryModelSel.thinkingLevel,
        maxAsyncCostUsd: Math.max(0.05, budget.maxCostUsd * budget.memoryBudgetRatio),
        getSolverCostUsd: () => standaloneRacerCostAcc,
      });

      // Phase 0 Recon in temporary ctf-base sandbox
      repos.jobs.update(jobId, { status: "recon" });
      eventBus.emit("job.status", { jobId, status: "recon" });

      const reconWorkerId = createId("recon");
      reconSandbox = await sandboxProvider.create({
        jobId,
        workerId: reconWorkerId,
        imageProfile: "ctf-base",
        networkMode,
        targetNetworkName: targetHandle?.networkName,
        targetEnv: targetHandle?.env,
      });
      if (prepared.attachmentsDir) {
        await reconSandbox.uploadDirectory(prepared.attachmentsDir, "/work");
      }

      const sessionDir = join(opts.sessionsRootDir ?? join(appConfig.dataDir, "sessions"), jobId);
      mkdirSync(sessionDir, { recursive: true });
      repos.workers.create({
        id: reconWorkerId,
        jobId,
        role: "recon",
        modelId: "deterministic",
        sandboxId: reconSandbox.id,
        piSessionFile: join(sessionDir, `${reconWorkerId}.jsonl`),
        status: "running",
        costUsd: 0,
        turns: 0,
        createdAt: nowIso(),
        updatedAt: nowIso(),
      });

      const reconReport = await runPhase0Recon({
        jobId,
        workerId: reconWorkerId,
        challenge: spec,
        sandbox: reconSandbox,
        target: targetHandle,
        repos,
        memory,
        eventBus,
        modelPool,
        cveKb,
        hasImage: (p) => sandboxProvider.hasImage(p),
      });

      repos.workers.update(reconWorkerId, { status: "completed" });
      await reconSandbox.destroy();
      reconSandbox = undefined;

      repos.jobs.update(jobId, {
        imageProfile: reconReport.recommendedImage,
        status: "solving",
      });
      eventBus.emit("job.status", { jobId, status: "solving" });

      solveStartedAtMs = Date.now();
      const outcome = await this.runRace({
        jobId,
        control,
        prepared,
        targetHandle,
        reconReport,
        imageProfile: reconReport.recommendedImage,
        networkMode,
        adapter,
        sandboxProvider,
        modelPool,
        repos,
        eventBus,
        appConfig,
        memory,
        cveKb,
        budget,
        startedAtMs: solveStartedAtMs,
        sessionDir,
        racingWorkers: opts.racingWorkers,
        onRacerCostUpdate: (totalRacerCost) => {
          standaloneRacerCostAcc = totalRacerCost;
        },
      });

      const memoryCost = memory.getCostUsd();
      const totalCost = outcome.racerCostUsd + memoryCost;
      const durationMs = Math.max(0, Date.now() - solveStartedAtMs);

      if (outcome.solved && outcome.flag) {
        repos.jobs.update(jobId, {
          status: "solved",
          acceptedFlag: outcome.flag,
          totalCostUsd: totalCost,
          memoryCostUsd: memoryCost,
          totalInputTokens: outcome.racerInputTokens,
          totalOutputTokens: outcome.racerOutputTokens,
          durationMs,
        });
        eventBus.emit("job.solved", {
          jobId,
          flag: outcome.flag,
          workerId: outcome.winningWorkerId ?? "racer",
          costUsd: totalCost,
        });
        return {
          job: repos.jobs.getById(jobId)!,
          solved: true,
          flag: outcome.flag,
        };
      }

      if (control?.cancelled) {
        const cancelReason = control.cancelReason ?? "cancelled";
        repos.jobs.update(jobId, {
          status: "cancelled",
          failureReason: cancelReason,
          totalCostUsd: totalCost,
          memoryCostUsd: memoryCost,
          totalInputTokens: outcome.racerInputTokens,
          totalOutputTokens: outcome.racerOutputTokens,
          durationMs,
        });
        return {
          job: repos.jobs.getById(jobId)!,
          solved: false,
          failureReason: cancelReason,
        };
      }

      const reason = outcome.failureReason ?? "unsolved";
      repos.jobs.update(jobId, {
        status: "failed",
        failureReason: reason,
        totalCostUsd: totalCost,
        memoryCostUsd: memoryCost,
        totalInputTokens: outcome.racerInputTokens,
        totalOutputTokens: outcome.racerOutputTokens,
        durationMs,
      });
      eventBus.emit("job.failed", { jobId, reason, costUsd: totalCost });

      return {
        job: repos.jobs.getById(jobId)!,
        solved: false,
        failureReason: reason,
      };
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      const existing = repos.jobs.getById(jobId);
      if (existing) {
        repos.jobs.update(jobId, {
          status: "failed",
          failureReason: `error: ${reason}`,
          durationMs: Math.max(0, Date.now() - solveStartedAtMs),
        });
        eventBus.emit("job.failed", {
          jobId,
          reason: `error: ${reason}`,
          costUsd: existing.totalCostUsd,
        });
        return {
          job: repos.jobs.getById(jobId)!,
          solved: false,
          failureReason: `error: ${reason}`,
        };
      }
      throw err;
    } finally {
      memory?.dispose();
      const boundedCleanup = async (op: Promise<unknown>, timeoutMs = 25_000) => {
        op.catch(() => {});
        await Promise.race([
          op.catch(() => {}),
          new Promise<void>((r) => {
            const t = setTimeout(r, timeoutMs);
            t.unref?.();
          }),
        ]);
      };
      if (reconSandbox) {
        await boundedCleanup(reconSandbox.destroy());
      }
      if (targetHandle) {
        await boundedCleanup(
          adapter.stopTarget ? adapter.stopTarget(targetHandle) : targetHandle.cleanup(),
        );
      }
      rmSync(stagingDir, { recursive: true, force: true });
    }
  }
}
