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
  type CtfExtensionContext,
} from "@claptheflag/pi-extensions";
import {
  SwappableSandboxHandle,
  type SandboxHandle,
  type SandboxProvider,
} from "@claptheflag/sandbox";
import { createFastInjectionClassifier } from "./injection-classifier.js";
import {
  consultMidRaceMicroOracle,
  formatOraclePlanForRacer,
  harvestRecentTraces,
  harvestWorkerLatestScripts,
  type FrontierOracleBrief,
} from "./frontier-oracle.js";
import { attachSessionStreamEvents, type LiveJobControl } from "./job-control.js";
import type { ModelPool, ResolvedModelSelection, ThinkingLevel } from "./model-factory.js";
import { runPhase0Recon } from "./recon.js";
import {
  attachLlmTurnWatchdog,
  buildInitialUserPrompt,
  createSandboxUpgrader,
  extractAllowedTargetHosts,
  formatThinkingSalvageBlock,
  performTaintedBranchRollback,
  raceWithHardAbort,
  resolveSafeLowThinking,
  SOLVER_SYSTEM_PROMPT,
  type SolveChallengeOptions,
  type SolveChallengeResult,
} from "./solver-common.js";
import { createSubagentSpawner } from "./subagent-runner.js";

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
  /** Optional 1-shot restrained Flagship Oracle consultation brief with orthogonal blueprints */
  oracleBrief?: FrontierOracleBrief;
  /** Compact original challenge source snippets cached from Oracle #1 for 0ms Mid-Race Micro-Oracle reuse */
  oracleSourceSnippets?: string;
  /** Optional warm L0 container transferred directly to Racer #1 (0s boot, preserves /work, /tmp, Ghidra cache) */
  reuseSandboxForFirstRacer?: SwappableSandboxHandle;
  /** Shared rejected flag set across L0 and all racers so peers never resubmit already-rejected flags */
  sharedRejectedFlags?: Set<string>;
  priorWorkTar?: Buffer;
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

function capInteractiveFrontierThinking(sel: ResolvedModelSelection): ThinkingLevel {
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

  // Racer #1: Interactive Frontier (`glm-5.3`, low thinking) inheriting L0's warm container & verified traces!
  if (frontier[0]) {
    chosen.push({
      model: frontier[0].model,
      thinkingLevel: capInteractiveFrontierThinking(frontier[0]),
      label: frontier[0].label,
    });
  }

  // Racer #2: Clean-room orthogonal Flash (`glm-5.3-flash`, safe low thinking) exploring an independent vector!
  if (chosen.length < desiredCount) {
    chosen.push({
      model: std.model,
      thinkingLevel: resolveSafeLowThinking(std),
      label: std.label,
    });
  }

  // Racer #3+: additional unique Frontier models (if configured) or Flash
  for (let i = 1; i < frontier.length && chosen.length < desiredCount; i++) {
    const f = frontier[i]!;
    chosen.push({
      model: f.model,
      thinkingLevel: capInteractiveFrontierThinking(f),
      label: f.label,
    });
  }
  while (chosen.length < desiredCount) {
    chosen.push({
      model: std.model,
      thinkingLevel: resolveSafeLowThinking(std),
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
  // Scale low-cost Flash in parallel at crisp `low` thinking across all workers:
  // `medium` consistently triggers CoT spirals on Flash Racer #2 (`text-sender`/`ezmaze`),
  // while orthogonal Oracle blueprints + warm vs clean containers provide real strategy diversity.
  const safeLow = resolveSafeLowThinking(std);
  const diversityLevels: ThinkingLevel[] = [safeLow, safeLow, safeLow, safeLow];
  const chosen: ResolvedModelSelection[] = [];
  for (let i = 0; i < desiredCount; i++) {
    const level = diversityLevels[i % diversityLevels.length] ?? std.thinkingLevel;
    chosen.push({
      model: std.model,
      thinkingLevel: level,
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
    const hasInteractiveFrontierRacer =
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

    const sharedRejectedFlags = opts.sharedRejectedFlags ?? new Set<string>();
    const workerCosts = new Map<string, number>();
    const activeRacerSessions = new Map<string, AgentSession>();
    let midRaceOracleCostUsd = 0;
    let midRaceOracleInTokens = 0;
    let midRaceOracleOutTokens = 0;
    let midRaceOracleSucceeded = false;
    let wrongFlagOracleSucceeded = false;
    let midRaceOracleInFlight = false;
    let midRaceOracleAttempts = 0;
    const racerErrorStreaks = new Map<string, number>();
    let swarmSemanticLoopBlocks = 0;
    let swarmWatchdogAborts = 0;
    let reusedSandboxClaimed = false;
    const raceStartedAtMs = Date.now();
    const raceStartTraceCount = repos.toolTraces.countByJob(jobId);
    const minMicroOracleRemainingSec = Math.min(60, budget.maxDurationSec * 0.22);

    const totalRacerAndMicroOracleCost = () => {
      let sum = midRaceOracleCostUsd;
      for (const c of workerCosts.values()) sum += c;
      return sum;
    };
    const totalCurrentCost = () =>
      (opts.priorCostUsd ?? 0) + totalRacerAndMicroOracleCost() + memory.getCostUsd();
    control?.bindRuntime({ memory, budget, startedAtMs, getCostUsd: totalCurrentCost });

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
      if (
        hasInteractiveFrontierRacer ||
        midRaceOracleInFlight ||
        raceAbort.signal.aborted ||
        acceptedFlag
      ) {
        return;
      }
      // Allow 1 dedicated high-signal WRONG_FLAG debugging consultation even if a generic midpoint/stall
      // checkpoint already fired earlier (WRONG_FLAG Micro-Oracle takes ~8s/$0.007 and fixes near-miss solves).
      if (isWrongFlag) {
        if (wrongFlagOracleSucceeded) return;
      } else {
        if (midRaceOracleSucceeded || midRaceOracleAttempts >= 2) return;
      }
      const frontierSel = modelPool.getFrontierPool()[0];
      const stdSel = modelPool.getTier("standard");
      if (!frontierSel || frontierSel.label === stdSel.label) return;
      const remainingSec = budget.maxDurationSec - (Date.now() - startedAtMs) / 1000;
      const remainingCostRatio =
        budget.maxCostUsd > 0 ? (budget.maxCostUsd - totalCurrentCost()) / budget.maxCostUsd : 0;
      const minRemSec = isWrongFlag ? Math.min(25, minMicroOracleRemainingSec) : minMicroOracleRemainingSec;
      const minCostRatio = isWrongFlag ? 0.12 : 0.22;
      if (remainingSec < minRemSec || remainingCostRatio < minCostRatio) return;

      midRaceOracleInFlight = true;
      if (!isWrongFlag) {
        midRaceOracleAttempts += 1;
      }
      try {
        // Refresh deterministic brief in 0ms; Micro-Oracle already reads raw tool traces,
        // latest worker scripts, and source snippets directly without a blocking LLM flush.
        if (!triggerOpts?.skipFlush) {
          memory.refreshDeterministicBriefs();
        }
        if (raceAbort.signal.aborted || acceptedFlag) return;
        const res = await consultMidRaceMicroOracle({
          jobId,
          spec,
          memory,
          repos,
          modelPool,
          triggerReason,
          priorDiagnosis: opts.oracleBrief?.diagnosis,
          sourceSnippets: opts.oracleSourceSnippets,
          rejectedFlags: [...sharedRejectedFlags],
          focusWorkerId: triggerOpts?.focusWorkerId,
          wrongFlagExplanation: triggerOpts?.wrongFlagExplanation,
          signal: raceAbort.signal,
        });
        midRaceOracleCostUsd += res.costUsd;
        midRaceOracleInTokens += res.inputTokens;
        midRaceOracleOutTokens += res.outputTokens;
        opts.onRacerCostUpdate?.(totalRacerAndMicroOracleCost());
        if (res.correction) {
          if (isWrongFlag) {
            wrongFlagOracleSucceeded = true;
          } else {
            midRaceOracleSucceeded = true;
          }
          const steerText =
            `[MID-RACE ORACLE CORRECTION via ${res.modelLabel}]\n` +
            `${res.correction}\n` +
            `Apply this surgical correction empirically on your next tool call.`;
          for (const [racerId, racerSession] of activeRacerSessions.entries()) {
            try {
              if (res.ledgerEntry) {
                memory.markAlertEntrySeen(racerId, res.ledgerEntry);
              }
              void racerSession.steer(steerText);
            } catch {
              // ignore if session just disposed
            }
          }
          eventBus.emit("worker.escalated", {
            jobId,
            workerId: "race_coordinator",
            level: 3,
            action: "frontier_oracle",
            detail: `Mid-race micro-Oracle (${res.modelLabel}, $${res.costUsd.toFixed(4)}, ${Math.round(res.elapsedMs / 1000)}s) steered ${activeRacerSessions.size} racer(s) on: ${triggerReason.slice(0, 80)}`,
          });
        }
      } catch {
        // Non-fatal; allow 1 retry if attempts < 2
      } finally {
        midRaceOracleInFlight = false;
      }
    };

    let wallTimer: NodeJS.Timeout | undefined;
    const armWallTimer = () => {
      if (wallTimer) clearTimeout(wallTimer);
      const remainingMs = Math.max(100, startedAtMs + budget.maxDurationSec * 1000 - Date.now());
      wallTimer = setTimeout(() => {
        timedOut = true;
        raceAbort.abort();
      }, remainingMs);
    };
    armWallTimer();
    const unsubBudget = control?.onBudgetUpdated(() => armWallTimer());

    const checkMidpointMicroOracle = () => {
      if (raceAbort.signal.aborted || acceptedFlag) return;
      if (midRaceOracleSucceeded || midRaceOracleInFlight || midRaceOracleAttempts >= 2) return;
      const now = Date.now();
      const elapsedSec = (now - startedAtMs) / 1000;
      const raceElapsedSec = (now - raceStartedAtMs) / 1000;
      const remainingSec = budget.maxDurationSec - elapsedSec;
      // Require BOTH >= 62% overall elapsed AND >= 50s inside Racing so racers execute Oracle #1's
      // blueprints (and can trigger a high-signal WRONG_FLAG first) before spending the generic midpoint check.
      if (
        elapsedSec >= budget.maxDurationSec * 0.62 &&
        raceElapsedSec >= 50 &&
        remainingSec >= minMicroOracleRemainingSec
      ) {
        const curTraceCount = repos.toolTraces.countByJob(jobId);
        if (curTraceCount - raceStartTraceCount >= 3) {
          void maybeTriggerMidRaceOracle(
            `Mid-race checkpoint (${Math.round(elapsedSec)}s / ${budget.maxDurationSec}s, ${curTraceCount - raceStartTraceCount} racer traces) without accepted flag`,
          );
        }
      }
    };

    const midpointTargetMs = Math.max(
      startedAtMs + budget.maxDurationSec * 1000 * 0.62 - Date.now(),
      raceStartedAtMs + 50_000 - Date.now(),
    );
    const midpointTimer =
      midpointTargetMs > 0
        ? setTimeout(() => checkMidpointMicroOracle(), midpointTargetMs)
        : setTimeout(() => checkMidpointMicroOracle(), 15_000);

    // Decoupled timers: 0ms midpoint check every 15s; relaxed 60s async memory checkpoint so background
    // curation stops contending with foreground Flash Racers for BigModel's concurrency slots.
    const midpointPollInterval = setInterval(() => {
      checkMidpointMicroOracle();
    }, 15_000);
    const syncInterval = setInterval(() => {
      if (raceAbort.signal.aborted || acceptedFlag) return;
      void memory.flushSharedGroundTruth("racing_checkpoint");
    }, 60_000);
    const racerSandboxes = new Set<SandboxHandle>();
    const trackSandbox = (sb: SandboxHandle | undefined) => {
      if (sb) racerSandboxes.add(sb);
    };

    const runSingleRacer = async (
      racerIdx: number,
      modelSel: ResolvedModelSelection,
    ): Promise<{ costUsd: number; inputTokens: number; outputTokens: number }> => {
      const workerId = createId("racer");
      workerCosts.set(workerId, 0);

      let sandbox: SandboxHandle | undefined;
      let swappableSandbox: SwappableSandboxHandle | undefined;
      let isWarmReusedContainer = false;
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
        // Mount L0's extracted artifacts/scripts read-only at `/work/.prior_solver/` for ALL non-warm racers
        // (including Racer #2+ in flash_swarm!) so Racer #2 starts with a clean `/work` while still getting
        // instant 0s access to extracted stage-1 artifacts (e.g. initramfs, decrypted blobs) Oracle #1 referenced.
        const shouldMountPriorWork =
          !isWarmReusedContainer && Boolean(opts.priorWorkTar && opts.priorWorkTar.length > 0);
        if (shouldMountPriorWork && opts.priorWorkTar) {
          try {
            await sandbox.writeFile("/tmp/_ctf_work_l3.tar.gz", opts.priorWorkTar);
            await sandbox.exec(
              "mkdir -p /work/.prior_solver && tar -C /work/.prior_solver -xzf /tmp/_ctf_work_l3.tar.gz 2>/dev/null && rm -f /tmp/_ctf_work_l3.tar.gz",
              { timeoutMs: 15_000, signal: raceAbort.signal },
            );
          } catch {
            // Non-fatal on mock sandboxes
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

        const sharedState = createSharedExtensionState(anchorId, sharedRejectedFlags);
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
          onSubagentCost: (delta) => {
            racerSubagentCostUsd += delta;
            workerCosts.set(workerId, (workerCosts.get(workerId) ?? 0) + delta);
            opts.onRacerCostUpdate?.(totalRacerAndMicroOracleCost());
          },
        });

        let effectiveBaselineThinking: typeof modelSel.thinkingLevel = modelSel.thinkingLevel;
        let restoreRacerThinking: typeof modelSel.thinkingLevel | undefined;
        let unlockToolTurnsRemaining = 0;
        let racerSessionRef: { setThinkingLevel: (level: typeof modelSel.thinkingLevel) => void } | undefined;
        let racerWatchdogRef: { updateLimits: (l: { maxSingleTurnNoToolMs?: number; maxThinkingCharsNoTool?: number }) => void } | undefined;
        let consecutiveRacerWatchdogs = 0;
        let keepThinkingStripped = false;
        let prevSemanticLoopBlocks = 0;
        const stdLabel = modelPool.getTier("standard").label;
        const isFrontierRacer =
          modelSel.label !== stdLabel ||
          (racerMode === "hybrid_frontier" && racerIdx === 0) ||
          racerMode === "heterogeneous";
        const isHeavyReasoningTask =
          spec.category === "crypto" ||
          spec.category === "pwn" ||
          spec.category === "rev" ||
          imageProfile === "ctf-crypto" ||
          imageProfile === "ctf-rev-pwn";
        // Empirically calibrated non-shrinking Flash Racer ceilings:
        // preserve room for valid 10k-12k crypto/web/pwn turns (avoiding 8k repeat-abort traps)
        // while trimming >12.5k spirals cleanly and carrying over the salvaged draft on safe `low`.
        const racerWatchdogMs = isFrontierRacer ? 60_000 : isHeavyReasoningTask ? 52_000 : 46_000;
        const racerWatchdogChars = isFrontierRacer ? 11_500 : isHeavyReasoningTask ? 12_000 : 10_500;
        const racerRecoveryMs = isFrontierRacer ? 75_000 : 55_000;
        const racerRecoveryChars = isFrontierRacer ? 15_000 : 12_500;

        const extCtx: CtfExtensionContext = {
          jobId,
          workerId,
          challenge: spec,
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
          onWrongFlag: ({ flag, explanation, reason }) => {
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
            const thisStreak = racerErrorStreaks.get(workerId) ?? 0;
            const activeIds = [...activeRacerSessions.keys()];
            const allActiveStuck =
              activeIds.length >= 2 &&
              activeIds.every((id) => (racerErrorStreaks.get(id) ?? 0) >= 3);
            if (
              !midRaceOracleSucceeded &&
              !midRaceOracleInFlight &&
              midRaceOracleAttempts < 2 &&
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
            if (turnInfo.toolCount > 0) {
              // Any turn executing a real tool clears consecutive watchdog streaks;
              // always restore `thinkingLevel` once unlock completes (independently of `keepThinkingStripped`).
              consecutiveRacerWatchdogs = 0;
              if (unlockToolTurnsRemaining > 0) {
                unlockToolTurnsRemaining -= 1;
              }
              if (unlockToolTurnsRemaining === 0) {
                if (restoreRacerThinking && racerSessionRef) {
                  try {
                    racerSessionRef.setThinkingLevel(restoreRacerThinking);
                  } catch {
                    // ignore
                  }
                  restoreRacerThinking = undefined;
                }
                if (!keepThinkingStripped) {
                  sharedState.stripThinkingNextTurn = false;
                }
                racerWatchdogRef?.updateLimits({
                  maxSingleTurnNoToolMs: racerWatchdogMs,
                  maxThinkingCharsNoTool: racerWatchdogChars,
                });
              }
            }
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
          }),
          resourceLoader: loader,
          sessionManager,
          settingsManager: SettingsManager.inMemory({
            compaction: { enabled: true, reserveTokens: 16_384, keepRecentTokens: 20_000 },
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
        activeRacerSessions.set(workerId, session);

        const onRaceAbort = () => {
          try {
            void session.abort();
          } catch {
            // ignore
          }
        };
        if (raceAbort.signal.aborted) {
          activeRacerSessions.delete(workerId);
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
            workerCosts.set(workerId, cost + racerSubagentCostUsd);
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
          shouldSuppress: () => Boolean(raceAbort.signal.aborted || acceptedFlag || sharedState.acceptedFlag || control?.paused),
        });
        racerWatchdogRef = watchdog;

        // Synthesize a live deterministic handoff brief across shared_ground_truth AND any prior solver worker scopes
        // so L3 Racing workers inherit verified facts & failed attempts instead of starting blind from rev=1 recon!
        const priorWorkerScopes = repos.workers
          .listByJob(jobId)
          .filter((w) => w.id !== workerId && w.role === "solver")
          .map((w) => `worker:${w.id}` as const);
        const handoffScopes: Array<"shared_ground_truth" | `worker:${string}`> = [
          "shared_ground_truth",
          ...priorWorkerScopes,
        ];
        const isCleanOrthogonalRacer =
          (racerMode === "flash_swarm" || racerMode === "hybrid_frontier") && racerIdx > 0;
        const briefTokenCap = opts.oracleBrief ? 650 : 1200;
        const deterministicBrief = memory.ledger.renderDeterministicBrief(jobId, handoffScopes, briefTokenCap, {
          excludeInferred: Boolean(opts.oracleBrief) || isCleanOrthogonalRacer,
          excludeTopics: opts.oracleBrief ? ["oracle:diagnosis"] : undefined,
        });
        const persistedBrief = repos.memory.getBrief(jobId, "shared_ground_truth");
        const initialBrief =
          Boolean(opts.oracleBrief) ||
          isCleanOrthogonalRacer ||
          priorWorkerScopes.length > 0 ||
          !persistedBrief?.markdown ||
          persistedBrief.revision <= 1
            ? deterministicBrief || persistedBrief?.markdown || ""
            : persistedBrief.markdown;

        // Mark pre-race ledger entries seen for this racer since they are already embedded in `initialBrief`;
        // subsequent live peer discoveries, WRONG_FLAG alerts, and mid-race Oracle corrections will stream automatically.
        memory.markCurrentAlertsSeen(workerId);

        const oracleSection = opts.oracleBrief
          ? `${formatOraclePlanForRacer(opts.oracleBrief, racerIdx)}\n\n`
          : "";
        // Inline compact original challenge source snippets (`<= 5.5KB`) from Oracle #1 into racers' initial
        // context so single-file Crypto/Web challenges skip redundant Turn-0 `read` calls without flooding Turn 0!
        const inlineSourceSection =
          opts.oracleSourceSnippets &&
          opts.oracleSourceSnippets.length > 0 &&
          opts.oracleSourceSnippets.length <= 5_500
            ? `\n\n## Original Workspace Source (Pre-Loaded — Skip Redundant Read)\n${opts.oracleSourceSnippets}`
            : "";
        // Hand warm Racer #1 (in BOTH hybrid_frontier and flash_swarm) compact L0 scripts + high-signal traces
        // so it iterates directly on existing code/decompilation instead of starting blind!
        const priorTracesSection =
          racerIdx === 0 && priorWorkerScopes.length > 0 && (racerMode === "hybrid_frontier" || racerMode === "flash_swarm")
            ? (() => {
                const isHybrid = racerMode === "hybrid_frontier";
                const scripts = harvestWorkerLatestScripts(repos, jobId, undefined, isHybrid ? 3_000 : 1_400);
                const digest = harvestRecentTraces(repos, jobId, isHybrid ? 4_500 : 1_600);
                const blocks: string[] = [];
                if (scripts) blocks.push(`## Prior Solver Script(s)\n${scripts}`);
                if (digest) blocks.push(`## Prior Solver High-Signal Tool Outputs (Empirical Evidence — Verify & Fix Root Bug)\n${digest}`);
                return blocks.length > 0 ? `\n\n${blocks.join("\n\n")}` : "";
              })()
            : "";
        const fallbackRoleAngles = [
          racerMode === "hybrid_frontier"
            ? `You are Frontier Lead Racer #1 (${modelSel.label}, thinking=${modelSel.thinkingLevel}): the faster solver stalled or failed. Keep initial reasoning brief and emit a concrete tool call IMMEDIATELY on Turn 1 (never spend >30s reasoning in your head without calling tools). Critically verify the actual source/binary/target empirically, fix the root bug, and submit the verified flag.`
            : `You are Swarm Worker #1 (${modelSel.label}, thinking=${modelSel.thinkingLevel}): refine and complete the strongest verified path empirically.`,
          `You are Swarm Worker #2 (${modelSel.label}, thinking=${modelSel.thinkingLevel}): start completely FRESH on an ORTHOGONAL attack surface / bug class — avoid repeating dead ends tried by the prior solver.`,
          `You are Swarm Worker #3 (${modelSel.label}, thinking=${modelSel.thinkingLevel}): take an independent deep-analysis / automation angle (e.g., symbolic/algebraic solver, decompilation/binary trace, protocol/edge-case fuzzing, or parallel \`spawn_subagent\` fan-out).`,
        ];
        const racerDiversityNote =
          racerMode === "flash_swarm" || racerMode === "hybrid_frontier"
            ? `\n\n_Swarm Assignment: ${fallbackRoleAngles[racerIdx % fallbackRoleAngles.length]} Verified ground-truth facts from peers arrive automatically via [MEMORY AGENT UPDATE]._`
            : racerIdx === 0
              ? ""
              : `\n\n_Note: You are Racing Worker #${racerIdx + 1} (${modelSel.label}) running in your own isolated container. Verified ground-truth discoveries from peers arrive automatically via [MEMORY AGENT UPDATE]; pursue an independent, creative angle._`;

        const priorFilesNote = isWarmReusedContainer
          ? `\n\n_Note: You inherited the prior solver's warm container — all files/scripts already created in \`/work\` and \`/tmp\` (plus Ghidra cache) are live in place._`
          : shouldMountPriorWork
            ? `\n\n_Note: Scripts/files created by the prior solver are preserved read-only at \`/work/.prior_solver/\` for reference._`
            : "";
        // Place Oracle blueprint BEFORE Living Memory Brief so the assigned exploit plan has top salience
        let nextPrompt = `${buildInitialUserPrompt(spec, reconReport.summary, `${oracleSection}${initialBrief}`, targetHandle)}${priorFilesNote}${inlineSourceSection}${priorTracesSection}${racerDiversityNote}`;
        let rollbacks = 0;
        let watchdogRecoveries = 0;
        let racerEarlyGiveupNudges = 0;
        let racerProviderRetries = 0;
        let lastRacerCompactTurn = -99;

        try {
          while (!raceAbort.signal.aborted && !acceptedFlag && !sharedState.acceptedFlag) {
            if (control?.paused) {
              repos.workers.update(workerId, { status: "paused" });
              await control.waitIfPaused();
              if (raceAbort.signal.aborted) break;
              repos.workers.update(workerId, { status: "running" });
            }

            // Proactive compaction on 1M-context models to curb late-turn TTFB & attention decay
            const remSecRacer = budget.maxDurationSec - (Date.now() - startedAtMs) / 1000;
            if (remSecRacer > 60 && sharedState.turnIndex - lastRacerCompactTurn >= 12) {
              const ctxUsage = session.getContextUsage();
              if (typeof ctxUsage?.tokens === "number" && ctxUsage.tokens >= 65_000) {
                lastRacerCompactTurn = sharedState.turnIndex;
                try {
                  await session.compact();
                } catch {
                  // Non-fatal
                }
              }
            }

            const msgCountBefore = session.state.messages.length;
            const promptGuard = watchdog.beginPrompt(
              consecutiveRacerWatchdogs >= 1
                ? { maxSingleTurnNoToolMs: racerRecoveryMs, maxThinkingCharsNoTool: racerRecoveryChars }
                : { maxSingleTurnNoToolMs: racerWatchdogMs, maxThinkingCharsNoTool: racerWatchdogChars },
            );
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
              if (
                !raceAbort.signal.aborted &&
                !acceptedFlag &&
                !watchdog.didFire() &&
                !sharedState.pendingRollback &&
                !sharedState.stallInterruptReason &&
                !control?.paused &&
                !control?.hasPendingAction(workerId)
              ) {
                throw err;
              }
            } finally {
              promptGuard.stopTimer();
            }

            if (raceAbort.signal.aborted || acceptedFlag || sharedState.acceptedFlag) {
              break;
            }

            const resolvedProviderErr = watchdog.getResolvedProviderError(msgCountBefore);
            const isTransientProviderErr = Boolean(
              resolvedProviderErr &&
                /(?:429|\b1302\b|rate.?limit|速率限制|\b50[0234]\b|timeout|timed out|overloaded|econn|socket|other side closed|terminated|fetch failed|network|temporarily unavailable)/i.test(
                  resolvedProviderErr,
                ),
            );
            if (
              isTransientProviderErr &&
              resolvedProviderErr &&
              !watchdog.didFire() &&
              !sharedState.pendingRollback &&
              !control?.hasPendingAction(workerId) &&
              racerProviderRetries < 5
            ) {
              racerProviderRetries += 1;
              await session.waitForIdle().catch(() => {});
              const retryBackoffMs = Math.min(12_000, 3_000 * racerProviderRetries);
              await new Promise<void>((resolve) => {
                if (raceAbort.signal.aborted) {
                  resolve();
                  return;
                }
                const t = setTimeout(() => {
                  raceAbort.signal.removeEventListener("abort", onAbort);
                  resolve();
                }, retryBackoffMs);
                const onAbort = () => {
                  clearTimeout(t);
                  resolve();
                };
                raceAbort.signal.addEventListener("abort", onAbort, { once: true });
              });
              if (raceAbort.signal.aborted || acceptedFlag || sharedState.acceptedFlag) break;
              // If Turn-0 failed before producing any tool call, resend the full initial prompt; otherwise continue cleanly
              if (sharedState.turnIndex > 0) {
                nextPrompt = `[API RETRY] Previous API call hit a transient error (${resolvedProviderErr.slice(0, 120)}). Continue executing your assigned exploit plan empirically right now.`;
              }
              continue;
            }

            const racerLengthNoTool =
              !watchdog.didFire() && watchdog.wasLengthTruncatedNoTool(msgCountBefore);
            const racerWatchdogTripped = watchdog.didFire() || racerLengthNoTool;
            if (racerWatchdogTripped) {
              await session.waitForIdle().catch(() => {});
              sharedState.stallInterruptReason = undefined;
              sharedState.stallInterruptTrigger = undefined;
              sharedState.pendingRollback = undefined;
              watchdogRecoveries += 1;
              consecutiveRacerWatchdogs += 1;
              swarmWatchdogAborts += 1;
              if (
                !midRaceOracleSucceeded &&
                !midRaceOracleInFlight &&
                midRaceOracleAttempts < 2 &&
                swarmWatchdogAborts >= 2
              ) {
                void maybeTriggerMidRaceOracle(
                  `Swarm hit ${swarmWatchdogAborts} thinking/no-tool watchdog aborts without flag`,
                  { focusWorkerId: workerId },
                );
              }
              if (watchdogRecoveries >= 10) break;
              // Permanently step down baseline from "medium" -> "low" after 2 watchdog aborts so a racer
              // never gets trapped bouncing back into medium thinking spirals and dying early!
              if (watchdogRecoveries >= 2 && effectiveBaselineThinking === "medium") {
                effectiveBaselineThinking = "low";
              }
              if (!isFrontierRacer && watchdogRecoveries >= 2) {
                // Sticky thinking-strip on Flash racers after 2 total spirals prevents repeat re-ignition
                keepThinkingStripped = true;
              }
              const salvagedBlock = formatThinkingSalvageBlock(
                watchdog.getLastThinkingTail(1_200, msgCountBefore),
              );
              if (consecutiveRacerWatchdogs >= (isFrontierRacer ? 2 : 1)) {
                if (!restoreRacerThinking) restoreRacerThinking = effectiveBaselineThinking;
                unlockToolTurnsRemaining = 2;
                // Strip prior assistant thinking blocks and strictly enforce BigModel-safe `low` thinking
                // (NEVER `"off"` on forced-thinking Z.AI models where omitting `reasoning_effort` upgrades to `"max"`!).
                sharedState.stripThinkingNextTurn = true;
                try {
                  session.setThinkingLevel(resolveSafeLowThinking(modelSel));
                } catch {
                  // ignore
                }
              } else if (effectiveBaselineThinking !== modelSel.thinkingLevel && !restoreRacerThinking) {
                try {
                  session.setThinkingLevel(effectiveBaselineThinking);
                } catch {
                  // ignore
                }
              }
              const activeLimits = watchdog.getActiveLimits();
              const detail =
                racerLengthNoTool || watchdog.getReason() === "thinking_spiral"
                  ? `exceeded ${activeLimits.maxThinkingCharsNoTool} thinking chars without a tool call`
                  : `exceeded ${Math.round(activeLimits.maxSingleTurnNoToolMs / 1000)}s without executing a tool`;
              nextPrompt =
                `[TURN WATCHDOG] Your previous turn ${detail}.${salvagedBlock}` +
                `Continue directly from your partial notes above — do NOT re-derive from scratch. Emit ONE short concrete tool call (\`write\`/\`bash\`/\`http_probe\`/\`gdb_probe\`) right now.`;
              continue;
            }
            consecutiveRacerWatchdogs = 0;
            if (unlockToolTurnsRemaining === 0) {
              if (restoreRacerThinking) {
                try {
                  session.setThinkingLevel(restoreRacerThinking);
                } catch {
                  // ignore
                }
                restoreRacerThinking = undefined;
              }
              if (!keepThinkingStripped) {
                sharedState.stripThinkingNextTurn = false;
              }
            }

            const pendingAction = control?.shiftPendingAction(workerId);
            if (pendingAction) {
              await session.waitForIdle().catch(() => {});
              if (pendingAction.type === "switch_model") {
                const fromModel = currentModelLabel;
                await session.setModel(pendingAction.selection.model);
                session.setThinkingLevel(pendingAction.selection.thinkingLevel);
                currentModelLabel = pendingAction.selection.label;
                repos.workers.update(workerId, { modelId: pendingAction.selection.label });
                eventBus.emit("worker.model_switched", {
                  jobId,
                  workerId,
                  fromModel,
                  toModel: pendingAction.selection.label,
                  thinkingLevel: pendingAction.selection.thinkingLevel,
                  actor: pendingAction.actor,
                });
                nextPrompt = `[OPERATOR MODEL SWITCH] Model switched to ${pendingAction.selection.label}. Continue solving empirically.`;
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
              continue;
            }

            // Early-giveup continuation nudge for racers that already made tool progress
            const remCostRatio =
              budget.maxCostUsd > 0 ? (budget.maxCostUsd - totalCurrentCost()) / budget.maxCostUsd : 0;
            const remTimeRatio =
              budget.maxDurationSec > 0
                ? (budget.maxDurationSec - (Date.now() - startedAtMs) / 1000) / budget.maxDurationSec
                : 0;
            if (
              sharedState.turnIndex >= 1 &&
              racerEarlyGiveupNudges < 2 &&
              remCostRatio > 0.15 &&
              remTimeRatio > 0.15 &&
              sharedState.turnIndex < budget.maxTurnsPerWorker
            ) {
              racerEarlyGiveupNudges += 1;
              nextPrompt =
                `You stopped without calling \`submit_flag\` while ${(remTimeRatio * 100).toFixed(0)}% of wall-clock budget remains. ` +
                `Keep testing your assigned exploit plan empirically via tools and submit the verified flag once recovered.`;
              continue;
            }

            break;
          }
        } finally {
          activeRacerSessions.delete(workerId);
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

        return {
          costUsd,
          inputTokens: stats.tokens.input,
          outputTokens: stats.tokens.output,
        };
      } catch {
        repos.workers.update(workerId, { status: "failed" });
        return { costUsd: workerCosts.get(workerId) ?? 0, inputTokens: 0, outputTokens: 0 };
      } finally {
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
      const settled = raceRes.forcedAbort
        ? [...workerCosts.values()].map((costUsd) => ({ costUsd, inputTokens: 0, outputTokens: 0 }))
        : raceRes.value;
      const racerCostUsd = settled.reduce((s, r) => s + r.costUsd, 0) + midRaceOracleCostUsd;
      const racerInputTokens = settled.reduce((s, r) => s + r.inputTokens, 0) + midRaceOracleInTokens;
      const racerOutputTokens = settled.reduce((s, r) => s + r.outputTokens, 0) + midRaceOracleOutTokens;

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
      if (wallTimer) clearTimeout(wallTimer);
      unsubBudget?.();
      control?.signal.removeEventListener("abort", onExternalCancel);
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

      const solveStartedAtMs = Date.now();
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
      const durationMs = Date.now() - startedAtMs;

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
          durationMs: Date.now() - startedAtMs,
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
