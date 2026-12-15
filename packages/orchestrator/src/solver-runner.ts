import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createAgentSession,
  DefaultResourceLoader,
  SessionManager,
  SettingsManager,
} from "@earendil-works/pi-coding-agent";
import {
  createId,
  nowIso,
  type SolveBudget,
} from "@claptheflag/core";
import type {
  PreparedChallenge,
  RunningTargetHandle,
} from "@claptheflag/adapters";
import { MemoryAgentRuntime } from "@claptheflag/memory";
import {
  createPhase2ExtensionFactories,
  createSandboxTools,
  createSharedExtensionState,
  inspectInjection,
  isSubsumedByStrongerUnrejected,
  normFlagInner,
  type CtfExtensionContext,
  type UnrejectedCandidateInfo,
} from "@claptheflag/pi-extensions";
import {
  SwappableSandboxHandle,
  type SandboxHandle,
} from "@claptheflag/sandbox";
import { createFastInjectionClassifier } from "./injection-classifier.js";
import {
  capOracleThinkingLevel,
  consultFrontierOracle,
  distillAbortedThinkingCheckpoint,
  formatOraclePlanForRacer,
  harvestWorkspaceSourceSnippets,
  type FrontierOracleBrief,
  type FrontierOracleResult,
} from "./frontier-oracle.js";
import { attachSessionStreamEvents } from "./job-control.js";
import { RacingSolverRunner, type PendingFrontierOracleHandle } from "./racing-runner.js";
import { runPhase0Recon, selectInitialImageProfile } from "./recon.js";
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
  sleepWithAbort,
  SOLVER_SYSTEM_PROMPT,
  type LlmTurnWatchdogHandle,
  type PriorGroundedFlagCandidate,
  type SolveChallengeOptions,
  type SolveChallengeResult,
} from "./solver-common.js";
import { StallDetector } from "./stall-detector.js";
import { createSubagentSpawner } from "./subagent-runner.js";

export type { SolveChallengeOptions, SolveChallengeResult };

export class ProgressiveSolverRunner {
  private readonly racer = new RacingSolverRunner();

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
    const stagingDir = join(tmpdir(), `claptheflag-stage-${jobId}`);
    mkdirSync(stagingDir, { recursive: true });

    let prepared: PreparedChallenge | undefined;
    let targetHandle: RunningTargetHandle | undefined;
    let sandbox: SandboxHandle | undefined;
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
        strategyMode: "progressive",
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

      // 1. Start challenge target container/service if required
      if (adapter.startTarget) {
        targetHandle = await adapter.startTarget(prepared, jobId);
      }

      // 2. Provision base sandbox & upload staged attachments (creates immutable /work/.orig)
      const solverModelSel = modelPool.getTier("standard");
      const memoryModelSel = modelPool.getTier("memory");
      const workerId = createId("wrk");
      const sessionDir = join(opts.sessionsRootDir ?? join(appConfig.dataDir, "sessions"), jobId);
      mkdirSync(sessionDir, { recursive: true });
      const sessionManager = SessionManager.create("/work", sessionDir);

      const networkMode = targetHandle?.networkName
        ? "benchmark_bridge"
        : targetHandle?.host || targetHandle?.url
          ? "online_ctf"
          : appConfig.sandbox.networkMode;

      // Pre-select specialized image from declared category before container #1 so known
      // web/pwn/rev/crypto tasks avoid creating, uploading, and destroying a throwaway ctf-base container.
      let initialImage = selectInitialImageProfile(spec.category);
      if (initialImage !== "ctf-base" && !(await sandboxProvider.hasImage(initialImage))) {
        initialImage = "ctf-base";
      }

      sandbox = await sandboxProvider.create({
        jobId,
        workerId,
        imageProfile: initialImage,
        networkMode,
        targetNetworkName: targetHandle?.networkName,
        targetEnv: targetHandle?.env,
      });

      if (prepared.attachmentsDir) {
        await sandbox.uploadDirectory(prepared.attachmentsDir, "/work");
      }

      repos.jobs.update(jobId, { imageProfile: sandbox.imageProfile });

      repos.workers.create({
        id: workerId,
        jobId,
        role: "solver",
        modelId: solverModelSel.label,
        sandboxId: sandbox.id,
        piSessionFile: sessionManager.getSessionFile() ?? join(sessionDir, `${workerId}.jsonl`),
        status: "running",
        costUsd: 0,
        turns: 0,
        createdAt: nowIso(),
        updatedAt: nowIso(),
      });

      let latestSessionCost = 0;
      let subagentCostUsd = 0;
      let subagentInTokens = 0;
      let subagentOutTokens = 0;
      let oracleCostUsd = 0;
      let racerCostAcc = 0;

      const liveTargetEndpoint = targetHandle
        ? { url: targetHandle.url, host: targetHandle.host, port: targetHandle.port }
        : undefined;

      // 3. Spin up dedicated Memory Agent
      memory = new MemoryAgentRuntime({
        jobId,
        challenge: spec,
        liveTarget: liveTargetEndpoint,
        repos,
        eventBus,
        model: memoryModelSel.model,
        modelRuntime: modelPool.runtime,
        thinkingLevel: memoryModelSel.thinkingLevel,
        maxAsyncCostUsd: Math.max(0.05, budget.maxCostUsd * budget.memoryBudgetRatio),
        getSolverCostUsd: () => latestSessionCost + subagentCostUsd + oracleCostUsd + racerCostAcc,
      });

      // 4. Phase 0 deterministic Recon + automatic CVE pre-lookup
      repos.jobs.update(jobId, { status: "recon" });
      eventBus.emit("job.status", { jobId, status: "recon" });

      const reconReport = await runPhase0Recon({
        jobId,
        workerId,
        challenge: spec,
        sandbox,
        target: targetHandle,
        repos,
        memory,
        eventBus,
        modelPool,
        cveKb,
        hasImage: (p) => sandboxProvider.hasImage(p),
      });

      // 4b. Upgrade sandbox only if Phase 0 probe discovered a different specialized image (already verified available)
      if (reconReport.recommendedImage !== sandbox.imageProfile) {
        const prevSandbox = sandbox;
        // Preserve Phase-0 `/tmp/pwn_env` patched binary + bundled libc/ld across Phase-0 image upgrade!
        let pwnEnvTar: Buffer | undefined;
        try {
          const pwnRes = await prevSandbox.exec(
            "[ -d /tmp/pwn_env ] && tar -C /tmp -czf /tmp/_ctf_pwn_env.tar.gz pwn_env 2>/dev/null",
            { timeoutMs: 8_000 },
          );
          if (pwnRes.exitCode === 0) {
            const buf = await prevSandbox.readFile("/tmp/_ctf_pwn_env.tar.gz").catch(() => undefined);
            if (buf && buf.length > 0 && buf.length <= 12 * 1024 * 1024) {
              pwnEnvTar = buf;
            }
          }
        } catch {
          // Non-fatal
        }
        sandbox = await sandboxProvider.create({
          jobId,
          workerId,
          imageProfile: reconReport.recommendedImage,
          networkMode,
          targetNetworkName: targetHandle?.networkName,
          targetEnv: targetHandle?.env,
        });
        if (prepared.attachmentsDir) {
          await sandbox.uploadDirectory(prepared.attachmentsDir, "/work");
        }
        if (pwnEnvTar && pwnEnvTar.length > 0) {
          try {
            await sandbox.writeFile("/tmp/_ctf_pwn_env.tar.gz", pwnEnvTar);
            await sandbox.exec(
              "tar --no-same-owner -C /tmp -xzf /tmp/_ctf_pwn_env.tar.gz 2>/dev/null; rc=$?; rm -f /tmp/_ctf_pwn_env.tar.gz; exit $rc",
              { timeoutMs: 8_000 },
            );
          } catch {
            // Non-fatal
          }
        }
        await prevSandbox.destroy();
        repos.workers.update(workerId, { sandboxId: sandbox.id });
      }

      const swappableSandbox = new SwappableSandboxHandle(sandbox);
      sandbox = swappableSandbox;

      repos.jobs.update(jobId, {
        imageProfile: sandbox.imageProfile,
        status: "solving",
      });
      eventBus.emit("job.status", { jobId, status: "solving" });

      // Anchor real Pi Session Tree checkpoint for Clean-Room / Tainted Rollback navigation
      const postReconAnchorId = sessionManager.appendCustomEntry("ctf_checkpoint", {
        label: "checkpoint:post-recon",
        summary: reconReport.summary,
      });
      sessionManager.appendLabelChange(postReconAnchorId, "checkpoint:post-recon");

      repos.sessionTree.insertNode({
        nodeId: postReconAnchorId,
        workerId,
        entryType: "branch_mark",
        label: "checkpoint:post-recon",
        summary: reconReport.summary,
        tokens: 0,
        createdAt: nowIso(),
      });

      // Anchor the actual solving budget clock AFTER target build/start & Phase 0 recon
      // so slow cold Docker target builds never steal solve wall-clock or trigger premature stalls.
      solveStartedAtMs = Date.now();

      // 5. Launch isolated Pi AgentSession with full Phase 2 extensions
      const sharedRejectedFlags = new Set<string>();
      const sharedHoneypotFlags = new Set<string>();
      const sharedState = createSharedExtensionState(postReconAnchorId, sharedRejectedFlags, sharedHoneypotFlags);
      const allowedHosts = extractAllowedTargetHosts(spec, targetHandle);
      const classifyInjection = createFastInjectionClassifier({ jobId, repos, modelPool });

      let oracleInTokens = 0;
      let oracleOutTokens = 0;
      let oracleBrief: FrontierOracleBrief | undefined;
      let oracleSourceSnippets: string | undefined;
      let oracleConsulted = false;
      let pendingOraclePlan:
        | {
            stallReason: string;
            desiredPlans: number;
            hardBudgetMs: number;
            waitForBeforeTurn0: boolean;
            isStrongOracleBudget?: boolean;
          }
        | undefined;

      const getCurrentCostUsd = () =>
        latestSessionCost + subagentCostUsd + oracleCostUsd + (memory?.getCostUsd() ?? 0);
      control?.bindRuntime({ memory, budget, startedAtMs: solveStartedAtMs, getCostUsd: getCurrentCostUsd });

      const initialObservedCount = repos.memory.countLedger(jobId, {
        statuses: ["observed", "verified"],
      });
      const primaryFrontierSel = modelPool.getFrontierPool()[0];
      const frontierPolicy =
        appConfig.models.defaults.frontierPolicy ?? "oracle_plus_flash_swarm";
      const isSwarmPolicy =
        frontierPolicy === "hybrid_frontier_swarm" || frontierPolicy === "oracle_plus_flash_swarm";
      const isFrontierFirst = Boolean(
        primaryFrontierSel &&
          primaryFrontierSel.label === solverModelSel.label &&
          primaryFrontierSel.thinkingLevel === solverModelSel.thinkingLevel,
      );
      const stallDetector = new StallDetector(
        isFrontierFirst
          ? {
              // Frontier-First mode: primary solver is already the flagship model — give it a generous
              // continuous solving window (62% / 12 turns) instead of interrupting at 36% for a no-op upgrade!
              branchTimeRatio: 0.62,
              minTurnsForBranchTimeStall: 12,
              hardBranch0TimeRatio: 0,
              ...opts.stallConfig,
            }
          : frontierPolicy === "hybrid_frontier_swarm"
            ? {
                // Fast Flash L0 for quick Easy/Med solves; escalate stalled/hard tasks cleanly (~28%-36% wall-clock)
                // straight into interactive Frontier + clean-room Flash Hybrid Swarm with ~64-72% time remaining!
                branchTimeRatio: 0.28,
                minTurnsForBranchTimeStall: 6,
                hardBranch0TimeRatio: 0.36,
                ...opts.stallConfig,
              }
            : frontierPolicy === "oracle_plus_flash_swarm"
              ? {
                  // Low-cost Flash-first scaling: escalate stuck single Flash at ~32% (~115s),
                  // while actively progressing L0 gets grace up to 42% (~150s) before Oracle + Swarm scaling!
                  branchTimeRatio: 0.32,
                  minTurnsForBranchTimeStall: 6,
                  hardBranch0TimeRatio: 0.42,
                  ...opts.stallConfig,
                }
              : {
                  branchTimeRatio: 0.36,
                  minTurnsForBranchTimeStall: 6,
                  hardBranch0TimeRatio: 0.45,
                  ...opts.stallConfig,
                },
        initialObservedCount,
      );
      let escalationLevel = 0; // 0 = initial, 1 = clean-room rollback done, 2 = post-oracle/upgraded, 3 = racing
      let isRunningOnFrontier = isFrontierFirst;
      let consecutiveWatchdogAborts = 0;
      let lastAbortWasLoop = false;
      let l0CodeExecTurns = 0;
      let lastL0SalvagedTail = "";
      let l0AbortedCheckpoint = "";
      let l0DistilledThisStreak = false;
      let l0LastAbortedThinkingChars = 0;
      let lastL0StallReason: string | undefined;
      let l0EscalatedFromWatchdog = false;
      let l0WrongFlags = 0;
      let pendingL0WrongFlagReason: string | undefined;
      const recentConcreteProgress: boolean[] = [];
      let lastObservedCount = initialObservedCount;
      let lastObservedGrowthTurn = -1;
      let restoreThinkingLevelAfterUnlock: typeof solverModelSel.thinkingLevel | undefined;
      let pendingRestoreModelAfterUnlock:
        | { model: typeof solverModelSel.model; thinkingLevel: typeof solverModelSel.thinkingLevel; label: string }
        | undefined;
      let activeSessionRef: { setThinkingLevel: (level: typeof solverModelSel.thinkingLevel) => void } | undefined;
      let watchdogRef: LlmTurnWatchdogHandle | undefined;
      let getBaseWatchdogLimitsRef:
        | (() => {
            maxSingleTurnNoToolMs: number;
            maxThinkingCharsNoTool: number;
            firstDeltaTimeoutMs: number;
            nonLoopCharExtension: number;
            nonLoopMsExtension: number;
          })
        | undefined;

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
        startedAtMs: solveStartedAtMs,
        sessionDir,
        cveKb,
        classifyInjection,
        allowedTargetHosts: allowedHosts,
        networkMode,
        targetHandle,
        parentSignal: control?.signal,
        onSubagentCost: (delta, tokens) => {
          subagentCostUsd += delta;
          if (tokens) {
            subagentInTokens += tokens.inputTokens;
            subagentOutTokens += tokens.outputTokens;
          }
        },
      });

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

      const extCtx: CtfExtensionContext = {
        jobId,
        workerId,
        challenge: spec,
        liveTarget: liveTargetEndpoint,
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
        startedAtMs: solveStartedAtMs,
        shared: sharedState,
        getCurrentCostUsd,
        verifyFlag: async (flag) => adapter.verifyFlag(prepared!, flag),
        onFlagAccepted: (flag) => {
          repos.jobs.update(jobId, { status: "solved", acceptedFlag: flag });
          memory?.dispose();
        },
        onWrongFlag: ({ flag, reason, hasCloseSelfObservedFlag }) => {
          l0WrongFlags += 1;
          // Give L0 a 1-turn grace period whenever submit_flag found a close self-observed clean candidate
          // (e.g. 1-char transcription typo) so it can read the diff hint and submit verbatim!
          if (hasCloseSelfObservedFlag && l0WrongFlags === 1) {
            return;
          }
          const elapsedSec = (Date.now() - solveStartedAtMs) / 1000;
          if (
            !isFrontierFirst &&
            isSwarmPolicy &&
            escalationLevel < 3 &&
            (l0WrongFlags >= 2 || (l0WrongFlags >= 1 && elapsedSec >= budget.maxDurationSec * 0.2))
          ) {
            pendingL0WrongFlagReason = `L0 submitted ${l0WrongFlags} WRONG_FLAG(s) (latest '${flag}': ${reason})`;
          }
        },
        onTurnEnd: (turnInfo) => {
          const wasPostWatchdog = consecutiveWatchdogAborts > 0;
          if (turnInfo.toolCount > 0) {
            consecutiveWatchdogAborts = 0;
            lastAbortWasLoop = false;
            l0FrontierConsecutiveErrors = 0;
            l0ConsecutiveProviderRetries = 0;
            sharedState.stripThinkingNextTurn = false;
            if (
              turnInfo.toolSignatures.some(
                (s) =>
                  s.startsWith("bash:") ||
                  s.startsWith("write(") ||
                  s.startsWith("edit:") ||
                  s.startsWith("http_probe:") ||
                  s.startsWith("gdb_probe:") ||
                  s.startsWith("browser_eval:") ||
                  s.startsWith("tty_"),
              )
            ) {
              l0CodeExecTurns += 1;
            }
          }
          if (turnInfo.toolCount > 0 && pendingRestoreModelAfterUnlock) {
            // Fast action-unlock turn succeeded in executing a tool — hand control straight back to flagship Frontier!
            l0AbortedCheckpoint = "";
            l0DistilledThisStreak = false;
            l0LastAbortedThinkingChars = 0;
            return {
              abortReason: "restore_model_after_unlock",
              trigger: "restore_model_after_unlock",
            };
          }
          if (turnInfo.toolCount > 0) {
            l0AbortedCheckpoint = "";
            l0DistilledThisStreak = false;
            l0LastAbortedThinkingChars = 0;
            if (l0UnlockToolTurnsRemaining > 0) {
              l0UnlockToolTurnsRemaining -= 1;
            }
            if (l0UnlockToolTurnsRemaining === 0 && restoreThinkingLevelAfterUnlock && activeSessionRef) {
              try {
                activeSessionRef.setThinkingLevel(restoreThinkingLevelAfterUnlock);
                activeL0ThinkingLevel = restoreThinkingLevelAfterUnlock;
              } catch {
                // ignore
              }
              restoreThinkingLevelAfterUnlock = undefined;
            }
            // Endgame `"low"`-thinking sprint:
            // - Final `<=35s` (and `>15s`): step down to safe `"low"` for the endgame.
            // - Mid-solve `criticalFlagSprintNextTurn` (with >35s left): step down to safe `"low"` for 1 turn
            //   AND arm `restoreThinkingLevelAfterUnlock` so `"high"`/`"xhigh"` restores automatically if WRONG_FLAG!
            const remWallForSprintMs = Math.max(0, solveStartedAtMs + budget.maxDurationSec * 1000 - Date.now());
            const inFinalWallSprint = sharedState.turnIndex >= 1 && remWallForSprintMs > 15_000 && remWallForSprintMs <= 35_000;
            const wantsCriticalSprint = Boolean(sharedState.criticalFlagSprintNextTurn);
            if ((wantsCriticalSprint || inFinalWallSprint) && activeSessionRef && isStrongL0Thinking()) {
              if (wantsCriticalSprint && !inFinalWallSprint) {
                if (!restoreThinkingLevelAfterUnlock) restoreThinkingLevelAfterUnlock = activeL0ThinkingLevel;
                l0UnlockToolTurnsRemaining = Math.max(l0UnlockToolTurnsRemaining, 1);
              }
              try {
                const safeLow = resolveSafeLowThinking(isRunningOnFrontier && primaryFrontierSel ? primaryFrontierSel : solverModelSel);
                activeSessionRef.setThinkingLevel(safeLow);
                activeL0ThinkingLevel = safeLow;
              } catch {
                // ignore
              }
            }
            // CRITICAL: always restore/sync watchdog ceilings after a recovery/Turn-0 tool execution
            // so later turns inside the same `session.prompt()` run never stay stuck at stale Turn-0/recovery caps!
            const baseLims = getBaseWatchdogLimitsRef?.();
            if (baseLims) {
              watchdogRef?.updateLimits(baseLims);
            }
            if (sharedState.criticalFlagSprintNextTurn) {
              sharedState.criticalFlagSprintNextTurn = false;
            }
          }
          if (sharedState.acceptedFlag || sharedState.pendingRollback) return;
          if (pendingL0WrongFlagReason && escalationLevel < 3) {
            const wfReason = pendingL0WrongFlagReason;
            pendingL0WrongFlagReason = undefined;
            return { abortReason: wfReason, trigger: "l0_wrong_flag" };
          }
          // Stop triggering stalls once we've already used Level 1 & Level 2 (and Level 3 if eligible)
          if (escalationLevel >= 3) return;
          recentConcreteProgress.push(turnInfo.hadConcreteProgress);
          if (recentConcreteProgress.length > 3) recentConcreteProgress.shift();
          const observedVerifiedCount = repos.memory.countLedger(jobId, {
            statuses: ["observed", "verified"],
          });
          if (observedVerifiedCount > lastObservedCount) {
            lastObservedCount = observedVerifiedCount;
            lastObservedGrowthTurn = turnInfo.turnIndex;
          }
          const elapsedSec = (Date.now() - solveStartedAtMs) / 1000;
          const evalRes = stallDetector.evaluateTurn({
            turnIndex: turnInfo.turnIndex,
            toolSignatures: turnInfo.toolSignatures,
            hadError: turnInfo.hadError,
            hadConcreteProgress: turnInfo.hadConcreteProgress,
            totalCostUsd: getCurrentCostUsd(),
            maxJobCostUsd: budget.maxCostUsd,
            observedVerifiedCount,
            contestedCount: memory?.getContestedCount() ?? 0,
            semanticLoopBlocks: sharedState.semanticLoopBlocks,
            elapsedSec,
            maxDurationSec: budget.maxDurationSec,
          });
          if (evalRes.stalled && evalRes.reason) {
            // Never abort an actively progressing branch prematurely because of a single rc=1 turn:
            // - Frontier / L2: protect on branch_time_share / no_progress_time whenever ANY of last 3 turns progressed.
            // - L0 in oracle_plus_flash_swarm: protect actively progressing L0 up to 40% wall-clock, extending to 50%
            //   ONLY when genuinely converging (unsubmitted clean flag OR recent new verified/observed ledger growth).
            const hadRecentProgress = recentConcreteProgress.some(Boolean);
            const hadVeryRecentProgress = recentConcreteProgress.slice(-2).some(Boolean);
            if (
              isRunningOnFrontier &&
              hadRecentProgress &&
              elapsedSec < budget.maxDurationSec * 0.72 &&
              (evalRes.trigger === "branch_time_share" || evalRes.trigger === "no_progress_time")
            ) {
              return undefined;
            }
            const liveUnrejectedPool: UnrejectedCandidateInfo[] = [];
            for (const cand of sharedState.observedCleanFlags.keys()) {
              if (!sharedState.rejectedFlags.has(cand) && !sharedState.honeypotFlags.has(cand)) {
                liveUnrejectedPool.push({ flag: cand, coverageRatio: 1, directClean: true });
              }
            }
            if (sharedState.groundedAssembledFlags) {
              for (const cand of sharedState.groundedAssembledFlags.keys()) {
                if (
                  !sharedState.observedCleanFlags.has(cand) &&
                  !sharedState.rejectedFlags.has(cand) &&
                  !sharedState.honeypotFlags.has(cand)
                ) {
                  const meta = sharedState.groundedCandidateMeta?.get(cand);
                  liveUnrejectedPool.push({
                    flag: cand,
                    coverageRatio: meta?.coverageRatio ?? 0.95,
                    directClean: false,
                  });
                }
              }
            }
            const hasFreshUnsubmittedCleanFlag = liveUnrejectedPool.some((c) => {
              if (isSubsumedByStrongerUnrejected(c.flag, c.coverageRatio, liveUnrejectedPool, Boolean(c.directClean))) {
                return false;
              }
              const firstSeen = sharedState.observedFlagFirstSeenTurn?.get(c.flag) ?? turnInfo.turnIndex;
              return turnInfo.turnIndex - firstSeen <= 3;
            });
            const isActivelyConvergingL0 =
              hadVeryRecentProgress &&
              !turnInfo.hadError &&
              !wasPostWatchdog &&
              hasFreshUnsubmittedCleanFlag;
            const l0GraceRatio = isActivelyConvergingL0 ? 0.50 : !turnInfo.hadError ? 0.40 : 0.32;
            if (
              isSwarmPolicy &&
              escalationLevel === 0 &&
              hadVeryRecentProgress &&
              evalRes.trigger === "branch_time_share" &&
              elapsedSec < budget.maxDurationSec * l0GraceRatio
            ) {
              return undefined;
            }
            return { abortReason: evalRes.reason, trigger: evalRes.trigger };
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
        model: solverModelSel.model,
        thinkingLevel: solverModelSel.thinkingLevel,
        noTools: "builtin",
        customTools: createSandboxTools(sandbox, {
          defaultTimeoutSec: Math.min(30, Math.ceil(appConfig.sandbox.limits.defaultExecTimeoutMs / 1000)),
          maxTimeoutSec: Math.max(90, Math.ceil(appConfig.sandbox.limits.defaultExecTimeoutMs / 1000)),
          maxOutputBytes: appConfig.sandbox.limits.maxOutputBytes,
          getRemainingBudgetSec: () => Math.max(0, budget.maxDurationSec - (Date.now() - solveStartedAtMs) / 1000),
          // Prevent blind Turn-0 scripts from burning 90s, and bound L0 Phase-1 bash commands
          // against L0's ~42% escalation window so an unbenchmarked L0 brute-force never traps L0 past ~48% wall-clock!
          getDynamicMaxTimeoutSec: () => {
            if (sharedState.turnIndex === 0) return 30;
            if (escalationLevel === 0 && isSwarmPolicy && !isFrontierFirst) {
              const elapsedSec = (Date.now() - solveStartedAtMs) / 1000;
              const escalationCap = Math.min(90, Math.max(30, Math.ceil(budget.maxDurationSec * 0.42 - elapsedSec) + 12));
              return elapsedSec >= budget.maxDurationSec * 0.25 ? Math.min(60, escalationCap) : escalationCap;
            }
            return undefined;
          },
        }),
        resourceLoader: loader,
        sessionManager,
        settingsManager: SettingsManager.inMemory({
          compaction: buildCompactionSettingsForModels([
            solverModelSel.model,
            ...modelPool.getFrontierPool().map((s) => s.model),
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
      activeSessionRef = session;

      let timedOut = false;
      const solverWallAbort = new AbortController();
      const onControlCancelForOracle = () => solverWallAbort.abort();
      if (control?.signal.aborted) {
        solverWallAbort.abort();
      } else {
        control?.signal.addEventListener("abort", onControlCancelForOracle, { once: true });
      }
      let wallTimer: NodeJS.Timeout | undefined;
      const armWallTimer = () => {
        if (wallTimer) clearTimeout(wallTimer);
        const remainingMs = Math.max(100, solveStartedAtMs + budget.maxDurationSec * 1000 - Date.now());
        wallTimer = setTimeout(() => {
          timedOut = true;
          solverWallAbort.abort();
          void session.abort();
        }, remainingMs);
        wallTimer.unref?.();
      };
      armWallTimer();
      const unsubBudget = control?.onBudgetUpdated(() => armWallTimer());

      let currentModelLabel = solverModelSel.label;
      control?.registerWorker({
        workerId,
        role: "solver",
        session,
        sessionManager,
        sandbox: swappableSandbox,
        getModelLabel: () => currentModelLabel,
        setModelLabel: (label) => {
          currentModelLabel = label;
        },
      });

      const isCryptoMathTask =
        spec.category === "crypto" || reconReport.inferredCategory === "crypto";
      const isHeavyReasoningTask =
        isCryptoMathTask ||
        sandbox.imageProfile === "ctf-crypto" ||
        reconReport.recommendedImage === "ctf-crypto" ||
        spec.category === "pwn" ||
        spec.category === "rev" ||
        (spec.category as string) === "reverse" ||
        sandbox.imageProfile === "ctf-rev-pwn";
      let activeL0ThinkingLevel = solverModelSel.thinkingLevel;
      let l0UnlockToolTurnsRemaining = 0;
      const isStrongL0Thinking = () =>
        activeL0ThinkingLevel === "high" || activeL0ThinkingLevel === "xhigh";
      const computeL0TurnLimits = (consecutive: number, wasLoop: boolean) => {
        const onFrontier = isRunningOnFrontier && !pendingRestoreModelAfterUnlock;
        const strongThinking = isStrongL0Thinking();
        const remainingWallMs = Math.max(0, solveStartedAtMs + budget.maxDurationSec * 1000 - Date.now());
        const isUnlock = Boolean(
          pendingRestoreModelAfterUnlock ||
            restoreThinkingLevelAfterUnlock === "high" ||
            restoreThinkingLevelAfterUnlock === "xhigh",
        );
        const obsCps = watchdogRef?.getObservedCharsPerSec() ?? 0;
        const l0StrongBaseline =
          solverModelSel.thinkingLevel === "high" ||
          solverModelSel.thinkingLevel === "xhigh" ||
          Boolean(isRunningOnFrontier);
        // Pass ONLY `criticalFlagSprintNextTurn` as `endgameSprint` so `computeWatchdogTurnLimits`'s internal
        // `isEndgameWall` handles wall-clock endgame AND preserves `isDeepPostBreakthrough` protection!
        const endgameSprint = Boolean(sharedState.criticalFlagSprintNextTurn);
        if (pendingRestoreModelAfterUnlock) {
          // `pendingRestoreModelAfterUnlock` runs `fastSel` at `low` thinking — monotonic across retries!
          const unlockLims = computeWatchdogTurnLimits({
            isStrongThinking: false,
            isStrongBaseline: l0StrongBaseline,
            isFrontier: false,
            isHeavyLegacy: isHeavyReasoningTask,
            consecutiveAborts: Math.max(1, consecutive),
            lastAbortWasLoop: wasLoop,
            overrideBaseMs: opts.maxSingleTurnNoToolMs,
            overrideBaseChars: opts.maxThinkingCharsNoTool,
            remainingWallMs,
            completedToolTurns: sharedState.turnIndex,
            isUnlockTurn: true,
            lastAbortedThinkingChars: l0LastAbortedThinkingChars,
            observedCharsPerSec: obsCps,
            endgameSprint,
          });
          return unlockLims;
        }
        return computeWatchdogTurnLimits({
          isStrongThinking: strongThinking,
          isStrongBaseline: l0StrongBaseline,
          isFrontier: onFrontier,
          isHeavyLegacy: isHeavyReasoningTask,
          consecutiveAborts: consecutive,
          lastAbortWasLoop: wasLoop,
          overrideBaseMs: opts.maxSingleTurnNoToolMs,
          overrideBaseChars: opts.maxThinkingCharsNoTool,
          remainingWallMs,
          completedToolTurns: sharedState.turnIndex,
          isUnlockTurn: isUnlock,
          lastAbortedThinkingChars: l0LastAbortedThinkingChars,
          observedCharsPerSec: obsCps,
          endgameSprint,
        });
      };
      const baseL0Limits = computeL0TurnLimits(0, false);
      const maxSingleTurnNoToolMs = baseL0Limits.maxSingleTurnNoToolMs;
      const maxThinkingCharsNoTool = baseL0Limits.maxThinkingCharsNoTool;
      const maxEarlyGiveupNudges = opts.maxEarlyGiveupNudges ?? 2;

      const watchdog = attachLlmTurnWatchdog({
        session,
        maxSingleTurnNoToolMs,
        maxThinkingCharsNoTool,
        firstDeltaTimeoutMs: baseL0Limits.firstDeltaTimeoutMs,
        nonLoopCharExtension: baseL0Limits.nonLoopCharExtension,
        nonLoopMsExtension: baseL0Limits.nonLoopMsExtension,
        getRemainingWallMs: () => Math.max(0, solveStartedAtMs + budget.maxDurationSec * 1000 - Date.now()),
        shouldSuppress: () => Boolean(timedOut || control?.cancelled || control?.paused || sharedState.acceptedFlag),
      });
      watchdogRef = watchdog;
      getBaseWatchdogLimitsRef = () => {
        const b = computeL0TurnLimits(0, false);
        return {
          maxSingleTurnNoToolMs: b.maxSingleTurnNoToolMs,
          maxThinkingCharsNoTool: b.maxThinkingCharsNoTool,
          firstDeltaTimeoutMs: b.firstDeltaTimeoutMs,
          nonLoopCharExtension: b.nonLoopCharExtension,
          nonLoopMsExtension: b.nonLoopMsExtension,
        };
      };

      const unsub = attachSessionStreamEvents({
        session,
        eventBus,
        jobId,
        workerId,
        onStats: (cost) => {
          latestSessionCost = cost;
        },
      });

      const initialBrief =
        repos.memory.getBrief(jobId, "shared_ground_truth")?.markdown ??
        memory.ledger.renderDeterministicBrief(jobId, ["shared_ground_truth"]);

      // Deterministically pre-load up to 8.5KB of clean (injection-free) priority-ranked original source snippets
      // into L0 Turn-0 so single- and multi-file challenges align on Tier-0 code immediately across repeated trials.
      let l0PreloadedSources: string | undefined;
      try {
        const harvestedTurn0 = await harvestWorkspaceSourceSnippets(sandbox, 8_500, solverWallAbort.signal);
        const origRaw = harvestedTurn0.originalOnly.trim();
        if (origRaw && origRaw.length <= 9_000 && inspectInjection(origRaw).injectionRisk === "none") {
          l0PreloadedSources = origRaw;
        }
      } catch {
        // Non-fatal; L0 can always read files via tools
      }

      const isRevBinaryTask =
        (spec.category === "rev" ||
          (spec.category as string) === "reverse" ||
          reconReport.inferredCategory === "rev") &&
        sandbox.imageProfile === "ctf-rev-pwn" &&
        /stripped\/relocatable ELF|is a stripped ELF binary|relocatable ELF/i.test(
          `${reconReport.summary}\n${reconReport.keyObservations.join("\n")}`,
        );
      let nextPrompt = buildInitialUserPrompt(
        spec,
        reconReport.summary,
        initialBrief,
        targetHandle,
        l0PreloadedSources,
        {
          cryptoMathPhase1: isCryptoMathTask && Boolean(l0PreloadedSources && /^=== \/work\//m.test(l0PreloadedSources)),
          revBinaryPhase1: isRevBinaryTask,
          webInteractivePhase1: Boolean(targetHandle?.url && !isHeavyReasoningTask && !isRevBinaryTask),
          imageProfile: sandbox.imageProfile,
        },
      );
      let taintedRollbacksUsed = 0;
      let escalatedToRacing = false;
      let racingWorkersOverride: number | undefined = opts.racingWorkers;
      let watchdogRecoveriesUsed = 0;
      let earlyGiveupNudgesUsed = 0;
      let frontierErrorFallbacksUsed = 0;
      let l0ProviderRetries = 0;
      let l0ConsecutiveProviderRetries = 0;
      let l0ContentFilterRecoveries = 0;
      let l0FrontierConsecutiveErrors = 0;

      const upgradeInPlaceToFrontier = async (reasonText: string, promptText: string): Promise<void> => {
        escalationLevel = 2;
        recentConcreteProgress.length = 0;
        restoreThinkingLevelAfterUnlock = undefined;
        l0UnlockToolTurnsRemaining = 0;
        const frontierPool = modelPool.getFrontierPool();
        const frontierSel = frontierPool[0];
        if (frontierSel) {
          await session.setModel(frontierSel.model);
          session.setThinkingLevel(frontierSel.thinkingLevel);
          activeL0ThinkingLevel = frontierSel.thinkingLevel;
          currentModelLabel = frontierSel.label;
          isRunningOnFrontier = true;
          repos.workers.update(workerId, { modelId: frontierSel.label });
        }
        stallDetector.resetBranchBaseline({
          turnIndex: sharedState.turnIndex,
          observedVerifiedCount: repos.memory.countLedger(jobId, {
            statuses: ["observed", "verified"],
          }),
          contestedCount: memory?.getContestedCount() ?? 0,
          semanticLoopBlocks: sharedState.semanticLoopBlocks,
          totalCostUsd: getCurrentCostUsd(),
          elapsedSec: (Date.now() - solveStartedAtMs) / 1000,
          branchTimeRatioOverride: 0.36,
          minTurnsOverride: 6,
        });
        eventBus.emit("worker.escalated", {
          jobId,
          workerId,
          level: 2,
          action: "model_upgrade",
          detail: `${reasonText} -> ${frontierSel?.label ?? "unchanged"} (thinking=${frontierSel?.thinkingLevel ?? "unchanged"})`,
        });
        nextPrompt = promptText;
      };

      const runOracleAndEscalateToFlashSwarm = async (
        reasonText: string,
        remainingCostRatio: number,
        remainingTimeRatio: number,
        callOpts?: { fromWatchdog?: boolean },
      ): Promise<boolean> => {
        lastL0StallReason = reasonText;
        if (callOpts?.fromWatchdog) {
          l0EscalatedFromWatchdog = true;
        }
        if (!memory) return false;
        const desiredSwarmWorkers = Math.max(
          2,
          Math.min(
            racingWorkersOverride ?? appConfig.models.defaults.racingWorkers ?? 2,
            appConfig.maxConcurrentSandboxes,
          ),
        );

        // Hybrid Frontier Swarm (`hybrid_frontier_swarm`): SKIP the blocking 40-84s tool-less 1-shot Oracle
        // and immediately hand L0's warm container + verified trace history to an interactive tool-using
        // Frontier Racer #1 (`glm-5.3` low) paired with a clean-room orthogonal Flash Racer #2!
        if (frontierPolicy === "hybrid_frontier_swarm") {
          memory.refreshDeterministicBriefs();
          const postCostRatio =
            budget.maxCostUsd > 0 ? (budget.maxCostUsd - getCurrentCostUsd()) / budget.maxCostUsd : 0;
          const postTimeRatio =
            budget.maxDurationSec > 0
              ? (budget.maxDurationSec - (Date.now() - solveStartedAtMs) / 1000) / budget.maxDurationSec
              : 0;
          if (postCostRatio >= 0.18 && postTimeRatio >= 0.2) {
            escalationLevel = 3;
            const frontierLabel = primaryFrontierSel?.label ?? solverModelSel.label;
            eventBus.emit("worker.escalated", {
              jobId,
              workerId,
              level: 3,
              action: "escalate_racing",
              detail: `Direct Hybrid Frontier Swarm (${frontierLabel} warm + ${solverModelSel.label} clean-room, ${(postTimeRatio * 100).toFixed(0)}% time left): ${reasonText.slice(0, 100)}`,
            });
            escalatedToRacing = true;
            return true;
          }
          // Tight remaining time/budget: upgrade L0 in-place to Frontier without destroying context!
          if (primaryFrontierSel && !isRunningOnFrontier && postCostRatio >= 0.1) {
            await upgradeInPlaceToFrontier(
              `In-place Frontier takeover (${reasonText})`,
              `[FRONTIER TAKEOVER] Upgraded in-place to ${primaryFrontierSel.label} with ${(postTimeRatio * 100).toFixed(0)}% time left (${reasonText}). ` +
                `Review verified facts & workspace scripts, fix the root bug empirically with tools, and submit the verified flag.`,
            );
            // Keep strong same-model Frontier tiering (`high`/`xhigh`), while capping distinct slower Frontier models to `low` under tight time
            if (primaryFrontierSel.label !== solverModelSel.label) {
              const safeLow = resolveSafeLowThinking(primaryFrontierSel);
              try {
                session.setThinkingLevel(safeLow);
                activeL0ThinkingLevel = safeLow;
              } catch {
                // ignore
              }
            }
            return false;
          }
          escalationLevel = 2;
          nextPrompt = `[PROGRESS CHECK] ${reasonText}. Verify your key assumption empirically right now and submit the flag.`;
          return false;
        }

        // Refresh deterministic brief in 0ms; Oracle #1 already reads raw tool traces,
        // solver scripts, and workspace sources directly without paying a blocking 5-14s LLM flush.
        memory.refreshDeterministicBriefs();

        // Adaptive Async / Pipelined Oracle #1 (Option B2):
        // Enable whenever Frontier differs from standard (either distinct model OR distinct higher thinking tier
        // on a high-concurrency provider with >= 6 slots), so warm Racer #1 iterates immediately while
        // Racer #2 pre-boots its clean container in parallel and awaits Plan #2 before Turn-0.
        const asyncOracleEnabled = process.env.CLAPTHEFLAG_ASYNC_ORACLE !== "0";
        const allStats = modelPool.concurrencyLimiter?.getStats();
        const solverProviderName = solverModelSel.label.includes("/")
          ? solverModelSel.label.slice(0, solverModelSel.label.indexOf("/"))
          : "";
        const modelCap = allStats?.[solverModelSel.label]?.maxConcurrent;
        const providerCap = solverProviderName ? allStats?.[solverProviderName]?.maxConcurrent : undefined;
        const definedCaps = [modelCap, providerCap].filter(
          (v): v is number => typeof v === "number" && v > 0,
        );
        const effectiveSolverConcurrency =
          !modelPool.concurrencyLimiter || definedCaps.length === 0
            ? Number.POSITIVE_INFINITY
            : Math.min(...definedCaps);
        const oracleThinkingTier = primaryFrontierSel
          ? capOracleThinkingLevel(primaryFrontierSel, solverModelSel)
          : "low";
        const isStrongOracleBudget = oracleThinkingTier === "high" || oracleThinkingTier === "xhigh";
        // Same-model tool-less Oracle parity guard: when Frontier uses the exact same model AND effective
        // thinking tier as L0 (e.g. standard=high, frontier=xhigh capped->high), a tool-less 1-shot Oracle
        // has strictly less capability than tool-using Racers. Skip dead-air Oracle #1 and launch orthogonal
        // high-thinking Racers immediately!
        const hasToollessOracleAdvantage = Boolean(
          primaryFrontierSel &&
            (primaryFrontierSel.label !== solverModelSel.label ||
              oracleThinkingTier !== solverModelSel.thinkingLevel),
        );
        const hasDistinctFrontier = Boolean(
          hasToollessOracleAdvantage &&
            primaryFrontierSel &&
            isDistinctModelTier(primaryFrontierSel, solverModelSel) &&
            (primaryFrontierSel.label !== solverModelSel.label || effectiveSolverConcurrency >= 6),
        );
        if (
          !hasToollessOracleAdvantage &&
          !timedOut &&
          !solverWallAbort.signal.aborted &&
          remainingCostRatio >= 0.15 &&
          remainingTimeRatio >= 0.14
        ) {
          oracleConsulted = true;
          pendingOraclePlan = undefined;
          escalationLevel = 3;
          eventBus.emit("worker.escalated", {
            jobId,
            workerId,
            level: 3,
            action: "escalate_racing",
            detail: `Direct ${desiredSwarmWorkers}x parallel Flash Swarm (${solverModelSel.label}, ${(remainingTimeRatio * 100).toFixed(0)}% time left; skipped same-tier tool-less Oracle #1)`,
          });
          escalatedToRacing = true;
          return true;
        }
        if (
          asyncOracleEnabled &&
          hasDistinctFrontier &&
          !oracleConsulted &&
          !timedOut &&
          !solverWallAbort.signal.aborted &&
          remainingCostRatio >= 0.28 &&
          remainingTimeRatio >= 0.25
        ) {
          oracleConsulted = true;
          const remMsNow = Math.max(0, solveStartedAtMs + budget.maxDurationSec * 1000 - Date.now());
          const elapsedSecNow = (Date.now() - solveStartedAtMs) / 1000;
          const oracleStallReason =
            lastL0SalvagedTail.length >= 80
              ? `${reasonText}\nL0 Partial Analysis Tail: ${lastL0SalvagedTail.slice(-600)}`
              : reasonText;
          const oracleHardBudgetMs = isStrongOracleBudget
            ? Math.min(70_000, Math.max(40_000, Math.floor(remMsNow * 0.34)))
            : Math.min(74_000, Math.max(36_000, Math.floor(remMsNow * 0.34)));
          // Only gate warm Racer #1 Turn-0 on early low-activity watchdog spirals (never after L0 already explored late)
          const waitForBeforeTurn0 = Boolean(
            callOpts?.fromWatchdog && l0CodeExecTurns < 3 && elapsedSecNow < budget.maxDurationSec * 0.2,
          );
          pendingOraclePlan = {
            stallReason: oracleStallReason,
            desiredPlans: desiredSwarmWorkers,
            hardBudgetMs: oracleHardBudgetMs,
            waitForBeforeTurn0,
            isStrongOracleBudget,
          };
          escalationLevel = 3;
          eventBus.emit("worker.escalated", {
            jobId,
            workerId,
            level: 3,
            action: "escalate_racing",
            detail: `Scaling to ${desiredSwarmWorkers}x parallel low-cost Flash Swarm (${solverModelSel.label}, ${(remainingTimeRatio * 100).toFixed(0)}% time left; async Oracle #1 pipelined${waitForBeforeTurn0 ? ", gated Turn-0" : ""})`,
          });
          escalatedToRacing = true;
          return true;
        }

        // Restrained 1-shot consultation (fires AT MOST ONCE per job when distinct Oracle advantage exists;
        // NEVER block a worker for 40s on a tool-less same-model Oracle when `<22%` time remains!)
        const allowLateFreshOracle =
          !hasToollessOracleAdvantage &&
          Boolean(primaryFrontierSel) &&
          primaryFrontierSel!.label !== solverModelSel.label &&
          (remainingCostRatio < 0.22 || remainingTimeRatio < 0.22);
        if (
          (hasToollessOracleAdvantage || allowLateFreshOracle) &&
          !oracleConsulted &&
          !timedOut &&
          !solverWallAbort.signal.aborted &&
          remainingCostRatio >= 0.15 &&
          remainingTimeRatio >= 0.18
        ) {
          oracleConsulted = true;
          const remMsNow = Math.max(0, solveStartedAtMs + budget.maxDurationSec * 1000 - Date.now());
          const oracleStallReason =
            lastL0SalvagedTail.length >= 80
              ? `${reasonText}\nL0 Partial Analysis Tail: ${lastL0SalvagedTail.slice(-600)}`
              : reasonText;
          const oracleHardBudgetMs = isStrongOracleBudget
            ? Math.min(70_000, Math.max(40_000, Math.floor(remMsNow * 0.34)))
            : Math.min(74_000, Math.max(36_000, Math.floor(remMsNow * 0.34)));
          const oracleAbort = new AbortController();
          const onWallForOracle = () => oracleAbort.abort();
          if (solverWallAbort.signal.aborted) {
            oracleAbort.abort();
          } else {
            solverWallAbort.signal.addEventListener("abort", onWallForOracle, { once: true });
          }
          let oracleRace: Awaited<ReturnType<typeof raceWithHardAbort<Awaited<ReturnType<typeof consultFrontierOracle>>>>>;
          try {
            oracleRace = await raceWithHardAbort(
              consultFrontierOracle({
                jobId,
                workerId,
                spec,
                reconReport,
                sandbox,
                memory,
                repos,
                modelPool,
                stallReason: oracleStallReason,
                desiredPlans: desiredSwarmWorkers,
                maxTotalMs: oracleHardBudgetMs,
                signal: oracleAbort.signal,
              }),
              {
                signal: oracleAbort.signal,
                hardTimeoutMs: oracleHardBudgetMs + (isStrongOracleBudget ? 75_000 : 38_000),
                abortGraceMs: 6_000,
                onAbort: () => oracleAbort.abort(),
              },
            );
          } finally {
            solverWallAbort.signal.removeEventListener("abort", onWallForOracle);
          }
          const consultRes = oracleRace.forcedAbort
            ? {
                costUsd: 0,
                inputTokens: 0,
                outputTokens: 0,
                elapsedMs: oracleHardBudgetMs,
                skippedReason: "oracle_hard_timeout",
              }
            : oracleRace.value;
          oracleCostUsd += consultRes.costUsd;
          oracleInTokens += consultRes.inputTokens;
          oracleOutTokens += consultRes.outputTokens;
          if ("brief" in consultRes && consultRes.brief) {
            oracleBrief = consultRes.brief;
          }
          if ("originalSourceSnippets" in consultRes && consultRes.originalSourceSnippets) {
            oracleSourceSnippets = consultRes.originalSourceSnippets;
          }
          eventBus.emit("worker.escalated", {
            jobId,
            workerId,
            level: 2,
            action: "frontier_oracle",
            detail:
              "brief" in consultRes && consultRes.brief
                ? `1-shot Oracle (${consultRes.modelLabel}, $${consultRes.costUsd.toFixed(4)}, ${Math.round(consultRes.elapsedMs / 1000)}s) produced ${consultRes.brief.plans.length} orthogonal blueprints`
                : `1-shot Oracle skipped/fallback (${consultRes.skippedReason ?? "none"})`,
          });
        }
        if (timedOut || solverWallAbort.signal.aborted || control?.cancelled) {
          return false;
        }

        // Recompute remaining budget/time after the brief 1-shot Oracle consultation
        const postOracleCost = getCurrentCostUsd();
        const postCostRatio =
          budget.maxCostUsd > 0 ? (budget.maxCostUsd - postOracleCost) / budget.maxCostUsd : 0;
        const postTimeRatio =
          budget.maxDurationSec > 0
            ? (budget.maxDurationSec - (Date.now() - solveStartedAtMs) / 1000) / budget.maxDurationSec
            : 0;

        if (postCostRatio >= 0.25 && postTimeRatio >= 0.22) {
          escalationLevel = 3;
          eventBus.emit("worker.escalated", {
            jobId,
            workerId,
            level: 3,
            action: "escalate_racing",
            detail: `Scaling to ${desiredSwarmWorkers}x parallel low-cost Flash Swarm (${solverModelSel.label}, ${(postTimeRatio * 100).toFixed(0)}% time left)`,
          });
          escalatedToRacing = true;
          return true;
        }

        // Tight remaining time/budget: stay in-place on Flash and execute Oracle Plan 1 immediately!
        escalationLevel = 2;
        recentConcreteProgress.length = 0;
        restoreThinkingLevelAfterUnlock = undefined;
        l0UnlockToolTurnsRemaining = 0;
        const tightStayThinking =
          solverModelSel.thinkingLevel === "high" || solverModelSel.thinkingLevel === "xhigh"
            ? solverModelSel.thinkingLevel
            : resolveSafeLowThinking(solverModelSel);
        try {
          session.setThinkingLevel(tightStayThinking);
          activeL0ThinkingLevel = tightStayThinking;
        } catch {
          // ignore
        }
        stallDetector.resetBranchBaseline({
          turnIndex: sharedState.turnIndex,
          observedVerifiedCount: repos.memory.countLedger(jobId, {
            statuses: ["observed", "verified"],
          }),
          contestedCount: memory?.getContestedCount() ?? 0,
          semanticLoopBlocks: sharedState.semanticLoopBlocks,
          totalCostUsd: postOracleCost,
          elapsedSec: (Date.now() - solveStartedAtMs) / 1000,
          branchTimeRatioOverride: 0.45,
          minTurnsOverride: 6,
        });
        if (oracleBrief) {
          sharedState.activeOraclePlan = formatOraclePlanForRacer(oracleBrief, 0).slice(0, 1000);
        }
        nextPrompt = oracleBrief
          ? `${formatOraclePlanForRacer(oracleBrief, 0)}\n\nExecute Plan #1 empirically right now and submit the verified flag.`
          : `[PROGRESS CHECK] ${reasonText}. Step back, check verified observations via \`ask_memory\`, and execute your highest-leverage exploit path decisively.`;
        // Mark oracle:diagnosis seen for this worker so before_agent_start does not duplicate it next turn
        memory.markCurrentAlertsSeen(workerId);
        return false;
      };

      try {
        while (!timedOut && !sharedState.acceptedFlag && !control?.cancelled) {
          if (control?.paused) {
            repos.workers.update(workerId, { status: "paused" });
            await control.waitIfPaused();
            if (control.cancelled || timedOut) break;
            repos.workers.update(workerId, { status: "running" });
          }

          const msgCountBefore = session.state.messages.length;
          const turnLimits = computeL0TurnLimits(consecutiveWatchdogAborts, lastAbortWasLoop);
          const promptGuard = watchdog.beginPrompt({
            maxSingleTurnNoToolMs: turnLimits.maxSingleTurnNoToolMs,
            maxThinkingCharsNoTool: turnLimits.maxThinkingCharsNoTool,
            firstDeltaTimeoutMs: turnLimits.firstDeltaTimeoutMs,
            nonLoopCharExtension: turnLimits.nonLoopCharExtension,
            nonLoopMsExtension: turnLimits.nonLoopMsExtension,
          });
          let promptThrewHandled = false;

          try {
            const promptRes = await raceWithHardAbort(session.prompt(nextPrompt), {
              signal: solverWallAbort.signal,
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
              !sharedState.acceptedFlag &&
              !timedOut &&
              !control?.cancelled &&
              !control?.paused &&
              !control?.hasPendingAction(workerId) &&
              !watchdog.didFire() &&
              !sharedState.pendingRollback &&
              !sharedState.stallInterruptReason
            ) {
              const errText = err instanceof Error ? err.message : String(err);
              if (isContentFilterProviderError(errText) && l0ContentFilterRecoveries < 2) {
                l0ContentFilterRecoveries += 1;
                const cfRes = await recoverFromContentFilterReset({
                  session,
                  sessionManager,
                  sharedState,
                  anchorId: postReconAnchorId,
                  jobId,
                  workerId,
                  spec,
                  memory,
                  liveTarget: liveTargetEndpoint,
                });
                if (cfRes.recovered) {
                  nextPrompt = cfRes.nextPrompt;
                  promptThrewHandled = true;
                } else if (isRunningOnFrontier && !isFrontierFirst && frontierErrorFallbacksUsed < 2) {
                  frontierErrorFallbacksUsed += 1;
                  restoreThinkingLevelAfterUnlock = undefined;
                  pendingRestoreModelAfterUnlock = undefined;
                  l0UnlockToolTurnsRemaining = 0;
                  await session.waitForIdle().catch(() => {});
                  await session.setModel(solverModelSel.model);
                  session.setThinkingLevel(solverModelSel.thinkingLevel);
                  activeL0ThinkingLevel = solverModelSel.thinkingLevel;
                  currentModelLabel = solverModelSel.label;
                  isRunningOnFrontier = false;
                  repos.workers.update(workerId, { modelId: solverModelSel.label });
                  nextPrompt =
                    `Frontier model encountered a content filter error (${errText.slice(0, 120)}); ` +
                    `fell back to ${solverModelSel.label} (thinking=${solverModelSel.thinkingLevel}). Continue solving empirically.`;
                  promptThrewHandled = true;
                } else {
                  throw err;
                }
              } else if (
                isTransientProviderError(errText) &&
                l0ConsecutiveProviderRetries < 5 &&
                l0ProviderRetries < 8
              ) {
                if (isRunningOnFrontier && !isFrontierFirst) {
                  l0FrontierConsecutiveErrors += 1;
                  if (l0FrontierConsecutiveErrors >= 2 && frontierErrorFallbacksUsed < 2) {
                    frontierErrorFallbacksUsed += 1;
                    restoreThinkingLevelAfterUnlock = undefined;
                    pendingRestoreModelAfterUnlock = undefined;
                    l0UnlockToolTurnsRemaining = 0;
                    await session.waitForIdle().catch(() => {});
                    await session.setModel(solverModelSel.model);
                    session.setThinkingLevel(solverModelSel.thinkingLevel);
                    activeL0ThinkingLevel = solverModelSel.thinkingLevel;
                    currentModelLabel = solverModelSel.label;
                    isRunningOnFrontier = false;
                    repos.workers.update(workerId, { modelId: solverModelSel.label });
                    nextPrompt =
                      `Frontier model encountered repeated transient API errors (${errText.slice(0, 120)}); ` +
                      `fell back to ${solverModelSel.label} (thinking=${solverModelSel.thinkingLevel}). Continue solving empirically.`;
                    promptThrewHandled = true;
                  }
                }
                if (!promptThrewHandled) {
                  l0ProviderRetries += 1;
                  l0ConsecutiveProviderRetries += 1;
                  await session.waitForIdle().catch(() => {});
                  const isTruncArgs = isTruncatedToolArgsError(errText);
                  const backoffMs = isTruncArgs
                    ? Math.min(4_000, 1_500 * l0ConsecutiveProviderRetries)
                    : Math.min(12_000, 3_000 * l0ConsecutiveProviderRetries);
                  const slept = await sleepWithAbort(backoffMs, [
                    solverWallAbort.signal,
                    control?.signal,
                  ]);
                  if (!slept || sharedState.acceptedFlag || timedOut || control?.cancelled) {
                    break;
                  }
                  const userMsgPushed = session.state.messages
                    .slice(msgCountBefore)
                    .some((m) => m?.role === "user");
                  if (userMsgPushed) {
                    const compactHint = isTruncArgs
                      ? " Keep tool arguments compact; use write() for multi-line scripts instead of large inline bash arguments."
                      : "";
                    nextPrompt = `[API RETRY] Previous API call hit a transient network/provider error (${errText.slice(0, 120)}).${compactHint} Continue solving empirically from your current progress.`;
                  }
                  promptThrewHandled = true;
                }
              } else if (isRunningOnFrontier && !isFrontierFirst && frontierErrorFallbacksUsed < 2) {
                frontierErrorFallbacksUsed += 1;
                restoreThinkingLevelAfterUnlock = undefined;
                pendingRestoreModelAfterUnlock = undefined;
                l0UnlockToolTurnsRemaining = 0;
                await session.waitForIdle().catch(() => {});
                await session.setModel(solverModelSel.model);
                session.setThinkingLevel(solverModelSel.thinkingLevel);
                activeL0ThinkingLevel = solverModelSel.thinkingLevel;
                currentModelLabel = solverModelSel.label;
                isRunningOnFrontier = false;
                repos.workers.update(workerId, { modelId: solverModelSel.label });
                nextPrompt =
                  `Frontier model encountered an API error (${errText.slice(0, 120)}); ` +
                  `fell back to ${solverModelSel.label} (thinking=${solverModelSel.thinkingLevel}). Continue solving empirically.`;
                promptThrewHandled = true;
              } else {
                throw err;
              }
            }
          } finally {
            promptGuard.stopTimer();
          }
          if (promptThrewHandled) {
            continue;
          }

          if (sharedState.acceptedFlag || timedOut || control?.cancelled) {
            break;
          }

          const hitLengthTruncatedNoTool =
            !watchdog.didFire() && watchdog.wasLengthTruncatedNoTool(msgCountBefore);
          const turnWatchdogFired = watchdog.didFire() || hitLengthTruncatedNoTool;
          const turnWatchdogReason = hitLengthTruncatedNoTool ? "thinking_spiral" : watchdog.getReason();

          if (
            sharedState.lastTurnFailedToolChoiceRequired &&
            !turnWatchdogFired &&
            !sharedState.pendingRollback &&
            !sharedState.stallInterruptReason &&
            !control?.hasPendingAction(workerId)
          ) {
            sharedState.lastTurnFailedToolChoiceRequired = false;
            await session.waitForIdle().catch(() => {});
            continue;
          }

          // Detect resolved non-retryable / transient / 1301 provider errors (`stopReason === "error"` does not throw)
          const resolvedProviderErr = watchdog.getResolvedProviderError(msgCountBefore);
          if (
            resolvedProviderErr &&
            !turnWatchdogFired &&
            !sharedState.pendingRollback &&
            !sharedState.stallInterruptReason &&
            !control?.hasPendingAction(workerId)
          ) {
            const isTransientErr = isTransientProviderError(resolvedProviderErr);
            const isContentFilterErr = isContentFilterProviderError(resolvedProviderErr);
            if (isContentFilterErr && l0ContentFilterRecoveries < 2) {
              l0ContentFilterRecoveries += 1;
              const cfRes = await recoverFromContentFilterReset({
                session,
                sessionManager,
                sharedState,
                anchorId: postReconAnchorId,
                jobId,
                workerId,
                spec,
                memory,
                liveTarget: liveTargetEndpoint,
              });
              if (cfRes.recovered) {
                nextPrompt = cfRes.nextPrompt;
                continue;
              }
            }
            if (isRunningOnFrontier && !isFrontierFirst && frontierErrorFallbacksUsed < 2) {
              l0FrontierConsecutiveErrors += 1;
              if (
                !isTransientErr ||
                l0FrontierConsecutiveErrors >= 2 ||
                l0ConsecutiveProviderRetries >= 5 ||
                l0ProviderRetries >= 8
              ) {
                frontierErrorFallbacksUsed += 1;
                restoreThinkingLevelAfterUnlock = undefined;
                pendingRestoreModelAfterUnlock = undefined;
                l0UnlockToolTurnsRemaining = 0;
                await session.waitForIdle().catch(() => {});
                await session.setModel(solverModelSel.model);
                session.setThinkingLevel(solverModelSel.thinkingLevel);
                activeL0ThinkingLevel = solverModelSel.thinkingLevel;
                currentModelLabel = solverModelSel.label;
                isRunningOnFrontier = false;
                repos.workers.update(workerId, { modelId: solverModelSel.label });
                nextPrompt =
                  `Frontier model returned a provider error (${resolvedProviderErr.slice(0, 140)}); ` +
                  `fell back to ${solverModelSel.label} (thinking=${solverModelSel.thinkingLevel}). Continue solving empirically from your current progress.`;
                continue;
              }
            }
            if (isTransientErr && l0ConsecutiveProviderRetries < 5 && l0ProviderRetries < 8) {
              // If L0 already crossed its wall-clock cap before a long truncated-args/provider error,
              // escalate straight to Racing instead of burning another 40-80s retrying in L0 and missing the Racing window!
              const errElapsedSec = (Date.now() - solveStartedAtMs) / 1000;
              const errElapsedRatio = budget.maxDurationSec > 0 ? errElapsedSec / budget.maxDurationSec : 0;
              if (
                Boolean(memory) &&
                escalationLevel === 0 &&
                isSwarmPolicy &&
                !isFrontierFirst &&
                (errElapsedRatio >= 0.42 || (errElapsedRatio >= 0.35 && sharedState.turnIndex >= 3))
              ) {
                const remC = budget.maxCostUsd > 0 ? (budget.maxCostUsd - getCurrentCostUsd()) / budget.maxCostUsd : 0;
                const remT = Math.max(0, 1 - errElapsedRatio);
                if (remT >= 0.14 && remC >= 0.15) {
                  const shouldBreakToSwarm = await runOracleAndEscalateToFlashSwarm(
                    `L0 transient API/truncated-args error after ${Math.round(errElapsedSec)}s (${sharedState.turnIndex} turns)`,
                    remC,
                    remT,
                  );
                  if (shouldBreakToSwarm) break;
                  if (escalationLevel > 0) continue;
                }
              }
              l0ProviderRetries += 1;
              l0ConsecutiveProviderRetries += 1;
              await session.waitForIdle().catch(() => {});
              const isTruncArgs = isTruncatedToolArgsError(resolvedProviderErr);
              const backoffMs = isTruncArgs
                ? Math.min(4_000, 1_500 * l0ConsecutiveProviderRetries)
                : Math.min(12_000, 3_000 * l0ConsecutiveProviderRetries);
              const slept = await sleepWithAbort(backoffMs, [
                solverWallAbort.signal,
                control?.signal,
              ]);
              if (!slept || sharedState.acceptedFlag || timedOut || control?.cancelled) break;
              const userMsgPushed = session.state.messages
                .slice(msgCountBefore)
                .some((m) => m?.role === "user");
              if (userMsgPushed) {
                const compactHint = isTruncArgs
                  ? " Keep tool arguments compact; use write() for multi-line scripts instead of large inline bash arguments."
                  : "";
                nextPrompt = `[API RETRY] Previous API call hit a transient error (${resolvedProviderErr.slice(0, 120)}).${compactHint} Continue solving empirically from your current progress.`;
              }
              continue;
            }
          }

          if (!turnWatchdogFired) {
            consecutiveWatchdogAborts = 0;
            lastAbortWasLoop = false;
            l0DistilledThisStreak = false;
            sharedState.stripThinkingNextTurn = false;
            // Restore full reasoning once all unlock stabilization turn(s) finish!
            if (l0UnlockToolTurnsRemaining === 0 && restoreThinkingLevelAfterUnlock) {
              try {
                session.setThinkingLevel(restoreThinkingLevelAfterUnlock);
                activeL0ThinkingLevel = restoreThinkingLevelAfterUnlock;
              } catch {
                // ignore
              }
              restoreThinkingLevelAfterUnlock = undefined;
            }
          }

          // Operator / Commander live control actions (highest priority after flag/cancel)
          const pendingAction = control?.shiftPendingAction(workerId);
          if (pendingAction) {
            await session.waitForIdle().catch(() => {});
            if (pendingAction.type === "switch_model") {
              const fromModel = currentModelLabel;
              restoreThinkingLevelAfterUnlock = undefined;
              pendingRestoreModelAfterUnlock = undefined;
              l0UnlockToolTurnsRemaining = 0;
              await session.setModel(pendingAction.selection.model);
              session.setThinkingLevel(pendingAction.selection.thinkingLevel);
              activeL0ThinkingLevel = pendingAction.selection.thinkingLevel;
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
              nextPrompt =
                `[OPERATOR MODEL SWITCH by ${pendingAction.actor}] Model switched from ${fromModel} to ${pendingAction.selection.label} ` +
                `(thinking=${pendingAction.selection.thinkingLevel}). Continue solving empirically from your current verified state.`;
              continue;
            }

            if (pendingAction.type === "branch_and_retry") {
              const abandonedLeafId = sessionManager.getLeafId() ?? undefined;
              const reason = pendingAction.guidance || `branch_retry_by_${pendingAction.actor}`;
              const { brief, supersededCount } = await memory.flushAndRenderCleanRoomBrief(
                workerId,
                reason,
                abandonedLeafId,
              );
              const resolvedTarget =
                pendingAction.targetNodeId && sessionManager.getEntry(pendingAction.targetNodeId)
                  ? pendingAction.targetNodeId
                  : postReconAnchorId;

              if (abandonedLeafId) {
                try {
                  sessionManager.appendLabelChange(abandonedLeafId, "dead-end:operator-branch");
                } catch {
                  // ignore
                }
                repos.sessionTree.insertNode({
                  nodeId: `branch_retry_${workerId}_${Date.now()}`,
                  workerId,
                  parentNodeId: abandonedLeafId,
                  entryType: "branch_mark",
                  label: "dead-end:operator-branch",
                  summary: `Branched by ${pendingAction.actor} (${supersededCount} unverified claims purged)`,
                  tokens: 0,
                  createdAt: nowIso(),
                });
              }

              sharedState.nextBranchSummary = brief;
              const currentLeaf = sessionManager.getLeafId();
              if (currentLeaf !== resolvedTarget) {
                await session.navigateTree(resolvedTarget, {
                  summarize: true,
                  label: `branch_retry:${pendingAction.actor}`,
                });
              }
              const newLeafId = sessionManager.getLeafId() ?? resolvedTarget;
              sharedState.lastCleanLeafId = newLeafId;

              stallDetector.resetBranchBaseline({
                turnIndex: sharedState.turnIndex,
                observedVerifiedCount: repos.memory.countLedger(jobId, {
                  statuses: ["observed", "verified"],
                }),
                contestedCount: memory.getContestedCount(),
                semanticLoopBlocks: sharedState.semanticLoopBlocks,
                totalCostUsd: getCurrentCostUsd(),
                elapsedSec: (Date.now() - solveStartedAtMs) / 1000,
              });

              eventBus.emit("worker.branched", {
                jobId,
                workerId,
                targetNodeId: resolvedTarget,
                newLeafId,
                reason,
                actor: pendingAction.actor,
              });

              nextPrompt =
                `${brief}\n\n` +
                `[CLEAN-ROOM BRANCH RETRY by ${pendingAction.actor}] Branched cleanly from node ${resolvedTarget}. ` +
                (pendingAction.guidance
                  ? `Operator/Commander guidance: ${pendingAction.guidance}`
                  : `Pursue a fresh, empirically verified exploit path.`);
              continue;
            }

            if (pendingAction.type === "escalate_racing") {
              await memory.flushSharedGroundTruth("operator_escalate_racing");
              if (pendingAction.racingWorkers) {
                racingWorkersOverride = pendingAction.racingWorkers;
              }
              eventBus.emit("worker.escalated", {
                jobId,
                workerId,
                level: 3,
                action: "escalate_racing",
                detail: `Escalated to heterogeneous Racing by ${pendingAction.actor}`,
              });
              lastL0StallReason = `Escalated to heterogeneous Racing by ${pendingAction.actor}`;
              escalatedToRacing = true;
              break;
            }
          }

          if (control?.paused) {
            await session.waitForIdle().catch(() => {});
            repos.workers.update(workerId, { status: "paused" });
            await control.waitIfPaused();
            if (control.cancelled || timedOut) break;
            repos.workers.update(workerId, { status: "running" });
            nextPrompt = `[RESUMED] Operator resumed solving. Continue empirically from your current progress.`;
            continue;
          }

          // Case 0: Single-turn LLM no-tool watchdog fired (hung SSE stream or runaway pure-CoT spiral)
          if (turnWatchdogFired) {
            await session.waitForIdle().catch(() => {});
            // CRITICAL: always clear any stale stall/rollback flags emitted on the aborted turn
            // so the next turn's tool calls (e.g. write exploit) are NEVER blocked by a stale interrupt!
            sharedState.stallInterruptReason = undefined;
            sharedState.stallInterruptTrigger = undefined;
            sharedState.pendingRollback = undefined;

            watchdogRecoveriesUsed += 1;
            consecutiveWatchdogAborts += 1;
            lastAbortWasLoop = turnWatchdogReason === "thinking_loop";
            if (watchdogRecoveriesUsed >= 6) {
              if (!isFrontierFirst && isSwarmPolicy && escalationLevel < 3) {
                const curC = getCurrentCostUsd();
                const remC = budget.maxCostUsd > 0 ? (budget.maxCostUsd - curC) / budget.maxCostUsd : 0;
                const remT =
                  budget.maxDurationSec > 0
                    ? (budget.maxDurationSec - (Date.now() - solveStartedAtMs) / 1000) / budget.maxDurationSec
                    : 0;
                if (remC >= 0.18 && remT >= 0.2) {
                  await runOracleAndEscalateToFlashSwarm(
                    `L0 reached ${watchdogRecoveriesUsed} watchdog aborts`,
                    remC,
                    remT,
                    { fromWatchdog: true },
                  );
                }
              }
              break;
            }

            // Capture the interrupted reasoning tail BEFORE escalation or recovery so neither Oracle #1 nor
            // the recovery turn suffers from amnesia (staying strictly on `resolveSafeLowThinking`, NEVER `off`!).
            const salvagedTail = lastAbortWasLoop ? "" : watchdog.getLastThinkingTail(2_200, msgCountBefore);
            if (salvagedTail.length >= 60) {
              lastL0SalvagedTail = salvagedTail;
            }
            const salvagedBlock = formatThinkingSalvageBlock(salvagedTail);
            const abortedDraft = lastAbortWasLoop ? "" : watchdog.getLastThinkingDraft(msgCountBefore);
            l0LastAbortedThinkingChars = Math.max(
              watchdog.getLastAbortedThinkingChars(),
              abortedDraft.length,
            );
            const remL0WallMs = Math.max(0, solveStartedAtMs + budget.maxDurationSec * 1000 - Date.now());
            // Anti-Amnesia Checkpoint Distiller: compress long non-looping interrupted thinking (>=18k chars)
            // into a <=160-word structured state checkpoint (`fast` tier, strictly `low` thinking, <=12s)
            // ONLY storing genuinely distilled output (`!usedFallback`) so raw tail fragments never masquerade
            // as structured checkpoints, and always preserving fresh salvage when distillation is skipped/falls back!
            let l0CheckpointUpdatedThisTurn = false;
            const skipL0Turn0LowUnlockDistill =
              sharedState.turnIndex === 0 &&
              activeL0ThinkingLevel !== "high" &&
              activeL0ThinkingLevel !== "xhigh" &&
              l0LastAbortedThinkingChars < 28_000;
            if (
              !lastAbortWasLoop &&
              !l0DistilledThisStreak &&
              !skipL0Turn0LowUnlockDistill &&
              l0LastAbortedThinkingChars >= 18_000 &&
              abortedDraft.length >= 4_000 &&
              remL0WallMs >= 25_000 &&
              !timedOut &&
              !control?.cancelled &&
              !solverWallAbort.signal.aborted
            ) {
              l0DistilledThisStreak = true;
              const distRes = await distillAbortedThinkingCheckpoint({
                modelPool,
                abortedThinkingDraft: abortedDraft,
                priorCheckpoint: l0AbortedCheckpoint || undefined,
                category: spec.category,
                timeoutMs: 7_000,
                signal: solverWallAbort.signal,
              });
              oracleCostUsd += distRes.costUsd;
              oracleInTokens += distRes.inputTokens;
              oracleOutTokens += distRes.outputTokens;
              if (!distRes.usedFallback && distRes.checkpoint) {
                l0AbortedCheckpoint = distRes.checkpoint;
                l0CheckpointUpdatedThisTurn = true;
              }
            }

            // Escalate L0 Flash on 2 consecutive aborts (or >=3 total once active with tools, or >=2 at Turn-0,
            // or >=28% elapsed with a watchdog abort).
            const l0ElapsedSec = (Date.now() - solveStartedAtMs) / 1000;
            const zeroCodeEscalateSec = Math.min(100, Math.max(65, Math.floor(budget.maxDurationSec * 0.28)));
            const maxTotalL0RecoveriesBeforeEscalate = l0CodeExecTurns === 0 ? 2 : 3;
            const shouldEscalateOnWatchdog =
              !isFrontierFirst &&
              escalationLevel < 2 &&
              (consecutiveWatchdogAborts >= 2 ||
                (isSwarmPolicy &&
                  (watchdogRecoveriesUsed >= maxTotalL0RecoveriesBeforeEscalate ||
                    (l0CodeExecTurns === 0 && (consecutiveWatchdogAborts >= 2 || l0ElapsedSec >= zeroCodeEscalateSec)) ||
                    (consecutiveWatchdogAborts >= 1 && l0ElapsedSec >= budget.maxDurationSec * 0.28))));
            if (shouldEscalateOnWatchdog) {
              consecutiveWatchdogAborts = 0;
              lastAbortWasLoop = false;
              l0DistilledThisStreak = false;
              if (isSwarmPolicy) {
                const curC = getCurrentCostUsd();
                const remC = budget.maxCostUsd > 0 ? (budget.maxCostUsd - curC) / budget.maxCostUsd : 0;
                const remT =
                  budget.maxDurationSec > 0
                    ? (budget.maxDurationSec - (Date.now() - solveStartedAtMs) / 1000) / budget.maxDurationSec
                    : 0;
                const shouldBreakToSwarm = await runOracleAndEscalateToFlashSwarm(
                  `Flash thinking/length spiral (${watchdogRecoveriesUsed}x at ${Math.round(l0ElapsedSec)}s, codeTurns=${l0CodeExecTurns})`,
                  remC,
                  remT,
                  { fromWatchdog: true },
                );
                if (shouldBreakToSwarm) break;
                continue;
              }
              await upgradeInPlaceToFrontier(
                `Upgraded after ${watchdogRecoveriesUsed} consecutive thinking/no-tool aborts`,
                `[ESCALATION LEVEL 2 — FRONTIER MODEL UPGRADE] Previous model got stuck in extended pure reasoning without calling tools.${salvagedBlock}` +
                  `You are now running on the frontier model. Immediately emit a concrete tool call (write/run a short Python verification script via \`bash\`) instead of lengthy in-head derivations.`,
              );
              continue;
            }

            // On Frontier:
            // - Turn-0 Abort #1 OR mid-solve 2nd+ consecutive abort: run fast action-unlock turn (safe low thinking)
            //   with `forceToolChoiceNextTurn` so Frontier matches the Turn-0 `16k/45s` unlock cap and restores cleanly on `turn_end`!
            if (isRunningOnFrontier && (consecutiveWatchdogAborts >= 2 || sharedState.turnIndex === 0)) {
              const targetFrontier = primaryFrontierSel ?? solverModelSel;
              const fastSel = modelPool.getTier("fast");
              sharedState.forceToolChoiceNextTurn = true;
              l0UnlockToolTurnsRemaining = Math.max(l0UnlockToolTurnsRemaining, 1);
              if (fastSel.label !== targetFrontier.label && !pendingRestoreModelAfterUnlock) {
                pendingRestoreModelAfterUnlock = {
                  model: targetFrontier.model,
                  thinkingLevel: targetFrontier.thinkingLevel,
                  label: targetFrontier.label,
                };
                try {
                  sharedState.stripThinkingNextTurn = true;
                  const safeLow = resolveSafeLowThinking(fastSel);
                  await session.setModel(fastSel.model);
                  session.setThinkingLevel(safeLow);
                  activeL0ThinkingLevel = safeLow;
                  currentModelLabel = `${fastSel.label} (unlock)`;
                } catch {
                  pendingRestoreModelAfterUnlock = undefined;
                }
              } else if (!pendingRestoreModelAfterUnlock) {
                if (!restoreThinkingLevelAfterUnlock) {
                  restoreThinkingLevelAfterUnlock = targetFrontier.thinkingLevel ?? "medium";
                }
                try {
                  sharedState.stripThinkingNextTurn = true;
                  const safeLow = resolveSafeLowThinking(targetFrontier);
                  session.setThinkingLevel(safeLow);
                  activeL0ThinkingLevel = safeLow;
                } catch {
                  // ignore
                }
              }
            }

            // On non-Frontier L0:
            // - Turn-0 Abort #1: step down to safe `low` unlock (`28k/70s`, monotonic!) with `tool_choice="required"`.
            // - Mid-solve (Turn 1+) Abort #1 on strong-baseline (`high`/`xhigh`): STAY at `high` with strictly
            //   monotonic bump (`44k/105s + 8k/15s`) so we NEVER trigger the `34k -> 24k` regression cliff!
            //   Only step down to `low` on Abort #2+ or confirmed repetition loops.
            const l0StrongBase =
              solverModelSel.thinkingLevel === "high" || solverModelSel.thinkingLevel === "xhigh";
            const l0StepDownThreshold = l0StrongBase && sharedState.turnIndex > 0 && !lastAbortWasLoop ? 2 : 1;
            if (!isRunningOnFrontier && (consecutiveWatchdogAborts >= l0StepDownThreshold || Boolean(restoreThinkingLevelAfterUnlock))) {
              if (!restoreThinkingLevelAfterUnlock && activeL0ThinkingLevel !== "low") {
                restoreThinkingLevelAfterUnlock = activeL0ThinkingLevel;
              }
              l0UnlockToolTurnsRemaining = Math.max(l0UnlockToolTurnsRemaining, 1);
              sharedState.forceToolChoiceNextTurn = true;
              try {
                const safeLow = resolveSafeLowThinking(solverModelSel);
                session.setThinkingLevel(safeLow);
                activeL0ThinkingLevel = safeLow;
              } catch {
                // ignore
              }
            } else if (!isRunningOnFrontier) {
              sharedState.forceToolChoiceNextTurn = true;
            }

            const nextRecoveryLimits = computeL0TurnLimits(consecutiveWatchdogAborts, lastAbortWasLoop);
            if (nextRecoveryLimits.stripThinkingNextTurn) {
              sharedState.stripThinkingNextTurn = true;
            }

            const activeLimits = watchdog.getActiveLimits();
            const detail =
              turnWatchdogReason === "thinking_loop"
                ? `entered a repetitive reasoning loop without emitting a tool call`
                : turnWatchdogReason === "thinking_spiral"
                  ? `exceeded ${activeLimits.maxThinkingCharsNoTool} thinking chars without emitting a tool call`
                  : `exceeded ${Math.round(activeLimits.maxSingleTurnNoToolMs / 1000)}s without executing any tool`;
            // Use fresh distilled Anti-Amnesia checkpoint when updated this turn, AND preserve a compact
            // `~550c` verbatim concluding tail on Turn 1+ even when distilled so a distiller summary can NEVER
            // erase a last-second breakthrough!
            const freshSalvageCap = !lastAbortWasLoop && sharedState.turnIndex > 0
              ? l0CheckpointUpdatedThisTurn
                ? 550
                : Math.max(nextRecoveryLimits.salvageMaxChars, 1_400)
              : 0;
            const recoverySalvageText =
              freshSalvageCap > 0
                ? watchdog.getLastThinkingTail(freshSalvageCap, msgCountBefore)
                : "";
            nextPrompt = buildWatchdogRecoveryPrompt({
              detail,
              salvageText: recoverySalvageText,
              checkpointBlock: lastAbortWasLoop ? undefined : (l0AbortedCheckpoint || undefined),
              consecutiveAborts: consecutiveWatchdogAborts,
              isLoop: lastAbortWasLoop,
              target: liveTargetEndpoint,
              isActionUnlock: Boolean(pendingRestoreModelAfterUnlock),
              completedToolTurns: sharedState.turnIndex,
              hardCapHint: {
                chars: nextRecoveryLimits.maxThinkingCharsNoTool,
                sec: nextRecoveryLimits.maxSingleTurnNoToolMs / 1000,
              },
            });
            continue;
          }

          // Case 0b: Restore flagship Frontier model immediately after a 1-turn fast action-unlock executed a tool!
          if (
            sharedState.stallInterruptTrigger === "restore_model_after_unlock" &&
            pendingRestoreModelAfterUnlock
          ) {
            sharedState.stallInterruptReason = undefined;
            sharedState.stallInterruptTrigger = undefined;
            await session.waitForIdle().catch(() => {});
            const restore = pendingRestoreModelAfterUnlock;
            pendingRestoreModelAfterUnlock = undefined;
            restoreThinkingLevelAfterUnlock = undefined;
            l0AbortedCheckpoint = "";
            l0DistilledThisStreak = false;
            l0LastAbortedThinkingChars = 0;
            l0UnlockToolTurnsRemaining = 0;
            consecutiveWatchdogAborts = 0;
            try {
              await session.setModel(restore.model);
              session.setThinkingLevel(restore.thinkingLevel);
              activeL0ThinkingLevel = restore.thinkingLevel;
              currentModelLabel = restore.label;
              repos.workers.update(workerId, { modelId: restore.label });
            } catch {
              // ignore
            }
            nextPrompt =
              `[FRONTIER RESUMED] Empirical tool call completed above. Resume solving with full ${restore.label} reasoning based on the real output.`;
            continue;
          }

          // Case A: Anti-AI Tainted Branch Rollback
          if (sharedState.pendingRollback) {
            if (taintedRollbacksUsed >= 3) {
              sharedState.pendingRollback = undefined;
              break;
            }
            taintedRollbacksUsed += 1;
            const rb = await performTaintedBranchRollback({
              session,
              sessionManager,
              sharedState,
              fallbackAnchorId: postReconAnchorId,
              jobId,
              workerId,
              repos,
              memory,
            });
            nextPrompt = rb.warningPrompt;
            continue;
          }

          // Case B: Stall Detector triggered -> Smart Non-Destructive Escalation Ladder
          if (sharedState.stallInterruptReason) {
            const stallReason = sharedState.stallInterruptReason;
            const stallTrigger = sharedState.stallInterruptTrigger;
            sharedState.stallInterruptReason = undefined;
            sharedState.stallInterruptTrigger = undefined;
            await session.waitForIdle();

            eventBus.emit("job.stalled", { jobId, workerId, reason: stallReason });

            const currentCost = getCurrentCostUsd();
            const remainingCostRatio =
              budget.maxCostUsd > 0 ? (budget.maxCostUsd - currentCost) / budget.maxCostUsd : 0;
            const remainingTimeRatio =
              budget.maxDurationSec > 0
                ? (budget.maxDurationSec - (Date.now() - solveStartedAtMs) / 1000) / budget.maxDurationSec
                : 0;

            if (
              currentCost >= budget.maxCostUsd ||
              sharedState.turnIndex >= budget.maxTurnsPerWorker ||
              remainingTimeRatio <= 0.05
            ) {
              break;
            }

            if (escalationLevel === 0) {
              const isLoopOrHallucination =
                stallTrigger === "no_progress_repetition" ||
                stallTrigger === "contested_hallucination_loop";
              const elapsedSecNow = (Date.now() - solveStartedAtMs) / 1000;
              // Under oracle_plus_flash_swarm, skip wasteful solo L1 Clean-Room Rollback once L0 has
              // already spent >= 6 turns or >= 15% wall-clock (Racer #2 already starts clean-room!).
              const directSwarmEscalation =
                isSwarmPolicy &&
                !isFrontierFirst &&
                (!isLoopOrHallucination ||
                  sharedState.turnIndex >= 5 ||
                  elapsedSecNow >= budget.maxDurationSec * 0.15);

              if (directSwarmEscalation) {
                // Low-cost scaling mode: 1-shot restrained Flagship Oracle consultation -> K parallel Flash Swarm!
                const shouldBreakToSwarm = await runOracleAndEscalateToFlashSwarm(
                  stallReason,
                  remainingCostRatio,
                  remainingTimeRatio,
                );
                if (shouldBreakToSwarm) break;
                continue;
              }

              if (!isLoopOrHallucination && !isFrontierFirst) {
                // Full-upgrade mode time/budget stall (NOT a repetitive error/hallucination loop):
                // Preserve all uncurated context & scripts — upgrade IN-PLACE directly to Frontier (L2)!
                await upgradeInPlaceToFrontier(
                  `Lossless frontier upgrade on ${stallTrigger ?? "time_stall"} (preserved active context)`,
                  `[ESCALATION LEVEL 2 — FRONTIER MODEL UPGRADE] Upgraded to frontier model to accelerate verification and exploit completion (${stallReason}). ` +
                    `Review your concrete findings, scripts, and any candidate flags already recovered above, then verify and submit the flag decisively.`,
                );
                continue;
              }

              if (!isLoopOrHallucination && isFrontierFirst) {
                // Already on flagship Frontier from turn 0: never do a no-op "upgrade to same model"!
                // If budget & time remain ample, jump straight to heterogeneous L3 Racing; else pivot cleanly.
                escalationLevel = 3;
                if (remainingCostRatio >= 0.4 && remainingTimeRatio >= 0.25) {
                  await memory.flushSharedGroundTruth("escalate_racing");
                  eventBus.emit("worker.escalated", {
                    jobId,
                    workerId,
                    level: 3,
                    action: "escalate_racing",
                    detail: `Frontier-First stalled (${stallReason}) with ${(remainingCostRatio * 100).toFixed(0)}% budget left; escalating to Racing`,
                  });
                  lastL0StallReason = `Frontier-First stalled (${stallReason})`;
                  escalatedToRacing = true;
                  break;
                }
                nextPrompt =
                  `[PROGRESS CHECK] ${stallReason}. Step back, check verified observations via \`ask_memory\` or \`read_trace\`, and test your highest-leverage exploit path decisively.`;
                continue;
              }

              // Genuine repetition/hallucination loop -> Level 1: Clean-Room Session Tree Rollback
              escalationLevel = isFrontierFirst ? 2 : 1;
              const abandonedLeafId = sessionManager.getLeafId() ?? undefined;
              const { brief, supersededCount } = await memory.flushAndRenderCleanRoomBrief(
                workerId,
                stallReason,
                abandonedLeafId,
              );

              if (abandonedLeafId) {
                try {
                  sessionManager.appendLabelChange(abandonedLeafId, "dead-end:stalled");
                } catch {
                  // ignore
                }
                repos.sessionTree.insertNode({
                  nodeId: `deadend_${workerId}_${Date.now()}`,
                  workerId,
                  parentNodeId: abandonedLeafId,
                  entryType: "branch_mark",
                  label: "dead-end:stalled",
                  summary: `Stalled (${stallReason}); purged ${supersededCount} unverified hypotheses`,
                  tokens: 0,
                  createdAt: nowIso(),
                });
              }

              sharedState.nextBranchSummary = brief;
              sharedState.seenSuccessSignatures.clear();
              const currentLeaf = sessionManager.getLeafId();
              if (currentLeaf !== postReconAnchorId) {
                await session.navigateTree(postReconAnchorId, {
                  summarize: true,
                  label: "clean_room_retry",
                });
              }
              sharedState.lastCleanLeafId = sessionManager.getLeafId() ?? postReconAnchorId;

              stallDetector.resetBranchBaseline({
                turnIndex: sharedState.turnIndex,
                observedVerifiedCount: repos.memory.countLedger(jobId, {
                  statuses: ["observed", "verified"],
                }),
                contestedCount: memory.getContestedCount(),
                semanticLoopBlocks: sharedState.semanticLoopBlocks,
                totalCostUsd: currentCost,
                elapsedSec: (Date.now() - solveStartedAtMs) / 1000,
              });

              eventBus.emit("worker.escalated", {
                jobId,
                workerId,
                level: 1,
                action: "clean_room_rollback",
                detail: `Rolled back to checkpoint:post-recon (${supersededCount} unverified hypotheses purged)`,
              });

              nextPrompt =
                `${brief}\n\n` +
                `[ESCALATION LEVEL 1 — CLEAN-ROOM BRANCH] The previous branch stalled (${stallReason}). ` +
                `You are now on a clean Session Tree branch with unverified guesses stripped. Explore a genuinely fresh attack vector grounded in the verified facts above.`;
              continue;
            }

            if (escalationLevel === 1) {
              if (isSwarmPolicy && !isFrontierFirst) {
                // Clean-Room Flash branch also stalled -> escalate to Swarm!
                const shouldBreakToSwarm = await runOracleAndEscalateToFlashSwarm(
                  stallReason,
                  remainingCostRatio,
                  remainingTimeRatio,
                );
                if (shouldBreakToSwarm) break;
                continue;
              }
              // Level 2 (full_upgrade mode): Lossless cross-model upgrade to `frontier` via pi-ai
              await upgradeInPlaceToFrontier(
                "Upgraded solver model to frontier",
                `[ESCALATION LEVEL 2 — FRONTIER MODEL UPGRADE] Upgraded to frontier model (${stallReason}). ` +
                  `Review your concrete findings above (use \`ask_memory\` or \`read_trace\` if needed) and pursue a decisive exploit to verify and submit the flag.`,
              );
              continue;
            }

            if (escalationLevel === 2) {
              // Level 3: Auto-Escalate to Heterogeneous Racing if >= 40% budget and >= 25% time remain
              escalationLevel = 3;
              if (remainingCostRatio >= 0.4 && remainingTimeRatio >= 0.25) {
                await memory.flushSharedGroundTruth("escalate_racing");
                eventBus.emit("worker.escalated", {
                  jobId,
                  workerId,
                  level: 3,
                  action: "escalate_racing",
                  detail: `Remaining budget ${(remainingCostRatio * 100).toFixed(0)}% >= 40%; escalating to heterogeneous Racing`,
                });
                lastL0StallReason = stallReason;
                escalatedToRacing = true;
                break;
              }
              // Insufficient remaining budget for Racing; let frontier continue one final focused pass
              nextPrompt =
                `Time/budget tight for Racing (${stallReason}). Make one focused final attempt to verify and submit your best lead.`;
              continue;
            }
          }

          // Case C: Premature stop after >= 1 tool turn while >= 25s & > 15% cost remain -> force continuation
          const curCost = getCurrentCostUsd();
          const remCostRatio = budget.maxCostUsd > 0 ? (budget.maxCostUsd - curCost) / budget.maxCostUsd : 0;
          const remTimeSec = Math.max(0, budget.maxDurationSec - (Date.now() - solveStartedAtMs) / 1000);
          const remTimeRatio = budget.maxDurationSec > 0 ? remTimeSec / budget.maxDurationSec : 0;
          if (
            sharedState.turnIndex >= 1 &&
            earlyGiveupNudgesUsed < maxEarlyGiveupNudges &&
            remCostRatio > 0.15 &&
            remTimeSec >= 25 &&
            sharedState.turnIndex < budget.maxTurnsPerWorker
          ) {
            earlyGiveupNudgesUsed += 1;
            sharedState.forceToolChoiceNextTurn = true;
            nextPrompt =
              `You stopped without calling \`submit_flag\`, and ${Math.round(remTimeSec)}s (${(remTimeRatio * 100).toFixed(0)}%) of wall-clock budget remains. ` +
              `Continue testing your strongest hypothesis empirically via tools and submit the verified flag once recovered.`;
            continue;
          }

          // Route L0 premature exit (give-up / maxTurnsPerWorker) through Swarm if ample budget/time remain!
          if (
            !isFrontierFirst &&
            isSwarmPolicy &&
            escalationLevel < 3 &&
            sharedState.turnIndex >= 1 &&
            remCostRatio >= 0.18 &&
            remTimeRatio >= 0.2
          ) {
            const exitCause =
              sharedState.turnIndex >= budget.maxTurnsPerWorker
                ? `L0 reached maxTurnsPerWorker (${sharedState.turnIndex}) without flag`
                : `L0 stopped after ${earlyGiveupNudgesUsed} continuation nudges without flag`;
            const shouldBreakToSwarm = await runOracleAndEscalateToFlashSwarm(
              exitCause,
              remCostRatio,
              remTimeRatio,
            );
            if (shouldBreakToSwarm) break;
            if (sharedState.turnIndex < budget.maxTurnsPerWorker) continue;
          }

          // Normal turn completion without flag or interrupt
          break;
        }
      } finally {
        if (wallTimer) clearTimeout(wallTimer);
        control?.signal.removeEventListener("abort", onControlCancelForOracle);
        unsubBudget?.();
        control?.unregisterWorker(workerId);
        watchdog.dispose();
        unsub();
      }

      const stats = session.getSessionStats();
      const solverCost = (stats.cost ?? 0) + subagentCostUsd + oracleCostUsd;
      const solverInTokens = stats.tokens.input + subagentInTokens + oracleInTokens;
      const solverOutTokens = stats.tokens.output + subagentOutTokens + oracleOutTokens;

      repos.workers.update(workerId, {
        status: sharedState.acceptedFlag
          ? "completed"
          : escalatedToRacing
            ? "paused"
            : timedOut || control?.cancelled
              ? "aborted"
              : "failed",
        costUsd: solverCost,
        turns: sharedState.turnIndex,
      });

      session.dispose();

      // Level 3 handoff to RacingSolverRunner:
      // - In `flash_swarm`, hand L0's warm `swappableSandbox` straight to Racer #1 (0s startup, preserves
      //   /work, /tmp scripts, and /tmp/ghidra_cache in-place!), while Racer #2+ starts clean on orthogonal plans.
      // - In `heterogeneous`, pack ONLY delta files (new/modified vs /work/.orig + /tmp scripts up to depth 2).
      if (escalatedToRacing && !timedOut && !sharedState.acceptedFlag && !control?.cancelled) {
        const currentProfile = sandbox.imageProfile;
        const targetRacerMode =
          frontierPolicy === "hybrid_frontier_swarm"
            ? "hybrid_frontier"
            : frontierPolicy === "oracle_plus_flash_swarm"
              ? "flash_swarm"
              : "heterogeneous";
        let priorWorkTar: Buffer | undefined;
        let priorPwnEnvTar: Buffer | undefined;
        let priorGhidraCacheTar: Buffer | undefined;
        let reuseSandboxForFirstRacer: SwappableSandboxHandle | undefined;
        let pendingOracleHandle: PendingFrontierOracleHandle | undefined;

        // Scoped handoff abort controller: L0's wallTimer & control.signal listener were cleaned up when
        // exiting the L0 loop, so re-arm a live deadline + cancel signal across harvest & deltaPack.
        const handoffAbort = new AbortController();
        let handoffWallTimer: NodeJS.Timeout | undefined;
        const armHandoffWallTimer = () => {
          if (handoffWallTimer) clearTimeout(handoffWallTimer);
          const remMs = solveStartedAtMs + budget.maxDurationSec * 1000 - Date.now();
          if (remMs <= 0) {
            timedOut = true;
            handoffAbort.abort();
            return;
          }
          handoffWallTimer = setTimeout(() => {
            timedOut = true;
            handoffAbort.abort();
          }, remMs);
          handoffWallTimer.unref?.();
        };
        const onControlCancelHandoff = () => handoffAbort.abort();
        if (control?.cancelled || solverWallAbort.signal.aborted) {
          handoffAbort.abort();
        } else {
          control?.signal.addEventListener("abort", onControlCancelHandoff, { once: true });
          armHandoffWallTimer();
        }
        const unsubHandoffBudget = control?.onBudgetUpdated(() => armHandoffWallTimer());
        const disposeHandoffTimer = () => {
          if (handoffWallTimer) {
            clearTimeout(handoffWallTimer);
            handoffWallTimer = undefined;
          }
          unsubHandoffBudget?.();
          control?.signal.removeEventListener("abort", onControlCancelHandoff);
        };
        const abortHandoffAndReturn = async (): Promise<SolveChallengeResult> => {
          let partialCost = 0;
          let partialIn = 0;
          let partialOut = 0;
          if (pendingOracleHandle) {
            pendingOracleHandle.abort();
            const settled = await Promise.race([
              pendingOracleHandle.promise.catch(() => undefined),
              new Promise<undefined>((resolve) => {
                const t = setTimeout(() => resolve(undefined), 1_500);
                t.unref?.();
              }),
            ]);
            if (settled) {
              partialCost = settled.costUsd;
              partialIn = settled.inputTokens;
              partialOut = settled.outputTokens;
            }
          }
          const memoryCost = memory?.getCostUsd() ?? 0;
          const totalCost = solverCost + partialCost + memoryCost;
          const durationMs = Math.max(0, Date.now() - solveStartedAtMs);
          if (control?.cancelled) {
            const cancelReason = control.cancelReason ?? "cancelled";
            repos.jobs.update(jobId, {
              status: "cancelled",
              failureReason: cancelReason,
              totalCostUsd: totalCost,
              memoryCostUsd: memoryCost,
              totalInputTokens: solverInTokens + partialIn,
              totalOutputTokens: solverOutTokens + partialOut,
              durationMs,
            });
            return {
              job: repos.jobs.getById(jobId)!,
              solved: false,
              failureReason: cancelReason,
            };
          }
          const failureReason = "timeout";
          repos.jobs.update(jobId, {
            status: "failed",
            failureReason,
            totalCostUsd: totalCost,
            memoryCostUsd: memoryCost,
            totalInputTokens: solverInTokens + partialIn,
            totalOutputTokens: solverOutTokens + partialOut,
            durationMs,
          });
          eventBus.emit("job.failed", { jobId, reason: failureReason, costUsd: totalCost });
          return {
            job: repos.jobs.getById(jobId)!,
            solved: false,
            failureReason,
          };
        };

        let raceOutcome: Awaited<ReturnType<RacingSolverRunner["runRace"]>>;
        try {
          // Harvest workspace source snippets synchronously BEFORE handing off/destroying sandbox, then launch
          // async Oracle #1 BEFORE `deltaPack` (~0.9s P3 head start, zero live container access during Racing!).
          if (pendingOraclePlan && sandbox && memory) {
            const plan = pendingOraclePlan;
            pendingOraclePlan = undefined;
            const harvested = await harvestWorkspaceSourceSnippets(sandbox, 16_000, handoffAbort.signal).catch(
              () => ({ combined: "", originalOnly: "" }),
            );
            if (
              timedOut ||
              handoffAbort.signal.aborted ||
              control?.cancelled ||
              Date.now() >= solveStartedAtMs + budget.maxDurationSec * 1000
            ) {
              return await abortHandoffAndReturn();
            }
            if (harvested.originalOnly && inspectInjection(harvested.originalOnly).injectionRisk === "none") {
              oracleSourceSnippets = harvested.originalOnly;
            }
            const oracleAbort = new AbortController();
            let externalOracleAbort = false;
            const onExternalOracleAbort = () => {
              externalOracleAbort = true;
              oracleAbort.abort();
            };
            handoffAbort.signal.addEventListener("abort", onExternalOracleAbort, { once: true });
            control?.signal.addEventListener("abort", onExternalOracleAbort, { once: true });
            const oraclePromise: Promise<FrontierOracleResult> = (async () => {
              try {
                const race = await raceWithHardAbort(
                  consultFrontierOracle({
                    jobId,
                    workerId,
                    spec,
                    reconReport,
                    sandbox: undefined,
                    preHarvestedSources: harvested,
                    memory,
                    repos,
                    modelPool,
                    stallReason: plan.stallReason,
                    desiredPlans: plan.desiredPlans,
                    maxTotalMs: plan.hardBudgetMs,
                    signal: oracleAbort.signal,
                  }),
                  {
                    signal: oracleAbort.signal,
                    hardTimeoutMs: plan.hardBudgetMs + (plan.isStrongOracleBudget ? 60_000 : 45_000),
                    abortGraceMs: 6_000,
                    onAbort: () => oracleAbort.abort(),
                  },
                );
                return race.forcedAbort
                  ? {
                      originalSourceSnippets: harvested.originalOnly || undefined,
                      costUsd: 0,
                      inputTokens: 0,
                      outputTokens: 0,
                      elapsedMs: plan.hardBudgetMs,
                      skippedReason: externalOracleAbort ? "oracle_aborted" : "oracle_hard_timeout",
                    }
                  : race.value;
              } catch (err) {
                return {
                  originalSourceSnippets: harvested.originalOnly || undefined,
                  costUsd: 0,
                  inputTokens: 0,
                  outputTokens: 0,
                  elapsedMs: 0,
                  skippedReason: `oracle_error:${err instanceof Error ? err.message.slice(0, 60) : String(err).slice(0, 60)}`,
                };
              } finally {
                handoffAbort.signal.removeEventListener("abort", onExternalOracleAbort);
                control?.signal.removeEventListener("abort", onExternalOracleAbort);
              }
            })();
            pendingOracleHandle = {
              promise: oraclePromise,
              abort: onExternalOracleAbort,
              waitForBeforeTurn0: plan.waitForBeforeTurn0,
              waitCleanRacersForOracle: true,
            };
          } else if (!oracleSourceSnippets && sandbox) {
            // Even when same-tier Oracle #1 is skipped, harvest up to 14KB of original sources before handoff
            // so Clean Racer #2, Anti-Convergence Brief, and Mid-Race Micro-Oracle have complete Tier-0 code!
            const harvested = await harvestWorkspaceSourceSnippets(sandbox, 14_000, handoffAbort.signal).catch(
              () => ({ combined: "", originalOnly: "" }),
            );
            if (harvested.originalOnly && inspectInjection(harvested.originalOnly).injectionRisk === "none") {
              oracleSourceSnippets = harvested.originalOnly;
            }
          }

          if (
            timedOut ||
            handoffAbort.signal.aborted ||
            control?.cancelled ||
            Date.now() >= solveStartedAtMs + budget.maxDurationSec * 1000
          ) {
            return await abortHandoffAndReturn();
          }

          // Pack L0 delta files (new/modified vs /work/.orig, including /work/.sub/ artifacts & /tmp scripts)
          // in BOTH modes so Racer #2+ in flash_swarm also mounts `/work/.prior_solver/` read-only in 0s!
          try {
            const deltaPackCmd = [
            "python3 - <<'PY'",
            "import os, tarfile",
            "SKIP_TOP = {'.orig', '.logs', '.prior_solver', 'node_modules', '__pycache__', '.git'}",
            "MAX_FILE = 2 * 1024 * 1024",
            "MAX_TOTAL = 12 * 1024 * 1024",
            "TMP_EXTS = {'.py','.c','.cc','.cpp','.h','.sh','.js','.ts','.sage','.rb','.pl','.il','.txt','.json','.exe','.bin','.out','.go','.rs','.php','.sql','.asm','.s','.pcap','.png','.db','.ko','.elf','.pyc','.key','.pem'}",
            "added = 0",
            "total = 0",
            "with tarfile.open('/tmp/_ctf_work_l3.tar.gz', 'w:gz', compresslevel=1) as tf:",
            "    # Pack `/tmp/pwn_env` atomically (all-or-nothing, using lstat so symlinks count 0B) BEFORE `/work`",
            "    # so Racer #2 never receives a half-packed pwn_env missing libc.so.6!",
            "    if os.path.isdir('/tmp/pwn_env'):",
            "        pwn_items = []",
            "        pwn_bytes = 0",
            "        pwn_ok = True",
            "        for proot, pdirs, pfiles in os.walk('/tmp/pwn_env'):",
            "            pdirs.sort()",
            "            for pfn in sorted(pfiles):",
            "                pp = os.path.join(proot, pfn)",
            "                try:",
            "                    lst = os.lstat(pp)",
            "                    sz = 0 if os.path.islink(pp) else lst.st_size",
            "                    if sz > 6 * 1024 * 1024 or pwn_bytes + sz > 8 * 1024 * 1024:",
            "                        pwn_ok = False",
            "                        break",
            "                    pwn_items.append((pp, os.path.relpath(pp, '/tmp'), sz))",
            "                    pwn_bytes += sz",
            "                except OSError:",
            "                    pwn_ok = False",
            "                    break",
            "            if not pwn_ok:",
            "                break",
            "        if pwn_ok and pwn_items and total + pwn_bytes <= MAX_TOTAL:",
            "            for pp, arc_sub, sz in pwn_items:",
            "                tf.add(pp, arcname=os.path.join('_tmp', arc_sub), recursive=False)",
            "                total += sz",
            "                added += 1",
            "    for root, dirs, files in os.walk('/work'):",
            "        rel_root = os.path.relpath(root, '/work')",
            "        if rel_root == '.':",
            "            dirs[:] = [d for d in sorted(dirs) if d not in SKIP_TOP]",
            "        else:",
            "            dirs[:] = [d for d in sorted(dirs) if d not in {'__pycache__', 'node_modules', '.git'}]",
            "        for fn in sorted(files):",
            "            p = os.path.join(root, fn)",
            "            rel = os.path.relpath(p, '/work')",
            "            orig = os.path.join('/work/.orig', rel)",
            "            try:",
            "                st = os.stat(p)",
            "                if st.st_size == 0 or st.st_size > MAX_FILE or total + st.st_size > MAX_TOTAL:",
            "                    continue",
            "                if os.path.exists(orig):",
            "                    ost = os.stat(orig)",
            "                    if ost.st_size == st.st_size and open(p, 'rb').read(65536) == open(orig, 'rb').read(65536):",
            "                        continue",
            "                tf.add(p, arcname=rel)",
            "                total += st.st_size",
            "                added += 1",
            "            except OSError:",
            "                pass",
            "    if os.path.isdir('/tmp'):",
            "        for root, dirs, files in os.walk('/tmp'):",
            "            rel_tmp = os.path.relpath(root, '/tmp')",
            "            depth = 0 if rel_tmp == '.' else rel_tmp.count(os.sep) + 1",
            "            if depth == 0:",
            "                dirs[:] = [d for d in sorted(dirs) if d != 'pwn_env' and not (d.startswith('_ctf_') or d.startswith('tmux-') or d.startswith('ghidra') or d.startswith('.') or d.startswith('hsperfdata'))]",
            "            elif depth < 2:",
            "                dirs[:] = [d for d in sorted(dirs) if not d.startswith('.') and d not in {'__pycache__', 'node_modules'}]",
            "            else:",
            "                dirs[:] = []",
            "            for fn in sorted(files):",
            "                if fn.startswith('_ctf_') or fn.startswith('tmux-') or fn.startswith('.'):",
            "                    continue",
            "                _, ext = os.path.splitext(fn.lower())",
            "                if ext not in TMP_EXTS:",
            "                    continue",
            "                p = os.path.join(root, fn)",
            "                arc_sub = fn if rel_tmp == '.' else os.path.join(rel_tmp, fn)",
            "                try:",
            "                    st = os.stat(p)",
            "                    if st.st_size == 0 or st.st_size > 512 * 1024 or total + st.st_size > MAX_TOTAL:",
            "                        continue",
            "                    tf.add(p, arcname=os.path.join('_tmp', arc_sub))",
            "                    total += st.st_size",
            "                    added += 1",
            "                except OSError:",
            "                    pass",
            "print(f'delta_files={added} bytes={total}')",
            "PY",
          ].join("\n");
          const packRes = await sandbox.exec(deltaPackCmd, { timeoutMs: 15_000, signal: handoffAbort.signal });
          if (packRes.exitCode === 0 && /delta_files=[1-9]\d*/.test(packRes.stdout)) {
            const buf = await sandbox.readFile("/tmp/_ctf_work_l3.tar.gz");
            if (buf.length > 0 && buf.length <= 14 * 1024 * 1024) {
              priorWorkTar = buf;
            }
          }
        } catch {
          priorWorkTar = undefined;
        } finally {
          await sandbox.exec("rm -f /tmp/_ctf_work_l3.tar.gz", { timeoutMs: 5_000 }).catch(() => {});
        }

          // Pack `/tmp/pwn_env` separately into a tiny clean-room-safe archive so Clean Racer #2 receives
          // patched binary+libc without ever uploading L0's `/work` script delta archive!
          try {
            const pwnPackRes = await sandbox.exec(
              "[ -d /tmp/pwn_env ] && tar -C /tmp -czf /tmp/_ctf_pwn_l3.tar.gz pwn_env 2>/dev/null && echo pwn_ok=1 || echo pwn_ok=0",
              { timeoutMs: 8_000, signal: handoffAbort.signal },
            );
            if (pwnPackRes.exitCode === 0 && pwnPackRes.stdout.includes("pwn_ok=1")) {
              const pBuf = await sandbox.readFile("/tmp/_ctf_pwn_l3.tar.gz");
              if (pBuf.length > 0 && pBuf.length <= 10 * 1024 * 1024) {
                priorPwnEnvTar = pBuf;
              }
            }
          } catch {
            priorPwnEnvTar = undefined;
          } finally {
            await sandbox.exec("rm -f /tmp/_ctf_pwn_l3.tar.gz", { timeoutMs: 5_000 }).catch(() => {});
          }

          // Pack ready Ghidra analysis projects (`/tmp/ghidra_cache/<sha>/{project,results}`) into a separate
          // clean-room-safe cache archive so Clean Racer #2 skips 25-31s cold `analyzeHeadless -import` without
          // inheriting any of L0's `/work` scripts!
          try {
            const ghidraPackCmd = [
              "python3 - <<'PY'",
              "import fcntl, os, stat, tarfile",
              "BASE = '/tmp/ghidra_cache'",
              "MAX_TOTAL = 24 * 1024 * 1024",
              "added = 0",
              "total = 0",
              "if os.path.isdir(BASE):",
              "    ready_dirs = []",
              "    for d in sorted(os.listdir(BASE)):",
              "        dp = os.path.join(BASE, d)",
              "        if os.path.isdir(dp) and os.path.exists(os.path.join(dp, 'project', '.ready')):",
              "            ready_dirs.append((d, dp))",
              "    if ready_dirs:",
              "        with tarfile.open('/tmp/_ctf_ghidra_l3.tar.gz', 'w:gz', compresslevel=1) as tf:",
              "            for d, dp in ready_dirs:",
              "                lock_fd = None",
              "                lock_path = os.path.join(dp, 'project.lock')",
              "                try:",
              "                    if os.path.exists(lock_path):",
              "                        lock_fd = os.open(lock_path, os.O_RDONLY)",
              "                        fcntl.flock(lock_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)",
              "                except OSError:",
              "                    if lock_fd is not None:",
              "                        try: os.close(lock_fd)",
              "                        except OSError: pass",
              "                    continue",
              "                try:",
              "                    dir_entries = []",
              "                    items = []",
              "                    dir_bytes = 0",
              "                    ok = True",
              "                    for sub in ('project', 'results', 'exports'):",
              "                        sp = os.path.join(dp, sub)",
              "                        if not os.path.isdir(sp): continue",
              "                        for root, dirs, files in os.walk(sp):",
              "                            dirs[:] = [x for x in sorted(dirs) if not x.endswith('.lock') and not x.startswith('.lock')]",
              "                            dir_entries.append((root, os.path.relpath(root, BASE)))",
              "                            for fn in sorted(files):",
              "                                if fn.endswith('.lock') or fn.endswith('.lock~') or fn == 'java.pgid' or '.lock' in fn or fn.startswith('.tmp_'):",
              "                                    continue",
              "                                fp = os.path.join(root, fn)",
              "                                try:",
              "                                    st = os.lstat(fp)",
              "                                    if not stat.S_ISREG(st.st_mode): continue",
              "                                    if total + dir_bytes + st.st_size > MAX_TOTAL:",
              "                                        ok = False; break",
              "                                    items.append((fp, os.path.relpath(fp, BASE), st.st_size))",
              "                                    dir_bytes += st.st_size",
              "                                except OSError:",
              "                                    ok = False; break",
              "                            if not ok: break",
              "                        if not ok: break",
              "                    if ok and items:",
              "                        for dr, darc in dir_entries:",
              "                            tf.add(dr, arcname=darc, recursive=False)",
              "                        for fp, arc, sz in items:",
              "                            tf.add(fp, arcname=arc, recursive=False)",
              "                            total += sz",
              "                            added += 1",
              "                finally:",
              "                    if lock_fd is not None:",
              "                        try: fcntl.flock(lock_fd, fcntl.LOCK_UN)",
              "                        except OSError: pass",
              "                        try: os.close(lock_fd)",
              "                        except OSError: pass",
              "print(f'ghidra_files={added} bytes={total}')",
              "PY",
            ].join("\n");
            const gPackRes = await sandbox.exec(ghidraPackCmd, { timeoutMs: 12_000, signal: handoffAbort.signal });
            if (gPackRes.exitCode === 0 && /ghidra_files=[1-9]\d*/.test(gPackRes.stdout)) {
              const gBuf = await sandbox.readFile("/tmp/_ctf_ghidra_l3.tar.gz");
              if (gBuf.length > 0 && gBuf.length <= 26 * 1024 * 1024) {
                priorGhidraCacheTar = gBuf;
              }
            }
          } catch {
            priorGhidraCacheTar = undefined;
          } finally {
            await sandbox.exec("rm -f /tmp/_ctf_ghidra_l3.tar.gz", { timeoutMs: 5_000 }).catch(() => {});
          }

          if (
            timedOut ||
            handoffAbort.signal.aborted ||
            control?.cancelled ||
            Date.now() >= solveStartedAtMs + budget.maxDurationSec * 1000
          ) {
            return await abortHandoffAndReturn();
          }

          // Hand wall-clock & cancel ownership cleanly over to RacingSolverRunner.runRace()
          disposeHandoffTimer();

          if (targetRacerMode === "flash_swarm" || targetRacerMode === "hybrid_frontier") {
            // Transfer ownership of L0's live warm sandbox straight to Racer #1 (0s boot, preserves /work, /tmp & Ghidra cache!)
            reuseSandboxForFirstRacer = swappableSandbox;
            sandbox = undefined;
          } else {
            await sandbox.destroy();
            sandbox = undefined;
          }

          // Collect L0's unrejected, non-honeypot, non-subsumed clean & empirically grounded candidate flags
          // so Warm Racer #1, Anti-Convergence, and Micro-Oracle never lose L0's untested recoveries on handoff!
          const l0RawCandidates: Array<PriorGroundedFlagCandidate & { directClean: boolean }> = [];
          const l0CandSeen = new Set<string>();
          for (const [flag, traceId] of sharedState.observedCleanFlags.entries()) {
            if (sharedState.rejectedFlags.has(flag) || sharedState.honeypotFlags.has(flag)) continue;
            l0CandSeen.add(flag);
            const firstSeen = sharedState.observedFlagFirstSeenTurn?.get(flag) ?? sharedState.turnIndex;
            l0RawCandidates.push({
              flag,
              source: "clean_trace",
              traceIds: [traceId],
              firstSeenTurn: firstSeen,
              ignoredTurns: Math.max(0, sharedState.turnIndex - firstSeen),
              coverageRatio: 1,
              directClean: true,
            });
          }
          if (sharedState.groundedAssembledFlags) {
            for (const [flag, traceIds] of sharedState.groundedAssembledFlags.entries()) {
              if (l0CandSeen.has(flag) || sharedState.rejectedFlags.has(flag) || sharedState.honeypotFlags.has(flag)) {
                continue;
              }
              l0CandSeen.add(flag);
              const firstSeen = sharedState.observedFlagFirstSeenTurn?.get(flag) ?? sharedState.turnIndex;
              const meta = sharedState.groundedCandidateMeta?.get(flag);
              l0RawCandidates.push({
                flag,
                source: "grounded_assembly",
                traceIds: [...traceIds],
                firstSeenTurn: firstSeen,
                ignoredTurns: Math.max(0, sharedState.turnIndex - firstSeen),
                coverageRatio: meta?.coverageRatio ?? 0.95,
                directClean: false,
              });
            }
          }
          const l0SubsumptionPool: UnrejectedCandidateInfo[] = l0RawCandidates.map((c) => ({
            flag: c.flag,
            coverageRatio: c.coverageRatio,
            directClean: c.directClean,
          }));
          const priorUnsubmittedCandidates: PriorGroundedFlagCandidate[] = l0RawCandidates
            .filter((c) => !isSubsumedByStrongerUnrejected(c.flag, c.coverageRatio, l0SubsumptionPool, c.directClean))
            .sort((a, b) => {
              const dc = Number(b.directClean) - Number(a.directClean);
              if (dc !== 0) return dc;
              const tc = b.traceIds.length - a.traceIds.length;
              if (tc !== 0) return tc;
              const il = normFlagInner(b.flag).length - normFlagInner(a.flag).length;
              if (il !== 0) return il;
              return b.coverageRatio - a.coverageRatio;
            })
            .slice(0, 4)
            .map(({ directClean: _dc, ...rest }) => rest);

          raceOutcome = await this.racer.runRace({
            jobId,
            control,
            prepared,
            targetHandle,
            reconReport,
            imageProfile: currentProfile,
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
            racingWorkers: racingWorkersOverride,
            racerMode: targetRacerMode,
            enableAdaptiveFrontierPromotion:
              targetRacerMode === "flash_swarm" &&
              (process.env.CLAPTHEFLAG_ADAPTIVE_FRONTIER === "1" ||
                (appConfig.models.defaults.adaptiveFrontierPromotion ?? false)) &&
              process.env.CLAPTHEFLAG_ADAPTIVE_FRONTIER !== "0",
            oracleBrief,
            oracleSourceSnippets: oracleSourceSnippets ?? l0PreloadedSources,
            pendingOracle: pendingOracleHandle,
            oracleWorkerId: workerId,
            l0StallReason: lastL0StallReason,
            l0ToolTurns: sharedState.turnIndex,
            l0EscalatedFromWatchdog,
            l0SalvagedTail: lastL0SalvagedTail || undefined,
            l0AbortedCheckpoint: l0AbortedCheckpoint || undefined,
            priorUnsubmittedCandidates: priorUnsubmittedCandidates.length > 0 ? priorUnsubmittedCandidates : undefined,
            reuseSandboxForFirstRacer,
            sharedRejectedFlags,
            sharedHoneypotFlags,
            priorWorkTar,
            priorPwnEnvTar,
            priorGhidraCacheTar,
            priorCostUsd: solverCost,
            priorInputTokens: solverInTokens,
            priorOutputTokens: solverOutTokens,
            onRacerCostUpdate: (totalRacerCost) => {
              racerCostAcc = totalRacerCost;
            },
          });
        } finally {
          disposeHandoffTimer();
          pendingOracleHandle?.abort();
        }

        const memoryCost = memory.getCostUsd();
        const totalCost = solverCost + raceOutcome.racerCostUsd + memoryCost;
        const durationMs = Math.max(0, Date.now() - solveStartedAtMs);

        if (raceOutcome.solved && raceOutcome.flag) {
          repos.jobs.update(jobId, {
            status: "solved",
            acceptedFlag: raceOutcome.flag,
            totalCostUsd: totalCost,
            memoryCostUsd: memoryCost,
            totalInputTokens: solverInTokens + raceOutcome.racerInputTokens,
            totalOutputTokens: solverOutTokens + raceOutcome.racerOutputTokens,
            durationMs,
          });
          eventBus.emit("job.solved", {
            jobId,
            flag: raceOutcome.flag,
            workerId: raceOutcome.winningWorkerId ?? workerId,
            costUsd: totalCost,
          });
          return {
            job: repos.jobs.getById(jobId)!,
            solved: true,
            flag: raceOutcome.flag,
          };
        }

        const raceFailReason = raceOutcome.failureReason ?? "unsolved_after_racing_escalation";
        repos.jobs.update(jobId, {
          status: "failed",
          failureReason: raceFailReason,
          totalCostUsd: totalCost,
          memoryCostUsd: memoryCost,
          totalInputTokens: solverInTokens + raceOutcome.racerInputTokens,
          totalOutputTokens: solverOutTokens + raceOutcome.racerOutputTokens,
          durationMs,
        });
        eventBus.emit("job.failed", { jobId, reason: raceFailReason, costUsd: totalCost });
        return {
          job: repos.jobs.getById(jobId)!,
          solved: false,
          failureReason: raceFailReason,
        };
      }

      const memoryCost = memory.getCostUsd();
      const totalCost = solverCost + memoryCost;
      const durationMs = Math.max(0, Date.now() - solveStartedAtMs);

      if (sharedState.acceptedFlag) {
        repos.jobs.update(jobId, {
          status: "solved",
          acceptedFlag: sharedState.acceptedFlag,
          totalCostUsd: totalCost,
          memoryCostUsd: memoryCost,
          totalInputTokens: solverInTokens,
          totalOutputTokens: solverOutTokens,
          durationMs,
        });
        eventBus.emit("job.solved", {
          jobId,
          flag: sharedState.acceptedFlag,
          workerId,
          costUsd: totalCost,
        });
        return {
          job: repos.jobs.getById(jobId)!,
          solved: true,
          flag: sharedState.acceptedFlag,
        };
      }

      if (control?.cancelled) {
        const cancelReason = control.cancelReason ?? "cancelled";
        repos.jobs.update(jobId, {
          status: "cancelled",
          failureReason: cancelReason,
          totalCostUsd: totalCost,
          memoryCostUsd: memoryCost,
          totalInputTokens: solverInTokens,
          totalOutputTokens: solverOutTokens,
          durationMs,
        });
        return {
          job: repos.jobs.getById(jobId)!,
          solved: false,
          failureReason: cancelReason,
        };
      }

      const failureReason =
        timedOut || durationMs >= budget.maxDurationSec * 1000
          ? "timeout"
          : totalCost >= budget.maxCostUsd
            ? "budget_exceeded"
            : sharedState.turnIndex >= budget.maxTurnsPerWorker
              ? "max_turns_reached"
              : "unsolved";

      repos.jobs.update(jobId, {
        status: "failed",
        failureReason,
        totalCostUsd: totalCost,
        memoryCostUsd: memoryCost,
        totalInputTokens: solverInTokens,
        totalOutputTokens: solverOutTokens,
        durationMs,
      });
      eventBus.emit("job.failed", { jobId, reason: failureReason, costUsd: totalCost });

      return {
        job: repos.jobs.getById(jobId)!,
        solved: false,
        failureReason,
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
      if (sandbox) {
        await boundedCleanup(sandbox.destroy());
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
