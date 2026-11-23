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
  type CtfExtensionContext,
} from "@claptheflag/pi-extensions";
import {
  SwappableSandboxHandle,
  type SandboxHandle,
} from "@claptheflag/sandbox";
import { createFastInjectionClassifier } from "./injection-classifier.js";
import { attachSessionStreamEvents } from "./job-control.js";
import { RacingSolverRunner } from "./racing-runner.js";
import { runPhase0Recon, selectInitialImageProfile } from "./recon.js";
import {
  attachLlmTurnWatchdog,
  buildInitialUserPrompt,
  createSandboxUpgrader,
  extractAllowedTargetHosts,
  performTaintedBranchRollback,
  SOLVER_SYSTEM_PROMPT,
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

      // 3. Spin up dedicated Memory Agent
      memory = new MemoryAgentRuntime({
        jobId,
        challenge: spec,
        repos,
        eventBus,
        model: memoryModelSel.model,
        modelRuntime: modelPool.runtime,
        thinkingLevel: memoryModelSel.thinkingLevel,
        maxAsyncCostUsd: Math.max(0.05, budget.maxCostUsd * budget.memoryBudgetRatio),
        getSolverCostUsd: () => latestSessionCost + subagentCostUsd,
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
      const solveStartedAtMs = Date.now();

      // 5. Launch isolated Pi AgentSession with full Phase 2 extensions
      const sharedState = createSharedExtensionState(postReconAnchorId);
      const allowedHosts = extractAllowedTargetHosts(spec, targetHandle);
      const classifyInjection = createFastInjectionClassifier({ jobId, repos, modelPool });

      const getCurrentCostUsd = () => latestSessionCost + subagentCostUsd + (memory?.getCostUsd() ?? 0);
      control?.bindRuntime({ memory, budget, startedAtMs: solveStartedAtMs, getCostUsd: getCurrentCostUsd });

      const initialObservedCount = repos.memory.countLedger(jobId, {
        statuses: ["observed", "verified"],
      });
      const stallDetector = new StallDetector(
        {
          branchTimeRatio: 0.36,
          minTurnsForBranchTimeStall: 6,
          hardBranch0TimeRatio: 0.45,
          ...opts.stallConfig,
        },
        initialObservedCount,
      );
      let escalationLevel = 0; // 0 = standard, 1 = clean-room rollback done, 2 = frontier model done, 3 = racing
      const recentConcreteProgress: boolean[] = [];
      let restoreThinkingLevelAfterUnlock: typeof solverModelSel.thinkingLevel | undefined;
      let activeSessionRef: { setThinkingLevel: (level: typeof solverModelSel.thinkingLevel) => void } | undefined;

      const spawnSubagent = createSubagentSpawner({
        jobId,
        parentWorkerId: workerId,
        challenge: spec,
        sandbox,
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
        onSubagentCost: (delta) => {
          subagentCostUsd += delta;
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
        onTurnEnd: (turnInfo) => {
          if (turnInfo.toolCount > 0 && restoreThinkingLevelAfterUnlock && activeSessionRef) {
            try {
              activeSessionRef.setThinkingLevel(restoreThinkingLevelAfterUnlock);
            } catch {
              // ignore
            }
            restoreThinkingLevelAfterUnlock = undefined;
          }
          if (sharedState.acceptedFlag || sharedState.pendingRollback) return;
          // Stop triggering stalls once we've already used Level 1 & Level 2 (and Level 3 if eligible)
          if (escalationLevel >= 3) return;
          recentConcreteProgress.push(turnInfo.hadConcreteProgress);
          if (recentConcreteProgress.length > 3) recentConcreteProgress.shift();
          const observedVerifiedCount = repos.memory.countLedger(jobId, {
            statuses: ["observed", "verified"],
          });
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
            elapsedSec: (Date.now() - solveStartedAtMs) / 1000,
            maxDurationSec: budget.maxDurationSec,
          });
          if (evalRes.stalled && evalRes.reason) {
            // Never abort an actively progressing Frontier (L2) branch into L3 Racing because of a single
            // rc=1 test turn — protect it whenever ANY of the last 3 turns made concrete progress!
            const hadRecentProgress = recentConcreteProgress.some(Boolean);
            if (
              escalationLevel >= 2 &&
              hadRecentProgress &&
              (evalRes.trigger === "branch_time_share" || evalRes.trigger === "no_progress_time")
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
          maxTimeoutSec: Math.min(90, Math.ceil(appConfig.sandbox.limits.defaultExecTimeoutMs / 1000)),
          maxOutputBytes: appConfig.sandbox.limits.maxOutputBytes,
          getRemainingBudgetSec: () => Math.max(0, budget.maxDurationSec - (Date.now() - solveStartedAtMs) / 1000),
        }),
        resourceLoader: loader,
        sessionManager,
        settingsManager: SettingsManager.inMemory({
          compaction: { enabled: true, reserveTokens: 16_384, keepRecentTokens: 20_000 },
          retry: {
            enabled: true,
            maxRetries: 8,
            baseDelayMs: 3000,
            maxAgentDelayMs: 30_000,
            provider: { maxRetries: 4, maxRetryDelayMs: 20_000 },
          },
        }),
      });
      activeSessionRef = session;

      let timedOut = false;
      let wallTimer: NodeJS.Timeout | undefined;
      const armWallTimer = () => {
        if (wallTimer) clearTimeout(wallTimer);
        const remainingMs = Math.max(100, solveStartedAtMs + budget.maxDurationSec * 1000 - Date.now());
        wallTimer = setTimeout(() => {
          timedOut = true;
          void session.abort();
        }, remainingMs);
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

      const maxSingleTurnNoToolMs = opts.maxSingleTurnNoToolMs ?? 55_000;
      const maxThinkingCharsNoTool = opts.maxThinkingCharsNoTool ?? 8_500;
      const maxEarlyGiveupNudges = opts.maxEarlyGiveupNudges ?? 2;

      const watchdog = attachLlmTurnWatchdog({
        session,
        maxSingleTurnNoToolMs,
        maxThinkingCharsNoTool,
        shouldSuppress: () => Boolean(timedOut || control?.cancelled || control?.paused || sharedState.acceptedFlag),
      });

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

      let nextPrompt = buildInitialUserPrompt(spec, reconReport.summary, initialBrief, targetHandle);
      let taintedRollbacksUsed = 0;
      let escalatedToRacing = false;
      let racingWorkersOverride: number | undefined = opts.racingWorkers;
      let watchdogRecoveriesUsed = 0;
      let consecutiveWatchdogAborts = 0;
      let earlyGiveupNudgesUsed = 0;
      let frontierErrorFallbacksUsed = 0;

      const upgradeInPlaceToFrontier = async (reasonText: string, promptText: string): Promise<void> => {
        escalationLevel = 2;
        recentConcreteProgress.length = 0;
        restoreThinkingLevelAfterUnlock = undefined;
        const frontierPool = modelPool.getFrontierPool();
        const frontierSel = frontierPool[0];
        if (frontierSel) {
          await session.setModel(frontierSel.model);
          session.setThinkingLevel(frontierSel.thinkingLevel);
          currentModelLabel = frontierSel.label;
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

      try {
        while (!timedOut && !sharedState.acceptedFlag && !control?.cancelled) {
          if (control?.paused) {
            repos.workers.update(workerId, { status: "paused" });
            await control.waitIfPaused();
            if (control.cancelled || timedOut) break;
            repos.workers.update(workerId, { status: "running" });
          }

          const msgCountBefore = session.state.messages.length;
          // Adaptive Frontier watchdog ceilings:
          // - Standard (`glm-5.3-flash`): tight 55s / 9k chars (escalates in-place to Frontier after 2 aborts)
          // - Frontier (`glm-5.3`): generous 75s / 13.5k chars on turn 1, escalating to 105s / 22k chars on recovery
          //   so deep crypto/pwn derivations finish and emit tool calls instead of abort-looping at 8.5k!
          const promptLimits =
            escalationLevel >= 2
              ? consecutiveWatchdogAborts >= 1
                ? {
                    maxSingleTurnNoToolMs: Math.max(maxSingleTurnNoToolMs, 95_000),
                    maxThinkingCharsNoTool: Math.max(maxThinkingCharsNoTool, 20_000),
                  }
                : {
                    maxSingleTurnNoToolMs: Math.max(maxSingleTurnNoToolMs, 75_000),
                    maxThinkingCharsNoTool: Math.max(maxThinkingCharsNoTool, 13_500),
                  }
              : {
                  maxSingleTurnNoToolMs,
                  maxThinkingCharsNoTool: Math.max(maxThinkingCharsNoTool, 9_000),
                };
          const promptGuard = watchdog.beginPrompt(promptLimits);

          try {
            await session.prompt(nextPrompt);
          } catch (err) {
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
              // If frontier model failed on auth/quota/rate error after L2 upgrade, fall back cleanly to standard
              if (escalationLevel >= 2 && frontierErrorFallbacksUsed < 2) {
                frontierErrorFallbacksUsed += 1;
                await session.setModel(solverModelSel.model);
                session.setThinkingLevel(solverModelSel.thinkingLevel);
                currentModelLabel = solverModelSel.label;
                repos.workers.update(workerId, { modelId: solverModelSel.label });
                nextPrompt =
                  `Frontier model encountered an API error (${err instanceof Error ? err.message.slice(0, 120) : "error"}); ` +
                  `fell back to ${solverModelSel.label} (thinking=${solverModelSel.thinkingLevel}). Continue solving empirically.`;
                continue;
              }
              throw err;
            }
          } finally {
            promptGuard.stopTimer();
          }

          if (sharedState.acceptedFlag || timedOut || control?.cancelled) {
            break;
          }

          const turnWatchdogFired = watchdog.didFire();
          const turnWatchdogReason = watchdog.getReason();

          // Detect resolved non-retryable provider errors (`stopReason === "error"` does not throw from session.prompt)
          const resolvedProviderErr = watchdog.getResolvedProviderError(msgCountBefore);
          if (
            resolvedProviderErr &&
            !turnWatchdogFired &&
            !sharedState.pendingRollback &&
            !sharedState.stallInterruptReason &&
            !control?.hasPendingAction(workerId) &&
            escalationLevel >= 2 &&
            frontierErrorFallbacksUsed < 2
          ) {
            frontierErrorFallbacksUsed += 1;
            await session.waitForIdle().catch(() => {});
            await session.setModel(solverModelSel.model);
            session.setThinkingLevel(solverModelSel.thinkingLevel);
            currentModelLabel = solverModelSel.label;
            repos.workers.update(workerId, { modelId: solverModelSel.label });
            nextPrompt =
              `Frontier model returned a provider error (${resolvedProviderErr.slice(0, 140)}); ` +
              `fell back to ${solverModelSel.label} (thinking=${solverModelSel.thinkingLevel}). Continue solving empirically from your current progress.`;
            continue;
          }

          if (!turnWatchdogFired) {
            consecutiveWatchdogAborts = 0;
            // Restore full Frontier reasoning immediately after a one-turn `thinking=off` action-unlock succeeds!
            if (restoreThinkingLevelAfterUnlock) {
              try {
                session.setThinkingLevel(restoreThinkingLevelAfterUnlock);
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
            if (watchdogRecoveriesUsed >= 6) {
              break;
            }

            // If standard model hits 2 consecutive thinking/no-tool watchdog aborts (e.g. ezmaze/Were Pickle),
            // upgrade IN-PLACE to Frontier instead of repeating the same flash thinking loop forever!
            if (consecutiveWatchdogAborts >= 2 && escalationLevel < 2) {
              consecutiveWatchdogAborts = 0;
              await upgradeInPlaceToFrontier(
                `Upgraded after ${watchdogRecoveriesUsed} consecutive thinking/no-tool aborts`,
                `[ESCALATION LEVEL 2 — FRONTIER MODEL UPGRADE] Previous model got stuck in extended pure reasoning without calling tools. ` +
                  `You are now running on the frontier model. Immediately emit a concrete tool call (write/run a short Python verification script via \`bash\`) instead of lengthy in-head derivations.`,
              );
              continue;
            }

            // On Frontier (glm-5.3):
            // - 1st abort: keep full reasoning and let next turn run with extended 95s/20k budget.
            // - 2nd+ consecutive abort (still ZERO tool calls even at 20k chars, e.g. diffecient):
            //   temporarily switch thinkingLevel -> "off" (`thinking: { type: "disabled" }`) for ONE action-unlock turn
            //   to force an immediate tool call in ~2s, then auto-restore Frontier reasoning once a tool runs!
            if (escalationLevel >= 2 && consecutiveWatchdogAborts >= 2) {
              if (!restoreThinkingLevelAfterUnlock) {
                const frontierSel = modelPool.getFrontierPool()[0];
                restoreThinkingLevelAfterUnlock = frontierSel?.thinkingLevel ?? "medium";
              }
              try {
                session.setThinkingLevel("off");
              } catch {
                // ignore
              }
            }

            const activeLimits = watchdog.getActiveLimits();
            const detail =
              turnWatchdogReason === "thinking_spiral"
                ? `exceeded ${activeLimits.maxThinkingCharsNoTool} thinking chars without emitting a tool call`
                : `exceeded ${Math.round(activeLimits.maxSingleTurnNoToolMs / 1000)}s without executing any tool`;
            nextPrompt =
              `[TURN WATCHDOG] Your previous LLM turn ${detail}. ` +
              `Stop lengthy in-head calculation immediately — emit a short tool call (\`write\` or \`bash\`) to test your hypothesis empirically right now.`;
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

              if (!isLoopOrHallucination) {
                // Time/budget stall (NOT a repetitive error/hallucination loop):
                // Preserve all uncurated context & scripts — upgrade IN-PLACE directly to Frontier (L2)!
                await upgradeInPlaceToFrontier(
                  `Lossless frontier upgrade on ${stallTrigger ?? "time_stall"} (preserved active context)`,
                  `[ESCALATION LEVEL 2 — FRONTIER MODEL UPGRADE] Upgraded to frontier model to accelerate verification and exploit completion (${stallReason}). ` +
                    `Review your concrete findings, scripts, and any candidate flags already recovered above, then verify and submit the flag decisively.`,
                );
                continue;
              }

              // Genuine repetition/hallucination loop -> Level 1: Clean-Room Session Tree Rollback
              escalationLevel = 1;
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
              // Level 2: Lossless cross-model upgrade to `frontier` via pi-ai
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
                escalatedToRacing = true;
                break;
              }
              // Insufficient remaining budget for Racing; let frontier continue one final focused pass
              nextPrompt =
                `Time/budget tight for Racing (${stallReason}). Make one focused final attempt to verify and submit your best lead.`;
              continue;
            }
          }

          // Case C: Premature stop after >= 1 tool turn while > 20% time & cost remain -> nudge continuation
          const curCost = getCurrentCostUsd();
          const remCostRatio = budget.maxCostUsd > 0 ? (budget.maxCostUsd - curCost) / budget.maxCostUsd : 0;
          const remTimeRatio =
            budget.maxDurationSec > 0
              ? (budget.maxDurationSec - (Date.now() - solveStartedAtMs) / 1000) / budget.maxDurationSec
              : 0;
          if (
            sharedState.turnIndex >= 1 &&
            earlyGiveupNudgesUsed < maxEarlyGiveupNudges &&
            remCostRatio > 0.2 &&
            remTimeRatio > 0.2 &&
            sharedState.turnIndex < budget.maxTurnsPerWorker
          ) {
            earlyGiveupNudgesUsed += 1;
            nextPrompt =
              `You stopped without calling \`submit_flag\`, and ${(remTimeRatio * 100).toFixed(0)}% of wall-clock budget remains. ` +
              `Continue testing your strongest hypothesis empirically via tools and submit the verified flag once recovered.`;
            continue;
          }

          // Normal turn completion without flag or interrupt
          break;
        }
      } finally {
        if (wallTimer) clearTimeout(wallTimer);
        unsubBudget?.();
        control?.unregisterWorker(workerId);
        watchdog.dispose();
        unsub();
      }

      const stats = session.getSessionStats();
      const solverCost = (stats.cost ?? 0) + subagentCostUsd;
      const solverInTokens = stats.tokens.input;
      const solverOutTokens = stats.tokens.output;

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

      // Level 3 handoff to RacingSolverRunner (preserve solver /work scripts into /work/.prior_solver/)
      if (escalatedToRacing && !sharedState.acceptedFlag && !control?.cancelled) {
        const currentProfile = sandbox.imageProfile;
        let priorWorkTar: Buffer | undefined;
        try {
          const packRes = await sandbox.exec(
            "tar -C /work --exclude='./.orig' --exclude='./.logs' --exclude='./.prior_solver' -czf /tmp/_ctf_work_l3.tar.gz . 2>/dev/null",
            { timeoutMs: 15_000 },
          );
          if (packRes.exitCode === 0) {
            const buf = await sandbox.readFile("/tmp/_ctf_work_l3.tar.gz");
            if (buf.length > 0 && buf.length <= 32 * 1024 * 1024) {
              priorWorkTar = buf;
            }
          }
        } catch {
          priorWorkTar = undefined;
        }
        await sandbox.destroy();
        sandbox = undefined;

        const raceOutcome = await this.racer.runRace({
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
          priorWorkTar,
          priorCostUsd: solverCost,
          priorInputTokens: solverInTokens,
          priorOutputTokens: solverOutTokens,
        });

        const memoryCost = memory.getCostUsd();
        const totalCost = solverCost + raceOutcome.racerCostUsd + memoryCost;
        const durationMs = Date.now() - startedAtMs;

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
      const durationMs = Date.now() - startedAtMs;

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
      if (sandbox) {
        await sandbox.destroy();
      }
      if (targetHandle) {
        if (adapter.stopTarget) await adapter.stopTarget(targetHandle);
        else await targetHandle.cleanup();
      }
      rmSync(stagingDir, { recursive: true, force: true });
    }
  }
}
