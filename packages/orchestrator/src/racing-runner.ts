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
import { attachSessionStreamEvents, type LiveJobControl } from "./job-control.js";
import type { ModelPool, ResolvedModelSelection } from "./model-factory.js";
import { runPhase0Recon } from "./recon.js";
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
  priorWorkTar?: Buffer;
  priorCostUsd?: number;
  priorInputTokens?: number;
  priorOutputTokens?: number;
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
    const models = selectHeterogeneousModels(modelPool, workerCount);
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

    const workerCosts = new Map<string, number>();
    const totalCurrentCost = () => {
      let sum = opts.priorCostUsd ?? 0;
      for (const c of workerCosts.values()) sum += c;
      return sum + memory.getCostUsd();
    };
    control?.bindRuntime({ memory, budget, startedAtMs, getCostUsd: totalCurrentCost });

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

    // Periodic shared_ground_truth flush checkpoint during active race
    const syncInterval = setInterval(() => {
      if (!raceAbort.signal.aborted) {
        void memory.flushSharedGroundTruth("racing_checkpoint");
      }
    }, 30_000);

    const runSingleRacer = async (
      racerIdx: number,
      modelSel: ResolvedModelSelection,
    ): Promise<{ costUsd: number; inputTokens: number; outputTokens: number }> => {
      const workerId = createId("racer");
      workerCosts.set(workerId, 0);

      let sandbox: SandboxHandle | undefined;
      try {
        if (raceAbort.signal.aborted) {
          return { costUsd: 0, inputTokens: 0, outputTokens: 0 };
        }

        sandbox = await sandboxProvider.create({
          jobId,
          workerId,
          imageProfile,
          networkMode,
          targetNetworkName: targetHandle?.networkName,
          targetEnv: targetHandle?.env,
        });

        if (prepared.attachmentsDir) {
          await sandbox.uploadDirectory(prepared.attachmentsDir, "/work");
        }
        if (opts.priorWorkTar && opts.priorWorkTar.length > 0) {
          try {
            await sandbox.writeFile("/tmp/_ctf_work_l3.tar.gz", opts.priorWorkTar);
            await sandbox.exec(
              "mkdir -p /work/.prior_solver && tar -C /work/.prior_solver -xzf /tmp/_ctf_work_l3.tar.gz 2>/dev/null && rm -f /tmp/_ctf_work_l3.tar.gz",
              { timeoutMs: 15_000 },
            );
          } catch {
            // Non-fatal on mock sandboxes
          }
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

        const swappableSandbox = new SwappableSandboxHandle(sandbox);
        sandbox = swappableSandbox;

        const sharedState = createSharedExtensionState(anchorId);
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
          onSubagentCost: (delta) => {
            workerCosts.set(workerId, (workerCosts.get(workerId) ?? 0) + delta);
          },
        });

        let restoreRacerThinking: typeof modelSel.thinkingLevel | undefined;
        let racerSessionRef: { setThinkingLevel: (level: typeof modelSel.thinkingLevel) => void } | undefined;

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
          onTurnEnd: (turnInfo) => {
            if (turnInfo.toolCount > 0 && restoreRacerThinking && racerSessionRef) {
              try {
                racerSessionRef.setThinkingLevel(restoreRacerThinking);
              } catch {
                // ignore
              }
              restoreRacerThinking = undefined;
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
            maxTimeoutSec: Math.min(90, Math.ceil(appConfig.sandbox.limits.defaultExecTimeoutMs / 1000)),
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
              baseDelayMs: 3000,
              maxAgentDelayMs: 30_000,
              provider: { maxRetries: 4, maxRetryDelayMs: 20_000 },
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
            workerCosts.set(workerId, cost);
          },
        });

        // Attach the shared LLM-only Turn Watchdog to EVERY racer with adaptive recovery headroom
        // so racers never spiral 140s+ in pure thinking OR loop infinitely on tight char caps!
        const racerWatchdogMs = 70_000;
        const racerWatchdogChars = 13_000;
        const watchdog = attachLlmTurnWatchdog({
          session,
          maxSingleTurnNoToolMs: racerWatchdogMs,
          maxThinkingCharsNoTool: racerWatchdogChars,
          shouldSuppress: () => Boolean(raceAbort.signal.aborted || acceptedFlag || sharedState.acceptedFlag || control?.paused),
        });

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
        const deterministicBrief = memory.ledger.renderDeterministicBrief(jobId, handoffScopes, 1200);
        const persistedBrief = repos.memory.getBrief(jobId, "shared_ground_truth");
        const initialBrief =
          priorWorkerScopes.length > 0 || !persistedBrief?.markdown || persistedBrief.revision <= 1
            ? deterministicBrief || persistedBrief?.markdown || ""
            : persistedBrief.markdown;

        const racerDiversityNote =
          racerIdx === 0
            ? ""
            : `\n\n_Note: You are Racing Worker #${racerIdx + 1} (${modelSel.label}) running in your own isolated container. Verified ground-truth discoveries from peers arrive automatically via [MEMORY AGENT UPDATE]; pursue an independent, creative angle._`;

        const priorFilesNote = opts.priorWorkTar
          ? `\n\n_Note: Scripts/files created by the prior solver are preserved read-only at \`/work/.prior_solver/\` for reference._`
          : "";
        let nextPrompt = `${buildInitialUserPrompt(spec, reconReport.summary, initialBrief, targetHandle)}${priorFilesNote}${racerDiversityNote}`;
        let rollbacks = 0;
        let watchdogRecoveries = 0;
        let consecutiveRacerWatchdogs = 0;

        try {
          while (!raceAbort.signal.aborted && !acceptedFlag && !sharedState.acceptedFlag) {
            if (control?.paused) {
              repos.workers.update(workerId, { status: "paused" });
              await control.waitIfPaused();
              if (raceAbort.signal.aborted) break;
              repos.workers.update(workerId, { status: "running" });
            }
            const promptGuard = watchdog.beginPrompt(
              consecutiveRacerWatchdogs >= 1
                ? { maxSingleTurnNoToolMs: 95_000, maxThinkingCharsNoTool: 20_000 }
                : { maxSingleTurnNoToolMs: racerWatchdogMs, maxThinkingCharsNoTool: racerWatchdogChars },
            );
            try {
              await session.prompt(nextPrompt);
            } catch (err) {
              if (
                !raceAbort.signal.aborted &&
                !acceptedFlag &&
                !watchdog.didFire() &&
                !sharedState.pendingRollback &&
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

            if (watchdog.didFire()) {
              await session.waitForIdle().catch(() => {});
              sharedState.stallInterruptReason = undefined;
              sharedState.stallInterruptTrigger = undefined;
              sharedState.pendingRollback = undefined;
              watchdogRecoveries += 1;
              consecutiveRacerWatchdogs += 1;
              if (watchdogRecoveries >= 5) break;
              if (consecutiveRacerWatchdogs >= 2) {
                if (!restoreRacerThinking) restoreRacerThinking = modelSel.thinkingLevel;
                try {
                  session.setThinkingLevel("off");
                } catch {
                  // ignore
                }
              }
              const activeLimits = watchdog.getActiveLimits();
              const detail =
                watchdog.getReason() === "thinking_spiral"
                  ? `exceeded ${activeLimits.maxThinkingCharsNoTool} thinking chars without a tool call`
                  : `exceeded ${Math.round(activeLimits.maxSingleTurnNoToolMs / 1000)}s without executing a tool`;
              nextPrompt =
                `[TURN WATCHDOG] Your previous turn ${detail}. ` +
                `Stop extended reasoning immediately — emit a short tool call (\`write\` or \`bash\`) to test your exploit empirically right now.`;
              continue;
            }
            consecutiveRacerWatchdogs = 0;
            if (restoreRacerThinking) {
              try {
                session.setThinkingLevel(restoreRacerThinking);
              } catch {
                // ignore
              }
              restoreRacerThinking = undefined;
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

            break;
          }
        } finally {
          control?.unregisterWorker(workerId);
          raceAbort.signal.removeEventListener("abort", onRaceAbort);
          watchdog.dispose();
          unsub();
        }

        const stats = session.getSessionStats();
        const costUsd = stats.cost ?? 0;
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
          await sandbox.destroy();
        }
      }
    };

    try {
      const settled = await Promise.all(
        models.map((modelSel, idx) => runSingleRacer(idx, modelSel)),
      );
      const racerCostUsd = settled.reduce((s, r) => s + r.costUsd, 0);
      const racerInputTokens = settled.reduce((s, r) => s + r.inputTokens, 0);
      const racerOutputTokens = settled.reduce((s, r) => s + r.outputTokens, 0);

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
      clearInterval(syncInterval);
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
        startedAtMs,
        sessionDir,
        racingWorkers: opts.racingWorkers,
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
      if (reconSandbox) {
        await reconSandbox.destroy();
      }
      if (targetHandle) {
        if (adapter.stopTarget) await adapter.stopTarget(targetHandle);
        else await targetHandle.cleanup();
      }
      rmSync(stagingDir, { recursive: true, force: true });
    }
  }
}
