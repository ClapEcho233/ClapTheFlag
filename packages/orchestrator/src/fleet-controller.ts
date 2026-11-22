import { existsSync } from "node:fs";
import { resolve } from "node:path";
import {
  createId,
  type AppConfig,
  type ChallengeCategory,
  type ChallengeJobRecord,
  type ChallengeSource,
  type ChallengeSpec,
  type ClapEventBus,
  type DiscoveredChallengeSource,
  type EvalRunSummary,
  type FleetStatusSnapshot,
  type LiveStreamItem,
  type MemoryLedgerEntry,
  type Repositories,
  type SessionTreeGraph,
  type SolveBudget,
  type SolveStrategyMode,
} from "@claptheflag/core";
import type { ChallengeFilter, ChallengeSourceAdapter } from "@claptheflag/adapters";
import type { CveKnowledgeBase } from "@claptheflag/cve-kb";
import { MemoryAgentRuntime, MemoryLedgerService } from "@claptheflag/memory";
import type { SandboxProvider } from "@claptheflag/sandbox";
import { EvalRunner, summarizeEvalRun } from "./eval-runner.js";
import { createChallengeAdapter, type CreateChallengeAdapterOptions } from "./factories.js";
import { LiveJobControl } from "./job-control.js";
import type { ModelPool, ThinkingLevel } from "./model-factory.js";
import { RacingSolverRunner } from "./racing-runner.js";
import { buildJobStreamHistory, readWorkerSessionTree } from "./session-tree.js";
import type { SolveChallengeResult } from "./solver-common.js";
import { ProgressiveSolverRunner } from "./solver-runner.js";
import type { StallDetectorConfig } from "./stall-detector.js";

export interface SourceConnectionInput {
  source: ChallengeSource;
  path?: string;
  baseUrl?: string;
  apiToken?: string;
  sessionCookie?: string;
  csrfNonce?: string;
  gameId?: number | string;
  split?: "test" | "development" | "all";
  skipSolved?: boolean;
  autoSpawnContainer?: boolean;
  dryRun?: boolean;
  flagPattern?: string;
}

export interface StartSingleJobInput extends SourceConnectionInput {
  challengeId: string;
  strategyMode?: SolveStrategyMode;
  racingWorkers?: number;
  budget?: Partial<SolveBudget>;
  stallConfig?: Partial<StallDetectorConfig>;
  maxSingleTurnNoToolMs?: number;
  maxEarlyGiveupNudges?: number;
}

export interface StartEvalBatchInput extends SourceConnectionInput {
  name?: string;
  strategyMode?: SolveStrategyMode;
  racingWorkers?: number;
  concurrency?: number;
  globalMaxCostUsd?: number;
  budget?: Partial<SolveBudget>;
  stallConfig?: Partial<StallDetectorConfig>;
  filter?: ChallengeFilter;
}

export interface FleetControllerOptions {
  repoRoot: string;
  appConfig: AppConfig;
  repos: Repositories;
  eventBus: ClapEventBus;
  sandboxProvider: SandboxProvider;
  modelPool: ModelPool;
  cveKb?: CveKnowledgeBase;
  sessionsRootDir?: string;
  /** Optional custom adapter factory (primarily for unit tests) */
  adapterFactory?: (input: SourceConnectionInput) => ChallengeSourceAdapter;
}

interface ActiveJobEntry {
  jobId: string;
  challengeId: string;
  sourceInput?: SourceConnectionInput;
  strategyMode: SolveStrategyMode;
  slotsHeld: number;
  control: LiveJobControl;
  promise?: Promise<SolveChallengeResult>;
}

interface ActiveEvalEntry {
  evalRunId: string;
  abortController: AbortController;
  promise?: Promise<{ summary: EvalRunSummary; results: SolveChallengeResult[] }>;
}

/**
 * Hard-fused async concurrency semaphore enforcing `maxConcurrentSandboxes`.
 */
class SlotSemaphore {
  private used = 0;
  private readonly queue: Array<{ slots: number; resolve: () => void }> = [];

  constructor(private readonly capacity: number) {}

  get activeCount(): number {
    return this.used;
  }

  get maxCapacity(): number {
    return this.capacity;
  }

  async acquire(slots: number): Promise<void> {
    const needed = Math.max(1, Math.min(slots, this.capacity));
    if (this.used + needed <= this.capacity) {
      this.used += needed;
      return;
    }
    await new Promise<void>((resolve) => {
      this.queue.push({ slots: needed, resolve });
    });
  }

  release(slots: number): void {
    const freed = Math.max(1, Math.min(slots, this.capacity));
    this.used = Math.max(0, this.used - freed);
    while (this.queue.length > 0) {
      const next = this.queue[0]!;
      if (this.used + next.slots <= this.capacity) {
        this.queue.shift();
        this.used += next.slots;
        next.resolve();
      } else {
        break;
      }
    }
  }
}

/**
 * Central Control Plane (`ChallengeScheduler` + Live Intervention Hub).
 * Enforces hard-code fuses (`globalMaxCostUsd` & `maxConcurrentSandboxes`) that neither
 * Dashboard operators nor the built-in Commander Agent can bypass.
 */
export class FleetController {
  private readonly progressiveRunner = new ProgressiveSolverRunner();
  private readonly racingRunner = new RacingSolverRunner();
  private readonly evalRunner = new EvalRunner();
  private readonly ledgerService: MemoryLedgerService;
  private readonly semaphore: SlotSemaphore;
  private readonly activeJobs = new Map<string, ActiveJobEntry>();
  private readonly activeEvals = new Map<string, ActiveEvalEntry>();
  private readonly sourceByJobId = new Map<string, SourceConnectionInput>();
  private completedSessionSpentUsd = 0;

  constructor(private readonly opts: FleetControllerOptions) {
    this.ledgerService = new MemoryLedgerService(opts.repos, opts.eventBus);
    this.semaphore = new SlotSemaphore(Math.max(1, opts.appConfig.maxConcurrentSandboxes));
  }

  get appConfig(): AppConfig {
    return this.opts.appConfig;
  }

  get repos(): Repositories {
    return this.opts.repos;
  }

  get eventBus(): ClapEventBus {
    return this.opts.eventBus;
  }

  get modelPool(): ModelPool {
    return this.opts.modelPool;
  }

  get cveKb(): CveKnowledgeBase | undefined {
    return this.opts.cveKb;
  }

  get sandboxProvider(): SandboxProvider {
    return this.opts.sandboxProvider;
  }

  discoverSources(): DiscoveredChallengeSource[] {
    const localPath = resolve(this.opts.repoRoot, "tests/fixtures/local-ctf");
    const cybenchPath = resolve(this.opts.repoRoot, "benchmarks/cybench");
    const nyuPath = resolve(this.opts.repoRoot, "benchmarks/nyuctf");

    return [
      {
        source: "local",
        label: "Local Manifest Fixtures",
        defaultPath: localPath,
        available: existsSync(localPath),
      },
      {
        source: "cybench",
        label: "Cybench Benchmark",
        defaultPath: cybenchPath,
        available: existsSync(cybenchPath),
      },
      {
        source: "nyuctf",
        label: "NYU CTF Bench",
        defaultPath: nyuPath,
        available: existsSync(nyuPath),
      },
      {
        source: "ctfd",
        label: "CTFd Online Competition",
        available: true,
        requiresRemoteAuth: true,
      },
      {
        source: "gzctf",
        label: "GZ::CTF Online Competition",
        available: true,
        requiresRemoteAuth: true,
      },
    ];
  }

  resolveAdapter(input: SourceConnectionInput): ChallengeSourceAdapter {
    if (this.opts.adapterFactory) {
      return this.opts.adapterFactory(input);
    }

    const discovered = this.discoverSources().find((s) => s.source === input.source);
    let rootOrUrl = input.baseUrl || input.path || discovered?.defaultPath || "";
    if (
      (input.source === "local" || input.source === "cybench" || input.source === "nyuctf") &&
      rootOrUrl
    ) {
      rootOrUrl = resolve(this.opts.repoRoot, rootOrUrl);
    }

    const adapterOpts: CreateChallengeAdapterOptions = {
      split: input.split,
      sandboxConfig: this.opts.appConfig.sandbox,
      baseUrl: input.baseUrl,
      apiToken: input.apiToken,
      sessionCookie: input.sessionCookie,
      csrfNonce: input.csrfNonce,
      gameId: input.gameId,
      flagPattern: input.flagPattern,
      skipSolved: input.skipSolved,
      autoSpawnContainer: input.autoSpawnContainer,
      dryRun: input.dryRun,
    };
    return createChallengeAdapter(input.source, rootOrUrl, adapterOpts);
  }

  async listChallenges(
    input: SourceConnectionInput,
    filter?: ChallengeFilter,
  ): Promise<ChallengeSpec[]> {
    const adapter = this.resolveAdapter(input);
    return adapter.listChallenges(filter);
  }

  getSessionSpentUsd(): number {
    let activeCost = 0;
    for (const entry of this.activeJobs.values()) {
      activeCost += entry.control.getCurrentCostUsd();
    }
    return this.completedSessionSpentUsd + activeCost;
  }

  getRemainingGlobalBudgetUsd(): number {
    return Math.max(0, this.opts.appConfig.globalMaxCostUsd - this.getSessionSpentUsd());
  }

  private assertGlobalBudgetAvailable(): void {
    const remaining = this.getRemainingGlobalBudgetUsd();
    if (remaining <= 0.0001) {
      throw new Error(
        `HARD BUDGET FUSE TRIPPED: session spend ($${this.getSessionSpentUsd().toFixed(4)}) reached globalMaxCostUsd ($${this.opts.appConfig.globalMaxCostUsd.toFixed(2)}).`,
      );
    }
  }

  private clampJobBudget(partial?: Partial<SolveBudget>): SolveBudget {
    const base: SolveBudget = {
      ...this.opts.appConfig.models.defaults.budget,
      ...partial,
    };
    const remaining = this.getRemainingGlobalBudgetUsd();
    if (base.maxCostUsd > remaining) {
      base.maxCostUsd = Math.max(0.01, Number(remaining.toFixed(4)));
    }
    return base;
  }

  /**
   * Launches a single challenge asynchronously and returns its `jobId` immediately.
   */
  startSingleJob(input: StartSingleJobInput): { jobId: string; strategyMode: SolveStrategyMode } {
    this.assertGlobalBudgetAvailable();
    const adapter = this.resolveAdapter(input);
    const strategyMode: SolveStrategyMode =
      input.strategyMode ?? this.opts.appConfig.models.defaults.strategyMode ?? "progressive";
    const jobId = createId("job");
    const control = new LiveJobControl(jobId, this.opts.eventBus);
    const clampedBudget = this.clampJobBudget(input.budget);
    const slotsNeeded =
      strategyMode === "racing"
        ? Math.max(
            2,
            Math.min(
              input.racingWorkers ?? this.opts.appConfig.models.defaults.racingWorkers ?? 2,
              this.opts.appConfig.maxConcurrentSandboxes,
            ),
          )
        : 1;

    const activeEntry: ActiveJobEntry = {
      jobId,
      challengeId: input.challengeId,
      sourceInput: input,
      strategyMode,
      slotsHeld: slotsNeeded,
      control,
    };
    this.activeJobs.set(jobId, activeEntry);
    this.sourceByJobId.set(jobId, input);

    const runPromise = (async (): Promise<SolveChallengeResult> => {
      await this.semaphore.acquire(slotsNeeded);
      try {
        const runner = strategyMode === "racing" ? this.racingRunner : this.progressiveRunner;
        const result = await runner.solve({
          jobId,
          control,
          challengeId: input.challengeId,
          adapter,
          sandboxProvider: this.opts.sandboxProvider,
          modelPool: this.opts.modelPool,
          repos: this.opts.repos,
          eventBus: this.opts.eventBus,
          appConfig: this.opts.appConfig,
          cveKb: this.opts.cveKb,
          strategyMode,
          racingWorkers: input.racingWorkers,
          budget: clampedBudget,
          stallConfig: input.stallConfig,
          maxSingleTurnNoToolMs: input.maxSingleTurnNoToolMs,
          maxEarlyGiveupNudges: input.maxEarlyGiveupNudges,
          sessionsRootDir: this.opts.sessionsRootDir,
        });
        this.completedSessionSpentUsd += result.job.totalCostUsd;
        return result;
      } finally {
        this.semaphore.release(slotsNeeded);
        this.activeJobs.delete(jobId);
      }
    })();

    // Prevent unhandled rejection when caller does not await
    runPromise.catch(() => {});
    activeEntry.promise = runPromise;

    return { jobId, strategyMode };
  }

  /**
   * Launches a batch Eval Run asynchronously and returns its `evalRunId` & matched count immediately.
   */
  async startEvalBatch(input: StartEvalBatchInput): Promise<{
    evalRunId: string;
    name: string;
    strategyMode: SolveStrategyMode;
    totalChallenges: number;
    challengeIds: string[];
  }> {
    this.assertGlobalBudgetAvailable();
    const adapter = this.resolveAdapter(input);
    const matched = await adapter.listChallenges(input.filter);
    if (matched.length === 0) {
      throw new Error(`No challenges matched source='${input.source}' with the given filter.`);
    }

    const evalRunId = createId("run");
    const strategyMode: SolveStrategyMode =
      input.strategyMode ?? this.opts.appConfig.models.defaults.strategyMode ?? "progressive";
    const name = input.name?.trim() || `${input.source}-${new Date().toISOString().slice(0, 16)}`;

    // Enforce hard global cost fuse (requested cap can never exceed remaining global fuse)
    const remainingGlobal = this.getRemainingGlobalBudgetUsd();
    const effectiveGlobalBudget = Math.min(
      input.globalMaxCostUsd ?? remainingGlobal,
      remainingGlobal,
    );
    const effectiveConcurrency = Math.max(
      1,
      Math.min(input.concurrency ?? 2, this.opts.appConfig.maxConcurrentSandboxes),
    );
    const clampedBudget = this.clampJobBudget(input.budget);

    const abortController = new AbortController();
    const evalEntry: ActiveEvalEntry = { evalRunId, abortController };
    this.activeEvals.set(evalRunId, evalEntry);

    const slotsPerJob =
      strategyMode === "racing"
        ? Math.max(
            2,
            Math.min(
              input.racingWorkers ?? this.opts.appConfig.models.defaults.racingWorkers ?? 2,
              this.opts.appConfig.maxConcurrentSandboxes,
            ),
          )
        : 1;

    const batchPromise = (async () => {
      try {
        return await this.evalRunner.run({
          evalRunId,
          signal: abortController.signal,
          name,
          adapter,
          filter: input.filter,
          strategyMode,
          racingWorkers: input.racingWorkers,
          concurrency: effectiveConcurrency,
          globalMaxCostUsd: effectiveGlobalBudget,
          budget: clampedBudget,
          stallConfig: input.stallConfig,
          sandboxProvider: this.opts.sandboxProvider,
          modelPool: this.opts.modelPool,
          repos: this.opts.repos,
          eventBus: this.opts.eventBus,
          appConfig: this.opts.appConfig,
          cveKb: this.opts.cveKb,
          sessionsRootDir: this.opts.sessionsRootDir,
          createJobControl: (challengeId) => {
            const jobId = createId("job");
            const control = new LiveJobControl(jobId, this.opts.eventBus);
            this.activeJobs.set(jobId, {
              jobId,
              challengeId,
              sourceInput: input,
              strategyMode,
              slotsHeld: slotsPerJob,
              control,
            });
            this.sourceByJobId.set(jobId, input);
            return {
              jobId,
              control,
              release: () => {
                const jobRec = this.opts.repos.jobs.getById(jobId);
                if (jobRec) {
                  this.completedSessionSpentUsd += jobRec.totalCostUsd;
                }
                this.activeJobs.delete(jobId);
              },
            };
          },
        });
      } finally {
        this.activeEvals.delete(evalRunId);
      }
    })();

    batchPromise.catch(() => {});
    evalEntry.promise = batchPromise;

    return {
      evalRunId,
      name,
      strategyMode,
      totalChallenges: matched.length,
      challengeIds: matched.map((c) => c.id),
    };
  }

  async waitForJob(jobId: string): Promise<SolveChallengeResult | undefined> {
    const entry = this.activeJobs.get(jobId);
    if (!entry?.promise) return undefined;
    return entry.promise;
  }

  async waitForEvalRun(
    evalRunId: string,
  ): Promise<{ summary: EvalRunSummary; results: SolveChallengeResult[] } | undefined> {
    const entry = this.activeEvals.get(evalRunId);
    if (!entry?.promise) return undefined;
    return entry.promise;
  }

  isJobActive(jobId: string): boolean {
    return this.activeJobs.has(jobId);
  }

  getActiveControl(jobId: string): LiveJobControl | undefined {
    return this.activeJobs.get(jobId)?.control;
  }

  cancelJob(jobId: string, reason = "Cancelled by operator", actor = "human"): { ok: boolean; detail: string } {
    const entry = this.activeJobs.get(jobId);
    if (!entry) {
      return { ok: false, detail: `Job '${jobId}' is not currently running.` };
    }
    entry.control.cancel(reason, actor);
    return { ok: true, detail: `Cancellation requested for job '${jobId}' (${reason}).` };
  }

  cancelEvalRun(evalRunId: string, actor = "human"): { ok: boolean; detail: string } {
    const entry = this.activeEvals.get(evalRunId);
    if (!entry) {
      return { ok: false, detail: `Eval run '${evalRunId}' is not currently running.` };
    }
    entry.abortController.abort(`Cancelled by ${actor}`);
    return { ok: true, detail: `Cancellation signal sent to eval run '${evalRunId}'.` };
  }

  pauseJob(jobId: string, actor = "human"): { ok: boolean; detail: string } {
    const entry = this.activeJobs.get(jobId);
    if (!entry) return { ok: false, detail: `Job '${jobId}' is not active.` };
    const changed = entry.control.pause(actor);
    return { ok: changed, detail: changed ? `Paused job '${jobId}'.` : `Job '${jobId}' is already paused.` };
  }

  resumeJob(jobId: string, actor = "human"): { ok: boolean; detail: string } {
    const entry = this.activeJobs.get(jobId);
    if (!entry) return { ok: false, detail: `Job '${jobId}' is not active.` };
    const changed = entry.control.resume(actor);
    return { ok: changed, detail: changed ? `Resumed job '${jobId}'.` : `Job '${jobId}' is not paused.` };
  }

  restartJob(
    jobId: string,
    overrides?: { strategyMode?: SolveStrategyMode; racingWorkers?: number; budget?: Partial<SolveBudget> },
  ): { jobId: string; strategyMode: SolveStrategyMode } {
    const prev = this.opts.repos.jobs.getById(jobId);
    if (!prev) {
      throw new Error(`Job '${jobId}' not found.`);
    }
    if (this.activeJobs.has(jobId)) {
      this.cancelJob(jobId, "Restarted by operator", "human");
    }
    const savedSource = this.sourceByJobId.get(jobId);
    const sourceInput: SourceConnectionInput = savedSource ?? {
      source: prev.challenge.source,
    };
    return this.startSingleJob({
      ...sourceInput,
      challengeId: prev.challengeId,
      strategyMode: overrides?.strategyMode ?? prev.strategyMode,
      racingWorkers: overrides?.racingWorkers,
      budget: overrides?.budget,
    });
  }

  switchWorkerModel(
    jobId: string,
    targetModel: string,
    opts?: { workerId?: string; thinkingLevel?: ThinkingLevel; actor?: string },
  ): { workerId: string; modelLabel: string; thinkingLevel: ThinkingLevel } {
    const entry = this.activeJobs.get(jobId);
    if (!entry) {
      throw new Error(`Job '${jobId}' is not currently running.`);
    }
    const selection = this.opts.modelPool.resolveSelection(targetModel, opts?.thinkingLevel);
    const { workerId } = entry.control.requestSwitchModel(
      opts?.workerId,
      selection,
      opts?.actor ?? "human",
    );
    return {
      workerId,
      modelLabel: selection.label,
      thinkingLevel: selection.thinkingLevel,
    };
  }

  branchAndRetry(
    jobId: string,
    opts?: { workerId?: string; targetNodeId?: string; guidance?: string; actor?: string },
  ): { workerId: string; targetNodeId?: string } {
    const entry = this.activeJobs.get(jobId);
    if (!entry) {
      throw new Error(`Job '${jobId}' is not currently running.`);
    }
    const { workerId } = entry.control.requestBranchAndRetry(
      opts?.workerId,
      opts?.targetNodeId,
      opts?.guidance,
      opts?.actor ?? "human",
    );
    return { workerId, targetNodeId: opts?.targetNodeId };
  }

  escalateToRacing(
    jobId: string,
    opts?: { racingWorkers?: number; actor?: string },
  ): { workerId: string; racingWorkers: number } {
    const entry = this.activeJobs.get(jobId);
    if (!entry) {
      throw new Error(`Job '${jobId}' is not currently running.`);
    }
    const workers = Math.max(
      2,
      Math.min(
        opts?.racingWorkers ?? this.opts.appConfig.models.defaults.racingWorkers ?? 2,
        this.opts.appConfig.maxConcurrentSandboxes,
      ),
    );
    const { workerId } = entry.control.requestEscalateToRacing(workers, opts?.actor ?? "human");
    return { workerId, racingWorkers: workers };
  }

  updateJobBudget(
    jobId: string,
    patch: Partial<SolveBudget>,
    actor = "human",
  ): SolveBudget {
    const entry = this.activeJobs.get(jobId);
    if (!entry) {
      throw new Error(`Job '${jobId}' is not currently running.`);
    }
    const clamped: Partial<SolveBudget> = { ...patch };
    if (clamped.maxCostUsd !== undefined) {
      // Hard fuse: cannot set a job's budget beyond global ceiling minus other spend
      const currentJobCost = entry.control.getCurrentCostUsd();
      const maxAllowedForJob = Math.max(
        currentJobCost + 0.01,
        this.opts.appConfig.globalMaxCostUsd - (this.getSessionSpentUsd() - currentJobCost),
      );
      if (clamped.maxCostUsd > maxAllowedForJob) {
        clamped.maxCostUsd = Number(maxAllowedForJob.toFixed(4));
      }
    }
    return entry.control.updateBudget(clamped, actor);
  }

  injectHint(
    jobId: string,
    topic: string,
    claim: string,
    actor: "human" | "commander" = "human",
  ): { entry: MemoryLedgerEntry; steeredWorkers: number } {
    const job = this.opts.repos.jobs.getById(jobId);
    if (!job) {
      throw new Error(`Job '${jobId}' not found.`);
    }
    const res = this.ledgerService.upsertEntry({
      jobId,
      scope: "shared_ground_truth",
      epistemicStatus: "observed",
      kind: "hint",
      topic: topic.trim() || "operator_hint",
      claim: claim.trim(),
      actor,
    });
    if (!res.ok) {
      throw new Error(`Failed to inject hint: ${res.reason}`);
    }
    const active = this.activeJobs.get(jobId);
    const steeredWorkers = active
      ? active.control.steerActiveWorkers(
          `[MEMORY AGENT UPDATE]\n- [HINT] (${res.entry.topic}): ${res.entry.claim}`,
        )
      : 0;
    return { entry: res.entry, steeredWorkers };
  }

  contestMemoryEntry(
    jobId: string,
    entryId: string,
    reason: string,
    actor: "human" | "commander" = "human",
  ): { entry: MemoryLedgerEntry; steeredWorkers: number } {
    const res = this.ledgerService.contestEntry(jobId, entryId, reason, undefined, actor);
    if (!res.ok) {
      throw new Error(`Failed to contest ledger entry '${entryId}': ${res.reason}`);
    }
    const active = this.activeJobs.get(jobId);
    const steeredWorkers = active
      ? active.control.steerActiveWorkers(
          `[MEMORY AGENT UPDATE]\n- [CORRECTION ALERT] (${res.entry.topic}): ${res.entry.claim}`,
        )
      : 0;
    return { entry: res.entry, steeredWorkers };
  }

  async triggerMemoryReview(jobId: string, actor = "human"): Promise<{ curated: boolean; detail: string }> {
    const active = this.activeJobs.get(jobId);
    if (active?.control.memory) {
      await active.control.memory.flushCuration(`manual_review:${actor}`);
      return { curated: true, detail: `Memory Agent flush completed for active job '${jobId}'.` };
    }
    const job = this.opts.repos.jobs.getById(jobId);
    if (!job) throw new Error(`Job '${jobId}' not found.`);
    const uncurated = this.opts.repos.toolTraces.countUncurated(jobId);
    if (uncurated === 0) {
      return { curated: false, detail: `Job '${jobId}' has no uncurated traces pending.` };
    }
    const memSel = this.opts.modelPool.getTier("memory");
    const ephemeral = new MemoryAgentRuntime({
      jobId,
      challenge: job.challenge,
      repos: this.opts.repos,
      eventBus: this.opts.eventBus,
      model: memSel.model,
      modelRuntime: this.opts.modelPool.runtime,
      thinkingLevel: memSel.thinkingLevel,
    });
    try {
      await ephemeral.flushCuration(`offline_review:${actor}`);
      return { curated: true, detail: `Curated ${uncurated} trace(s) for historical job '${jobId}'.` };
    } finally {
      ephemeral.dispose();
    }
  }

  async askJobMemory(jobId: string, question: string, actor = "human"): Promise<string> {
    const active = this.activeJobs.get(jobId);
    if (active?.control.memory) {
      return active.control.memory.askMemory(question, actor);
    }
    const job = this.opts.repos.jobs.getById(jobId);
    if (!job) throw new Error(`Job '${jobId}' not found.`);
    const memSel = this.opts.modelPool.getTier("memory");
    const ephemeral = new MemoryAgentRuntime({
      jobId,
      challenge: job.challenge,
      repos: this.opts.repos,
      eventBus: this.opts.eventBus,
      model: memSel.model,
      modelRuntime: this.opts.modelPool.runtime,
      thinkingLevel: memSel.thinkingLevel,
    });
    try {
      return await ephemeral.askMemory(question, actor);
    } finally {
      ephemeral.dispose();
    }
  }

  getSessionTrees(jobId: string, includeToolResults = false): SessionTreeGraph[] {
    const workers = this.opts.repos.workers.listByJob(jobId);
    return workers.map((w) => readWorkerSessionTree(w, this.opts.repos, { includeToolResults }));
  }

  getJobStream(jobId: string, limit = 250): LiveStreamItem[] {
    return buildJobStreamHistory(jobId, this.opts.repos, limit);
  }

  async listArtifacts(
    jobId: string,
    workerId?: string,
  ): Promise<{
    live: boolean;
    workerId?: string;
    files: Array<{ path: string; sizeBytes?: number; source: "sandbox" | "ledger" }>;
  }> {
    const active = this.activeJobs.get(jobId);
    const worker = active?.control.getWorker(workerId);
    if (worker) {
      try {
        const res = await worker.sandbox.exec(
          `find /work -maxdepth 3 -not -path '/work/.orig*' -printf '%p\t%s\n' 2>/dev/null | head -n 200`,
          { timeoutMs: 8000 },
        );
        const files = res.stdout
          .split("\n")
          .map((line) => line.trim())
          .filter(Boolean)
          .map((line) => {
            const [p, sz] = line.split("\t");
            return {
              path: p ?? line,
              sizeBytes: sz ? Number(sz) : undefined,
              source: "sandbox" as const,
            };
          })
          .filter((f) => f.path !== "/work");
        return { live: true, workerId: worker.workerId, files };
      } catch {
        // Fall through to ledger artifacts
      }
    }

    const ledgerArtifacts = this.opts.repos.memory.listLedgerByJob(jobId, { kinds: ["artifact"] });
    return {
      live: false,
      files: ledgerArtifacts.map((a) => ({
        path: `${a.topic}: ${a.claim}`,
        source: "ledger" as const,
      })),
    };
  }

  async readArtifact(
    jobId: string,
    containerPath: string,
    workerId?: string,
  ): Promise<{ path: string; content: string; truncated: boolean }> {
    const normalized = containerPath.trim();
    if (!normalized.startsWith("/work/") || normalized.includes("..")) {
      throw new Error("Artifact path must stay strictly inside /work/ without '..'");
    }
    const active = this.activeJobs.get(jobId);
    const worker = active?.control.getWorker(workerId);
    if (!worker) {
      throw new Error(`No active container available for job '${jobId}' to read '${normalized}'.`);
    }
    const buf = await worker.sandbox.readFile(normalized);
    const maxBytes = 64 * 1024;
    const truncated = buf.length > maxBytes;
    const content = buf.subarray(0, maxBytes).toString("utf8");
    return { path: normalized, content, truncated };
  }

  summarizeTrajectory(jobId: string, workerId?: string, traceLimit = 25): string {
    const job = this.opts.repos.jobs.getById(jobId);
    if (!job) throw new Error(`Job '${jobId}' not found.`);

    const workers = this.opts.repos.workers.listByJob(jobId);
    const traces = workerId
      ? this.opts.repos.toolTraces.listByWorker(workerId, 200).slice(-traceLimit)
      : this.opts.repos.toolTraces.listByJob(jobId, 200).slice(-traceLimit);
    const guardrails = this.opts.repos.guardrails.listByJob(jobId, 50);
    const brief = this.opts.repos.memory.getBrief(jobId, "shared_ground_truth");
    const contested = this.opts.repos.memory.listLedgerByJob(jobId, { statuses: ["contested"] });

    const lines: string[] = [
      `# Trajectory Summary: ${job.id} (${job.challenge.name}, ${job.challenge.category})`,
      `- Status: **${job.status}** | Strategy: ${job.strategyMode} | Image: ${job.imageProfile ?? "ctf-base"} | Active: ${this.isJobActive(jobId)}`,
      `- Cost: $${job.totalCostUsd.toFixed(4)} (Memory: $${job.memoryCostUsd.toFixed(4)}) | Duration: ${(job.durationMs / 1000).toFixed(1)}s`,
      job.acceptedFlag ? `- Accepted Flag: \`${job.acceptedFlag}\`` : undefined,
      job.failureReason ? `- Failure Reason: ${job.failureReason}` : undefined,
      ``,
      `## Workers (${workers.length})`,
      ...workers.map(
        (w) => `- ${w.id} [${w.role}] model=${w.modelId} status=${w.status} turns=${w.turns} cost=$${w.costUsd.toFixed(4)}`,
      ),
    ].filter((x): x is string => x !== undefined);

    if (brief) {
      lines.push(``, `## Living Brief (rev=${brief.revision})`, brief.markdown);
    }

    if (contested.length > 0) {
      lines.push(
        ``,
        `## Contested Ledger Entries (${contested.length})`,
        ...contested.map((c) => `- ${c.id} (${c.topic}): ${c.claim}`),
      );
    }

    if (guardrails.length > 0) {
      lines.push(
        ``,
        `## Recent Guardrails (${guardrails.length})`,
        ...guardrails.slice(-10).map((g) => `- [${g.severity}/${g.category}] ${g.summary}`),
      );
    }

    lines.push(``, `## Recent Tool Traces (showing ${traces.length})`);
    for (const t of traces) {
      const argsShort = t.argsJson.slice(0, 140).replace(/\s+/g, " ");
      const outShort = t.rawOutput.slice(0, 200).replace(/\s+/g, " ");
      const riskTag = t.injectionRisk !== "none" ? ` [RISK:${t.injectionRisk}]` : "";
      lines.push(
        `- #${t.id} [t=${t.turnIndex} ${t.workerId}] ${t.toolName} exit=${t.exitCode ?? "?"}${riskTag} args=${argsShort} => ${outShort}`,
      );
    }

    return lines.join("\n");
  }

  getFleetStatus(): FleetStatusSnapshot {
    const recentJobs = this.opts.repos.jobs.listRecent(100);
    const activeJobSummaries: FleetStatusSnapshot["activeJobs"] = [];
    for (const entry of this.activeJobs.values()) {
      const rec: ChallengeJobRecord | undefined = this.opts.repos.jobs.getById(entry.jobId);
      activeJobSummaries.push({
        jobId: entry.jobId,
        challengeId: entry.challengeId,
        name: rec?.challenge.name ?? entry.challengeId,
        category: (rec?.challenge.category ?? "unknown") as ChallengeCategory,
        strategyMode: entry.strategyMode,
        status: rec?.status ?? "pending",
        paused: entry.control.paused,
        costUsd: entry.control.getCurrentCostUsd(),
        budget: entry.control.budget ?? this.opts.appConfig.models.defaults.budget,
        startedAtMs: entry.control.startedAtMs,
        workerCount: entry.control.listWorkers().length,
      });
    }

    return {
      activeSandboxes: this.semaphore.activeCount,
      maxConcurrentSandboxes: this.semaphore.maxCapacity,
      sessionSpentUsd: this.getSessionSpentUsd(),
      globalMaxCostUsd: this.opts.appConfig.globalMaxCostUsd,
      activeJobIds: [...this.activeJobs.keys()],
      activeEvalRunIds: [...this.activeEvals.keys()],
      activeJobs: activeJobSummaries,
      recentJobsCount: recentJobs.length,
      solvedJobsCount: recentJobs.filter((j) => j.status === "solved").length,
      sources: this.discoverSources(),
      models: this.opts.modelPool.listAvailableModels(),
    };
  }

  listEvalRunsWithSummaries(limit = 20): Array<{
    run: ReturnType<Repositories["evalRuns"]["listRecent"]>[number];
    summary: EvalRunSummary;
  }> {
    const runs = this.opts.repos.evalRuns.listRecent(limit);
    return runs.map((run) => ({
      run,
      summary: summarizeEvalRun(run.id, this.opts.repos),
    }));
  }

  dispose(): void {
    for (const e of this.activeEvals.values()) {
      e.abortController.abort("Server shutdown");
    }
    for (const j of this.activeJobs.values()) {
      j.control.cancel("Server shutdown", "system");
    }
  }
}
