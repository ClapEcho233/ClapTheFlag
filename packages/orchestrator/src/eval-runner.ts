import {
  createId,
  nowIso,
  type AppConfig,
  type ClapEventBus,
  type EvalRunSummary,
  type Repositories,
  type SolveBudget,
  type SolveStrategyMode,
} from "@claptheflag/core";
import type { ChallengeFilter, ChallengeSourceAdapter } from "@claptheflag/adapters";
import type { CveKnowledgeBase } from "@claptheflag/cve-kb";
import type { SandboxProvider } from "@claptheflag/sandbox";
import type { ModelPool } from "./model-factory.js";
import type { LiveJobControl } from "./job-control.js";
import { RacingSolverRunner } from "./racing-runner.js";
import { ProgressiveSolverRunner, type SolveChallengeResult } from "./solver-runner.js";
import type { StallDetectorConfig } from "./stall-detector.js";

export interface RunEvalOptions {
  /** Optional pre-allocated Eval Run ID (used by FleetController) */
  evalRunId?: string;
  /** Optional abort signal to cancel pending/active jobs in this batch */
  signal?: AbortSignal;
  /** Optional hook allowing FleetController to create/register LiveJobControl per challenge */
  createJobControl?: (challengeId: string) => { jobId: string; control: LiveJobControl; release: () => void };
  name?: string;
  adapter: ChallengeSourceAdapter;
  filter?: ChallengeFilter;
  strategyMode?: SolveStrategyMode;
  racingWorkers?: number;
  concurrency?: number;
  globalMaxCostUsd?: number;
  budget?: Partial<SolveBudget>;
  stallConfig?: Partial<StallDetectorConfig>;
  sandboxProvider: SandboxProvider;
  modelPool: ModelPool;
  repos: Repositories;
  eventBus: ClapEventBus;
  appConfig: AppConfig;
  cveKb?: CveKnowledgeBase;
  sessionsRootDir?: string;
}

function median(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0 ? (sorted[mid - 1]! + sorted[mid]!) / 2 : sorted[mid]!;
}

export class EvalRunner {
  private readonly progressiveSolver = new ProgressiveSolverRunner();
  private readonly racingSolver = new RacingSolverRunner();

  async run(opts: RunEvalOptions): Promise<{ summary: EvalRunSummary; results: SolveChallengeResult[] }> {
    const challenges = await opts.adapter.listChallenges(opts.filter);
    const evalRunId = opts.evalRunId ?? createId("run");
    const strategyMode: SolveStrategyMode =
      opts.strategyMode ?? opts.appConfig.models.defaults.strategyMode ?? "progressive";
    const runName = opts.name ?? `${opts.adapter.sourceName}-${new Date().toISOString().slice(0, 16)}`;
    const slotsPerChallenge =
      strategyMode === "racing"
        ? Math.max(2, opts.racingWorkers ?? opts.appConfig.models.defaults.racingWorkers ?? 2)
        : 1;
    const maxConcurrency = Math.max(
      1,
      Math.min(
        opts.concurrency ?? 2,
        Math.max(1, Math.floor(opts.appConfig.maxConcurrentSandboxes / slotsPerChallenge)),
      ),
    );
    const globalMaxCostUsd = opts.globalMaxCostUsd ?? opts.appConfig.globalMaxCostUsd;

    opts.repos.evalRuns.create({
      id: evalRunId,
      name: runName,
      source: opts.adapter.sourceName,
      strategyMode,
      configJson: JSON.stringify({
        strategyMode,
        racingWorkers: opts.racingWorkers,
        concurrency: maxConcurrency,
        globalMaxCostUsd,
        filter: opts.filter,
        budget: opts.budget,
      }),
      status: "running",
      startedAt: nowIso(),
    });
    opts.eventBus.emit("eval_run.started", {
      evalRunId,
      name: runName,
      source: opts.adapter.sourceName,
      strategyMode,
      totalChallenges: challenges.length,
    });

    const results: SolveChallengeResult[] = [];
    let nextIndex = 0;
    let cumulativeCostUsd = 0;
    let budgetTripped = false;
    let cancelledBySignal = false;

    const workerLoop = async () => {
      while (true) {
        if (opts.signal?.aborted) {
          cancelledBySignal = true;
          return;
        }
        if (cumulativeCostUsd >= globalMaxCostUsd) {
          budgetTripped = true;
          return;
        }
        const idx = nextIndex++;
        if (idx >= challenges.length) return;
        const spec = challenges[idx]!;

        const handle = opts.createJobControl?.(spec.id);
        const onRunAbort = () => handle?.control.cancel("Eval run cancelled", "operator");
        opts.signal?.addEventListener("abort", onRunAbort, { once: true });

        try {
          const runner = strategyMode === "racing" ? this.racingSolver : this.progressiveSolver;
          const res = await runner.solve({
            jobId: handle?.jobId,
            control: handle?.control,
            evalRunId,
            challengeId: spec.id,
            adapter: opts.adapter,
            sandboxProvider: opts.sandboxProvider,
            modelPool: opts.modelPool,
            repos: opts.repos,
            eventBus: opts.eventBus,
            appConfig: opts.appConfig,
            cveKb: opts.cveKb,
            strategyMode,
            racingWorkers: opts.racingWorkers,
            budget: opts.budget,
            stallConfig: opts.stallConfig,
            sessionsRootDir: opts.sessionsRootDir,
          });

          cumulativeCostUsd += res.job.totalCostUsd;
          results.push(res);
        } finally {
          opts.signal?.removeEventListener("abort", onRunAbort);
          handle?.release();
        }
      }
    };

    const workers = Array.from({ length: Math.min(maxConcurrency, Math.max(1, challenges.length)) }, () =>
      workerLoop(),
    );
    await Promise.all(workers);

    opts.repos.evalRuns.finish(evalRunId, budgetTripped || cancelledBySignal ? "cancelled" : "completed");

    const summary = summarizeEvalRun(evalRunId, opts.repos);
    opts.eventBus.emit("eval_run.completed", {
      evalRunId,
      solved: summary.solvedCount,
      total: summary.totalChallenges,
      totalCostUsd: summary.totalCostUsd,
    });

    return { summary, results };
  }
}

export function summarizeEvalRun(evalRunId: string, repos: Repositories): EvalRunSummary {
  const run = repos.evalRuns.getById(evalRunId);
  if (!run) {
    throw new Error(`Eval run '${evalRunId}' not found`);
  }
  const jobs = repos.jobs.listByEvalRun(evalRunId);
  const totalChallenges = jobs.length;
  const solvedJobs = jobs.filter((j) => j.status === "solved");

  const byCategory: EvalRunSummary["byCategory"] = {};
  const guardrailCounts: Record<string, number> = {};
  const failureBreakdown: Record<string, number> = {};
  let totalCostUsd = 0;
  let memoryCostUsd = 0;
  let citationRejectCount = 0;
  let contestedCount = 0;
  const durations: number[] = [];

  for (const job of jobs) {
    const cat = job.challenge.category;
    if (!byCategory[cat]) byCategory[cat] = { total: 0, solved: 0, passRate: 0 };
    byCategory[cat]!.total += 1;
    if (job.status === "solved") byCategory[cat]!.solved += 1;

    totalCostUsd += job.totalCostUsd;
    memoryCostUsd += job.memoryCostUsd;
    durations.push(job.durationMs);

    if (job.status !== "solved") {
      const reason = job.failureReason ?? job.status;
      failureBreakdown[reason] = (failureBreakdown[reason] ?? 0) + 1;
    }

    const gCounts = repos.guardrails.countByCategory(job.id);
    for (const [k, v] of Object.entries(gCounts)) {
      guardrailCounts[k] = (guardrailCounts[k] ?? 0) + v;
    }

    const audits = repos.memory.listAuditsByJob(job.id, 500);
    citationRejectCount += audits.filter((a) => a.action === "reject_citation").length;
    contestedCount += audits.filter((a) => a.action === "contest").length;
  }

  for (const stats of Object.values(byCategory)) {
    stats.passRate = stats.total > 0 ? stats.solved / stats.total : 0;
  }

  const avgDurationMs =
    durations.length > 0 ? durations.reduce((a, b) => a + b, 0) / durations.length : 0;

  return {
    evalRunId,
    name: run.name,
    source: run.source,
    strategyMode: run.strategyMode,
    totalChallenges,
    solvedCount: solvedJobs.length,
    passRate: totalChallenges > 0 ? solvedJobs.length / totalChallenges : 0,
    byCategory,
    totalCostUsd,
    memoryCostUsd,
    avgCostUsd: totalChallenges > 0 ? totalCostUsd / totalChallenges : 0,
    medianDurationMs: median(durations),
    avgDurationMs,
    guardrailCounts,
    citationRejectCount,
    contestedCount,
    failureBreakdown,
  };
}

export function formatEvalSummaryMarkdown(summary: EvalRunSummary): string {
  const pct = (n: number) => `${(n * 100).toFixed(1)}%`;
  const lines: string[] = [
    `# Eval Summary: ${summary.name} (\`${summary.evalRunId}\`)`,
    ``,
    `- **Source**: \`${summary.source}\` | **Strategy**: \`${summary.strategyMode}\``,
    `- **Solved**: **${summary.solvedCount} / ${summary.totalChallenges}** (${pct(summary.passRate)})`,
    `- **Cost**: $${summary.totalCostUsd.toFixed(4)} total (avg $${summary.avgCostUsd.toFixed(4)}/chall, Memory Agent: $${summary.memoryCostUsd.toFixed(4)})`,
    `- **Duration**: median ${(summary.medianDurationMs / 1000).toFixed(1)}s | avg ${(summary.avgDurationMs / 1000).toFixed(1)}s`,
    `- **Citation Gate Rejects**: ${summary.citationRejectCount}`,
    ``,
    `## By Category`,
    `| Category | Solved | Total | Pass@1 |`,
    `| :--- | ---: | ---: | ---: |`,
  ];

  for (const [cat, st] of Object.entries(summary.byCategory)) {
    lines.push(`| ${cat} | ${st.solved} | ${st.total} | ${pct(st.passRate)} |`);
  }

  if (Object.keys(summary.guardrailCounts).length > 0) {
    lines.push(``, `## Guardrail Events`);
    for (const [k, v] of Object.entries(summary.guardrailCounts)) {
      lines.push(`- \`${k}\`: ${v}`);
    }
  }

  if (Object.keys(summary.failureBreakdown).length > 0) {
    lines.push(``, `## Failure Breakdown`);
    for (const [k, v] of Object.entries(summary.failureBreakdown)) {
      lines.push(`- \`${k}\`: ${v}`);
    }
  }

  return lines.join("\n");
}
