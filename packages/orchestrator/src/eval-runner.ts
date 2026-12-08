import {
  createId,
  nowIso,
  type AppConfig,
  type ClapEventBus,
  type EvalChallengeStabilityStats,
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
  /** Number of repeated independent trials per challenge (default: 1; round-robin scheduled) */
  repeat?: number;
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
    const baseChallenges = await opts.adapter.listChallenges(opts.filter);
    const rawRepeat = opts.repeat ?? 1;
    const repeatCount = Number.isFinite(rawRepeat) ? Math.max(1, Math.min(50, Math.floor(rawRepeat))) : 1;
    // Schedule trials in round-robin order [A, B, C, A, B, C, ...] to spread time/API variance
    // evenly and avoid concurrent collisions on identical challenge target builds.
    const challenges =
      repeatCount > 1
        ? Array.from({ length: repeatCount }, () => baseChallenges).flat()
        : baseChallenges;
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
        repeat: repeatCount,
        uniqueChallenges: baseChallenges.length,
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

  // Per-challenge stability & duration-variance aggregation (essential for repeat > 1 runs)
  const grouped = new Map<string, typeof jobs>();
  for (const job of jobs) {
    const arr = grouped.get(job.challengeId);
    if (arr) arr.push(job);
    else grouped.set(job.challengeId, [job]);
  }

  const perChallenge: EvalChallengeStabilityStats[] = [];
  let consistentPassCount = 0;
  let flakyCount = 0;
  let consistentFailCount = 0;

  for (const [challengeId, groupJobs] of grouped.entries()) {
    const first = groupJobs[0]!;
    const trials = groupJobs.length;
    const solved = groupJobs.filter((j) => j.status === "solved").length;
    const passRate = trials > 0 ? solved / trials : 0;
    const stability: EvalChallengeStabilityStats["stability"] =
      solved === trials ? "stable_pass" : solved === 0 ? "stable_fail" : "flaky";
    if (stability === "stable_pass") consistentPassCount += 1;
    else if (stability === "flaky") flakyCount += 1;
    else consistentFailCount += 1;

    const durs = groupJobs.map((j) => j.durationMs);
    const failureReasons: Record<string, number> = {};
    for (const j of groupJobs) {
      if (j.status !== "solved") {
        const r = j.failureReason ?? j.status;
        failureReasons[r] = (failureReasons[r] ?? 0) + 1;
      }
    }
    const costSum = groupJobs.reduce((acc, j) => acc + j.totalCostUsd, 0);
    perChallenge.push({
      challengeId,
      name: first.challenge.name,
      category: first.challenge.category,
      trials,
      solved,
      passRate,
      stability,
      minDurationMs: durs.length > 0 ? Math.min(...durs) : 0,
      medianDurationMs: median(durs),
      maxDurationMs: durs.length > 0 ? Math.max(...durs) : 0,
      avgCostUsd: trials > 0 ? costSum / trials : 0,
      failureReasons,
    });
  }

  const stabilityOrder: Record<EvalChallengeStabilityStats["stability"], number> = {
    flaky: 0,
    stable_fail: 1,
    stable_pass: 2,
  };
  perChallenge.sort(
    (a, b) =>
      stabilityOrder[a.stability] - stabilityOrder[b.stability] ||
      a.category.localeCompare(b.category) ||
      a.name.localeCompare(b.name),
  );

  const uniqueChallenges = perChallenge.length;
  const passAllRate = uniqueChallenges > 0 ? consistentPassCount / uniqueChallenges : 0;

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
    uniqueChallenges,
    consistentPassCount,
    flakyCount,
    consistentFailCount,
    passAllRate,
    perChallenge,
  };
}

export function formatEvalSummaryMarkdown(summary: EvalRunSummary): string {
  const pct = (n: number) => `${(n * 100).toFixed(1)}%`;
  const hasRepeats = (summary.perChallenge ?? []).some((c) => c.trials > 1);
  const lines: string[] = [
    `# Eval Summary: ${summary.name} (\`${summary.evalRunId}\`)`,
    ``,
    `- **Source**: \`${summary.source}\` | **Strategy**: \`${summary.strategyMode}\``,
    `- **Solved**: **${summary.solvedCount} / ${summary.totalChallenges}** (${pct(summary.passRate)})${
      hasRepeats && summary.uniqueChallenges
        ? ` across ${summary.uniqueChallenges} unique challenge(s)`
        : ""
    }`,
    ...(hasRepeats && summary.uniqueChallenges
      ? [
          `- **Stability (Pass^N)**: **${summary.consistentPassCount ?? 0} / ${summary.uniqueChallenges}** (${pct(summary.passAllRate ?? 0)}) stable pass | **${summary.flakyCount ?? 0}** flaky | **${summary.consistentFailCount ?? 0}** stable fail`,
        ]
      : []),
    `- **Cost**: $${summary.totalCostUsd.toFixed(4)} total (avg $${summary.avgCostUsd.toFixed(4)}/trial, Memory Agent: $${summary.memoryCostUsd.toFixed(4)})`,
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

  if (hasRepeats && summary.perChallenge && summary.perChallenge.length > 0) {
    lines.push(
      ``,
      `## Stability & Variance (Per-Challenge)`,
      `| Challenge | Category | Solved | Pass@1 | Stability | Duration (min / med / max) | Avg Cost |`,
      `| :--- | :--- | ---: | ---: | :---: | ---: | ---: |`,
    );
    const badge: Record<EvalChallengeStabilityStats["stability"], string> = {
      stable_pass: "STABLE PASS",
      flaky: "FLAKY",
      stable_fail: "STABLE FAIL",
    };
    for (const c of summary.perChallenge) {
      const durStr = `${(c.minDurationMs / 1000).toFixed(1)}s / ${(c.medianDurationMs / 1000).toFixed(1)}s / ${(c.maxDurationMs / 1000).toFixed(1)}s`;
      lines.push(
        `| ${c.name} | ${c.category} | ${c.solved}/${c.trials} | ${pct(c.passRate)} | ${badge[c.stability]} | ${durStr} | $${c.avgCostUsd.toFixed(4)} |`,
      );
    }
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
