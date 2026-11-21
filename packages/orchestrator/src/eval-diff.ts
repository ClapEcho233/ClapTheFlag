import type {
  EvalChallengeDiffRow,
  EvalRunDiff,
  Repositories,
} from "@claptheflag/core";
import { summarizeEvalRun } from "./eval-runner.js";

/**
 * Compares two persisted evaluation runs (`runA` baseline vs `runB` candidate) across
 * Pass@1, per-category solve rate, challenge-by-challenge transitions, cost, Memory Agent share,
 * latency, and Guardrail / Citation / Contested safety metrics.
 */
export function diffEvalRuns(runAId: string, runBId: string, repos: Repositories): EvalRunDiff {
  const runA = summarizeEvalRun(runAId, repos);
  const runB = summarizeEvalRun(runBId, repos);

  const jobsA = repos.jobs.listByEvalRun(runAId);
  const jobsB = repos.jobs.listByEvalRun(runBId);

  const mapA = new Map(jobsA.map((j) => [j.challengeId, j]));
  const mapB = new Map(jobsB.map((j) => [j.challengeId, j]));
  const allChallengeIds = [...new Set([...mapA.keys(), ...mapB.keys()])].sort();

  const challenges: EvalChallengeDiffRow[] = [];
  for (const cid of allChallengeIds) {
    const a = mapA.get(cid);
    const b = mapB.get(cid);
    const ref = b ?? a!;
    const solvedA = a?.status === "solved";
    const solvedB = b?.status === "solved";

    let outcome: EvalChallengeDiffRow["outcome"];
    if (a && !b) outcome = "only_a";
    else if (!a && b) outcome = "only_b";
    else if (!solvedA && solvedB) outcome = "newly_solved";
    else if (solvedA && !solvedB) outcome = "regressed";
    else if (solvedA && solvedB) outcome = "both_solved";
    else outcome = "both_failed";

    challenges.push({
      challengeId: cid,
      name: ref.challenge.name,
      category: ref.challenge.category,
      statusA: a?.status,
      statusB: b?.status,
      costA: a?.totalCostUsd,
      costB: b?.totalCostUsd,
      durationMsA: a?.durationMs,
      durationMsB: b?.durationMs,
      outcome,
    });
  }

  const allCats = [...new Set([...Object.keys(runA.byCategory), ...Object.keys(runB.byCategory)])].sort();
  const byCategory: EvalRunDiff["byCategory"] = {};
  for (const cat of allCats) {
    const ca = runA.byCategory[cat] ?? { total: 0, solved: 0, passRate: 0 };
    const cb = runB.byCategory[cat] ?? { total: 0, solved: 0, passRate: 0 };
    byCategory[cat] = {
      solvedA: ca.solved,
      totalA: ca.total,
      passRateA: ca.passRate,
      solvedB: cb.solved,
      totalB: cb.total,
      passRateB: cb.passRate,
      passRateDelta: cb.passRate - ca.passRate,
    };
  }

  const memoryCostShareA = runA.totalCostUsd > 0 ? runA.memoryCostUsd / runA.totalCostUsd : 0;
  const memoryCostShareB = runB.totalCostUsd > 0 ? runB.memoryCostUsd / runB.totalCostUsd : 0;

  return {
    runA,
    runB,
    passRateDelta: runB.passRate - runA.passRate,
    solvedDelta: runB.solvedCount - runA.solvedCount,
    avgCostDeltaUsd: runB.avgCostUsd - runA.avgCostUsd,
    totalCostDeltaUsd: runB.totalCostUsd - runA.totalCostUsd,
    medianDurationDeltaMs: runB.medianDurationMs - runA.medianDurationMs,
    memoryCostShareA,
    memoryCostShareB,
    byCategory,
    challenges,
    newlySolved: challenges.filter((c) => c.outcome === "newly_solved"),
    regressed: challenges.filter((c) => c.outcome === "regressed"),
    bothSolved: challenges.filter((c) => c.outcome === "both_solved"),
    bothFailed: challenges.filter((c) => c.outcome === "both_failed"),
  };
}

function fmtPct(v: number): string {
  return `${(v * 100).toFixed(1)}%`;
}

function fmtSignedPct(v: number): string {
  const s = v > 0 ? "+" : "";
  return `${s}${(v * 100).toFixed(1)}pp`;
}

function fmtSignedUsd(v: number): string {
  const s = v > 0 ? "+" : v < 0 ? "-" : "";
  return `${s}$${Math.abs(v).toFixed(4)}`;
}

export function formatEvalDiffMarkdown(diff: EvalRunDiff): string {
  const { runA, runB } = diff;
  const lines: string[] = [
    `# Eval Regression Diff: \`${runA.evalRunId}\` vs \`${runB.evalRunId}\``,
    ``,
    `| Metric | Baseline A (\`${runA.name}\`) | Candidate B (\`${runB.name}\`) | Delta (B - A) |`,
    `| :--- | ---: | ---: | ---: |`,
    `| Strategy | \`${runA.strategyMode}\` | \`${runB.strategyMode}\` | - |`,
    `| Solved / Total | ${runA.solvedCount} / ${runA.totalChallenges} | ${runB.solvedCount} / ${runB.totalChallenges} | ${diff.solvedDelta >= 0 ? "+" : ""}${diff.solvedDelta} |`,
    `| Pass@1 | ${fmtPct(runA.passRate)} | ${fmtPct(runB.passRate)} | **${fmtSignedPct(diff.passRateDelta)}** |`,
    `| Total Cost | $${runA.totalCostUsd.toFixed(4)} | $${runB.totalCostUsd.toFixed(4)} | ${fmtSignedUsd(diff.totalCostDeltaUsd)} |`,
    `| Avg Cost / Chall | $${runA.avgCostUsd.toFixed(4)} | $${runB.avgCostUsd.toFixed(4)} | ${fmtSignedUsd(diff.avgCostDeltaUsd)} |`,
    `| Memory Cost Share | ${fmtPct(diff.memoryCostShareA)} | ${fmtPct(diff.memoryCostShareB)} | ${fmtSignedPct(diff.memoryCostShareB - diff.memoryCostShareA)} |`,
    `| Median Duration | ${(runA.medianDurationMs / 1000).toFixed(1)}s | ${(runB.medianDurationMs / 1000).toFixed(1)}s | ${(diff.medianDurationDeltaMs / 1000 >= 0 ? "+" : "")}${(diff.medianDurationDeltaMs / 1000).toFixed(1)}s |`,
    `| Citation Rejects | ${runA.citationRejectCount} | ${runB.citationRejectCount} | ${runB.citationRejectCount - runA.citationRejectCount >= 0 ? "+" : ""}${runB.citationRejectCount - runA.citationRejectCount} |`,
    `| Contested Corrections | ${runA.contestedCount ?? 0} | ${runB.contestedCount ?? 0} | ${(runB.contestedCount ?? 0) - (runA.contestedCount ?? 0) >= 0 ? "+" : ""}${(runB.contestedCount ?? 0) - (runA.contestedCount ?? 0)} |`,
  ];

  if (Object.keys(diff.byCategory).length > 0) {
    lines.push(
      ``,
      `## By Category`,
      `| Category | A Solved | A Pass@1 | B Solved | B Pass@1 | Delta |`,
      `| :--- | ---: | ---: | ---: | ---: | ---: |`,
    );
    for (const [cat, c] of Object.entries(diff.byCategory)) {
      lines.push(
        `| ${cat} | ${c.solvedA}/${c.totalA} | ${fmtPct(c.passRateA)} | ${c.solvedB}/${c.totalB} | ${fmtPct(c.passRateB)} | ${fmtSignedPct(c.passRateDelta)} |`,
      );
    }
  }

  lines.push(
    ``,
    `## Challenge Transitions`,
    `- **Newly Solved (A fail -> B pass)**: ${diff.newlySolved.length}`,
    `- **Regressions (A pass -> B fail)**: ${diff.regressed.length}`,
    `- **Both Solved**: ${diff.bothSolved.length}`,
    `- **Both Failed**: ${diff.bothFailed.length}`,
  );

  if (diff.newlySolved.length > 0) {
    lines.push(``, `### Newly Solved`);
    for (const row of diff.newlySolved) {
      lines.push(`- \`${row.challengeId}\` (${row.category}): ${row.name}`);
    }
  }

  if (diff.regressed.length > 0) {
    lines.push(``, `### Regressions`);
    for (const row of diff.regressed) {
      lines.push(`- \`${row.challengeId}\` (${row.category}): ${row.name}`);
    }
  }

  const allGuardrailCats = [
    ...new Set([...Object.keys(runA.guardrailCounts), ...Object.keys(runB.guardrailCounts)]),
  ].sort();
  if (allGuardrailCats.length > 0) {
    lines.push(
      ``,
      `## Guardrail Events`,
      `| Category | Run A | Run B | Delta |`,
      `| :--- | ---: | ---: | ---: |`,
    );
    for (const k of allGuardrailCats) {
      const a = runA.guardrailCounts[k] ?? 0;
      const b = runB.guardrailCounts[k] ?? 0;
      lines.push(`| \`${k}\` | ${a} | ${b} | ${b - a >= 0 ? "+" : ""}${b - a} |`);
    }
  }

  return lines.join("\n");
}
