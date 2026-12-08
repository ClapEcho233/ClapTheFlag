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

  const groupByChallenge = (jobs: typeof jobsA) => {
    const map = new Map<string, typeof jobsA>();
    for (const j of jobs) {
      const list = map.get(j.challengeId);
      if (list) list.push(j);
      else map.set(j.challengeId, [j]);
    }
    return map;
  };

  const mapA = groupByChallenge(jobsA);
  const mapB = groupByChallenge(jobsB);
  const allChallengeIds = [...new Set([...mapA.keys(), ...mapB.keys()])].sort();

  const challenges: EvalChallengeDiffRow[] = [];
  for (const cid of allChallengeIds) {
    const listA = mapA.get(cid);
    const listB = mapB.get(cid);
    const a = listA?.[0];
    const b = listB?.[0];
    const ref = b ?? a!;
    const trialsA = listA?.length ?? 0;
    const solvedCountA = listA ? listA.filter((j) => j.status === "solved").length : 0;
    const trialsB = listB?.length ?? 0;
    const solvedCountB = listB ? listB.filter((j) => j.status === "solved").length : 0;
    const rateA = trialsA > 0 ? solvedCountA / trialsA : 0;
    const rateB = trialsB > 0 ? solvedCountB / trialsB : 0;
    const solvedA = trialsA > 0 && solvedCountA === trialsA;
    const solvedB = trialsB > 0 && solvedCountB === trialsB;
    const anySolvedA = solvedCountA > 0;
    const anySolvedB = solvedCountB > 0;

    let outcome: EvalChallengeDiffRow["outcome"];
    if (listA && !listB) outcome = "only_a";
    else if (!listA && listB) outcome = "only_b";
    else if (trialsA > 1 || trialsB > 1) {
      if (rateB > rateA) outcome = "newly_solved";
      else if (rateB < rateA) outcome = "regressed";
      else if (anySolvedA && anySolvedB) outcome = "both_solved";
      else outcome = "both_failed";
    } else if (!solvedA && solvedB) outcome = "newly_solved";
    else if (solvedA && !solvedB) outcome = "regressed";
    else if (solvedA && solvedB) outcome = "both_solved";
    else outcome = "both_failed";

    const avgCost = (list?: typeof jobsA) =>
      list && list.length > 0 ? list.reduce((s, j) => s + j.totalCostUsd, 0) / list.length : undefined;
    const avgDur = (list?: typeof jobsA) =>
      list && list.length > 0 ? list.reduce((s, j) => s + j.durationMs, 0) / list.length : undefined;

    challenges.push({
      challengeId: cid,
      name: ref.challenge.name,
      category: ref.challenge.category,
      statusA: listA
        ? solvedA
          ? "solved"
          : (listA.find((j) => j.status !== "solved")?.status ?? a?.status)
        : undefined,
      statusB: listB
        ? solvedB
          ? "solved"
          : (listB.find((j) => j.status !== "solved")?.status ?? b?.status)
        : undefined,
      solvedA: listA ? solvedCountA : undefined,
      trialsA: listA ? trialsA : undefined,
      solvedB: listB ? solvedCountB : undefined,
      trialsB: listB ? trialsB : undefined,
      costA: avgCost(listA),
      costB: avgCost(listB),
      durationMsA: avgDur(listA),
      durationMsB: avgDur(listB),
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

  const fmtTrialSpan = (row: EvalChallengeDiffRow) =>
    (row.trialsA ?? 0) > 1 || (row.trialsB ?? 0) > 1
      ? ` [${row.solvedA ?? 0}/${row.trialsA ?? 0} -> ${row.solvedB ?? 0}/${row.trialsB ?? 0}]`
      : "";

  if (diff.newlySolved.length > 0) {
    lines.push(``, `### Newly Solved / Improved`);
    for (const row of diff.newlySolved) {
      lines.push(`- \`${row.challengeId}\` (${row.category}): ${row.name}${fmtTrialSpan(row)}`);
    }
  }

  if (diff.regressed.length > 0) {
    lines.push(``, `### Regressions`);
    for (const row of diff.regressed) {
      lines.push(`- \`${row.challengeId}\` (${row.category}): ${row.name}${fmtTrialSpan(row)}`);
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
