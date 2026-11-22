import { useEffect, useMemo, useState } from "react";
import {
  ArrowRight,
  BarChart3,
  CheckCircle2,
  Copy,
  TrendingDown,
  TrendingUp,
} from "lucide-react";
import { api } from "../api.js";
import type { EvalChallengeDiffRow, EvalRunDiff, EvalRunRecord, EvalRunSummary } from "../types.js";

interface EvalComparisonProps {
  runs: Array<{ run: EvalRunRecord; summary: EvalRunSummary }>;
  initialRunA?: string;
  initialRunB?: string;
}

function heatCellClass(passRate: number): string {
  if (passRate >= 0.75) return "bg-emerald-500/25 text-emerald-200 border-emerald-500/40";
  if (passRate >= 0.4) return "bg-amber-500/20 text-amber-200 border-amber-500/35";
  if (passRate > 0) return "bg-orange-500/20 text-orange-200 border-orange-500/35";
  return "bg-rose-500/15 text-rose-300 border-rose-500/30";
}

function CostDurationScatter({ challenges }: { challenges: EvalChallengeDiffRow[] }) {
  const [hoverText, setHoverText] = useState<string | null>(null);

  const { pointsA, pointsB, links, maxDurSec, maxCost } = useMemo(() => {
    const pA: Array<{ x: number; y: number; solved: boolean; row: EvalChallengeDiffRow }> = [];
    const pB: Array<{ x: number; y: number; solved: boolean; row: EvalChallengeDiffRow }> = [];
    let mDur = 30;
    let mCost = 0.05;

    for (const r of challenges) {
      if (r.durationMsA !== undefined) mDur = Math.max(mDur, r.durationMsA / 1000);
      if (r.durationMsB !== undefined) mDur = Math.max(mDur, r.durationMsB / 1000);
      if (r.costA !== undefined) mCost = Math.max(mCost, r.costA);
      if (r.costB !== undefined) mCost = Math.max(mCost, r.costB);
    }

    const padL = 52;
    const padR = 20;
    const padT = 18;
    const padB = 34;
    const w = 540;
    const h = 250;
    const toX = (durSec: number) => padL + (durSec / (mDur * 1.1)) * (w - padL - padR);
    const toY = (cost: number) => h - padB - (cost / (mCost * 1.15)) * (h - padT - padB);

    const ls: Array<{ x1: number; y1: number; x2: number; y2: number; outcome: string }> = [];

    for (const r of challenges) {
      const hasA = r.durationMsA !== undefined && r.costA !== undefined;
      const hasB = r.durationMsB !== undefined && r.costB !== undefined;
      if (hasA) {
        pA.push({
          x: toX(r.durationMsA! / 1000),
          y: toY(r.costA!),
          solved: r.statusA === "solved",
          row: r,
        });
      }
      if (hasB) {
        pB.push({
          x: toX(r.durationMsB! / 1000),
          y: toY(r.costB!),
          solved: r.statusB === "solved",
          row: r,
        });
      }
      if (hasA && hasB) {
        ls.push({
          x1: toX(r.durationMsA! / 1000),
          y1: toY(r.costA!),
          x2: toX(r.durationMsB! / 1000),
          y2: toY(r.costB!),
          outcome: r.outcome,
        });
      }
    }

    return { pointsA: pA, pointsB: pB, links: ls, maxDurSec: mDur * 1.1, maxCost: mCost * 1.15 };
  }, [challenges]);

  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px] font-mono text-zinc-400">
        <span>○ Run A (Baseline)</span>
        <span>◆ Run B (Candidate)</span>
        <span className="text-emerald-400">● Solved</span>
        <span className="text-rose-400">● Failed</span>
      </div>
      <div className="text-[11px] font-mono text-cyan-300 min-h-[16px] truncate">
        {hoverText ?? "Hover any point to inspect challenge metrics"}
      </div>

      <svg
        viewBox="0 0 540 250"
        className="w-full h-60 rounded-lg border border-zinc-800 bg-zinc-950/90"
      >
        {/* Grid lines */}
        {[0, 0.25, 0.5, 0.75, 1].map((t) => {
          const y = 216 - t * 198;
          return (
            <g key={`gy-${t}`}>
              <line x1={52} y1={y} x2={520} y2={y} stroke="#27272a" strokeDasharray="3 3" />
              <text x={46} y={y + 3} textAnchor="end" fontSize="9" fill="#71717a" fontFamily="monospace">
                ${(maxCost * t).toFixed(2)}
              </text>
            </g>
          );
        })}
        {[0, 0.25, 0.5, 0.75, 1].map((t) => {
          const x = 52 + t * 468;
          return (
            <g key={`gx-${t}`}>
              <line x1={x} y1={18} x2={x} y2={216} stroke="#27272a" strokeDasharray="3 3" />
              <text x={x} y={234} textAnchor="middle" fontSize="9" fill="#71717a" fontFamily="monospace">
                {Math.round(maxDurSec * t)}s
              </text>
            </g>
          );
        })}

        {/* Transition connectors */}
        {links.map((l, i) => (
          <line
            key={`l-${i}`}
            x1={l.x1}
            y1={l.y1}
            x2={l.x2}
            y2={l.y2}
            stroke={
              l.outcome === "newly_solved"
                ? "#10b981"
                : l.outcome === "regressed"
                  ? "#f43f5e"
                  : "#52525b"
            }
            strokeWidth={1.2}
            strokeDasharray="3 3"
            opacity={0.7}
          />
        ))}

        {/* Run A circles */}
        {pointsA.map((p, i) => (
          <circle
            key={`a-${i}`}
            cx={p.x}
            cy={p.y}
            r={5}
            fill={p.solved ? "#10b981" : "#f43f5e"}
            fillOpacity={0.35}
            stroke={p.solved ? "#34d399" : "#fb7185"}
            strokeWidth={1.5}
            onMouseEnter={() =>
              setHoverText(
                `[A] ${p.row.name}: ${p.row.statusA} · $${(p.row.costA ?? 0).toFixed(4)} · ${((p.row.durationMsA ?? 0) / 1000).toFixed(1)}s`,
              )
            }
          />
        ))}

        {/* Run B diamonds */}
        {pointsB.map((p, i) => (
          <polygon
            key={`b-${i}`}
            points={`${p.x},${p.y - 6} ${p.x + 6},${p.y} ${p.x},${p.y + 6} ${p.x - 6},${p.y}`}
            fill={p.solved ? "#10b981" : "#f43f5e"}
            fillOpacity={0.85}
            stroke="#09090b"
            strokeWidth={1}
            onMouseEnter={() =>
              setHoverText(
                `[B] ${p.row.name}: ${p.row.statusB} · $${(p.row.costB ?? 0).toFixed(4)} · ${((p.row.durationMsB ?? 0) / 1000).toFixed(1)}s`,
              )
            }
          />
        ))}
      </svg>
    </div>
  );
}

export function EvalComparison({ runs, initialRunA, initialRunB }: EvalComparisonProps) {
  const [runA, setRunA] = useState<string>(initialRunA ?? runs[1]?.run.id ?? runs[0]?.run.id ?? "");
  const [runB, setRunB] = useState<string>(initialRunB ?? runs[0]?.run.id ?? "");
  const [diff, setDiff] = useState<EvalRunDiff | null>(null);
  const [markdown, setMarkdown] = useState<string>("");
  const [outcomeFilter, setOutcomeFilter] = useState<string>("all");
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (initialRunA) setRunA(initialRunA);
    if (initialRunB) setRunB(initialRunB);
  }, [initialRunA, initialRunB]);

  useEffect(() => {
    if (!runA && runs.length > 0) {
      setRunA(runs[1]?.run.id ?? runs[0]!.run.id);
    }
    if (!runB && runs.length > 0) {
      setRunB(runs[0]!.run.id);
    }
  }, [runs, runA, runB]);

  useEffect(() => {
    if (!runA || !runB) return;
    let active = true;
    setError(null);
    api
      .diffEvalRuns(runA, runB)
      .then((res) => {
        if (active) {
          setDiff(res.diff);
          setMarkdown(res.markdown);
        }
      })
      .catch((e) => {
        if (active) setError(e instanceof Error ? e.message : String(e));
      });
    return () => {
      active = false;
    };
  }, [runA, runB]);

  if (runs.length === 0) {
    return (
      <div className="h-full flex flex-col items-center justify-center p-8 text-center text-zinc-500 text-xs space-y-2">
        <BarChart3 className="w-8 h-8 text-zinc-700" />
        <div>No Eval Runs recorded yet. Start an Eval Batch from Fleet Overview or Commander.</div>
      </div>
    );
  }

  const filteredRows = (diff?.challenges ?? []).filter(
    (c) => outcomeFilter === "all" || c.outcome === outcomeFilter,
  );

  return (
    <div className="h-full overflow-y-auto p-5 space-y-5">
      {/* Run Selectors Header */}
      <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <div>
            <div className="text-[10px] uppercase tracking-wider text-zinc-500 mb-1">
              Baseline (Run A)
            </div>
            <select
              value={runA}
              onChange={(e) => setRunA(e.target.value)}
              className="rounded-lg bg-zinc-950 border border-zinc-700 px-2.5 py-1.5 text-xs font-mono text-zinc-100 max-w-[300px]"
            >
              {runs.map(({ run, summary }) => (
                <option key={run.id} value={run.id}>
                  {run.name} ({summary.solvedCount}/{summary.totalChallenges}) · {run.id.slice(-8)}
                </option>
              ))}
            </select>
          </div>

          <ArrowRight className="w-4 h-4 text-zinc-500 mt-4" />

          <div>
            <div className="text-[10px] uppercase tracking-wider text-zinc-500 mb-1">
              Candidate (Run B)
            </div>
            <select
              value={runB}
              onChange={(e) => setRunB(e.target.value)}
              className="rounded-lg bg-zinc-950 border border-cyan-500/40 px-2.5 py-1.5 text-xs font-mono text-zinc-100 max-w-[300px]"
            >
              {runs.map(({ run, summary }) => (
                <option key={run.id} value={run.id}>
                  {run.name} ({summary.solvedCount}/{summary.totalChallenges}) · {run.id.slice(-8)}
                </option>
              ))}
            </select>
          </div>
        </div>

        <button
          type="button"
          disabled={!markdown}
          onClick={() => {
            navigator.clipboard?.writeText(markdown);
            setCopied(true);
            setTimeout(() => setCopied(false), 1600);
          }}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-zinc-700 bg-zinc-900 hover:bg-zinc-800 text-xs text-zinc-200 cursor-pointer disabled:opacity-40"
        >
          {copied ? <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
          {copied ? "Copied Markdown Diff" : "Copy Markdown Diff"}
        </button>
      </div>

      {error && (
        <div className="p-3 rounded-lg border border-rose-500/40 bg-rose-500/10 text-xs text-rose-300">
          {error}
        </div>
      )}

      {diff && (
        <>
          {/* Delta KPI Strip */}
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
            <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
              <div className="text-[11px] text-zinc-400">Pass@1 Delta</div>
              <div
                className={`text-xl font-bold font-mono mt-1 flex items-center gap-1 ${
                  diff.passRateDelta >= 0 ? "text-emerald-300" : "text-rose-300"
                }`}
              >
                {diff.passRateDelta >= 0 ? (
                  <TrendingUp className="w-4 h-4" />
                ) : (
                  <TrendingDown className="w-4 h-4" />
                )}
                {diff.passRateDelta >= 0 ? "+" : ""}
                {(diff.passRateDelta * 100).toFixed(1)}pp
              </div>
              <div className="text-[10px] font-mono text-zinc-500 mt-0.5">
                {(diff.runA.passRate * 100).toFixed(1)}% → {(diff.runB.passRate * 100).toFixed(1)}%
              </div>
            </div>

            <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
              <div className="text-[11px] text-zinc-400">Solved Count</div>
              <div className="text-xl font-bold font-mono text-zinc-100 mt-1">
                {diff.runA.solvedCount} → {diff.runB.solvedCount}
              </div>
              <div className="text-[10px] font-mono text-zinc-500 mt-0.5">
                +{diff.newlySolved.length} new / -{diff.regressed.length} regressed
              </div>
            </div>

            <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
              <div className="text-[11px] text-zinc-400">Avg Cost / Chall</div>
              <div className="text-xl font-bold font-mono text-zinc-100 mt-1">
                ${diff.runB.avgCostUsd.toFixed(4)}
              </div>
              <div className="text-[10px] font-mono text-zinc-500 mt-0.5">
                delta {diff.avgCostDeltaUsd >= 0 ? "+" : "-"}$
                {Math.abs(diff.avgCostDeltaUsd).toFixed(4)}
              </div>
            </div>

            <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
              <div className="text-[11px] text-zinc-400">Memory Cost Share</div>
              <div className="text-xl font-bold font-mono text-cyan-300 mt-1">
                {(diff.memoryCostShareB * 100).toFixed(1)}%
              </div>
              <div className="text-[10px] font-mono text-zinc-500 mt-0.5">
                Baseline: {(diff.memoryCostShareA * 100).toFixed(1)}%
              </div>
            </div>

            <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
              <div className="text-[11px] text-zinc-400">Median Duration</div>
              <div className="text-xl font-bold font-mono text-zinc-100 mt-1">
                {(diff.runB.medianDurationMs / 1000).toFixed(1)}s
              </div>
              <div className="text-[10px] font-mono text-zinc-500 mt-0.5">
                Baseline: {(diff.runA.medianDurationMs / 1000).toFixed(1)}s
              </div>
            </div>
          </div>

          {/* Heatmap + Scatter Plot */}
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
            {/* Category Pass@1 Heatmap */}
            <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4 space-y-3">
              <h3 className="text-sm font-semibold text-zinc-100">Category Pass@1 Heatmap</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead className="text-zinc-400 border-b border-zinc-800">
                    <tr>
                      <th className="text-left py-2 px-2 font-medium">Category</th>
                      <th className="text-center py-2 px-2 font-medium">Run A</th>
                      <th className="text-center py-2 px-2 font-medium">Run B</th>
                      <th className="text-right py-2 px-2 font-medium">Delta</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/60">
                    {Object.entries(diff.byCategory).map(([cat, c]) => (
                      <tr key={cat}>
                        <td className="py-2 px-2 font-mono uppercase text-zinc-200">{cat}</td>
                        <td className="py-1.5 px-2 text-center">
                          <span
                            className={`inline-block min-w-[84px] px-2 py-0.5 rounded border font-mono ${heatCellClass(
                              c.passRateA,
                            )}`}
                          >
                            {c.solvedA}/{c.totalA} ({(c.passRateA * 100).toFixed(0)}%)
                          </span>
                        </td>
                        <td className="py-1.5 px-2 text-center">
                          <span
                            className={`inline-block min-w-[84px] px-2 py-0.5 rounded border font-mono ${heatCellClass(
                              c.passRateB,
                            )}`}
                          >
                            {c.solvedB}/{c.totalB} ({(c.passRateB * 100).toFixed(0)}%)
                          </span>
                        </td>
                        <td
                          className={`py-2 px-2 text-right font-mono font-semibold ${
                            c.passRateDelta > 0
                              ? "text-emerald-300"
                              : c.passRateDelta < 0
                                ? "text-rose-300"
                                : "text-zinc-500"
                          }`}
                        >
                          {c.passRateDelta > 0 ? "+" : ""}
                          {(c.passRateDelta * 100).toFixed(1)}pp
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Cost vs Duration Scatter */}
            <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4 space-y-3">
              <h3 className="text-sm font-semibold text-zinc-100">
                Duration vs Cost Scatter (A → B)
              </h3>
              <CostDurationScatter challenges={diff.challenges} />
            </div>
          </div>

          {/* Challenge-by-Challenge Transition Table */}
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 overflow-hidden">
            <div className="px-4 py-3 border-b border-zinc-800 flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-zinc-100">
                Challenge Transitions ({filteredRows.length})
              </h3>
              <div className="flex items-center gap-1 flex-wrap">
                {(["all", "newly_solved", "regressed", "both_solved", "both_failed"] as const).map(
                  (f) => (
                    <button
                      key={f}
                      type="button"
                      onClick={() => setOutcomeFilter(f)}
                      className={`px-2 py-0.5 rounded text-[10px] font-mono border cursor-pointer ${
                        outcomeFilter === f
                          ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                          : "border-zinc-800 bg-zinc-950 text-zinc-400 hover:text-zinc-200"
                      }`}
                    >
                      {f}
                    </button>
                  ),
                )}
              </div>
            </div>

            <div className="overflow-x-auto max-h-96 overflow-y-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-zinc-950 text-zinc-400 sticky top-0 border-b border-zinc-800">
                  <tr>
                    <th className="px-3 py-2 font-medium">Challenge</th>
                    <th className="px-3 py-2 font-medium">Cat</th>
                    <th className="px-3 py-2 font-medium">Outcome</th>
                    <th className="px-3 py-2 font-medium">Run A</th>
                    <th className="px-3 py-2 font-medium">Run B</th>
                    <th className="px-3 py-2 font-medium text-right">Cost A → B</th>
                    <th className="px-3 py-2 font-medium text-right">Time A → B</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-800/70">
                  {filteredRows.map((r) => (
                    <tr key={r.challengeId} className="hover:bg-zinc-800/40">
                      <td className="px-3 py-2">
                        <div className="font-medium text-zinc-100">{r.name}</div>
                        <div className="font-mono text-[10px] text-zinc-500">{r.challengeId}</div>
                      </td>
                      <td className="px-3 py-2 font-mono uppercase text-zinc-300">{r.category}</td>
                      <td className="px-3 py-2">
                        <span
                          className={`px-1.5 py-0.5 rounded font-mono text-[10px] ${
                            r.outcome === "newly_solved"
                              ? "bg-emerald-500/20 text-emerald-300"
                              : r.outcome === "regressed"
                                ? "bg-rose-500/20 text-rose-300"
                                : r.outcome === "both_solved"
                                  ? "bg-sky-500/15 text-sky-300"
                                  : "bg-zinc-800 text-zinc-400"
                          }`}
                        >
                          {r.outcome}
                        </span>
                      </td>
                      <td className="px-3 py-2 font-mono text-zinc-300">{r.statusA ?? "-"}</td>
                      <td className="px-3 py-2 font-mono text-zinc-300">{r.statusB ?? "-"}</td>
                      <td className="px-3 py-2 font-mono text-right text-zinc-300">
                        {r.costA !== undefined ? `$${r.costA.toFixed(3)}` : "-"} →{" "}
                        {r.costB !== undefined ? `$${r.costB.toFixed(3)}` : "-"}
                      </td>
                      <td className="px-3 py-2 font-mono text-right text-zinc-300">
                        {r.durationMsA !== undefined ? `${(r.durationMsA / 1000).toFixed(0)}s` : "-"} →{" "}
                        {r.durationMsB !== undefined ? `${(r.durationMsB / 1000).toFixed(0)}s` : "-"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
