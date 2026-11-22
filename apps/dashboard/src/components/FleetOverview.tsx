import { useEffect, useState } from "react";
import {
  Activity,
  BarChart3,
  CheckCircle2,
  Clock,
  Cpu,
  DollarSign,
  ExternalLink,
  Flag,
  Loader2,
  Play,
  RefreshCw,
  Rocket,
  ShieldAlert,
  Square,
  XCircle,
} from "lucide-react";
import { api } from "../api.js";
import type {
  ChallengeCategory,
  ChallengeSource,
  ChallengeSpec,
  FleetApiResponse,
  JobStatus,
  SolveStrategyMode,
} from "../types.js";

interface FleetOverviewProps {
  fleet: FleetApiResponse | null;
  onRefresh: () => void;
  onOpenJob: (jobId: string) => void;
  onCompareRuns: (runA: string, runB?: string) => void;
}

const ALL_CATEGORIES: ChallengeCategory[] = [
  "web",
  "pwn",
  "rev",
  "crypto",
  "misc",
  "forensics",
];

export function statusPillClass(status: JobStatus): string {
  switch (status) {
    case "solved":
      return "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
    case "solving":
    case "recon":
    case "provisioning":
    case "verifying":
      return "border-cyan-500/40 bg-cyan-500/15 text-cyan-300";
    case "failed":
      return "border-rose-500/40 bg-rose-500/15 text-rose-300";
    case "cancelled":
      return "border-amber-500/40 bg-amber-500/15 text-amber-300";
    default:
      return "border-zinc-700 bg-zinc-800 text-zinc-300";
  }
}

export function FleetOverview({
  fleet,
  onRefresh,
  onOpenJob,
  onCompareRuns,
}: FleetOverviewProps) {
  const [source, setSource] = useState<ChallengeSource>("local");
  const [sourcePath, setSourcePath] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [apiToken, setApiToken] = useState("");
  const [sessionCookie, setSessionCookie] = useState("");
  const [gameId, setGameId] = useState("");
  const [selectedCategories, setSelectedCategories] = useState<ChallengeCategory[]>([]);
  const [strategyMode, setStrategyMode] = useState<SolveStrategyMode>("progressive");
  const [racingWorkers, setRacingWorkers] = useState(2);
  const [concurrency, setConcurrency] = useState(2);
  const [maxCostUsd, setMaxCostUsd] = useState(1.5);
  const [maxDurationSec, setMaxDurationSec] = useState(420);
  const [limit, setLimit] = useState(5);
  const [runName, setRunName] = useState("");
  const [dryRun, setDryRun] = useState(false);

  const [previewChallenges, setPreviewChallenges] = useState<ChallengeSpec[]>([]);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [loadingChallenges, setLoadingChallenges] = useState(false);
  const [launching, setLaunching] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const match = fleet?.sources.find((s) => s.source === source);
    if (match?.defaultPath && !sourcePath) {
      setSourcePath(match.defaultPath);
    }
  }, [fleet, source]);

  const handleSourceChange = (next: ChallengeSource) => {
    setSource(next);
    const match = fleet?.sources.find((s) => s.source === next);
    setSourcePath(match?.defaultPath ?? "");
    setPreviewChallenges([]);
    setSelectedIds(new Set());
  };

  const toggleCategory = (cat: ChallengeCategory) => {
    setSelectedCategories((prev) =>
      prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat],
    );
  };

  const isRemoteSource = source === "ctfd" || source === "gzctf";

  const handlePreviewChallenges = async () => {
    setLoadingChallenges(true);
    setError(null);
    try {
      const res = await api.listChallenges({
        source,
        path: isRemoteSource ? undefined : sourcePath || undefined,
        baseUrl: isRemoteSource ? baseUrl : undefined,
        apiToken: isRemoteSource ? apiToken || undefined : undefined,
        sessionCookie: isRemoteSource ? sessionCookie || undefined : undefined,
        gameId: source === "gzctf" ? gameId || undefined : undefined,
        category: selectedCategories.length > 0 ? selectedCategories.join(",") : undefined,
        limit: 50,
      });
      setPreviewChallenges(res.challenges);
      setSelectedIds(new Set());
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoadingChallenges(false);
    }
  };

  const handleLaunchBatch = async () => {
    setLaunching(true);
    setError(null);
    setFeedback(null);
    try {
      const res = await api.startEvalRun({
        source,
        path: isRemoteSource ? undefined : sourcePath || undefined,
        baseUrl: isRemoteSource ? baseUrl : undefined,
        apiToken: isRemoteSource ? apiToken || undefined : undefined,
        sessionCookie: isRemoteSource ? sessionCookie || undefined : undefined,
        gameId: source === "gzctf" ? gameId || undefined : undefined,
        dryRun: isRemoteSource ? dryRun : undefined,
        name: runName.trim() || undefined,
        strategyMode,
        racingWorkers: strategyMode === "racing" ? racingWorkers : undefined,
        concurrency,
        categories: selectedCategories.length > 0 ? selectedCategories : undefined,
        ids: selectedIds.size > 0 ? [...selectedIds] : undefined,
        limit: selectedIds.size > 0 ? undefined : limit,
        budget: { maxCostUsd, maxDurationSec },
        watchByCommander: true,
      });
      setFeedback(`Launched Eval Run ${res.evalRunId} (${res.totalChallenges} challenge(s)).`);
      onRefresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLaunching(false);
    }
  };

  const handleSolveSingle = async (challengeId: string) => {
    setError(null);
    try {
      const res = await api.startSingleJob({
        source,
        challengeId,
        path: isRemoteSource ? undefined : sourcePath || undefined,
        baseUrl: isRemoteSource ? baseUrl : undefined,
        apiToken: isRemoteSource ? apiToken || undefined : undefined,
        sessionCookie: isRemoteSource ? sessionCookie || undefined : undefined,
        gameId: source === "gzctf" ? gameId || undefined : undefined,
        dryRun: isRemoteSource ? dryRun : undefined,
        strategyMode,
        racingWorkers: strategyMode === "racing" ? racingWorkers : undefined,
        budget: { maxCostUsd, maxDurationSec },
        watchByCommander: true,
      });
      setFeedback(`Started single job ${res.jobId} for ${challengeId}.`);
      onRefresh();
      onOpenJob(res.jobId);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const overallPassRate =
    fleet && fleet.recentJobsCount > 0 ? (fleet.solvedJobsCount / fleet.recentJobsCount) * 100 : 0;
  const fusePct =
    fleet && fleet.globalMaxCostUsd > 0
      ? Math.min(100, (fleet.sessionSpentUsd / fleet.globalMaxCostUsd) * 100)
      : 0;

  return (
    <div className="h-full overflow-y-auto p-5 space-y-5">
      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3.5">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4 space-y-2">
          <div className="flex items-center justify-between text-xs text-zinc-400">
            <span>Sandbox Concurrency</span>
            <Cpu className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-zinc-100">
            {fleet?.activeSandboxes ?? 0}{" "}
            <span className="text-sm font-normal text-zinc-500">
              / {fleet?.maxConcurrentSandboxes ?? 4} slots
            </span>
          </div>
          <div className="text-[11px] text-zinc-500">
            {fleet?.activeJobs.length ?? 0} active job(s) · {fleet?.activeEvalRunIds.length ?? 0} active eval(s)
          </div>
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4 space-y-2">
          <div className="flex items-center justify-between text-xs text-zinc-400">
            <span>Recent Solve Rate</span>
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-emerald-300">
            {overallPassRate.toFixed(1)}%
          </div>
          <div className="text-[11px] text-zinc-500">
            {fleet?.solvedJobsCount ?? 0} solved / {fleet?.recentJobsCount ?? 0} recent jobs
          </div>
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4 space-y-2">
          <div className="flex items-center justify-between text-xs text-zinc-400">
            <span>Global Cost Fuse</span>
            <DollarSign className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-zinc-100">
            ${(fleet?.sessionSpentUsd ?? 0).toFixed(3)}{" "}
            <span className="text-sm font-normal text-zinc-500">
              / ${(fleet?.globalMaxCostUsd ?? 25).toFixed(2)}
            </span>
          </div>
          <div className="h-1.5 w-full rounded-full bg-zinc-800 overflow-hidden">
            <div
              className={`h-full transition-all ${
                fusePct > 85 ? "bg-rose-500" : fusePct > 65 ? "bg-amber-400" : "bg-emerald-400"
              }`}
              style={{ width: `${Math.max(2, fusePct)}%` }}
            />
          </div>
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4 space-y-2">
          <div className="flex items-center justify-between text-xs text-zinc-400">
            <span>Guardrails &amp; Anti-Hallucination</span>
            <ShieldAlert className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-zinc-100">
            {fleet?.totalGuardrails ?? 0}{" "}
            <span className="text-sm font-normal text-rose-300">
              / {fleet?.totalContested ?? 0} contested
            </span>
          </div>
          <div className="text-[11px] text-zinc-500">
            Interceptions &amp; Memory Agent hallucination corrections
          </div>
        </div>
      </div>

      {/* Category Breakdown + Eval Launch Console */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        {/* Launch Panel (2 cols) */}
        <div className="xl:col-span-2 rounded-xl border border-zinc-800 bg-zinc-900/50 p-4 space-y-3.5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Rocket className="w-4 h-4 text-emerald-400" />
              <h2 className="text-sm font-semibold text-zinc-100">Launch Eval Batch / Single Solve</h2>
            </div>
            <button
              type="button"
              onClick={onRefresh}
              className="inline-flex items-center gap-1 text-xs text-zinc-400 hover:text-zinc-200 cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Refresh
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
            <div>
              <label className="block text-[11px] text-zinc-400 mb-1">Source Platform</label>
              <select
                value={source}
                onChange={(e) => handleSourceChange(e.target.value as ChallengeSource)}
                className="w-full rounded-lg bg-zinc-950 border border-zinc-700 px-2.5 py-1.5 text-xs text-zinc-100 focus:outline-none focus:border-emerald-500"
              >
                <option value="local">local — Local Fixtures</option>
                <option value="cybench">cybench — Cybench Benchmark</option>
                <option value="nyuctf">nyuctf — NYU CTF Bench</option>
                <option value="ctfd">ctfd — CTFd Online CTF</option>
                <option value="gzctf">gzctf — GZ::CTF Online CTF</option>
              </select>
            </div>

            {isRemoteSource ? (
              <div className="md:col-span-2">
                <label className="block text-[11px] text-zinc-400 mb-1">Platform Base URL</label>
                <input
                  type="text"
                  value={baseUrl}
                  onChange={(e) => setBaseUrl(e.target.value)}
                  placeholder="https://ctf.example.com"
                  className="w-full rounded-lg bg-zinc-950 border border-zinc-700 px-2.5 py-1.5 text-xs text-zinc-100 font-mono focus:outline-none focus:border-emerald-500"
                />
              </div>
            ) : (
              <div className="md:col-span-2">
                <label className="block text-[11px] text-zinc-400 mb-1">Benchmark / Manifest Path</label>
                <input
                  type="text"
                  value={sourcePath}
                  onChange={(e) => setSourcePath(e.target.value)}
                  placeholder="Auto-detected repository path..."
                  className="w-full rounded-lg bg-zinc-950 border border-zinc-700 px-2.5 py-1.5 text-xs text-zinc-100 font-mono focus:outline-none focus:border-emerald-500"
                />
              </div>
            )}
          </div>

          {isRemoteSource && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
              <div>
                <label className="block text-[11px] text-zinc-400 mb-1">API Token</label>
                <input
                  type="password"
                  value={apiToken}
                  onChange={(e) => setApiToken(e.target.value)}
                  placeholder="CTFd Token / Bearer"
                  className="w-full rounded-lg bg-zinc-950 border border-zinc-700 px-2.5 py-1.5 text-xs text-zinc-100 font-mono"
                />
              </div>
              <div>
                <label className="block text-[11px] text-zinc-400 mb-1">Session Cookie</label>
                <input
                  type="password"
                  value={sessionCookie}
                  onChange={(e) => setSessionCookie(e.target.value)}
                  placeholder="session=... / GZCTF_Token=..."
                  className="w-full rounded-lg bg-zinc-950 border border-zinc-700 px-2.5 py-1.5 text-xs text-zinc-100 font-mono"
                />
              </div>
              {source === "gzctf" ? (
                <div>
                  <label className="block text-[11px] text-zinc-400 mb-1">Game ID</label>
                  <input
                    type="text"
                    value={gameId}
                    onChange={(e) => setGameId(e.target.value)}
                    placeholder="e.g. 1"
                    className="w-full rounded-lg bg-zinc-950 border border-zinc-700 px-2.5 py-1.5 text-xs text-zinc-100 font-mono"
                  />
                </div>
              ) : (
                <div className="flex items-end pb-1.5">
                  <label className="inline-flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={dryRun}
                      onChange={(e) => setDryRun(e.target.checked)}
                    />
                    Dry-run (skip remote submit)
                  </label>
                </div>
              )}
            </div>
          )}

          {/* Category Filter Chips & Strategy Row */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 flex-wrap">
              <span className="text-[11px] text-zinc-400 mr-1">Categories:</span>
              {ALL_CATEGORIES.map((cat) => {
                const active = selectedCategories.includes(cat);
                return (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => toggleCategory(cat)}
                    className={`px-2 py-0.5 rounded-md border text-[11px] font-mono uppercase cursor-pointer ${
                      active
                        ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-200"
                        : "border-zinc-800 bg-zinc-950 text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    {cat}
                  </button>
                );
              })}
            </div>

            <div className="flex items-center gap-2">
              <select
                value={strategyMode}
                onChange={(e) => setStrategyMode(e.target.value as SolveStrategyMode)}
                className="rounded-md bg-zinc-950 border border-zinc-700 px-2 py-1 text-xs text-zinc-200 font-mono"
              >
                <option value="progressive">progressive</option>
                <option value="racing">racing</option>
              </select>
              {strategyMode === "racing" && (
                <input
                  type="number"
                  min={2}
                  max={4}
                  value={racingWorkers}
                  onChange={(e) => setRacingWorkers(Number(e.target.value))}
                  className="w-16 rounded-md bg-zinc-950 border border-zinc-700 px-2 py-1 text-xs font-mono text-zinc-200"
                  title="Racing K workers"
                />
              )}
            </div>
          </div>

          {/* Numeric Budget Controls */}
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
            <div>
              <label className="block text-[10px] text-zinc-500 mb-0.5">Run Name</label>
              <input
                type="text"
                value={runName}
                onChange={(e) => setRunName(e.target.value)}
                placeholder="auto"
                className="w-full rounded bg-zinc-950 border border-zinc-800 px-2 py-1 text-xs text-zinc-200"
              />
            </div>
            <div>
              <label className="block text-[10px] text-zinc-500 mb-0.5">Limit</label>
              <input
                type="number"
                min={1}
                max={100}
                value={limit}
                onChange={(e) => setLimit(Number(e.target.value))}
                className="w-full rounded bg-zinc-950 border border-zinc-800 px-2 py-1 text-xs font-mono text-zinc-200"
              />
            </div>
            <div>
              <label className="block text-[10px] text-zinc-500 mb-0.5">Concurrency</label>
              <input
                type="number"
                min={1}
                max={fleet?.maxConcurrentSandboxes ?? 8}
                value={concurrency}
                onChange={(e) => setConcurrency(Number(e.target.value))}
                className="w-full rounded bg-zinc-950 border border-zinc-800 px-2 py-1 text-xs font-mono text-zinc-200"
              />
            </div>
            <div>
              <label className="block text-[10px] text-zinc-500 mb-0.5">Max $/Chall</label>
              <input
                type="number"
                step={0.25}
                min={0.1}
                value={maxCostUsd}
                onChange={(e) => setMaxCostUsd(Number(e.target.value))}
                className="w-full rounded bg-zinc-950 border border-zinc-800 px-2 py-1 text-xs font-mono text-zinc-200"
              />
            </div>
            <div>
              <label className="block text-[10px] text-zinc-500 mb-0.5">Timeout (s)</label>
              <input
                type="number"
                min={30}
                step={30}
                value={maxDurationSec}
                onChange={(e) => setMaxDurationSec(Number(e.target.value))}
                className="w-full rounded bg-zinc-950 border border-zinc-800 px-2 py-1 text-xs font-mono text-zinc-200"
              />
            </div>
          </div>

          <div className="flex items-center justify-between gap-2 flex-wrap pt-1">
            <button
              type="button"
              disabled={loadingChallenges}
              onClick={handlePreviewChallenges}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-zinc-700 bg-zinc-900 hover:bg-zinc-800 text-xs text-zinc-200 cursor-pointer disabled:opacity-50"
            >
              {loadingChallenges ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Activity className="w-3.5 h-3.5" />}
              Preview Challenges
            </button>

            <button
              type="button"
              disabled={launching}
              onClick={handleLaunchBatch}
              className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-zinc-950 font-semibold text-xs cursor-pointer disabled:opacity-50"
            >
              {launching ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
              {selectedIds.size > 0
                ? `Start Eval (${selectedIds.size} selected)`
                : `Start Eval Batch`}
            </button>
          </div>

          {feedback && (
            <div className="px-3 py-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-xs text-emerald-300">
              {feedback}
            </div>
          )}
          {error && (
            <div className="px-3 py-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 text-xs text-rose-300">
              {error}
            </div>
          )}

          {/* Challenge Preview Picker */}
          {previewChallenges.length > 0 && (
            <div className="rounded-lg border border-zinc-800 bg-zinc-950/70 max-h-48 overflow-y-auto divide-y divide-zinc-800/70">
              {previewChallenges.map((c) => {
                const checked = selectedIds.has(c.id);
                return (
                  <div
                    key={c.id}
                    className="px-3 py-1.5 flex items-center justify-between gap-2 hover:bg-zinc-900/60 text-xs"
                  >
                    <label className="flex items-center gap-2 min-w-0 cursor-pointer flex-1">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => {
                          setSelectedIds((prev) => {
                            const next = new Set(prev);
                            if (next.has(c.id)) next.delete(c.id);
                            else next.add(c.id);
                            return next;
                          });
                        }}
                      />
                      <span className="px-1.5 py-0.5 rounded bg-zinc-800 text-zinc-300 font-mono text-[10px] uppercase shrink-0">
                        {c.category}
                      </span>
                      <span className="font-medium text-zinc-200 truncate">{c.name}</span>
                      <span className="font-mono text-[10px] text-zinc-500 truncate">{c.id}</span>
                    </label>
                    <button
                      type="button"
                      onClick={() => handleSolveSingle(c.id)}
                      className="px-2 py-0.5 rounded bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-200 text-[11px] font-mono shrink-0 cursor-pointer"
                    >
                      Solve
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Category Breakdown (1 col) */}
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-zinc-100">Solve Rate by Category</h2>
            <span className="text-[11px] font-mono text-zinc-500">recent 50</span>
          </div>
          <div className="space-y-2.5">
            {fleet && Object.keys(fleet.byCategory).length > 0 ? (
              Object.entries(fleet.byCategory)
                .sort((a, b) => b[1].total - a[1].total)
                .map(([cat, st]) => {
                  const pct = st.passRate * 100;
                  return (
                    <div key={cat} className="space-y-1">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-mono uppercase text-zinc-300">{cat}</span>
                        <span className="font-mono text-zinc-400">
                          {st.solved}/{st.total}{" "}
                          <span className="text-emerald-300 font-semibold">({pct.toFixed(0)}%)</span>
                        </span>
                      </div>
                      <div className="h-2 rounded-full bg-zinc-800 overflow-hidden">
                        <div
                          className="h-full rounded-full bg-gradient-to-r from-emerald-500 to-cyan-400 transition-all"
                          style={{ width: `${Math.max(pct > 0 ? 4 : 0, pct)}%` }}
                        />
                      </div>
                    </div>
                  );
                })
            ) : (
              <div className="text-xs text-zinc-500 py-8 text-center">No completed jobs yet.</div>
            )}
          </div>
        </div>
      </div>

      {/* Active Jobs Live Banner */}
      {fleet && fleet.activeJobs.length > 0 && (
        <div className="rounded-xl border border-cyan-500/40 bg-cyan-950/15 p-4 space-y-2.5">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-cyan-300">
            <Loader2 className="w-3.5 h-3.5 animate-spin" />
            Active Solving Jobs ({fleet.activeJobs.length})
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            {fleet.activeJobs.map((aj) => (
              <div
                key={aj.jobId}
                className="rounded-lg border border-cyan-500/30 bg-zinc-950/80 p-3 flex items-center justify-between gap-3"
              >
                <button
                  type="button"
                  onClick={() => onOpenJob(aj.jobId)}
                  className="text-left min-w-0 flex-1 cursor-pointer group"
                >
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-xs text-zinc-100 group-hover:text-cyan-300 truncate">
                      {aj.name}
                    </span>
                    <span className="px-1.5 py-0.5 rounded bg-zinc-800 font-mono text-[10px] uppercase text-zinc-300">
                      {aj.category}
                    </span>
                    <span className="px-1.5 py-0.5 rounded bg-cyan-500/15 font-mono text-[10px] text-cyan-300">
                      {aj.paused ? "PAUSED" : aj.status}
                    </span>
                  </div>
                  <div className="text-[11px] font-mono text-zinc-400 mt-1">
                    {aj.jobId} · {aj.strategyMode} · ${aj.costUsd.toFixed(4)} / $
                    {aj.budget.maxCostUsd.toFixed(2)}
                  </div>
                </button>
                <button
                  type="button"
                  onClick={() => api.cancelJob(aj.jobId).then(onRefresh)}
                  className="p-1.5 rounded bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/40 text-rose-300 cursor-pointer"
                  title="Stop-loss cancel job"
                >
                  <Square className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Recent Eval Runs + Recent Jobs */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        {/* Recent Jobs Table (2 cols) */}
        <div className="xl:col-span-2 rounded-xl border border-zinc-800 bg-zinc-900/50 overflow-hidden">
          <div className="px-4 py-3 border-b border-zinc-800 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-zinc-100">Challenge Jobs</h2>
            <span className="text-[11px] font-mono text-zinc-500">
              Click any row to open Challenge Inspector
            </span>
          </div>
          <div className="overflow-x-auto max-h-[420px] overflow-y-auto">
            <table className="w-full text-left text-xs table-fixed">
              <thead className="bg-zinc-950/90 text-zinc-400 sticky top-0 border-b border-zinc-800">
                <tr>
                  <th className="px-2.5 py-2 font-medium w-[40%]">Challenge</th>
                  <th className="px-2 py-2 font-medium w-[12%]">Cat</th>
                  <th className="px-2 py-2 font-medium w-[18%]">Status</th>
                  <th className="px-2 py-2 font-medium text-right w-[17%]">Cost</th>
                  <th className="px-2.5 py-2 font-medium text-right w-[13%]">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {(fleet?.recentJobs ?? []).map((j) => (
                  <tr
                    key={j.id}
                    onClick={() => onOpenJob(j.id)}
                    className="hover:bg-zinc-800/50 cursor-pointer transition-colors"
                  >
                    <td className="px-2.5 py-2 overflow-hidden">
                      <div className="font-medium text-zinc-100 truncate">
                        {j.challenge.name}
                      </div>
                      <div className="font-mono text-[10px] text-zinc-500 flex items-center gap-1.5 truncate">
                        <span className="shrink-0">{j.imageProfile ?? "ctf-base"}</span>
                        <span>·</span>
                        {j.acceptedFlag ? (
                          <span className="inline-flex items-center gap-0.5 text-emerald-400 truncate">
                            <Flag className="w-2.5 h-2.5 shrink-0" />
                            <span className="truncate">{j.acceptedFlag}</span>
                          </span>
                        ) : j.failureReason ? (
                          <span className="text-rose-400/80 truncate">{j.failureReason}</span>
                        ) : (
                          <span className="truncate">{j.id}</span>
                        )}
                      </div>
                    </td>
                    <td className="px-2 py-2 font-mono text-[10px] uppercase text-zinc-300 truncate">
                      {j.challenge.category}
                    </td>
                    <td className="px-2 py-2">
                      <span
                        className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded border font-mono text-[10px] uppercase ${statusPillClass(
                          j.status,
                        )}`}
                      >
                        {j.status === "solved" ? (
                          <CheckCircle2 className="w-3 h-3 shrink-0" />
                        ) : j.status === "failed" ? (
                          <XCircle className="w-3 h-3 shrink-0" />
                        ) : (
                          <Clock className="w-3 h-3 shrink-0" />
                        )}
                        <span className="truncate">{j.status}</span>
                      </span>
                    </td>
                    <td className="px-2 py-2 font-mono text-right text-zinc-200 whitespace-nowrap">
                      <div>${j.totalCostUsd.toFixed(4)}</div>
                      <div className="text-[10px] text-zinc-500">
                        m:${j.memoryCostUsd.toFixed(3)}
                      </div>
                    </td>
                    <td className="px-2.5 py-2 font-mono text-right text-zinc-300 whitespace-nowrap">
                      {(j.durationMs / 1000).toFixed(1)}s
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Recent Eval Runs (1 col) */}
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 overflow-hidden flex flex-col">
          <div className="px-4 py-3 border-b border-zinc-800 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-zinc-100">Eval Runs</h2>
            <BarChart3 className="w-4 h-4 text-zinc-500" />
          </div>
          <div className="divide-y divide-zinc-800/70 max-h-[420px] overflow-y-auto">
            {(fleet?.recentRuns ?? []).map(({ run, summary }, idx, arr) => (
              <div key={run.id} className="p-3 hover:bg-zinc-800/35 space-y-1.5">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-zinc-100 truncate">{run.name}</div>
                    <div className="text-[10px] font-mono text-zinc-500 truncate">
                      {run.id} · {run.source} · {run.strategyMode}
                    </div>
                  </div>
                  <span
                    className={`px-1.5 py-0.5 rounded font-mono text-[10px] ${
                      run.status === "running"
                        ? "bg-cyan-500/20 text-cyan-300"
                        : "bg-emerald-500/15 text-emerald-300"
                    }`}
                  >
                    {summary.solvedCount}/{summary.totalChallenges} ({(summary.passRate * 100).toFixed(0)}%)
                  </span>
                </div>
                <div className="flex items-center justify-between text-[11px] font-mono text-zinc-400">
                  <span>
                    ${summary.totalCostUsd.toFixed(3)} · med {(summary.medianDurationMs / 1000).toFixed(0)}s
                  </span>
                  <div className="flex items-center gap-2">
                    {run.status === "running" && (
                      <button
                        type="button"
                        onClick={() => api.cancelEvalRun(run.id).then(onRefresh)}
                        className="text-rose-400 hover:underline cursor-pointer"
                      >
                        Cancel
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => {
                        const prev = arr[idx + 1]?.run.id;
                        onCompareRuns(prev ?? run.id, run.id);
                      }}
                      className="inline-flex items-center gap-1 text-cyan-300 hover:underline cursor-pointer"
                    >
                      Compare <ExternalLink className="w-3 h-3" />
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
