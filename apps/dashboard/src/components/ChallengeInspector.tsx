import { useEffect, useMemo, useState } from "react";
import {
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Cpu,
  FileCode2,
  FileSearch,
  Flag,
  FolderOpen,
  GitBranch,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Square,
  Terminal,
  Zap,
} from "lucide-react";
import { api } from "../api.js";
import type {
  AvailableModelOption,
  ChallengeJobRecord,
  JobDetailResponse,
  LiveStreamItem,
  SessionTreeGraph,
} from "../types.js";
import { statusPillClass } from "./FleetOverview.js";
import { LivingMemoryPanel } from "./LivingMemoryPanel.js";
import { SessionTreePanel } from "./SessionTreePanel.js";

interface ChallengeInspectorProps {
  jobId: string | null;
  recentJobs: ChallengeJobRecord[];
  models: AvailableModelOption[];
  detail: JobDetailResponse | null;
  trees: SessionTreeGraph[];
  liveDeltasByWorker: Record<string, string>;
  onSelectJob: (jobId: string) => void;
  onRefresh: () => void;
  onOpenTrace: (traceId: string, highlightQuote?: string) => void;
}

type LeftTab = "stream" | "tree" | "artifacts";

function SubagentCollapsibleCard({
  worker,
  items,
  onOpenTrace,
}: {
  worker: JobDetailResponse["workers"][number];
  items: LiveStreamItem[];
  onOpenTrace: (traceId: string) => void;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className="rounded-lg border border-indigo-500/35 bg-indigo-950/20 overflow-hidden">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="w-full px-3 py-2 flex items-center justify-between gap-2 text-left hover:bg-indigo-950/35 cursor-pointer"
      >
        <div className="flex items-center gap-2 min-w-0">
          {open ? (
            <ChevronDown className="w-3.5 h-3.5 text-indigo-300 shrink-0" />
          ) : (
            <ChevronRight className="w-3.5 h-3.5 text-indigo-300 shrink-0" />
          )}
          <Bot className="w-3.5 h-3.5 text-indigo-400 shrink-0" />
          <span className="font-mono text-xs font-semibold text-indigo-200 truncate">
            Sub-Agent {worker.id}
          </span>
          <span className="px-1.5 py-0.5 rounded bg-indigo-500/20 text-indigo-300 font-mono text-[10px]">
            {worker.modelId}
          </span>
        </div>
        <span className="font-mono text-[10px] text-indigo-300 shrink-0">
          {worker.status} · {worker.turns} turns · ${worker.costUsd.toFixed(4)}
        </span>
      </button>
      {open && (
        <div className="px-3 pb-2.5 pt-1 border-t border-indigo-500/20 space-y-1.5 max-h-60 overflow-y-auto">
          {items.length === 0 ? (
            <div className="text-[11px] text-zinc-500">No recorded traces for this sub-agent.</div>
          ) : (
            items.map((it) => (
              <div key={it.id} className="text-[11px] font-mono text-zinc-300 flex items-start gap-2">
                <span className="text-indigo-400 shrink-0">{it.title}</span>
                {it.traceId && (
                  <button
                    type="button"
                    onClick={() => onOpenTrace(it.traceId!)}
                    className="text-sky-300 hover:underline shrink-0 cursor-pointer"
                  >
                    #{it.traceId.slice(0, 12)}
                  </button>
                )}
                <span className="text-zinc-400 truncate flex-1">{it.body.slice(0, 180)}</span>
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
}

export function ChallengeInspector({
  jobId,
  recentJobs,
  models,
  detail,
  trees,
  liveDeltasByWorker,
  onSelectJob,
  onRefresh,
  onOpenTrace,
}: ChallengeInspectorProps) {
  const [leftTab, setLeftTab] = useState<LeftTab>("stream");
  const [workerFilter, setWorkerFilter] = useState<string>("all");
  const [targetModel, setTargetModel] = useState<string>("frontier");
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [copiedFlag, setCopiedFlag] = useState(false);

  // Artifacts state
  const [artifacts, setArtifacts] = useState<{
    live: boolean;
    workerId?: string;
    files: Array<{ path: string; sizeBytes?: number; source: "sandbox" | "ledger" }>;
  } | null>(null);
  const [selectedArtifact, setSelectedArtifact] = useState<{
    path: string;
    content: string;
    truncated: boolean;
  } | null>(null);

  useEffect(() => {
    setWorkerFilter("all");
    setActionMsg(null);
    setArtifacts(null);
    setSelectedArtifact(null);
  }, [jobId]);

  useEffect(() => {
    if (leftTab === "artifacts" && jobId) {
      api
        .listArtifacts(jobId)
        .then(setArtifacts)
        .catch(() => setArtifacts({ live: false, files: [] }));
    }
  }, [leftTab, jobId]);

  const primaryWorkers = useMemo(
    () => (detail?.workers ?? []).filter((w) => w.role !== "subagent"),
    [detail?.workers],
  );
  const subagentWorkers = useMemo(
    () => (detail?.workers ?? []).filter((w) => w.role === "subagent"),
    [detail?.workers],
  );

  const filteredStream = useMemo(() => {
    const items = detail?.stream ?? [];
    if (workerFilter === "all") return items;
    if (workerFilter === "memory") return items.filter((i) => i.kind === "memory");
    if (workerFilter === "guardrails") return items.filter((i) => i.kind === "guardrail" || i.injectionRisk && i.injectionRisk !== "none");
    return items.filter((i) => i.workerId === workerFilter);
  }, [detail?.stream, workerFilter]);

  const runQuickAction = async (label: string, fn: () => Promise<unknown>) => {
    setActionMsg(null);
    try {
      await fn();
      setActionMsg(`${label} succeeded.`);
      onRefresh();
    } catch (e) {
      setActionMsg(`${label} failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  if (!jobId || !detail) {
    return (
      <div className="h-full flex flex-col items-center justify-center p-8 text-center space-y-3">
        <Terminal className="w-8 h-8 text-zinc-600" />
        <div className="text-sm font-medium text-zinc-300">Select a Challenge Job to Inspect</div>
        {recentJobs.length > 0 && (
          <div className="flex flex-wrap justify-center gap-2 max-w-2xl">
            {recentJobs.slice(0, 8).map((j) => (
              <button
                key={j.id}
                type="button"
                onClick={() => onSelectJob(j.id)}
                className="px-3 py-1.5 rounded-lg border border-zinc-800 bg-zinc-900 hover:border-cyan-500/40 text-xs text-zinc-200 cursor-pointer"
              >
                {j.challenge.name}{" "}
                <span className="font-mono text-[10px] text-zinc-500">({j.status})</span>
              </button>
            ))}
          </div>
        )}
      </div>
    );
  }

  const { job, isActive, isPaused } = detail;

  return (
    <div className="h-full flex flex-col min-h-0">
      {/* Top Challenge Header + Quick Action Bar */}
      <div className="px-4 py-2.5 border-b border-zinc-800 bg-zinc-900/50 space-y-2 shrink-0">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <select
              value={job.id}
              onChange={(e) => onSelectJob(e.target.value)}
              className="rounded-md bg-zinc-950 border border-zinc-700 px-2 py-1 text-xs font-medium text-zinc-100 max-w-[260px]"
            >
              {recentJobs.map((rj) => (
                <option key={rj.id} value={rj.id}>
                  {rj.challenge.name} [{rj.status}] ({rj.id.slice(-8)})
                </option>
              ))}
              {!recentJobs.some((rj) => rj.id === job.id) && (
                <option value={job.id}>{job.challenge.name} ({job.id})</option>
              )}
            </select>

            <span className="px-2 py-0.5 rounded bg-zinc-800 font-mono text-[10px] uppercase text-zinc-300">
              {job.challenge.category}
            </span>
            <span
              className={`px-2 py-0.5 rounded border font-mono text-[10px] uppercase ${statusPillClass(
                job.status,
              )}`}
            >
              {isPaused ? "PAUSED" : job.status}
            </span>
            <span className="hidden md:inline font-mono text-[11px] text-zinc-400">
              {job.strategyMode} · {job.imageProfile ?? "ctf-base"}
            </span>
          </div>

          <div className="flex items-center gap-3 font-mono text-xs">
            {job.acceptedFlag && (
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard?.writeText(job.acceptedFlag!);
                  setCopiedFlag(true);
                  setTimeout(() => setCopiedFlag(false), 1500);
                }}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-emerald-500/40 bg-emerald-500/15 text-emerald-200 hover:bg-emerald-500/25 cursor-pointer"
                title="Copy accepted flag"
              >
                <Flag className="w-3 h-3 text-emerald-400" />
                <span className="max-w-[200px] truncate">{job.acceptedFlag}</span>
                {copiedFlag ? <CheckCircle2 className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
              </button>
            )}
            <span className="text-zinc-300">
              ${job.totalCostUsd.toFixed(4)}{" "}
              <span className="text-zinc-500">(mem ${job.memoryCostUsd.toFixed(4)})</span>
            </span>
            <span className="text-zinc-400">{(job.durationMs / 1000).toFixed(1)}s</span>
          </div>
        </div>

        {/* Quick Action Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 flex-wrap">
            {isActive ? (
              <>
                {isPaused ? (
                  <button
                    type="button"
                    onClick={() => runQuickAction("Resume", () => api.resumeJob(job.id))}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/40 text-emerald-200 text-[11px] font-medium cursor-pointer"
                  >
                    <Play className="w-3 h-3" /> Resume
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => runQuickAction("Pause", () => api.pauseJob(job.id))}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-200 text-[11px] font-medium cursor-pointer"
                  >
                    <Pause className="w-3 h-3" /> Pause
                  </button>
                )}

                <div className="inline-flex items-center rounded border border-zinc-700 bg-zinc-950 overflow-hidden">
                  <select
                    value={targetModel}
                    onChange={(e) => setTargetModel(e.target.value)}
                    className="bg-transparent px-2 py-1 text-[11px] font-mono text-zinc-200 focus:outline-none"
                  >
                    <option value="standard">standard</option>
                    <option value="frontier">frontier</option>
                    {models.map((m) => (
                      <option key={`${m.tier}:${m.id}`} value={m.id}>
                        {m.tier}: {m.id}
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    onClick={() =>
                      runQuickAction(`Switch Model -> ${targetModel}`, () =>
                        api.switchModel(job.id, targetModel),
                      )
                    }
                    className="px-2 py-1 bg-zinc-800 hover:bg-zinc-700 text-[11px] text-cyan-300 border-l border-zinc-700 cursor-pointer"
                  >
                    Switch
                  </button>
                </div>

                {job.strategyMode === "progressive" && (
                  <button
                    type="button"
                    onClick={() =>
                      runQuickAction("Escalate to Racing", () => api.escalateRacing(job.id, 2))
                    }
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-violet-500/20 hover:bg-violet-500/30 border border-violet-500/40 text-violet-200 text-[11px] font-medium cursor-pointer"
                  >
                    <Zap className="w-3 h-3" /> Escalate Racing
                  </button>
                )}

                <button
                  type="button"
                  onClick={() => runQuickAction("Cancel", () => api.cancelJob(job.id))}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/40 text-rose-200 text-[11px] font-medium cursor-pointer"
                >
                  <Square className="w-3 h-3" /> Cancel
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={async () => {
                  try {
                    const res = await api.restartJob(job.id);
                    onRefresh();
                    onSelectJob(res.jobId);
                  } catch (e) {
                    setActionMsg(`Restart failed: ${e instanceof Error ? e.message : String(e)}`);
                  }
                }}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-200 text-[11px] font-medium cursor-pointer"
              >
                <RotateCcw className="w-3 h-3" /> Re-run Challenge
              </button>
            )}

            <button
              type="button"
              onClick={onRefresh}
              className="p-1 rounded hover:bg-zinc-800 text-zinc-400 hover:text-zinc-200 cursor-pointer"
              title="Refresh Job Inspector"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>

          {/* Left Pane View Tabs */}
          <div className="flex items-center gap-1 bg-zinc-950 p-0.5 rounded-lg border border-zinc-800">
            {(
              [
                { id: "stream", label: "Live Stream", icon: Terminal },
                { id: "tree", label: "Session Tree", icon: GitBranch },
                { id: "artifacts", label: "Artifacts", icon: FolderOpen },
              ] as const
            ).map((t) => {
              const Icon = t.icon;
              return (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setLeftTab(t.id)}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11px] font-medium cursor-pointer ${
                    leftTab === t.id
                      ? "bg-zinc-800 text-zinc-100"
                      : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  <Icon className="w-3 h-3" />
                  {t.label}
                </button>
              );
            })}
          </div>
        </div>

        {actionMsg && (
          <div className="text-[11px] font-mono text-cyan-300">{actionMsg}</div>
        )}
      </div>

      {/* Main Split Workspace: Left (Stream / Tree / Artifacts) + Right (Living Memory & Ledger) */}
      <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-zinc-800">
        {/* Left 7 Cols */}
        <div className="lg:col-span-7 flex flex-col min-h-0">
          {leftTab === "stream" && (
            <>
              {/* Worker & Filter Bar */}
              <div className="px-3 py-2 border-b border-zinc-800 bg-zinc-900/30 flex items-center gap-1.5 flex-wrap">
                <button
                  type="button"
                  onClick={() => setWorkerFilter("all")}
                  className={`px-2 py-0.5 rounded text-[11px] font-mono border cursor-pointer ${
                    workerFilter === "all"
                      ? "border-zinc-500 bg-zinc-800 text-zinc-100"
                      : "border-zinc-800 text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  All ({detail.stream.length})
                </button>
                {primaryWorkers.map((w) => (
                  <button
                    key={w.id}
                    type="button"
                    onClick={() => setWorkerFilter(w.id)}
                    className={`px-2 py-0.5 rounded text-[11px] font-mono border cursor-pointer ${
                      workerFilter === w.id
                        ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                        : "border-zinc-800 text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    {w.role}:{w.modelId.split("/").pop()} ({w.turns}t)
                  </button>
                ))}
                <button
                  type="button"
                  onClick={() => setWorkerFilter("memory")}
                  className={`px-2 py-0.5 rounded text-[11px] font-mono border cursor-pointer ${
                    workerFilter === "memory"
                      ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-200"
                      : "border-zinc-800 text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  Memory ({detail.audits.length})
                </button>
                <button
                  type="button"
                  onClick={() => setWorkerFilter("guardrails")}
                  className={`px-2 py-0.5 rounded text-[11px] font-mono border cursor-pointer ${
                    workerFilter === "guardrails"
                      ? "border-rose-500/50 bg-rose-500/15 text-rose-200"
                      : "border-zinc-800 text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  Guardrails ({detail.guardrails.length})
                </button>
              </div>

              {/* Stream Feed */}
              <div className="flex-1 overflow-y-auto p-3 space-y-2">
                {/* Collapsible Sub-Agent Cards */}
                {subagentWorkers.length > 0 && workerFilter === "all" && (
                  <div className="space-y-1.5 pb-1">
                    {subagentWorkers.map((sw) => (
                      <SubagentCollapsibleCard
                        key={sw.id}
                        worker={sw}
                        items={detail.stream.filter((i) => i.workerId === sw.id)}
                        onOpenTrace={(tc) => onOpenTrace(tc)}
                      />
                    ))}
                  </div>
                )}

                {filteredStream.length === 0 ? (
                  <div className="py-12 text-center text-xs text-zinc-500">
                    Waiting for solver events…
                  </div>
                ) : (
                  filteredStream.map((item) => {
                    const isGuard = item.kind === "guardrail";
                    const isRisk = item.injectionRisk && item.injectionRisk !== "none";
                    const isMem = item.kind === "memory";
                    const isAssistant = item.kind === "assistant";
                    return (
                      <div
                        key={item.id}
                        className={`rounded-lg border p-2.5 space-y-1 text-xs ${
                          isGuard || isRisk
                            ? "border-rose-500/50 bg-rose-950/20"
                            : isMem
                              ? "border-emerald-500/25 bg-emerald-950/10"
                              : isAssistant
                                ? "border-zinc-700/80 bg-zinc-900/75"
                                : "border-zinc-800/90 bg-zinc-900/45"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5 min-w-0 flex-wrap">
                            {isGuard || isRisk ? (
                              <ShieldAlert className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                            ) : isMem ? (
                              <Cpu className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                            ) : (
                              <Terminal className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                            )}
                            <span className="font-mono font-semibold text-zinc-100 truncate">
                              {item.title}
                            </span>
                            <span className="font-mono text-[10px] text-zinc-500">
                              {item.workerId.slice(-10)}
                            </span>
                            {isRisk && (
                              <span className="px-1.5 py-0.5 rounded bg-rose-500/25 text-rose-200 font-mono text-[10px] font-semibold">
                                INJECTION: {item.injectionRisk}
                              </span>
                            )}
                          </div>

                          {item.traceId && (
                            <button
                              type="button"
                              onClick={() => onOpenTrace(item.traceId!)}
                              className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/30 text-sky-300 font-mono text-[10px] shrink-0 cursor-pointer"
                            >
                              <FileSearch className="w-3 h-3" />#{item.traceId.slice(0, 12)}
                            </button>
                          )}
                        </div>
                        <pre className="font-mono text-[11px] text-zinc-300 whitespace-pre-wrap break-words leading-relaxed max-h-40 overflow-y-auto">
                          {item.body}
                        </pre>
                      </div>
                    );
                  })
                )}

                {/* Live Streaming Assistant Deltas */}
                {Object.entries(liveDeltasByWorker).map(([wId, text]) =>
                  text ? (
                    <div
                      key={`live-${wId}`}
                      className="rounded-lg border border-cyan-500/40 bg-cyan-950/15 p-2.5 space-y-1"
                    >
                      <div className="text-[10px] font-mono text-cyan-300">
                        LIVE STREAM · {wId}
                      </div>
                      <pre className="font-mono text-[11px] text-cyan-100 whitespace-pre-wrap break-words">
                        {text}
                      </pre>
                    </div>
                  ) : null,
                )}
              </div>
            </>
          )}

          {leftTab === "tree" && (
            <SessionTreePanel
              jobId={job.id}
              isActive={isActive}
              trees={trees}
              onRefresh={onRefresh}
            />
          )}

          {leftTab === "artifacts" && (
            <div className="flex-1 min-h-0 grid grid-cols-1 md:grid-cols-12 divide-y md:divide-y-0 md:divide-x divide-zinc-800">
              <div className="md:col-span-5 overflow-y-auto p-3 space-y-1.5">
                <div className="text-[11px] font-mono text-zinc-400 mb-2">
                  {artifacts?.live
                    ? `Live Sandbox /work (${artifacts.files.length} files)`
                    : `Recorded Ledger Artifacts (${artifacts?.files.length ?? 0})`}
                </div>
                {(artifacts?.files ?? []).length === 0 ? (
                  <div className="text-xs text-zinc-500 py-6 text-center">
                    No container artifacts available.
                  </div>
                ) : (
                  artifacts!.files.map((f, idx) => (
                    <button
                      key={idx}
                      type="button"
                      disabled={f.source !== "sandbox"}
                      onClick={async () => {
                        if (f.source !== "sandbox") return;
                        try {
                          const content = await api.readArtifact(job.id, f.path, artifacts?.workerId);
                          setSelectedArtifact(content);
                        } catch (e) {
                          setSelectedArtifact({
                            path: f.path,
                            content: e instanceof Error ? e.message : String(e),
                            truncated: false,
                          });
                        }
                      }}
                      className="w-full text-left px-2.5 py-1.5 rounded border border-zinc-800 bg-zinc-900/60 hover:bg-zinc-800/80 text-xs font-mono flex items-center justify-between gap-2 cursor-pointer disabled:cursor-default"
                    >
                      <span className="inline-flex items-center gap-1.5 truncate text-zinc-200">
                        <FileCode2 className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                        <span className="truncate">{f.path}</span>
                      </span>
                      {f.sizeBytes !== undefined && (
                        <span className="text-[10px] text-zinc-500 shrink-0">{f.sizeBytes}B</span>
                      )}
                    </button>
                  ))
                )}
              </div>
              <div className="md:col-span-7 overflow-y-auto p-3 bg-zinc-950/60">
                {selectedArtifact ? (
                  <div className="space-y-2">
                    <div className="font-mono text-xs text-cyan-300 flex items-center justify-between">
                      <span>{selectedArtifact.path}</span>
                      {selectedArtifact.truncated && (
                        <span className="text-amber-400 text-[10px]">truncated to 64KB</span>
                      )}
                    </div>
                    <pre className="font-mono text-[11px] text-zinc-200 whitespace-pre-wrap break-words leading-relaxed">
                      {selectedArtifact.content}
                    </pre>
                  </div>
                ) : (
                  <div className="text-xs text-zinc-500 py-12 text-center">
                    Click a sandbox file under /work to inspect its contents.
                  </div>
                )}
              </div>
            </div>
          )}
        </div>

        {/* Right 5 Cols: Living Memory & Evidence Ledger */}
        <div className="lg:col-span-5 flex flex-col min-h-0">
          <LivingMemoryPanel
            jobId={job.id}
            briefs={detail.briefs}
            ledger={detail.ledger}
            audits={detail.audits}
            onRefresh={onRefresh}
            onOpenTrace={onOpenTrace}
          />
        </div>
      </div>
    </div>
  );
}
