import { useCallback, useEffect, useRef, useState } from "react";
import { api, useClapSocket } from "./api.js";
import { ChallengeInspector } from "./components/ChallengeInspector.js";
import { CommanderSidebar } from "./components/CommanderSidebar.js";
import { EvalComparison } from "./components/EvalComparison.js";
import { FleetOverview } from "./components/FleetOverview.js";
import { TopBar, type DashboardTab } from "./components/TopBar.js";
import { TraceModal } from "./components/TraceModal.js";
import type {
  CommanderStateSnapshot,
  FleetApiResponse,
  JobDetailResponse,
  SessionTreeGraph,
  WsEventEnvelope,
} from "./types.js";

export function App() {
  const [activeTab, setActiveTab] = useState<DashboardTab>("fleet");
  const [commanderOpen, setCommanderOpen] = useState(true);
  const [fleet, setFleet] = useState<FleetApiResponse | null>(null);
  const [commander, setCommander] = useState<CommanderStateSnapshot | null>(null);
  const [commanderDelta, setCommanderDelta] = useState("");
  const [selectedJobId, setSelectedJobId] = useState<string | null>(null);
  const [jobDetail, setJobDetail] = useState<JobDetailResponse | null>(null);
  const [jobTrees, setJobTrees] = useState<SessionTreeGraph[]>([]);
  const [liveDeltasByWorker, setLiveDeltasByWorker] = useState<Record<string, string>>({});
  const [compareRunA, setCompareRunA] = useState<string | undefined>();
  const [compareRunB, setCompareRunB] = useState<string | undefined>();
  const [traceModal, setTraceModal] = useState<{
    jobId: string;
    traceId: string;
    highlightQuote?: string;
  } | null>(null);

  const selectedJobRef = useRef<string | null>(selectedJobId);
  selectedJobRef.current = selectedJobId;

  const refreshFleet = useCallback(async () => {
    try {
      const data = await api.getFleet();
      setFleet(data);
      if (!selectedJobRef.current && data.recentJobs.length > 0) {
        setSelectedJobId(data.recentJobs[0]!.id);
      }
    } catch {
      // ignore transient network errors
    }
  }, []);

  const refreshCommander = useCallback(async () => {
    try {
      const st = await api.getCommanderState();
      setCommander(st);
    } catch {
      // ignore
    }
  }, []);

  const refreshSelectedJob = useCallback(async (jobId?: string | null) => {
    const id = jobId ?? selectedJobRef.current;
    if (!id) return;
    try {
      const [detailRes, treeRes] = await Promise.all([
        api.getJobDetail(id),
        api.getSessionTrees(id),
      ]);
      if (selectedJobRef.current === id) {
        setJobDetail(detailRes);
        setJobTrees(treeRes.trees);
      }
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    void refreshFleet();
    void refreshCommander();
  }, [refreshFleet, refreshCommander]);

  useEffect(() => {
    setLiveDeltasByWorker({});
    if (selectedJobId) {
      void refreshSelectedJob(selectedJobId);
    }
  }, [selectedJobId, refreshSelectedJob]);

  // Debounced refresh timers so high-frequency WS bursts don't spam HTTP
  const fleetDebounceRef = useRef<number | undefined>(undefined);
  const jobDebounceRef = useRef<number | undefined>(undefined);
  const cmdDebounceRef = useRef<number | undefined>(undefined);

  const scheduleFleetRefresh = useCallback(() => {
    if (fleetDebounceRef.current) return;
    fleetDebounceRef.current = window.setTimeout(() => {
      fleetDebounceRef.current = undefined;
      void refreshFleet();
    }, 450);
  }, [refreshFleet]);

  const scheduleJobRefresh = useCallback(() => {
    if (jobDebounceRef.current) return;
    jobDebounceRef.current = window.setTimeout(() => {
      jobDebounceRef.current = undefined;
      void refreshSelectedJob();
    }, 350);
  }, [refreshSelectedJob]);

  const scheduleCommanderRefresh = useCallback(() => {
    if (cmdDebounceRef.current) return;
    cmdDebounceRef.current = window.setTimeout(() => {
      cmdDebounceRef.current = undefined;
      void refreshCommander();
    }, 200);
  }, [refreshCommander]);

  const handleWsEvent = useCallback(
    (ev: WsEventEnvelope) => {
      const t = ev.type;
      const p = ev.payload ?? {};

      if (t === "commander.delta") {
        setCommanderDelta((prev) => prev + String(p.delta ?? ""));
        return;
      }
      if (t === "commander.message" || t === "commander.status") {
        if (t === "commander.message") setCommanderDelta("");
        if (t === "commander.status" && p.busy === false) setCommanderDelta("");
        scheduleCommanderRefresh();
        return;
      }
      if (
        t === "commander.mode_changed" ||
        t === "commander.approval_requested" ||
        t === "commander.approval_decided"
      ) {
        scheduleCommanderRefresh();
        return;
      }

      if (t === "worker.text_delta") {
        if (p.jobId === selectedJobRef.current && typeof p.workerId === "string") {
          const wId = p.workerId;
          const delta = String(p.delta ?? "");
          setLiveDeltasByWorker((prev) => ({ ...prev, [wId]: (prev[wId] ?? "") + delta }));
        }
        return;
      }

      if (t === "worker.message") {
        if (p.jobId === selectedJobRef.current && typeof p.workerId === "string") {
          const wId = p.workerId;
          setLiveDeltasByWorker((prev) => {
            const copy = { ...prev };
            delete copy[wId];
            return copy;
          });
          scheduleJobRefresh();
        }
        return;
      }

      if (
        t.startsWith("job.") ||
        t.startsWith("eval_run.") ||
        t.startsWith("worker.") ||
        t.startsWith("memory.") ||
        t.startsWith("guardrail.")
      ) {
        if (t.startsWith("job.") || t.startsWith("eval_run.")) {
          scheduleFleetRefresh();
        }
        if (p.jobId && p.jobId === selectedJobRef.current) {
          scheduleJobRefresh();
        }
      }
    },
    [scheduleCommanderRefresh, scheduleFleetRefresh, scheduleJobRefresh],
  );

  const { connected } = useClapSocket(handleWsEvent);

  const handleOpenJob = (jobId: string) => {
    setSelectedJobId(jobId);
    setActiveTab("inspector");
  };

  const handleCompareRuns = (runA: string, runB?: string) => {
    setCompareRunA(runA);
    setCompareRunB(runB ?? runA);
    setActiveTab("eval");
  };

  return (
    <div className="h-screen flex flex-col bg-zinc-950 text-zinc-100 overflow-hidden">
      <TopBar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        wsConnected={connected}
        activeSandboxes={fleet?.activeSandboxes ?? 0}
        maxConcurrentSandboxes={fleet?.maxConcurrentSandboxes ?? 4}
        sessionSpentUsd={fleet?.sessionSpentUsd ?? 0}
        globalMaxCostUsd={fleet?.globalMaxCostUsd ?? 25}
        commanderOpen={commanderOpen}
        onToggleCommander={() => setCommanderOpen((v) => !v)}
        commanderMode={commander?.mode ?? "autonomous"}
        pendingApprovalCount={commander?.pendingApprovals.length ?? 0}
        selectedJobName={jobDetail?.job.challenge.name}
      />

      <div className="flex-1 min-h-0 flex overflow-hidden">
        <main className="flex-1 min-w-0 min-h-0 overflow-hidden">
          {activeTab === "fleet" && (
            <FleetOverview
              fleet={fleet}
              onRefresh={refreshFleet}
              onOpenJob={handleOpenJob}
              onCompareRuns={handleCompareRuns}
            />
          )}

          {activeTab === "inspector" && (
            <ChallengeInspector
              jobId={selectedJobId}
              recentJobs={fleet?.recentJobs ?? []}
              models={fleet?.models ?? []}
              detail={jobDetail}
              trees={jobTrees}
              liveDeltasByWorker={liveDeltasByWorker}
              onSelectJob={setSelectedJobId}
              onRefresh={() => {
                void refreshSelectedJob();
                void refreshFleet();
              }}
              onOpenTrace={(traceId, highlightQuote) => {
                if (selectedJobId) {
                  setTraceModal({ jobId: selectedJobId, traceId, highlightQuote });
                }
              }}
            />
          )}

          {activeTab === "eval" && (
            <EvalComparison
              runs={fleet?.recentRuns ?? []}
              initialRunA={compareRunA}
              initialRunB={compareRunB}
            />
          )}
        </main>

        {commanderOpen && (
          <CommanderSidebar
            state={commander}
            streamingDelta={commanderDelta}
            onRefresh={() => {
              void refreshCommander();
              void refreshFleet();
            }}
            onSelectJob={handleOpenJob}
          />
        )}
      </div>

      {traceModal && (
        <TraceModal
          jobId={traceModal.jobId}
          traceId={traceModal.traceId}
          highlightQuote={traceModal.highlightQuote}
          onClose={() => setTraceModal(null)}
        />
      )}
    </div>
  );
}
