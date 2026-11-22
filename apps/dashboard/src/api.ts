import { useEffect, useRef, useState } from "react";
import type {
  ChallengeSpec,
  CommanderApprovalRecord,
  CommanderMode,
  CommanderStateSnapshot,
  EvalRunDiff,
  EvalRunRecord,
  EvalRunSummary,
  FleetApiResponse,
  JobDetailResponse,
  MemoryLedgerEntry,
  SessionTreeGraph,
  SolveBudget,
  ToolTraceRecord,
  WsEventEnvelope,
} from "./types.js";

async function reqJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  getFleet: () => reqJson<FleetApiResponse>("/api/fleet"),

  listChallenges: (params: Record<string, string | number | undefined>) => {
    const sp = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== "") sp.set(k, String(v));
    }
    return reqJson<{ challenges: ChallengeSpec[] }>(`/api/challenges?${sp.toString()}`);
  },

  startEvalRun: (body: Record<string, unknown>) =>
    reqJson<{ evalRunId: string; totalChallenges: number }>("/api/eval-runs", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  startSingleJob: (body: Record<string, unknown>) =>
    reqJson<{ jobId: string; strategyMode: string }>("/api/jobs", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  listEvalRuns: (limit = 30) =>
    reqJson<{ runs: Array<{ run: EvalRunRecord; summary: EvalRunSummary }> }>(
      `/api/eval-runs?limit=${limit}`,
    ),

  diffEvalRuns: (runA: string, runB: string) =>
    reqJson<{ diff: EvalRunDiff; markdown: string }>(
      `/api/eval-runs/diff?runA=${encodeURIComponent(runA)}&runB=${encodeURIComponent(runB)}`,
    ),

  cancelEvalRun: (runId: string) =>
    reqJson<{ ok: boolean; detail: string }>(`/api/eval-runs/${encodeURIComponent(runId)}/cancel`, {
      method: "POST",
    }),

  getJobDetail: (jobId: string) => reqJson<JobDetailResponse>(`/api/jobs/${encodeURIComponent(jobId)}`),

  getTrace: (jobId: string, traceId: string) =>
    reqJson<{ trace: ToolTraceRecord }>(
      `/api/jobs/${encodeURIComponent(jobId)}/traces/${encodeURIComponent(traceId)}`,
    ),

  getSessionTrees: (jobId: string, includeToolResults = false) =>
    reqJson<{ trees: SessionTreeGraph[] }>(
      `/api/jobs/${encodeURIComponent(jobId)}/tree?includeToolResults=${includeToolResults}`,
    ),

  listArtifacts: (jobId: string, workerId?: string) =>
    reqJson<{
      live: boolean;
      workerId?: string;
      files: Array<{ path: string; sizeBytes?: number; source: "sandbox" | "ledger" }>;
    }>(
      `/api/jobs/${encodeURIComponent(jobId)}/artifacts${workerId ? `?workerId=${encodeURIComponent(workerId)}` : ""}`,
    ),

  readArtifact: (jobId: string, path: string, workerId?: string) => {
    const sp = new URLSearchParams({ path });
    if (workerId) sp.set("workerId", workerId);
    return reqJson<{ path: string; content: string; truncated: boolean }>(
      `/api/jobs/${encodeURIComponent(jobId)}/artifacts/content?${sp.toString()}`,
    );
  },

  pauseJob: (jobId: string) =>
    reqJson<{ ok: boolean; detail: string }>(`/api/jobs/${encodeURIComponent(jobId)}/pause`, {
      method: "POST",
    }),
  resumeJob: (jobId: string) =>
    reqJson<{ ok: boolean; detail: string }>(`/api/jobs/${encodeURIComponent(jobId)}/resume`, {
      method: "POST",
    }),
  cancelJob: (jobId: string, reason?: string) =>
    reqJson<{ ok: boolean; detail: string }>(`/api/jobs/${encodeURIComponent(jobId)}/cancel`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
  restartJob: (jobId: string, body?: Record<string, unknown>) =>
    reqJson<{ jobId: string; strategyMode: string }>(
      `/api/jobs/${encodeURIComponent(jobId)}/restart`,
      { method: "POST", body: JSON.stringify(body ?? {}) },
    ),
  switchModel: (jobId: string, target: string, thinkingLevel?: string, workerId?: string) =>
    reqJson<{ workerId: string; modelLabel: string; thinkingLevel: string }>(
      `/api/jobs/${encodeURIComponent(jobId)}/switch-model`,
      { method: "POST", body: JSON.stringify({ target, thinkingLevel, workerId }) },
    ),
  escalateRacing: (jobId: string, racingWorkers?: number) =>
    reqJson<{ workerId: string; racingWorkers: number }>(
      `/api/jobs/${encodeURIComponent(jobId)}/escalate-racing`,
      { method: "POST", body: JSON.stringify({ racingWorkers }) },
    ),
  branchRetry: (jobId: string, targetNodeId?: string, guidance?: string, workerId?: string) =>
    reqJson<{ workerId: string; targetNodeId?: string }>(
      `/api/jobs/${encodeURIComponent(jobId)}/branch-retry`,
      { method: "POST", body: JSON.stringify({ targetNodeId, guidance, workerId }) },
    ),
  updateBudget: (jobId: string, patch: Partial<SolveBudget>) =>
    reqJson<{ ok: boolean; budget: SolveBudget }>(`/api/jobs/${encodeURIComponent(jobId)}/budget`, {
      method: "POST",
      body: JSON.stringify(patch),
    }),

  injectHint: (jobId: string, topic: string, claim: string) =>
    reqJson<{ entry: MemoryLedgerEntry; steeredWorkers: number }>(
      `/api/jobs/${encodeURIComponent(jobId)}/memory/hint`,
      { method: "POST", body: JSON.stringify({ topic, claim }) },
    ),
  contestLedger: (jobId: string, entryId: string, reason: string) =>
    reqJson<{ entry: MemoryLedgerEntry; steeredWorkers: number }>(
      `/api/jobs/${encodeURIComponent(jobId)}/memory/ledger/${encodeURIComponent(entryId)}/contest`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),
  reviewMemory: (jobId: string) =>
    reqJson<{ curated: boolean; detail: string }>(
      `/api/jobs/${encodeURIComponent(jobId)}/memory/review`,
      { method: "POST" },
    ),
  askMemory: (jobId: string, question: string) =>
    reqJson<{ question: string; answer: string }>(
      `/api/jobs/${encodeURIComponent(jobId)}/memory/ask`,
      { method: "POST", body: JSON.stringify({ question }) },
    ),

  getCommanderState: () => reqJson<CommanderStateSnapshot>("/api/commander/state"),
  setCommanderMode: (mode: CommanderMode, patrolEnabled?: boolean) =>
    reqJson<{ mode: CommanderMode; patrolEnabled: boolean }>("/api/commander/mode", {
      method: "POST",
      body: JSON.stringify({ mode, patrolEnabled }),
    }),
  sendCommanderMessage: (message: string) =>
    reqJson<{ accepted: boolean; sessionId: string }>("/api/commander/message", {
      method: "POST",
      body: JSON.stringify({ message }),
    }),
  abortCommander: () => reqJson<{ ok: boolean }>("/api/commander/abort", { method: "POST" }),
  resetCommander: () =>
    reqJson<{ ok: boolean; sessionId: string; state: CommanderStateSnapshot }>(
      "/api/commander/reset",
      { method: "POST" },
    ),
  decideApproval: (
    approvalId: string,
    decision: "approved" | "rejected",
    editedArgs?: Record<string, unknown>,
    note?: string,
  ) =>
    reqJson<{ ok: boolean; approval: CommanderApprovalRecord }>(
      `/api/commander/approvals/${encodeURIComponent(approvalId)}/decide`,
      { method: "POST", body: JSON.stringify({ decision, editedArgs, note }) },
    ),
};

export function useClapSocket(onEvent: (envelope: WsEventEnvelope) => void): {
  connected: boolean;
} {
  const [connected, setConnected] = useState(false);
  const handlerRef = useRef(onEvent);
  handlerRef.current = onEvent;

  useEffect(() => {
    let closed = false;
    let ws: WebSocket | undefined;
    let retryTimer: number | undefined;

    const connect = () => {
      if (closed) return;
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const wsUrl = `${proto}//${window.location.host}/ws`;
      ws = new WebSocket(wsUrl);

      ws.onopen = () => {
        setConnected(true);
      };
      ws.onmessage = (ev) => {
        try {
          const parsed = JSON.parse(String(ev.data)) as WsEventEnvelope;
          handlerRef.current(parsed);
        } catch {
          // ignore invalid frame
        }
      };
      ws.onclose = () => {
        setConnected(false);
        if (!closed) {
          retryTimer = window.setTimeout(connect, 2000);
        }
      };
      ws.onerror = () => {
        ws?.close();
      };
    };

    connect();
    return () => {
      closed = true;
      if (retryTimer) window.clearTimeout(retryTimer);
      ws?.close();
    };
  }, []);

  return { connected };
}
