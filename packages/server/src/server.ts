import Fastify, { type FastifyInstance } from "fastify";
import cors from "@fastify/cors";
import websocket from "@fastify/websocket";
import {
  type ChallengeCategory,
  type ChallengeSource,
  type ClapEventEnvelope,
  type CommanderMode,
  type JobStatus,
  type SolveBudget,
  type SolveStrategyMode,
} from "@claptheflag/core";
import {
  CommanderRuntime,
  diffEvalRuns,
  FleetController,
  formatEvalDiffMarkdown,
  summarizeEvalRun,
  type SourceConnectionInput,
  type ThinkingLevel,
} from "@claptheflag/orchestrator";
import { registerDashboardStatic } from "./static.js";

export interface CreateClapServerOptions {
  fleet: FleetController;
  commander: CommanderRuntime;
  staticDir?: string;
  logger?: boolean;
}

export interface ClapServerHandle {
  app: FastifyInstance;
  fleet: FleetController;
  commander: CommanderRuntime;
  close(): Promise<void>;
}

interface WsSocketLike {
  readyState: number;
  send(data: string): void;
  ping(): void;
  close(): void;
  on(event: string, listener: (...args: unknown[]) => void): void;
}

interface WsClientMeta {
  socket: WsSocketLike;
  jobIdFilter?: string;
}

function sendError(err: unknown): { statusCode: number; error: string } {
  const msg = err instanceof Error ? err.message : String(err);
  if (msg.toLowerCase().includes("not found")) {
    return { statusCode: 404, error: msg };
  }
  if (msg.includes("HARD BUDGET FUSE") || msg.includes("not currently running")) {
    return { statusCode: 409, error: msg };
  }
  return { statusCode: 400, error: msg };
}

function parseCsv(val?: string): string[] | undefined {
  if (!val) return undefined;
  const parts = val
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return parts.length > 0 ? parts : undefined;
}

/**
 * Builds the Fastify REST + WebSocket Control Plane server for ClapTheFlag.
 */
export async function createClapServer(opts: CreateClapServerOptions): Promise<ClapServerHandle> {
  const { fleet, commander } = opts;
  const app = Fastify({ logger: opts.logger ?? false });

  await app.register(cors, { origin: true });
  await app.register(websocket);

  // --- WebSocket Full-Duplex Event Stream (/ws) ---
  const wsClients = new Set<WsClientMeta>();

  const unsubBus = fleet.eventBus.onAny((envelope: ClapEventEnvelope) => {
    if (wsClients.size === 0) return;
    const payload = JSON.stringify(envelope);
    const evJobId =
      envelope.payload && typeof envelope.payload === "object" && "jobId" in envelope.payload
        ? String((envelope.payload as { jobId?: string }).jobId ?? "")
        : undefined;

    for (const client of wsClients) {
      if (client.socket.readyState !== 1) continue;
      if (
        client.jobIdFilter &&
        evJobId &&
        evJobId !== client.jobIdFilter &&
        !envelope.type.startsWith("commander.") &&
        !envelope.type.startsWith("eval_run.")
      ) {
        continue;
      }
      try {
        client.socket.send(payload);
      } catch {
        // ignore broken socket
      }
    }
  });

  const wsHeartbeat = setInterval(() => {
    for (const client of wsClients) {
      if (client.socket.readyState === 1) {
        try {
          client.socket.ping();
        } catch {
          // ignore
        }
      }
    }
  }, 30_000);

  app.get("/ws", { websocket: true }, (socket, req) => {
    const query = req.query as { jobId?: string } | undefined;
    const meta: WsClientMeta = {
      socket,
      jobIdFilter: query?.jobId?.trim() || undefined,
    };
    wsClients.add(meta);

    // Send initial connection ack
    try {
      socket.send(
        JSON.stringify({
          type: "ws.connected",
          timestamp: new Date().toISOString(),
          payload: { jobIdFilter: meta.jobIdFilter ?? null },
        }),
      );
    } catch {
      // ignore
    }

    socket.on("message", (raw: unknown) => {
      try {
        const msg = JSON.parse(String(raw)) as { type?: string; jobId?: string | null };
        if (msg.type === "subscribe") {
          meta.jobIdFilter = msg.jobId?.trim() || undefined;
        } else if (msg.type === "ping") {
          socket.send(JSON.stringify({ type: "ws.pong", timestamp: new Date().toISOString() }));
        }
      } catch {
        // ignore malformed client frame
      }
    });

    socket.on("close", () => {
      wsClients.delete(meta);
    });
  });

  // --- Health & Fleet Endpoints ---
  app.get("/api/health", async (req) => {
    const query = req.query as { checkDocker?: string };
    let docker: { ok: boolean; detail: string } | undefined;
    if (query?.checkDocker === "true") {
      try {
        docker = await fleet.sandboxProvider.ping();
      } catch (err) {
        docker = { ok: false, detail: err instanceof Error ? err.message : String(err) };
      }
    }
    const cveStats = fleet.cveKb ? fleet.cveKb.stats() : undefined;
    return {
      ok: true,
      version: "0.3.0",
      dbPath: fleet.appConfig.dbPath,
      cveDbPath: fleet.appConfig.cveDbPath,
      cveStats,
      docker,
      globalMaxCostUsd: fleet.appConfig.globalMaxCostUsd,
      maxConcurrentSandboxes: fleet.appConfig.maxConcurrentSandboxes,
      commanderMode: commander.getMode(),
    };
  });

  app.get("/api/fleet", async () => {
    const status = fleet.getFleetStatus();
    const recentRuns = fleet.listEvalRunsWithSummaries(15);
    const recentJobs = fleet.repos.jobs.listRecent(50);

    // Compute aggregate category stats across recent jobs
    const byCategory: Record<string, { total: number; solved: number; passRate: number }> = {};
    let totalGuardrails = 0;
    let totalContested = 0;
    for (const j of recentJobs) {
      const cat = j.challenge.category;
      if (!byCategory[cat]) byCategory[cat] = { total: 0, solved: 0, passRate: 0 };
      byCategory[cat]!.total += 1;
      if (j.status === "solved") byCategory[cat]!.solved += 1;
      const gCounts = fleet.repos.guardrails.countByCategory(j.id);
      for (const n of Object.values(gCounts)) totalGuardrails += n;
      totalContested += fleet.repos.memory.countLedger(j.id, { statuses: ["contested"] });
    }
    for (const c of Object.values(byCategory)) {
      c.passRate = c.total > 0 ? c.solved / c.total : 0;
    }

    return {
      ...status,
      byCategory,
      totalGuardrails,
      totalContested,
      recentRuns,
      recentJobs,
    };
  });

  app.get("/api/sources", async () => {
    return { sources: fleet.discoverSources() };
  });

  app.get("/api/challenges", async (req, reply) => {
    const q = req.query as {
      source?: string;
      path?: string;
      baseUrl?: string;
      apiToken?: string;
      sessionCookie?: string;
      gameId?: string;
      category?: string;
      year?: string;
      split?: "test" | "development" | "all";
      limit?: string;
    };
    if (!q.source) {
      return reply.code(400).send({ error: "Query parameter 'source' is required" });
    }
    try {
      const challenges = await fleet.listChallenges(
        {
          source: q.source as ChallengeSource,
          path: q.path,
          baseUrl: q.baseUrl,
          apiToken: q.apiToken,
          sessionCookie: q.sessionCookie,
          gameId: q.gameId,
          split: q.split,
        },
        {
          categories: parseCsv(q.category) as ChallengeCategory[] | undefined,
          years: parseCsv(q.year),
          split: q.split,
          limit: q.limit ? Number(q.limit) : undefined,
        },
      );
      return { challenges };
    } catch (err) {
      const e = sendError(err);
      return reply.code(e.statusCode).send({ error: e.error });
    }
  });

  // --- Eval Runs & Comparison ---
  app.get("/api/eval-runs", async (req) => {
    const q = req.query as { limit?: string };
    const limit = q.limit ? Number(q.limit) : 30;
    return { runs: fleet.listEvalRunsWithSummaries(limit) };
  });

  app.get("/api/eval-runs/diff", async (req, reply) => {
    const q = req.query as { runA?: string; runB?: string };
    if (!q.runA || !q.runB) {
      return reply.code(400).send({ error: "Query parameters 'runA' and 'runB' are required" });
    }
    try {
      const diff = diffEvalRuns(q.runA, q.runB, fleet.repos);
      const markdown = formatEvalDiffMarkdown(diff);
      return { diff, markdown };
    } catch (err) {
      const e = sendError(err);
      return reply.code(e.statusCode).send({ error: e.error });
    }
  });

  app.post("/api/eval-runs", async (req, reply) => {
    const body = (req.body ?? {}) as SourceConnectionInput & {
      name?: string;
      strategyMode?: SolveStrategyMode;
      racingWorkers?: number;
      concurrency?: number;
      globalMaxCostUsd?: number;
      budget?: Partial<SolveBudget>;
      categories?: ChallengeCategory[];
      ids?: string[];
      years?: string[];
      limit?: number;
      watchByCommander?: boolean;
    };
    if (!body.source) {
      return reply.code(400).send({ error: "'source' is required" });
    }
    try {
      const started = await fleet.startEvalBatch({
        source: body.source,
        path: body.path,
        baseUrl: body.baseUrl,
        apiToken: body.apiToken,
        sessionCookie: body.sessionCookie,
        csrfNonce: body.csrfNonce,
        gameId: body.gameId,
        split: body.split,
        skipSolved: body.skipSolved,
        autoSpawnContainer: body.autoSpawnContainer,
        dryRun: body.dryRun,
        name: body.name,
        strategyMode: body.strategyMode,
        racingWorkers: body.racingWorkers,
        concurrency: body.concurrency,
        globalMaxCostUsd: body.globalMaxCostUsd,
        budget: body.budget,
        filter: {
          categories: body.categories,
          ids: body.ids,
          years: body.years,
          split: body.split,
          limit: body.limit,
        },
      });
      if (body.watchByCommander !== false) {
        commander.watchEvalRun(started.evalRunId);
      }
      return reply.code(202).send(started);
    } catch (err) {
      const e = sendError(err);
      return reply.code(e.statusCode).send({ error: e.error });
    }
  });

  app.get("/api/eval-runs/:runId", async (req, reply) => {
    const { runId } = req.params as { runId: string };
    const run = fleet.repos.evalRuns.getById(runId);
    if (!run) return reply.code(404).send({ error: `Eval run '${runId}' not found` });
    const summary = summarizeEvalRun(runId, fleet.repos);
    const jobs = fleet.repos.jobs.listByEvalRun(runId);
    return { run, summary, jobs };
  });

  app.post("/api/eval-runs/:runId/cancel", async (req, reply) => {
    const { runId } = req.params as { runId: string };
    const res = fleet.cancelEvalRun(runId, "human");
    return reply.code(res.ok ? 200 : 409).send(res);
  });

  // --- Challenge Jobs & Inspector ---
  app.get("/api/jobs", async (req) => {
    const q = req.query as { evalRunId?: string; status?: string; limit?: string };
    const limit = q.limit ? Number(q.limit) : 50;
    if (q.evalRunId) {
      return { jobs: fleet.repos.jobs.listByEvalRun(q.evalRunId) };
    }
    const statuses = parseCsv(q.status) as JobStatus[] | undefined;
    if (statuses && statuses.length > 0) {
      return { jobs: fleet.repos.jobs.listByStatus(statuses, limit) };
    }
    return { jobs: fleet.repos.jobs.listRecent(limit) };
  });

  app.post("/api/jobs", async (req, reply) => {
    const body = (req.body ?? {}) as SourceConnectionInput & {
      challengeId?: string;
      strategyMode?: SolveStrategyMode;
      racingWorkers?: number;
      budget?: Partial<SolveBudget>;
      watchByCommander?: boolean;
    };
    if (!body.source || !body.challengeId) {
      return reply.code(400).send({ error: "'source' and 'challengeId' are required" });
    }
    try {
      const started = fleet.startSingleJob({
        source: body.source,
        challengeId: body.challengeId,
        path: body.path,
        baseUrl: body.baseUrl,
        apiToken: body.apiToken,
        sessionCookie: body.sessionCookie,
        csrfNonce: body.csrfNonce,
        gameId: body.gameId,
        split: body.split,
        skipSolved: body.skipSolved,
        autoSpawnContainer: body.autoSpawnContainer,
        dryRun: body.dryRun,
        strategyMode: body.strategyMode,
        racingWorkers: body.racingWorkers,
        budget: body.budget,
      });
      if (body.watchByCommander) {
        commander.watchJob(started.jobId);
      }
      return reply.code(202).send(started);
    } catch (err) {
      const e = sendError(err);
      return reply.code(e.statusCode).send({ error: e.error });
    }
  });

  app.get("/api/jobs/:jobId", async (req, reply) => {
    const { jobId } = req.params as { jobId: string };
    const job = fleet.repos.jobs.getById(jobId);
    if (!job) return reply.code(404).send({ error: `Job '${jobId}' not found` });

    const workers = fleet.repos.workers.listByJob(jobId);
    const briefs = fleet.repos.memory.listBriefsByJob(jobId);
    const ledger = fleet.repos.memory.listLedgerByJob(jobId);
    const audits = fleet.repos.memory.listAuditsByJob(jobId, 200);
    const guardrails = fleet.repos.guardrails.listByJob(jobId, 200);
    const stream = fleet.getJobStream(jobId, 250);
    const activeControl = fleet.getActiveControl(jobId);

    return {
      job,
      workers,
      briefs,
      ledger,
      audits,
      guardrails,
      stream,
      isActive: Boolean(activeControl),
      isPaused: activeControl?.paused ?? false,
      liveBudget: activeControl?.budget ?? null,
    };
  });

  app.get("/api/jobs/:jobId/traces", async (req, reply) => {
    const { jobId } = req.params as { jobId: string };
    const q = req.query as { workerId?: string; q?: string; limit?: string; offset?: string };
    const job = fleet.repos.jobs.getById(jobId);
    if (!job) return reply.code(404).send({ error: `Job '${jobId}' not found` });
    const limit = q.limit ? Number(q.limit) : 100;
    const offset = q.offset ? Number(q.offset) : 0;

    if (q.q?.trim()) {
      return { traces: fleet.repos.toolTraces.searchFts(jobId, q.q.trim(), limit) };
    }
    if (q.workerId) {
      return { traces: fleet.repos.toolTraces.listByWorker(q.workerId, limit) };
    }
    return { traces: fleet.repos.toolTraces.listByJob(jobId, limit, offset) };
  });

  app.get("/api/jobs/:jobId/traces/:traceId", async (req, reply) => {
    const { jobId, traceId } = req.params as { jobId: string; traceId: string };
    const trace = fleet.repos.toolTraces.getById(traceId);
    if (!trace || trace.jobId !== jobId) {
      return reply.code(404).send({ error: `Trace '${traceId}' not found for job '${jobId}'` });
    }
    return { trace };
  });

  app.get("/api/jobs/:jobId/tree", async (req, reply) => {
    const { jobId } = req.params as { jobId: string };
    const q = req.query as { includeToolResults?: string };
    const job = fleet.repos.jobs.getById(jobId);
    if (!job) return reply.code(404).send({ error: `Job '${jobId}' not found` });
    const trees = fleet.getSessionTrees(jobId, q.includeToolResults === "true");
    return { trees };
  });

  app.get("/api/jobs/:jobId/artifacts", async (req, reply) => {
    const { jobId } = req.params as { jobId: string };
    const q = req.query as { workerId?: string };
    const job = fleet.repos.jobs.getById(jobId);
    if (!job) return reply.code(404).send({ error: `Job '${jobId}' not found` });
    return fleet.listArtifacts(jobId, q.workerId);
  });

  app.get("/api/jobs/:jobId/artifacts/content", async (req, reply) => {
    const { jobId } = req.params as { jobId: string };
    const q = req.query as { path?: string; workerId?: string };
    if (!q.path) return reply.code(400).send({ error: "'path' query parameter is required" });
    try {
      return await fleet.readArtifact(jobId, q.path, q.workerId);
    } catch (err) {
      const e = sendError(err);
      return reply.code(e.statusCode).send({ error: e.error });
    }
  });

  // --- Job Quick Controls ---
  app.post("/api/jobs/:jobId/pause", async (req, reply) => {
    const { jobId } = req.params as { jobId: string };
    const res = fleet.pauseJob(jobId, "human");
    return reply.code(res.ok ? 200 : 409).send(res);
  });

  app.post("/api/jobs/:jobId/resume", async (req, reply) => {
    const { jobId } = req.params as { jobId: string };
    const res = fleet.resumeJob(jobId, "human");
    return reply.code(res.ok ? 200 : 409).send(res);
  });

  app.post("/api/jobs/:jobId/cancel", async (req, reply) => {
    const { jobId } = req.params as { jobId: string };
    const body = (req.body ?? {}) as { reason?: string };
    const res = fleet.cancelJob(jobId, body.reason ?? "Cancelled from Dashboard", "human");
    return reply.code(res.ok ? 200 : 409).send(res);
  });

  app.post("/api/jobs/:jobId/restart", async (req, reply) => {
    const { jobId } = req.params as { jobId: string };
    const body = (req.body ?? {}) as {
      strategyMode?: SolveStrategyMode;
      racingWorkers?: number;
      budget?: Partial<SolveBudget>;
    };
    try {
      const started = fleet.restartJob(jobId, body);
      return reply.code(202).send(started);
    } catch (err) {
      const e = sendError(err);
      return reply.code(e.statusCode).send({ error: e.error });
    }
  });

  app.post("/api/jobs/:jobId/switch-model", async (req, reply) => {
    const { jobId } = req.params as { jobId: string };
    const body = (req.body ?? {}) as {
      workerId?: string;
      target?: string;
      thinkingLevel?: ThinkingLevel;
    };
    if (!body.target) return reply.code(400).send({ error: "'target' model or tier is required" });
    try {
      return fleet.switchWorkerModel(jobId, body.target, {
        workerId: body.workerId,
        thinkingLevel: body.thinkingLevel,
        actor: "human",
      });
    } catch (err) {
      const e = sendError(err);
      return reply.code(e.statusCode).send({ error: e.error });
    }
  });

  app.post("/api/jobs/:jobId/escalate-racing", async (req, reply) => {
    const { jobId } = req.params as { jobId: string };
    const body = (req.body ?? {}) as { racingWorkers?: number };
    try {
      return fleet.escalateToRacing(jobId, { racingWorkers: body.racingWorkers, actor: "human" });
    } catch (err) {
      const e = sendError(err);
      return reply.code(e.statusCode).send({ error: e.error });
    }
  });

  app.post("/api/jobs/:jobId/branch-retry", async (req, reply) => {
    const { jobId } = req.params as { jobId: string };
    const body = (req.body ?? {}) as {
      workerId?: string;
      targetNodeId?: string;
      guidance?: string;
    };
    try {
      return fleet.branchAndRetry(jobId, {
        workerId: body.workerId,
        targetNodeId: body.targetNodeId,
        guidance: body.guidance,
        actor: "human",
      });
    } catch (err) {
      const e = sendError(err);
      return reply.code(e.statusCode).send({ error: e.error });
    }
  });

  app.post("/api/jobs/:jobId/budget", async (req, reply) => {
    const { jobId } = req.params as { jobId: string };
    const body = (req.body ?? {}) as Partial<SolveBudget>;
    try {
      const budget = fleet.updateJobBudget(jobId, body, "human");
      return { ok: true, budget };
    } catch (err) {
      const e = sendError(err);
      return reply.code(e.statusCode).send({ error: e.error });
    }
  });

  // --- Living Memory Interactive Controls ---
  app.post("/api/jobs/:jobId/memory/hint", async (req, reply) => {
    const { jobId } = req.params as { jobId: string };
    const body = (req.body ?? {}) as { topic?: string; claim?: string; hint?: string };
    const text = body.claim ?? body.hint ?? "";
    if (!text.trim()) return reply.code(400).send({ error: "'claim' (or 'hint') is required" });
    try {
      return fleet.injectHint(jobId, body.topic ?? "human_hint", text, "human");
    } catch (err) {
      const e = sendError(err);
      return reply.code(e.statusCode).send({ error: e.error });
    }
  });

  app.post("/api/jobs/:jobId/memory/ledger/:entryId/contest", async (req, reply) => {
    const { jobId, entryId } = req.params as { jobId: string; entryId: string };
    const body = (req.body ?? {}) as { reason?: string };
    const reason = body.reason?.trim() || "Marked contested by operator";
    try {
      return fleet.contestMemoryEntry(jobId, entryId, reason, "human");
    } catch (err) {
      const e = sendError(err);
      return reply.code(e.statusCode).send({ error: e.error });
    }
  });

  app.post("/api/jobs/:jobId/memory/review", async (req, reply) => {
    const { jobId } = req.params as { jobId: string };
    try {
      return await fleet.triggerMemoryReview(jobId, "human");
    } catch (err) {
      const e = sendError(err);
      return reply.code(e.statusCode).send({ error: e.error });
    }
  });

  app.post("/api/jobs/:jobId/memory/ask", async (req, reply) => {
    const { jobId } = req.params as { jobId: string };
    const body = (req.body ?? {}) as { question?: string };
    if (!body.question?.trim()) {
      return reply.code(400).send({ error: "'question' is required" });
    }
    try {
      const answer = await fleet.askJobMemory(jobId, body.question.trim(), "human");
      return { question: body.question.trim(), answer };
    } catch (err) {
      const e = sendError(err);
      return reply.code(e.statusCode).send({ error: e.error });
    }
  });

  // --- Commander Agent & Approval Queue ---
  app.get("/api/commander/state", async () => {
    return commander.getState();
  });

  app.post("/api/commander/mode", async (req, reply) => {
    const body = (req.body ?? {}) as { mode?: CommanderMode; patrolEnabled?: boolean };
    if (body.mode !== "autonomous" && body.mode !== "approval") {
      return reply.code(400).send({ error: "'mode' must be 'autonomous' or 'approval'" });
    }
    return commander.setMode(body.mode, body.patrolEnabled);
  });

  app.post("/api/commander/message", async (req, reply) => {
    const body = (req.body ?? {}) as { message?: string; wait?: boolean };
    if (!body.message?.trim()) {
      return reply.code(400).send({ error: "'message' is required" });
    }
    try {
      const p = commander.sendUserMessage(body.message.trim());
      if (body.wait) {
        const replyText = await p;
        return { accepted: true, reply: replyText, state: commander.getState() };
      }
      // Async streaming mode for responsive Dashboard UI
      p.catch(() => {});
      return reply.code(202).send({ accepted: true, sessionId: commander.id });
    } catch (err) {
      const e = sendError(err);
      return reply.code(e.statusCode).send({ error: e.error });
    }
  });

  app.post("/api/commander/abort", async () => {
    commander.abortTurn();
    return { ok: true };
  });

  app.post("/api/commander/reset", async () => {
    const res = commander.resetSession();
    return { ok: true, ...res, state: commander.getState() };
  });

  app.get("/api/commander/approvals", async () => {
    return {
      pending: fleet.repos.approvals.listPending(commander.id),
      recent: fleet.repos.approvals.listRecent(50),
    };
  });

  app.post("/api/commander/approvals/:id/decide", async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = (req.body ?? {}) as {
      decision?: "approved" | "rejected";
      editedArgs?: Record<string, unknown>;
      note?: string;
    };
    if (body.decision !== "approved" && body.decision !== "rejected") {
      return reply.code(400).send({ error: "'decision' must be 'approved' or 'rejected'" });
    }
    try {
      const approval = commander.decideApproval(id, body.decision, {
        editedArgs: body.editedArgs,
        note: body.note,
      });
      return { ok: true, approval };
    } catch (err) {
      const e = sendError(err);
      return reply.code(e.statusCode).send({ error: e.error });
    }
  });

  // Register static Dashboard SPA fallback if built dist directory exists
  registerDashboardStatic(app, opts.staticDir);

  return {
    app,
    fleet,
    commander,
    close: async () => {
      clearInterval(wsHeartbeat);
      unsubBus();
      for (const client of wsClients) {
        try {
          client.socket.close();
        } catch {
          // ignore
        }
      }
      wsClients.clear();
      await app.close();
    },
  };
}
