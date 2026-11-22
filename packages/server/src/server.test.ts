import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  ClapEventBus,
  createId,
  createRepositories,
  loadAppConfig,
  nowIso,
  openDatabase,
} from "@claptheflag/core";
import {
  CommanderRuntime,
  fauxAssistantMessage,
  fauxProvider,
  fauxToolCall,
  FleetController,
  ModelPool,
  ModelRuntime,
} from "@claptheflag/orchestrator";
import { createClapServer } from "./index.js";

async function buildTestServer(commanderResponses?: Parameters<ReturnType<typeof fauxProvider>["setResponses"]>[0]) {
  const db = openDatabase(":memory:");
  const repos = createRepositories(db);
  const eventBus = new ClapEventBus();
  const appConfig = loadAppConfig(process.cwd(), {});
  const sessionsDir = mkdtempSync(join(tmpdir(), "ctf-srv-test-"));

  const cmdFaux = fauxProvider({
    provider: "faux-cmd",
    models: [{ id: "cmd-std", contextWindow: 128_000, maxTokens: 4096 }],
  });
  const memFaux = fauxProvider({
    provider: "faux-mem",
    models: [{ id: "mem-fast", contextWindow: 128_000, maxTokens: 4096 }],
  });
  cmdFaux.setResponses(commanderResponses ?? [fauxAssistantMessage("Commander online.")]);
  memFaux.setResponses([fauxAssistantMessage("Answer from Memory Agent (#tc_seed_1): port is 8080.")]);

  const runtime = await ModelRuntime.create({
    refreshOnCreate: false,
    allowModelNetwork: false,
    modelsPath: null,
  });
  runtime.registerNativeProvider(cmdFaux.provider);
  runtime.registerNativeProvider(memFaux.provider);

  const modelPool = await ModelPool.create(appConfig.models, {
    modelRuntime: runtime,
    fast: { model: memFaux.getModel()!, thinkingLevel: "off", label: "faux-mem/mem-fast" },
    memory: { model: memFaux.getModel()!, thinkingLevel: "off", label: "faux-mem/mem-fast" },
    standard: { model: cmdFaux.getModel()!, thinkingLevel: "off", label: "faux-cmd/cmd-std" },
    commander: { model: cmdFaux.getModel()!, thinkingLevel: "off", label: "faux-cmd/cmd-std" },
    frontier: [{ model: cmdFaux.getModel()!, thinkingLevel: "high", label: "faux-cmd/cmd-std" }],
  });

  // Minimal mock sandbox provider implementing required interface
  const mockSandboxProvider = {
    ping: async () => ({ ok: true, detail: "mock-docker" }),
    hasImage: async () => true,
    create: async () => {
      throw new Error("not used in REST unit test");
    },
  };

  const fleet = new FleetController({
    repoRoot: resolve(process.cwd()),
    appConfig,
    repos,
    eventBus,
    sandboxProvider: mockSandboxProvider as any,
    modelPool,
    sessionsRootDir: sessionsDir,
  });

  const commander = new CommanderRuntime({
    fleet,
    initialMode: "autonomous",
    patrolEnabled: false,
    inMemorySession: true,
  });

  const server = await createClapServer({ fleet, commander });

  return {
    db,
    repos,
    eventBus,
    fleet,
    commander,
    server,
    cleanup: async () => {
      commander.dispose();
      fleet.dispose();
      await server.close();
      db.close();
      rmSync(sessionsDir, { recursive: true, force: true });
    },
  };
}

describe("@claptheflag/server REST + WebSocket Control Plane", () => {
  it("serves fleet status, challenges, job inspector, trace citations, memory controls, and eval diff", async () => {
    const h = await buildTestServer();
    try {
      const ts = nowIso();
      const runA = createId("run");
      const runB = createId("run");
      h.repos.evalRuns.create({
        id: runA,
        name: "baseline-a",
        source: "local",
        strategyMode: "progressive",
        configJson: "{}",
        status: "completed",
        startedAt: ts,
        finishedAt: ts,
      });
      h.repos.evalRuns.create({
        id: runB,
        name: "candidate-b",
        source: "local",
        strategyMode: "racing",
        configJson: "{}",
        status: "completed",
        startedAt: ts,
        finishedAt: ts,
      });

      const jobA = createId("job");
      const jobB = createId("job");
      const spec = {
        id: "local:01-misc-encoding",
        source: "local" as const,
        name: "Layered Encoding",
        category: "misc" as const,
        description: "Decode secret.txt",
        flagPattern: "flag\\{[^}]+\\}",
        metadata: {},
      };
      h.repos.jobs.create({
        id: jobA,
        evalRunId: runA,
        challengeId: spec.id,
        challenge: spec,
        strategyMode: "progressive",
        status: "failed",
        totalCostUsd: 0.25,
        memoryCostUsd: 0.03,
        totalInputTokens: 1000,
        totalOutputTokens: 200,
        durationMs: 20_000,
        failureReason: "timeout",
        createdAt: ts,
        updatedAt: ts,
      });
      h.repos.jobs.create({
        id: jobB,
        evalRunId: runB,
        challengeId: spec.id,
        challenge: spec,
        strategyMode: "racing",
        status: "solved",
        acceptedFlag: "flag{clap_misc_base64_ok}",
        totalCostUsd: 0.18,
        memoryCostUsd: 0.02,
        totalInputTokens: 800,
        totalOutputTokens: 150,
        durationMs: 12_000,
        createdAt: ts,
        updatedAt: ts,
      });

      const workerId = createId("wrk");
      h.repos.workers.create({
        id: workerId,
        jobId: jobB,
        role: "solver",
        modelId: "faux/test",
        piSessionFile: "/nonexistent/file.jsonl",
        status: "completed",
        costUsd: 0.16,
        turns: 3,
        createdAt: ts,
        updatedAt: ts,
      });
      h.repos.toolTraces.insert({
        id: "tc_seed_1",
        jobId: jobB,
        workerId,
        turnIndex: 1,
        toolName: "bash",
        argsJson: JSON.stringify({ command: "ss -tlnp" }),
        rawOutput: "LISTEN 0 128 0.0.0.0:8080",
        exitCode: 0,
        durationMs: 12,
        signalScore: 5,
        injectionRisk: "none",
        createdAt: ts,
      });
      h.repos.memory.upsertLedger({
        id: "mem_seed_1",
        jobId: jobB,
        scope: "shared_ground_truth",
        epistemicStatus: "observed",
        kind: "environment",
        topic: "listening_port",
        claim: "Service listens on TCP port 8080",
        citations: [{ traceId: "tc_seed_1", exactQuote: "0.0.0.0:8080" }],
        revision: 1,
        createdAt: ts,
        updatedAt: ts,
      });

      // 1. Health & Fleet
      const healthRes = await h.server.app.inject({ method: "GET", url: "/api/health?checkDocker=true" });
      expect(healthRes.statusCode).toBe(200);
      expect(healthRes.json().docker.ok).toBe(true);

      const fleetRes = await h.server.app.inject({ method: "GET", url: "/api/fleet" });
      expect(fleetRes.statusCode).toBe(200);
      expect(fleetRes.json().recentRuns).toHaveLength(2);
      expect(fleetRes.json().recentJobs).toHaveLength(2);

      // 2. Challenges discovery
      const chalRes = await h.server.app.inject({ method: "GET", url: "/api/challenges?source=local" });
      expect(chalRes.statusCode).toBe(200);
      expect(chalRes.json().challenges.length).toBeGreaterThanOrEqual(5);

      // 3. Job detail & Trace citation jump
      const jobRes = await h.server.app.inject({ method: "GET", url: `/api/jobs/${jobB}` });
      expect(jobRes.statusCode).toBe(200);
      expect(jobRes.json().ledger).toHaveLength(1);

      const traceRes = await h.server.app.inject({
        method: "GET",
        url: `/api/jobs/${jobB}/traces/tc_seed_1`,
      });
      expect(traceRes.statusCode).toBe(200);
      expect(traceRes.json().trace.rawOutput).toContain("0.0.0.0:8080");

      // 4. Memory interactive endpoints (hint, contest, ask)
      const hintRes = await h.server.app.inject({
        method: "POST",
        url: `/api/jobs/${jobB}/memory/hint`,
        payload: { topic: "crypto", claim: "Try single-byte XOR" },
      });
      expect(hintRes.statusCode).toBe(200);
      expect(hintRes.json().entry.kind).toBe("hint");

      const contestRes = await h.server.app.inject({
        method: "POST",
        url: `/api/jobs/${jobB}/memory/ledger/mem_seed_1/contest`,
        payload: { reason: "Port changed after restart" },
      });
      expect(contestRes.statusCode).toBe(200);
      expect(contestRes.json().entry.epistemicStatus).toBe("contested");

      const askRes = await h.server.app.inject({
        method: "POST",
        url: `/api/jobs/${jobB}/memory/ask`,
        payload: { question: "What port is listening?" },
      });
      expect(askRes.statusCode).toBe(200);
      expect(askRes.json().answer).toContain("8080");

      // 5. Eval diff
      const diffRes = await h.server.app.inject({
        method: "GET",
        url: `/api/eval-runs/diff?runA=${runA}&runB=${runB}`,
      });
      expect(diffRes.statusCode).toBe(200);
      expect(diffRes.json().diff.newlySolved).toHaveLength(1);
      expect(diffRes.json().markdown).toContain("Newly Solved");
    } finally {
      await h.cleanup();
    }
  });

  it("streams live ClapEventBus envelopes over /ws and executes Commander approval flow over REST", async () => {
    const h = await buildTestServer([
      fauxAssistantMessage([
        fauxToolCall("inject_hint", {
          jobId: "job_ws_1",
          topic: "ws_test",
          hint: "Try SQLi in username",
          rationale: "Need hint",
        }),
      ]),
      fauxAssistantMessage("Hint approved and injected."),
    ]);

    const ts = nowIso();
    h.repos.jobs.create({
      id: "job_ws_1",
      challengeId: "local:01-misc-encoding",
      challenge: {
        id: "local:01-misc-encoding",
        source: "local",
        name: "WS Test",
        category: "web",
        description: "d",
        flagPattern: "flag\\{.+\\}",
        metadata: {},
      },
      strategyMode: "progressive",
      status: "solving",
      totalCostUsd: 0,
      memoryCostUsd: 0,
      totalInputTokens: 0,
      totalOutputTokens: 0,
      durationMs: 0,
      createdAt: ts,
      updatedAt: ts,
    });

    await h.server.app.listen({ host: "127.0.0.1", port: 0 });
    const addr = h.server.app.server.address();
    const port = typeof addr === "object" && addr ? addr.port : 0;

    try {
      // Switch Commander to approval mode via REST
      const modeRes = await h.server.app.inject({
        method: "POST",
        url: "/api/commander/mode",
        payload: { mode: "approval", patrolEnabled: false },
      });
      expect(modeRes.statusCode).toBe(200);
      expect(modeRes.json().mode).toBe("approval");

      // Connect real Node 22 native WebSocket client
      const receivedEvents: Array<{ type: string; payload?: any }> = [];
      const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`);
      await new Promise<void>((resolveOpen, rejectOpen) => {
        ws.addEventListener("open", () => resolveOpen(), { once: true });
        ws.addEventListener("error", (e) => rejectOpen(e), { once: true });
      });
      ws.addEventListener("message", (ev) => {
        receivedEvents.push(JSON.parse(String(ev.data)));
      });

      // Trigger Commander message asynchronously -> will pause on approval
      const msgRes = await h.server.app.inject({
        method: "POST",
        url: "/api/commander/message",
        payload: { message: "Inject SQLi hint to job_ws_1" },
      });
      expect(msgRes.statusCode).toBe(202);

      // Poll briefly for pending approval card to arrive via WS / REST
      let pendingId = "";
      for (let i = 0; i < 40; i++) {
        const apvRes = await h.server.app.inject({ method: "GET", url: "/api/commander/approvals" });
        const pending = apvRes.json().pending as Array<{ id: string }>;
        if (pending.length > 0) {
          pendingId = pending[0]!.id;
          break;
        }
        await new Promise((r) => setTimeout(r, 25));
      }
      expect(pendingId).toBeTruthy();

      // Approve via REST!
      const decRes = await h.server.app.inject({
        method: "POST",
        url: `/api/commander/approvals/${pendingId}/decide`,
        payload: { decision: "approved", note: "LGTM" },
      });
      expect(decRes.statusCode).toBe(200);
      expect(decRes.json().approval.status).toBe("approved");

      await h.commander.waitForIdle();
      await new Promise((r) => setTimeout(r, 50));

      expect(receivedEvents.some((e) => e.type === "commander.approval_requested")).toBe(true);
      expect(receivedEvents.some((e) => e.type === "commander.approval_decided")).toBe(true);
      expect(receivedEvents.some((e) => e.type === "commander.message")).toBe(true);

      const hints = h.repos.memory.listLedgerByJob("job_ws_1", { kinds: ["hint"] });
      expect(hints).toHaveLength(1);

      ws.close();
    } finally {
      await h.cleanup();
    }
  });
});
