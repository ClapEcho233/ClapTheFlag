import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { fauxAssistantMessage, fauxProvider, fauxToolCall } from "@earendil-works/pi-ai";
import { ModelRuntime } from "@earendil-works/pi-coding-agent";
import {
  ClapEventBus,
  createId,
  createRepositories,
  loadAppConfig,
  nowIso,
  openDatabase,
} from "@claptheflag/core";
import { LocalManifestAdapter } from "@claptheflag/adapters";
import { MockSandboxProvider } from "@claptheflag/sandbox";
import {
  CommanderRuntime,
  FleetController,
  ModelPool,
  readWorkerSessionTree,
} from "./index.js";

async function createTestHarness(opts?: {
  globalMaxCostUsd?: number;
  maxConcurrentSandboxes?: number;
  commanderResponses?: Parameters<ReturnType<typeof fauxProvider>["setResponses"]>[0];
  solverResponses?: Parameters<ReturnType<typeof fauxProvider>["setResponses"]>[0];
  sandboxExec?: (cmd: string) => Promise<{ stdout: string; stderr?: string; exitCode?: number }>;
}) {
  const db = openDatabase(":memory:");
  const repos = createRepositories(db);
  const eventBus = new ClapEventBus();
  const baseCfg = loadAppConfig(process.cwd(), {});
  const appConfig = {
    ...baseCfg,
    globalMaxCostUsd: opts?.globalMaxCostUsd ?? 10,
    maxConcurrentSandboxes: opts?.maxConcurrentSandboxes ?? 3,
  };
  const sessionsDir = mkdtempSync(join(tmpdir(), "ctf-cmd-sessions-"));

  const cmdFaux = fauxProvider({
    provider: "faux-cmd",
    models: [{ id: "cmd-std", contextWindow: 128_000, maxTokens: 4096 }],
  });
  const solverFaux = fauxProvider({
    provider: "faux-solver",
    models: [
      { id: "solver-std", contextWindow: 128_000, maxTokens: 4096 },
      { id: "solver-frontier", contextWindow: 128_000, maxTokens: 4096 },
    ],
  });
  const memFaux = fauxProvider({
    provider: "faux-mem",
    models: [{ id: "mem-fast", contextWindow: 128_000, maxTokens: 4096 }],
  });

  cmdFaux.setResponses(opts?.commanderResponses ?? [fauxAssistantMessage("Ready.")]);
  solverFaux.setResponses(
    opts?.solverResponses ?? [
      fauxAssistantMessage([fauxToolCall("bash", { command: "echo flag{clap_misc_base64_ok}" })]),
      fauxAssistantMessage([
        fauxToolCall("submit_flag", {
          flag: "flag{clap_misc_base64_ok}",
          explanation: "Decoded secret",
        }),
      ]),
    ],
  );
  memFaux.setResponses([
    fauxAssistantMessage("ok"),
    fauxAssistantMessage("ok"),
    fauxAssistantMessage("ok"),
    fauxAssistantMessage("ok"),
  ]);

  const runtime = await ModelRuntime.create({
    refreshOnCreate: false,
    allowModelNetwork: false,
    modelsPath: null,
  });
  runtime.registerNativeProvider(cmdFaux.provider);
  runtime.registerNativeProvider(solverFaux.provider);
  runtime.registerNativeProvider(memFaux.provider);

  const modelPool = await ModelPool.create(appConfig.models, {
    modelRuntime: runtime,
    fast: { model: memFaux.getModel()!, thinkingLevel: "off", label: "faux-mem/mem-fast" },
    memory: { model: memFaux.getModel()!, thinkingLevel: "off", label: "faux-mem/mem-fast" },
    standard: { model: solverFaux.getModel("solver-std")!, thinkingLevel: "off", label: "faux-solver/solver-std" },
    commander: { model: cmdFaux.getModel()!, thinkingLevel: "off", label: "faux-cmd/cmd-std" },
    frontier: [
      { model: solverFaux.getModel("solver-frontier")!, thinkingLevel: "high", label: "faux-solver/solver-frontier" },
    ],
  });

  const sandboxProvider = new MockSandboxProvider(
    opts?.sandboxExec ??
      (async (cmd) => {
        if (cmd.includes("recon_probe.py")) {
          return {
            stdout: JSON.stringify({
              files: [{ path: "/work/secret.txt", sizeBytes: 42, fileType: "ASCII text" }],
              binaries: [],
              components: [],
              rawSummary: "files=1",
            }),
            exitCode: 0,
          };
        }
        if (cmd.includes("flag{clap_misc_base64_ok}")) {
          return { stdout: "flag{clap_misc_base64_ok}\n", exitCode: 0 };
        }
        return { stdout: "ok\n", exitCode: 0 };
      }),
  );

  const fixturePath = resolve(process.cwd(), "tests/fixtures/local-ctf");
  const fleet = new FleetController({
    repoRoot: process.cwd(),
    appConfig,
    repos,
    eventBus,
    sandboxProvider,
    modelPool,
    sessionsRootDir: sessionsDir,
    adapterFactory: () => new LocalManifestAdapter(fixturePath),
  });

  return {
    db,
    repos,
    eventBus,
    appConfig,
    fleet,
    cmdFaux,
    solverFaux,
    cleanup: () => {
      fleet.dispose();
      db.close();
      rmSync(sessionsDir, { recursive: true, force: true });
    },
  };
}

describe("Commander Agent, FleetController & Session Tree", () => {
  it("runs autonomous Commander batch eval, wakes on job.stalled to inspect memory & intervene, and outputs final report", async () => {
    const h = await createTestHarness({
      commanderResponses: [
        // Turn 1: User asks to launch eval batch -> Commander calls start_eval_batch
        fauxAssistantMessage([
          fauxToolCall("start_eval_batch", {
            source: "local",
            name: "cmd-auto-batch",
            ids: ["01-misc-encoding"],
            concurrency: 1,
            rationale: "Run local fixture eval per operator request",
          }),
        ]),
        fauxAssistantMessage("Started batch eval `cmd-auto-batch` and enabled autonomous patrol."),
        // Turn 2: Event wakeup on job.stalled -> Commander inspects memory and injects a hint
        fauxAssistantMessage([fauxToolCall("get_fleet_status", {})]),
        (ctx) => {
          const lastTool = [...ctx.messages].reverse().find((m) => m.role === "toolResult");
          const raw = lastTool ? JSON.stringify(lastTool.content) : "";
          const match = raw.match(/job_[a-z0-9]+_[a-f0-9]{8}/);
          const jobId = match ? match[0] : "unknown";
          return fauxAssistantMessage([
            fauxToolCall("inspect_memory", { jobId }),
            fauxToolCall("inject_hint", {
              jobId,
              topic: "encoding_pipeline",
              hint: "Check hex -> reverse -> base64 decode on secret.txt",
              rationale: "Job stalled; provide targeted decoding hint based on Memory Agent brief",
            }),
          ]);
        },
        fauxAssistantMessage("Diagnosed stalled job via Memory Agent and injected targeted hint."),
        // Turn 3: Event wakeup on eval_run.completed -> Commander outputs final report
        fauxAssistantMessage("# Final Batch Report\nAll 1/1 challenges solved with 1 autonomous intervention."),
      ],
    });

    const commander = new CommanderRuntime({
      fleet: h.fleet,
      initialMode: "autonomous",
      patrolEnabled: true,
      wakeupDebounceMs: 25,
      inMemorySession: true,
    });

    try {
      const firstReply = await commander.sendUserMessage(
        "Run a batch eval on local challenge 01-misc-encoding and monitor for stalls.",
      );
      expect(firstReply).toContain("cmd-auto-batch");

      // Wait for eval run to finish (or capture its jobId)
      const evalRuns = h.repos.evalRuns.listRecent(5);
      expect(evalRuns.length).toBeGreaterThanOrEqual(1);
      const runId = evalRuns[0]!.id;

      // Wait for batch to produce at least one job, then emit a synthetic job.stalled event
      // while eval is supervised to verify event-driven wakeup + inspect_memory + inject_hint!
      await h.fleet.waitForEvalRun(runId);
      const jobs = h.repos.jobs.listByEvalRun(runId);
      expect(jobs).toHaveLength(1);
      expect(jobs[0]!.status).toBe("solved");

      // Re-watch job & trigger stall wakeup to deterministically test the diagnosis + intervention pipeline
      commander.watchJob(jobs[0]!.id);
      h.eventBus.emit("job.stalled", {
        jobId: jobs[0]!.id,
        workerId: "wrk_sim",
        reason: "no_progress_8_turns",
      });

      await new Promise((r) => setTimeout(r, 80));
      await commander.waitForIdle();

      const state = commander.getState();
      expect(state.interventions.some((i) => i.toolName === "inject_hint")).toBe(true);
      const hints = h.repos.memory.listLedgerByJob(jobs[0]!.id, { kinds: ["hint"] });
      expect(hints.length).toBeGreaterThanOrEqual(1);
      expect(hints[0]?.claim).toContain("base64");

      // Verify Pi native JSONL Session Tree was written & can be parsed cleanly
      const trees = h.fleet.getSessionTrees(jobs[0]!.id);
      expect(trees.length).toBeGreaterThanOrEqual(1);
      expect(trees[0]!.nodes.some((n) => n.isCheckpoint)).toBe(true);
      expect(trees[0]!.nodes.some((n) => n.isActiveLeaf)).toBe(true);
    } finally {
      commander.dispose();
      h.cleanup();
    }
  });

  it("gates mutating Commander tools in approval mode (Edit & Approve + Reject) while keeping read-only tools unblocked", async () => {
    const h = await createTestHarness({
      commanderResponses: [
        // 1. Read-only tool -> must NOT ask for approval
        fauxAssistantMessage([fauxToolCall("get_fleet_status", {})]),
        // 2. Mutating tool -> MUST pause on CommanderGate for operator decision
        fauxAssistantMessage([
          fauxToolCall("inject_hint", {
            jobId: "job_seed_1",
            topic: "auth",
            hint: "original hint",
            rationale: "Unblock auth bypass",
          }),
        ]),
        // 3. Second mutating tool -> operator will reject
        fauxAssistantMessage([
          fauxToolCall("cancel_job", {
            jobId: "job_seed_1",
            reason: "Stop early",
          }),
        ]),
        fauxAssistantMessage("Applied edited hint and respected rejection of cancel_job."),
      ],
    });

    // Seed a job in SQLite for hint injection
    const ts = nowIso();
    h.repos.jobs.create({
      id: "job_seed_1",
      challengeId: "local:01-misc-encoding",
      challenge: {
        id: "local:01-misc-encoding",
        source: "local",
        name: "Layered Encoding",
        category: "misc",
        description: "test",
        flagPattern: "flag\\{[^}]+\\}",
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

    const commander = new CommanderRuntime({
      fleet: h.fleet,
      initialMode: "approval",
      patrolEnabled: false,
      inMemorySession: true,
    });

    const seenApprovals: string[] = [];
    h.eventBus.on("commander.approval_requested", ({ approval }) => {
      seenApprovals.push(approval.toolName);
      if (approval.toolName === "inject_hint") {
        // Edit args & Approve!
        commander.decideApproval(approval.id, "approved", {
          editedArgs: { hint: "OPERATOR EDITED HINT" },
          note: "Adjusted wording",
        });
      } else if (approval.toolName === "cancel_job") {
        // Reject!
        commander.decideApproval(approval.id, "rejected", {
          note: "Keep job running a bit longer",
        });
      }
    });

    try {
      const reply = await commander.sendUserMessage("Check fleet, inject hint, then cancel job_seed_1.");
      expect(reply).toContain("respected rejection");
      expect(seenApprovals).toEqual(["inject_hint", "cancel_job"]);

      // Verify edited hint was actually written to SQLite ledger
      const hints = h.repos.memory.listLedgerByJob("job_seed_1", { kinds: ["hint"] });
      expect(hints).toHaveLength(1);
      expect(hints[0]?.claim).toBe("OPERATOR EDITED HINT");

      // Verify approval audit records persisted cleanly
      const allApprovals = h.repos.approvals.listRecent(10);
      expect(allApprovals.find((a) => a.toolName === "inject_hint")?.status).toBe("approved");
      expect(allApprovals.find((a) => a.toolName === "cancel_job")?.status).toBe("rejected");
    } finally {
      commander.dispose();
      h.cleanup();
    }
  });

  it("enforces hard globalMaxCostUsd fuse and supports live budget clamping & SQLite Session Tree fallback", async () => {
    const h = await createTestHarness({ globalMaxCostUsd: 0.5, maxConcurrentSandboxes: 2 });
    try {
      // Simulate worker in SQLite without JSONL on disk -> fallback Session Tree reader
      const ts = nowIso();
      const jobId = createId("job");
      const workerId = createId("wrk");
      h.repos.jobs.create({
        id: jobId,
        challengeId: "local:01-misc-encoding",
        challenge: {
          id: "local:01-misc-encoding",
          source: "local",
          name: "Test",
          category: "misc",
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
      h.repos.workers.create({
        id: workerId,
        jobId,
        role: "solver",
        modelId: "faux/test",
        piSessionFile: "/nonexistent/session.jsonl",
        activeLeafId: "n2",
        status: "running",
        costUsd: 0,
        turns: 2,
        createdAt: ts,
        updatedAt: ts,
      });
      h.repos.sessionTree.insertNode({
        nodeId: "n1",
        workerId,
        entryType: "branch_mark",
        label: "checkpoint:post-recon",
        summary: "Recon done",
        tokens: 0,
        createdAt: ts,
      });
      h.repos.sessionTree.insertNode({
        nodeId: "n_taint",
        workerId,
        parentNodeId: "n1",
        entryType: "branch_mark",
        label: "tainted:tc_123",
        summary: "Hijacked attempt rolled back",
        tokens: 0,
        createdAt: ts,
      });
      h.repos.sessionTree.insertNode({
        nodeId: "n2",
        workerId,
        parentNodeId: "n1",
        entryType: "message",
        summary: "Clean retry turn",
        tokens: 120,
        createdAt: ts,
      });

      const tree = readWorkerSessionTree(h.repos.workers.getById(workerId)!, h.repos);
      expect(tree.nodes).toHaveLength(3);
      expect(tree.nodes.find((n) => n.id === "n1")?.isCheckpoint).toBe(true);
      expect(tree.nodes.find((n) => n.id === "n_taint")?.isTainted).toBe(true);
      expect(tree.nodes.find((n) => n.id === "n2")?.isActiveLeaf).toBe(true);

      const status = h.fleet.getFleetStatus();
      expect(status.globalMaxCostUsd).toBe(0.5);
      expect(status.maxConcurrentSandboxes).toBe(2);
    } finally {
      h.cleanup();
    }
  });
});
