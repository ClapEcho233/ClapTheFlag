import { describe, expect, it } from "vitest";
import { resolve } from "node:path";
import {
  ClapEventBus,
  createId,
  createRepositories,
  interpolateEnv,
  loadAppConfig,
  nowIso,
  openDatabase,
} from "./index.js";

describe("@claptheflag/core", () => {
  it("generates prefixed sortable IDs", () => {
    const id = createId("tc");
    expect(id).toMatch(/^tc_[0-9a-z]+_[0-9a-f]{8}$/);
  });

  it("interpolates environment variables recursively and loads example configs", () => {
    const expanded = interpolateEnv(
      { url: "https://${HOST}/v1", nested: ["${TOKEN}"] },
      { HOST: "proxy.local", TOKEN: "sec123" },
    );
    expect(expanded).toEqual({ url: "https://proxy.local/v1", nested: ["sec123"] });

    const repoRoot = resolve(process.cwd());
    const appCfg = loadAppConfig(repoRoot, {
      CLAPTHEFLAG_MODELS_CONFIG: "./config/models.example.yaml",
      CLAPTHEFLAG_SANDBOX_CONFIG: "./config/sandbox.example.yaml",
    });
    expect(appCfg.models.tiers.standard.provider).toBe("anthropic");
    expect(appCfg.models.tiers.memory.provider).toBe("google");
    expect(appCfg.sandbox.platform).toBe("linux/amd64");
    expect(appCfg.sandbox.images["ctf-base"]).toContain("ctf-base");
  });

  it("initializes all SQLite tables, FTS5 tool_traces search, ledger & guardrails", () => {
    const db = openDatabase(":memory:");
    const repos = createRepositories(db);
    const ts = nowIso();

    const evalId = createId("run");
    repos.evalRuns.create({
      id: evalId,
      name: "smoke",
      source: "local",
      strategyMode: "progressive",
      configJson: "{}",
      status: "running",
      startedAt: ts,
    });

    const jobId = createId("job");
    repos.jobs.create({
      id: jobId,
      evalRunId: evalId,
      challengeId: "local:demo",
      challenge: {
        id: "local:demo",
        source: "local",
        name: "demo",
        category: "pwn",
        description: "test challenge",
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

    const workerId = createId("wrk");
    repos.workers.create({
      id: workerId,
      jobId,
      role: "solver",
      modelId: "faux/test",
      piSessionFile: "/tmp/s.jsonl",
      status: "running",
      costUsd: 0,
      turns: 0,
      createdAt: ts,
      updatedAt: ts,
    });

    const traceId = createId("tc");
    repos.toolTraces.insert({
      id: traceId,
      jobId,
      workerId,
      turnIndex: 1,
      toolName: "bash",
      argsJson: JSON.stringify({ command: "checksec --file=/work/vuln" }),
      rawOutput: "Arch: amd64-64-little\nRELRO: Full RELRO\nStack: Canary found\nNX: NX enabled\nPIE: PIE enabled",
      exitCode: 0,
      durationMs: 42,
      signalScore: 5,
      injectionRisk: "none",
      createdAt: ts,
    });

    expect(repos.toolTraces.countUncurated(jobId)).toBe(1);
    const hits = repos.toolTraces.searchFts(jobId, "Canary RELRO");
    expect(hits).toHaveLength(1);
    expect(hits[0]?.id).toBe(traceId);

    repos.toolTraces.markCurated([traceId]);
    expect(repos.toolTraces.countUncurated(jobId)).toBe(0);

    const ledgerId = createId("mem");
    repos.memory.upsertLedger({
      id: ledgerId,
      jobId,
      scope: "shared_ground_truth",
      epistemicStatus: "observed",
      kind: "environment",
      topic: "binary_protections",
      claim: "vuln has Full RELRO, Canary, NX, and PIE enabled",
      citations: [{ traceId, exactQuote: "Stack: Canary found" }],
      sourceWorkerId: workerId,
      revision: 1,
      createdAt: ts,
      updatedAt: ts,
    });
    expect(repos.memory.listLedgerByJob(jobId, { statuses: ["observed"] })).toHaveLength(1);

    repos.guardrails.insert({
      jobId,
      workerId,
      traceId,
      category: "cmd_hallucination",
      severity: "block",
      summary: "Blocked bare gdb in bash",
      detailJson: "{}",
      createdAt: ts,
    });
    expect(repos.guardrails.countByCategory(jobId)).toEqual({ cmd_hallucination: 1 });

    repos.jobs.addCost(jobId, { costUsd: 0.12, memoryCostUsd: 0.02, inputTokens: 1000, outputTokens: 200 });
    const updatedJob = repos.jobs.getById(jobId);
    expect(updatedJob?.totalCostUsd).toBeCloseTo(0.12);
    expect(updatedJob?.memoryCostUsd).toBeCloseTo(0.02);

    db.close();
  });

  it("emits typed events via ClapEventBus", () => {
    const bus = new ClapEventBus();
    const seen: string[] = [];
    const unsub = bus.on("job.status", (p) => seen.push(`${p.jobId}:${p.status}`));
    bus.onAny((e) => seen.push(e.type));

    bus.emit("job.status", { jobId: "job_1", status: "recon" });
    unsub();
    bus.emit("job.status", { jobId: "job_1", status: "solving" });

    expect(seen).toEqual(["job_1:recon", "job.status", "job.status"]);
  });
});
