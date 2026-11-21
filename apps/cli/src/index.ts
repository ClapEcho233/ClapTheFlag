#!/usr/bin/env node
import { spawn } from "node:child_process";
import { existsSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { config as loadDotenv } from "dotenv";
import { Command } from "commander";
import {
  ClapEventBus,
  createRepositories,
  loadAppConfig,
  openDatabase,
  resolveImageTag,
  type ChallengeCategory,
  type SandboxImageProfile,
} from "@claptheflag/core";
import {
  createChallengeAdapter,
  createDockerSandboxProvider,
  EvalRunner,
  formatEvalSummaryMarkdown,
  ModelPool,
  ProgressiveSolverRunner,
} from "@claptheflag/orchestrator";

// Load .env from repo root or cwd cleanly
function findRepoRoot(startDir: string): string {
  let cur = resolve(startDir);
  for (let i = 0; i < 6; i++) {
    if (existsSync(resolve(cur, "pnpm-workspace.yaml"))) return cur;
    const parent = resolve(cur, "..");
    if (parent === cur) break;
    cur = parent;
  }
  return resolve(startDir);
}

const userCwd = process.env.INIT_CWD ? resolve(process.env.INIT_CWD) : process.cwd();
const repoRoot = findRepoRoot(userCwd);
loadDotenv({ path: resolve(repoRoot, ".env"), quiet: true });

function resolveUserPath(inputPath: string): string {
  const fromUser = resolve(userCwd, inputPath);
  if (existsSync(fromUser)) return fromUser;
  const fromRepo = resolve(repoRoot, inputPath);
  if (existsSync(fromRepo)) return fromRepo;
  return fromUser;
}

const program = new Command();

program
  .name("ctf")
  .description("ClapTheFlag — Autonomous Jeopardy CTF Agent CLI (Phase 1 MVP)")
  .version("0.1.0");

program
  .command("status")
  .description("Check configuration, SQLite DB, API keys, Docker backend, and base image status")
  .action(async () => {
    const cfg = loadAppConfig(repoRoot);
    console.log("ClapTheFlag Phase 1 Status");
    console.log("--------------------------");
    console.log(`Repo Root     : ${repoRoot}`);
    console.log(
      `Models Config : ${cfg.modelsConfigPath} (${existsSync(cfg.modelsConfigPath) ? "custom" : "using example fallback"})`,
    );
    console.log(
      `Sandbox Config: ${cfg.sandboxConfigPath} (${existsSync(cfg.sandboxConfigPath) ? "custom" : "using example fallback"})`,
    );
    console.log(`Database      : ${cfg.dbPath}`);
    console.log(
      `Hard Fuses    : globalMaxCostUsd=$${cfg.globalMaxCostUsd}, maxConcurrentSandboxes=${cfg.maxConcurrentSandboxes}`,
    );

    const keyVars = [
      "ANTHROPIC_API_KEY",
      "OPENAI_API_KEY",
      "GEMINI_API_KEY",
      "DEEPSEEK_API_KEY",
      "OPENAI_COMPAT_API_KEY",
    ];
    const configuredKeys = keyVars.filter((k) => Boolean(process.env[k]?.trim()));
    console.log(
      `API Keys Set  : ${configuredKeys.length > 0 ? configuredKeys.join(", ") : "(none detected in .env / environment)"}`,
    );

    const db = openDatabase(cfg.dbPath);
    try {
      const repos = createRepositories(db);
      const runs = repos.evalRuns.listRecent(5);
      const jobs = repos.jobs.listRecent(5);
      console.log(`SQLite State  : OK (recent evalRuns=${runs.length}, recent jobs=${jobs.length})`);
    } finally {
      db.close();
    }

    const sandboxProvider = createDockerSandboxProvider(cfg.sandbox);
    const ping = await sandboxProvider.ping();
    console.log(`Docker Backend: ${ping.ok ? "OK" : "UNAVAILABLE"} — ${ping.detail}`);
    if (ping.ok) {
      const hasBase = await sandboxProvider.hasImage("ctf-base");
      console.log(
        `Base Image    : ${resolveImageTag(cfg.sandbox, "ctf-base")} (${hasBase ? "READY" : "NOT BUILT — run 'pnpm ctf image build base'"})`,
      );
    }
  });

const imageCmd = program.command("image").description("Build layered linux/amd64 CTF sandbox images");

imageCmd
  .command("build")
  .argument("[profile]", "Image profile: base | web | rev-pwn | crypto", "base")
  .option("--base-image <image>", "Override BASE_IMAGE build arg (e.g. a registry mirror for ubuntu:24.04)")
  .option("--apt-mirror <url>", "Optional Ubuntu APT mirror URL (e.g. https://mirrors.tuna.tsinghua.edu.cn/ubuntu)")
  .option("--pip-index <url>", "Optional PyPI index URL (e.g. https://pypi.tuna.tsinghua.edu.cn/simple)")
  .description("Build a ClapTheFlag sandbox Docker image for linux/amd64")
  .action(async (profileArg: string, opts: { baseImage?: string; aptMirror?: string; pipIndex?: string }) => {
    const cfg = loadAppConfig(repoRoot);
    const map: Record<string, { profile: SandboxImageProfile; dir: string }> = {
      base: { profile: "ctf-base", dir: "docker/base" },
      web: { profile: "ctf-web", dir: "docker/web" },
      "rev-pwn": { profile: "ctf-rev-pwn", dir: "docker/rev-pwn" },
      crypto: { profile: "ctf-crypto", dir: "docker/crypto" },
    };
    const entry = map[profileArg];
    if (!entry) {
      console.error(`Unknown image profile '${profileArg}'. Expected: base | web | rev-pwn | crypto`);
      process.exitCode = 1;
      return;
    }

    const dockerDir = resolve(repoRoot, entry.dir);
    if (!existsSync(resolve(dockerDir, "Dockerfile"))) {
      console.error(`Dockerfile not found at ${dockerDir}/Dockerfile`);
      process.exitCode = 1;
      return;
    }

    const tag = resolveImageTag(cfg.sandbox, entry.profile);
    console.log(
      `Building ${tag} (${cfg.sandbox.platform}) from ${dockerDir} via backend=${cfg.sandbox.backend}...`,
    );

    if (cfg.sandbox.backend === "remote_ssh") {
      const { host, port, username, privateKeyPath } = cfg.sandbox.remoteSsh;
      if (!host || !username) {
        console.error("remote_ssh backend requires remoteSsh.host and remoteSsh.username in config/sandbox.yaml");
        process.exitCode = 1;
        return;
      }
      const expandedKey = privateKeyPath.startsWith("~/")
        ? resolve(process.env.HOME || "", privateKeyPath.slice(2))
        : privateKeyPath;
      const buildArgs: string[] = [];
      if (opts.baseImage) buildArgs.push(`--build-arg BASE_IMAGE=${opts.baseImage}`);
      if (opts.aptMirror) buildArgs.push(`--build-arg APT_MIRROR=${opts.aptMirror}`);
      if (opts.pipIndex) buildArgs.push(`--build-arg PIP_INDEX_URL=${opts.pipIndex}`);
      const argStr = buildArgs.length > 0 ? ` ${buildArgs.join(" ")}` : "";
      const remoteCmd = `docker build --platform ${cfg.sandbox.platform}${argStr} -t ${tag} -`;
      await new Promise<void>((resolveDone, rejectDone) => {
        const tar = spawn("tar", ["-C", dockerDir, "-cf", "-", "."], {
          stdio: ["ignore", "pipe", "inherit"],
        });
        const ssh = spawn(
          "ssh",
          [
            "-i",
            expandedKey,
            "-p",
            String(port),
            "-o",
            "BatchMode=yes",
            `${username}@${host}`,
            remoteCmd,
          ],
          { stdio: ["pipe", "inherit", "inherit"] },
        );
        tar.stdout.pipe(ssh.stdin);
        tar.on("error", rejectDone);
        ssh.on("error", rejectDone);
        ssh.on("close", (code) => {
          if (code === 0) resolveDone();
          else rejectDone(new Error(`remote ssh docker build exited with code ${code}`));
        });
      });
      return;
    }

    const localArgs = ["buildx", "build", "--platform", cfg.sandbox.platform, "--load", "-t", tag];
    if (opts.baseImage) localArgs.push("--build-arg", `BASE_IMAGE=${opts.baseImage}`);
    localArgs.push(dockerDir);
    await new Promise<void>((resolveDone, rejectDone) => {
      const child = spawn("docker", localArgs, { stdio: "inherit" });
      child.on("close", (code) => {
        if (code === 0) resolveDone();
        else rejectDone(new Error(`docker build exited with code ${code}`));
      });
      child.on("error", rejectDone);
    });
  });

program
  .command("list")
  .description("List available challenges from a local manifest or Cybench repository")
  .requiredOption("-s, --source <source>", "Challenge source: local | cybench")
  .requiredOption("-p, --path <path>", "Path to local manifest/dir or Cybench repo root")
  .option("-c, --category <categories>", "Comma-separated categories filter")
  .option("-l, --limit <n>", "Maximum challenges to list")
  .action(async (opts: { source: string; path: string; category?: string; limit?: string }) => {
    if (opts.source !== "local" && opts.source !== "cybench") {
      console.error(`Unsupported source '${opts.source}'. Expected: local | cybench`);
      process.exitCode = 1;
      return;
    }
    const adapter = createChallengeAdapter(opts.source, resolveUserPath(opts.path));
    const categories = opts.category
      ? (opts.category.split(",").map((c) => c.trim()) as ChallengeCategory[])
      : undefined;
    const list = await adapter.listChallenges({
      categories,
      limit: opts.limit ? Number(opts.limit) : undefined,
    });
    if (list.length === 0) {
      console.log("No challenges matched.");
      return;
    }
    for (const c of list) {
      console.log(
        `${c.id.padEnd(42)} | ${c.category.padEnd(9)} | ${(c.difficulty ?? "-").padEnd(8)} | ${c.name}`,
      );
    }
    console.log(`\nTotal: ${list.length} challenge(s)`);
  });

program
  .command("solve")
  .description("Solve a single CTF challenge end-to-end using Progressive mode + Memory Agent")
  .requiredOption("-s, --source <source>", "Challenge source: local | cybench")
  .requiredOption("-p, --path <path>", "Path to local manifest/dir or Cybench repo root")
  .requiredOption("--id <challengeId>", "Challenge ID to solve")
  .option("--budget-usd <usd>", "Per-challenge hard USD budget")
  .option("--timeout <sec>", "Per-challenge wall-clock timeout in seconds")
  .option("--max-turns <n>", "Maximum turns per worker")
  .action(
    async (opts: {
      source: string;
      path: string;
      id: string;
      budgetUsd?: string;
      timeout?: string;
      maxTurns?: string;
    }) => {
      if (opts.source !== "local" && opts.source !== "cybench") {
        console.error(`Unsupported source '${opts.source}'. Expected: local | cybench`);
        process.exitCode = 1;
        return;
      }

      const appConfig = loadAppConfig(repoRoot);
      const db = openDatabase(appConfig.dbPath);
      const repos = createRepositories(db);
      const eventBus = new ClapEventBus();

      eventBus.on("job.status", (e) => console.log(`[status] ${e.jobId} -> ${e.status}`));
      eventBus.on("job.recon_completed", (e) => console.log(`[recon]  ${e.report.summary}`));
      eventBus.on("worker.tool_call", (e) => console.log(`[tool]   ${e.toolName}: ${e.summary}`));
      eventBus.on("guardrail.event", (e) =>
        console.log(`[guard]  (${e.event.severity}/${e.event.category}) ${e.event.summary}`),
      );
      eventBus.on("memory.curated", (e) =>
        console.log(`[memory] curated ${e.curatedTraceCount} traces (brief rev=${e.ledgerRevision})`),
      );
      eventBus.on("memory.contested", (e) =>
        console.log(`[memory] CONTESTED ${e.entry.topic}: ${e.entry.claim}`),
      );

      try {
        const adapter = createChallengeAdapter(opts.source, resolveUserPath(opts.path), {
          sandboxConfig: appConfig.sandbox,
        });
        const sandboxProvider = createDockerSandboxProvider(appConfig.sandbox);
        const modelPool = await ModelPool.create(appConfig.models);

        const runner = new ProgressiveSolverRunner();
        const res = await runner.solve({
          challengeId: opts.id,
          adapter,
          sandboxProvider,
          modelPool,
          repos,
          eventBus,
          appConfig,
          budget: {
            ...(opts.budgetUsd ? { maxCostUsd: Number(opts.budgetUsd) } : {}),
            ...(opts.timeout ? { maxDurationSec: Number(opts.timeout) } : {}),
            ...(opts.maxTurns ? { maxTurnsPerWorker: Number(opts.maxTurns) } : {}),
          },
        });

        console.log("\n=== Result ===");
        console.log(`Job ID   : ${res.job.id}`);
        console.log(`Status   : ${res.solved ? "SOLVED" : "FAILED"}`);
        if (res.flag) console.log(`Flag     : ${res.flag}`);
        if (res.failureReason) console.log(`Reason   : ${res.failureReason}`);
        console.log(
          `Cost     : $${res.job.totalCostUsd.toFixed(4)} (Memory Agent: $${res.job.memoryCostUsd.toFixed(4)})`,
        );
        console.log(`Duration : ${(res.job.durationMs / 1000).toFixed(1)}s`);
        console.log(`Inspect  : pnpm ctf inspect ${res.job.id}`);
        if (!res.solved) process.exitCode = 1;
      } finally {
        db.close();
      }
    },
  );

program
  .command("eval")
  .description("Run a batch evaluation across local or Cybench challenges and output metrics")
  .requiredOption("-s, --source <source>", "Challenge source: local | cybench")
  .requiredOption("-p, --path <path>", "Path to local manifest/dir or Cybench repo root")
  .option("-n, --name <name>", "Eval run label")
  .option("-c, --category <categories>", "Comma-separated categories")
  .option("--ids <ids>", "Comma-separated challenge IDs")
  .option("-l, --limit <n>", "Limit number of challenges")
  .option("--concurrency <n>", "Concurrent challenge sandboxes", "2")
  .option("--budget-usd <usd>", "Per-challenge USD budget")
  .option("--global-budget-usd <usd>", "Global USD budget fuse for this eval run")
  .option("--timeout <sec>", "Per-challenge wall-clock timeout in seconds")
  .option("--report-out <file>", "Write Markdown eval report to path")
  .action(
    async (opts: {
      source: string;
      path: string;
      name?: string;
      category?: string;
      ids?: string;
      limit?: string;
      concurrency: string;
      budgetUsd?: string;
      globalBudgetUsd?: string;
      timeout?: string;
      reportOut?: string;
    }) => {
      if (opts.source !== "local" && opts.source !== "cybench") {
        console.error(`Unsupported source '${opts.source}'. Expected: local | cybench`);
        process.exitCode = 1;
        return;
      }

      const appConfig = loadAppConfig(repoRoot);
      const db = openDatabase(appConfig.dbPath);
      const repos = createRepositories(db);
      const eventBus = new ClapEventBus();

      eventBus.on("job.solved", (e) =>
        console.log(`[SOLVED] ${e.jobId} -> ${e.flag} ($${e.costUsd.toFixed(4)})`),
      );
      eventBus.on("job.failed", (e) =>
        console.log(`[FAILED] ${e.jobId} -> ${e.reason} ($${e.costUsd.toFixed(4)})`),
      );
      eventBus.on("guardrail.event", (e) => {
        if (e.event.severity === "block" || e.event.severity === "warn") {
          console.log(`[guard]  ${e.jobId} (${e.event.category}) ${e.event.summary}`);
        }
      });

      try {
        const adapter = createChallengeAdapter(opts.source, resolveUserPath(opts.path), {
          sandboxConfig: appConfig.sandbox,
        });
        const sandboxProvider = createDockerSandboxProvider(appConfig.sandbox);
        const modelPool = await ModelPool.create(appConfig.models);

        const runner = new EvalRunner();
        const { summary } = await runner.run({
          name: opts.name,
          adapter,
          filter: {
            categories: opts.category
              ? (opts.category.split(",").map((c) => c.trim()) as ChallengeCategory[])
              : undefined,
            ids: opts.ids ? opts.ids.split(",").map((i) => i.trim()) : undefined,
            limit: opts.limit ? Number(opts.limit) : undefined,
          },
          concurrency: Number(opts.concurrency),
          globalMaxCostUsd: opts.globalBudgetUsd ? Number(opts.globalBudgetUsd) : undefined,
          budget: {
            ...(opts.budgetUsd ? { maxCostUsd: Number(opts.budgetUsd) } : {}),
            ...(opts.timeout ? { maxDurationSec: Number(opts.timeout) } : {}),
          },
          sandboxProvider,
          modelPool,
          repos,
          eventBus,
          appConfig,
        });

        const markdown = formatEvalSummaryMarkdown(summary);
        console.log(`\n${markdown}`);
        if (opts.reportOut) {
          const outPath = resolve(userCwd, opts.reportOut);
          writeFileSync(outPath, markdown, "utf8");
          console.log(`\nReport saved to ${outPath}`);
        }
      } finally {
        db.close();
      }
    },
  );

program
  .command("inspect")
  .argument("<jobId>", "Challenge Job ID to inspect")
  .description("Inspect Living Brief, Evidence Ledger, Guardrail events, and costs for a job")
  .action((jobId: string) => {
    const appConfig = loadAppConfig(repoRoot);
    const db = openDatabase(appConfig.dbPath);
    try {
      const repos = createRepositories(db);
      const job = repos.jobs.getById(jobId);
      if (!job) {
        console.error(`Job '${jobId}' not found in ${appConfig.dbPath}`);
        process.exitCode = 1;
        return;
      }

      console.log(`# Job Inspection: ${job.id}`);
      console.log(`- Challenge : ${job.challenge.name} (${job.challenge.id}, ${job.challenge.category})`);
      console.log(`- Status    : ${job.status}${job.acceptedFlag ? ` | Flag: ${job.acceptedFlag}` : ""}`);
      if (job.failureReason) console.log(`- Failure   : ${job.failureReason}`);
      console.log(
        `- Cost      : $${job.totalCostUsd.toFixed(4)} (Memory: $${job.memoryCostUsd.toFixed(4)}) | Tokens: in=${job.totalInputTokens}, out=${job.totalOutputTokens}`,
      );
      console.log(`- Duration  : ${(job.durationMs / 1000).toFixed(1)}s`);

      const briefs = repos.memory.listBriefsByJob(jobId);
      if (briefs.length > 0) {
        console.log("\n## Living Briefs");
        for (const b of briefs) {
          console.log(`\n### [${b.scope}] rev=${b.revision} (~${b.tokenCount} tokens)\n${b.markdown}`);
        }
      }

      const ledger = repos.memory.listLedgerByJob(jobId);
      if (ledger.length > 0) {
        console.log(`\n## Evidence Ledger (${ledger.length} entries)`);
        for (const e of ledger) {
          const refs = e.citations.map((c) => `#${c.traceId}`).join(", ");
          console.log(
            `- [${e.epistemicStatus.toUpperCase()}/${e.kind}] (${e.scope}) **${e.topic}**: ${e.claim}${refs ? ` (${refs})` : ""}`,
          );
        }
      }

      const guardrails = repos.guardrails.listByJob(jobId);
      if (guardrails.length > 0) {
        console.log(`\n## Guardrail Events (${guardrails.length})`);
        for (const g of guardrails) {
          console.log(`- [${g.severity.toUpperCase()}/${g.category}] ${g.summary}`);
        }
      }

      const audits = repos.memory.listAuditsByJob(jobId);
      const rejects = audits.filter((a) => a.action === "reject_citation").length;
      const asks = audits.filter((a) => a.action === "ask_memory").length;
      console.log(`\n## Memory Audit Stats: total=${audits.length}, citation_rejects=${rejects}, ask_memory=${asks}`);
    } finally {
      db.close();
    }
  });

program.parseAsync().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
