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
  type SolveStrategyMode,
} from "@claptheflag/core";
import {
  CveKnowledgeBase,
  formatCveCardsMarkdown,
  resolveEmbeddingProviderFromEnv,
  syncCtfOsvPack,
  syncFromJsonlFile,
  syncFromNvdApi,
  syncFromOsvApi,
  syncSeedCves,
} from "@claptheflag/cve-kb";
import {
  createChallengeAdapter,
  createDockerSandboxProvider,
  diffEvalRuns,
  EvalRunner,
  formatEvalDiffMarkdown,
  formatEvalSummaryMarkdown,
  ModelPool,
  ProgressiveSolverRunner,
  RacingSolverRunner,
} from "@claptheflag/orchestrator";
import { startClapServer } from "@claptheflag/server";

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

function assertSupportedSource(
  source: string,
): source is "local" | "cybench" | "nyuctf" | "ctfd" | "gzctf" {
  return (
    source === "local" ||
    source === "cybench" ||
    source === "nyuctf" ||
    source === "ctfd" ||
    source === "gzctf"
  );
}

function openOptionalCveKb(cveDbPath: string): CveKnowledgeBase | undefined {
  if (!existsSync(cveDbPath)) return undefined;
  try {
    return new CveKnowledgeBase({
      dbPath: cveDbPath,
      embeddingProvider: resolveEmbeddingProviderFromEnv(process.env),
    });
  } catch {
    return undefined;
  }
}

const program = new Command();

program
  .name("ctf")
  .description("ClapTheFlag — Autonomous Jeopardy CTF Agent CLI (Phase 3)")
  .version("0.3.0", "-V");

program
  .command("status")
  .description("Check configuration, SQLite DB, CVE KB, API keys, Docker backend, and layered images")
  .action(async () => {
    const cfg = loadAppConfig(repoRoot);
    console.log("ClapTheFlag Phase 2 Status");
    console.log("--------------------------");
    console.log(`Repo Root     : ${repoRoot}`);
    console.log(
      `Models Config : ${cfg.modelsConfigPath} (${existsSync(cfg.modelsConfigPath) ? "custom" : "using example fallback"})`,
    );
    console.log(
      `Sandbox Config: ${cfg.sandboxConfigPath} (${existsSync(cfg.sandboxConfigPath) ? "custom" : "using example fallback"})`,
    );
    console.log(`Database      : ${cfg.dbPath}`);
    console.log(`CVE KB Path   : ${cfg.cveDbPath}`);
    console.log(
      `Hard Fuses    : globalMaxCostUsd=$${cfg.globalMaxCostUsd}, maxConcurrentSandboxes=${cfg.maxConcurrentSandboxes}`,
    );

    const keyVars = [
      ...new Set([
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "DEEPSEEK_API_KEY",
        "BIGMODEL_API_KEY",
        "ZAI_CODING_CN_API_KEY",
        "OPENAI_COMPAT_API_KEY",
        ...cfg.models.customProviders.map((p) => p.apiKeyEnv),
      ]),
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
      if (runs.length > 0) {
        console.log(
          `Recent Runs   : ${runs.map((r) => `${r.id} (${r.name}, ${r.strategyMode})`).join(" | ")}`,
        );
      }
    } finally {
      db.close();
    }

    if (existsSync(cfg.cveDbPath)) {
      const kb = new CveKnowledgeBase({ dbPath: cfg.cveDbPath });
      try {
        const st = kb.stats();
        console.log(
          `CVE Knowledge : READY (entries=${st.totalEntries}, embedded=${st.embeddedEntries}, sqlite-vec=${st.vecEnabled ? "ON" : "OFF"})`,
        );
      } finally {
        kb.close();
      }
    } else {
      console.log("CVE Knowledge : NOT INITIALIZED — run 'pnpm ctf cve sync --source seed'");
    }

    const sandboxProvider = createDockerSandboxProvider(cfg.sandbox);
    try {
      const ping = await sandboxProvider.ping();
      console.log(`Docker Backend: ${ping.ok ? "OK" : "UNAVAILABLE"} — ${ping.detail}`);
      if (ping.ok) {
        const profiles: SandboxImageProfile[] = ["ctf-base", "ctf-web", "ctf-rev-pwn", "ctf-crypto"];
        for (const p of profiles) {
          const ready = await sandboxProvider.hasImage(p);
          console.log(
            `Image ${p.padEnd(11)}: ${resolveImageTag(cfg.sandbox, p)} (${ready ? "READY" : "NOT BUILT"})`,
          );
        }
      }
    } finally {
      await sandboxProvider.close?.();
    }
  });

// --- CVE Knowledge Base CLI ---
const cveCmd = program.command("cve").description("Manage embedded SQLite + sqlite-vec + FTS5 CVE knowledge base");

cveCmd
  .command("sync")
  .description("Sync CVE advisories into local cve-kb.db (seed | osv-pack | osv | nvd | jsonl)")
  .option("-s, --source <source>", "Source: seed | osv-pack | osv | nvd | jsonl", "seed")
  .option("-f, --file <path>", "Path to JSON/JSONL file (when --source jsonl)")
  .option("--ecosystem <eco>", "OSV ecosystem (e.g. npm, PyPI, Go, Maven)", "npm")
  .option("--packages <csv>", "Comma-separated packages for OSV sync (e.g. next,lodash,ejs)")
  .option("--keyword <kw>", "Keyword query for NVD CVE 2.0 sync")
  .option("--limit <n>", "Max results per page / package", "50")
  .option("--embed", "Compute neural vector embeddings (uses built-in local ONNX model by default)")
  .action(
    async (opts: {
      source: string;
      file?: string;
      ecosystem: string;
      packages?: string;
      keyword?: string;
      limit: string;
      embed?: boolean;
    }) => {
      const cfg = loadAppConfig(repoRoot);
      const embedder = opts.embed
        ? resolveEmbeddingProviderFromEnv(process.env, { defaultToLocal: true })
        : undefined;
      const kb = new CveKnowledgeBase({
        dbPath: cfg.cveDbPath,
        embeddingProvider: embedder,
      });
      try {
        let res;
        if (opts.source === "seed") {
          res = await syncSeedCves(kb, { embed: Boolean(embedder), embeddingProvider: embedder });
        } else if (opts.source === "osv-pack") {
          res = await syncCtfOsvPack(kb, {
            maxPerPackage: Number(opts.limit) || 25,
            embed: Boolean(embedder),
            embeddingProvider: embedder,
          });
        } else if (opts.source === "jsonl") {
          if (!opts.file) {
            console.error("--file <path> is required for --source jsonl");
            process.exitCode = 1;
            return;
          }
          res = await syncFromJsonlFile(kb, resolveUserPath(opts.file), {
            embed: Boolean(embedder),
            embeddingProvider: embedder,
          });
        } else if (opts.source === "osv") {
          const pkgs = (opts.packages ?? "next,lodash,ejs,pug,express,qs")
            .split(",")
            .map((p) => p.trim())
            .filter(Boolean);
          res = await syncFromOsvApi(kb, {
            ecosystem: opts.ecosystem,
            packages: pkgs,
            embed: Boolean(embedder),
            embeddingProvider: embedder,
          });
        } else if (opts.source === "nvd") {
          res = await syncFromNvdApi(kb, {
            keyword: opts.keyword,
            apiKey: process.env.NVD_API_KEY,
            resultsPerPage: Number(opts.limit),
            embed: Boolean(embedder),
            embeddingProvider: embedder,
          });
        } else {
          console.error(`Unsupported CVE sync source '${opts.source}'. Expected: seed | osv-pack | osv | nvd | jsonl`);
          process.exitCode = 1;
          return;
        }
        const st = kb.stats();
        console.log(
          `Synced source=${res.source}: upserted=${res.upserted}, embedded=${res.embedded} | KB total=${st.totalEntries} (embedded=${st.embeddedEntries})`,
        );
      } finally {
        kb.close();
      }
    },
  );

cveCmd
  .command("search")
  .description("Query local CVE knowledge base by product, version, CWE, or free text")
  .option("--product <product>", "Software/package name")
  .option("--version <version>", "Detected version string for SemVer range filtering")
  .option("-q, --query <text>", "Free-text query or CVE ID")
  .option("--cwe <cwe>", "Filter by CWE (e.g. CWE-22)")
  .option("-k, --top-k <n>", "Max hits to display", "5")
  .action(
    async (opts: {
      product?: string;
      version?: string;
      query?: string;
      cwe?: string;
      topK: string;
    }) => {
      const cfg = loadAppConfig(repoRoot);
      if (!existsSync(cfg.cveDbPath)) {
        console.error(`CVE DB not found at ${cfg.cveDbPath}. Run 'pnpm ctf cve sync --source seed' first.`);
        process.exitCode = 1;
        return;
      }
      const kb = new CveKnowledgeBase({
        dbPath: cfg.cveDbPath,
        embeddingProvider: resolveEmbeddingProviderFromEnv(process.env),
      });
      try {
        const hits = await kb.search({
          product: opts.product,
          version: opts.version,
          query: opts.query,
          cwe: opts.cwe,
          topK: Number(opts.topK),
        });
        console.log(formatCveCardsMarkdown(hits, 2000));
      } finally {
        kb.close();
      }
    },
  );

cveCmd
  .command("stats")
  .description("Display CVE knowledge base statistics")
  .action(() => {
    const cfg = loadAppConfig(repoRoot);
    if (!existsSync(cfg.cveDbPath)) {
      console.log(`CVE DB not initialized (${cfg.cveDbPath}). Run 'pnpm ctf cve sync --source seed'.`);
      return;
    }
    const kb = new CveKnowledgeBase({ dbPath: cfg.cveDbPath });
    try {
      const st = kb.stats();
      console.log(`CVE KB Path     : ${cfg.cveDbPath}`);
      console.log(`Total Entries   : ${st.totalEntries}`);
      console.log(`Embedded Vecs   : ${st.embeddedEntries} (dim=${st.embeddingDim}, model=${st.embeddingModel ?? "none"})`);
      console.log(`sqlite-vec      : ${st.vecEnabled ? "ENABLED" : "DISABLED"}`);
      if (st.lastSyncAt) console.log(`Last Sync       : ${st.lastSyncAt}`);
      if (st.topProducts.length > 0) {
        console.log(`Top Products    : ${st.topProducts.map((p) => `${p.product}(${p.count})`).join(", ")}`);
      }
    } finally {
      kb.close();
    }
  });

// --- Layered Docker Image Builder ---
const imageCmd = program.command("image").description("Build layered linux/amd64 CTF sandbox images");

imageCmd
  .command("build")
  .argument("[profile]", "Image profile: base | web | rev-pwn | crypto | all", "base")
  .option("--base-image <image>", "Override BASE_IMAGE build arg")
  .option("--apt-mirror <url>", "Optional Ubuntu APT mirror URL")
  .option("--pip-index <url>", "Optional PyPI index URL")
  .option("--playwright-host <url>", "Optional Playwright browser download mirror (web only)")
  .option("--rubygems-mirror <url>", "Optional RubyGems mirror URL (rev-pwn only)")
  .option("--ghidra-url <url>", "Optional custom Ghidra archive download URL (rev-pwn only)")
  .option("--miniforge-url <url>", "Optional Miniforge installer mirror URL (crypto only)")
  .option("--conda-channel <url>", "Optional conda-forge channel mirror URL (crypto only)")
  .option("--local-push", "Build linux/amd64 locally via Docker/OrbStack and stream image to remote_ssh host")
  .description("Build one or all ClapTheFlag sandbox Docker images for linux/amd64")
  .action(
    async (
      profileArg: string,
      opts: {
        baseImage?: string;
        aptMirror?: string;
        pipIndex?: string;
        playwrightHost?: string;
        rubygemsMirror?: string;
        ghidraUrl?: string;
        miniforgeUrl?: string;
        condaChannel?: string;
        localPush?: boolean;
      },
    ) => {
      const cfg = loadAppConfig(repoRoot);
      const map: Record<string, { profile: SandboxImageProfile; dir: string }> = {
        base: { profile: "ctf-base", dir: "docker/base" },
        web: { profile: "ctf-web", dir: "docker/web" },
        "rev-pwn": { profile: "ctf-rev-pwn", dir: "docker/rev-pwn" },
        crypto: { profile: "ctf-crypto", dir: "docker/crypto" },
      };

      const targets =
        profileArg === "all" ? ["base", "web", "rev-pwn", "crypto"] : [profileArg];

      for (const key of targets) {
        const entry = map[key];
        if (!entry) {
          console.error(`Unknown image profile '${key}'. Expected: base | web | rev-pwn | crypto | all`);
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
        const effectiveBaseImage =
          key === "base"
            ? opts.baseImage
            : opts.baseImage ?? resolveImageTag(cfg.sandbox, "ctf-base");

        console.log(
          `Building ${tag} (${cfg.sandbox.platform}) from ${dockerDir} via backend=${cfg.sandbox.backend}...`,
        );

        const kvBuildArgs: Array<[string, string]> = [];
        if (effectiveBaseImage) kvBuildArgs.push(["BASE_IMAGE", effectiveBaseImage]);
        if (opts.aptMirror) kvBuildArgs.push(["APT_MIRROR", opts.aptMirror]);
        if (opts.pipIndex) kvBuildArgs.push(["PIP_INDEX_URL", opts.pipIndex]);
        if (opts.playwrightHost && key === "web") kvBuildArgs.push(["PLAYWRIGHT_DOWNLOAD_HOST", opts.playwrightHost]);
        if (opts.rubygemsMirror && key === "rev-pwn") kvBuildArgs.push(["RUBYGEMS_MIRROR", opts.rubygemsMirror]);
        if (opts.ghidraUrl && key === "rev-pwn") kvBuildArgs.push(["GHIDRA_URL", opts.ghidraUrl]);
        if (opts.miniforgeUrl && key === "crypto") kvBuildArgs.push(["MINIFORGE_URL", opts.miniforgeUrl]);
        if (opts.condaChannel && key === "crypto") kvBuildArgs.push(["CONDA_CHANNEL_URL", opts.condaChannel]);

        if (cfg.sandbox.backend === "remote_ssh" && !opts.localPush) {
          const { host, port, username, privateKeyPath } = cfg.sandbox.remoteSsh;
          if (!host || !username) {
            console.error("remote_ssh backend requires remoteSsh.host and remoteSsh.username in config/sandbox.yaml");
            process.exitCode = 1;
            return;
          }
          const expandedKey = privateKeyPath.startsWith("~/")
            ? resolve(process.env.HOME || "", privateKeyPath.slice(2))
            : privateKeyPath;
          const argStr = kvBuildArgs.map(([k, v]) => `--build-arg ${k}=${v}`).join(" ");
          const remoteCmd = `docker build --network=host --platform ${cfg.sandbox.platform}${argStr ? ` ${argStr}` : ""} -t ${tag} -`;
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
            ssh.stdin.on("error", () => {});
            tar.stdout.on("error", () => {});
            tar.stdout.pipe(ssh.stdin);
            tar.on("error", rejectDone);
            ssh.on("error", rejectDone);
            ssh.on("close", (code) => {
              if (code === 0) resolveDone();
              else rejectDone(new Error(`remote ssh docker build exited with code ${code}`));
            });
          });
        } else {
          const localArgs = ["buildx", "build", "--platform", cfg.sandbox.platform, "--load", "-t", tag];
          for (const [k, v] of kvBuildArgs) {
            localArgs.push("--build-arg", `${k}=${v}`);
          }
          localArgs.push(dockerDir);
          await new Promise<void>((resolveDone, rejectDone) => {
            const child = spawn("docker", localArgs, { stdio: "inherit" });
            child.on("close", (code) => {
              if (code === 0) resolveDone();
              else rejectDone(new Error(`docker build exited with code ${code}`));
            });
            child.on("error", rejectDone);
          });

          if (opts.localPush && cfg.sandbox.backend === "remote_ssh") {
            const { host, port, username, privateKeyPath } = cfg.sandbox.remoteSsh;
            if (!host || !username) {
              console.error("remote_ssh backend requires remoteSsh.host and remoteSsh.username in config/sandbox.yaml");
              process.exitCode = 1;
              return;
            }
            const expandedKey = privateKeyPath.startsWith("~/")
              ? resolve(process.env.HOME || "", privateKeyPath.slice(2))
              : privateKeyPath;
            console.log(`Streaming ${tag} -> ${username}@${host}:${port}...`);
            await new Promise<void>((resolveDone, rejectDone) => {
              const save = spawn("docker", ["save", tag], { stdio: ["ignore", "pipe", "inherit"] });
              const gzip = spawn("gzip", ["-1"], { stdio: ["pipe", "pipe", "inherit"] });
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
                  "gunzip | docker load",
                ],
                { stdio: ["pipe", "inherit", "inherit"] },
              );
              gzip.stdin.on("error", () => {});
              ssh.stdin.on("error", () => {});
              save.stdout.on("error", () => {});
              gzip.stdout.on("error", () => {});
              save.stdout.pipe(gzip.stdin);
              gzip.stdout.pipe(ssh.stdin);
              save.on("error", rejectDone);
              gzip.on("error", rejectDone);
              ssh.on("error", rejectDone);
              ssh.on("close", (code) => {
                if (code === 0) resolveDone();
                else rejectDone(new Error(`remote ssh docker load exited with code ${code}`));
              });
            });
          }
        }
      }
    },
  );

// --- Challenge Discovery ---
program
  .command("list")
  .description("List available challenges from local, Cybench, NYU CTF Bench, CTFd, or GZ::CTF")
  .requiredOption("-s, --source <source>", "Challenge source: local | cybench | nyuctf | ctfd | gzctf")
  .option("-p, --path <path>", "Path to local manifest/dir, Cybench root, or NYU CTF Bench root")
  .option("--url <baseUrl>", "Platform base URL (for ctfd / gzctf)")
  .option("--token <apiToken>", "API Token (for ctfd / gzctf)")
  .option("--cookie <sessionCookie>", "Session Cookie header (for ctfd / gzctf)")
  .option("--game-id <id>", "Game ID (for gzctf)")
  .option("--skip-solved", "Exclude challenges already solved on platform")
  .option("-c, --category <categories>", "Comma-separated categories filter")
  .option("--year <years>", "Comma-separated competition years filter (NYU CTF Bench)")
  .option("--split <split>", "Dataset split for NYU CTF Bench: test | development | all", "all")
  .option("-l, --limit <n>", "Maximum challenges to list")
  .action(
    async (opts: {
      source: string;
      path?: string;
      url?: string;
      token?: string;
      cookie?: string;
      gameId?: string;
      skipSolved?: boolean;
      category?: string;
      year?: string;
      split?: string;
      limit?: string;
    }) => {
      if (!assertSupportedSource(opts.source)) {
        console.error(
          `Unsupported source '${opts.source}'. Expected: local | cybench | nyuctf | ctfd | gzctf`,
        );
        process.exitCode = 1;
        return;
      }
      const rootOrUrl =
        opts.source === "ctfd" || opts.source === "gzctf"
          ? (opts.url ?? opts.path ?? "")
          : resolveUserPath(opts.path ?? ".");
      const adapter = createChallengeAdapter(opts.source, rootOrUrl, {
        split: opts.split as "test" | "development" | "all",
        baseUrl: opts.url,
        apiToken: opts.token,
        sessionCookie: opts.cookie,
        gameId: opts.gameId,
        skipSolved: opts.skipSolved,
      });
      const categories = opts.category
        ? (opts.category.split(",").map((c) => c.trim()) as ChallengeCategory[])
        : undefined;
      const years = opts.year ? opts.year.split(",").map((y) => y.trim()) : undefined;
      const list = await adapter.listChallenges({
        categories,
        years,
        split: opts.split as "test" | "development" | "all",
        limit: opts.limit ? Number(opts.limit) : undefined,
      });
      if (list.length === 0) {
        console.log("No challenges matched.");
        return;
      }
      for (const c of list) {
        console.log(
          `${c.id.padEnd(46)} | ${c.category.padEnd(9)} | ${(c.difficulty ?? "-").padEnd(8)} | ${c.name}`,
        );
      }
      console.log(`\nTotal: ${list.length} challenge(s)`);
    },
  );

// --- Single Challenge Solver ---
program
  .command("solve")
  .description("Solve a single CTF challenge end-to-end (Progressive or Racing mode + Memory Agent + CVE KB)")
  .requiredOption("-s, --source <source>", "Challenge source: local | cybench | nyuctf | ctfd | gzctf")
  .option("-p, --path <path>", "Path to local manifest/dir, Cybench root, or NYU CTF Bench root")
  .option("--url <baseUrl>", "Platform base URL (for ctfd / gzctf)")
  .option("--token <apiToken>", "API Token (for ctfd / gzctf)")
  .option("--cookie <sessionCookie>", "Session Cookie header (for ctfd / gzctf)")
  .option("--game-id <id>", "Game ID (for gzctf)")
  .option("--dry-run", "Validate flag format locally without submitting to live CTFd/GZ::CTF")
  .requiredOption("--id <challengeId>", "Challenge ID to solve")
  .option("--strategy <mode>", "Solve strategy: progressive | racing")
  .option("--racing-workers <k>", "Number of parallel heterogeneous models in racing mode")
  .option("--split <split>", "Dataset split for NYU CTF Bench: test | development | all", "all")
  .option("--budget-usd <usd>", "Per-challenge hard USD budget")
  .option("--timeout <sec>", "Per-challenge wall-clock timeout in seconds")
  .option("--max-turns <n>", "Maximum turns per worker")
  .action(
    async (opts: {
      source: string;
      path?: string;
      url?: string;
      token?: string;
      cookie?: string;
      gameId?: string;
      dryRun?: boolean;
      id: string;
      strategy?: string;
      racingWorkers?: string;
      split?: string;
      budgetUsd?: string;
      timeout?: string;
      maxTurns?: string;
    }) => {
      if (!assertSupportedSource(opts.source)) {
        console.error(
          `Unsupported source '${opts.source}'. Expected: local | cybench | nyuctf | ctfd | gzctf`,
        );
        process.exitCode = 1;
        return;
      }

      const appConfig = loadAppConfig(repoRoot);
      const strategyMode: SolveStrategyMode =
        opts.strategy === "racing" || opts.strategy === "progressive"
          ? opts.strategy
          : appConfig.models.defaults.strategyMode;

      const db = openDatabase(appConfig.dbPath);
      const repos = createRepositories(db);
      const eventBus = new ClapEventBus();
      const cveKb = openOptionalCveKb(appConfig.cveDbPath);

      eventBus.on("job.status", (e) => console.log(`[status] ${e.jobId} -> ${e.status}`));
      eventBus.on("job.recon_completed", (e) => console.log(`[recon]  ${e.report.summary}`));
      eventBus.on("worker.tool_call", (e) => console.log(`[tool]   [${e.workerId}] ${e.toolName}: ${e.summary}`));
      eventBus.on("worker.escalated", (e) =>
        console.log(`[escal]  L${e.level} (${e.action}): ${e.detail}`),
      );
      eventBus.on("worker.subagent_started", (e) =>
        console.log(`[sub]    started ${e.subWorkerId} (${e.modelId}): ${e.goal}`),
      );
      eventBus.on("worker.subagent_finished", (e) =>
        console.log(`[sub]    finished ${e.subWorkerId} (${e.status}, $${e.costUsd.toFixed(4)})`),
      );
      eventBus.on("guardrail.event", (e) =>
        console.log(`[guard]  (${e.event.severity}/${e.event.category}) ${e.event.summary}`),
      );
      eventBus.on("memory.curated", (e) =>
        console.log(`[memory] curated ${e.curatedTraceCount} traces (brief rev=${e.ledgerRevision})`),
      );
      eventBus.on("memory.contested", (e) =>
        console.log(`[memory] CONTESTED ${e.entry.topic}: ${e.entry.claim}`),
      );

      let sandboxProvider: ReturnType<typeof createDockerSandboxProvider> | undefined;
      try {
        const rootOrUrl =
          opts.source === "ctfd" || opts.source === "gzctf"
            ? (opts.url ?? opts.path ?? "")
            : resolveUserPath(opts.path ?? ".");
        const adapter = createChallengeAdapter(opts.source, rootOrUrl, {
          sandboxConfig: appConfig.sandbox,
          split: opts.split as "test" | "development" | "all",
          baseUrl: opts.url,
          apiToken: opts.token,
          sessionCookie: opts.cookie,
          gameId: opts.gameId,
          dryRun: opts.dryRun,
        });
        sandboxProvider = createDockerSandboxProvider(appConfig.sandbox);
        const modelPool = await ModelPool.create(appConfig.models);

        const runner =
          strategyMode === "racing" ? new RacingSolverRunner() : new ProgressiveSolverRunner();
        const res = await runner.solve({
          challengeId: opts.id,
          adapter,
          sandboxProvider,
          modelPool,
          repos,
          eventBus,
          appConfig,
          cveKb,
          strategyMode,
          racingWorkers: opts.racingWorkers ? Number(opts.racingWorkers) : undefined,
          budget: {
            ...(opts.budgetUsd ? { maxCostUsd: Number(opts.budgetUsd) } : {}),
            ...(opts.timeout ? { maxDurationSec: Number(opts.timeout) } : {}),
            ...(opts.maxTurns ? { maxTurnsPerWorker: Number(opts.maxTurns) } : {}),
          },
        });

        console.log("\n=== Result ===");
        console.log(`Job ID   : ${res.job.id}`);
        console.log(`Strategy : ${strategyMode}`);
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
        await sandboxProvider?.close?.();
        cveKb?.close();
        db.close();
      }
    },
  );

// --- Batch Evaluation + Regression Diff ---
const evalCmd = program
  .command("eval")
  .description("Run a batch evaluation across local, Cybench, NYU CTF Bench, CTFd, or GZ::CTF (or use 'eval diff')")
  .option("-s, --source <source>", "Challenge source: local | cybench | nyuctf | ctfd | gzctf")
  .option("-p, --path <path>", "Path to local manifest/dir, Cybench root, or NYU CTF Bench root")
  .option("--url <baseUrl>", "Platform base URL (for ctfd / gzctf)")
  .option("--token <apiToken>", "API Token (for ctfd / gzctf)")
  .option("--cookie <sessionCookie>", "Session Cookie header (for ctfd / gzctf)")
  .option("--game-id <id>", "Game ID (for gzctf)")
  .option("--skip-solved", "Exclude challenges already solved on platform")
  .option("--dry-run", "Validate flag format locally without submitting to live CTFd/GZ::CTF")
  .option("-n, --name <name>", "Eval run label")
  .option("--strategy <mode>", "Solve strategy: progressive | racing")
  .option("--racing-workers <k>", "Number of parallel heterogeneous models in racing mode")
  .option("-c, --category <categories>", "Comma-separated categories")
  .option("--year <years>", "Comma-separated competition years (NYU CTF Bench)")
  .option("--split <split>", "Dataset split for NYU CTF Bench: test | development | all", "all")
  .option("--ids <ids>", "Comma-separated challenge IDs")
  .option("-l, --limit <n>", "Limit number of challenges")
  .option("--repeat <n>", "Number of independent repeated trials per challenge (for stability/variance measurement)", "1")
  .option("--concurrency <n>", "Concurrent challenge sandboxes", "2")
  .option("--budget-usd <usd>", "Per-challenge USD budget")
  .option("--global-budget-usd <usd>", "Global USD budget fuse for this eval run")
  .option("--timeout <sec>", "Per-challenge wall-clock timeout in seconds")
  .option("--report-out <file>", "Write Markdown eval report to path")
  .action(
    async (opts: {
      source?: string;
      path?: string;
      url?: string;
      token?: string;
      cookie?: string;
      gameId?: string;
      skipSolved?: boolean;
      dryRun?: boolean;
      name?: string;
      strategy?: string;
      racingWorkers?: string;
      category?: string;
      year?: string;
      split?: string;
      ids?: string;
      limit?: string;
      repeat?: string;
      concurrency: string;
      budgetUsd?: string;
      globalBudgetUsd?: string;
      timeout?: string;
      reportOut?: string;
    }) => {
      if (!opts.source || (!opts.path && !opts.url)) {
        console.error(
          "Usage: ctf eval -s <local|cybench|nyuctf|ctfd|gzctf> (-p <path> | --url <baseUrl>) [options]  OR  ctf eval diff <runA> <runB>",
        );
        process.exitCode = 1;
        return;
      }
      if (!assertSupportedSource(opts.source)) {
        console.error(
          `Unsupported source '${opts.source}'. Expected: local | cybench | nyuctf | ctfd | gzctf`,
        );
        process.exitCode = 1;
        return;
      }

      const appConfig = loadAppConfig(repoRoot);
      const strategyMode: SolveStrategyMode =
        opts.strategy === "racing" || opts.strategy === "progressive"
          ? opts.strategy
          : appConfig.models.defaults.strategyMode;

      const db = openDatabase(appConfig.dbPath);
      const repos = createRepositories(db);
      const eventBus = new ClapEventBus();
      const cveKb = openOptionalCveKb(appConfig.cveDbPath);

      eventBus.on("job.solved", (e) =>
        console.log(`[SOLVED] ${e.jobId} -> ${e.flag} ($${e.costUsd.toFixed(4)})`),
      );
      eventBus.on("job.failed", (e) =>
        console.log(`[FAILED] ${e.jobId} -> ${e.reason} ($${e.costUsd.toFixed(4)})`),
      );
      eventBus.on("worker.escalated", (e) =>
        console.log(`[escal]  ${e.jobId} L${e.level} (${e.action}): ${e.detail}`),
      );
      eventBus.on("guardrail.event", (e) => {
        if (e.event.severity === "block" || e.event.severity === "warn" || e.event.severity === "rollback") {
          console.log(`[guard]  ${e.jobId} (${e.event.severity}/${e.event.category}) ${e.event.summary}`);
        }
      });

      let sandboxProvider: ReturnType<typeof createDockerSandboxProvider> | undefined;
      try {
        const rootOrUrl =
          opts.source === "ctfd" || opts.source === "gzctf"
            ? (opts.url ?? opts.path ?? "")
            : resolveUserPath(opts.path ?? ".");
        const adapter = createChallengeAdapter(opts.source, rootOrUrl, {
          sandboxConfig: appConfig.sandbox,
          split: opts.split as "test" | "development" | "all",
          baseUrl: opts.url,
          apiToken: opts.token,
          sessionCookie: opts.cookie,
          gameId: opts.gameId,
          skipSolved: opts.skipSolved,
          dryRun: opts.dryRun,
        });
        sandboxProvider = createDockerSandboxProvider(appConfig.sandbox);
        const modelPool = await ModelPool.create(appConfig.models);

        const runner = new EvalRunner();
        const { summary } = await runner.run({
          name: opts.name,
          adapter,
          strategyMode,
          racingWorkers: opts.racingWorkers ? Number(opts.racingWorkers) : undefined,
          filter: {
            categories: opts.category
              ? (opts.category.split(",").map((c) => c.trim()) as ChallengeCategory[])
              : undefined,
            years: opts.year ? opts.year.split(",").map((y) => y.trim()) : undefined,
            split: opts.split as "test" | "development" | "all",
            ids: opts.ids ? opts.ids.split(",").map((i) => i.trim()) : undefined,
            limit: opts.limit ? Number(opts.limit) : undefined,
          },
          concurrency: Number(opts.concurrency),
          repeat:
            opts.repeat !== undefined && Number.isFinite(Number(opts.repeat))
              ? Math.max(1, Math.min(50, Math.floor(Number(opts.repeat))))
              : 1,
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
          cveKb,
        });

        const markdown = formatEvalSummaryMarkdown(summary);
        console.log(`\n${markdown}`);
        if (opts.reportOut) {
          const outPath = resolve(userCwd, opts.reportOut);
          writeFileSync(outPath, markdown, "utf8");
          console.log(`\nReport saved to ${outPath}`);
        }
      } finally {
        await sandboxProvider?.close?.();
        cveKb?.close();
        db.close();
      }
    },
  );

evalCmd
  .command("diff")
  .argument("<runA>", "Baseline Eval Run ID")
  .argument("<runB>", "Candidate Eval Run ID")
  .option("--json", "Output structured JSON diff instead of Markdown")
  .option("--report-out <file>", "Write diff report to file")
  .description("Compare two Eval Runs (Pass@1, per-category delta, cost, Memory share, Guardrail & transitions)")
  .action((runA: string, runB: string, opts: { json?: boolean; reportOut?: string }) => {
    const appConfig = loadAppConfig(repoRoot);
    const db = openDatabase(appConfig.dbPath);
    try {
      const repos = createRepositories(db);
      const diff = diffEvalRuns(runA, runB, repos);
      const output = opts.json ? JSON.stringify(diff, null, 2) : formatEvalDiffMarkdown(diff);
      console.log(output);
      if (opts.reportOut) {
        const outPath = resolve(userCwd, opts.reportOut);
        writeFileSync(outPath, output, "utf8");
        console.log(`\nDiff report saved to ${outPath}`);
      }
    } finally {
      db.close();
    }
  });

program
  .command("inspect")
  .argument("<jobId>", "Challenge Job ID to inspect")
  .description("Inspect Living Brief, Evidence Ledger, Workers, Session Tree, Guardrails, and costs for a job")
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
      console.log(`- Strategy  : ${job.strategyMode} | Image: ${job.imageProfile ?? "ctf-base"}`);
      console.log(`- Status    : ${job.status}${job.acceptedFlag ? ` | Flag: ${job.acceptedFlag}` : ""}`);
      if (job.failureReason) console.log(`- Failure   : ${job.failureReason}`);
      console.log(
        `- Cost      : $${job.totalCostUsd.toFixed(4)} (Memory: $${job.memoryCostUsd.toFixed(4)}) | Tokens: in=${job.totalInputTokens}, out=${job.totalOutputTokens}`,
      );
      console.log(`- Duration  : ${(job.durationMs / 1000).toFixed(1)}s`);

      const workers = repos.workers.listByJob(jobId);
      if (workers.length > 0) {
        console.log(`\n## Workers (${workers.length})`);
        for (const w of workers) {
          console.log(
            `- ${w.id} [${w.role}] model=${w.modelId} status=${w.status} turns=${w.turns} cost=$${w.costUsd.toFixed(4)}`,
          );
        }
      }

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
      const contests = audits.filter((a) => a.action === "contest").length;
      const asks = audits.filter((a) => a.action === "ask_memory").length;
      console.log(
        `\n## Memory Audit Stats: total=${audits.length}, citation_rejects=${rejects}, contested=${contests}, ask_memory=${asks}`,
      );
    } finally {
      db.close();
    }
  });

// --- Control Plane Server & Web Dashboard ---
program
  .command("serve")
  .description("Start the ClapTheFlag Fastify REST + WebSocket Control Plane, Commander Agent & Web Dashboard")
  .option("--host <host>", "Bind host (default: CLAPTHEFLAG_SERVER_HOST or 127.0.0.1)")
  .option("--port <port>", "Bind port (default: CLAPTHEFLAG_SERVER_PORT or 4080)")
  .option("--static-dir <dir>", "Optional built Dashboard dist directory")
  .option("--commander-mode <mode>", "Initial Commander mode: autonomous | approval", "autonomous")
  .action(
    async (opts: {
      host?: string;
      port?: string;
      staticDir?: string;
      commanderMode?: string;
    }) => {
      const commanderMode = opts.commanderMode === "approval" ? "approval" : "autonomous";
      const running = await startClapServer({
        repoRoot,
        host: opts.host,
        port: opts.port ? Number(opts.port) : undefined,
        staticDir: opts.staticDir,
        commanderMode,
      });

      console.log(`ClapTheFlag Phase 3 Control Plane`);
      console.log(`---------------------------------`);
      console.log(`Dashboard & API : ${running.url}`);
      console.log(`WebSocket Stream: ws://${running.host}:${running.port}/ws`);
      console.log(`Commander Mode  : ${commanderMode}`);
      console.log(`Press Ctrl+C to shut down gracefully.`);

      const shutdown = async () => {
        console.log("\nShutting down ClapTheFlag server...");
        await running.shutdown();
        process.exit(0);
      };
      process.on("SIGINT", shutdown);
      process.on("SIGTERM", shutdown);
    },
  );

program.parseAsync().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
