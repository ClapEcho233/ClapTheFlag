import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { parse as parseYaml } from "yaml";
import { z } from "zod";
import type { NetworkMode, SandboxImageProfile, SolveBudget, SolveStrategyMode } from "./types.js";

const ENV_PATTERN = /\$\{([A-Z0-9_]+)\}/g;

export function interpolateEnv(input: unknown, env: NodeJS.ProcessEnv = process.env): unknown {
  if (typeof input === "string") {
    return input.replace(ENV_PATTERN, (_match, key: string) => env[key] ?? "");
  }
  if (Array.isArray(input)) {
    return input.map((item) => interpolateEnv(item, env));
  }
  if (input !== null && typeof input === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(input)) {
      out[k] = interpolateEnv(v, env);
    }
    return out;
  }
  return input;
}

export const ModelRefSchema = z.object({
  provider: z.string().min(1),
  model: z.string().min(1),
  thinkingLevel: z.enum(["off", "minimal", "low", "medium", "high", "xhigh"]).optional(),
});

export type ModelRef = z.infer<typeof ModelRefSchema>;

export const CustomProviderConfigSchema = z.object({
  name: z.string().min(1),
  baseUrl: z.string().min(1),
  apiKeyEnv: z.string().min(1),
  api: z.string().default("openai-completions"),
  /** Optional max concurrent in-flight LLM API streams for this provider (prevents 429 rate-limit bursts) */
  maxConcurrentRequests: z.number().int().positive().optional(),
  /** Optional minimum launch spacing in ms between consecutive API requests to this provider */
  minRequestIntervalMs: z.number().int().nonnegative().optional(),
  models: z
    .array(
      z.object({
        id: z.string().min(1),
        name: z.string().optional(),
        reasoning: z.boolean().default(false),
        input: z.array(z.enum(["text", "image"])).optional(),
        contextWindow: z.number().int().positive().default(128_000),
        maxTokens: z.number().int().positive().default(16_384),
        /** Optional per-model concurrency cap (applied alongside provider maxConcurrentRequests) */
        maxConcurrentRequests: z.number().int().positive().optional(),
        /** Optional per-model minimum launch spacing in ms */
        minRequestIntervalMs: z.number().int().nonnegative().optional(),
        cost: z
          .object({
            input: z.number().nonnegative().default(0),
            output: z.number().nonnegative().default(0),
            cacheRead: z.number().nonnegative().default(0),
            cacheWrite: z.number().nonnegative().default(0),
          })
          .optional(),
        compat: z.record(z.unknown()).optional(),
        thinkingLevelMap: z.record(z.string().nullable()).optional(),
      }),
    )
    .optional(),
});

export type CustomProviderConfig = z.infer<typeof CustomProviderConfigSchema>;

export const SolveBudgetSchema = z.object({
  maxDurationSec: z.number().int().positive().default(900),
  maxCostUsd: z.number().positive().default(3.5),
  memoryBudgetRatio: z.number().min(0.01).max(0.5).default(0.15),
  maxTurnsPerWorker: z.number().int().positive().default(60),
  maxSubagentCalls: z.number().int().nonnegative().default(8),
  subagentMaxCostUsd: z.number().positive().default(0.4),
});

export const ModelsConfigSchema = z.object({
  tiers: z.object({
    fast: ModelRefSchema,
    memory: ModelRefSchema,
    standard: ModelRefSchema,
    commander: ModelRefSchema.optional(),
    frontier: z.array(ModelRefSchema).min(1),
  }),
  customProviders: z.array(CustomProviderConfigSchema).default([]),
  defaults: z
    .object({
      strategyMode: z.enum(["progressive", "racing"]).default("progressive"),
      frontierPolicy: z
        .enum(["oracle_plus_flash_swarm", "hybrid_frontier_swarm", "full_upgrade"])
        .default("oracle_plus_flash_swarm"),
      racingWorkers: z.number().int().min(2).max(4).default(2),
      /** Opt-in: automatically promote stalled/spiraling Flash Racer #1 in-place to interactive Frontier (`low`) inside `flash_swarm`, gated by a fleet concurrency lease. Default false (r31 showed 0/3 solves & +$0.28 pricing overhead on glm-5.3 cacheRead). */
      adaptiveFrontierPromotion: z.boolean().default(false),
      /** Optional fleet-wide cap on concurrent interactively promoted Frontier racers (default: `max(1, frontierModelMaxConcurrent - 1)`). */
      maxConcurrentFrontierRacers: z.number().int().min(1).max(4).optional(),
      budget: SolveBudgetSchema.default({}),
    })
    .default({}),
});

export type ModelsConfig = z.infer<typeof ModelsConfigSchema>;

export const SandboxConfigSchema = z.object({
  backend: z.enum(["local", "remote_ssh", "remote_tcp"]).default("local"),
  local: z
    .object({
      dockerSocketPath: z.string().default("/var/run/docker.sock"),
    })
    .default({}),
  remoteSsh: z
    .object({
      host: z.string().default(""),
      port: z.number().int().positive().default(22),
      username: z.string().default(""),
      privateKeyPath: z.string().default("~/.ssh/id_ed25519"),
      remoteSocketPath: z.string().default("/var/run/docker.sock"),
    })
    .default({}),
  remoteTcp: z
    .object({
      host: z.string().default(""),
      port: z.number().int().positive().default(2376),
      caPath: z.string().default(""),
      certPath: z.string().default(""),
      keyPath: z.string().default(""),
    })
    .default({}),
  platform: z.enum(["linux/amd64", "linux/arm64"]).default("linux/amd64"),
  networkMode: z
    .enum(["benchmark_bridge", "online_ctf", "airgapped"])
    .default("benchmark_bridge"),
  /** Optional Docker Hub official-library mirror prefix for building third-party benchmark targets (e.g. "m.daocloud.io/docker.io/library/") */
  targetImageMirrorPrefix: z.string().default(""),
  /** Optional Ubuntu APT mirror URL injected into Ubuntu-based benchmark target Dockerfiles (e.g. "http://mirrors.tuna.tsinghua.edu.cn/ubuntu") */
  targetAptMirror: z.string().default(""),
  /** Optional PyPI mirror URL injected into benchmark target Dockerfiles (e.g. "https://pypi.tuna.tsinghua.edu.cn/simple") */
  targetPipIndexUrl: z.string().default(""),
  images: z
    .object({
      "ctf-base": z.string().default("claptheflag/ctf-base:latest"),
      "ctf-web": z.string().default("claptheflag/ctf-web:latest"),
      "ctf-rev-pwn": z.string().default("claptheflag/ctf-rev-pwn:latest"),
      "ctf-crypto": z.string().default("claptheflag/ctf-crypto:latest"),
    })
    .default({}),
  limits: z
    .object({
      memoryMb: z.number().int().positive().default(2048),
      heavyMemoryMb: z.number().int().positive().default(4096),
      nanoCpus: z.number().int().positive().default(2_000_000_000),
      pidsLimit: z.number().int().positive().default(256),
      defaultExecTimeoutMs: z.number().int().positive().default(60_000),
      maxOutputBytes: z.number().int().positive().default(16_384),
    })
    .default({}),
});

export type SandboxConfig = z.infer<typeof SandboxConfigSchema>;

export interface AppConfig {
  dataDir: string;
  dbPath: string;
  cveDbPath: string;
  globalMaxCostUsd: number;
  maxConcurrentSandboxes: number;
  serverHost: string;
  serverPort: number;
  modelsConfigPath: string;
  sandboxConfigPath: string;
  models: ModelsConfig;
  sandbox: SandboxConfig;
}

export const DEFAULT_SOLVE_BUDGET: SolveBudget = SolveBudgetSchema.parse({});

export const DEFAULT_MODELS_CONFIG: ModelsConfig = ModelsConfigSchema.parse({
  tiers: {
    fast: { provider: "anthropic", model: "claude-haiku-4-5" },
    memory: { provider: "google", model: "gemini-2.5-flash" },
    standard: { provider: "anthropic", model: "claude-sonnet-4-6" },
    frontier: [
      { provider: "anthropic", model: "claude-opus-4-6" },
      { provider: "openai", model: "o3" },
    ],
  },
});

export const DEFAULT_SANDBOX_CONFIG: SandboxConfig = SandboxConfigSchema.parse({});

function loadYamlWithSchema<T>(
  primaryPath: string,
  fallbackExamplePath: string | undefined,
  schema: z.ZodType<T, z.ZodTypeDef, unknown>,
  defaultValue: T,
  env: NodeJS.ProcessEnv,
): { value: T; loadedFrom?: string } {
  const chosen = existsSync(primaryPath)
    ? primaryPath
    : fallbackExamplePath && existsSync(fallbackExamplePath)
      ? fallbackExamplePath
      : undefined;

  if (!chosen) {
    return { value: defaultValue };
  }

  const rawText = readFileSync(chosen, "utf8");
  const parsedYaml = parseYaml(rawText);
  const expanded = interpolateEnv(parsedYaml, env);
  return {
    value: schema.parse(expanded),
    loadedFrom: chosen,
  };
}

export function loadModelsConfig(
  configPath: string,
  env: NodeJS.ProcessEnv = process.env,
  fallbackExamplePath?: string,
): { config: ModelsConfig; loadedFrom?: string } {
  const res = loadYamlWithSchema(
    configPath,
    fallbackExamplePath,
    ModelsConfigSchema,
    DEFAULT_MODELS_CONFIG,
    env,
  );
  return { config: res.value, loadedFrom: res.loadedFrom };
}

export function loadSandboxConfig(
  configPath: string,
  env: NodeJS.ProcessEnv = process.env,
  fallbackExamplePath?: string,
): { config: SandboxConfig; loadedFrom?: string } {
  const res = loadYamlWithSchema(
    configPath,
    fallbackExamplePath,
    SandboxConfigSchema,
    DEFAULT_SANDBOX_CONFIG,
    env,
  );
  return { config: res.value, loadedFrom: res.loadedFrom };
}

export function loadAppConfig(
  cwd: string = process.cwd(),
  env: NodeJS.ProcessEnv = process.env,
): AppConfig {
  const dataDir = resolve(cwd, env.CLAPTHEFLAG_DATA_DIR || "./data");
  const dbPath = resolve(cwd, env.CLAPTHEFLAG_DB_PATH || `${dataDir}/claptheflag.db`);
  const cveDbPath = resolve(cwd, env.CLAPTHEFLAG_CVE_DB_PATH || `${dataDir}/cve-kb.db`);

  const modelsConfigPath = resolve(
    cwd,
    env.CLAPTHEFLAG_MODELS_CONFIG || "./config/models.yaml",
  );
  const sandboxConfigPath = resolve(
    cwd,
    env.CLAPTHEFLAG_SANDBOX_CONFIG || "./config/sandbox.yaml",
  );

  const models = loadModelsConfig(
    modelsConfigPath,
    env,
    resolve(cwd, "./config/models.example.yaml"),
  ).config;

  const sandbox = loadSandboxConfig(
    sandboxConfigPath,
    env,
    resolve(cwd, "./config/sandbox.example.yaml"),
  ).config;

  const globalMaxCostUsd = Number(env.CLAPTHEFLAG_GLOBAL_MAX_COST_USD || "25");
  const maxConcurrentSandboxes = Number(env.CLAPTHEFLAG_MAX_CONCURRENT_SANDBOXES || "4");
  const serverHost = env.CLAPTHEFLAG_SERVER_HOST?.trim() || "127.0.0.1";
  const serverPortRaw = Number(env.CLAPTHEFLAG_SERVER_PORT || "4080");
  const serverPort =
    Number.isFinite(serverPortRaw) && serverPortRaw > 0 && serverPortRaw <= 65535
      ? Math.floor(serverPortRaw)
      : 4080;

  return {
    dataDir,
    dbPath,
    cveDbPath,
    globalMaxCostUsd: Number.isFinite(globalMaxCostUsd) && globalMaxCostUsd > 0 ? globalMaxCostUsd : 25,
    maxConcurrentSandboxes:
      Number.isFinite(maxConcurrentSandboxes) && maxConcurrentSandboxes >= 1
        ? Math.floor(maxConcurrentSandboxes)
        : 4,
    serverHost,
    serverPort,
    modelsConfigPath,
    sandboxConfigPath,
    models,
    sandbox,
  };
}

export function resolveImageTag(
  config: SandboxConfig,
  profile: SandboxImageProfile,
): string {
  return config.images[profile];
}

export type { NetworkMode, SolveStrategyMode };
