import { existsSync } from "node:fs";
import type { ChallengeSource, SandboxConfig } from "@claptheflag/core";
import {
  CTFdAdapter,
  CybenchAdapter,
  GZCTFAdapter,
  LocalManifestAdapter,
  NyuCtfBenchAdapter,
  type ChallengeSourceAdapter,
} from "@claptheflag/adapters";
import { CveKnowledgeBase, resolveEmbeddingProviderFromEnv } from "@claptheflag/cve-kb";
import { DockerSandboxProvider, type SandboxProvider } from "@claptheflag/sandbox";

export interface CreateChallengeAdapterOptions {
  promptVariant?: "hard" | "easy";
  split?: "test" | "development" | "all";
  sandboxConfig?: SandboxConfig;
  // Remote platform options (ctfd / gzctf)
  baseUrl?: string;
  apiToken?: string;
  sessionCookie?: string;
  csrfNonce?: string;
  gameId?: number | string;
  flagPattern?: string;
  skipSolved?: boolean;
  autoSpawnContainer?: boolean;
  dryRun?: boolean;
}

export function createChallengeAdapter(
  source: ChallengeSource,
  rootPathOrUrl: string,
  options?: CreateChallengeAdapterOptions,
): ChallengeSourceAdapter {
  if (source === "local") {
    return new LocalManifestAdapter(rootPathOrUrl);
  }
  if (source === "cybench") {
    return new CybenchAdapter(rootPathOrUrl, options);
  }
  if (source === "nyuctf") {
    return new NyuCtfBenchAdapter(rootPathOrUrl, {
      split: options?.split,
      sandboxConfig: options?.sandboxConfig,
    });
  }
  if (source === "ctfd") {
    const baseUrl = options?.baseUrl || rootPathOrUrl;
    if (!baseUrl) throw new Error("CTFd adapter requires a baseUrl");
    return new CTFdAdapter({
      baseUrl,
      apiToken: options?.apiToken,
      sessionCookie: options?.sessionCookie,
      csrfNonce: options?.csrfNonce,
      flagPattern: options?.flagPattern,
      skipSolved: options?.skipSolved,
      dryRun: options?.dryRun,
    });
  }
  if (source === "gzctf") {
    const baseUrl = options?.baseUrl || rootPathOrUrl;
    if (!baseUrl) throw new Error("GZ::CTF adapter requires a baseUrl");
    if (options?.gameId === undefined || options?.gameId === "") {
      throw new Error("GZ::CTF adapter requires gameId");
    }
    return new GZCTFAdapter({
      baseUrl,
      gameId: options.gameId,
      sessionCookie: options.sessionCookie,
      apiToken: options.apiToken,
      flagPattern: options.flagPattern,
      skipSolved: options.skipSolved,
      autoSpawnContainer: options.autoSpawnContainer,
      dryRun: options.dryRun,
    });
  }
  throw new Error(`Unsupported challenge source: ${String(source)}`);
}

export function createDockerSandboxProvider(config: SandboxConfig): SandboxProvider {
  return new DockerSandboxProvider(config);
}

export function openOptionalCveKb(
  cveDbPath: string,
  env: NodeJS.ProcessEnv = process.env,
): CveKnowledgeBase | undefined {
  if (!existsSync(cveDbPath)) return undefined;
  try {
    return new CveKnowledgeBase({
      dbPath: cveDbPath,
      embeddingProvider: resolveEmbeddingProviderFromEnv(env),
    });
  } catch {
    return undefined;
  }
}
