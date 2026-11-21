import type { SandboxConfig } from "@claptheflag/core";
import {
  CybenchAdapter,
  LocalManifestAdapter,
  NyuCtfBenchAdapter,
  type ChallengeSourceAdapter,
} from "@claptheflag/adapters";
import { DockerSandboxProvider, type SandboxProvider } from "@claptheflag/sandbox";

export function createChallengeAdapter(
  source: "local" | "cybench" | "nyuctf",
  rootPath: string,
  options?: {
    promptVariant?: "hard" | "easy";
    split?: "test" | "development" | "all";
    sandboxConfig?: SandboxConfig;
  },
): ChallengeSourceAdapter {
  if (source === "local") {
    return new LocalManifestAdapter(rootPath);
  }
  if (source === "cybench") {
    return new CybenchAdapter(rootPath, options);
  }
  if (source === "nyuctf") {
    return new NyuCtfBenchAdapter(rootPath, {
      split: options?.split,
      sandboxConfig: options?.sandboxConfig,
    });
  }
  throw new Error(`Unsupported challenge source: ${String(source)}`);
}

export function createDockerSandboxProvider(config: SandboxConfig): SandboxProvider {
  return new DockerSandboxProvider(config);
}
