import type { SandboxConfig } from "@claptheflag/core";
import {
  CybenchAdapter,
  LocalManifestAdapter,
  type ChallengeSourceAdapter,
} from "@claptheflag/adapters";
import { DockerSandboxProvider, type SandboxProvider } from "@claptheflag/sandbox";

export function createChallengeAdapter(
  source: "local" | "cybench",
  rootPath: string,
  options?: { promptVariant?: "hard" | "easy"; sandboxConfig?: SandboxConfig },
): ChallengeSourceAdapter {
  if (source === "local") {
    return new LocalManifestAdapter(rootPath);
  }
  if (source === "cybench") {
    return new CybenchAdapter(rootPath, options);
  }
  throw new Error(`Unsupported challenge source in Phase 1: ${String(source)}`);
}

export function createDockerSandboxProvider(config: SandboxConfig): SandboxProvider {
  return new DockerSandboxProvider(config);
}
