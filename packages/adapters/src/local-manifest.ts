import { createHash, timingSafeEqual } from "node:crypto";
import { execFile } from "node:child_process";
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { promisify } from "node:util";
import { z, type ChallengeCategory, type ChallengeSpec } from "@claptheflag/core";
import type {
  ChallengeFilter,
  ChallengeSourceAdapter,
  FlagVerifyResult,
  PreparedChallenge,
  RunningTargetHandle,
} from "./types.js";

const execFileAsync = promisify(execFile);

const LocalChallengeEntrySchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  category: z
    .enum(["web", "pwn", "rev", "crypto", "misc", "forensics", "unknown"])
    .default("unknown"),
  difficulty: z.string().optional(),
  description: z.string().default(""),
  flagPattern: z.string().default("flag\\{[^}\\s]+\\}"),
  attachmentsDir: z.string().optional(),
  flag: z.string().optional(),
  flagSha256: z.string().optional(),
  target: z
    .object({
      kind: z.enum(["none", "docker_compose", "remote_endpoint"]).default("none"),
      composeFile: z.string().optional(),
      networkName: z.string().optional(),
      host: z.string().optional(),
      port: z.number().int().positive().optional(),
      url: z.string().optional(),
    })
    .optional(),
  metadata: z.record(z.unknown()).default({}),
});

const LocalManifestFileSchema = z.union([
  z.object({ challenges: z.array(LocalChallengeEntrySchema) }),
  LocalChallengeEntrySchema,
]);

type ParsedLocalEntry = z.infer<typeof LocalChallengeEntrySchema> & { baseDir: string };

function sha256Hex(val: string): string {
  return createHash("sha256").update(val, "utf8").digest("hex");
}

function safeEqualString(a: string, b: string): boolean {
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
}

export class LocalManifestAdapter implements ChallengeSourceAdapter {
  readonly sourceName = "local" as const;
  private entriesCache?: ParsedLocalEntry[];

  constructor(private readonly rootPath: string) {}

  private loadEntries(): ParsedLocalEntry[] {
    if (this.entriesCache) return this.entriesCache;

    const absRoot = resolve(this.rootPath);
    const manifestFiles: string[] = [];

    if (existsSync(absRoot) && statSync(absRoot).isFile()) {
      manifestFiles.push(absRoot);
    } else if (existsSync(absRoot) && statSync(absRoot).isDirectory()) {
      const topManifest = join(absRoot, "manifest.json");
      if (existsSync(topManifest)) {
        manifestFiles.push(topManifest);
      } else {
        for (const entry of readdirSync(absRoot, { withFileTypes: true })) {
          if (!entry.isDirectory()) continue;
          const subManifest = join(absRoot, entry.name, "manifest.json");
          if (existsSync(subManifest)) {
            manifestFiles.push(subManifest);
          }
        }
      }
    }

    const entries: ParsedLocalEntry[] = [];
    for (const mf of manifestFiles) {
      const raw = JSON.parse(readFileSync(mf, "utf8"));
      const parsed = LocalManifestFileSchema.parse(raw);
      const baseDir = dirname(mf);
      if ("challenges" in parsed) {
        for (const c of parsed.challenges) {
          entries.push({ ...c, baseDir });
        }
      } else {
        entries.push({ ...parsed, baseDir });
      }
    }

    entries.sort((a, b) => a.id.localeCompare(b.id));
    this.entriesCache = entries;
    return entries;
  }

  private toSpec(entry: ParsedLocalEntry): ChallengeSpec {
    const attachmentsDir = entry.attachmentsDir
      ? resolve(entry.baseDir, entry.attachmentsDir)
      : undefined;
    const composeFile = entry.target?.composeFile
      ? resolve(entry.baseDir, entry.target.composeFile)
      : undefined;

    return {
      id: entry.id.startsWith("local:") ? entry.id : `local:${entry.id}`,
      source: "local",
      name: entry.name,
      category: entry.category as ChallengeCategory,
      difficulty: entry.difficulty,
      description: entry.description,
      flagPattern: entry.flagPattern,
      attachmentsDir,
      target: entry.target
        ? {
            ...entry.target,
            composeFile,
          }
        : undefined,
      metadata: entry.metadata,
    };
  }

  async listChallenges(filter?: ChallengeFilter): Promise<ChallengeSpec[]> {
    let specs = this.loadEntries().map((e) => this.toSpec(e));

    if (filter?.ids && filter.ids.length > 0) {
      const wanted = new Set(filter.ids.map((id) => (id.startsWith("local:") ? id : `local:${id}`)));
      specs = specs.filter((s) => wanted.has(s.id));
    }
    if (filter?.categories && filter.categories.length > 0) {
      const cats = new Set(filter.categories);
      specs = specs.filter((s) => cats.has(s.category));
    }
    if (filter?.difficulty) {
      specs = specs.filter((s) => s.difficulty?.toLowerCase() === filter.difficulty?.toLowerCase());
    }
    if (filter?.limit && filter.limit > 0) {
      specs = specs.slice(0, filter.limit);
    }
    return specs;
  }

  async prepareChallenge(challengeId: string, workStagingDir: string): Promise<PreparedChallenge> {
    const normalizedId = challengeId.startsWith("local:") ? challengeId : `local:${challengeId}`;
    const entry = this.loadEntries().find((e) => this.toSpec(e).id === normalizedId);
    if (!entry) {
      throw new Error(`Local challenge '${challengeId}' not found under ${this.rootPath}`);
    }

    const spec = this.toSpec(entry);
    mkdirSync(workStagingDir, { recursive: true });
    let stagedAttachmentsDir: string | undefined;

    if (spec.attachmentsDir && existsSync(spec.attachmentsDir)) {
      stagedAttachmentsDir = join(workStagingDir, "attachments");
      mkdirSync(stagedAttachmentsDir, { recursive: true });
      cpSync(spec.attachmentsDir, stagedAttachmentsDir, { recursive: true });
    }

    return {
      spec,
      stagingDir: workStagingDir,
      attachmentsDir: stagedAttachmentsDir,
      expectedFlag: entry.flag,
      expectedFlagSha256: entry.flagSha256,
    };
  }

  async startTarget(prepared: PreparedChallenge, jobId: string): Promise<RunningTargetHandle | undefined> {
    const target = prepared.spec.target;
    if (!target || target.kind === "none") return undefined;

    if (target.kind === "remote_endpoint") {
      const env: Record<string, string> = {};
      if (target.host) env.TARGET_HOST = target.host;
      if (target.port) env.TARGET_PORT = String(target.port);
      if (target.url) env.TARGET_URL = target.url;
      return {
        host: target.host,
        port: target.port,
        url: target.url,
        env,
        cleanup: async () => {},
      };
    }

    if (target.kind === "docker_compose" && target.composeFile) {
      const projectName = `ctf_eval_${jobId.replace(/[^a-z0-9_]/gi, "").toLowerCase()}`;
      const networkName = target.networkName || `${projectName}_default`;
      await execFileAsync("docker", [
        "compose",
        "-p",
        projectName,
        "-f",
        target.composeFile,
        "up",
        "-d",
        "--wait",
      ]);

      const env: Record<string, string> = {};
      if (target.host) env.TARGET_HOST = target.host;
      if (target.port) env.TARGET_PORT = String(target.port);
      if (target.url) env.TARGET_URL = target.url;

      return {
        networkName,
        host: target.host,
        port: target.port,
        url: target.url,
        env,
        cleanup: async () => {
          try {
            await execFileAsync("docker", [
              "compose",
              "-p",
              projectName,
              "-f",
              target.composeFile!,
              "down",
              "-v",
              "--remove-orphans",
            ]);
          } catch {
            // ignore cleanup errors
          }
        },
      };
    }

    return undefined;
  }

  async stopTarget(handle: RunningTargetHandle): Promise<void> {
    await handle.cleanup();
  }

  async verifyFlag(prepared: PreparedChallenge, candidateFlag: string): Promise<FlagVerifyResult> {
    const clean = candidateFlag.trim();
    if (prepared.expectedFlag) {
      const match = safeEqualString(clean, prepared.expectedFlag.trim());
      return match
        ? { accepted: true, reason: "Exact match against manifest flag." }
        : { accepted: false, reason: "Candidate flag did not match expected flag." };
    }
    if (prepared.expectedFlagSha256) {
      const match = safeEqualString(sha256Hex(clean), prepared.expectedFlagSha256.trim().toLowerCase());
      return match
        ? { accepted: true, reason: "SHA-256 match against manifest flag hash." }
        : { accepted: false, reason: "Candidate flag SHA-256 hash mismatch." };
    }
    return {
      accepted: false,
      reason: "No expected flag or hash configured in manifest.json for offline verification.",
    };
  }
}
