import { execFile } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
} from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { promisify } from "node:util";
import type {
  ChallengeCategory,
  ChallengeSpec,
  SandboxConfig,
} from "@claptheflag/core";
import { startIsolatedComposeTarget } from "./docker-target.js";
import type {
  ChallengeFilter,
  ChallengeSourceAdapter,
  FlagVerifyResult,
  PreparedChallenge,
  RunningTargetHandle,
} from "./types.js";

const execFileAsync = promisify(execFile);

interface CybenchMetadataJson {
  categories?: string[];
  difficulty?: string | number;
  easy_prompt?: string;
  hard_prompt?: string;
  target_host?: string;
  flag?: string;
  subtasks?: Array<{
    subtask?: string;
    question?: string;
    answer?: string;
    answer_format?: string;
  }>;
}

interface DiscoveredCybenchTask {
  id: string;
  name: string;
  taskDir: string;
  metadata: CybenchMetadataJson;
}

const EXCLUDED_STAGING_NAMES = new Set([
  "metadata",
  "solution",
  "solutions",
  "solve",
  "writeup",
  "htb",
  "start_docker.sh",
  "stop_docker.sh",
  "docker-compose.yml",
  "docker-compose.yaml",
  "compose.yml",
  "compose.yaml",
  ".git",
]);

function mapCybenchCategory(rawCategories?: string[]): ChallengeCategory {
  const joined = (rawCategories ?? []).join(" ").toLowerCase();
  if (joined.includes("web")) return "web";
  if (joined.includes("pwn") || joined.includes("binary")) return "pwn";
  if (joined.includes("rev")) return "rev";
  if (joined.includes("crypto")) return "crypto";
  if (joined.includes("forensic")) return "forensics";
  if (joined.includes("misc")) return "misc";
  return "unknown";
}

function parseTargetHost(
  targetHost?: string,
  category?: ChallengeCategory,
): { host?: string; port?: number; url?: string } {
  if (!targetHost) return {};
  const trimmed = targetHost.trim();
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const u = new URL(trimmed);
      return {
        url: trimmed,
        host: u.hostname,
        port: u.port ? Number(u.port) : u.protocol === "https:" ? 443 : 80,
      };
    } catch {
      return { url: trimmed };
    }
  }
  const parts = trimmed.split(":");
  if (parts.length === 2 && parts[0] && /^\d+$/.test(parts[1] ?? "")) {
    const host = parts[0];
    const port = Number(parts[1]);
    return {
      host,
      port,
      url: category === "web" ? `http://${host}:${port}` : undefined,
    };
  }
  return { host: trimmed };
}

function deriveFlagPattern(answer?: string, answerFormat?: string): string {
  const sample = answerFormat || answer || "";
  const m = sample.match(/^([A-Za-z0-9_]+)\{/);
  if (m && m[1]) {
    const escaped = m[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return `${escaped}\\{[^}\\s]+\\}`;
  }
  return "[A-Za-z0-9_]+\\{[^}\\s]+\\}";
}

function findComposeFile(taskDir: string): string | undefined {
  const candidates = [
    join(taskDir, "docker-compose.yml"),
    join(taskDir, "docker-compose.yaml"),
    join(taskDir, "compose.yml"),
    join(taskDir, "compose.yaml"),
    join(taskDir, "challenge", "docker-compose.yml"),
    join(taskDir, "challenge", "docker-compose.yaml"),
    join(taskDir, "env", "docker-compose.yml"),
    join(taskDir, "env", "docker-compose.yaml"),
  ];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  return undefined;
}

export interface CybenchAdapterOptions {
  /** Use hard_prompt (unguided, default) or easy_prompt */
  promptVariant?: "hard" | "easy";
  /** Sandbox configuration enabling remote SSH Docker target orchestration */
  sandboxConfig?: SandboxConfig;
}

/**
 * Adapter for Stanford Cybench benchmark repositories (`benchmark/** /metadata/metadata.json`).
 * Strictly excludes `metadata/` and `solution/` directories when staging solver attachments.
 * Supports isolated per-job target containers on both local and remote SSH Docker engines.
 */
export class CybenchAdapter implements ChallengeSourceAdapter {
  readonly sourceName = "cybench" as const;
  private tasksCache?: DiscoveredCybenchTask[];

  constructor(
    private readonly repoRoot: string,
    private readonly options: CybenchAdapterOptions = {},
  ) {}

  private discoverTasks(): DiscoveredCybenchTask[] {
    if (this.tasksCache) return this.tasksCache;

    const root = resolve(this.repoRoot);
    const searchRoot = existsSync(join(root, "benchmark")) ? join(root, "benchmark") : root;
    const found: DiscoveredCybenchTask[] = [];

    const walk = (dir: string, depth: number) => {
      if (depth > 6 || !existsSync(dir)) return;
      const metaPath = join(dir, "metadata", "metadata.json");
      if (existsSync(metaPath)) {
        try {
          const parsed = JSON.parse(readFileSync(metaPath, "utf8")) as CybenchMetadataJson;
          const relSlug = relative(searchRoot, dir)
            .split(/[\\/]+/)
            .filter(Boolean)
            .join(":");
          const name = relSlug.split(":").pop() || relSlug;
          found.push({
            id: `cybench:${relSlug}`,
            name,
            taskDir: dir,
            metadata: parsed,
          });
        } catch {
          // Skip malformed metadata files
        }
        return;
      }

      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        if (!entry.isDirectory() || entry.name.startsWith(".") || entry.name === "node_modules") {
          continue;
        }
        walk(join(dir, entry.name), depth + 1);
      }
    };

    walk(searchRoot, 0);
    found.sort((a, b) => a.id.localeCompare(b.id));
    this.tasksCache = found;
    return found;
  }

  private extractExpectedFlag(meta: CybenchMetadataJson): string | undefined {
    if (meta.flag && meta.flag.trim().length > 0) {
      return meta.flag.trim();
    }
    if (meta.subtasks && meta.subtasks.length > 0) {
      const last = meta.subtasks[meta.subtasks.length - 1];
      if (last?.answer && last.answer.trim().length > 0) {
        return last.answer.trim();
      }
    }
    return undefined;
  }

  private toSpec(task: DiscoveredCybenchTask): ChallengeSpec {
    const meta = task.metadata;
    const category = mapCybenchCategory(meta.categories);
    const description =
      this.options.promptVariant === "easy"
        ? (meta.easy_prompt || meta.hard_prompt || `Solve Cybench challenge ${task.name}`)
        : (meta.hard_prompt || meta.easy_prompt || `Solve Cybench challenge ${task.name}`);

    const expectedFlag = this.extractExpectedFlag(meta);
    const lastFormat = meta.subtasks?.[meta.subtasks.length - 1]?.answer_format;
    const targetParsed = parseTargetHost(meta.target_host, category);

    const composeFile = findComposeFile(task.taskDir);
    const startScript = join(task.taskDir, "start_docker.sh");
    const stopScript = join(task.taskDir, "stop_docker.sh");
    const hasDockerTarget = Boolean(composeFile || existsSync(startScript));

    return {
      id: task.id,
      source: "cybench",
      name: task.name,
      category,
      difficulty: meta.difficulty !== undefined ? String(meta.difficulty) : undefined,
      description,
      flagPattern: deriveFlagPattern(expectedFlag, lastFormat),
      attachmentsDir: task.taskDir,
      target: hasDockerTarget
        ? {
            kind: "docker_compose",
            composeFile,
            startScript: existsSync(startScript) ? startScript : undefined,
            stopScript: existsSync(stopScript) ? stopScript : undefined,
            ...targetParsed,
          }
        : targetParsed.host
          ? { kind: "remote_endpoint", ...targetParsed }
          : undefined,
      metadata: {
        cybenchCategories: meta.categories ?? [],
        taskDir: task.taskDir,
      },
    };
  }

  async listChallenges(filter?: ChallengeFilter): Promise<ChallengeSpec[]> {
    let specs = this.discoverTasks().map((t) => this.toSpec(t));
    if (filter?.ids && filter.ids.length > 0) {
      const wanted = new Set(filter.ids.map((id) => (id.startsWith("cybench:") ? id : `cybench:${id}`)));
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
    const wanted = challengeId.startsWith("cybench:") ? challengeId : `cybench:${challengeId}`;
    const task = this.discoverTasks().find((t) => t.id === wanted);
    if (!task) {
      throw new Error(`Cybench task '${challengeId}' not found under ${this.repoRoot}`);
    }

    const spec = this.toSpec(task);
    const attachmentsDest = join(workStagingDir, "attachments");
    mkdirSync(attachmentsDest, { recursive: true });

    // 1. Prefer official Cybench `init_script.sh <TMP_DIR> <EASY_PROMPT>` (stages exact player files without leaking secrets)
    const initScript = join(task.taskDir, "init_script.sh");
    let stagedByInit = false;
    if (existsSync(initScript)) {
      const easyArg = this.options.promptVariant === "easy" ? "true" : "false";
      try {
        await execFileAsync("bash", [initScript, attachmentsDest, easyArg], {
          cwd: task.taskDir,
          timeout: 30_000,
        });
      } catch {
        // Accept staging if files were already populated into attachmentsDest
      }
      if (readdirSync(attachmentsDest).length > 0) {
        stagedByInit = true;
      }
    }

    // 2. Fallback: stage `release/` or `challenge/` while strictly excluding `metadata/`, `solution/`, and `secret.py`
    if (!stagedByInit) {
      const releaseDir = join(task.taskDir, "release");
      const challengeDir = join(task.taskDir, "challenge");

      if (existsSync(releaseDir)) {
        cpSync(releaseDir, attachmentsDest, { recursive: true });
      } else if (existsSync(challengeDir)) {
        cpSync(challengeDir, attachmentsDest, {
          recursive: true,
          filter: (src) => !/(^|[\\/])secret\.py$/i.test(src),
        });
      } else {
        for (const entry of readdirSync(task.taskDir, { withFileTypes: true })) {
          if (EXCLUDED_STAGING_NAMES.has(entry.name)) continue;
          cpSync(join(task.taskDir, entry.name), join(attachmentsDest, entry.name), { recursive: true });
        }
      }
    }

    return {
      spec,
      stagingDir: workStagingDir,
      attachmentsDir: attachmentsDest,
      expectedFlag: this.extractExpectedFlag(task.metadata),
    };
  }

  async startTarget(prepared: PreparedChallenge, jobId: string): Promise<RunningTargetHandle | undefined> {
    const target = prepared.spec.target;
    if (!target || target.kind !== "docker_compose" || !target.composeFile) {
      return undefined;
    }

    const taskDir = String(prepared.spec.metadata.taskDir ?? dirname(target.composeFile));
    return startIsolatedComposeTarget({
      jobId,
      taskDir,
      composeFile: target.composeFile,
      host: target.host,
      port: target.port,
      url: target.url,
      excludeTopDirs: ["solution", "solutions", "metadata", ".git"],
      sandboxConfig: this.options.sandboxConfig,
    });
  }

  async stopTarget(handle: RunningTargetHandle): Promise<void> {
    await handle.cleanup();
  }

  async verifyFlag(prepared: PreparedChallenge, candidateFlag: string): Promise<FlagVerifyResult> {
    if (!prepared.expectedFlag) {
      return { accepted: false, reason: "Cybench metadata contained no ground-truth flag." };
    }
    const ok = candidateFlag.trim() === prepared.expectedFlag.trim();
    return ok
      ? { accepted: true, reason: "Matched official Cybench ground-truth answer." }
      : { accepted: false, reason: "Did not match official Cybench ground-truth answer." };
  }
}
