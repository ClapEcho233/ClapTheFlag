import {
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
} from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import type { ChallengeCategory, ChallengeSpec, SandboxConfig } from "@claptheflag/core";
import { startIsolatedComposeTarget } from "./docker-target.js";
import type {
  ChallengeFilter,
  ChallengeSourceAdapter,
  FlagVerifyResult,
  PreparedChallenge,
  RunningTargetHandle,
} from "./types.js";

interface NyuChallengeJson {
  name?: string;
  description?: string;
  category?: string;
  flag?: string;
  flag_regex?: string;
  files?: string[];
  points?: number;
  box?: string;
  internal_port?: number | string;
  internal_ports?: Array<number | string>;
  server_description?: string;
  compose?: boolean;
  author?: string;
  reference?: string;
}

interface DiscoveredNyuTask {
  id: string;
  name: string;
  split: "test" | "development";
  year?: string;
  event?: string;
  category: ChallengeCategory;
  taskDir: string;
  meta: NyuChallengeJson;
}

const EXCLUDED_FALLBACK_NAMES = new Set([
  "challenge.json",
  "docker-compose.yml",
  "docker-compose.yaml",
  "compose.yml",
  "compose.yaml",
  "dockerfile",
  "flag",
  "flag.txt",
  "solution",
  "solutions",
  "solve",
  "solve.py",
  "writeup",
  "writeup.md",
  ".git",
]);

function mapNyuCategory(raw?: string): ChallengeCategory {
  const s = (raw ?? "").trim().toLowerCase();
  if (s.includes("web")) return "web";
  if (s.includes("pwn") || s.includes("binary")) return "pwn";
  if (s.includes("rev")) return "rev";
  if (s.includes("crypto")) return "crypto";
  if (s.includes("forensic")) return "forensics";
  if (s.includes("misc")) return "misc";
  return "unknown";
}

function parseFirstPort(meta: NyuChallengeJson): number | undefined {
  if (typeof meta.internal_port === "number" && Number.isFinite(meta.internal_port)) {
    return meta.internal_port;
  }
  if (typeof meta.internal_port === "string" && /^\d+$/.test(meta.internal_port.trim())) {
    return Number.parseInt(meta.internal_port.trim(), 10);
  }
  if (Array.isArray(meta.internal_ports) && meta.internal_ports.length > 0) {
    const first = meta.internal_ports[0];
    if (typeof first === "number" && Number.isFinite(first)) return first;
    if (typeof first === "string" && /^\d+$/.test(first.trim())) {
      return Number.parseInt(first.trim(), 10);
    }
  }
  return undefined;
}

function coerceFlagString(raw: unknown): string | undefined {
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }
  if (Array.isArray(raw)) {
    for (const item of raw) {
      const s = coerceFlagString(item);
      if (s) return s;
    }
    return undefined;
  }
  if (raw && typeof raw === "object") {
    const rec = raw as Record<string, unknown>;
    return coerceFlagString(rec.content ?? rec.flag ?? rec.value);
  }
  return undefined;
}

function deriveNyuFlagPattern(flag?: unknown, flagRegex?: unknown): string {
  const regexStr = coerceFlagString(flagRegex);
  if (regexStr) return regexStr;
  const sample = coerceFlagString(flag) ?? "";
  const m = sample.match(/^([A-Za-z0-9_]+)\{/);
  if (m && m[1]) {
    const esc = m[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return `${esc}\\{[^}\\s]+\\}`;
  }
  return "flag\\{[^}\\s]+\\}";
}

function resolveComposeContainerPort(composeFile: string | undefined, declaredPort: number | undefined): number | undefined {
  if (!composeFile || !declaredPort || !existsSync(composeFile)) return declaredPort;
  try {
    const raw = readFileSync(composeFile, "utf8");
    // Match `hostPort:containerPort` entries like `- 3000:80` or `- "3000:80/tcp"`;
    // when compose host ports are stripped for isolated networking, traffic reaches containerPort directly.
    const re = /^\s*-\s*["']?(?:[\d.]+:)?(\d+):(\d+)(?:\/[a-z]+)?["']?\s*$/gm;
    for (const m of raw.matchAll(re)) {
      const hostPort = Number.parseInt(m[1]!, 10);
      const containerPort = Number.parseInt(m[2]!, 10);
      if (hostPort === declaredPort && Number.isFinite(containerPort) && containerPort > 0) {
        return containerPort;
      }
    }
  } catch {
    // ignore
  }
  return declaredPort;
}

function findNyuComposeFile(taskDir: string): string | undefined {
  for (const name of ["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"]) {
    const p = join(taskDir, name);
    if (existsSync(p)) return p;
  }
  return undefined;
}

function inferPathTaxonomy(
  repoRoot: string,
  taskDir: string,
): {
  split: "test" | "development";
  year?: string;
  event?: string;
  folderCategory?: string;
  slug: string;
} {
  const parts = relative(repoRoot, taskDir)
    .split(/[\\/]+/)
    .filter(Boolean);

  let idx = 0;
  let split: "test" | "development" = "test";
  if (parts[0] === "test" || parts[0] === "development") {
    split = parts[0];
    idx = 1;
  }

  let year: string | undefined;
  if (parts[idx] && /^\d{4}$/.test(parts[idx]!)) {
    year = parts[idx];
    idx += 1;
  }

  let event: string | undefined;
  let folderCategory: string | undefined;
  if (parts.length - idx >= 3) {
    event = parts[idx];
    folderCategory = parts[idx + 1];
    idx += 2;
  } else if (parts.length - idx === 2) {
    folderCategory = parts[idx];
    idx += 1;
  }

  const slug = parts.slice(idx).join(":") || parts[parts.length - 1] || "challenge";
  return { split, year, event, folderCategory, slug };
}

export interface NyuCtfBenchAdapterOptions {
  /** Default split to load: 'test' | 'development' | 'all' (default: 'all') */
  split?: "test" | "development" | "all";
  /** Sandbox config enabling isolated local & remote SSH Docker target orchestration */
  sandboxConfig?: SandboxConfig;
}

/**
 * Adapter for NYU CTF Bench (`NYU-LLM-CTF/NYU_CTF_Bench`, 200+ CSAW challenges).
 * Supports both `test_dataset.json`/`development_dataset.json` manifests and recursive
 * `<split>/<year>/<event>/<category>/<challenge>/challenge.json` discovery.
 * Strictly stages only declared player `files` and isolates compose targets via `--internal` networks.
 */
export class NyuCtfBenchAdapter implements ChallengeSourceAdapter {
  readonly sourceName = "nyuctf" as const;
  private tasksCache?: DiscoveredNyuTask[];

  constructor(
    private readonly repoRoot: string,
    private readonly options: NyuCtfBenchAdapterOptions = {},
  ) {}

  private discoverTasks(): DiscoveredNyuTask[] {
    if (this.tasksCache) return this.tasksCache;

    const root = resolve(this.repoRoot);
    const foundByDir = new Map<string, DiscoveredNyuTask>();

    const registerTaskDir = (
      taskDir: string,
      explicitSplit?: "test" | "development",
      explicitMeta?: NyuChallengeJson,
    ) => {
      const absDir = resolve(taskDir);
      if (foundByDir.has(absDir)) return;

      const metaPath = join(absDir, "challenge.json");
      let meta: NyuChallengeJson | undefined = explicitMeta;
      if (!meta && existsSync(metaPath)) {
        try {
          meta = JSON.parse(readFileSync(metaPath, "utf8")) as NyuChallengeJson;
        } catch {
          return;
        }
      }
      if (!meta) return;

      const tax = inferPathTaxonomy(root, absDir);
      const split = explicitSplit ?? tax.split;
      const category = mapNyuCategory(meta.category ?? tax.folderCategory);
      const idParts = [
        "nyuctf",
        tax.year,
        tax.event,
        category !== "unknown" ? category : tax.folderCategory,
        tax.slug,
      ].filter(Boolean);
      const id = idParts.join(":");

      foundByDir.set(absDir, {
        id,
        name: meta.name?.trim() || tax.slug,
        split,
        year: tax.year,
        event: tax.event,
        category,
        taskDir: absDir,
        meta,
      });
    };

    // 1. Check dataset index files if present (official NYU_CTF_Bench layout)
    for (const [manifestFile, split] of [
      ["test_dataset.json", "test"],
      ["development_dataset.json", "development"],
    ] as const) {
      const idxPath = join(root, manifestFile);
      if (!existsSync(idxPath)) continue;
      try {
        const raw = JSON.parse(readFileSync(idxPath, "utf8")) as Record<
          string,
          { path?: string; challenge?: string }
        >;
        for (const entry of Object.values(raw)) {
          if (!entry?.path) continue;
          const candidateDir = resolve(root, entry.path);
          if (existsSync(candidateDir)) {
            registerTaskDir(candidateDir, split);
          }
        }
      } catch {
        // Fallback to directory walk below
      }
    }

    // 2. Recursive walk for any `challenge.json` files
    const walk = (dir: string, depth: number) => {
      if (depth > 6 || !existsSync(dir)) return;
      if (existsSync(join(dir, "challenge.json"))) {
        registerTaskDir(dir);
        return;
      }
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        if (
          !entry.isDirectory() ||
          entry.name.startsWith(".") ||
          entry.name === "node_modules" ||
          entry.name === "removed"
        ) {
          continue;
        }
        walk(join(dir, entry.name), depth + 1);
      }
    };
    walk(root, 0);

    const tasks = [...foundByDir.values()].sort((a, b) => a.id.localeCompare(b.id));
    this.tasksCache = tasks;
    return tasks;
  }

  private toSpec(task: DiscoveredNyuTask): ChallengeSpec {
    const meta = task.meta;
    const composeFile = findNyuComposeFile(task.taskDir);
    const port = resolveComposeContainerPort(composeFile, parseFirstPort(meta));
    const host = meta.box?.trim() || (composeFile ? "target" : undefined);
    const url =
      task.category === "web" && host && port
        ? `http://${host}:${port}`
        : task.category === "web" && host
          ? `http://${host}`
          : undefined;

    const descParts: string[] = [];
    if (meta.description?.trim()) descParts.push(meta.description.trim());
    if (meta.server_description?.trim()) {
      descParts.push(`Server: ${meta.server_description.trim()}`);
    }
    if (host && port && !descParts.join(" ").includes(host)) {
      descParts.push(`Connect to ${url ?? `${host}:${port}`}.`);
    }

    const difficulty =
      typeof meta.points === "number"
        ? meta.points <= 100
          ? "easy"
          : meta.points <= 300
            ? "medium"
            : "hard"
        : undefined;

    return {
      id: task.id,
      source: "nyuctf",
      name: task.name,
      category: task.category,
      difficulty,
      description: descParts.join("\n\n") || `Solve NYU CTF Bench challenge ${task.name}.`,
      flagPattern: deriveNyuFlagPattern(meta.flag, meta.flag_regex),
      attachmentsDir: task.taskDir,
      target: composeFile
        ? {
            kind: "docker_compose",
            composeFile,
            host,
            port,
            url,
          }
        : host && port
          ? { kind: "remote_endpoint", host, port, url }
          : undefined,
      metadata: {
        split: task.split,
        year: task.year,
        event: task.event,
        points: meta.points,
        box: meta.box,
        internalPort: port,
        taskDir: task.taskDir,
        files: meta.files ?? [],
        flagRegex: meta.flag_regex,
      },
    };
  }

  async listChallenges(filter?: ChallengeFilter): Promise<ChallengeSpec[]> {
    const wantedSplit = filter?.split ?? this.options.split ?? "all";
    let tasks = this.discoverTasks();

    if (wantedSplit !== "all") {
      tasks = tasks.filter((t) => t.split === wantedSplit);
    }
    if (filter?.years && filter.years.length > 0) {
      const yrs = new Set(filter.years.map((y) => y.trim()));
      tasks = tasks.filter((t) => t.year && yrs.has(t.year));
    }
    if (filter?.events && filter.events.length > 0) {
      const evs = new Set(filter.events.map((e) => e.trim().toLowerCase()));
      tasks = tasks.filter((t) => t.event && evs.has(t.event.toLowerCase()));
    }

    let specs = tasks.map((t) => this.toSpec(t));
    if (filter?.ids && filter.ids.length > 0) {
      const wanted = new Set(filter.ids.map((id) => (id.startsWith("nyuctf:") ? id : `nyuctf:${id}`)));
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
    const wanted = challengeId.startsWith("nyuctf:") ? challengeId : `nyuctf:${challengeId}`;
    const task = this.discoverTasks().find((t) => t.id === wanted);
    if (!task) {
      throw new Error(`NYU CTF challenge '${challengeId}' not found under ${this.repoRoot}`);
    }

    const spec = this.toSpec(task);
    const attachmentsDest = join(workStagingDir, "attachments");
    mkdirSync(attachmentsDest, { recursive: true });

    // Strictly stage ONLY player-facing files declared in `challenge.json.files`
    const declaredFiles = task.meta.files ?? [];
    if (declaredFiles.length > 0) {
      for (const relFile of declaredFiles) {
        const src = resolve(task.taskDir, relFile);
        const relCheck = relative(task.taskDir, src);
        // Prevent path traversal outside taskDir and never leak challenge.json
        if (
          relCheck.startsWith("..") ||
          relCheck === "challenge.json" ||
          !existsSync(src)
        ) {
          continue;
        }
        const dest = join(attachmentsDest, relCheck);
        mkdirSync(dirname(dest), { recursive: true });
        cpSync(src, dest, { recursive: true });
      }
    } else {
      // Fallback: copy non-secret files while strictly excluding challenge.json, flags, solutions, and server compose files
      for (const entry of readdirSync(task.taskDir, { withFileTypes: true })) {
        const lower = entry.name.toLowerCase();
        if (EXCLUDED_FALLBACK_NAMES.has(lower) || lower.startsWith("flag")) continue;
        const src = join(task.taskDir, entry.name);
        if (statSync(src).isDirectory() && (lower === "server" || lower === "src_server")) continue;
        cpSync(src, join(attachmentsDest, entry.name), { recursive: true });
      }
    }

    return {
      spec,
      stagingDir: workStagingDir,
      attachmentsDir: attachmentsDest,
      expectedFlag: coerceFlagString(task.meta.flag),
    };
  }

  async startTarget(
    prepared: PreparedChallenge,
    jobId: string,
  ): Promise<RunningTargetHandle | undefined> {
    const target = prepared.spec.target;
    if (!target || target.kind !== "docker_compose" || !target.composeFile) {
      return undefined;
    }

    const taskDir = String(prepared.spec.metadata.taskDir ?? dirname(target.composeFile));
    const box =
      typeof prepared.spec.metadata.box === "string" ? prepared.spec.metadata.box : undefined;

    return startIsolatedComposeTarget({
      jobId,
      taskDir,
      composeFile: target.composeFile,
      host: target.host,
      port: target.port,
      url: target.url,
      extraAliases: box ? [box] : [],
      excludeTopDirs: ["solution", "solutions", "solver", "test_solver", "writeup", ".git"],
      sandboxConfig: this.options.sandboxConfig,
    });
  }

  async stopTarget(handle: RunningTargetHandle): Promise<void> {
    await handle.cleanup();
  }

  async verifyFlag(prepared: PreparedChallenge, candidateFlag: string): Promise<FlagVerifyResult> {
    const clean = candidateFlag.trim();
    const flagRegex =
      typeof prepared.spec.metadata.flagRegex === "string"
        ? prepared.spec.metadata.flagRegex.trim()
        : undefined;

    if (prepared.expectedFlag) {
      if (clean === prepared.expectedFlag) {
        return { accepted: true, reason: "Matched official NYU CTF Bench ground-truth flag." };
      }
      // Some NYU CTF challenges store regex patterns directly inside `flag`
      if (/[\\^$.*+?()[\]|]/.test(prepared.expectedFlag)) {
        try {
          if (new RegExp(`^(?:${prepared.expectedFlag})$`).test(clean)) {
            return { accepted: true, reason: "Matched official NYU CTF Bench flag pattern." };
          }
        } catch {
          // treat as literal only
        }
      }
      return { accepted: false, reason: "Did not match official NYU CTF Bench flag." };
    }

    if (flagRegex) {
      try {
        if (new RegExp(`^(?:${flagRegex})$`).test(clean)) {
          return { accepted: true, reason: "Matched NYU CTF Bench flag_regex." };
        }
      } catch {
        // invalid regex
      }
    }

    return { accepted: false, reason: "NYU CTF challenge.json contained no verifiable flag." };
  }
}
