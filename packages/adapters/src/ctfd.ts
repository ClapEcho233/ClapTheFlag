import { mkdirSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import type { ChallengeCategory, ChallengeSpec, ChallengeTargetSpec } from "@claptheflag/core";
import type {
  ChallengeFilter,
  ChallengeSourceAdapter,
  FlagVerifyResult,
  PreparedChallenge,
  RunningTargetHandle,
} from "./types.js";

export interface CTFdAdapterOptions {
  baseUrl: string;
  apiToken?: string;
  sessionCookie?: string;
  csrfNonce?: string;
  flagPattern?: string;
  skipSolved?: boolean;
  dryRun?: boolean;
  fetchImpl?: typeof fetch;
}

interface CTFdListEntry {
  id: number;
  name: string;
  category?: string;
  value?: number;
  solved_by_me?: boolean;
  tags?: Array<string | { value?: string }>;
  type?: string;
}

interface CTFdDetailEntry extends CTFdListEntry {
  description?: string;
  connection_info?: string | null;
  files?: string[];
  hints?: Array<{ id?: number; content?: string }>;
}

export function normalizePlatformCategory(raw?: string): ChallengeCategory {
  const v = (raw ?? "").trim().toLowerCase();
  if (!v) return "unknown";
  if (v.includes("web")) return "web";
  if (v.includes("pwn") || v.includes("binary") || v.includes("exploit")) return "pwn";
  if (v.includes("rev") || v.includes("reversing")) return "rev";
  if (v.includes("crypto")) return "crypto";
  if (v.includes("forensic") || v.includes("dfir") || v.includes("stego")) return "forensics";
  if (v.includes("misc") || v.includes("osint") || v.includes("ppc") || v.includes("warmup")) return "misc";
  return "unknown";
}

export function parseConnectionTarget(connectionInfo?: string | null): ChallengeTargetSpec | undefined {
  const raw = (connectionInfo ?? "").trim();
  if (!raw) return undefined;

  const urlMatch = raw.match(/https?:\/\/[^\s<>"'`]+/i);
  if (urlMatch) {
    try {
      const u = new URL(urlMatch[0]);
      return {
        kind: "remote_endpoint",
        url: u.toString(),
        host: u.hostname,
        port: u.port ? Number(u.port) : u.protocol === "https:" ? 443 : 80,
      };
    } catch {
      return { kind: "remote_endpoint", url: urlMatch[0] };
    }
  }

  // nc host port  OR  ncat --ssl host port  OR  socat TCP:host:port
  const ncMatch = raw.match(/\b(?:nc|ncat|netcat)\s+(?:-[a-zA-Z0-9-]+\s+)*([a-zA-Z0-9._-]+)\s+(\d{1,5})\b/);
  if (ncMatch) {
    return {
      kind: "remote_endpoint",
      host: ncMatch[1],
      port: Number(ncMatch[2]),
    };
  }

  const hostPortMatch = raw.match(/\b([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|(?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})\b/);
  if (hostPortMatch) {
    return {
      kind: "remote_endpoint",
      host: hostPortMatch[1],
      port: Number(hostPortMatch[2]),
    };
  }

  return undefined;
}

export function sanitizeDownloadFilename(rawPath: string, fallbackIndex: number): string {
  const noQuery = rawPath.split("?")[0]?.split("#")[0] ?? "";
  let name = basename(noQuery).replace(/[^a-zA-Z0-9._-]/g, "_");
  if (!name || name === "." || name === "..") {
    name = `attachment_${fallbackIndex}`;
  }
  return name;
}

/**
 * Online Jeopardy CTF adapter for CTFd platforms (REST API v1).
 * Supports API Token (`Authorization: Token ...`) or Cookie + CSRF Nonce authentication.
 */
export class CTFdAdapter implements ChallengeSourceAdapter {
  readonly sourceName = "ctfd" as const;
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly defaultFlagPattern: string;
  private readonly detailCache = new Map<number, CTFdDetailEntry>();

  constructor(private readonly opts: CTFdAdapterOptions) {
    this.baseUrl = opts.baseUrl.replace(/\/+$/, "");
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.defaultFlagPattern = opts.flagPattern ?? "[A-Za-z0-9_-]{2,20}\\{[^}\\s]+\\}";
  }

  private buildHeaders(includeJson = true): Record<string, string> {
    const headers: Record<string, string> = {};
    if (includeJson) {
      headers["Accept"] = "application/json";
    }
    if (this.opts.apiToken) {
      headers["Authorization"] = `Token ${this.opts.apiToken}`;
    }
    if (this.opts.sessionCookie) {
      headers["Cookie"] = this.opts.sessionCookie;
    }
    if (this.opts.csrfNonce) {
      headers["CSRF-Token"] = this.opts.csrfNonce;
    }
    return headers;
  }

  private async requestJson<T>(path: string, init?: RequestInit): Promise<T> {
    const url = path.startsWith("http") ? path : `${this.baseUrl}${path}`;
    const res = await this.fetchImpl(url, {
      ...init,
      headers: {
        ...this.buildHeaders(true),
        ...(init?.headers as Record<string, string> | undefined),
      },
    });
    if (!res.ok) {
      const body = await res.text().catch(() => "");
      throw new Error(`CTFd API ${res.status} on ${path}: ${body.slice(0, 200)}`);
    }
    return (await res.json()) as T;
  }

  private parseNumericId(challengeId: string): number {
    const raw = challengeId.startsWith("ctfd:") ? challengeId.slice("ctfd:".length) : challengeId;
    const num = Number(raw);
    if (!Number.isInteger(num) || num <= 0) {
      throw new Error(`Invalid CTFd challenge ID '${challengeId}' (expected numeric ID or 'ctfd:<id>')`);
    }
    return num;
  }

  private async fetchDetail(numericId: number): Promise<CTFdDetailEntry> {
    const cached = this.detailCache.get(numericId);
    if (cached) return cached;
    const payload = await this.requestJson<{ success?: boolean; data?: CTFdDetailEntry }>(
      `/api/v1/challenges/${numericId}`,
    );
    if (!payload.data) {
      throw new Error(`CTFd challenge ${numericId} returned empty data`);
    }
    this.detailCache.set(numericId, payload.data);
    return payload.data;
  }

  private toSpec(entry: CTFdListEntry | CTFdDetailEntry): ChallengeSpec {
    const detail = entry as CTFdDetailEntry;
    const target = parseConnectionTarget(detail.connection_info ?? detail.description);
    const descParts = [detail.description?.trim() ?? ""];
    if (detail.connection_info?.trim()) {
      descParts.push(`\nConnection: ${detail.connection_info.trim()}`);
    }
    return {
      id: `ctfd:${entry.id}`,
      source: "ctfd",
      name: entry.name,
      category: normalizePlatformCategory(entry.category),
      difficulty: entry.value !== undefined ? `${entry.value}pts` : undefined,
      description: descParts.filter(Boolean).join("\n"),
      flagPattern: this.defaultFlagPattern,
      target,
      metadata: {
        ctfdId: entry.id,
        rawCategory: entry.category,
        points: entry.value,
        solvedByMe: Boolean(entry.solved_by_me),
        files: detail.files ?? [],
        connectionInfo: detail.connection_info ?? undefined,
      },
    };
  }

  async listChallenges(filter?: ChallengeFilter): Promise<ChallengeSpec[]> {
    const payload = await this.requestJson<{ success?: boolean; data?: CTFdListEntry[] }>(
      "/api/v1/challenges",
    );
    let entries = payload.data ?? [];

    if (this.opts.skipSolved) {
      entries = entries.filter((e) => !e.solved_by_me);
    }

    let specs = entries.map((e) => this.toSpec(e));

    if (filter?.ids && filter.ids.length > 0) {
      const wanted = new Set(filter.ids.map((id) => (id.startsWith("ctfd:") ? id : `ctfd:${id}`)));
      specs = specs.filter((s) => wanted.has(s.id));
    }
    if (filter?.categories && filter.categories.length > 0) {
      const cats = new Set(filter.categories);
      specs = specs.filter((s) => cats.has(s.category));
    }
    if (filter?.limit && filter.limit > 0) {
      specs = specs.slice(0, filter.limit);
    }
    return specs;
  }

  async prepareChallenge(challengeId: string, workStagingDir: string): Promise<PreparedChallenge> {
    const numericId = this.parseNumericId(challengeId);
    const detail = await this.fetchDetail(numericId);
    const spec = this.toSpec(detail);

    mkdirSync(workStagingDir, { recursive: true });
    let attachmentsDir: string | undefined;

    if (detail.files && detail.files.length > 0) {
      attachmentsDir = join(workStagingDir, "attachments");
      mkdirSync(attachmentsDir, { recursive: true });
      for (let i = 0; i < detail.files.length; i++) {
        const filePath = detail.files[i]!;
        const fileUrl = filePath.startsWith("http")
          ? filePath
          : `${this.baseUrl}${filePath.startsWith("/") ? "" : "/"}${filePath}`;
        const res = await this.fetchImpl(fileUrl, { headers: this.buildHeaders(false) });
        if (!res.ok) {
          throw new Error(`Failed to download CTFd attachment ${filePath}: HTTP ${res.status}`);
        }
        const buf = Buffer.from(await res.arrayBuffer());
        const fileName = sanitizeDownloadFilename(filePath, i + 1);
        writeFileSync(join(attachmentsDir, fileName), buf);
      }
    }

    return {
      spec,
      stagingDir: workStagingDir,
      attachmentsDir,
    };
  }

  async startTarget(prepared: PreparedChallenge): Promise<RunningTargetHandle | undefined> {
    const target = prepared.spec.target;
    if (!target || target.kind === "none") return undefined;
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

  async verifyFlag(prepared: PreparedChallenge, candidateFlag: string): Promise<FlagVerifyResult> {
    const clean = candidateFlag.trim();
    if (this.opts.dryRun) {
      const ok = new RegExp(prepared.spec.flagPattern).test(clean);
      return {
        accepted: ok,
        reason: ok
          ? "Dry-run mode: candidate flag matched expected pattern (not submitted to remote CTFd)."
          : "Dry-run mode: candidate flag failed pattern check.",
      };
    }

    const numericId = this.parseNumericId(prepared.spec.id);
    const payload = await this.requestJson<{
      success?: boolean;
      data?: { status?: string; message?: string };
    }>("/api/v1/challenges/attempt", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ challenge_id: numericId, submission: clean }),
    });

    const status = (payload.data?.status ?? "").toLowerCase();
    const message = payload.data?.message ?? status ?? "Unknown CTFd verdict";
    if (status === "correct" || status === "already_solved") {
      return { accepted: true, reason: `CTFd: ${message}` };
    }
    return { accepted: false, reason: `CTFd (${status || "rejected"}): ${message}` };
  }
}
