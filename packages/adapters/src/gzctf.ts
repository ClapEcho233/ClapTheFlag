import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { ChallengeSpec } from "@claptheflag/core";
import {
  normalizePlatformCategory,
  parseConnectionTarget,
  sanitizeDownloadFilename,
} from "./ctfd.js";
import type {
  ChallengeFilter,
  ChallengeSourceAdapter,
  FlagVerifyResult,
  PreparedChallenge,
  RunningTargetHandle,
} from "./types.js";

export interface GZCTFAdapterOptions {
  baseUrl: string;
  gameId: number | string;
  sessionCookie?: string;
  apiToken?: string;
  flagPattern?: string;
  skipSolved?: boolean;
  autoSpawnContainer?: boolean;
  dryRun?: boolean;
  fetchImpl?: typeof fetch;
}

interface GZCTFChallengeSummary {
  id: number;
  title: string;
  category?: string;
  score?: number;
  solved?: boolean;
  isSolved?: boolean;
  type?: string;
}

interface GZCTFGameDetailsResponse {
  challenges?: Record<string, GZCTFChallengeSummary[]> | GZCTFChallengeSummary[];
}

interface GZCTFChallengeDetail {
  id: number;
  title: string;
  category?: string;
  content?: string;
  score?: number;
  type?: string;
  hints?: string[];
  context?: {
    url?: string;
    fileName?: string;
    instanceEntry?: string;
    closeTime?: number;
  };
}

/**
 * Online Jeopardy CTF adapter for GZ::CTF platforms.
 * Supports challenge discovery via `/api/game/:gameId/details`, attachment download,
 * optional dynamic per-team container lifecycle, and live flag submission.
 */
export class GZCTFAdapter implements ChallengeSourceAdapter {
  readonly sourceName = "gzctf" as const;
  private readonly baseUrl: string;
  private readonly gameId: string;
  private readonly fetchImpl: typeof fetch;
  private readonly defaultFlagPattern: string;
  private readonly detailCache = new Map<number, GZCTFChallengeDetail>();

  constructor(private readonly opts: GZCTFAdapterOptions) {
    this.baseUrl = opts.baseUrl.replace(/\/+$/, "");
    this.gameId = String(opts.gameId);
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.defaultFlagPattern = opts.flagPattern ?? "[A-Za-z0-9_-]{2,20}\\{[^}\\s]+\\}";
  }

  private buildHeaders(includeJson = true): Record<string, string> {
    const headers: Record<string, string> = {};
    if (includeJson) headers["Accept"] = "application/json";
    if (this.opts.sessionCookie) headers["Cookie"] = this.opts.sessionCookie;
    if (this.opts.apiToken) headers["Authorization"] = `Bearer ${this.opts.apiToken}`;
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
      throw new Error(`GZ::CTF API ${res.status} on ${path}: ${body.slice(0, 200)}`);
    }
    const text = await res.text();
    return (text ? JSON.parse(text) : {}) as T;
  }

  private parseNumericId(challengeId: string): number {
    const prefix = `gzctf:${this.gameId}:`;
    let raw = challengeId;
    if (raw.startsWith(prefix)) raw = raw.slice(prefix.length);
    else if (raw.startsWith("gzctf:")) raw = raw.slice("gzctf:".length).split(":").pop() ?? raw;
    const num = Number(raw);
    if (!Number.isInteger(num) || num <= 0) {
      throw new Error(`Invalid GZ::CTF challenge ID '${challengeId}'`);
    }
    return num;
  }

  private async fetchDetail(numericId: number): Promise<GZCTFChallengeDetail> {
    const cached = this.detailCache.get(numericId);
    if (cached) return cached;
    const detail = await this.requestJson<GZCTFChallengeDetail>(
      `/api/game/${this.gameId}/challenges/${numericId}`,
    );
    this.detailCache.set(numericId, detail);
    return detail;
  }

  private toSpec(
    item: GZCTFChallengeSummary | GZCTFChallengeDetail,
    categoryOverride?: string,
  ): ChallengeSpec {
    const detail = item as GZCTFChallengeDetail;
    const rawCat = categoryOverride ?? item.category;
    const target = parseConnectionTarget(detail.context?.instanceEntry ?? detail.content);
    const isDynamic =
      typeof item.type === "string" && item.type.toLowerCase().includes("container");

    return {
      id: `gzctf:${this.gameId}:${item.id}`,
      source: "gzctf",
      name: item.title,
      category: normalizePlatformCategory(rawCat),
      difficulty: item.score !== undefined ? `${item.score}pts` : undefined,
      description: detail.content ?? "",
      flagPattern: this.defaultFlagPattern,
      target,
      metadata: {
        gameId: this.gameId,
        gzctfId: item.id,
        rawCategory: rawCat,
        points: item.score,
        challengeType: item.type,
        isDynamicContainer: isDynamic,
        attachmentUrl: detail.context?.url,
      },
    };
  }

  async listChallenges(filter?: ChallengeFilter): Promise<ChallengeSpec[]> {
    const payload = await this.requestJson<GZCTFGameDetailsResponse>(
      `/api/game/${this.gameId}/details`,
    );

    const flat: Array<{ item: GZCTFChallengeSummary; cat?: string }> = [];
    if (Array.isArray(payload.challenges)) {
      for (const item of payload.challenges) {
        flat.push({ item, cat: item.category });
      }
    } else if (payload.challenges && typeof payload.challenges === "object") {
      for (const [catName, list] of Object.entries(payload.challenges)) {
        if (!Array.isArray(list)) continue;
        for (const item of list) {
          flat.push({ item, cat: item.category ?? catName });
        }
      }
    }

    let filtered = flat;
    if (this.opts.skipSolved) {
      filtered = filtered.filter(({ item }) => !item.solved && !item.isSolved);
    }

    let specs = filtered.map(({ item, cat }) => this.toSpec(item, cat));

    if (filter?.ids && filter.ids.length > 0) {
      const wanted = new Set(
        filter.ids.map((id) =>
          id.startsWith("gzctf:") ? id : `gzctf:${this.gameId}:${id}`,
        ),
      );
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

    const attachmentUrl = detail.context?.url;
    if (attachmentUrl) {
      attachmentsDir = join(workStagingDir, "attachments");
      mkdirSync(attachmentsDir, { recursive: true });
      const resolvedUrl = attachmentUrl.startsWith("http")
        ? attachmentUrl
        : `${this.baseUrl}${attachmentUrl.startsWith("/") ? "" : "/"}${attachmentUrl}`;
      const res = await this.fetchImpl(resolvedUrl, { headers: this.buildHeaders(false) });
      if (!res.ok) {
        throw new Error(`Failed to download GZ::CTF attachment ${attachmentUrl}: HTTP ${res.status}`);
      }
      const buf = Buffer.from(await res.arrayBuffer());
      const fileName = sanitizeDownloadFilename(detail.context?.fileName ?? attachmentUrl, 1);
      writeFileSync(join(attachmentsDir, fileName), buf);
    }

    return {
      spec,
      stagingDir: workStagingDir,
      attachmentsDir,
    };
  }

  async startTarget(prepared: PreparedChallenge): Promise<RunningTargetHandle | undefined> {
    const numericId = this.parseNumericId(prepared.spec.id);
    const isDynamic = Boolean(prepared.spec.metadata.isDynamicContainer);

    if (isDynamic && this.opts.autoSpawnContainer !== false) {
      const containerResp = await this.requestJson<{ entry?: string; ip?: string; port?: number }>(
        `/api/game/${this.gameId}/container/${numericId}`,
        { method: "POST" },
      );
      const parsed =
        parseConnectionTarget(containerResp.entry) ??
        (containerResp.ip && containerResp.port
          ? { kind: "remote_endpoint" as const, host: containerResp.ip, port: containerResp.port }
          : undefined);

      const env: Record<string, string> = {};
      if (parsed?.host) env.TARGET_HOST = parsed.host;
      if (parsed?.port) env.TARGET_PORT = String(parsed.port);
      if (parsed?.url) env.TARGET_URL = parsed.url;

      return {
        host: parsed?.host,
        port: parsed?.port,
        url: parsed?.url,
        env,
        cleanup: async () => {
          try {
            await this.requestJson(`/api/game/${this.gameId}/container/${numericId}`, {
              method: "DELETE",
            });
          } catch {
            // ignore container stop errors
          }
        },
      };
    }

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

  async stopTarget(handle: RunningTargetHandle): Promise<void> {
    await handle.cleanup();
  }

  async verifyFlag(prepared: PreparedChallenge, candidateFlag: string): Promise<FlagVerifyResult> {
    const clean = candidateFlag.trim();
    if (this.opts.dryRun) {
      const ok = new RegExp(prepared.spec.flagPattern).test(clean);
      return {
        accepted: ok,
        reason: ok
          ? "Dry-run mode: candidate flag matched pattern (not submitted to GZ::CTF)."
          : "Dry-run mode: candidate flag failed pattern check.",
      };
    }

    const numericId = this.parseNumericId(prepared.spec.id);
    const submitResp = await this.requestJson<string | { status?: string; result?: string; accepted?: boolean }>(
      `/api/game/${this.gameId}/challenges/${numericId}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ flag: clean }),
      },
    );

    if (typeof submitResp === "string") {
      const accepted = submitResp.toLowerCase() === "accepted";
      return { accepted, reason: `GZ::CTF: ${submitResp}` };
    }
    const verdict = String(submitResp.status ?? submitResp.result ?? "").toLowerCase();
    if (submitResp.accepted === true || verdict === "accepted" || verdict === "flagsubmitted") {
      return { accepted: true, reason: `GZ::CTF: ${submitResp.status ?? submitResp.result ?? "Accepted"}` };
    }
    return {
      accepted: false,
      reason: `GZ::CTF: ${submitResp.status ?? submitResp.result ?? "WrongAnswer"}`,
    };
  }
}
