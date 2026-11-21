import {
  createId,
  nowIso,
  type ClapEventBus,
  type EpistemicStatus,
  type LivingBriefDoc,
  type MemoryLedgerEntry,
  type MemoryLedgerKind,
  type MemoryScope,
  type Repositories,
  type TraceCitation,
} from "@claptheflag/core";
import { validateCitations } from "./citation-gate.js";

export function estimateMarkdownTokens(markdown: string): number {
  return Math.ceil(markdown.length / 4);
}

export interface UpsertLedgerInput {
  id?: string;
  jobId: string;
  scope: MemoryScope;
  epistemicStatus: EpistemicStatus;
  kind: MemoryLedgerKind;
  topic: string;
  claim: string;
  citations?: TraceCitation[];
  falsifiableBy?: string;
  contradictsId?: string;
  sourceWorkerId?: string;
  branchNodeId?: string;
  actor?: "memory_agent" | "recon" | "human" | "commander";
}

export type UpsertLedgerResult =
  | { ok: true; entry: MemoryLedgerEntry; taintedTraceIds: string[] }
  | { ok: false; code: string; reason: string };

const SHARED_GROUND_TRUTH_ALLOWED_KINDS = new Set<MemoryLedgerKind>([
  "environment",
  "vulnerability",
  "ruled_out",
  "cve_lead",
  "artifact",
  "hint",
  "candidate_flag",
]);

export class MemoryLedgerService {
  constructor(
    private readonly repos: Repositories,
    private readonly eventBus?: ClapEventBus,
  ) {}

  upsertEntry(input: UpsertLedgerInput): UpsertLedgerResult {
    const citations = input.citations ?? [];

    // 1. Anti-contagion invariant: never put unverified `inferred` into shared_ground_truth
    if (
      input.scope === "shared_ground_truth" &&
      input.epistemicStatus === "inferred" &&
      input.kind !== "hint" &&
      input.kind !== "cve_lead" &&
      input.kind !== "candidate_flag"
    ) {
      return {
        ok: false,
        code: "SHARED_SCOPE_REQUIRES_GROUND_TRUTH",
        reason:
          "Unverified 'inferred' entries cannot be written to 'shared_ground_truth'. Use worker:<id> scope until verified.",
      };
    }

    if (
      input.scope === "shared_ground_truth" &&
      !SHARED_GROUND_TRUTH_ALLOWED_KINDS.has(input.kind)
    ) {
      return {
        ok: false,
        code: "INVALID_SHARED_KIND",
        reason: `Kind '${input.kind}' must stay in worker-private scope to prevent cross-worker contagion.`,
      };
    }

    // 2. Anti-premature rule-out: `ruled_out` requires hard observed/verified proof
    if (input.kind === "ruled_out" && input.epistemicStatus !== "observed" && input.epistemicStatus !== "verified") {
      return {
        ok: false,
        code: "PREMATURE_RULE_OUT",
        reason:
          "Cannot mark a path 'ruled_out' without 'observed' or 'verified' hard evidence. Record it as kind='attempt_failed' with falsifiableBy instead.",
      };
    }

    // 3. Programmatic Citation Gate for observed/verified/ruled_out (hints & cve_leads exempt)
    let taintedTraceIds: string[] = [];
    const requiresCitation =
      (input.epistemicStatus === "observed" || input.epistemicStatus === "verified") &&
      input.kind !== "hint" &&
      input.kind !== "cve_lead";

    if (requiresCitation) {
      const rejectTaintedForDirective =
        input.kind === "ruled_out" || input.epistemicStatus === "verified";
      const validation = validateCitations(
        this.repos,
        input.jobId,
        citations,
        { rejectTaintedForDirective },
        this.eventBus,
      );
      if (!validation.ok) {
        return {
          ok: false,
          code: validation.code ?? "CITATION_MISMATCH",
          reason: validation.reason ?? "Citation validation failed",
        };
      }
      taintedTraceIds = validation.taintedTraceIds;
    }

    const now = nowIso();
    const existing = input.id ? this.repos.memory.getLedgerById(input.id) : undefined;
    const entry: MemoryLedgerEntry = {
      id: existing?.id ?? input.id ?? createId("mem"),
      jobId: input.jobId,
      scope: input.scope,
      epistemicStatus: input.epistemicStatus,
      kind: input.kind,
      topic: input.topic,
      claim: input.claim,
      citations,
      falsifiableBy: input.falsifiableBy,
      contradictsId: input.contradictsId,
      sourceWorkerId: input.sourceWorkerId,
      branchNodeId: input.branchNodeId,
      revision: (existing?.revision ?? 0) + 1,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
    };

    this.repos.memory.upsertLedger(entry);

    const audit = {
      jobId: input.jobId,
      actor: input.actor ?? ("memory_agent" as const),
      action: "promote" as const,
      targetLedgerId: entry.id,
      detailJson: JSON.stringify({
        scope: entry.scope,
        epistemicStatus: entry.epistemicStatus,
        kind: entry.kind,
        topic: entry.topic,
        taintedTraceIds,
      }),
      createdAt: now,
    };
    this.repos.memory.insertAudit(audit);
    this.eventBus?.emit("memory.audit", { jobId: input.jobId, event: audit });

    return { ok: true, entry, taintedTraceIds };
  }

  contestEntry(
    jobId: string,
    entryId: string,
    reason: string,
    citation?: TraceCitation,
    actor: "memory_agent" | "human" | "commander" = "memory_agent",
  ): { ok: true; entry: MemoryLedgerEntry } | { ok: false; code: string; reason: string } {
    const existing = this.repos.memory.getLedgerById(entryId);
    if (!existing || existing.jobId !== jobId) {
      return { ok: false, code: "ENTRY_NOT_FOUND", reason: `Ledger entry '${entryId}' not found` };
    }

    if (citation) {
      const check = validateCitations(this.repos, jobId, [citation], {}, this.eventBus);
      if (!check.ok) {
        return { ok: false, code: check.code ?? "CITATION_MISMATCH", reason: check.reason ?? "Invalid citation" };
      }
    }

    const updatedClaim = `${existing.claim} [CONTESTED: ${reason}]`;
    this.repos.memory.updateLedgerStatus(entryId, "contested", { claim: updatedClaim });
    const updated = this.repos.memory.getLedgerById(entryId)!;

    const audit = {
      jobId,
      actor,
      action: "contest" as const,
      targetLedgerId: entryId,
      detailJson: JSON.stringify({ reason, citation }),
      createdAt: nowIso(),
    };
    this.repos.memory.insertAudit(audit);
    this.eventBus?.emit("memory.audit", { jobId, event: audit });
    this.eventBus?.emit("memory.contested", { jobId, entry: updated });

    return { ok: true, entry: updated };
  }

  updateLivingBrief(
    jobId: string,
    scope: MemoryScope,
    markdown: string,
    referencedLedgerIds: string[],
    maxTokens = 1200,
  ): { ok: true; brief: LivingBriefDoc } | { ok: false; code: string; reason: string } {
    const tokenCount = estimateMarkdownTokens(markdown);
    if (tokenCount > Math.ceil(maxTokens * 1.15)) {
      return {
        ok: false,
        code: "BRIEF_OVER_BUDGET",
        reason: `Living brief is ~${tokenCount} tokens, exceeding hard cap (${maxTokens}). Prune redundant details and retry.`,
      };
    }

    const existing = this.repos.memory.getBrief(jobId, scope);
    const brief: LivingBriefDoc = {
      jobId,
      scope,
      revision: (existing?.revision ?? 0) + 1,
      tokenCount,
      maxTokens,
      markdown: markdown.trim(),
      referencedLedgerIds,
      updatedAt: nowIso(),
    };

    this.repos.memory.upsertBrief(brief);

    const audit = {
      jobId,
      actor: "memory_agent" as const,
      action: "brief_update" as const,
      detailJson: JSON.stringify({ scope, revision: brief.revision, tokenCount }),
      createdAt: brief.updatedAt,
    };
    this.repos.memory.insertAudit(audit);
    this.eventBus?.emit("memory.audit", { jobId, event: audit });

    return { ok: true, brief };
  }

  /**
   * Builds a deterministic, citation-grounded brief straight from SQLite ledger entries.
   * Used immediately after Phase 0 Recon or as a guaranteed fallback if LLM curation is unavailable.
   */
  renderDeterministicBrief(jobId: string, scopes: MemoryScope[], maxTokens = 1200): string {
    const entries = this.repos.memory.listLedgerByJob(jobId, { scopes });
    if (entries.length === 0) {
      return "## Living Memory Brief\n\n_No curated findings yet._";
    }

    const sections: Array<{ title: string; items: MemoryLedgerEntry[] }> = [
      {
        title: "[CONTESTED / CORRECTION ALERTS]",
        items: entries.filter((e) => e.epistemicStatus === "contested"),
      },
      {
        title: "[HINTS]",
        items: entries.filter((e) => e.kind === "hint" && e.epistemicStatus !== "superseded"),
      },
      {
        title: "[OBSERVED / VERIFIED GROUND TRUTH]",
        items: entries.filter(
          (e) =>
            (e.epistemicStatus === "observed" || e.epistemicStatus === "verified") &&
            e.kind !== "ruled_out" &&
            e.kind !== "hint",
        ),
      },
      {
        title: "[RULED OUT — PROVEN]",
        items: entries.filter(
          (e) =>
            e.kind === "ruled_out" &&
            (e.epistemicStatus === "observed" || e.epistemicStatus === "verified"),
        ),
      },
      {
        title: "[ATTEMPTED — FAILED (NOT GLOBALLY RULED OUT)]",
        items: entries.filter((e) => e.kind === "attempt_failed" && e.epistemicStatus !== "superseded"),
      },
      {
        title: "[INFERRED — UNVERIFIED]",
        items: entries.filter(
          (e) => e.epistemicStatus === "inferred" && e.kind !== "attempt_failed" && e.kind !== "hint",
        ),
      },
    ];

    const lines: string[] = ["## Living Memory Brief"];
    for (const sec of sections) {
      if (sec.items.length === 0) continue;
      lines.push(`\n### ${sec.title}`);
      for (const item of sec.items) {
        const refs = item.citations.map((c) => `#${c.traceId}`).join(", ");
        const suffix = refs ? ` (${refs})` : "";
        const falsify = item.falsifiableBy ? ` | reopen if: ${item.falsifiableBy}` : "";
        lines.push(`- **${item.topic}** [${item.kind}]: ${item.claim}${suffix}${falsify}`);
      }
    }

    const full = lines.join("\n");
    const maxChars = maxTokens * 4;
    if (full.length <= maxChars) return full;
    return `${full.slice(0, maxChars - 40)}\n\n_(brief truncated to token cap)_`;
  }
}
