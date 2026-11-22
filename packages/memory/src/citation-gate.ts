import {
  nowIso,
  type ClapEventBus,
  type Repositories,
  type TraceCitation,
} from "@claptheflag/core";

const ANSI_ESCAPE_RE =
  // eslint-disable-next-line no-control-regex
  /\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-_]/g;

export function stripAnsiAndControl(text: string): string {
  return text.replace(ANSI_ESCAPE_RE, "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
}

export function normalizeForCitation(text: string): string {
  return stripAnsiAndControl(text).replace(/\s+/g, " ").trim();
}

function matchesCitationQuote(normOutput: string, normQuote: string): boolean {
  if (normOutput.includes(normQuote)) {
    return true;
  }
  // Support ordered multi-segment ellipsis quotes (e.g. "0x401000 ... EXIT 124")
  // when every segment is a genuine >= 4-char verbatim substring in monotonic order.
  if (normQuote.includes("...") || normQuote.includes("…")) {
    const segments = normQuote
      .split(/\s*(?:\.\.\.+|…)\s*/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (segments.length >= 2 && segments.length <= 5 && segments.every((s) => s.length >= 4)) {
      let cursor = 0;
      for (const seg of segments) {
        const idx = normOutput.indexOf(seg, cursor);
        if (idx === -1) return false;
        cursor = idx + seg.length;
      }
      return true;
    }
  }
  return false;
}

export interface CitationValidationOptions {
  /** Reject if all cited traces are marked with injectionRisk != "none". */
  rejectTaintedForDirective?: boolean;
}

export interface CitationValidationResult {
  ok: boolean;
  code?: "EMPTY_CITATIONS" | "TRACE_NOT_FOUND" | "QUOTE_TOO_SHORT" | "CITATION_MISMATCH" | "TAINTED_SOURCE_REJECTED";
  reason?: string;
  taintedTraceIds: string[];
}

/**
 * Programmatic host-side citation gate.
 * Prevents both Solver hallucinations and Memory Agent fabricated quotes from ever entering
 * `observed`, `verified`, or `ruled_out` ledger entries.
 */
export function validateCitations(
  repos: Repositories,
  jobId: string,
  citations: TraceCitation[],
  options: CitationValidationOptions = {},
  eventBus?: ClapEventBus,
): CitationValidationResult {
  const reject = (
    code: NonNullable<CitationValidationResult["code"]>,
    reason: string,
    taintedTraceIds: string[] = [],
  ): CitationValidationResult => {
    const auditEvent = {
      jobId,
      actor: "citation_gate" as const,
      action: "reject_citation" as const,
      detailJson: JSON.stringify({ code, reason, citations }),
      createdAt: nowIso(),
    };
    repos.memory.insertAudit(auditEvent);
    eventBus?.emit("memory.audit", { jobId, event: auditEvent });
    return { ok: false, code, reason, taintedTraceIds };
  };

  if (!citations || citations.length === 0) {
    return reject("EMPTY_CITATIONS", "observed/verified/ruled_out entries require at least one valid citation");
  }

  const taintedTraceIds: string[] = [];

  for (const citation of citations) {
    const trace = repos.toolTraces.getById(citation.traceId);
    if (!trace || trace.jobId !== jobId) {
      return reject("TRACE_NOT_FOUND", `Trace '${citation.traceId}' does not exist in job '${jobId}'`);
    }

    const normQuote = normalizeForCitation(citation.exactQuote);
    if (normQuote.length < 3) {
      return reject("QUOTE_TOO_SHORT", `Citation quote for '${citation.traceId}' must be at least 3 non-whitespace chars`);
    }

    const normOutput = normalizeForCitation(trace.rawOutput);
    if (!matchesCitationQuote(normOutput, normQuote)) {
      return reject(
        "CITATION_MISMATCH",
        `Quote "${normQuote.slice(0, 80)}" was NOT found verbatim in raw_output of trace '${citation.traceId}'`,
      );
    }

    if (trace.injectionRisk !== "none") {
      taintedTraceIds.push(trace.id);
    }
  }

  if (options.rejectTaintedForDirective && taintedTraceIds.length === citations.length) {
    return reject(
      "TAINTED_SOURCE_REJECTED",
      `All citations (${taintedTraceIds.join(", ")}) come from prompt-injection tainted traces and cannot support verified/ruled_out directives`,
      taintedTraceIds,
    );
  }

  return { ok: true, taintedTraceIds };
}
