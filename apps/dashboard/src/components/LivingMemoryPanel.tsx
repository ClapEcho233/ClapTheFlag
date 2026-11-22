import { useState } from "react";
import {
  AlertOctagon,
  BookOpen,
  ChevronDown,
  ChevronRight,
  FileSearch,
  Lightbulb,
  Loader2,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
} from "lucide-react";
import { api } from "../api.js";
import type {
  EpistemicStatus,
  LivingBriefDoc,
  MemoryAuditEventRecord,
  MemoryLedgerEntry,
} from "../types.js";
import { MarkdownView } from "./MarkdownView.js";

interface LivingMemoryPanelProps {
  jobId: string;
  briefs: LivingBriefDoc[];
  ledger: MemoryLedgerEntry[];
  audits: MemoryAuditEventRecord[];
  onRefresh: () => void;
  onOpenTrace: (traceId: string, highlightQuote?: string) => void;
}

const STATUS_BADGE: Record<
  EpistemicStatus,
  { dot: string; pill: string; label: string }
> = {
  verified: {
    dot: "bg-emerald-400",
    pill: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
    label: "VERIFIED",
  },
  observed: {
    dot: "bg-sky-400",
    pill: "border-sky-500/40 bg-sky-500/15 text-sky-300",
    label: "OBSERVED",
  },
  inferred: {
    dot: "bg-amber-400",
    pill: "border-amber-500/40 bg-amber-500/15 text-amber-300",
    label: "INFERRED",
  },
  contested: {
    dot: "bg-rose-500",
    pill: "border-rose-500/50 bg-rose-500/20 text-rose-200",
    label: "CONTESTED",
  },
  superseded: {
    dot: "bg-zinc-500",
    pill: "border-zinc-700 bg-zinc-800/70 text-zinc-400",
    label: "SUPERSEDED",
  },
};

export function LivingMemoryPanel({
  jobId,
  briefs,
  ledger,
  audits,
  onRefresh,
  onOpenTrace,
}: LivingMemoryPanelProps) {
  const [selectedScope, setSelectedScope] = useState<string>("shared_ground_truth");
  const [statusFilter, setStatusFilter] = useState<EpistemicStatus | "all">("all");
  const [showHintForm, setShowHintForm] = useState(false);
  const [hintTopic, setHintTopic] = useState("");
  const [hintText, setHintText] = useState("");
  const [submittingHint, setSubmittingHint] = useState(false);
  const [reviewing, setReviewing] = useState(false);
  const [askQuestion, setAskQuestion] = useState("");
  const [asking, setAsking] = useState(false);
  const [askAnswer, setAskAnswer] = useState<string | null>(null);
  const [contestingId, setContestingId] = useState<string | null>(null);
  const [contestReason, setContestReason] = useState("");
  const [showAudits, setShowAudits] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const scopes = briefs.length > 0 ? briefs.map((b) => b.scope) : ["shared_ground_truth"];
  const activeBrief =
    briefs.find((b) => b.scope === selectedScope) ?? briefs[0];

  const filteredLedger = ledger.filter((entry) => {
    if (statusFilter !== "all" && entry.epistemicStatus !== statusFilter) return false;
    return true;
  });

  const counts = {
    all: ledger.length,
    verified: ledger.filter((e) => e.epistemicStatus === "verified").length,
    observed: ledger.filter((e) => e.epistemicStatus === "observed").length,
    inferred: ledger.filter((e) => e.epistemicStatus === "inferred").length,
    contested: ledger.filter((e) => e.epistemicStatus === "contested").length,
    superseded: ledger.filter((e) => e.epistemicStatus === "superseded").length,
  };

  const handleInjectHint = async () => {
    if (!hintText.trim()) return;
    setSubmittingHint(true);
    setNotice(null);
    try {
      const res = await api.injectHint(jobId, hintTopic.trim() || "operator_hint", hintText.trim());
      setHintTopic("");
      setHintText("");
      setShowHintForm(false);
      setNotice(
        `Hint injected into shared_ground_truth${res.steeredWorkers > 0 ? ` & steered ${res.steeredWorkers} active worker(s)` : ""}.`,
      );
      onRefresh();
    } catch (e) {
      setNotice(`Hint error: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setSubmittingHint(false);
    }
  };

  const handleContest = async (entryId: string) => {
    const reason = contestReason.trim() || "Manually flagged as suspicious by operator";
    try {
      await api.contestLedger(jobId, entryId, reason);
      setContestingId(null);
      setContestReason("");
      setNotice(`Entry ${entryId} marked CONTESTED.`);
      onRefresh();
    } catch (e) {
      setNotice(`Contest error: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const handleReview = async () => {
    setReviewing(true);
    setNotice(null);
    try {
      const res = await api.reviewMemory(jobId);
      setNotice(res.detail);
      onRefresh();
    } catch (e) {
      setNotice(`Review error: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setReviewing(false);
    }
  };

  const handleAsk = async () => {
    if (!askQuestion.trim()) return;
    setAsking(true);
    setAskAnswer(null);
    try {
      const res = await api.askMemory(jobId, askQuestion.trim());
      setAskAnswer(res.answer);
      onRefresh();
    } catch (e) {
      setAskAnswer(`Error: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setAsking(false);
    }
  };

  return (
    <div className="flex flex-col h-full min-h-0 bg-zinc-950/60">
      {/* Header */}
      <div className="px-3.5 py-2.5 border-b border-zinc-800 flex items-center justify-between gap-2 bg-zinc-900/40">
        <div className="flex items-center gap-2">
          <BookOpen className="w-4 h-4 text-emerald-400" />
          <span className="text-xs font-semibold text-zinc-100">Living Memory &amp; Evidence Ledger</span>
        </div>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setShowHintForm((v) => !v)}
            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-200 text-[11px] font-medium cursor-pointer"
          >
            <Plus className="w-3 h-3" />
            Hint
          </button>
          <button
            type="button"
            disabled={reviewing}
            onClick={handleReview}
            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-zinc-800 hover:bg-zinc-700 border border-zinc-700 text-zinc-200 text-[11px] cursor-pointer disabled:opacity-50"
            title="Force Memory Agent curation pass"
          >
            {reviewing ? <Loader2 className="w-3 h-3 animate-spin" /> : <RefreshCw className="w-3 h-3" />}
            Review
          </button>
        </div>
      </div>

      <div className="flex-1 overflow-y-auto p-3 space-y-3">
        {notice && (
          <div className="px-2.5 py-1.5 rounded-md border border-cyan-500/30 bg-cyan-500/10 text-[11px] text-cyan-200">
            {notice}
          </div>
        )}

        {/* Inject Hint Composer */}
        {showHintForm && (
          <div className="p-2.5 rounded-lg border border-cyan-500/40 bg-cyan-950/20 space-y-2">
            <div className="flex items-center gap-1.5 text-[11px] font-semibold text-cyan-300">
              <Lightbulb className="w-3.5 h-3.5" />
              Inject Human Hint into shared_ground_truth
            </div>
            <input
              type="text"
              value={hintTopic}
              onChange={(e) => setHintTopic(e.target.value)}
              placeholder="Topic (e.g. jwt_key, heap_offset)"
              className="w-full rounded bg-zinc-950 border border-zinc-700 px-2 py-1 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
            />
            <textarea
              value={hintText}
              onChange={(e) => setHintText(e.target.value)}
              rows={2}
              placeholder="Targeted hint (immediately delivered to active workers)..."
              className="w-full rounded bg-zinc-950 border border-zinc-700 px-2 py-1 text-xs text-zinc-200 focus:outline-none focus:border-cyan-500"
            />
            <div className="flex justify-end gap-1.5">
              <button
                type="button"
                onClick={() => setShowHintForm(false)}
                className="px-2 py-1 rounded text-[11px] text-zinc-400 hover:text-zinc-200 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={submittingHint || !hintText.trim()}
                onClick={handleInjectHint}
                className="px-2.5 py-1 rounded bg-cyan-500 hover:bg-cyan-400 text-zinc-950 font-semibold text-[11px] cursor-pointer disabled:opacity-50"
              >
                {submittingHint ? "Injecting…" : "Inject Hint"}
              </button>
            </div>
          </div>
        )}

        {/* Top: Living Brief */}
        <div className="rounded-lg border border-zinc-800 bg-zinc-900/60 overflow-hidden">
          <div className="px-3 py-2 border-b border-zinc-800/80 flex items-center justify-between gap-2 bg-zinc-900/80">
            <div className="flex items-center gap-1.5 flex-wrap">
              {scopes.map((sc) => (
                <button
                  key={sc}
                  type="button"
                  onClick={() => setSelectedScope(sc)}
                  className={`px-2 py-0.5 rounded font-mono text-[10px] cursor-pointer ${
                    (activeBrief?.scope ?? "shared_ground_truth") === sc
                      ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40"
                      : "bg-zinc-800 text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  {sc}
                </button>
              ))}
            </div>
            {activeBrief && (
              <span className="font-mono text-[10px] text-zinc-400">
                rev {activeBrief.revision} · ~{activeBrief.tokenCount}/{activeBrief.maxTokens} tok
              </span>
            )}
          </div>
          <div className="p-3 max-h-64 overflow-y-auto">
            {activeBrief ? (
              <MarkdownView
                text={activeBrief.markdown}
                onCitationClick={(tc) => onOpenTrace(tc)}
              />
            ) : (
              <div className="text-xs text-zinc-500 italic">
                No curated Living Brief generated yet.
              </div>
            )}
          </div>
        </div>

        {/* Inline ask_memory Pull Query */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void handleAsk();
          }}
          className="space-y-2"
        >
          <div className="flex items-center gap-1.5">
            <div className="relative flex-1">
              <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-2" />
              <input
                type="text"
                value={askQuestion}
                onChange={(e) => setAskQuestion(e.target.value)}
                placeholder="ask_memory(question) — recall exact trace outputs, headers, offsets..."
                className="w-full rounded-md bg-zinc-900 border border-zinc-800 pl-8 pr-2.5 py-1.5 text-xs text-zinc-200 placeholder:text-zinc-500 focus:outline-none focus:border-sky-500/60"
              />
            </div>
            <button
              type="submit"
              disabled={asking || !askQuestion.trim()}
              className="px-2.5 py-1.5 rounded-md bg-sky-500/20 hover:bg-sky-500/30 border border-sky-500/40 text-sky-200 text-xs font-medium cursor-pointer disabled:opacity-40"
            >
              {asking ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : "Ask"}
            </button>
          </div>
          {askAnswer && (
            <div className="p-2.5 rounded-lg border border-sky-500/30 bg-sky-950/20 space-y-1">
              <div className="flex items-center justify-between text-[10px] font-mono text-sky-300">
                <span>MEMORY AGENT ANSWER</span>
                <button
                  type="button"
                  onClick={() => setAskAnswer(null)}
                  className="text-zinc-500 hover:text-zinc-300 cursor-pointer"
                >
                  dismiss
                </button>
              </div>
              <MarkdownView text={askAnswer} onCitationClick={(tc) => onOpenTrace(tc)} />
            </div>
          )}
        </form>

        {/* Evidence Ledger Filter Pills */}
        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
              Evidence Ledger ({filteredLedger.length})
            </span>
            <div className="flex items-center gap-1 flex-wrap">
              {(["all", "verified", "observed", "inferred", "contested", "superseded"] as const).map(
                (st) => (
                  <button
                    key={st}
                    type="button"
                    onClick={() => setStatusFilter(st)}
                    className={`px-2 py-0.5 rounded text-[10px] font-mono border cursor-pointer ${
                      statusFilter === st
                        ? "border-zinc-400 bg-zinc-800 text-zinc-100"
                        : "border-zinc-800 bg-zinc-900/60 text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    {st} ({counts[st]})
                  </button>
                ),
              )}
            </div>
          </div>

          {/* Ledger Entries */}
          {filteredLedger.length === 0 ? (
            <div className="p-4 rounded-lg border border-zinc-800/70 text-center text-xs text-zinc-500">
              No ledger entries match filter.
            </div>
          ) : (
            <div className="space-y-2">
              {filteredLedger.map((entry) => {
                const style = STATUS_BADGE[entry.epistemicStatus] ?? STATUS_BADGE.observed;
                const isQuarantine = entry.topic.startsWith("injection_warning:");
                return (
                  <div
                    key={entry.id}
                    className={`rounded-lg border p-2.5 space-y-1.5 ${
                      entry.epistemicStatus === "contested"
                        ? "border-rose-500/60 bg-rose-950/25"
                        : isQuarantine
                          ? "border-rose-500/40 bg-rose-950/15"
                          : "border-zinc-800 bg-zinc-900/65"
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-1.5 flex-wrap min-w-0">
                        <span
                          className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded border text-[10px] font-mono font-semibold ${style.pill}`}
                        >
                          <span className={`w-1.5 h-1.5 rounded-full ${style.dot}`} />
                          {style.label}
                        </span>
                        <span className="px-1.5 py-0.5 rounded bg-zinc-800 text-zinc-300 font-mono text-[10px]">
                          {entry.kind}
                        </span>
                        {isQuarantine && (
                          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-300 font-mono text-[10px]">
                            <ShieldAlert className="w-3 h-3" />
                            QUARANTINE
                          </span>
                        )}
                        <span className="font-mono text-xs font-semibold text-zinc-100 truncate">
                          {entry.topic}
                        </span>
                      </div>

                      {entry.epistemicStatus !== "contested" &&
                        entry.epistemicStatus !== "superseded" && (
                          <button
                            type="button"
                            onClick={() =>
                              setContestingId((cur) => (cur === entry.id ? null : entry.id))
                            }
                            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded hover:bg-rose-500/20 text-zinc-500 hover:text-rose-300 text-[10px] shrink-0 cursor-pointer"
                            title="Manually flag this claim as contested hallucination"
                          >
                            <AlertOctagon className="w-3 h-3" />
                            Contest
                          </button>
                        )}
                    </div>

                    <p className="text-xs text-zinc-200 leading-relaxed break-words">
                      {entry.claim}
                    </p>

                    {entry.falsifiableBy && (
                      <div className="text-[11px] text-zinc-400">
                        <span className="text-zinc-500">Reopen if:</span> {entry.falsifiableBy}
                      </div>
                    )}

                    {/* Clickable #tc_xxx Citation Chips */}
                    <div className="flex items-center justify-between gap-2 flex-wrap pt-0.5">
                      <div className="flex items-center gap-1 flex-wrap">
                        {entry.citations.map((c, idx) => (
                          <button
                            key={idx}
                            type="button"
                            onClick={() => onOpenTrace(c.traceId, c.exactQuote)}
                            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/30 text-sky-300 font-mono text-[10px] cursor-pointer"
                            title={`Click to inspect raw output — quote: "${c.exactQuote}"`}
                          >
                            <FileSearch className="w-3 h-3" />#{c.traceId.slice(0, 14)}
                          </button>
                        ))}
                      </div>
                      <span className="font-mono text-[10px] text-zinc-500">
                        {entry.scope} · r{entry.revision}
                      </span>
                    </div>

                    {/* Inline Contest Form */}
                    {contestingId === entry.id && (
                      <div className="pt-1.5 border-t border-zinc-800 flex items-center gap-1.5">
                        <input
                          type="text"
                          value={contestReason}
                          onChange={(e) => setContestReason(e.target.value)}
                          placeholder="Reason this claim is false/unverified..."
                          className="flex-1 rounded bg-zinc-950 border border-rose-500/40 px-2 py-1 text-[11px] text-zinc-200 focus:outline-none"
                        />
                        <button
                          type="button"
                          onClick={() => handleContest(entry.id)}
                          className="px-2 py-1 rounded bg-rose-600 hover:bg-rose-500 text-white text-[11px] font-medium cursor-pointer"
                        >
                          Mark Contested
                        </button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Memory Audit Log Collapsible */}
        <div className="rounded-lg border border-zinc-800/80 bg-zinc-900/40">
          <button
            type="button"
            onClick={() => setShowAudits((v) => !v)}
            className="w-full px-3 py-2 flex items-center justify-between text-xs text-zinc-400 hover:text-zinc-200 cursor-pointer"
          >
            <span className="flex items-center gap-1.5 font-medium">
              {showAudits ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
              Memory Audit Trail ({audits.length})
            </span>
            <span className="font-mono text-[10px] text-zinc-500">
              rejects: {audits.filter((a) => a.action === "reject_citation").length} · contests:{" "}
              {audits.filter((a) => a.action === "contest").length}
            </span>
          </button>
          {showAudits && (
            <div className="px-3 pb-2.5 space-y-1 max-h-48 overflow-y-auto border-t border-zinc-800/80 pt-2">
              {audits
                .slice()
                .reverse()
                .map((a, idx) => (
                  <div
                    key={a.seq ?? idx}
                    className="text-[11px] font-mono flex items-start gap-2 text-zinc-400"
                  >
                    <span
                      className={`px-1 rounded shrink-0 ${
                        a.action === "reject_citation" || a.action === "contest"
                          ? "bg-rose-500/20 text-rose-300"
                          : "bg-zinc-800 text-zinc-300"
                      }`}
                    >
                      {a.action}
                    </span>
                    <span className="text-zinc-500 shrink-0">{a.actor}</span>
                    <span className="truncate flex-1 text-zinc-300">{a.detailJson}</span>
                  </div>
                ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
