import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Bot,
  Check,
  ChevronDown,
  ChevronRight,
  Loader2,
  Radar,
  RotateCcw,
  Send,
  ShieldCheck,
  Square,
  Wrench,
  X,
  Zap,
} from "lucide-react";
import { api } from "../api.js";
import type { CommanderApprovalRecord, CommanderMode, CommanderStateSnapshot } from "../types.js";
import { MarkdownView } from "./MarkdownView.js";

interface CommanderSidebarProps {
  state: CommanderStateSnapshot | null;
  streamingDelta: string;
  onRefresh: () => void;
  onSelectJob: (jobId: string) => void;
}

function ApprovalCard({
  approval,
  onDecided,
}: {
  approval: CommanderApprovalRecord;
  onDecided: () => void;
}) {
  const [editing, setEditing] = useState(false);
  const [argsText, setArgsText] = useState(() => {
    try {
      return JSON.stringify(JSON.parse(approval.argsJson), null, 2);
    } catch {
      return approval.argsJson;
    }
  });
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const handleDecision = async (decision: "approved" | "rejected") => {
    setBusy(true);
    setErr(null);
    try {
      let editedArgs: Record<string, unknown> | undefined;
      if (decision === "approved" && editing) {
        editedArgs = JSON.parse(argsText) as Record<string, unknown>;
      }
      await api.decideApproval(approval.id, decision, editedArgs, note.trim() || undefined);
      onDecided();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="rounded-lg border border-amber-500/50 bg-amber-950/25 p-3 space-y-2 shadow-sm">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 min-w-0">
          <ShieldCheck className="w-4 h-4 text-amber-400 shrink-0" />
          <span className="font-mono text-xs font-semibold text-amber-200 truncate">
            {approval.toolName}
          </span>
        </div>
        {approval.estimatedCostUsd !== undefined && approval.estimatedCostUsd > 0 && (
          <span className="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 font-mono text-[10px]">
            est. ${approval.estimatedCostUsd.toFixed(2)}
          </span>
        )}
      </div>

      <p className="text-[11px] text-zinc-200 leading-relaxed">{approval.rationale}</p>

      {editing ? (
        <textarea
          value={argsText}
          onChange={(e) => setArgsText(e.target.value)}
          rows={5}
          className="w-full rounded bg-zinc-950 border border-zinc-700 p-2 font-mono text-[11px] text-zinc-200 focus:outline-none focus:border-amber-400"
        />
      ) : (
        <pre className="rounded bg-zinc-950/90 border border-zinc-800 p-2 font-mono text-[10px] text-zinc-300 overflow-x-auto max-h-28">
          {argsText}
        </pre>
      )}

      <input
        type="text"
        value={note}
        onChange={(e) => setNote(e.target.value)}
        placeholder="Optional operator note..."
        className="w-full rounded bg-zinc-950 border border-zinc-800 px-2 py-1 text-[11px] text-zinc-200 placeholder:text-zinc-500 focus:outline-none focus:border-zinc-600"
      />

      {err && <div className="text-[11px] text-rose-400">{err}</div>}

      <div className="flex items-center justify-between gap-2 pt-0.5">
        <button
          type="button"
          onClick={() => setEditing((v) => !v)}
          className="text-[11px] text-zinc-400 hover:text-zinc-200 underline cursor-pointer"
        >
          {editing ? "Preview JSON" : "Edit Args"}
        </button>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            disabled={busy}
            onClick={() => handleDecision("rejected")}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-200 text-[11px] font-medium cursor-pointer disabled:opacity-50"
          >
            <X className="w-3 h-3" />
            Reject
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => handleDecision("approved")}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-500/25 hover:bg-emerald-500/35 border border-emerald-500/50 text-emerald-100 text-[11px] font-medium cursor-pointer disabled:opacity-50"
          >
            <Check className="w-3 h-3" />
            {editing ? "Approve Edited" : "Approve"}
          </button>
        </div>
      </div>
    </div>
  );
}

function ToolMessageCard({
  toolName,
  argsJson,
  content,
}: {
  toolName: string;
  argsJson?: string;
  content: string;
}) {
  const [open, setOpen] = useState(false);
  const isError = content.startsWith("ERROR") || content.startsWith("REJECTED_BY_OPERATOR");
  return (
    <div
      className={`rounded-md border text-[11px] ${
        isError
          ? "border-rose-500/30 bg-rose-950/20"
          : "border-zinc-800 bg-zinc-900/70"
      }`}
    >
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="w-full flex items-center justify-between gap-2 px-2.5 py-1.5 text-left hover:bg-zinc-800/40 cursor-pointer"
      >
        <div className="flex items-center gap-1.5 min-w-0">
          {open ? (
            <ChevronDown className="w-3 h-3 text-zinc-500 shrink-0" />
          ) : (
            <ChevronRight className="w-3 h-3 text-zinc-500 shrink-0" />
          )}
          <Wrench className={`w-3 h-3 shrink-0 ${isError ? "text-rose-400" : "text-cyan-400"}`} />
          <span className="font-mono font-medium text-zinc-200 truncate">{toolName}</span>
        </div>
        <span className="text-[10px] font-mono text-zinc-500 shrink-0">
          {isError ? "warn" : "ok"}
        </span>
      </button>
      {open && (
        <div className="px-2.5 pb-2 pt-1 border-t border-zinc-800/80 space-y-1.5">
          {argsJson && (
            <pre className="p-1.5 rounded bg-zinc-950 font-mono text-[10px] text-zinc-400 overflow-x-auto max-h-28">
              {argsJson}
            </pre>
          )}
          <pre className="p-1.5 rounded bg-zinc-950 font-mono text-[10px] text-zinc-300 whitespace-pre-wrap break-words max-h-48 overflow-y-auto">
            {content}
          </pre>
        </div>
      )}
    </div>
  );
}

const STARTER_PROMPTS = [
  "Get fleet status and summarize the latest eval runs.",
  "Compare the latest 2 eval runs and diagnose any regressions.",
  "Run a local fixture eval batch (ids: 01-misc-encoding, 02-crypto-xor) and monitor for stalls.",
];

export function CommanderSidebar({
  state,
  streamingDelta,
  onRefresh,
  onSelectJob,
}: CommanderSidebarProps) {
  const [input, setInput] = useState("");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const bottomRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [state?.messages.length, streamingDelta, state?.pendingApprovals.length]);

  const mode: CommanderMode = state?.mode ?? "autonomous";
  const patrolEnabled = state?.patrolEnabled ?? true;

  const toggleMode = async () => {
    const next: CommanderMode = mode === "autonomous" ? "approval" : "autonomous";
    try {
      await api.setCommanderMode(next, patrolEnabled);
      onRefresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const togglePatrol = async () => {
    try {
      await api.setCommanderMode(mode, !patrolEnabled);
      onRefresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const handleSend = async (customText?: string) => {
    const text = (customText ?? input).trim();
    if (!text) return;
    setSending(true);
    setError(null);
    if (!customText) setInput("");
    try {
      await api.sendCommanderMessage(text);
      onRefresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSending(false);
    }
  };

  const handleReset = async () => {
    try {
      await api.resetCommander();
      onRefresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <aside className="w-[380px] xl:w-[420px] shrink-0 border-l border-zinc-800/90 bg-zinc-950 flex flex-col h-full">
      {/* Header */}
      <div className="px-3.5 py-2.5 border-b border-zinc-800 space-y-2 bg-zinc-900/40">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <Bot className="w-4 h-4 text-emerald-400 shrink-0" />
            <div className="min-w-0">
              <div className="text-xs font-semibold text-zinc-100">Commander Agent</div>
              <div className="text-[10px] font-mono text-zinc-500 truncate">
                {state?.modelLabel ?? "loading..."} · {state?.interventions.length ?? 0} interventions
              </div>
            </div>
          </div>

          <div className="flex items-center gap-1">
            {state?.busy && (
              <button
                type="button"
                onClick={() => api.abortCommander().then(onRefresh)}
                title="Abort current Commander turn"
                className="p-1.5 rounded bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 cursor-pointer"
              >
                <Square className="w-3 h-3" />
              </button>
            )}
            <button
              type="button"
              onClick={handleReset}
              title="Reset Commander session"
              className="p-1.5 rounded hover:bg-zinc-800 text-zinc-400 hover:text-zinc-200 cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {/* Mode + Event Patrol Switches */}
        <div className="flex items-center justify-between gap-2">
          <button
            type="button"
            onClick={toggleMode}
            className={`flex-1 flex items-center justify-center gap-1.5 px-2.5 py-1 rounded-md border text-[11px] font-medium transition-colors cursor-pointer ${
              mode === "autonomous"
                ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200 hover:bg-emerald-500/25"
                : "border-amber-500/40 bg-amber-500/15 text-amber-200 hover:bg-amber-500/25"
            }`}
            title="Click to switch between Autonomous Mode and Human Approval Mode"
          >
            {mode === "autonomous" ? (
              <>
                <Zap className="w-3 h-3 text-emerald-400" />
                <span>Autonomous Mode</span>
              </>
            ) : (
              <>
                <ShieldCheck className="w-3 h-3 text-amber-400" />
                <span>Approval Gate Mode</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={togglePatrol}
            className={`flex items-center gap-1 px-2.5 py-1 rounded-md border text-[11px] font-mono cursor-pointer ${
              patrolEnabled
                ? "border-cyan-500/40 bg-cyan-500/10 text-cyan-300"
                : "border-zinc-700 bg-zinc-900 text-zinc-500"
            }`}
            title="Event-driven wakeup patrol on stall / contested_loop / tainted_rollback / eval_run.completed"
          >
            <Radar className="w-3 h-3" />
            <span>{patrolEnabled ? "Patrol ON" : "Patrol OFF"}</span>
          </button>
        </div>
      </div>

      {/* Pending Approval Cards Tray */}
      {state && state.pendingApprovals.length > 0 && (
        <div className="p-3 border-b border-amber-500/30 bg-amber-950/10 space-y-2 max-h-72 overflow-y-auto">
          <div className="flex items-center gap-1.5 text-[11px] font-semibold text-amber-300 uppercase tracking-wider">
            <AlertTriangle className="w-3.5 h-3.5" />
            Pending Operator Approval ({state.pendingApprovals.length})
          </div>
          {state.pendingApprovals.map((apv) => (
            <ApprovalCard key={apv.id} approval={apv} onDecided={onRefresh} />
          ))}
        </div>
      )}

      {/* Messages & Wakeups Stream */}
      <div className="flex-1 overflow-y-auto p-3 space-y-2.5">
        {(!state || state.messages.length === 0) && !streamingDelta && (
          <div className="py-6 space-y-3">
            <div className="text-center space-y-1">
              <div className="text-xs font-medium text-zinc-300">Ready for High-Level Directives</div>
              <p className="text-[11px] text-zinc-500 leading-relaxed">
                Issue a natural-language goal to launch eval batches, monitor stalls via Memory Agent,
                and generate comparison reports.
              </p>
            </div>
            <div className="space-y-1.5 pt-2">
              {STARTER_PROMPTS.map((p, i) => (
                <button
                  key={i}
                  type="button"
                  onClick={() => handleSend(p)}
                  className="w-full text-left px-2.5 py-2 rounded-lg border border-zinc-800 bg-zinc-900/60 hover:bg-zinc-800/80 hover:border-zinc-700 text-[11px] text-zinc-300 transition-colors cursor-pointer"
                >
                  {p}
                </button>
              ))}
            </div>
          </div>
        )}

        {state?.messages.map((m) => {
          if (m.role === "user") {
            return (
              <div key={m.id} className="flex justify-end">
                <div className="max-w-[88%] rounded-xl rounded-tr-xs bg-emerald-500/15 border border-emerald-500/30 px-3 py-2 text-xs text-emerald-100 whitespace-pre-wrap break-words">
                  {m.content}
                </div>
              </div>
            );
          }

          if (m.role === "system_wakeup") {
            return (
              <div
                key={m.id}
                className="rounded-lg border border-cyan-500/30 bg-cyan-950/25 px-2.5 py-2 space-y-1"
              >
                <div className="flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-wider text-cyan-300 font-semibold">
                  <Zap className="w-3 h-3" />
                  Event Wakeup · {m.eventType ?? "fleet"}
                </div>
                <div className="text-[11px] text-cyan-100/85 whitespace-pre-wrap break-words leading-relaxed">
                  {m.content.slice(0, 500)}
                </div>
              </div>
            );
          }

          if (m.role === "tool") {
            return (
              <ToolMessageCard
                key={m.id}
                toolName={m.toolName ?? "tool"}
                argsJson={m.toolArgsJson}
                content={m.content}
              />
            );
          }

          return (
            <div
              key={m.id}
              className="rounded-xl rounded-tl-xs border border-zinc-800 bg-zinc-900/75 px-3 py-2.5"
            >
              <MarkdownView text={m.content} onJobClick={onSelectJob} />
            </div>
          );
        })}

        {(state?.busy || streamingDelta) && (
          <div className="rounded-xl border border-emerald-500/30 bg-zinc-900/90 px-3 py-2.5 space-y-1.5">
            <div className="flex items-center gap-1.5 text-[10px] font-mono text-emerald-400">
              <Loader2 className="w-3 h-3 animate-spin" />
              <span>{state?.busyReason ? `Working (${state.busyReason})…` : "Commander thinking…"}</span>
            </div>
            {streamingDelta && <MarkdownView text={streamingDelta} onJobClick={onSelectJob} />}
          </div>
        )}

        {error && (
          <div className="p-2 rounded border border-rose-500/40 bg-rose-500/10 text-[11px] text-rose-300">
            {error}
          </div>
        )}
        <div ref={bottomRef} />
      </div>

      {/* Composer */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void handleSend();
        }}
        className="p-3 border-t border-zinc-800 bg-zinc-900/40 flex items-end gap-2"
      >
        <textarea
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              void handleSend();
            }
          }}
          rows={2}
          placeholder="Instruct Commander (Enter to send, Shift+Enter newline)..."
          className="flex-1 resize-none rounded-lg bg-zinc-950 border border-zinc-700/80 px-2.5 py-2 text-xs text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-emerald-500/60"
        />
        <button
          type="submit"
          disabled={sending || !input.trim()}
          className="h-9 px-3 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-zinc-950 font-semibold text-xs inline-flex items-center gap-1 cursor-pointer disabled:opacity-40"
        >
          <Send className="w-3.5 h-3.5" />
        </button>
      </form>
    </aside>
  );
}
