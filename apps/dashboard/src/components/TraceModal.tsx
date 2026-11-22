import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Copy, ShieldAlert, Terminal, X } from "lucide-react";
import { api } from "../api.js";
import type { ToolTraceRecord } from "../types.js";

interface TraceModalProps {
  jobId: string;
  traceId: string;
  highlightQuote?: string;
  onClose: () => void;
}

export function TraceModal({ jobId, traceId, highlightQuote, onClose }: TraceModalProps) {
  const [trace, setTrace] = useState<ToolTraceRecord | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let active = true;
    setTrace(null);
    setError(null);
    api
      .getTrace(jobId, traceId)
      .then((res) => {
        if (active) setTrace(res.trace);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      active = false;
    };
  }, [jobId, traceId]);

  const renderHighlightedOutput = (raw: string, quote?: string) => {
    if (!quote || quote.trim().length < 2) {
      return raw;
    }
    const idx = raw.indexOf(quote);
    if (idx === -1) {
      return raw;
    }
    return (
      <>
        {raw.slice(0, idx)}
        <mark className="bg-emerald-500/30 text-emerald-100 px-0.5 rounded border border-emerald-400/50">
          {raw.slice(idx, idx + quote.length)}
        </mark>
        {raw.slice(idx + quote.length)}
      </>
    );
  };

  let prettyArgs = trace?.argsJson ?? "";
  if (trace) {
    try {
      prettyArgs = JSON.stringify(JSON.parse(trace.argsJson), null, 2);
    } catch {
      // keep raw
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-xs p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-4xl max-h-[85vh] flex flex-col rounded-xl border border-zinc-700/80 bg-zinc-900 shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between px-4 py-3 border-b border-zinc-800 bg-zinc-950/70">
          <div className="flex items-center gap-2.5 min-w-0">
            <Terminal className="w-4 h-4 text-sky-400 shrink-0" />
            <span className="font-mono text-xs font-semibold text-zinc-100 truncate">
              #{traceId}
            </span>
            {trace && (
              <>
                <span className="px-2 py-0.5 rounded bg-zinc-800 text-zinc-300 font-mono text-[11px]">
                  {trace.toolName}
                </span>
                <span className="text-[11px] text-zinc-400 font-mono">
                  turn {trace.turnIndex} · exit {trace.exitCode ?? "?"}
                  {trace.durationMs ? ` · ${trace.durationMs}ms` : ""}
                </span>
                {trace.injectionRisk !== "none" && (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-rose-500/20 border border-rose-500/40 text-rose-300 text-[11px] font-semibold">
                    <ShieldAlert className="w-3 h-3" />
                    INJECTION RISK: {trace.injectionRisk.toUpperCase()}
                  </span>
                )}
              </>
            )}
          </div>
          <div className="flex items-center gap-1.5">
            {trace && (
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard?.writeText(trace.rawOutput);
                  setCopied(true);
                  setTimeout(() => setCopied(false), 1500);
                }}
                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-zinc-800 hover:bg-zinc-700 text-xs text-zinc-300"
              >
                {copied ? <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? "Copied" : "Copy Raw"}
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              className="p-1 rounded hover:bg-zinc-800 text-zinc-400 hover:text-zinc-100"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-3">
          {error && (
            <div className="p-3 rounded-lg border border-rose-500/40 bg-rose-500/10 text-rose-300 text-xs flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              {error}
            </div>
          )}

          {!trace && !error && (
            <div className="text-xs text-zinc-400 py-8 text-center">Loading immutable raw trace…</div>
          )}

          {trace && (
            <>
              {highlightQuote && (
                <div className="p-2.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-xs">
                  <div className="text-[10px] uppercase tracking-wider text-emerald-400 font-semibold mb-1">
                    Cited Exact Quote (Verified by Citation Gate)
                  </div>
                  <div className="font-mono text-emerald-200 break-all">{highlightQuote}</div>
                </div>
              )}

              {trace.injectionRisk !== "none" && trace.injectionDetailJson && (
                <div className="p-2.5 rounded-lg border border-rose-500/40 bg-rose-500/10 text-xs">
                  <div className="text-[10px] uppercase tracking-wider text-rose-400 font-semibold mb-1">
                    Anti-AI Quarantine Detail
                  </div>
                  <pre className="font-mono text-[11px] text-rose-200 whitespace-pre-wrap">
                    {trace.injectionDetailJson}
                  </pre>
                </div>
              )}

              <div>
                <div className="text-[11px] uppercase tracking-wider text-zinc-400 font-semibold mb-1">
                  Tool Arguments
                </div>
                <pre className="p-3 rounded-lg bg-zinc-950 border border-zinc-800 font-mono text-[11px] text-zinc-300 overflow-x-auto">
                  {prettyArgs}
                </pre>
              </div>

              <div>
                <div className="text-[11px] uppercase tracking-wider text-zinc-400 font-semibold mb-1">
                  Immutable Raw Output ({trace.rawOutput.length.toLocaleString()} chars)
                </div>
                <pre className="p-3 rounded-lg bg-zinc-950 border border-zinc-800 font-mono text-[11px] text-zinc-200 whitespace-pre-wrap break-words leading-relaxed max-h-[45vh] overflow-y-auto">
                  {renderHighlightedOutput(trace.rawOutput, highlightQuote)}
                </pre>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
