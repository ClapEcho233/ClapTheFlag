import React from "react";

interface MarkdownViewProps {
  text: string;
  onCitationClick?: (traceId: string) => void;
  onJobClick?: (jobId: string) => void;
  className?: string;
}

function renderInline(
  line: string,
  onCitationClick?: (traceId: string) => void,
  onJobClick?: (jobId: string) => void,
): React.ReactNode[] {
  // Split on inline code, bold, #tc_... citations, and job_... IDs
  const tokenRegex =
    /(`[^`]+`|\*\*[^*]+\*\*|#?(?:tc_[a-z0-9]+_[a-f0-9]{6,12})|\b(?:job_[a-z0-9]+_[a-f0-9]{6,12})\b)/g;
  const parts = line.split(tokenRegex);

  return parts.map((part, idx) => {
    if (!part) return null;
    if (part.startsWith("`") && part.endsWith("`")) {
      const inner = part.slice(1, -1);
      if (onJobClick && /^job_[a-z0-9]+_[a-f0-9]{6,12}$/.test(inner)) {
        return (
          <button
            key={idx}
            type="button"
            onClick={() => onJobClick(inner)}
            className="px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300 font-mono text-[11px] hover:bg-cyan-500/25 underline decoration-cyan-500/40"
          >
            {inner}
          </button>
        );
      }
      return (
        <code
          key={idx}
          className="px-1 py-0.5 rounded bg-zinc-800/90 text-emerald-300 font-mono text-[11px]"
        >
          {inner}
        </code>
      );
    }
    if (part.startsWith("**") && part.endsWith("**")) {
      return (
        <strong key={idx} className="font-semibold text-zinc-100">
          {part.slice(2, -2)}
        </strong>
      );
    }
    if (/^#?tc_[a-z0-9]+_[a-f0-9]{6,12}$/.test(part)) {
      const traceId = part.startsWith("#") ? part.slice(1) : part;
      if (onCitationClick) {
        return (
          <button
            key={idx}
            type="button"
            onClick={() => onCitationClick(traceId)}
            className="inline-flex items-center px-1.5 py-0.5 mx-0.5 rounded bg-sky-500/15 border border-sky-500/30 text-sky-300 font-mono text-[11px] hover:bg-sky-500/25 cursor-pointer"
          >
            #{traceId.slice(0, 14)}
          </button>
        );
      }
      return (
        <span key={idx} className="font-mono text-sky-300 text-[11px]">
          #{traceId}
        </span>
      );
    }
    if (/^job_[a-z0-9]+_[a-f0-9]{6,12}$/.test(part) && onJobClick) {
      return (
        <button
          key={idx}
          type="button"
          onClick={() => onJobClick(part)}
          className="px-1 py-0.5 rounded bg-cyan-500/15 text-cyan-300 font-mono text-[11px] hover:bg-cyan-500/25 underline"
        >
          {part}
        </button>
      );
    }
    return <React.Fragment key={idx}>{part}</React.Fragment>;
  });
}

function headingBadgeClass(line: string): string {
  const upper = line.toUpperCase();
  if (upper.includes("CONTESTED") || upper.includes("CORRECTION")) {
    return "text-rose-300 border-rose-500/40 bg-rose-500/10";
  }
  if (upper.includes("VERIFIED") || upper.includes("OBSERVED") || upper.includes("GROUND TRUTH")) {
    return "text-emerald-300 border-emerald-500/40 bg-emerald-500/10";
  }
  if (upper.includes("INFERRED") || upper.includes("UNVERIFIED")) {
    return "text-amber-300 border-amber-500/40 bg-amber-500/10";
  }
  if (upper.includes("HINT")) {
    return "text-cyan-300 border-cyan-500/40 bg-cyan-500/10";
  }
  if (upper.includes("FAILED") || upper.includes("RULED OUT")) {
    return "text-zinc-300 border-zinc-600/50 bg-zinc-800/70";
  }
  return "text-zinc-200 border-zinc-700/60 bg-zinc-800/50";
}

/**
 * Lightweight, safe Markdown renderer tailored for Living Briefs and Commander reports.
 * Highlights epistemic headings and renders `#tc_...` citations as clickable links.
 */
export function MarkdownView({
  text,
  onCitationClick,
  onJobClick,
  className = "",
}: MarkdownViewProps) {
  const lines = text.split("\n");
  const blocks: React.ReactNode[] = [];
  let inCodeBlock = false;
  let codeLines: string[] = [];

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i] ?? "";
    if (raw.trim().startsWith("```")) {
      if (!inCodeBlock) {
        inCodeBlock = true;
        codeLines = [];
      } else {
        inCodeBlock = false;
        blocks.push(
          <pre
            key={`code-${i}`}
            className="my-2 p-2.5 rounded-lg bg-zinc-950 border border-zinc-800 overflow-x-auto font-mono text-[11px] text-zinc-200 leading-relaxed"
          >
            {codeLines.join("\n")}
          </pre>,
        );
      }
      continue;
    }

    if (inCodeBlock) {
      codeLines.push(raw);
      continue;
    }

    const trimmed = raw.trim();
    if (!trimmed) {
      blocks.push(<div key={`sp-${i}`} className="h-1.5" />);
      continue;
    }

    if (trimmed.startsWith("### ")) {
      const title = trimmed.slice(4);
      blocks.push(
        <div
          key={`h3-${i}`}
          className={`mt-2.5 mb-1 inline-flex items-center px-2 py-0.5 rounded border text-[11px] font-semibold tracking-wide ${headingBadgeClass(title)}`}
        >
          {title}
        </div>,
      );
      continue;
    }

    if (trimmed.startsWith("## ")) {
      blocks.push(
        <h3
          key={`h2-${i}`}
          className="mt-3 mb-1 text-xs font-semibold uppercase tracking-wider text-zinc-200 border-b border-zinc-800 pb-1"
        >
          {trimmed.slice(3)}
        </h3>,
      );
      continue;
    }

    if (trimmed.startsWith("# ")) {
      blocks.push(
        <h2 key={`h1-${i}`} className="mt-2 mb-1.5 text-sm font-bold text-zinc-100">
          {trimmed.slice(2)}
        </h2>,
      );
      continue;
    }

    if (trimmed.startsWith("|") && trimmed.endsWith("|")) {
      // Collect full markdown table
      const tableLines: string[] = [trimmed];
      while (i + 1 < lines.length && lines[i + 1]!.trim().startsWith("|")) {
        tableLines.push(lines[++i]!.trim());
      }
      const rows = tableLines
        .filter((l) => !/^\|[\s:|-]+\|$/.test(l))
        .map((l) =>
          l
            .slice(1, -1)
            .split("|")
            .map((cell) => cell.trim()),
        );
      if (rows.length > 0) {
        const [header, ...body] = rows;
        blocks.push(
          <div key={`tbl-${i}`} className="my-2 overflow-x-auto rounded border border-zinc-800">
            <table className="w-full text-left text-xs">
              <thead className="bg-zinc-900/90 text-zinc-300 border-b border-zinc-800">
                <tr>
                  {header!.map((h, ci) => (
                    <th key={ci} className="px-2.5 py-1.5 font-medium">
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {body.map((r, ri) => (
                  <tr key={ri} className="hover:bg-zinc-900/40">
                    {r.map((cell, ci) => (
                      <td key={ci} className="px-2.5 py-1 text-zinc-300 font-mono text-[11px]">
                        {renderInline(cell, onCitationClick, onJobClick)}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>,
        );
        continue;
      }
    }

    if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
      blocks.push(
        <div key={`li-${i}`} className="flex items-start gap-2 text-xs text-zinc-300 leading-relaxed pl-1">
          <span className="text-zinc-500 mt-1 select-none">•</span>
          <span className="flex-1 break-words">
            {renderInline(trimmed.slice(2), onCitationClick, onJobClick)}
          </span>
        </div>,
      );
      continue;
    }

    blocks.push(
      <p key={`p-${i}`} className="text-xs text-zinc-300 leading-relaxed break-words">
        {renderInline(raw, onCitationClick, onJobClick)}
      </p>,
    );
  }

  return <div className={`space-y-0.5 ${className}`}>{blocks}</div>;
}
