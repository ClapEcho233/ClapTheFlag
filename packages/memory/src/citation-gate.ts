import {
  nowIso,
  type ClapEventBus,
  type Repositories,
  type ToolTraceRecord,
  type TraceCitation,
} from "@claptheflag/core";

const ANSI_ESCAPE_RE =
  // eslint-disable-next-line no-control-regex
  /\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-_]/g;

// Strip NUL (\x00, e.g. UTF-16LE dumps) and non-whitespace ASCII control bytes
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g;

// Strip truncation markers injected by MemoryAgent.formatTracesBatch so quotes spanning a preview still work cleanly
const TRUNCATION_MARKER_RE = /\s*\.\.\.\[(?:preview\s+)?truncated\s+\d+\s+chars(?:\s*[—-][^\]]*)?\]\.\.\.\s*/gi;

export function stripAnsiAndControl(text: string): string {
  return text
    .replace(ANSI_ESCAPE_RE, "")
    .replace(CONTROL_CHARS_RE, "")
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n");
}

// Exclude `[` (0x5B) from CSI final byte so doubled `[[` cannot mis-parse as a bare CSI token
const BARE_CSI_RE = /\[[0-?]*[ -/]*[@-Z\\\]^-~]/g;
// Strip OSC sequences and non-CSI ESC sequences (e.g. `\x1b]0;title\x07`, `\x1b(B`, `\x1b=`) before control stripping
// eslint-disable-next-line no-control-regex
const NON_CSI_ANSI_RE = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()#%][0-9A-Za-z]|\x1b(?:[@-Z\\^-_]|[=>])/g;
// eslint-disable-next-line no-control-regex
const NON_ESC_CONTROL_RE = /[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f]/g;
// eslint-disable-next-line no-control-regex
const NON_SGR_ANSI_RE = /\x1b\[[0-?]*[ -/]*[@-ln-z~]/;
// eslint-disable-next-line no-control-regex
const ESC_DISPLAY_TOKEN_RE = /(?:\x1b|\\x1[bB]|\^\[)(?=\[)/g;
const CANON_ESC_SEQ_RE = /\^\[\[[0-?]*[ -/]*[@-Z\\\]^-~]/g;
const RAW_OUTPUT_HEADER_RE = /^\s*raw_output:\s*(?:\r?\n|\s+)([\s\S]+)$/i;

function stripRawOutputHeader(quote: string): string {
  let cur = quote;
  for (let i = 0; i < 4; i++) {
    const m = cur.match(RAW_OUTPUT_HEADER_RE);
    if (!m?.[1]) break;
    cur = m[1];
  }
  return cur;
}

/**
 * Sanitizes raw trace output before presenting it to the Memory Agent curator:
 * 1. Strips OSC/non-CSI escapes, NUL (`\x00`, e.g. UTF-16LE dumps) & non-ESC control bytes BEFORE length
 *    truncation so preview density doubles and matches `stripAnsiAndControl` 1:1.
 * 2. For ANSI-dominated non-SGR terminal/ncurses payloads, converts CSI `0x1b[` to visible `^[[`
 *    (matching `tty_send` caret notation and avoiding raw control bytes / invalid JSON `\x1b`).
 * 3. For ordinary SGR colorized outputs (gdb/checksec/ropper), strips ANSI escape codes cleanly.
 */
export function sanitizeTraceForCurator(raw: string): string {
  const cleaned = raw
    .replace(NON_CSI_ANSI_RE, "")
    .replace(NON_ESC_CONTROL_RE, "")
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n");
  if (!cleaned.includes("\x1b")) return cleaned;
  const stripped = stripAnsiAndControl(cleaned);
  const rawNonWs = cleaned.replace(/\s+/g, "").length;
  const strippedNonWs = stripped.replace(/\s+/g, "").length;
  if (rawNonWs > 0 && strippedNonWs / rawNonWs < 0.65 && NON_SGR_ANSI_RE.test(cleaned)) {
    // eslint-disable-next-line no-control-regex
    return cleaned.replace(/\x1b(?=\[)/g, "^[").replace(/\x1b/g, "");
  }
  return stripped;
}

function normalizeKeepAnsiText(text: string): string {
  return text
    .replace(NON_CSI_ANSI_RE, "")
    .replace(CONTROL_CHARS_RE, "")
    .replace(/\s+/g, " ")
    .trim();
}

function normalizeCanonicalEscDisplay(text: string): string {
  return text
    .replace(NON_CSI_ANSI_RE, "")
    .replace(NON_ESC_CONTROL_RE, "")
    .replace(ESC_DISPLAY_TOKEN_RE, "^[")
    .replace(CONTROL_CHARS_RE, "")
    .replace(/\s+/g, " ")
    .trim();
}

function visibleNonWsLenWithoutBareCsi(text: string): number {
  return text.replace(CANON_ESC_SEQ_RE, "").replace(BARE_CSI_RE, "").replace(/\s+/g, "").length;
}

function isCanonicalEscStandaloneLineMatch(rawOutput: string, canonQuote: string): boolean {
  return rawOutput
    .replace(NON_CSI_ANSI_RE, "")
    .replace(NON_ESC_CONTROL_RE, "")
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n")
    .split("\n")
    .some((line) => normalizeCanonicalEscDisplay(line) === canonQuote);
}

function collectCsiSpans(text: string, csiRe: RegExp): Array<[number, number]> {
  const spans: Array<[number, number]> = [];
  const re = new RegExp(csiRe.source, "g");
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    if (m[0].length > 0) {
      spans.push([m.index, m.index + m[0].length]);
    }
  }
  return spans;
}

function countVisibleNonWsOutsideSpans(
  text: string,
  spanStart: number,
  spanEnd: number,
  csiSpans: Array<[number, number]>,
): number {
  let count = 0;
  let si = 0;
  while (si < csiSpans.length && csiSpans[si]![1] <= spanStart) si += 1;
  for (let pos = spanStart; pos < spanEnd; pos += 1) {
    while (si < csiSpans.length && csiSpans[si]![1] <= pos) si += 1;
    if (si < csiSpans.length && pos >= csiSpans[si]![0] && pos < csiSpans[si]![1]) {
      continue;
    }
    const ch = text[pos]!;
    if (!/\s/.test(ch)) count += 1;
  }
  return count;
}

function findValidAnsiSegment(
  haystack: string,
  needle: string,
  fromIdx: number,
  csiSpans: Array<[number, number]>,
  minVisibleNonWs: number,
): number {
  let cursor = fromIdx;
  while (cursor <= haystack.length - needle.length) {
    const idx = haystack.indexOf(needle, cursor);
    if (idx === -1) return -1;
    const end = idx + needle.length;
    // Reject matches that slice into the middle of a CSI escape sequence (e.g. `38;5;196m` inside `^[[38;5;196m`)
    const cutsIntoCsi = csiSpans.some(
      ([s, e]) => (s < idx && idx < e) || (s < end && end < e),
    );
    if (!cutsIntoCsi && countVisibleNonWsOutsideSpans(haystack, idx, end, csiSpans) >= minVisibleNonWs) {
      return idx;
    }
    cursor = idx + 1;
  }
  return -1;
}

function matchesAnsiRawQuote(
  rawOutNoEsc: string,
  rawQuoteNoEsc: string,
  csiRe: RegExp,
  minVisibleNonWs = 3,
): boolean {
  const cleaned = rawQuoteNoEsc.replace(TRUNCATION_MARKER_RE, " ... ").replace(/\s+/g, " ").trim();
  if (cleaned.length < 6 || visibleNonWsLenWithoutBareCsi(cleaned) < minVisibleNonWs) return false;
  const csiSpans = collectCsiSpans(rawOutNoEsc, csiRe);
  if (findValidAnsiSegment(rawOutNoEsc, cleaned, 0, csiSpans, minVisibleNonWs) !== -1) {
    return true;
  }
  if (!cleaned.includes("...") && !cleaned.includes("…")) return false;
  const segments = cleaned
    .split(/\s*(?:\.\.\.+|…)\s*/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (segments.length < 2 || segments.length > 6) return false;
  if (!segments.every((s) => s.length >= 4 && visibleNonWsLenWithoutBareCsi(s) >= 2)) return false;
  let cursor = 0;
  for (const seg of segments) {
    const idx = findValidAnsiSegment(rawOutNoEsc, seg, cursor, csiSpans, 2);
    if (idx === -1) return false;
    cursor = idx + seg.length;
  }
  return true;
}

export function normalizeForCitation(text: string): string {
  return stripAnsiAndControl(text).replace(/\s+/g, " ").trim();
}

function normalizeJsonPunctuation(text: string): string {
  return text
    .replace(/:\s+/g, ":")
    .replace(/,\s+/g, ",")
    .replace(/\{\s+/g, "{")
    .replace(/\s+\}/g, "}")
    .replace(/\[\s+/g, "[")
    .replace(/\s+\]/g, "]");
}

function matchesOrderedEllipsis(haystack: string, quote: string): boolean {
  if (!quote.includes("...") && !quote.includes("…")) {
    return false;
  }
  const segments = quote
    .split(/\s*(?:\.\.\.+|…)\s*/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (segments.length < 2 || segments.length > 6) {
    return false;
  }
  const totalNonWs = segments.reduce((sum, s) => sum + s.replace(/\s+/g, "").length, 0);
  // Require >= 4 chars per segment for 2-segment quotes; allow >= 2 chars when >= 3 ordered segments anchor >= 8 chars total
  const minSegLen = segments.length >= 3 && totalNonWs >= 8 ? 2 : 4;
  if (!segments.every((s) => s.length >= minSegLen)) {
    return false;
  }
  let cursor = 0;
  for (const seg of segments) {
    const idx = haystack.indexOf(seg, cursor);
    if (idx === -1) return false;
    cursor = idx + seg.length;
  }
  return true;
}

function matchesOrderedLines(normOutput: string, rawQuote: string): boolean {
  if (!rawQuote.includes("\n")) return false;
  const lines = stripAnsiAndControl(rawQuote)
    .split("\n")
    .map((l) => l.replace(/\s+/g, " ").trim())
    .filter((l) => l.length > 0);
  if (lines.length < 2 || lines.length > 10) return false;
  if (!lines.every((l) => l.length >= 4)) return false;
  let cursor = 0;
  for (const line of lines) {
    const idx = normOutput.indexOf(line, cursor);
    if (idx === -1) return false;
    cursor = idx + line.length;
  }
  return true;
}

function unescapeLiteralWhitespace(text: string): string {
  // Single-pass left-to-right unescape of double-escaped whitespace (`\r\n`, `\n`, `\r`, `\t`) while leaving
  // escaped backslashes (`\\n`, e.g. Windows paths `C:\\notes`), `\xNN`, and hex/digits untouched.
  return text.replace(/\\(\\|r\\n|n|r|t)/g, (_m, seq: string) =>
    seq === "\\" ? "\\\\" : seq === "t" ? " " : "\n",
  );
}

function unescapePythonBytesRepr(text: string): string {
  // Safely unescape standard Python bytes/string repr sequences (`\\n`, `\\r`, `\\t`, `\\\\`, `\\'`, `\\"`)
  // ONLY for matching multi-char verbatim quotes (>= 12 chars) copied from Python `b'...'` dumps.
  return text
    .replace(/\\r\\n/g, " ")
    .replace(/\\n/g, " ")
    .replace(/\\r/g, " ")
    .replace(/\\t/g, " ")
    .replace(/\\'/g, "'")
    .replace(/\\"/g, '"')
    .replace(/\\\\/g, "\\")
    .replace(/\s+/g, " ")
    .trim();
}

function matchesCitationQuote(normOutput: string, normQuote: string, rawQuote?: string): boolean {
  const cleanedQuote = normQuote.replace(TRUNCATION_MARKER_RE, " ... ").replace(/\s+/g, " ").trim();
  const hadTruncMarker = cleanedQuote !== normQuote;
  const nonDotLen = cleanedQuote.replace(/[.\s…]+/g, "").length;
  // Guard against quotes consisting solely of a host truncation marker collapsing to `"..."` (or `: ...`)
  // and accidentally matching literal `"..."` text inside raw_output — while still allowing genuine short
  // literal dotted quotes like `"1.0"`, `"../"`, `".so"` when no truncation marker was stripped!
  const allowDirectSubstr = nonDotLen >= (hadTruncMarker ? 3 : 1);
  if (allowDirectSubstr && normOutput.includes(cleanedQuote)) {
    return true;
  }
  if (matchesOrderedEllipsis(normOutput, cleanedQuote)) {
    return true;
  }
  if (rawQuote && matchesOrderedLines(normOutput, rawQuote)) {
    return true;
  }
  // Optional JSON punctuation spacing tolerance (e.g., `"a": 1` vs `"a":1`)
  if (/[{[\":,]/.test(cleanedQuote)) {
    const tightOutput = normalizeJsonPunctuation(normOutput);
    const tightQuote = normalizeJsonPunctuation(cleanedQuote);
    const tightNonDotLen = tightQuote.replace(/[.\s…]+/g, "").length;
    if (tightQuote.length >= 4) {
      if (tightNonDotLen >= (hadTruncMarker ? 3 : 1) && tightOutput.includes(tightQuote)) return true;
      if (matchesOrderedEllipsis(tightOutput, tightQuote)) return true;
    }
  }
  // Double-escaped literal `\n`/`\r`/`\t` tolerance for substantial quotes (>= 12 chars) against real-newline outputs
  if (cleanedQuote.length >= 12) {
    const sourceForLines = rawQuote
      ? stripAnsiAndControl(rawQuote).replace(TRUNCATION_MARKER_RE, "\n")
      : cleanedQuote;
    const unescRaw = unescapeLiteralWhitespace(sourceForLines);
    const unescCleaned = unescapeLiteralWhitespace(cleanedQuote);
    if (unescCleaned !== cleanedQuote || unescRaw !== sourceForLines) {
      const unescFlat = unescCleaned.replace(/\s+/g, " ").trim();
      if (
        unescFlat.length >= 12 &&
        (normOutput.includes(unescFlat) ||
          matchesOrderedEllipsis(normOutput, unescFlat) ||
          matchesOrderedLines(normOutput, unescRaw))
      ) {
        return true;
      }
    }
  }
  // Safe caret-rendered tab (`^I` from `cat -A`/`cat -T`) tolerance for substantial quotes (>= 12 chars):
  // when curator writes a literal tab/space while raw output rendered tabs as `^I`, verify every non-tab char verbatim.
  if (cleanedQuote.length >= 12 && normOutput.includes("^I")) {
    const tabExpandedOut = normOutput.replace(/\^I/g, " ").replace(/\s+/g, " ").trim();
    if (
      (allowDirectSubstr && tabExpandedOut.includes(cleanedQuote)) ||
      matchesOrderedEllipsis(tabExpandedOut, cleanedQuote) ||
      Boolean(rawQuote && matchesOrderedLines(tabExpandedOut, rawQuote))
    ) {
      return true;
    }
  }
  // Safe Python `b'...'` repr escape tolerance for substantial quotes (>= 12 chars)
  if (
    cleanedQuote.length >= 12 &&
    (normOutput.includes("\\n") || normOutput.includes("\\t") || normOutput.includes("\\\\") || /\bb['"]/.test(normOutput))
  ) {
    const unescOut = unescapePythonBytesRepr(normOutput);
    const unescQuote = unescapePythonBytesRepr(cleanedQuote);
    if (unescQuote.length >= 12 && (unescOut.includes(unescQuote) || matchesOrderedEllipsis(unescOut, unescQuote))) {
      return true;
    }
    const pySourceForLines = rawQuote
      ? stripAnsiAndControl(rawQuote).replace(TRUNCATION_MARKER_RE, "\n")
      : cleanedQuote;
    const hasWinDriveEscape = /[A-Za-z]:\\[nrt]/i.test(pySourceForLines);
    const lineSrc =
      !hasWinDriveEscape && pySourceForLines.includes("\\n")
        ? unescapeLiteralWhitespace(pySourceForLines)
        : pySourceForLines;
    if (lineSrc.includes("\n")) {
      const unescMultiLine = lineSrc
        .split("\n")
        .map((ln: string) => unescapePythonBytesRepr(ln))
        .join("\n");
      if (matchesOrderedLines(unescOut, unescMultiLine)) {
        return true;
      }
    }
  }
  // Safe literal Python repr dropped-backslash repair (`x1b[` -> `\x1b[`) when JSON escaping stripped `\x`
  if (
    cleanedQuote.length >= 12 &&
    normOutput.includes("\\x1b[") &&
    /(?:^|[^\\])x1b\[/i.test(cleanedQuote)
  ) {
    const restored = cleanedQuote.replace(/(^|[^\\])x1b(?=\[)/gi, "$1\\x1b");
    if (normOutput.includes(restored) || matchesOrderedEllipsis(normOutput, restored)) {
      return true;
    }
  }
  // Safe xxd/hexdump group-spacing tolerance ONLY for substantial pure-hex quotes (>= 24 hex chars / 96 bits):
  // tolerates omitted spaces between contiguous 4-hex-char `xxd` words or 2-hex-char `hexdump -C` byte runs.
  if (/^[0-9a-fA-F ]+$/.test(cleanedQuote)) {
    const compactHex = cleanedQuote.replace(/\s+/g, "");
    if (compactHex.length >= 24) {
      const collapsedHexRuns = normOutput.replace(
        /(?<![0-9a-fA-F])(?:[0-9a-fA-F]{4}(?: [0-9a-fA-F]{4})+|(?:[0-9a-fA-F]{2}(?: [0-9a-fA-F]{2}){5,}))(?![0-9a-fA-F])/g,
        (run) => run.replace(/ /g, ""),
      );
      if (collapsedHexRuns.toLowerCase().includes(compactHex.toLowerCase())) {
        return true;
      }
    }
  }
  return false;
}

function isStandaloneLineMatch(rawOutput: string, normQuote: string): boolean {
  return stripAnsiAndControl(rawOutput)
    .split("\n")
    .some((line) => line.replace(/\s+/g, " ").trim() === normQuote);
}

/**
 * Pure read-only check whether `exactQuote` matches verbatim in `trace` (rawOutput or allowed args).
 * Used both by `validateCitations` and batch-local trace-ID rebinding inside `MemoryAgentRuntime`.
 */
export function traceContainsCitationQuote(
  trace: ToolTraceRecord,
  exactQuote: string,
  options?: { allowTwoCharStandalone?: boolean; rawOutputOnly?: boolean },
): boolean {
  const effectiveQuote = stripRawOutputHeader(exactQuote);
  const normQuote = normalizeForCitation(effectiveQuote);
  const normOutput = normalizeForCitation(trace.rawOutput);
  if (normQuote.length < 1) return false;
  if (normQuote.length === 1) {
    return /^[\p{L}\p{N}]$/u.test(normQuote) && normQuote === normOutput;
  }
  if (normQuote.length === 2) {
    if (normQuote === normOutput) return true;
    if (options?.allowTwoCharStandalone && isStandaloneLineMatch(trace.rawOutput, normQuote)) return true;
    if (
      normOutput.replace(/\s+/g, "").length >= 2 &&
      (trace.rawOutput.includes("\x1b") ||
        trace.rawOutput.includes("^[[") ||
        trace.rawOutput.includes("\\x1b["))
    ) {
      const canonQuote = normalizeCanonicalEscDisplay(effectiveQuote);
      if (
        canonQuote.length >= 6 &&
        visibleNonWsLenWithoutBareCsi(canonQuote) >= 2 &&
        isCanonicalEscStandaloneLineMatch(trace.rawOutput, canonQuote)
      ) {
        return true;
      }
    }
    return false;
  }

  if (matchesCitationQuote(normOutput, normQuote, effectiveQuote)) {
    return true;
  }

  // Fallback for ANSI / ESC-notation raw outputs (`0x1b`, `^[[`, or literal `\x1b[`):
  // requires visible non-ANSI output in the trace AND strictly validates CSI boundaries so pure color/cursor
  // parameter substrings (`38;5;196m`) or doubled `[[` tokens can NEVER bypass the citation gate.
  if (
    normOutput.replace(/\s+/g, "").length >= 2 &&
    (trace.rawOutput.includes("\x1b") ||
      trace.rawOutput.includes("^[[") ||
      trace.rawOutput.includes("\\x1b["))
  ) {
    const canonQuote = normalizeCanonicalEscDisplay(effectiveQuote);
    const canonVis = visibleNonWsLenWithoutBareCsi(canonQuote);
    if (canonQuote.length >= 6 && canonVis >= 2) {
      const canonOut = normalizeCanonicalEscDisplay(trace.rawOutput);
      if (canonVis >= 3 && matchesAnsiRawQuote(canonOut, canonQuote, CANON_ESC_SEQ_RE, 3)) {
        return true;
      }
      if (canonVis >= 2 && isCanonicalEscStandaloneLineMatch(trace.rawOutput, canonQuote)) {
        return true;
      }
    }
    if (trace.rawOutput.includes("\x1b")) {
      const rawQuoteNoEsc = normalizeKeepAnsiText(effectiveQuote);
      if (rawQuoteNoEsc.length >= 6 && visibleNonWsLenWithoutBareCsi(rawQuoteNoEsc) >= 3) {
        const rawOutNoEsc = normalizeKeepAnsiText(trace.rawOutput);
        if (matchesAnsiRawQuote(rawOutNoEsc, rawQuoteNoEsc, BARE_CSI_RE, 3)) {
          return true;
        }
      }
    }
  }

  if (options?.rawOutputOnly) {
    return false;
  }

  // For file/command/inspection tools (`write`, `edit`, `bash`, `read`, `ghidra_decompile`, `browser_eval`),
  // also permit verbatim quotes grounded directly in the recorded unescaped tool arguments (`argsJson`),
  // e.g. citing an inspected file path, decompiled function/address, target URL, or attempted command.
  if (
    (trace.toolName === "write" ||
      trace.toolName === "edit" ||
      trace.toolName === "bash" ||
      trace.toolName === "read" ||
      trace.toolName === "ghidra_decompile" ||
      trace.toolName === "gdb_probe" ||
      trace.toolName === "http_probe" ||
      trace.toolName === "browser_eval") &&
    trace.argsJson
  ) {
    const normArgs = normalizeForCitation(trace.argsJson);
    if (matchesCitationQuote(normArgs, normQuote, effectiveQuote)) return true;
    try {
      const parsed = JSON.parse(trace.argsJson) as Record<string, unknown>;
      const argTexts: string[] = [];
      for (const key of [
        "command",
        "content",
        "path",
        "newText",
        "oldText",
        "binary_path",
        "function_name",
        "address",
        "url",
        "base_url",
        "session_name",
        "action",
        "selector",
      ]) {
        if (typeof parsed[key] === "string") argTexts.push(parsed[key] as string);
      }
      if (Array.isArray(parsed.requests)) {
        for (const r of parsed.requests) {
          if (r && typeof r === "object") {
            const rq = r as { path?: unknown; raw_path?: unknown; label?: unknown; raw_http?: unknown };
            if (typeof rq.path === "string") argTexts.push(rq.path);
            if (typeof rq.raw_path === "string") argTexts.push(rq.raw_path);
            if (typeof rq.label === "string") argTexts.push(rq.label);
            if (typeof rq.raw_http === "string") argTexts.push(rq.raw_http);
          }
        }
      }
      if (Array.isArray(parsed.edits)) {
        for (const ed of parsed.edits) {
          if (ed && typeof ed === "object") {
            const e = ed as { newText?: unknown; oldText?: unknown };
            if (typeof e.newText === "string") argTexts.push(e.newText);
            if (typeof e.oldText === "string") argTexts.push(e.oldText);
          }
        }
      }
      if (argTexts.length > 0) {
        const combinedArgAndOut = normalizeForCitation(`${argTexts.join("\n")}\n${trace.rawOutput}`);
        if (matchesCitationQuote(combinedArgAndOut, normQuote, effectiveQuote)) return true;
      }
    } catch {
      // ignore malformed argsJson
    }
  }
  return false;
}

function findClosestLineHint(rawOutput: string, normQuote: string): { line: string; diffNote?: string } | undefined {
  const rawTokens = normQuote
    .split(/[^A-Za-z0-9_./:-]+/)
    .filter((t) => t.length >= 3);
  const uniqueLower = [...new Set(rawTokens.map((t) => t.toLowerCase()))];
  if (uniqueLower.length === 0) return undefined;
  const uniqueExact = [...new Set(rawTokens)];
  const prefixProbe = normQuote.slice(0, Math.min(24, normQuote.length));
  const prefixProbeLower = prefixProbe.toLowerCase();
  let bestLine: string | undefined;
  let bestScore = 0;
  for (const rawLine of stripAnsiAndControl(rawOutput).split("\n")) {
    const line = rawLine.replace(/\s+/g, " ").trim();
    if (line.length < 3) continue;
    const lower = line.toLowerCase();
    let score = 0;
    for (const tok of uniqueLower) {
      if (lower.includes(tok)) score += 1;
    }
    if (score === 0) continue;
    for (const tok of uniqueExact) {
      if (line.includes(tok)) score += 0.5;
    }
    if (prefixProbe.length >= 6 && lower.includes(prefixProbeLower)) {
      score += 3;
      if (line.includes(prefixProbe)) score += 2;
    }
    if (score > bestScore) {
      bestScore = score;
      bestLine = line;
    }
  }
  if (bestScore <= 0 || !bestLine) return undefined;

  // Compute first character divergence using the best case-sensitive alignment across up to 32 occurrences
  // (avoids misleading index-0 mismatches on repeated-token lines like obfuscated scripts/tables).
  let diffNote: string | undefined;
  const lineLower = bestLine.toLowerCase();
  const qLower = normQuote.toLowerCase();
  const anchorLen = Math.min(12, qLower.length);
  if (anchorLen >= 4) {
    const anchor = qLower.slice(0, anchorLen);
    let bestStartIdx = -1;
    let bestExactMatches = -1;
    let bestPrefixK = -1;
    let searchFrom = 0;
    for (let occ = 0; occ < 32; occ++) {
      const idx = lineLower.indexOf(anchor, searchFrom);
      if (idx < 0) break;
      searchFrom = idx + 1;
      let exactMatches = 0;
      let prefixK = 0;
      let prefixOpen = true;
      const cmpLen = Math.min(normQuote.length, bestLine.length - idx);
      for (let j = 0; j < cmpLen; j++) {
        if (normQuote[j] === bestLine[idx + j]) {
          exactMatches++;
          if (prefixOpen) prefixK++;
        } else {
          prefixOpen = false;
        }
      }
      if (
        exactMatches > bestExactMatches ||
        (exactMatches === bestExactMatches && prefixK > bestPrefixK)
      ) {
        bestExactMatches = exactMatches;
        bestPrefixK = prefixK;
        bestStartIdx = idx;
      }
    }
    if (bestStartIdx < 0 && qLower.length > anchorLen) {
      const suffixAnchor = qLower.slice(-anchorLen);
      let sufFrom = 0;
      for (let occ = 0; occ < 32; occ++) {
        const idx = lineLower.indexOf(suffixAnchor, sufFrom);
        if (idx < 0) break;
        sufFrom = idx + 1;
        const candStart = Math.max(0, idx + anchorLen - normQuote.length);
        let exactMatches = 0;
        let prefixK = 0;
        let prefixOpen = true;
        const cmpLen = Math.min(normQuote.length, bestLine.length - candStart);
        for (let j = 0; j < cmpLen; j++) {
          if (normQuote[j] === bestLine[candStart + j]) {
            exactMatches++;
            if (prefixOpen) prefixK++;
          } else {
            prefixOpen = false;
          }
        }
        if (
          exactMatches > bestExactMatches ||
          (exactMatches === bestExactMatches && prefixK > bestPrefixK)
        ) {
          bestExactMatches = exactMatches;
          bestPrefixK = prefixK;
          bestStartIdx = candStart;
        }
      }
    }
    if (bestStartIdx >= 0 && bestPrefixK < normQuote.length) {
      const k = bestPrefixK;
      const qCtx = normQuote.slice(Math.max(0, k - 8), Math.min(normQuote.length, k + 14));
      const lCtx = bestLine.slice(Math.max(0, bestStartIdx + k - 8), Math.min(bestLine.length, bestStartIdx + k + 14));
      diffNote = ` (first diff at char ${k}: quote "...${qCtx}..." vs trace "...${lCtx}...")`;
    }
  }
  return { line: bestLine.slice(0, 120), diffNote };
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
  const hasStrongPeerCitation =
    citations.length >= 2 &&
    citations.some((c) => normalizeForCitation(stripRawOutputHeader(c.exactQuote)).length >= 4);

  for (const citation of citations) {
    const trace = repos.toolTraces.getById(citation.traceId);
    if (!trace || trace.jobId !== jobId) {
      return reject("TRACE_NOT_FOUND", `Trace '${citation.traceId}' does not exist in job '${jobId}'`);
    }

    const effectiveQuote = stripRawOutputHeader(citation.exactQuote);
    const normQuote = normalizeForCitation(effectiveQuote);
    const normOutput = normalizeForCitation(trace.rawOutput);
    if (normQuote.length < 3) {
      const validAnsiTwoCharStandalone =
        normQuote.length === 2 &&
        normOutput.replace(/\s+/g, "").length >= 2 &&
        (trace.rawOutput.includes("\x1b") ||
          trace.rawOutput.includes("^[[") ||
          trace.rawOutput.includes("\\x1b[")) &&
        (() => {
          const canonQuote = normalizeCanonicalEscDisplay(effectiveQuote);
          return (
            canonQuote.length >= 6 &&
            visibleNonWsLenWithoutBareCsi(canonQuote) >= 2 &&
            isCanonicalEscStandaloneLineMatch(trace.rawOutput, canonQuote)
          );
        })();
      const validShort =
        (normQuote.length === 1 && /^[\p{L}\p{N}]$/u.test(normQuote) && normQuote === normOutput) ||
        (normQuote.length === 2 &&
          (normQuote === normOutput ||
            validAnsiTwoCharStandalone ||
            (hasStrongPeerCitation && isStandaloneLineMatch(trace.rawOutput, normQuote))));
      if (!validShort) {
        return reject(
          "QUOTE_TOO_SHORT",
          `Citation quote for '${citation.traceId}' must be at least 3 non-whitespace chars (or exact whole 1-char alphanumeric / 2-char output)`,
        );
      }
    }

    const matched = traceContainsCitationQuote(trace, citation.exactQuote, {
      allowTwoCharStandalone: hasStrongPeerCitation,
    });
    if (!matched) {
      const closest = findClosestLineHint(trace.rawOutput, normQuote);
      const hintSuffix = closest ? ` Closest line in trace: "${closest.line}"${closest.diffNote ?? ""}` : "";
      let otherTraceHint = "";
      if (normQuote.replace(/\s+/g, "").length >= 9) {
        const recent = repos.toolTraces.listRecentByJob(jobId, 20);
        let scannedBytes = 0;
        const MAX_HINT_SCAN_BYTES = 512 * 1024;
        const sameWorkerMatches: string[] = [];
        const crossWorkerMatches: string[] = [];
        // Scan newest-to-oldest against `rawOutput` ONLY (never `argsJson`) with a bounded byte budget;
        // prefer a unique same-worker untainted trace before falling back to a unique cross-worker trace.
        for (let i = recent.length - 1; i >= 0; i--) {
          const cand = recent[i]!;
          if (cand.id === trace.id || cand.injectionRisk !== "none") continue;
          if (cand.rawOutput.length > 128 * 1024) continue;
          scannedBytes += cand.rawOutput.length;
          if (scannedBytes > MAX_HINT_SCAN_BYTES) break;
          if (
            traceContainsCitationQuote(cand, citation.exactQuote, {
              allowTwoCharStandalone: false,
              rawOutputOnly: true,
            })
          ) {
            if (cand.workerId === trace.workerId) {
              sameWorkerMatches.push(cand.id);
              if (sameWorkerMatches.length > 1) break;
            } else if (crossWorkerMatches.length <= 1) {
              crossWorkerMatches.push(cand.id);
            }
          }
        }
        const uniqueAlt =
          sameWorkerMatches.length === 1
            ? sameWorkerMatches[0]
            : sameWorkerMatches.length === 0 && crossWorkerMatches.length === 1
              ? crossWorkerMatches[0]
              : undefined;
        if (uniqueAlt) {
          otherTraceHint = ` (found verbatim in trace '${uniqueAlt}' instead)`;
        }
      }
      const truncMarkerHint = /^(?:\.\.\.)?\[?(?:preview\s+)?truncated\s+\d+\s+chars/i.test(normQuote)
        ? ` (note: "...[preview truncated N chars]..." is a host preview marker, not part of raw_output — quote real text from the visible head/tail lines instead)`
        : "";
      return reject(
        "CITATION_MISMATCH",
        `Quote "${normQuote.slice(0, 80)}" was NOT found verbatim in raw_output of trace '${citation.traceId}'.${otherTraceHint}${truncMarkerHint}${hintSuffix}`,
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
