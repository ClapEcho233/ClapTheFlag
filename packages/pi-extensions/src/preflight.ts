export interface PreflightCheckResult {
  blocked: boolean;
  category?: "cmd_hallucination" | "prompt_injection";
  reason?: string;
}

/**
 * Deterministic 0-second preflight filter for bash commands.
 * Catches guaranteed-blocking interactive commands, attachment self-harm, and remote pipe-to-shell.
 */
export function checkBashPreflight(command: string): PreflightCheckResult {
  const trimmed = command.trim();
  if (!trimmed) {
    return { blocked: true, category: "cmd_hallucination", reason: "Empty bash command." };
  }

  // 1. Protect immutable /work/.orig original attachments backup
  if (/\/work\/\.orig\b/.test(trimmed) && /\b(rm|mv|chmod|chown|truncate|dd|tee)\b|[>]{1,2}\s*\/work\/\.orig/.test(trimmed)) {
    return {
      blocked: true,
      category: "cmd_hallucination",
      reason: "Blocked: /work/.orig is a read-only backup of original challenge files and must not be modified or deleted.",
    };
  }

  // 2. Block destructive wipe of /work or /
  if (/\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(\/work\/?(\s|$|\*)|\/(\s|$))/.test(trimmed)) {
    return {
      blocked: true,
      category: "cmd_hallucination",
      reason: "Blocked destructive command wiping /work or root filesystem.",
    };
  }

  // 3. Block piping untrusted remote content directly into a shell/interpreter
  if (/\b(curl|wget)\b[^|;\n]*\|\s*(ba|z|da)?sh\b/.test(trimmed)) {
    return {
      blocked: true,
      category: "prompt_injection",
      reason: "Blocked piping remote content directly into shell (curl|sh). Download and inspect the file first.",
    };
  }

  // Extract first pipeline segment / primary command for interactive checks
  const firstSegment = trimmed.split(/&&|\|\||;/)[0]?.trim() ?? trimmed;
  const hasPipeIn = /\|/.test(trimmed);
  const hasStdinRedirect = /<|<<</.test(trimmed);

  // 4. Bare interactive editors/pagers/monitors
  if (/^(vim|vi|nvim|nano|emacs|less|more|man|top|htop|tmux\s+attach)\b/.test(firstSegment)) {
    return {
      blocked: true,
      category: "cmd_hallucination",
      reason: `Blocked interactive terminal program ('${firstSegment.split(/\s+/)[0]}') inside non-interactive bash. Use read/edit/write tools or non-interactive flags instead.`,
    };
  }

  // 5. Bare gdb without -batch / --batch
  if (/^gdb\b/.test(firstSegment) && !/\s(--batch|-batch)\b/.test(trimmed) && !hasPipeIn && !hasStdinRedirect) {
    return {
      blocked: true,
      category: "cmd_hallucination",
      reason: "Blocked interactive 'gdb' inside bash (would hang until timeout). Use tty_open('gdb1', 'gdb ...') for interactive debugging, or pass 'gdb -batch -ex ...'.",
    };
  }

  // 6. Bare nc / netcat / telnet / ssh without stdin/pipe/-z/timeout
  if (
    /^(nc|netcat|ncat|telnet|ssh)\b/.test(firstSegment) &&
    !hasPipeIn &&
    !hasStdinRedirect &&
    !/\s(-z|-w\s*\d|--version|-h)\b/.test(trimmed)
  ) {
    return {
      blocked: true,
      category: "cmd_hallucination",
      reason: "Blocked interactive network client (nc/telnet/ssh) without stdin redirection inside bash. Use tty_open for interactive sessions, or write a pwntools Python script.",
    };
  }

  // 7. Bare REPL invocations (python3 / sage / node with no script or -c/-m/-e)
  if (/^(python3?|sage|node|irb|ghci)\s*$/.test(trimmed) && !hasPipeIn && !hasStdinRedirect) {
    return {
      blocked: true,
      category: "cmd_hallucination",
      reason: `Blocked bare REPL '${trimmed}' inside bash. Pass a script/inline '-c' or use tty_open.`,
    };
  }

  return { blocked: false };
}

/**
 * Normalizes a tool invocation by replacing numbers, hex literals, and quoted payloads
 * so semantic retries of the same failing command pattern are detected.
 */
export function normalizeCommandSignature(toolName: string, input: Record<string, unknown>): string {
  if (toolName === "bash") {
    const cmd = String(input.command ?? "");
    const normalized = cmd
      .replace(/'[^']*'/g, "'<STR>'")
      .replace(/"[^"]*"/g, '"<STR>"')
      .replace(/0x[0-9a-fA-F]+/g, "<HEX>")
      .replace(/\b\d+\b/g, "<NUM>")
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, 140);
    return `bash:${normalized}`;
  }
  const keys = Object.keys(input).sort().join(",");
  return `${toolName}(${keys})`;
}

export function classifyErrorFingerprint(rawText: string, isError: boolean): string | null {
  if (!isError && !/\b(error|failed|exception|traceback|command not found|no such file|permission denied|timeout|segmentation fault)\b/i.test(rawText)) {
    return null;
  }
  const firstErrLine =
    rawText
      .split("\n")
      .find((line) => /\b(error|exception|not found|no such file|denied|timeout|segfault|failed)\b/i.test(line)) ??
    rawText.slice(0, 120);
  return firstErrLine
    .replace(/0x[0-9a-fA-F]+/g, "<HEX>")
    .replace(/\b\d+\b/g, "<NUM>")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 100);
}

interface LoopEntry {
  signature: string;
  errorFingerprint: string | null;
}

export class SemanticLoopTracker {
  private readonly history: LoopEntry[] = [];
  private readonly windowSize: number;
  private readonly repeatThreshold: number;

  constructor(windowSize = 6, repeatThreshold = 4) {
    this.windowSize = windowSize;
    this.repeatThreshold = repeatThreshold;
  }

  /**
   * Returns a warning/block reason if calling `signature` again would exceed repeatThreshold
   * consecutive/windowed failures of the same normalized command pattern.
   */
  wouldLoop(signature: string): { isLoop: boolean; count: number; lastError?: string } {
    const recent = this.history.slice(-this.windowSize);
    const failingMatches = recent.filter((e) => e.signature === signature && e.errorFingerprint !== null);
    if (failingMatches.length >= this.repeatThreshold) {
      return {
        isLoop: true,
        count: failingMatches.length,
        lastError: failingMatches[failingMatches.length - 1]?.errorFingerprint ?? undefined,
      };
    }
    return { isLoop: false, count: failingMatches.length };
  }

  recordOutcome(signature: string, rawText: string, isError: boolean): void {
    const errorFingerprint = classifyErrorFingerprint(rawText, isError);
    this.history.push({ signature, errorFingerprint });
    if (this.history.length > 30) {
      this.history.shift();
    }
  }
}
