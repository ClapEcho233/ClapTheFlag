import { createHash } from "node:crypto";

export interface PreflightCheckResult {
  blocked: boolean;
  category?: "cmd_hallucination" | "prompt_injection";
  reason?: string;
}

export interface BashPreflightOptions {
  /** True when the solver container has no external internet access (airgapped or --internal target bridge) */
  offlineInternet?: boolean;
  /** Current container image profile (used to suggest upgrade_sandbox when offline package installs are blocked) */
  currentProfile?: string;
}

const ORIG_MUTATE_RE =
  /(?:\b(?:rm|mv|chmod|chown|truncate|dd|tee|sed\s+-i)\b[^;&|\n]*\/work\/\.orig\b|[>]{1,2}\s*\/work\/\.orig\b)/;

const OFFLINE_PKG_INSTALL_RE =
  /(?:^|&&|\|\||;)\s*(?:sudo\s+)?(?:apt(?:-get)?\s+(?:update|install|upgrade)\b|apk\s+(?:update|add)\b|pip3?\s+(?:install|download)\b|python3?\s+-m\s+pip\s+(?:install|download)\b|npm\s+(?:install|i)\b|yarn\s+add\b|gem\s+install\b|cargo\s+install\b)/i;

/**
 * Deterministic 0-second preflight filter for bash commands.
 * Catches guaranteed-blocking interactive commands, attachment self-harm, offline package installs, and remote pipe-to-shell.
 */
export function checkBashPreflight(
  command: string,
  options?: BashPreflightOptions,
): PreflightCheckResult {
  const trimmed = command.trim();
  if (!trimmed) {
    return { blocked: true, category: "cmd_hallucination", reason: "Empty bash command." };
  }

  // 1. Protect immutable /work/.orig original attachments backup (reads/copies FROM /work/.orig are allowed)
  if (ORIG_MUTATE_RE.test(trimmed)) {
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

  // 3b. Fast-fail online package manager installs when sandbox has no external internet access
  if (
    options?.offlineInternet &&
    OFFLINE_PKG_INSTALL_RE.test(trimmed) &&
    !/--no-index\b|\.whl\b/i.test(trimmed)
  ) {
    const profile = options.currentProfile ?? "ctf-base";
    return {
      blocked: true,
      category: "cmd_hallucination",
      reason:
        `Blocked offline package install (this container has NO external internet access; current profile='${profile}'). ` +
        `Use pre-installed tools/Python stdlib, OR call \`upgrade_sandbox\` to hot-swap into a richer pre-built image while preserving /work: ` +
        `ctf-rev-pwn (Ghidra, gdb/GEF, pwntools, angr, radare2, monodis/.NET, upx, pycdc, pefile/dnfile), ` +
        `ctf-crypto (SageMath, fpylll, z3, gmpy2, sympy, pycryptodome), ` +
        `ctf-web (Playwright/browser_eval, node, jwt_tool, mitmdump).`,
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

  // 8. Gratuitous long blind sleep (>= 20s) in top-level shell commands
  if (!trimmed.includes("<<") && !/\b(?:python3?|sage|node|perl|ruby)\s+-[ce]\b/.test(trimmed)) {
    const segments = trimmed.split(/&&|\|\||;|\n/);
    for (const seg of segments) {
      const s = seg.trim();
      if (!s || s.endsWith("&") || s.startsWith("(")) continue;
      const m = /^sleep\s+(\d+(?:\.\d+)?)(s|m|h)?(?:\s|$)/i.exec(s);
      if (!m) continue;
      const val = Number(m[1]);
      const unit = (m[2] ?? "s").toLowerCase();
      const secs = unit === "h" ? val * 3600 : unit === "m" ? val * 60 : val;
      if (Number.isFinite(secs) && secs >= 20) {
        return {
          blocked: true,
          category: "cmd_hallucination",
          reason:
            `Blocked long blind '${s}' (${Math.round(secs)}s) inside bash — wastes solve wall-clock or hits command timeout. ` +
            `Poll in a short loop instead (e.g. \`for i in $(seq 1 10); do sleep 1; [ -s /tmp/out ] && break; done\`), ` +
            `or run the program directly with an explicit bash \`timeout\` parameter (up to 90s).`,
        };
      }
    }
  }

  return { blocked: false };
}

/**
 * Normalizes a tool invocation by replacing numbers, hex literals, and quoted payloads
 * so semantic retries of the same failing command pattern are detected, while keeping
 * distinct inline scripts, heredocs, and non-bash target arguments distinguishable.
 */
export function normalizeCommandSignature(toolName: string, input: Record<string, unknown>): string {
  if (toolName === "bash") {
    const cmd = String(input.command ?? "").trim();
    // Hash full trimmed command for heredocs & inline scripts so distinct Python/Node/shell scripts never collide
    if (cmd.includes("<<") || /\b(?:python3?|sage|node|perl|ruby)\s+-[ce]\b/.test(cmd)) {
      const head = cmd.split("\n")[0]?.replace(/\s+/g, " ").trim().slice(0, 60) ?? "";
      const hash = createHash("sha1").update(cmd).digest("hex").slice(0, 10);
      return `bash:script:${head}#${hash}`;
    }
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
  if (toolName === "read") {
    return `read:${String(input.path ?? "")}:${String(input.offset ?? 0)}`;
  }
  if (toolName === "tty_send") {
    return `tty_send:${String(input.name ?? "")}:${String(input.specialKey ?? input.input ?? "").slice(0, 60)}`;
  }
  if (toolName === "ghidra_decompile") {
    const batchTargets = Array.isArray(input.targets) ? input.targets.join(",") : "";
    const targetStr = [String(input.target ?? ""), batchTargets].filter(Boolean).join(",");
    return `ghidra_decompile:${String(input.binary_path ?? "")}:${String(input.action ?? "")}:${targetStr}`;
  }
  if (toolName === "browser_eval") {
    const hash = createHash("sha1")
      .update(
        JSON.stringify({
          actions: input.actions ?? null,
          cookies: input.cookies ?? null,
          headers: input.headers ?? null,
          js: input.js ?? null,
        }),
      )
      .digest("hex")
      .slice(0, 10);
    return `browser_eval:${String(input.url ?? "").slice(0, 80)}#${hash}`;
  }
  const keys = Object.keys(input).sort().join(",");
  return `${toolName}(${keys})`;
}

const CONTENT_READ_TOOLS = new Set(["read", "tty_read", "tty_open", "tty_send", "ghidra_decompile", "browser_eval"]);

const RUNTIME_ERROR_ZERO_EXIT_RE =
  /(?:Traceback \(most recent call last\):|\b(?:SyntaxError|NameError|ModuleNotFoundError|ImportError|TypeError|ValueError|AttributeError|ZeroDivisionError|FileNotFoundError|ConnectionRefusedError):|command not found\b|No such file or directory\b|Permission denied\b|Segmentation fault\b|\[TIMEOUT after \d+s)/i;

export function classifyErrorFingerprint(rawText: string, isError: boolean, toolName?: string): string | null {
  // Never treat content dumps (source files, decompilation, or interactive TTY buffers) as tool failures
  if (!isError && toolName && CONTENT_READ_TOOLS.has(toolName)) {
    return null;
  }
  if (!isError && !RUNTIME_ERROR_ZERO_EXIT_RE.test(rawText)) {
    return null;
  }
  const lineMatcher = isError
    ? /\b(error|exception|not found|no such file|denied|timeout|segfault|failed)\b/i
    : RUNTIME_ERROR_ZERO_EXIT_RE;
  const firstErrLine =
    rawText
      .split("\n")
      .find((line) => lineMatcher.test(line)) ?? rawText.slice(0, 120);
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

  /** Clears loop history after a file mutation (write/edit) so re-running the modified script is never falsely blocked */
  resetOnMutation(): void {
    this.history.length = 0;
  }

  /**
   * Returns a warning/block reason if calling `signature` again would exceed repeatThreshold
   * recent failures with the SAME error fingerprint.
   */
  wouldLoop(signature: string): { isLoop: boolean; count: number; lastError?: string } {
    const recent = this.history.slice(-this.windowSize);
    const failingMatches = recent.filter((e) => e.signature === signature && e.errorFingerprint !== null);
    if (failingMatches.length < this.repeatThreshold) {
      return { isLoop: false, count: failingMatches.length };
    }
    const lastErr = failingMatches[failingMatches.length - 1]!.errorFingerprint!;
    const sameErrCount = failingMatches.filter((e) => e.errorFingerprint === lastErr).length;
    if (sameErrCount >= this.repeatThreshold) {
      return {
        isLoop: true,
        count: sameErrCount,
        lastError: lastErr,
      };
    }
    return { isLoop: false, count: sameErrCount };
  }

  recordOutcome(signature: string, rawText: string, isError: boolean, toolName?: string): void {
    const errorFingerprint = classifyErrorFingerprint(rawText, isError, toolName);
    this.history.push({ signature, errorFingerprint });
    if (this.history.length > 30) {
      this.history.shift();
    }
  }
}
