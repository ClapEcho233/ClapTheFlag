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
  /(?:^|&&|\|\||;|\n)\s*(?:sudo\s+)?(?:apt(?:-get)?\s+(?:update|install|upgrade)\b|apk\s+(?:update|add)\b|(?:\/[^\s]+\/)?pip3?\s+(?:install|download)\b|python3?\s+-m\s+pip\s+(?:install|download)\b|sage\s+--?pip\s+(?:install|download)\b|(?:conda|mamba)\s+install\b|npm\s+(?:install|i)\b|yarn\s+add\b|gem\s+install\b|cargo\s+install\b)/i;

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

  // Check interactive traps across every shell statement (skipping heredoc bodies)
  const checkableHead = trimmed.includes("<<") ? (trimmed.split("\n")[0] ?? trimmed) : trimmed;
  const statements = checkableHead.split(/&&|\|\||;|\n/);
  for (const rawStmt of statements) {
    const stmt = rawStmt.trim();
    if (!stmt) continue;
    // Only the FIRST pipeline stage receives no piped stdin; later stages (`echo hi | nc ...`) DO receive stdin!
    const firstPipeStage = stmt.split("|")[0]?.trim() ?? stmt;
    const hasStdinRedirect = /<|<<</.test(firstPipeStage);
    // Strip leading env assignments (`VAR=val`), `env`, or `timeout [flags] <sec>` wrappers
    const core = firstPipeStage
      .replace(/^(?:(?:[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|"[^"]*"|\S+)|env)\s+)+/, "")
      .replace(/^(?:\/usr\/bin\/)?timeout\s+(?:(?:-[ks]\s+\S+|--[a-z-]+(?:=\S+)?|-[a-zA-Z]+)\s+)*\d+(?:\.\d+)?[smh]?\s+/, "")
      .trim();

    // 4. Bare interactive editors/pagers/monitors
    if (/^(vim|vi|nvim|nano|emacs|less|more|man|top|htop|tmux\s+attach)\b/.test(core)) {
      return {
        blocked: true,
        category: "cmd_hallucination",
        reason: `Blocked interactive terminal program ('${core.split(/\s+/)[0]}') inside non-interactive bash. Use read/edit/write tools or non-interactive flags instead.`,
      };
    }

    // 5. Bare gdb without -batch / --batch
    if (/^gdb\b/.test(core) && !/\s(--batch|-batch)\b/.test(core) && !hasStdinRedirect) {
      return {
        blocked: true,
        category: "cmd_hallucination",
        reason:
          "Blocked interactive 'gdb' inside bash (would hang until timeout). Use tty_open('gdb1', 'gdb ...') for interactive debugging, or pass 'gdb -nx -batch -ex ...'.",
      };
    }

    // 6. Bare nc / netcat / telnet / ssh without stdin/pipe/-z/-w/-q/-N (allow non-interactive `ssh host 'cmd'`)
    if (/^(nc|netcat|ncat|telnet)\b/.test(core) && !hasStdinRedirect && !/\s(-z|-w\s*\d|-q\s*\d|-N|--recv-only|--version|-h)\b/.test(core)) {
      return {
        blocked: true,
        category: "cmd_hallucination",
        reason:
          "Blocked interactive network client (nc/telnet) without stdin redirection inside bash. Use tty_open for interactive sessions, or write a pwntools Python script.",
      };
    }
    if (/^ssh\b/.test(core) && !hasStdinRedirect && !/\s(-V|--version|-h)\b/.test(core)) {
      const positional = core
        .replace(/^ssh\s+/, "")
        .replace(/(?:-[bcDEeFIiJLlmOopQRSWw]\s+\S+|-[1246AaCfGgKkMNnqsTtVvXxYy]+)/g, "")
        .trim();
      const hasRemoteCmd = /\s+\S/.test(positional);
      if (!hasRemoteCmd) {
        return {
          blocked: true,
          category: "cmd_hallucination",
          reason:
            "Blocked interactive 'ssh' without remote command or stdin redirection inside bash. Pass a command (`ssh host 'cmd'`) or use tty_open.",
        };
      }
    }

    // 7. Bare REPL invocations (python3 / python3 -i / sage / sage -q / node with no script or -c/-m/-e)
    if (/^(?:python3?(?:\s+-i)?|sage(?:\s+-q)?|node|irb|ghci)\s*$/.test(core) && !hasStdinRedirect) {
      return {
        blocked: true,
        category: "cmd_hallucination",
        reason: `Blocked bare REPL '${core}' inside bash. Pass a script/inline '-c' or use tty_open.`,
      };
    }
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
    // Preserve distinguishing filters/expressions/stream indices for forensics, search, gdb/r2 batch, and piped nc probes
    if (/\b(?:tshark|gdb|r2|radare2|rg|grep|objdump|readelf)\b/.test(cmd) || /\|\s*(?:nc|ncat|netcat|socat)\b/.test(cmd)) {
      const head = cmd.replace(/\s+/g, " ").slice(0, 50);
      const hash = createHash("sha1").update(cmd).digest("hex").slice(0, 10);
      return `bash:probe:${head}#${hash}`;
    }
    // For curl/wget, preserve URL path structure (only normalizing numeric IDs to <NUM>) so
    // `curl 'http://t/login'` vs `curl 'http://t/admin'` stay distinct while `/item/1` vs `/item/99` still coalesce!
    const preserveUrls = /\b(?:curl|wget)\b/.test(cmd)
      ? cmd.replace(/(['"])(https?:\/\/[^'"]+)\1/g, (_m, _q, url: string) => url)
      : cmd;
    const normalized = preserveUrls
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
  /(?:Traceback \(most recent call last\):|\b(?:SyntaxError|NameError|ModuleNotFoundError|ImportError|TypeError|ValueError|AttributeError|ZeroDivisionError|FileNotFoundError|ConnectionRefusedError|ArithmeticError|RuntimeError|OverflowError|MemoryError|RecursionError|NotImplementedError|PariError):|Error in lines \d+|command not found\b|No such file or directory\b|Permission denied\b|Segmentation fault\b|\[TIMEOUT after \d+s)/i;

const SPECIFIC_ERROR_LINE_RE =
  /(?:\b(?:SyntaxError|NameError|ModuleNotFoundError|ImportError|TypeError|ValueError|AttributeError|ZeroDivisionError|FileNotFoundError|ConnectionRefusedError|ArithmeticError|RuntimeError|OverflowError|MemoryError|RecursionError|NotImplementedError|PariError|AssertionError|KeyError|IndexError|OSError):|Error in lines \d+|command not found\b|No such file or directory\b|Permission denied\b|Segmentation fault\b|\[TIMEOUT after \d+s|\bKilled\b)/i;

const REMOTE_NET_PROBE_RE = /^\s*(?:timeout\s+\S+\s+)?(?:curl|wget)\b|\|\s*(?:nc|ncat|netcat|socat)\b/;

export function classifyErrorFingerprint(
  rawText: string,
  isError: boolean,
  toolName?: string,
  command?: string,
): string | null {
  // Never treat content dumps (source files, decompilation, or interactive TTY buffers) as tool failures
  if (!isError && toolName && CONTENT_READ_TOOLS.has(toolName)) {
    return null;
  }
  // On exit code 0: ignore remote server tracebacks from curl/wget/nc probes and expected SIGSEGV inside gdb/strace!
  if (!isError) {
    if (command && REMOTE_NET_PROBE_RE.test(command)) {
      return null;
    }
    if (
      (command && /\b(?:gdb|strace|ltrace)\b/.test(command)) ||
      /Program received signal SIGSEGV/i.test(rawText)
    ) {
      return null;
    }
    if (!RUNTIME_ERROR_ZERO_EXIT_RE.test(rawText)) {
      return null;
    }
  }
  const lines = rawText.split("\n");
  // Scan bottom-up for the concrete exception line first so distinct Python/Sage errors
  // don't all collapse onto "Traceback (most recent call last):"!
  let picked: string | undefined;
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i]!;
    if (SPECIFIC_ERROR_LINE_RE.test(line)) {
      picked = line;
      break;
    }
  }
  if (!picked) {
    const lineMatcher = isError
      ? /\b(error|exception|not found|no such file|denied|timeout|segfault|failed)\b/i
      : RUNTIME_ERROR_ZERO_EXIT_RE;
    picked = lines.find((line) => lineMatcher.test(line)) ?? rawText.slice(0, 120);
  }
  return picked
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

  recordOutcome(
    signature: string,
    rawText: string,
    isError: boolean,
    toolName?: string,
    command?: string,
  ): void {
    const errorFingerprint = classifyErrorFingerprint(rawText, isError, toolName, command);
    this.history.push({ signature, errorFingerprint });
    if (this.history.length > 30) {
      this.history.shift();
    }
  }
}
