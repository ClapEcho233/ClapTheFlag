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
  /** True when solving a remote target running in a separate container/host (used to block futile host FS scans) */
  hasRemoteTarget?: boolean;
}

const ORIG_MUTATE_RE =
  /(?:\b(?:rm|mv|chmod|chown|truncate|tee|sed\s+-i)\b[^;&|\n]*['"]?\/work\/\.orig\b|\bdd\b[^;&|\n]*\bof=\s*['"]?\/work\/\.orig\b|[>]{1,2}\s*['"]?\/work\/\.orig\b)/;

function stripHeredocBodiesOnly(command: string): string {
  const lines = command.split("\n");
  const out: string[] = [];
  let delim: string | null = null;
  for (const line of lines) {
    if (delim !== null) {
      if (line.trim() === delim) delim = null;
      continue;
    }
    out.push(line);
    const hd = line.match(/<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?(?:\s|$|;|&&|\|\|)/);
    if (hd?.[1]) delim = hd[1];
  }
  return out.join("\n");
}

const DESTRUCTIVE_RM_RE =
  /\brm\s+(?:-[a-zA-Z]*(?:r[a-zA-Z]*f|f[a-zA-Z]*r)[a-zA-Z]*|-[a-zA-Z]*r[a-zA-Z]*\s+-[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*\s+-[a-zA-Z]*r[a-zA-Z]*)\s+(?:\/work\/?(?:\s|$|\*)|\/(?:\s|$))/;

const OFFLINE_PKG_INSTALL_RE =
  /(?:^|&&|\|\||;|\n)\s*(?:(?:[A-Za-z_][A-Za-z0-9_]*=[^\s;&|]+|sudo(?:\s+(?:-u\s+\S+|-[A-Za-z]+))*|timeout(?:\s+(?:-[ks]\s+\S+|--?[a-zA-Z-]+(?:=\S+)?|\d+(?:\.\d+)?[smhd]?)){1,5}|env(?:\s+(?:-[A-Za-z]+|[A-Za-z_][A-Za-z0-9_]*=[^\s;&|]+))*|nice(?:\s+-n\s*-?\d+)?|stdbuf(?:\s+-[ioe]\S+)+)\s+){0,4}(?:apt(?:-get)?(?:\s+--?[^\s;&|]+){0,3}\s+(?:update|install|upgrade)\b|apk(?:\s+--?[^\s;&|]+){0,3}\s+(?:update|add)\b|(?:\/[^\s]+\/)?pip(?:3(?:\.\d+)?)?(?:\s+--?[^\s;&|]+){0,3}\s+(?:install|download)\b|(?:\/[^\s]+\/)?python(?:3(?:\.\d+)?)?\s+-m\s+pip(?:\s+--?[^\s;&|]+){0,3}\s+(?:install|download)\b|sage\s+--?pip(?:\s+--?[^\s;&|]+){0,3}\s+(?:install|download)\b|(?:conda|mamba)\s+install\b|npm(?:\s+--?[^\s;&|]+){0,3}\s+(?:install|i)\b|yarn\s+add\b|gem\s+install\b|cargo\s+install\b)/i;

/**
 * Masks single-quoted strings, double-quoted strings, and heredoc bodies with benign placeholders
 * so splitting shell statements on `&&`, `||`, `;`, `|`, `\n` never triggers false positives
 * on quoted Python/curl/awk payloads.
 */
function stripQuotedAndHeredocs(command: string): string {
  const lines = command.split("\n");
  const outLines: string[] = [];
  let heredocDelim: string | null = null;

  for (const line of lines) {
    if (heredocDelim !== null) {
      if (line.trim() === heredocDelim) {
        heredocDelim = null;
      }
      continue;
    }
    let masked = "";
    let i = 0;
    while (i < line.length) {
      const ch = line[i]!;
      if (ch === "'" ) {
        let j = i + 1;
        while (j < line.length && line[j] !== "'") j++;
        masked += "'_'";
        i = j < line.length ? j + 1 : line.length;
      } else if (ch === '"') {
        let j = i + 1;
        while (j < line.length) {
          if (line[j] === "\\" && j + 1 < line.length) {
            j += 2;
            continue;
          }
          if (line[j] === '"') break;
          j++;
        }
        masked += '"_"';
        i = j < line.length ? j + 1 : line.length;
      } else {
        masked += ch;
        i++;
      }
    }
    outLines.push(masked);
    const hdMatch = /<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_-]*)['"]?/.exec(line);
    if (hdMatch && !/<<</.test(line)) {
      heredocDelim = hdMatch[1]!;
    }
  }
  return outLines.join("\n");
}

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

  const unquoted = stripQuotedAndHeredocs(trimmed);

  // 1. Protect immutable /work/.orig original attachments backup (reads/copies/dd if= FROM /work/.orig are allowed);
  //    strip heredoc bodies so embedded Python scripts mentioning `/work/.orig` don't false-block, while still blocking quoted paths!
  if (ORIG_MUTATE_RE.test(stripHeredocBodiesOnly(trimmed))) {
    return {
      blocked: true,
      category: "cmd_hallucination",
      reason: "Blocked: /work/.orig is a read-only backup of original challenge files and must not be modified or deleted.",
    };
  }

  // 2. Block destructive wipe of /work or / (handles rm -rf, rm -fr, rm -r -f)
  if (DESTRUCTIVE_RM_RE.test(unquoted)) {
    return {
      blocked: true,
      category: "cmd_hallucination",
      reason: "Blocked destructive command wiping /work or root filesystem.",
    };
  }

  // 3. Block piping untrusted remote content directly into a shell/interpreter
  if (/\b(curl|wget)\b[^|;\n]*\|\s*(ba|z|da)?sh\b/.test(unquoted)) {
    return {
      blocked: true,
      category: "prompt_injection",
      reason: "Blocked piping remote content directly into shell (curl|sh). Download and inspect the file first.",
    };
  }

  // 3b. Fast-fail online package manager installs when sandbox has no external internet access
  if (
    options?.offlineInternet &&
    OFFLINE_PKG_INSTALL_RE.test(unquoted) &&
    !/--no-index\b|\.whl\b/i.test(trimmed)
  ) {
    const profile = options.currentProfile ?? "ctf-base";
    return {
      blocked: true,
      category: "cmd_hallucination",
      reason:
        `Blocked offline package install (this container has NO external internet access; current profile='${profile}'). ` +
        `Pre-installed Python libraries already in ALL containers include: pycryptodome (Crypto), cryptography, z3, sympy, numpy, pillow (PIL), pwntools, pypdf, pyjwt, jwcrypto, pefile, dnfile (plus binwalk, tshark, exiftool, sqlite3, tesseract, rsvg-convert). ` +
        `Use pre-installed tools/stdlib, OR call \`upgrade_sandbox\` to hot-swap into a richer pre-built image while preserving /work: ` +
        `ctf-rev-pwn (Ghidra, gdb/GEF, pwntools, angr, radare2, monodis/.NET, upx, pycdc, pefile/dnfile), ` +
        `ctf-crypto (SageMath, fpylll, z3, gmpy2, sympy, pycryptodome), ` +
        `ctf-web (Playwright/browser_eval, node, jwt_tool, mitmdump).`,
    };
  }

  // Check interactive traps across every unquoted shell statement (heredoc bodies & quoted strings masked)
  const statements = unquoted.split(/&&|\|\||;|\n/);
  for (const rawStmt of statements) {
    const stmt = rawStmt.trim();
    if (!stmt) continue;
    // Only the FIRST pipeline stage receives no piped stdin; later stages (`echo hi | nc ...`) DO receive stdin!
    const firstPipeStage = stmt.split("|")[0]?.trim() ?? stmt;
    const hasStdinRedirect = /<|<<</.test(firstPipeStage);
    const noEnv = firstPipeStage.replace(
      /^(?:(?:[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|"[^"]*"|\S+)|env)\s+)+/,
      "",
    );
    const timeoutPrefixRe =
      /^(?:\/usr\/bin\/)?timeout\s+(?:(?:-[ks]\s+\S+|--[a-z-]+(?:=\S+)?|-[a-zA-Z]+)\s+)*\d+(?:\.\d+)?[smh]?\s+/;
    const hasTimeoutWrapper = timeoutPrefixRe.test(noEnv);
    const core = noEnv.replace(timeoutPrefixRe, "").trim();

    // 4. Bare interactive editors/pagers/monitors (require whitespace or end-of-token so assignments like `top=a[:10]` aren't blocked)
    if (/^(vim|vi|nvim|nano|emacs|less|more|man|top|htop|tmux\s+attach)(?:\s|$)/.test(core)) {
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

    // 6. Bare nc / netcat / telnet / ssh without stdin/pipe/timeout/-z/-w/-q/-N (allow `timeout 5 nc host port` & `ssh host 'cmd'`)
    if (
      /^(nc|netcat|ncat|telnet)\b/.test(core) &&
      !hasStdinRedirect &&
      !hasTimeoutWrapper &&
      !/\s(-z|-w\s*\d|-q\s*\d|-N|--recv-only|--version|-h)\b/.test(core)
    ) {
      return {
        blocked: true,
        category: "cmd_hallucination",
        reason:
          "Blocked interactive network client (nc/telnet) without stdin redirection or timeout inside bash. Use `timeout 5 nc ...`, tty_open, or a pwntools Python script.",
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

  // 8. Gratuitous long blind sleep (>= 20s) in top-level unquoted shell commands
  {
    const segments = unquoted.split(/&&|\|\||;|\n/);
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

  // 9. Unredirected top-level background `&` daemon (holds Docker exec stdout/stderr pipes open until timeout & SIGKILL!)
  {
    const bgSegments = unquoted.split(/&&|\|\||;|\n/);
    for (const seg of bgSegments) {
      const s = seg.trim();
      if (!s || !/(?:^|[^&>])&\s*$/.test(s)) continue;
      // Allow background jobs that redirect stdout/stderr cleanly (or run with `wait` in same command)
      const hasStdoutRedir = /(?:^|\s)(?:1?>|&>)/.test(s);
      const hasStderrRedir = /(?:2>&1|2>|&>)/.test(s);
      const hasWaitLater = /\bwait\b/.test(unquoted);
      if (!hasWaitLater && !(hasStdoutRedir && hasStderrRedir)) {
        return {
          blocked: true,
          category: "cmd_hallucination",
          reason:
            "Blocked unredirected background command ending with '&' — Docker exec stays open until timeout and SIGKILLs the daemon when stdout/stderr FDs remain inherited. " +
            "Redirect stdout, stderr, and stdin cleanly (e.g. `cmd >/tmp/bg.log 2>&1 </dev/null &`).",
        };
      }
    }
  }

  // 10. Block unbounded root/system filesystem scans (e.g. `find /`, `grep -r /usr`, `glob.glob('/usr/**')`)
  //     that burn 30s timeouts hunting remote target packages absent from the isolated solver container.
  {
    const remoteScanReason = options?.hasRemoteTarget
      ? "Blocked unbounded system filesystem scan: this solver container is ISOLATED from the remote target container — target server packages, configs, and source code are NOT on local disk (attachments live strictly in `/work`). Use `which` / `python3 -c 'import pkg; print(pkg.__file__)'` for local solver tools, or probe `$TARGET_URL` empirically via `http_probe`."
      : "Blocked unbounded root/system filesystem scan (would waste timeout traversing OS directories). Scope searches to `/work` or `/tmp`, or pass `-maxdepth 3` on `find`.";

    const GREP_OPTS_WITH_ARG = new Set([
      "-e",
      "--regexp",
      "-f",
      "--file",
      "-m",
      "--max-count",
      "-A",
      "--after-context",
      "-B",
      "--before-context",
      "-C",
      "--context",
      "-g",
      "--glob",
      "--iglob",
      "-t",
      "--type",
      "-T",
      "--type-not",
      "--type-add",
      "--include",
      "--exclude",
      "--exclude-dir",
      "--max-depth",
      "-d",
      "--devices",
      "-D",
      "--directories",
      "--color",
      "--colour",
      "-M",
      "--max-columns",
      "-j",
      "--threads",
    ]);
    const isBareSystemRoot = (tok: string): boolean => /^\/(?:usr|lib|lib64|var)?\/?$/.test(tok);

    const scanStmts = unquoted.split(/&&|\|\||;|\n/);
    for (const rawSeg of scanStmts) {
      const pipeParts = rawSeg.split("|");
      for (let stageIdx = 0; stageIdx < pipeParts.length; stageIdx += 1) {
        const rawStage = pipeParts[stageIdx]!;
        const s = rawStage
          .trim()
          .replace(/^(?:(?:[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|"[^"]*"|\S+)|env)\s+)+/, "")
          .replace(
            /^(?:\/usr\/bin\/)?timeout\s+(?:(?:-[ks](?:\s+\S+|\S+)|--[a-z-]+(?:=\S+)?|-[a-zA-Z]+)\s+)*\d+(?:\.\d+)?[smh]?\s+/,
            "",
          )
          .trim();
        if (!s) continue;
        // (a) `find / ...` without `-maxdepth [1-3]`
        if (/^find\s+(?:-[HLP]\s+)*\/(?:\s|$)/.test(s) && !/-maxdepth\s+[1-3]\b/.test(s)) {
          return { blocked: true, category: "cmd_hallucination", reason: remoteScanReason };
        }
        // (b) `find /usr|/usr/lib|/usr/share|/lib|/lib64|/var|/etc` (bare roots only; allow targeted subdirs like `/etc/nginx`) without `-maxdepth [1-2]`
        if (
          /^find\s+(?:-[HLP]\s+)*\/(?:usr(?:\/(?:lib|share))?|lib|lib64|var|etc)\/?(?:\s|$)/.test(s) &&
          !/-maxdepth\s+[1-2]\b/.test(s)
        ) {
          return { blocked: true, category: "cmd_hallucination", reason: remoteScanReason };
        }
        // (c) Recursive `grep -r/-R` or `rg` targeting bare `/`, `/usr`, `/lib`, `/lib64`, `/var` as a PATH positional
        //     (never blocks piped stdin filters like `strings /work/bin | rg /lib` or pattern positionals like `rg / /work`)
        const toks = s.split(/\s+/).filter(Boolean);
        const cmdHead = toks[0] ?? "";
        const isRg = cmdHead === "rg";
        const isGrep = cmdHead === "grep" || cmdHead === "egrep" || cmdHead === "fgrep";
        if (isRg || isGrep) {
          let hasRecursive = isRg;
          let hasExplicitPatternFlag = false;
          const positionals: string[] = [];
          let afterDoubleDash = false;
          for (let ti = 1; ti < toks.length; ti += 1) {
            const tk = toks[ti]!;
            if (/^(?:\d*>>?|\d*<&|\d*>&|<)/.test(tk)) {
              // Skip redirection token (and target if separate)
              if (/^(?:\d*>>?|<)$/.test(tk)) ti += 1;
              continue;
            }
            if (!afterDoubleDash && tk === "--") {
              afterDoubleDash = true;
              continue;
            }
            if (!afterDoubleDash && tk.startsWith("-") && tk !== "-") {
              if (isGrep && /^-[a-zA-Z]*[rR]/.test(tk)) hasRecursive = true;
              if (tk === "-r" || tk === "-R" || tk === "--recursive" || tk === "--dereference-recursive") {
                hasRecursive = true;
              }
              if (
                tk === "-e" ||
                tk === "-f" ||
                tk.startsWith("-e") ||
                tk.startsWith("-f") ||
                tk === "--regexp" ||
                tk.startsWith("--regexp=") ||
                tk === "--file" ||
                tk.startsWith("--file=")
              ) {
                hasExplicitPatternFlag = true;
              }
              if (GREP_OPTS_WITH_ARG.has(tk)) {
                ti += 1;
              }
              continue;
            }
            positionals.push(tk);
          }
          if (hasRecursive) {
            const pathPositionals = hasExplicitPatternFlag
              ? positionals
              : stageIdx > 0 && positionals.length <= 1
                ? []
                : positionals.slice(1);
            if (pathPositionals.some(isBareSystemRoot)) {
              return { blocked: true, category: "cmd_hallucination", reason: remoteScanReason };
            }
          }
        }
      }
    }

    // (d) Python recursive root/system walks (`glob.glob('/usr/**')`, `os.walk('/')`, `Path('/').rglob(...)`),
    //     gated on actually invoking Python/Sage and skipped whenever the command transmits a remote payload.
    const invokesPythonLike = /\b(?:python3?|sage)\b/.test(unquoted);
    const looksLikeRemoteTransport =
      /\b(?:https?:\/\/|TARGET_URL|TARGET_HOST|requests\.|urllib|http\.client|httpx|aiohttp|socket\.create_connection|socket\.socket|curl\b|wget\b|nc\b|ncat\b|socat\b)|remote\s*\(/i.test(
        trimmed,
      );
    if (
      invokesPythonLike &&
      !looksLikeRemoteTransport &&
      /(?:glob\.i?glob\s*\(\s*['"]\/(?:(?:usr|lib|lib64|var|etc)\/)?\*\*|os\.walk\s*\(\s*['"]\/(?:usr|lib|lib64|var|etc)?\/?['"]|Path\s*\(\s*['"]\/(?:usr|lib|lib64|var|etc)?\/?['"]\s*\)\.rglob\s*\()/.test(
        trimmed,
      )
    ) {
      return { blocked: true, category: "cmd_hallucination", reason: remoteScanReason };
    }
  }

  return { blocked: false };
}

/**
 * Normalizes a tool invocation by replacing numbers and hex literals
 * so semantic retries of the same failing command pattern are detected, while keeping
 * distinct inline scripts, heredocs, distinct HTTP/CLI payloads, and non-bash target arguments distinguishable.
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
    // For curl/wget, preserve URL path AND structural payload tokens (only normalizing numbers/hex)
    // so SQLi/SSTI/header probes on the same endpoint stay distinct while `/item/1 -d 'id=1'` vs `/item/99 -d 'id=99'` coalesce!
    if (/\b(?:curl|wget)\b/.test(cmd)) {
      const normHttp = cmd
        .replace(/0x[0-9a-fA-F]+/g, "<HEX>")
        .replace(/\b\d+\b/g, "<NUM>")
        .replace(/\s+/g, " ")
        .trim();
      if (normHttp.length <= 140) {
        return `bash:${normHttp}`;
      }
      const hash = createHash("sha1").update(normHttp).digest("hex").slice(0, 10);
      return `bash:${normHttp.slice(0, 120)}#${hash}`;
    }
    // Preserve non-numeric quoted CLI tokens (while normalizing numbers/hex) so probing `./chall 'foo'` vs `./chall 'bar'` doesn't false-loop
    const normalized = cmd
      .replace(/0x[0-9a-fA-F]+/g, "<HEX>")
      .replace(/\b\d+\b/g, "<NUM>")
      .replace(/\s+/g, " ")
      .trim();
    if (normalized.length <= 140) {
      return `bash:${normalized}`;
    }
    const hash = createHash("sha1").update(normalized).digest("hex").slice(0, 10);
    return `bash:${normalized.slice(0, 120)}#${hash}`;
  }
  if (toolName === "read") {
    return `read:${String(input.path ?? "")}:${String(input.offset ?? 0)}`;
  }
  if (toolName === "edit") {
    const editsArr = Array.isArray(input.edits)
      ? (input.edits as Array<{ oldText?: unknown; newText?: unknown }>)
      : undefined;
    const sigPayload =
      editsArr && editsArr.length > 0
        ? editsArr.map((e) => `${String(e?.oldText ?? "")}=>${String(e?.newText ?? "")}`).join("\n---\n")
        : String(input.oldText ?? "");
    const oldHash = createHash("sha1").update(sigPayload).digest("hex").slice(0, 8);
    return `edit:${String(input.path ?? "")}#${oldHash}`;
  }
  if (toolName === "read_trace") {
    return `read_trace:${String(input.traceId ?? "")}:${String(input.offset ?? 0)}`;
  }
  if (toolName === "search_cve") {
    return `search_cve:${String(input.product ?? "")}:${String(input.version ?? "")}:${String(input.query ?? "").slice(0, 40)}`;
  }
  if (toolName === "tty_send") {
    return `tty_send:${String(input.name ?? "")}:${String(input.specialKey ?? input.input ?? "").slice(0, 60)}`;
  }
  if (toolName === "ghidra_decompile") {
    const batchTargets = Array.isArray(input.targets) ? input.targets.join(",") : "";
    const targetStr = [String(input.target ?? ""), batchTargets, String(input.filter ?? ""), String(input.offset ?? "")].filter(Boolean).join(",");
    return `ghidra_decompile:${String(input.binary_path ?? "")}:${String(input.action ?? "")}:${targetStr}`;
  }
  if (toolName === "gdb_probe") {
    const hash = createHash("sha1")
      .update(
        JSON.stringify({
          action: input.action ?? "crash_triage",
          cyclic_len: input.cyclic_len ?? null,
          stdin_text: input.stdin_text ?? null,
          stdin_b64: input.stdin_b64 ?? null,
          stdin_file: input.stdin_file ?? null,
          breakpoints: input.breakpoints ?? null,
          inspect_cmds: input.inspect_cmds ?? null,
          args: input.args ?? null,
        }),
      )
      .digest("hex")
      .slice(0, 10);
    return `gdb_probe:${String(input.binary_path ?? "")}#${hash}`;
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
  if (toolName === "http_probe") {
    const hash = createHash("sha1")
      .update(
        JSON.stringify({
          base_url: input.base_url ?? null,
          session_name: input.session_name ?? null,
          requests: input.requests ?? null,
        }),
      )
      .digest("hex")
      .slice(0, 10);
    return `http_probe:${String(input.base_url ?? "").slice(0, 60)}#${hash}`;
  }
  const keys = Object.keys(input).sort().join(",");
  return `${toolName}(${keys})`;
}

const CONTENT_READ_TOOLS = new Set(["read", "tty_read", "tty_open", "tty_send", "ghidra_decompile", "gdb_probe", "browser_eval", "http_probe"]);

const RUNTIME_ERROR_ZERO_EXIT_RE =
  /(?:Traceback \(most recent call last\):|\b(?:SyntaxError|NameError|ModuleNotFoundError|ImportError|TypeError|ValueError|AttributeError|ZeroDivisionError|FileNotFoundError|ConnectionRefusedError|ConnectionResetError|BrokenPipeError|EOFError|TimeoutError|PwnlibException|struct\.error|ArithmeticError|RuntimeError|OverflowError|MemoryError|RecursionError|NotImplementedError|PariError):|Error in lines \d+|command not found\b|No such file or directory\b|Permission denied\b|Segmentation fault\b|\[TIMEOUT after \d+s)/i;

const SPECIFIC_ERROR_LINE_RE =
  /(?:\b(?:SyntaxError|IndentationError|TabError|NameError|ModuleNotFoundError|ImportError|TypeError|ValueError|AttributeError|ZeroDivisionError|FileNotFoundError|ConnectionRefusedError|ConnectionResetError|BrokenPipeError|EOFError|TimeoutError|PwnlibException|struct\.error|ArithmeticError|RuntimeError|OverflowError|MemoryError|RecursionError|NotImplementedError|PariError|AssertionError|KeyError|IndexError|OSError|UnicodeDecodeError|UnicodeEncodeError|JSONDecodeError|PermissionError)(?::|\s*$)|Error in lines \d+|command not found\b|No such file or directory\b|Permission denied\b|Segmentation fault\b|\[TIMEOUT after \d+s|\bKilled\b)/i;

const REMOTE_NET_PROBE_RE = /^\s*(?:timeout\s+\S+\s+)?(?:curl|wget)\b|\|\s*(?:nc|ncat|netcat|socat)\b/;

const PYTHON_STAGE_WRAPPER_RE =
  /^(?:(?:[({!]+|\b(?:then|do|else|elif|time|nice(?:\s+-n\s*\S+)?|unbuffer|nohup|setsid|sudo(?:\s+-[a-zA-Z]+)*))\s+)+/;
const ENV_ASSIGN_OR_CMD_RE =
  /^(?:(?:[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|"[^"]*"|\S+)|env(?:\s+(?:-[iu]\s*\S*|-[a-zA-Z]+))*)\s+)+/;
const TIMEOUT_WRAPPER_RE =
  /^(?:\S*\/)?timeout\s+(?:(?:-[ks]\s+\S+|--[a-z-]+(?:=\S+)?|-[a-zA-Z]+)\s+)*\d+(?:\.\d+)?[smh]?\s+/;
const STDBUF_WRAPPER_RE = /^(?:\S*\/)?stdbuf\s+(?:(?:-[ioe]\s+\S+|-[ioe]\S+|--[a-z-]+(?:=\S+)?)\s+)+/;
const PYTHON_BIN_RE = /^(?:\S*\/)?(?:python3?(?:\.\d+)?|sage)(?=\s|$)/;
const MASKING_OR_FALLBACK_RE = /^(?:true|:|exit\s+0|echo)(?=\s|$|[;&|)])/;
const EARLY_CLOSE_PIPE_CONSUMER_RE = /^(?:\S*\/)?(?:head|grep\s+[^|]*-[a-zA-Z]*[qm]|sed\b[^|]*q)(?=\s|$)/;

const PYTHON_TRACEBACK_HEADER_RE = /^Traceback \(most recent call last\):\s*$/m;
const PYTHON_FILE_FRAME_RE = /^\s*File "[^"]+", line \d+(?:, in .+)?$/m;
const PYTHON_EXCEPTION_NAMES =
  "SyntaxError|IndentationError|TabError|NameError|ModuleNotFoundError|ImportError|TypeError|ValueError|AttributeError|ZeroDivisionError|FileNotFoundError|ConnectionRefusedError|ConnectionResetError|BrokenPipeError|EOFError|TimeoutError|PwnlibException|AssertionError|KeyError|IndexError|OSError|RuntimeError|OverflowError|MemoryError|RecursionError|NotImplementedError|UnicodeDecodeError|UnicodeEncodeError|JSONDecodeError|ArithmeticError|PermissionError|struct\\.error|PariError";
const PYTHON_EXCEPTION_LINE_RE = new RegExp(`^(?:[A-Za-z_][\\w.]*\\.)?(?:${PYTHON_EXCEPTION_NAMES})(?::|\\s*$)`, "m");
const PYTHON_NON_BROKEN_PIPE_EXC_RE = new RegExp(
  `^(?:[A-Za-z_][\\w.]*\\.)?(?:${PYTHON_EXCEPTION_NAMES.replace("BrokenPipeError|", "")})(?::|\\s*$)`,
  "m",
);
const PYTHON_BROKEN_PIPE_LINE_RE = /^BrokenPipeError:\s*\[Errno 32\]\s*Broken pipe\s*$/m;
const PYTHON_STANDALONE_FATAL_RE = /^(?:pwnlib\.exception\.)?PwnlibException:/m;

function stripStageWrappers(stage: string): string {
  let cur = stage.trim().replace(/^[({!]+/, "").trim();
  for (let pass = 0; pass < 4; pass++) {
    const prev = cur;
    cur = cur
      .replace(PYTHON_STAGE_WRAPPER_RE, "")
      .replace(ENV_ASSIGN_OR_CMD_RE, "")
      .replace(TIMEOUT_WRAPPER_RE, "")
      .replace(STDBUF_WRAPPER_RE, "")
      .trim();
    if (cur === prev) break;
  }
  return cur;
}

/**
 * Detects Python/Sage runtime tracebacks whose non-zero exit code was masked to `0` by a shell pipe
 * (e.g. `python3 solve.py 2>&1 | head/tail/tee` without `pipefail`), `|| true` / `|| :`, or a trailing
 * chained `; cmd` / newline command (without `set -e`).
 * Strips heredocs, quoted strings, and `#` comments first; requires the masking operator to FOLLOW
 * the Python/Sage invocation; ignores `gdb`/`strace`/`ltrace`, remote `curl`/`wget`/`nc` probes,
 * benign JSON outputs, and healthy stdout `BrokenPipeError` into `| head` / `grep -m`.
 */
export function isMaskedBashRuntimeError(rawText: string, command?: string): boolean {
  if (!command || !rawText) return false;
  const unquoted = stripQuotedAndHeredocs(command)
    .split("\n")
    .map((line) => line.replace(/(^|\s)#.*$/, "$1").trim())
    .filter(Boolean)
    .join("\n");
  if (!unquoted) return false;
  if (/\b(?:gdb|strace|ltrace)\b/.test(unquoted)) {
    return false;
  }

  const hasSetE = /\bset\s+(?:-[a-zA-Z]*e[a-zA-Z]*|-o\s+errexit)\b/.test(unquoted);
  const hasPipefail = /\bset\s+(?:-[a-zA-Z]*o\s+pipefail|-o\s+pipefail)\b/.test(unquoted);

  const parts = unquoted.split(/(&&|\|\||;|\n)/);
  const stmts: Array<{ text: string; nextOp: string }> = [];
  for (let i = 0; i < parts.length; i += 2) {
    const text = (parts[i] ?? "").trim();
    const nextOp = (parts[i + 1] ?? "").trim() || (parts[i + 1] === "\n" ? "\n" : "");
    if (!text) continue;
    stmts.push({ text, nextOp });
  }

  let foundMaskedPython = false;
  let pipedToEarlyCloser = false;
  for (let i = 0; i < stmts.length; i++) {
    const { text, nextOp } = stmts[i]!;
    const stages = text
      .split(/(?<!>)\|(?!\|)&?/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (stages.length === 0) continue;

    // Ignore pipelines whose first stage is curl/wget (remote server traceback) or piping into nc/socat
    const firstCore = stripStageWrappers(stages[0]!);
    if (/^(?:\S*\/)?(?:curl|wget)\b/.test(firstCore)) continue;
    if (stages.slice(1).some((s) => /^(?:\S*\/)?(?:nc|ncat|netcat|socat)\b/.test(stripStageWrappers(s)))) {
      continue;
    }

    for (let sIdx = 0; sIdx < stages.length; sIdx++) {
      const core = stripStageWrappers(stages[sIdx]!);
      if (!PYTHON_BIN_RE.test(core)) continue;
      const hasDownstreamPipe = sIdx < stages.length - 1;
      const nextStmtText = stmts[i + 1]?.text ?? "";
      const nextStmtCore = nextStmtText ? stripStageWrappers(nextStmtText) : "";
      const maskedByPipe = hasDownstreamPipe && !hasPipefail;
      const maskedByOrFallback = nextOp === "||" && MASKING_OR_FALLBACK_RE.test(nextStmtCore);
      const maskedByTrailingSeq =
        !hasSetE && (nextOp === ";" || nextOp === "\n") && nextStmtText.length > 0;
      if (maskedByPipe || maskedByOrFallback || maskedByTrailingSeq) {
        foundMaskedPython = true;
        if (hasDownstreamPipe) {
          const downstream = stages.slice(sIdx + 1).map(stripStageWrappers);
          if (downstream.some((d) => EARLY_CLOSE_PIPE_CONSUMER_RE.test(d))) {
            pipedToEarlyCloser = true;
          }
        }
      }
    }
  }

  if (!foundMaskedPython) return false;

  // Ignore healthy stdout BrokenPipeError emitted when a verbose script is piped to `head` / `grep -q/-m` / `sed q`
  if (
    pipedToEarlyCloser &&
    PYTHON_BROKEN_PIPE_LINE_RE.test(rawText) &&
    !PYTHON_NON_BROKEN_PIPE_EXC_RE.test(rawText) &&
    !PYTHON_STANDALONE_FATAL_RE.test(rawText)
  ) {
    return false;
  }

  if (PYTHON_TRACEBACK_HEADER_RE.test(rawText)) {
    return true;
  }
  if (PYTHON_STANDALONE_FATAL_RE.test(rawText)) {
    return true;
  }
  return PYTHON_FILE_FRAME_RE.test(rawText) && PYTHON_EXCEPTION_LINE_RE.test(rawText);
}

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
  // On exit code 0: ignore remote server tracebacks from curl/wget/nc probes, expected SIGSEGV inside gdb/strace,
  // and harmless Permission denied / No such file chatter from recursive find/grep/rg scans!
  if (!isError) {
    if (command && REMOTE_NET_PROBE_RE.test(command)) {
      return null;
    }
    if (command && /^\s*(?:find|grep|rg|ls|du)\b/.test(command)) {
      const cmdUnquoted = stripQuotedAndHeredocs(command);
      const hasExecFlag = /\s-exec(?:dir)?\b/.test(cmdUnquoted);
      const hasChainedNonScan = /(?:&&|\|\||;|\n)\s*(?!true\b|:\s*$|\s*$)(?:find|grep|rg|ls|du|head|tail|wc|sort|cut|awk\b)?/.test(cmdUnquoted) &&
        cmdUnquoted
          .split(/(?:&&|\|\||;|\n)/)
          .slice(1)
          .some((seg) => {
            const s = seg.trim();
            return s.length > 0 && !/^(?:true|:|find|grep|rg|ls|du|head|tail|wc|sort|cut|awk)\b/.test(s);
          });
      if (!hasExecFlag && !hasChainedNonScan) {
        return null;
      }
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

function extractCommandFamily(signature: string): string {
  if (!signature.startsWith("bash:")) return signature.split(":", 1)[0] ?? signature;
  let rest = signature.slice(5).trim();
  // Strip signature namespace prefixes (`probe:`, `script:`) and trailing `#<hash>`
  rest = rest.replace(/^(?:probe|script):/, "").replace(/#[0-9a-f]{6,}$/i, "").trim();
  // Walk past leading `cd <dir> &&` / `cd <dir>;` segments so wrapped commands resolve to the real command
  while (/^cd\s+[^;&|\n]+(?:&&|;)\s*/.test(rest)) {
    rest = rest.replace(/^cd\s+[^;&|\n]+(?:&&|;)\s*/, "").trim();
  }
  // Strip env assignments, `env`, `sudo`, and `timeout <N>` wrappers
  rest = rest
    .replace(/^(?:(?:sudo|env)\s+|(?:[A-Za-z_][A-Za-z0-9_]*=\S+\s+)|(?:timeout\s+(?:-[a-zA-Z]+\s+\S+\s+)*\S+\s+))+/g, "")
    .trim();
  const primaryStage = (rest.split(/[|;&\n]/, 1)[0] ?? rest).trim();
  const tokens = primaryStage.split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return "bash";
  const bin = tokens[0]!;
  // For interpreters (`python3 -u solve.py`, `sage exp.sage`), skip flag tokens to find the positional script target
  if (/^(?:python3?|sage|node|bash|sh|ruby|perl|php|go|gcc|g\+\+)$/.test(bin)) {
    for (let i = 1; i < tokens.length; i++) {
      const tok = tokens[i]!;
      if (tok === "-c" || tok === "-e" || tok === "-m") {
        return `bash:${bin} ${tok}`;
      }
      if (tok.startsWith("-")) {
        if (/^-[WXOo]$/.test(tok) && i + 1 < tokens.length) i += 1;
        continue;
      }
      return `bash:${bin} ${tok}`;
    }
  }
  return `bash:${bin}`;
}

export class SemanticLoopTracker {
  private readonly history: LoopEntry[] = [];
  private readonly windowSize: number;
  private readonly repeatThreshold: number;
  private readonly persistentThreshold: number;
  private lastPersistentError: string | null = null;
  private lastPersistentFamily: string | null = null;
  private persistentErrorCount = 0;

  constructor(windowSize = 6, repeatThreshold = 4, persistentThreshold = 5) {
    this.windowSize = windowSize;
    this.repeatThreshold = repeatThreshold;
    this.persistentThreshold = persistentThreshold;
  }

  /** Clears per-signature history after a file mutation (write/edit) so re-running the modified script is not falsely blocked,
   *  while preserving cross-mutation identical-error streak tracking to catch endless edit->same-error spin loops. */
  resetOnMutation(): void {
    this.history.length = 0;
  }

  /**
   * Returns a warning/block reason if calling `signature` again would exceed repeatThreshold
   * recent failures with the SAME error fingerprint (or if the exact same normalized error
   * has persisted >= persistentThreshold consecutive runs of the same command family across script edits).
   */
  wouldLoop(signature: string): { isLoop: boolean; count: number; lastError?: string } {
    const recent = this.history.slice(-this.windowSize);
    const failingMatches = recent.filter((e) => e.signature === signature && e.errorFingerprint !== null);
    if (failingMatches.length >= this.repeatThreshold) {
      const lastErr = failingMatches[failingMatches.length - 1]!.errorFingerprint!;
      const sameErrCount = failingMatches.filter((e) => e.errorFingerprint === lastErr).length;
      if (sameErrCount >= this.repeatThreshold) {
        return {
          isLoop: true,
          count: sameErrCount,
          lastError: lastErr,
        };
      }
    }
    const family = extractCommandFamily(signature);
    if (
      signature.startsWith("bash:") &&
      this.lastPersistentError !== null &&
      this.lastPersistentFamily === family &&
      this.persistentErrorCount >= this.persistentThreshold
    ) {
      const count = this.persistentErrorCount;
      const err = `${this.lastPersistentError} (persisted across edits)`;
      // Reset streak after firing once so the worker can execute its pivoted command after adjusting approach
      this.persistentErrorCount = 0;
      this.lastPersistentFamily = null;
      return {
        isLoop: true,
        count,
        lastError: err,
      };
    }
    return { isLoop: false, count: failingMatches.length };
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
    if (toolName !== "write" && toolName !== "edit") {
      const family = extractCommandFamily(signature);
      if (errorFingerprint === null) {
        this.lastPersistentError = null;
        this.lastPersistentFamily = null;
        this.persistentErrorCount = 0;
      } else if (errorFingerprint === this.lastPersistentError && family === this.lastPersistentFamily) {
        this.persistentErrorCount += 1;
      } else {
        this.lastPersistentError = errorFingerprint;
        this.lastPersistentFamily = family;
        this.persistentErrorCount = 1;
      }
    }
  }
}
