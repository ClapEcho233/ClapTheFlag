import { posix } from "node:path";
import {
  createEditToolDefinition,
  createReadToolDefinition,
  createWriteToolDefinition,
  defineTool,
  type BashOperations,
  type EditOperations,
  type ReadOperations,
  type ToolDefinition,
  type WriteOperations,
} from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import type { SandboxHandle } from "@claptheflag/sandbox";

export interface SandboxBridgeOptions {
  maxTimeoutSec?: number;
  defaultTimeoutSec?: number;
  maxOutputBytes?: number;
  /** Optional callback returning remaining job wall-clock budget in seconds to prevent single-command hangs from starving the job */
  getRemainingBudgetSec?: () => number;
  /** Optional dynamic upper bound (in seconds) for single bash commands (e.g. 25s on warm Racer #1 while async Oracle #1 streams). */
  getDynamicMaxTimeoutSec?: () => number | undefined;
}

const IMAGE_EXT_RE = /\.(png|jpe?g|gif|webp|bmp)$/i;
const MAX_TEXT_READ_BYTES = 4 * 1024 * 1024;

export function sniffImageMimeFromMagic(buf: Buffer): string | null {
  if (buf.length < 12) return null;
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return "image/png";
  }
  // JPEG: FF D8 FF (excluding JPEG-LS 0xF7)
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff && buf[3] !== 0xf7) {
    return "image/jpeg";
  }
  // GIF: GIF87a / GIF89a
  if (
    buf[0] === 0x47 &&
    buf[1] === 0x49 &&
    buf[2] === 0x46 &&
    buf[3] === 0x38 &&
    (buf[4] === 0x37 || buf[4] === 0x39) &&
    buf[5] === 0x61
  ) {
    return "image/gif";
  }
  // WebP: RIFF....WEBP
  if (
    buf[0] === 0x52 &&
    buf[1] === 0x49 &&
    buf[2] === 0x46 &&
    buf[3] === 0x46 &&
    buf[8] === 0x57 &&
    buf[9] === 0x45 &&
    buf[10] === 0x42 &&
    buf[11] === 0x50
  ) {
    return "image/webp";
  }
  // BMP: BM + plausible DIB header size
  if (buf[0] === 0x42 && buf[1] === 0x4d && buf.length >= 18) {
    const dibSize = buf.readUInt32LE(14);
    if (dibSize === 12 || dibSize === 40 || dibSize === 52 || dibSize === 56 || dibSize === 108 || dibSize === 124) {
      return "image/bmp";
    }
  }
  return null;
}

function shellQuote(val: string): string {
  return `'${val.replace(/'/g, `'\\''`)}'`;
}

function assertNotOrigBackup(containerPath: string): void {
  const norm = containerPath.startsWith("/")
    ? posix.normalize(containerPath)
    : posix.normalize(posix.join("/work", containerPath));
  if (norm === "/work/.orig" || norm.startsWith("/work/.orig/")) {
    throw new Error("Blocked: /work/.orig is an immutable read-only backup of original challenge files.");
  }
}

export function extractInlineCommandTimeoutSec(command: string): number | undefined {
  let maxSec = 0;
  // Strip heredoc bodies, quotes, and comments so embedded Python/prose mentioning `timeout 90` never false-matches.
  const cleaned = stripShellHeredocsQuotesAndComments(command);
  // Match Unix `timeout [flags] <duration>[s|m]` (supporting attached short-flag args like `-s9` / `-k5s`).
  const re =
    /(?:^|[;&|\n]\s*|\s)(?:\/usr\/bin\/)?timeout\s+(?:(?:-[ks](?:\s+\S+|\S+)|--(?:kill-after|signal)(?:=\S+|\s+\S+)|--[a-z-]+|-[a-zA-Z]+)\s+)*(\d+(?:\.\d+)?)(s|m)?\b/g;
  for (const m of cleaned.matchAll(re)) {
    const num = Number(m[1]);
    if (!Number.isFinite(num) || num <= 0) continue;
    const sec = m[2] === "m" ? num * 60 : num;
    if (sec > maxSec) maxSec = sec;
  }
  return maxSec > 0 ? Math.ceil(maxSec) : undefined;
}

export function createSandboxOperations(
  sandbox: SandboxHandle,
  options: SandboxBridgeOptions = {},
): {
  bash: BashOperations;
  read: ReadOperations;
  write: WriteOperations;
  edit: EditOperations;
  trackMutation: <T>(p: Promise<T>) => Promise<T>;
  lastEditFileBuf: Map<string, string>;
} {
  const defaultTimeoutSec = options.defaultTimeoutSec ?? 30;
  const baseMaxTimeoutSec = Math.max(options.maxTimeoutSec ?? 90, defaultTimeoutSec);
  // Capture up to 128KB into immutable `tool_traces` (for read_trace/FTS5/flag-sniffing)
  // while `guardrails-verify` compacts the LLM-facing view to ~14KB head+tail.
  const maxOutputBytes = Math.min(256 * 1024, Math.max(options.maxOutputBytes ?? 131_072, 131_072));

  // Barrier tracking in-flight `write`/`edit` mutations so a parallel `[write/edit, bash]`
  // emitted in the same assistant turn NEVER races ahead of the file mutation completing.
  const pendingMutations = new Set<Promise<unknown>>();
  const trackMutation = <T>(p: Promise<T>): Promise<T> => {
    pendingMutations.add(p);
    p.finally(() => {
      pendingMutations.delete(p);
    }).catch(() => {});
    return p;
  };

  const bash: BashOperations = {
    async exec(command, cwd, execOpts) {
      if (pendingMutations.size > 0) {
        await Promise.allSettled([...pendingMutations]);
      }
      const inlineTimeoutSec =
        execOpts.timeout === undefined ? extractInlineCommandTimeoutSec(command) : undefined;
      const isSageCmd = /\bsage\b/.test(command);
      const effectiveDefaultSec = isSageCmd ? Math.min(baseMaxTimeoutSec, Math.max(defaultTimeoutSec, 45)) : defaultTimeoutSec;
      const inferredExplicitSec =
        inlineTimeoutSec !== undefined && inlineTimeoutSec > effectiveDefaultSec
          ? Math.min(inlineTimeoutSec + 5, baseMaxTimeoutSec + 5)
          : undefined;
      const hasExplicitTimeout = execOpts.timeout !== undefined || inferredExplicitSec !== undefined;
      const capUpper = hasExplicitTimeout
        ? inferredExplicitSec !== undefined
          ? Math.max(baseMaxTimeoutSec, inferredExplicitSec)
          : baseMaxTimeoutSec
        : Math.min(baseMaxTimeoutSec, effectiveDefaultSec);
      let dynamicCapSec = capUpper;
      let budgetCapSec = capUpper;
      let remAtStartSec: number | undefined;
      if (options.getRemainingBudgetSec) {
        const rem = options.getRemainingBudgetSec();
        if (Number.isFinite(rem)) {
          remAtStartSec = rem;
          if (rem <= 0) {
            budgetCapSec = 1;
            dynamicCapSec = 1;
          } else if (rem <= 5) {
            budgetCapSec = Math.max(1, Math.floor(rem));
            dynamicCapSec = budgetCapSec;
          } else {
            const rawBudgetCap = hasExplicitTimeout ? Math.floor(rem - 15) : Math.floor(rem * 0.4);
            const floorSec = hasExplicitTimeout ? 25 : 20;
            const safeFloor = Math.min(floorSec, Math.max(2, Math.floor(rem - 3)));
            budgetCapSec = Math.min(capUpper, Math.max(safeFloor, rawBudgetCap));
            dynamicCapSec = budgetCapSec;
          }
        }
      }
      const preDynCapSec = dynamicCapSec;
      let clampedByDynMax = false;
      if (options.getDynamicMaxTimeoutSec) {
        const dynMax = options.getDynamicMaxTimeoutSec();
        if (typeof dynMax === "number" && Number.isFinite(dynMax) && dynMax > 0) {
          dynamicCapSec = Math.min(dynamicCapSec, Math.max(5, Math.floor(dynMax)));
        }
      }
      const requested = execOpts.timeout ?? inferredExplicitSec ?? effectiveDefaultSec;
      const clampedSec = Math.min(Math.max(requested, 1), dynamicCapSec);
      clampedByDynMax = dynamicCapSec < preDynCapSec && clampedSec < requested;
      const clampedByBudget =
        !clampedByDynMax && remAtStartSec !== undefined && budgetCapSec < capUpper && clampedSec < requested;
      const res = await sandbox.exec(command, {
        cwd: cwd || "/work",
        timeoutMs: clampedSec * 1000,
        maxOutputBytes,
        signal: execOpts.signal,
        onData: execOpts.onData,
        // Intentionally ignore execOpts.env so host API keys / secrets NEVER cross into container
      });
      if (res.timedOut) {
        const capHint = clampedByDynMax
          ? ` (temporarily capped at ${clampedSec}s for fast initial/oracle-streaming probe; full ${baseMaxTimeoutSec}s timeout unlocks automatically afterward)`
          : clampedByBudget
            ? ` (clamped from ${requested}s because ~${Math.ceil(remAtStartSec!)}s of job budget remained)`
            : !hasExplicitTimeout
              ? ` (hit ${clampedSec}s default; pass explicit bash timeout up to ${baseMaxTimeoutSec}s if legitimately compute-heavy)`
              : "";
        const pipeHint = /(?<!\|)\|(?!\|)\s*(?:tail|head|grep|awk|sort|uniq)\b/.test(command)
          ? " Avoid piping live/exploit scripts into `| tail`/`| head` under `timeout` (pipe buffering hides all output if killed before EOF); print directly with short per-recv timeouts and close cleanly."
          : "";
        execOpts.onData(
          Buffer.from(
            `\n[TIMEOUT after ${clampedSec}s${capHint}. Check for blocking recv()/wait()/stdin loops (set explicit socket timeouts like timeout=5), or if CPU-bound, test on small bounds first and switch hot Python loops to gmpy2/fpylll/FLINT/g++ -O3.${pipeHint}]\n`,
            "utf8",
          ),
        );
        return { exitCode: 124 };
      }
      // Deterministic SIGSEGV non-empty artifact check: dumpers like `monodis`/`objdump`/`tshark` sometimes
      // crash on teardown (rc=139) AFTER writing valid output, causing `&&` chains to short-circuit silently!
      if (res.exitCode === 139) {
        const outMatches = [
          ...command.matchAll(/(?:--output(?:=|\s+)|(?:^|\s)-o\s*|(?:^|\s|\d)>{1,2}\s*)['"]?((?:\/work|\/tmp|\.?\/)[^\s'";|&><]+|[^\s'";|&><]+\.[a-z0-9]{1,6})['"]?/gi),
        ]
          .map((m) => m[1]!)
          .filter((p) => p !== "/dev/null" && !p.startsWith("/dev/") && !/^&\d+$/.test(p));
        const uniquePaths = [...new Set(outMatches)].slice(0, 2);
        if (uniquePaths.length > 0) {
          try {
            const checkCmd = uniquePaths
              .map(
                (p) =>
                  `if [ -f ${shellQuote(p)} ] && [ -s ${shellQuote(p)} ]; then printf '%s:%s\\n' ${shellQuote(p)} "$(stat -Lc '%s' -- ${shellQuote(p)} 2>/dev/null || wc -c < ${shellQuote(p)})"; fi`,
              )
              .join("; ");
            const st = await sandbox.exec(checkCmd, { cwd: cwd || "/work", timeoutMs: 2_500, maxOutputBytes: 512 });
            const lines = st.stdout
              .trim()
              .split("\n")
              .map((l) => l.trim())
              .filter(Boolean);
            if (lines.length > 0) {
              execOpts.onData(
                Buffer.from(
                  `\n[NOTE] Command exited 139 (SIGSEGV), but output file(s) already exist and are non-empty (${lines.join(", ")} bytes) — inspect them before discarding!\n`,
                  "utf8",
                ),
              );
            }
          } catch {
            // Non-fatal
          }
        }
      }
      return { exitCode: res.exitCode };
    },
  };

  const read: ReadOperations = {
    async readFile(absPath) {
      if (pendingMutations.size > 0) {
        await Promise.allSettled([...pendingMutations]);
      }
      // Fast size pre-check inside real containers before streaming multi-hundred-MB files over SSH getArchive
      if (!IMAGE_EXT_RE.test(absPath)) {
        try {
          const st = await sandbox.exec(
            `stat -Lc '%s' -- ${shellQuote(absPath)} 2>/dev/null || true`,
            { timeoutMs: 4_000, maxOutputBytes: 256 },
          );
          const szStr = st.stdout.trim().split(/\s+/)[0] ?? "";
          if (/^\d+$/.test(szStr)) {
            const sz = Number(szStr);
            if (Number.isFinite(sz) && sz > MAX_TEXT_READ_BYTES) {
              throw new Error(
                `File '${absPath}' is ${(sz / (1024 * 1024)).toFixed(1)}MB (>4MB limit for read). Inspect it selectively with bash (head/tail/strings/tshark/python3).`,
              );
            }
          }
        } catch (err) {
          if (err instanceof Error && err.message.includes(">4MB limit for read")) {
            throw err;
          }
          // Non-fatal fallback for mock sandboxes
        }
      }
      const buf = await sandbox.readFile(absPath);
      const imgMime = sniffImageMimeFromMagic(buf);
      if (buf.length > MAX_TEXT_READ_BYTES && !imgMime) {
        throw new Error(
          `File '${absPath}' is ${(buf.length / (1024 * 1024)).toFixed(1)}MB (>4MB limit for read). Inspect it selectively with bash (head/tail/strings/tshark/python3).`,
        );
      }
      // Binary NUL-byte guard: prevent dumping up to 18KB of UTF-8 \uFFFD mojibake from ELF/zip/pcap/pdf/pyc files into LLM context
      if (!imgMime && buf.subarray(0, Math.min(buf.length, 8192)).includes(0)) {
        throw new Error(
          `File '${absPath}' is binary (${buf.length} bytes, contains NUL bytes) and cannot be read as UTF-8 text. ` +
            `Inspect it via bash (file, strings, xxd, readelf, objdump, tshark, unzip -l, python3) or ghidra_decompile.`,
        );
      }
      return buf;
    },
    async access(absPath) {
      if (pendingMutations.size > 0) {
        await Promise.allSettled([...pendingMutations]);
      }
      return sandbox.access(absPath);
    },
    async detectImageMimeType(absPath) {
      if (pendingMutations.size > 0) {
        await Promise.allSettled([...pendingMutations]);
      }
      // Fast path: only probe files with image extensions or sniff first 32 bytes via base64 head
      // (avoids transferring multi-MB text/binary files twice over SSH).
      if (IMAGE_EXT_RE.test(absPath)) {
        try {
          const probe = await sandbox.exec(
            `head -c 32 ${shellQuote(absPath)} 2>/dev/null | base64 -w0 2>/dev/null || head -c 32 ${shellQuote(absPath)} 2>/dev/null | base64`,
            { timeoutMs: 5_000, maxOutputBytes: 1024 },
          );
          const b64 = probe.stdout.replace(/\s+/g, "");
          if (b64.length >= 16) {
            const mime = sniffImageMimeFromMagic(Buffer.from(b64, "base64"));
            if (mime) return mime;
          }
        } catch {
          // Fallback below for mock sandboxes
        }
        try {
          const buf = await sandbox.readFile(absPath);
          return sniffImageMimeFromMagic(buf);
        } catch {
          return null;
        }
      }
      return null;
    },
  };

  const write: WriteOperations = {
    async writeFile(absPath, content) {
      assertNotOrigBackup(absPath);
      await trackMutation(sandbox.writeFile(absPath, content));
    },
    async mkdir(dir) {
      assertNotOrigBackup(dir);
      await trackMutation(sandbox.mkdir(dir));
    },
  };

  const lastEditFileBuf = new Map<string, string>();
  const edit: EditOperations = {
    async readFile(absPath) {
      const buf = await sandbox.readFile(absPath);
      if (buf.length > MAX_TEXT_READ_BYTES) {
        throw new Error(
          `File '${absPath}' is ${(buf.length / (1024 * 1024)).toFixed(1)}MB (>4MB limit for edit).`,
        );
      }
      lastEditFileBuf.set(absPath, buf.toString("utf8"));
      return buf;
    },
    async writeFile(absPath, content) {
      assertNotOrigBackup(absPath);
      await trackMutation(sandbox.writeFile(absPath, content));
    },
    access: (absPath) => sandbox.access(absPath),
  };

  return { bash, read, write, edit, trackMutation, lastEditFileBuf };
}

const SILENT_PROBE_REV_PWN_TOOLS = new Set([
  "monodis",
  "r2",
  "radare2",
  "upx",
  "pycdc",
  "pycdas",
  "pyinstxtractor",
  "ghidra",
  "analyzeheadless",
  "one_gadget",
  "seccomp-tools",
  "qemu-user",
  "qemu-x86_64",
  "qemu-aarch64",
  "qemu-arm",
  "qemu-mips",
  "ilspycmd",
]);
const SILENT_PROBE_CRYPTO_TOOLS = new Set(["sage"]);
const SILENT_PROBE_WEB_TOOLS = new Set(["node", "npm", "npx", "jwt_tool", "mitmdump", "mitmproxy", "playwright"]);

function hasResolvedToolPath(output: string, toolName: string): boolean {
  const escaped = toolName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`(?:^|[\\s:(])\\/[^\\s:()]*\\/${escaped}(?:$|[\\s,)])`, "im").test(output);
}

function stripShellHeredocsQuotesAndComments(command: string): string {
  // Drop heredoc bodies first so Python/prose inside `<<'EOF'...EOF` never matches `which ...` or `timeout ...`.
  // Strip quotes on the current line BEFORE matching `<<` (so `echo "<<EOF"` never skips lines),
  // replacing quoted strings with `" _ "` so flag values like `timeout -s 'KILL' 75` keep their argument slot!
  const lines = command.replace(/\r\n/g, "\n").split("\n");
  const kept: string[] = [];
  for (let i = 0; i < lines.length; i += 1) {
    const ln = lines[i]!;
    const lnSanitized = ln.replace(/'[^']*'|"[^"\\]*(?:\\.[^"\\]*)*"/g, " _ ");
    kept.push(lnSanitized);
    // Match delimiter either unquoted/escaped (`<<EOF`, `<<\EOF`) or quoted in raw line (not inside `echo "<<EOF"`)
    const hdSan = lnSanitized.match(/(?<!<)<<(-?)\s*\\?([A-Za-z0-9_.-]+)/);
    let delim: string | undefined;
    let stripTabs = false;
    if (hdSan) {
      stripTabs = hdSan[1] === "-";
      if (hdSan[2] && hdSan[2] !== "_") {
        delim = hdSan[2];
      } else {
        const hdRaw = ln.match(/(?<!<)<<(-?)\s*(['"])([A-Za-z0-9_.-]+)\2/);
        if (hdRaw?.[3]) {
          stripTabs = hdRaw[1] === "-";
          delim = hdRaw[3];
        }
      }
    }
    if (delim) {
      for (let j = i + 1; j < lines.length; j += 1) {
        const cand = stripTabs ? lines[j]!.replace(/^\t+/, "") : lines[j]!;
        if (cand.trimEnd() === delim && !/^\s/.test(cand)) {
          i = j;
          break;
        }
        if (j === lines.length - 1) i = j;
      }
    }
  }
  return kept.join("\n").replace(/(^|[\s;|&(])#[^\n]*/g, "$1");
}

function detectSilentMissingProbeProfiles(
  command: string,
  output: string,
  exitCode: number | null,
  currentProfile: string,
): { revPwn: boolean; crypto: boolean; web: boolean } {
  const out = { revPwn: false, crypto: false, web: false };
  if (!command || exitCode === 124 || exitCode === null) return out;
  const cleaned = stripShellHeredocsQuotesAndComments(command);
  const probeRe =
    /(?:^|[;&|\n({`]|&&|\|\||\b(?:if|elif|then|else|do)\s|!\s)\s*(?:\/(?:usr\/)?bin\/)?(?:which|command\s+-v|type\s+-[pPa]|whereis(?:\s+-b)?)\b([^;&|\n]+)/g;
  for (const m of cleaned.matchAll(probeRe)) {
    const rawClause = m[1] ?? "";
    // If stdout itself is redirected (e.g. `command -v monodis >/dev/null && echo ok`) and command exited 0,
    // empty stdout proves nothing about whether the binary was missing — skip to prevent false hints.
    if (exitCode === 0 && /(?:^|\s)(?:1?>>?|&>>?)/.test(rawClause)) {
      continue;
    }
    const clause = rawClause.replace(/\d*>&\d+|\d*>>?\s*\S+/g, " ");
    const tokens = clause
      .split(/\s+/)
      .map((t) => t.replace(/^[('"]+|[)'"`}]+$/g, "").trim())
      .filter((t) => t.length > 0 && !t.startsWith("-"));
    for (const tok of tokens) {
      const lower = tok.toLowerCase();
      if (hasResolvedToolPath(output, tok)) continue;
      if (currentProfile !== "ctf-rev-pwn" && SILENT_PROBE_REV_PWN_TOOLS.has(lower)) {
        out.revPwn = true;
      } else if (currentProfile !== "ctf-crypto" && SILENT_PROBE_CRYPTO_TOOLS.has(lower)) {
        out.crypto = true;
      } else if (currentProfile !== "ctf-web" && SILENT_PROBE_WEB_TOOLS.has(lower)) {
        out.web = true;
      }
    }
  }
  return out;
}

function buildMissingToolHint(
  output: string,
  exitCode: number | null,
  currentProfile: string,
  command = "",
): string {
  const isNotFound =
    exitCode === 127 ||
    /command not found|ModuleNotFoundError:\s*No module named/i.test(output);
  const isCryptoCLibMissing =
    exitCode !== null &&
    exitCode !== 0 &&
    /(?:fatal error:\s*['"]?(?:NTL\/|flint\/|fplll\/|pari\/|gmp\.h|gmpxx\.h|mpfr\.h)[^\n]*(?:No such file or directory|file not found)|cannot find -l(?:ntl|flint|fplll|pari|gmp|gmpxx|mpfr)\b|error while loading shared libraries:\s*lib(?:ntl|flint|fplll|pari(?:-gmp(?:-tls)?)?|gmp|gmpxx|mpfr)\.so)/i.test(
      output,
    );
  const silentProbe = detectSilentMissingProbeProfiles(command, output, exitCode, currentProfile);
  if (!isNotFound && !isCryptoCLibMissing && !silentProbe.revPwn && !silentProbe.crypto && !silentProbe.web) {
    return "";
  }

  const hints: string[] = [];
  if (isCryptoCLibMissing) {
    if (currentProfile === "ctf-crypto") {
      hints.push(
        "Note: In `ctf-crypto`, NTL/FLINT/fplll/PARI headers and libs are pre-installed in `/opt/sage-env`. Compile with `-I/opt/sage-env/include -I/opt/sage-env/include/flint -L/opt/sage-env/lib -Wl,-rpath,/opt/sage-env/lib` (keeps headers/libs ABI-matched; skip `find /`).",
      );
    } else {
      hints.push(
        `Note: NTL/FLINT/fplll/PARI C/C++ headers and libs are pre-installed in \`ctf-crypto\` (current profile='${currentProfile}'). Call \`upgrade_sandbox("ctf-crypto", ...)\` to switch while preserving /work.`,
      );
    }
  }
  if (
    silentProbe.crypto ||
    (isNotFound && /(?:No module named ['"](?:fpylll|flint|cypari|sage)|sage:\s*command not found|fpylll)/i.test(output))
  ) {
    if (currentProfile === "ctf-crypto") {
      hints.push(
        "Note: In `ctf-crypto`, `fpylll`/FLINT/PARI live inside Sage's conda env (`/opt/sage-env`), NOT `/opt/ctf-venv`'s `python3`. Run `sage solve.sage` or `sage -python script.py`.",
      );
    } else {
      hints.push(
        `Note: \`sage\`/\`fpylll\`/FLINT are pre-installed in \`ctf-crypto\` (current profile='${currentProfile}'). Call \`upgrade_sandbox("ctf-crypto", ...)\` to switch while preserving /work.`,
      );
    }
  }
  if (
    isNotFound &&
    currentProfile === "ctf-crypto" &&
    /No module named ['"](?:pwn|pwnlib|Crypto|Cryptodome|z3|gmpy2|ecdsa|fastecdsa|requests|sympy|jwt|cryptography|httpx)['"]/i.test(
      output,
    )
  ) {
    hints.push(
      "Note: In `ctf-crypto`, `sage` uses `/opt/sage-env` (SageMath/fpylll/FLINT), whereas `pwntools`/`pycryptodome`/`z3`/`gmpy2`/`sympy`/`requests` live in `/opt/ctf-venv` (`python3`). Keep network/crypto I/O in `python3` and call `sage` via subprocess (or use stdlib `socket`/`hashlib` inside `sage`).",
    );
  }
  if (
    currentProfile !== "ctf-rev-pwn" &&
    (silentProbe.revPwn ||
      (isNotFound &&
        /(?:No module named ['"](?:angr|capstone|keystone|unicorn|ropper|xdis)|(?:r2|radare2|upx|monodis|pycdc|pycdas|pyinstxtractor|one_gadget|seccomp-tools|qemu-):\s*(?:command )?not found)/i.test(
          output,
        )))
  ) {
    hints.push(
      `Note: Ghidra, angr, radare2, upx, monodis (.NET IL disassembler), pycdc, pyinstxtractor, one_gadget, seccomp-tools, and qemu-user are pre-installed in \`ctf-rev-pwn\`. Call \`upgrade_sandbox("ctf-rev-pwn", ...)\` to switch while preserving /work.`,
    );
  }
  if (
    currentProfile !== "ctf-web" &&
    (silentProbe.web ||
      (isNotFound &&
        /(?:No module named ['"](?:playwright|httpx|mitmproxy)|(?:node|npm|jwt_tool|mitmdump):\s*(?:command )?not found)/i.test(
          output,
        )))
  ) {
    hints.push(
      `Note: Playwright Chromium (\`browser_eval\`), node/npm, jwt_tool, httpx, and mitmdump are pre-installed in \`ctf-web\`. Call \`upgrade_sandbox("ctf-web", ...)\` to switch while preserving /work.`,
    );
  }
  return hints.length > 0 ? `\n\n[TOOLCHAIN HINT] ${hints.join(" ")}` : "";
}

function findClosestLineRangeHint(fileContent: string, needle: string): string {
  const fileLines = fileContent.split("\n");
  const needleLines = needle
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length >= 3);
  if (fileLines.length === 0 || needleLines.length === 0) return "";

  const anchor = needleLines[0]!;
  let bestLineIdx = -1;
  let bestScore = 0;
  const anchorTokens = anchor.split(/\W+/).filter((t) => t.length >= 2);
  for (let i = 0; i < fileLines.length; i++) {
    const trimmed = fileLines[i]!.trim();
    if (!trimmed) continue;
    let score = 0;
    if (trimmed === anchor) score = 100;
    else if (trimmed.includes(anchor) || anchor.includes(trimmed)) score = 70;
    else if (anchorTokens.length > 0) {
      let hits = 0;
      for (const tok of anchorTokens) {
        if (trimmed.includes(tok)) hits += 1;
      }
      score = Math.round((hits / anchorTokens.length) * 55);
    }
    if (score > bestScore) {
      bestScore = score;
      bestLineIdx = i;
    }
  }
  if (bestLineIdx < 0 || bestScore < 25) return "";
  const start = Math.max(0, bestLineIdx - 2);
  const end = Math.min(fileLines.length, bestLineIdx + Math.min(12, Math.max(6, needleLines.length + 3)));
  const numbered = fileLines
    .slice(start, end)
    .map((l, idx) => `${start + idx + 1}: ${l}`)
    .join("\n");
  return `\n\nClosest lines in file (lines ${start + 1}-${end}):\n${numbered.slice(0, 1200)}`;
}

/**
 * Replaces Pi's built-in host tools with Docker-routed equivalents.
 * Pass together with `noTools: "builtin"` in `createAgentSession()`.
 */
export function createSandboxTools(
  sandbox: SandboxHandle,
  options: SandboxBridgeOptions = {},
): ToolDefinition[] {
  const defaultTimeoutSec = options.defaultTimeoutSec ?? 30;
  const maxTimeoutSec = Math.max(options.maxTimeoutSec ?? 90, defaultTimeoutSec);
  const ops = createSandboxOperations(sandbox, options);

  // Container-native `bash` tool: accurately reports container limits, archives up to 128KB
  // into SQLite `tool_traces` (compacted to ~14KB in LLM view with `#tc_...` read_trace pointer),
  // and NEVER leaks host temp-file spillover paths.
  const bashTool = defineTool({
    name: "bash",
    label: "Run bash command in container",
    description:
      `Execute a non-interactive bash command inside the isolated challenge container (cwd=/work). ` +
      `Default timeout is ${defaultTimeoutSec}s (pass explicit \`timeout\` up to ${maxTimeoutSec}s for compute-heavy tasks). ` +
      `Up to 128KB of raw stdout/stderr is archived verbatim in \`tool_traces\` (inspect full slices via \`read_trace\`); ` +
      `long outputs are compacted to head+tail in context. Use \`tty_open\`/\`tty_send\` for interactive programs (gdb, nc, REPLs).`,
    promptSnippet: "Execute a bash command inside the challenge container (/work)",
    parameters: Type.Object({
      command: Type.String({ minLength: 1, description: "Bash command to execute in /work" }),
      timeout: Type.Optional(
        Type.Number({
          minimum: 1,
          maximum: maxTimeoutSec,
          description: `Optional timeout in seconds (default ${defaultTimeoutSec}s, max ${maxTimeoutSec}s)`,
        }),
      ),
    }),
    execute: async (_id, params, signal) => {
      const chunks: Buffer[] = [];
      const res = await ops.bash.exec(params.command, "/work", {
        timeout: params.timeout,
        signal,
        onData: (chunk) => {
          chunks.push(chunk);
        },
      });
      const textBody = Buffer.concat(chunks).toString("utf8");
      const exitCode = res.exitCode;
      const isError = exitCode !== null && exitCode !== 0;
      const output = textBody.length > 0 ? textBody : "(no output)";
      const hint = buildMissingToolHint(textBody, exitCode, sandbox.imageProfile, params.command);
      const finalText = isError
        ? `${output}${hint}\n\nCommand exited with code ${exitCode}`
        : `${output}${hint}`;
      return {
        content: [{ type: "text", text: finalText }],
        details: { exitCode },
        ...(isError ? { isError: true } : {}),
      };
    },
  });

  // Wrap write & edit tool executions through `trackMutation` so parallel `[edit/write, bash]`
  // batches always finish the entire read->modify->write cycle BEFORE `bash` starts!
  const wrapMutatingTool = (tool: ToolDefinition): ToolDefinition => {
    const origExecute = tool.execute;
    return {
      ...tool,
      execute: (...args: Parameters<ToolDefinition["execute"]>) => ops.trackMutation(origExecute(...args)),
    };
  };

  const baseEditTool = createEditToolDefinition("/work", {
    operations: ops.edit,
  }) as unknown as ToolDefinition;
  const enhancedEditTool: ToolDefinition = {
    ...baseEditTool,
    execute: async (...args: Parameters<ToolDefinition["execute"]>) =>
      ops.trackMutation(
        (async () => {
          const rawParamPath = ((args[1] ?? {}) as { path?: string }).path?.replace(/^@/, "");
          const canonicalTargetPath = rawParamPath
            ? rawParamPath.startsWith("/")
              ? posix.normalize(rawParamPath)
              : posix.normalize(posix.join("/work", rawParamPath))
            : "";
          try {
            return await baseEditTool.execute(...args);
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            const params = (args[1] ?? {}) as {
              path?: string;
              oldText?: string;
              edits?: Array<{ oldText?: string }>;
            };
            const cached = canonicalTargetPath ? ops.lastEditFileBuf.get(canonicalTargetPath) : undefined;
            const needle = params.edits?.[0]?.oldText ?? params.oldText ?? "";
            if (cached && needle && /could not find|not unique|multiple occurrences/i.test(msg)) {
              const hint = findClosestLineRangeHint(cached, needle);
              if (hint) {
                throw new Error(`${msg}${hint}`);
              }
            }
            throw err;
          } finally {
            if (canonicalTargetPath) {
              ops.lastEditFileBuf.delete(canonicalTargetPath);
            }
          }
        })(),
      ),
  };

  return [
    bashTool as unknown as ToolDefinition,
    createReadToolDefinition("/work", {
      operations: ops.read,
    }) as unknown as ToolDefinition,
    wrapMutatingTool(
      createWriteToolDefinition("/work", {
        operations: ops.write,
      }) as unknown as ToolDefinition,
    ),
    enhancedEditTool,
  ];
}
