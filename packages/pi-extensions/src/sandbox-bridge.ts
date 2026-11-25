import { posix } from "node:path";
import {
  createBashToolDefinition,
  createEditToolDefinition,
  createReadToolDefinition,
  createWriteToolDefinition,
  type BashOperations,
  type EditOperations,
  type ReadOperations,
  type ToolDefinition,
  type WriteOperations,
} from "@earendil-works/pi-coding-agent";
import type { SandboxHandle } from "@claptheflag/sandbox";

export interface SandboxBridgeOptions {
  maxTimeoutSec?: number;
  defaultTimeoutSec?: number;
  maxOutputBytes?: number;
  /** Optional callback returning remaining job wall-clock budget in seconds to prevent single-command hangs from starving the job */
  getRemainingBudgetSec?: () => number;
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
  // Match Unix `timeout [flags] <duration>[s|m]` without letting no-value short flags (e.g. `-v`) swallow the duration.
  const re =
    /(?:^|[;&|\n]\s*|\s)(?:\/usr\/bin\/)?timeout\s+(?:(?:-[ks]\s+\S+|--(?:kill-after|signal)(?:=\S+|\s+\S+)|--[a-z-]+|-[a-zA-Z]+)\s+)*(\d+(?:\.\d+)?)(s|m)?\b/g;
  for (const m of command.matchAll(re)) {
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
} {
  const defaultTimeoutSec = options.defaultTimeoutSec ?? 30;
  const baseMaxTimeoutSec = Math.max(options.maxTimeoutSec ?? 90, defaultTimeoutSec);
  const maxOutputBytes = options.maxOutputBytes ?? 16_384;

  // Barrier tracking in-flight `write`/`edit` mutations so a parallel `[write('x.py'), bash('python3 x.py')]`
  // emitted in the same assistant turn NEVER races ahead of the file write completing.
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
          ? Math.min(inlineTimeoutSec + 5, baseMaxTimeoutSec)
          : undefined;
      const hasExplicitTimeout = execOpts.timeout !== undefined || inferredExplicitSec !== undefined;
      const capUpper = hasExplicitTimeout ? baseMaxTimeoutSec : Math.min(baseMaxTimeoutSec, effectiveDefaultSec);
      let dynamicCapSec = capUpper;
      if (options.getRemainingBudgetSec) {
        const rem = options.getRemainingBudgetSec();
        if (Number.isFinite(rem) && rem > 0) {
          const budgetRatio = hasExplicitTimeout ? 0.55 : 0.4;
          const floorSec = hasExplicitTimeout ? 25 : 20;
          dynamicCapSec = Math.min(capUpper, Math.max(floorSec, Math.floor(rem * budgetRatio)));
        }
      }
      const requested = execOpts.timeout ?? inferredExplicitSec ?? effectiveDefaultSec;
      const clampedSec = Math.min(Math.max(requested, 1), dynamicCapSec);
      const res = await sandbox.exec(command, {
        cwd: cwd || "/work",
        timeoutMs: clampedSec * 1000,
        maxOutputBytes,
        signal: execOpts.signal,
        onData: execOpts.onData,
        // Intentionally ignore execOpts.env so host API keys / secrets NEVER cross into container
      });
      if (res.timedOut) {
        const capHint = !hasExplicitTimeout
          ? ` (hit ${clampedSec}s default; pass explicit bash timeout up to ${baseMaxTimeoutSec}s if legitimately compute-heavy)`
          : "";
        execOpts.onData(
          Buffer.from(
            `\n[TIMEOUT after ${clampedSec}s${capHint}. Check for blocking recv()/wait()/stdin loops (set explicit socket timeouts like timeout=5), or if CPU-bound, test on small bounds first and switch hot Python loops to gmpy2/fpylll/FLINT/g++ -O3.]\n`,
            "utf8",
          ),
        );
        return { exitCode: 124 };
      }
      return { exitCode: res.exitCode };
    },
  };

  const read: ReadOperations = {
    async readFile(absPath) {
      const buf = await sandbox.readFile(absPath);
      if (buf.length > MAX_TEXT_READ_BYTES && !sniffImageMimeFromMagic(buf)) {
        throw new Error(
          `File '${absPath}' is ${(buf.length / (1024 * 1024)).toFixed(1)}MB (>4MB limit for read). Inspect it selectively with bash (head/tail/strings/tshark/python3).`,
        );
      }
      return buf;
    },
    access: (absPath) => sandbox.access(absPath),
    async detectImageMimeType(absPath) {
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

  const edit: EditOperations = {
    readFile: (absPath) => sandbox.readFile(absPath),
    async writeFile(absPath, content) {
      assertNotOrigBackup(absPath);
      await trackMutation(sandbox.writeFile(absPath, content));
    },
    access: (absPath) => sandbox.access(absPath),
  };

  return { bash, read, write, edit };
}

/**
 * Replaces Pi's built-in host tools with Docker-routed equivalents.
 * Pass together with `noTools: "builtin"` in `createAgentSession()`.
 */
export function createSandboxTools(
  sandbox: SandboxHandle,
  options: SandboxBridgeOptions = {},
): ToolDefinition[] {
  const ops = createSandboxOperations(sandbox, options);
  return [
    createBashToolDefinition("/work", {
      operations: ops.bash,
      exposeSessionEnvironment: false,
    }),
    createReadToolDefinition("/work", {
      operations: ops.read,
    }),
    createWriteToolDefinition("/work", {
      operations: ops.write,
    }),
    createEditToolDefinition("/work", {
      operations: ops.edit,
    }),
  ] as unknown as ToolDefinition[];
}
