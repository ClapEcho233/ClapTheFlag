import { existsSync, readFileSync } from "node:fs";
import { dirname, posix, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  defineTool,
  type ExtensionFactory,
} from "@earendil-works/pi-coding-agent";
import { formatCveCardsMarkdown } from "@claptheflag/cve-kb";
import { Type } from "typebox";
import type { CtfExtensionContext } from "./context.js";

function shellQuote(arg: string): string {
  return `'${arg.replace(/'/g, `'\\''`)}'`;
}

type GhidraAction = "overview" | "list_functions" | "decompile" | "xrefs" | "disasm" | "search_strings";

interface GhidraQueryItem {
  key: string;
  action: GhidraAction;
  target: string;
  limit: number;
}

interface GhidraToolResult {
  content: Array<{ type: "text"; text: string }>;
  details: Record<string, unknown>;
  isError?: boolean;
}

const GHIDRA_STAGE_DIR = "/tmp/_ctf_ghidra";
const GHIDRA_STAGED_PY = `${GHIDRA_STAGE_DIR}/ghidra_decompile.py`;
const GHIDRA_STAGED_JAVA = `${GHIDRA_STAGE_DIR}/DecompileQuery.java`;
const GHIDRA_STAGED_FAST_JAVA = `${GHIDRA_STAGE_DIR}/FastAnalysisPreset.java`;
const GHIDRA_COALESCE_WINDOW_MS = 15;
const GHIDRA_MAX_BATCH_QUERIES = 16;
const GHIDRA_HOST_CACHE_VERSION = "v14";
const GHIDRA_HOST_CACHE_MAX_ENTRIES = 512;

const WEB_STAGE_PY = "/tmp/_ctf_web/browser_eval.py";
const HTTP_PROBE_STAGE_PY = "/tmp/_ctf_web/http_probe.py";
const GDB_STAGE_PY = "/tmp/_ctf_pwn/gdb_probe.py";

let hostGhidraAssets: { py: Buffer; java: Buffer; fastJava?: Buffer } | null | undefined;
const stagedGhidraContainers = new Map<string, Promise<boolean>>();
let hostGdbProbeAsset: Buffer | null | undefined;
const stagedGdbContainers = new Map<string, Promise<boolean>>();
/**
 * Job-scoped host-side Ghidra result cache keyed by `${jobId}::${sha256}::v14::${itemKey}`.
 * Shares Ghidra results instantaneously (~50ms sha256 check) across L0, Swarm Racers, and Subagents
 * even across fresh containers or copied paths (`/tmp/`, `/work/.prior_solver/`), while tracking warm
 * container projects strictly per `(containerId, binaryPath)` so cold containers always get full cold timeouts!
 */
const hostGhidraResultCache = new Map<string, { ok: boolean; text: string }>();
const hostGhidraKnownJobs = new Set<string>();
const hostGhidraKnownContainers = new Set<string>();
const hostGhidraJobBinaryLocks = new Map<string, Promise<unknown>>();

function setHostGhidraCacheEntry(cacheKey: string, val: { ok: boolean; text: string }): void {
  if (hostGhidraResultCache.size >= GHIDRA_HOST_CACHE_MAX_ENTRIES) {
    const oldest = hostGhidraResultCache.keys().next().value;
    if (oldest) hostGhidraResultCache.delete(oldest);
  }
  hostGhidraResultCache.set(cacheKey, val);
}

async function withHostJobBinaryLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
  const prev = hostGhidraJobBinaryLocks.get(key) ?? Promise.resolve();
  const next = prev.catch(() => {}).then(fn);
  hostGhidraJobBinaryLocks.set(key, next);
  try {
    return await next;
  } finally {
    if (hostGhidraJobBinaryLocks.get(key) === next) {
      hostGhidraJobBinaryLocks.delete(key);
    }
  }
}

let hostBrowserEvalAsset: Buffer | null | undefined;
const stagedWebContainers = new Map<string, Promise<boolean>>();
let hostHttpProbeAsset: Buffer | null | undefined;
const stagedHttpProbeContainers = new Map<string, Promise<boolean>>();

function loadHostHttpProbeAsset(): Buffer | null {
  if (hostHttpProbeAsset !== undefined) return hostHttpProbeAsset;
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(here, "../../../docker/web/http_probe.py"),
    resolve(process.cwd(), "docker/web/http_probe.py"),
  ];
  for (const p of candidates) {
    if (existsSync(p)) {
      hostHttpProbeAsset = readFileSync(p);
      return hostHttpProbeAsset;
    }
  }
  hostHttpProbeAsset = null;
  return null;
}

async function ensureHttpProbeStaged(sandbox: CtfExtensionContext["sandbox"]): Promise<boolean> {
  const asset = loadHostHttpProbeAsset();
  if (!asset) return false;
  const cid = sandbox.containerId;
  const existing = stagedHttpProbeContainers.get(cid);
  if (existing) return existing;

  const task = (async () => {
    try {
      await sandbox.writeFile(HTTP_PROBE_STAGE_PY, asset);
      return true;
    } catch {
      stagedHttpProbeContainers.delete(cid);
      return false;
    }
  })();
  if (stagedHttpProbeContainers.size >= 64) {
    const oldest = stagedHttpProbeContainers.keys().next().value;
    if (oldest) stagedHttpProbeContainers.delete(oldest);
  }
  stagedHttpProbeContainers.set(cid, task);
  return task;
}

function loadHostBrowserEvalAsset(): Buffer | null {
  if (hostBrowserEvalAsset !== undefined) return hostBrowserEvalAsset;
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(here, "../../../docker/web/browser_eval.py"),
    resolve(process.cwd(), "docker/web/browser_eval.py"),
  ];
  for (const p of candidates) {
    if (existsSync(p)) {
      hostBrowserEvalAsset = readFileSync(p);
      return hostBrowserEvalAsset;
    }
  }
  hostBrowserEvalAsset = null;
  return null;
}

async function ensureBrowserEvalStaged(sandbox: CtfExtensionContext["sandbox"]): Promise<boolean> {
  const asset = loadHostBrowserEvalAsset();
  if (!asset) return false;
  const cid = sandbox.containerId;
  const existing = stagedWebContainers.get(cid);
  if (existing) return existing;

  const task = (async () => {
    try {
      await sandbox.writeFile(WEB_STAGE_PY, asset);
      return true;
    } catch {
      stagedWebContainers.delete(cid);
      return false;
    }
  })();
  if (stagedWebContainers.size >= 64) {
    const oldest = stagedWebContainers.keys().next().value;
    if (oldest) stagedWebContainers.delete(oldest);
  }
  stagedWebContainers.set(cid, task);
  return task;
}

function loadHostGdbProbeAsset(): Buffer | null {
  if (hostGdbProbeAsset !== undefined) return hostGdbProbeAsset;
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(here, "../../../docker/rev-pwn/gdb_probe.py"),
    resolve(process.cwd(), "docker/rev-pwn/gdb_probe.py"),
  ];
  for (const p of candidates) {
    if (existsSync(p)) {
      hostGdbProbeAsset = readFileSync(p);
      return hostGdbProbeAsset;
    }
  }
  hostGdbProbeAsset = null;
  return null;
}

async function ensureGdbProbeStaged(sandbox: CtfExtensionContext["sandbox"]): Promise<boolean> {
  const asset = loadHostGdbProbeAsset();
  if (!asset) return false;
  const cid = sandbox.containerId;
  const existing = stagedGdbContainers.get(cid);
  if (existing) return existing;

  const task = (async () => {
    try {
      await sandbox.writeFile(GDB_STAGE_PY, asset);
      return true;
    } catch {
      stagedGdbContainers.delete(cid);
      return false;
    }
  })();
  if (stagedGdbContainers.size >= 64) {
    const oldest = stagedGdbContainers.keys().next().value;
    if (oldest) stagedGdbContainers.delete(oldest);
  }
  stagedGdbContainers.set(cid, task);
  return task;
}

function loadHostGhidraAssets(): { py: Buffer; java: Buffer; fastJava?: Buffer } | null {
  if (hostGhidraAssets !== undefined) return hostGhidraAssets;
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(here, "../../../docker/rev-pwn"),
    resolve(process.cwd(), "docker/rev-pwn"),
  ];
  for (const dir of candidates) {
    const pyPath = resolve(dir, "ghidra_decompile.py");
    const javaPath = resolve(dir, "DecompileQuery.java");
    const fastJavaPath = resolve(dir, "FastAnalysisPreset.java");
    if (existsSync(pyPath) && existsSync(javaPath)) {
      hostGhidraAssets = {
        py: readFileSync(pyPath),
        java: readFileSync(javaPath),
        ...(existsSync(fastJavaPath) ? { fastJava: readFileSync(fastJavaPath) } : {}),
      };
      return hostGhidraAssets;
    }
  }
  hostGhidraAssets = null;
  return null;
}

async function ensureGhidraScriptsStaged(sandbox: CtfExtensionContext["sandbox"]): Promise<boolean> {
  const assets = loadHostGhidraAssets();
  if (!assets) return false;
  const cid = sandbox.containerId;
  const existing = stagedGhidraContainers.get(cid);
  if (existing) return existing;

  const task = (async () => {
    try {
      await sandbox.writeFile(GHIDRA_STAGED_PY, assets.py);
      await sandbox.writeFile(GHIDRA_STAGED_JAVA, assets.java);
      if (assets.fastJava) {
        await sandbox.writeFile(GHIDRA_STAGED_FAST_JAVA, assets.fastJava);
      }
      return true;
    } catch {
      stagedGhidraContainers.delete(cid);
      return false;
    }
  })();

  if (stagedGhidraContainers.size >= 64) {
    const oldest = stagedGhidraContainers.keys().next().value;
    if (oldest) stagedGhidraContainers.delete(oldest);
  }
  stagedGhidraContainers.set(cid, task);
  return task;
}

function normalizeBinaryPath(raw: string): string {
  const trimmed = raw.trim().replace(/\\/g, "/");
  return trimmed.startsWith("/") ? posix.normalize(trimmed) : posix.normalize(posix.join("/work", trimmed));
}

function splitTargetList(raw: string): string[] {
  const out: string[] = [];
  let cur = "";
  let depth = 0;
  for (const ch of raw) {
    if (ch === "(" || ch === "<" || ch === "[") depth++;
    else if (ch === ")" || ch === ">" || ch === "]") depth = Math.max(0, depth - 1);
    if (ch === "," && depth === 0) {
      const t = cur.trim();
      if (t) out.push(t);
      cur = "";
    } else {
      cur += ch;
    }
  }
  const tail = cur.trim();
  if (tail) out.push(tail);
  return out;
}

function normalizeGhidraItems(params: {
  action: GhidraAction;
  target?: string;
  targets?: string[];
  filter?: string;
  offset?: number;
  limit?: number;
}): { items?: GhidraQueryItem[]; error?: string } {
  const defaultLimit = params.action === "overview" ? 40 : params.action === "disasm" ? 160 : 80;
  const limit = params.limit ?? defaultLimit;

  if (params.action === "overview") {
    return {
      items: [{ key: `${params.action}|-|${limit}`, action: params.action, target: "-", limit }],
    };
  }
  if (params.action === "list_functions" || params.action === "search_strings") {
    const rawFilter = (params.filter ?? params.target ?? "").trim().replace(/[\t\r\n]/g, " ");
    const offset = Math.max(0, Math.floor(params.offset ?? 0));
    const encodedTarget =
      rawFilter || offset > 0
        ? `filter=${rawFilter};offset=${offset}`
        : "-";
    return {
      items: [
        {
          key: `${params.action}|${encodedTarget}|${limit}`,
          action: params.action,
          target: encodedTarget,
          limit,
        },
      ],
    };
  }

  const rawTargets: string[] = [];
  if (Array.isArray(params.targets)) {
    for (const t of params.targets) rawTargets.push(...splitTargetList(t));
  }
  if (params.target) {
    rawTargets.push(...splitTargetList(params.target));
  }
  const uniqueTargets = [...new Set(rawTargets)].slice(0, 12);
  if (uniqueTargets.length === 0) {
    return { error: `ERROR: 'target' or 'targets' is required for action '${params.action}'.` };
  }
  return {
    items: uniqueTargets.map((t) => ({
      key: `${params.action}|${t}|${params.action === "decompile" ? 0 : limit}`,
      action: params.action,
      target: t,
      limit,
    })),
  };
}

/**
 * `ext-ctf-aci` — Objective CTF tool mechanics (zero prescriptive solving playbooks):
 * - Always mounted: tmux interactive TTY (`tty_open`, `tty_send`, `tty_read`, `tty_close`)
 * - Mounted when CVE KB is attached: `search_cve`
 * - Conditionally mounted per image profile:
 *   - `ctf-web`: `browser_eval` (Playwright with standard desktop UA & throttling)
 *   - `ctf-rev-pwn`: `ghidra_decompile` (cached Ghidra Headless decompiler & xrefs)
 */
export function createCtfAciExtension(ctx: CtfExtensionContext): ExtensionFactory {
  // Serialize Ghidra Headless batches per (container, binary) and coalesce parallel
  // same-turn tool calls into ONE JVM startup via a 15ms micro-batch window.
  // SHA-256 disk result caching happens container-side inside `ghidra_decompile.py`,
  // preventing stale hits after in-place binary edits (e.g. `upx -d`) and sharing hits with subagents.
  const ghidraLocks = new Map<string, Promise<unknown>>();
  const withBinaryLock = async <T>(key: string, fn: () => Promise<T>): Promise<T> => {
    const prev = ghidraLocks.get(key) ?? Promise.resolve();
    const next = prev.catch(() => {}).then(fn);
    ghidraLocks.set(key, next);
    try {
      return await next;
    } finally {
      if (ghidraLocks.get(key) === next) {
        ghidraLocks.delete(key);
      }
    }
  };

  interface PendingGhidraCaller {
    items: GhidraQueryItem[];
    resolve: (res: GhidraToolResult) => void;
    signal?: AbortSignal;
  }
  interface PendingGhidraBatch {
    binaryPath: string;
    callers: PendingGhidraCaller[];
    timer: ReturnType<typeof setTimeout>;
  }
  const pendingGhidraBatches = new Map<string, PendingGhidraBatch>();

  const flushGhidraBatch = async (batchKey: string): Promise<void> => {
    const batch = pendingGhidraBatches.get(batchKey);
    if (!batch) return;
    pendingGhidraBatches.delete(batchKey);
    clearTimeout(batch.timer);

    // Coalesce caller AbortSignals so job wall-timer/cancel aborts kill in-flight Ghidra cleanly
    // instead of hanging up to 15s into abortGraceMs!
    const batchAbort = new AbortController();
    const signalCleanups: Array<() => void> = [];
    const checkAllAborted = () => {
      if (batch.callers.length > 0 && batch.callers.every((c) => c.signal?.aborted)) {
        batchAbort.abort();
      }
    };
    for (const c of batch.callers) {
      if (c.signal) {
        const onSig = () => checkAllAborted();
        c.signal.addEventListener("abort", onSig, { once: true });
        signalCleanups.push(() => c.signal?.removeEventListener("abort", onSig));
      }
    }
    checkAllAborted();

    const hostCachedByKey = new Map<string, { ok: boolean; cached: boolean; text: string }>();

    const resolveWithHostCacheFallback = (errText: string, exitCode: number | null, timedOut: boolean) => {
      for (const caller of batch.callers) {
        const perItem = caller.items.map((item) => {
          const hit = hostCachedByKey.get(item.key);
          if (hit) return hit;
          const itemLabel = item.target && item.target !== "-" ? `${item.action}(${item.target})` : item.action;
          return { ok: false, cached: false, text: `[${itemLabel}] ${errText}` };
        });
        const allFailed = perItem.every((r) => !r.ok);
        const allCached = perItem.length > 0 && perItem.every((r) => r.cached);
        const joinedText =
          perItem.length === 1
            ? perItem[0]!.text
            : perItem.map((r) => r.text).join(`\n\n${"=".repeat(60)}\n\n`);
        caller.resolve({
          content: [{ type: "text", text: joinedText || "(empty ghidra_decompile output)" }],
          details: {
            exitCode: allFailed ? exitCode : 0,
            timedOut: allFailed ? timedOut : false,
            cached: allCached,
            partialHostCacheFallback: !allFailed && perItem.some((r) => !r.ok),
            coalescedBatchSize: batch.callers.length,
          },
          ...(allFailed ? { isError: true } : {}),
        });
      }
    };

    const runLockedBatch = async (): Promise<void> => {
      if (batchAbort.signal.aborted) {
        resolveWithHostCacheFallback("ERROR: ghidra_decompile aborted before execution.", 130, false);
        return;
      }
      const uniqueItems: Array<GhidraQueryItem & { id: string }> = [];
      const idByKey = new Map<string, string>();
      for (const caller of batch.callers) {
        for (const item of caller.items) {
          if (!idByKey.has(item.key)) {
            const id = `q${uniqueItems.length}`;
            idByKey.set(item.key, id);
            uniqueItems.push({ ...item, id });
          }
        }
      }

      // Host-side job-scoped SHA-256 cache lookup across ANY path in this job (including `/tmp/` or `.prior_solver/`),
      // plus check whether a restored `/tmp/ghidra_cache/<sha>/project/.ready` exists inside this container!
      let verifiedSha: string | undefined;
      const containerPathKey = `${ctx.sandbox.containerId}::${batch.binaryPath}`;
      if (ctx.jobId && hostGhidraKnownJobs.has(ctx.jobId)) {
        try {
          const shaRes = await ctx.sandbox.exec(
            `sha256sum ${shellQuote(batch.binaryPath)} 2>/dev/null | { read -r s _ && s=$(printf %.32s "$s") && r=0 && [ -n "$s" ] && [ -f "/tmp/ghidra_cache/$s/project/.ready" ] && r=1; printf '%s %s\\n' "$s" "$r"; }`,
            { timeoutMs: 8_000, maxOutputBytes: 256, signal: batchAbort.signal },
          );
          const parts = shaRes.stdout.trim().split(/\s+/);
          const candidate = parts[0] ?? "";
          const hasLocalReady = parts[1] === "1";
          if (/^[0-9a-f]{32}$/i.test(candidate)) {
            verifiedSha = candidate.toLowerCase();
            if (hasLocalReady) {
              hostGhidraKnownContainers.add(containerPathKey);
            } else {
              hostGhidraKnownContainers.delete(containerPathKey);
            }
            for (const item of uniqueItems) {
              const hit = hostGhidraResultCache.get(
                `${ctx.jobId}::${verifiedSha}::${GHIDRA_HOST_CACHE_VERSION}::${item.key}`,
              );
              if (hit) {
                hostCachedByKey.set(item.key, { ok: hit.ok, cached: true, text: hit.text });
              }
            }
          }
        } catch {
          // Non-fatal; fall through to container execution
        }
      }

      // Materialize exported files referenced by host-cache hits (both direct `decompile`/`disasm`
      // hits, `overview` auto-exported `.c` files, AND `.skel.c`/`.handlers.txt`/`.tables.json` sidecars)
      // inside the current container if missing, so Clean Racer #2 never gets ENOENT on cached exports!
      const filesToMaterialize = new Map<string, string>();
      const sidecarPathRe =
        /(\/tmp\/ghidra_cache\/[0-9a-f]+\/exports\/[A-Za-z0-9_.-]+(?:\.skel\.c|\.handlers\.txt|\.tables\.json))/g;
      for (const hit of hostCachedByKey.values()) {
        const m = /^\/\/ Full output saved \([^)]+\): (\/tmp\/ghidra_cache\/[0-9a-f]+\/exports\/[A-Za-z0-9_.-]+)\s/.exec(hit.text);
        if (m?.[1]) {
          const nlIdx = hit.text.indexOf("\n");
          const cleanBody = nlIdx >= 0 ? hit.text.slice(nlIdx + 1) : hit.text;
          filesToMaterialize.set(m[1], cleanBody);
        }
        if (ctx.jobId && verifiedSha) {
          for (const sm of hit.text.matchAll(sidecarPathRe)) {
            const scPath = sm[1]!;
            if (filesToMaterialize.has(scPath)) continue;
            const scHit = hostGhidraResultCache.get(
              `${ctx.jobId}::${verifiedSha}::${GHIDRA_HOST_CACHE_VERSION}::sidecar|${scPath}`,
            );
            if (scHit?.text) {
              filesToMaterialize.set(scPath, scHit.text);
            }
          }
        }
        if (ctx.jobId && verifiedSha && hit.text.includes("## Auto-Exported Full Pseudo-C Files")) {
          const autoRe =
            /^- (.+?) \(\d+ lines, \d+ chars\): (\/tmp\/ghidra_cache\/[0-9a-f]+\/exports\/[A-Za-z0-9_.-]+)(?:\s|$)/gm;
          let am: RegExpExecArray | null;
          while ((am = autoRe.exec(hit.text)) !== null) {
            const fnName = am[1]!.trim();
            const expPath = am[2]!;
            if (filesToMaterialize.has(expPath)) continue;
            const autoHit = hostGhidraResultCache.get(
              `${ctx.jobId}::${verifiedSha}::${GHIDRA_HOST_CACHE_VERSION}::decompile|${fnName}|0`,
            );
            if (autoHit?.text) {
              const nlIdx = autoHit.text.startsWith("// Full output saved (") ? autoHit.text.indexOf("\n") : -1;
              const cleanBody = nlIdx >= 0 ? autoHit.text.slice(nlIdx + 1) : autoHit.text;
              filesToMaterialize.set(expPath, cleanBody);
              for (const sm of autoHit.text.matchAll(sidecarPathRe)) {
                const scPath = sm[1]!;
                if (filesToMaterialize.has(scPath)) continue;
                const scHit = hostGhidraResultCache.get(
                  `${ctx.jobId}::${verifiedSha}::${GHIDRA_HOST_CACHE_VERSION}::sidecar|${scPath}`,
                );
                if (scHit?.text) {
                  filesToMaterialize.set(scPath, scHit.text);
                }
              }
            }
          }
        }
      }
      if (filesToMaterialize.size > 0) {
        try {
          const paths = [...filesToMaterialize.keys()];
          const batchCheckCmd = paths
            .map((p) => `[ -f ${shellQuote(p)} ] || printf '%s\\n' ${shellQuote(p)}`)
            .join("; ");
          const missingRes = await ctx.sandbox.exec(batchCheckCmd, {
            timeoutMs: 4_000,
            maxOutputBytes: 4_096,
            signal: batchAbort.signal,
          });
          const missingPaths = new Set(
            missingRes.stdout
              .split("\n")
              .map((l) => l.trim())
              .filter(Boolean),
          );
          for (const [expPath, cleanBody] of filesToMaterialize) {
            if (!missingPaths.has(expPath)) continue;
            try {
              await ctx.sandbox.writeFile(expPath, cleanBody + (cleanBody.endsWith("\n") ? "" : "\n"));
            } catch {
              // Non-fatal: continue materializing remaining files
            }
          }
        } catch {
          // Non-fatal
        }
      }

      const missingItems = uniqueItems.filter((item) => !hostCachedByKey.has(item.key));
      if (missingItems.length === 0) {
        for (const caller of batch.callers) {
          const perItem = caller.items.map((item) => hostCachedByKey.get(item.key)!);
          const joinedText =
            perItem.length === 1
              ? perItem[0]!.text
              : perItem.map((r) => r.text).join(`\n\n${"=".repeat(60)}\n\n`);
          caller.resolve({
            content: [{ type: "text", text: joinedText || "(empty ghidra_decompile output)" }],
            details: {
              exitCode: 0,
              timedOut: false,
              cached: true,
              hostCached: true,
              binarySha256: verifiedSha,
              coalescedBatchSize: batch.callers.length,
              queryCount: uniqueItems.length,
            },
          });
        }
        return;
      }

      const staged = await ensureGhidraScriptsStaged(ctx.sandbox);

      // Decouple cold Ghidra import/analysis timeout strictly per `(containerId, binaryPath)` so
      // a fresh Racer #2 container never inherits L0's warm timeout on an uncached function query,
      // while capping cold imports at 62s (normal C/kernel binaries finish in 3-14s; prevents large
      // static Rust/Go binaries like network-tools from burning >100s returning empty output).
      const isWarmKnown = hostGhidraKnownContainers.has(containerPathKey);
      const baseExecMs = isWarmKnown ? 50_000 : 62_000;
      let execTimeoutMs = Math.min(95_000, baseExecMs + Math.max(0, missingItems.length - 1) * 8_000);
      if (ctx.budget?.maxDurationSec && ctx.startedAtMs) {
        const remSec = ctx.budget.maxDurationSec - (Date.now() - ctx.startedAtMs) / 1000;
        if (Number.isFinite(remSec)) {
          const budgetBoundMs =
            remSec <= 0
              ? 2_000
              : Math.max(2_000, Math.floor(Math.max(2, remSec - 2) * 1000));
          execTimeoutMs = Math.min(execTimeoutMs, budgetBoundMs);
        }
      }
      const pyTimeoutSec = Math.max(5, Math.min(90, Math.floor(execTimeoutMs / 1000) - (execTimeoutMs >= 20_000 ? 5 : 2)));
      const analysisTimeoutSec = isWarmKnown ? 24 : Math.min(26, Math.max(12, pyTimeoutSec - 30));
      // Generous stdout cap so large decompiled functions/batches are never bisected mid-JSON by HeadTailBuffer
      const maxOutputBytes = Math.min(1_024_000, Math.max(256_000, missingItems.length * 96_000));

      // Negative-cache fast-fail: if this exact binary SHA already timed out Ghidra in this job,
      // don't let Racer #2 waste another 62s timing out on the same huge Rust/Go binary!
      const negCacheKey =
        ctx.jobId && verifiedSha ? `${ctx.jobId}::${verifiedSha}::GHIDRA_TIMEOUT` : undefined;
      if (negCacheKey && hostGhidraResultCache.has(negCacheKey)) {
        resolveWithHostCacheFallback(
          hostGhidraResultCache.get(negCacheKey)!.text,
          124,
          true,
        );
        return;
      }

      const payloadB64 = Buffer.from(
        JSON.stringify({
          binary: batch.binaryPath,
          analysis_timeout: analysisTimeoutSec,
          timeout: pyTimeoutSec,
          queries: missingItems.map(({ id, action, target, limit }) => ({ id, action, target, limit })),
        }),
        "utf8",
      ).toString("base64");

      const runnerCmd = staged
        ? `RUNNER=${shellQuote(GHIDRA_STAGED_PY)}; [ -f "$RUNNER" ] || RUNNER=/opt/claptheflag/ghidra_decompile.py; ` +
          `if [ ! -f "$RUNNER" ]; then echo "ERROR: ghidra_decompile.py missing in container"; exit 1; fi; ` +
          `python3 "$RUNNER" --batch-b64 ${shellQuote(payloadB64)}`
        : `if [ ! -f /opt/claptheflag/ghidra_decompile.py ]; then echo "ERROR: /opt/claptheflag/ghidra_decompile.py missing in container"; exit 1; fi; ` +
          `python3 /opt/claptheflag/ghidra_decompile.py --batch-b64 ${shellQuote(payloadB64)}`;

      const res = await ctx.sandbox.exec(runnerCmd, {
        timeoutMs: execTimeoutMs,
        maxOutputBytes,
        signal: batchAbort.signal,
      });
      const rawOut = res.stdout.trim() || res.combined.trim();
      const failed = res.timedOut || (res.exitCode !== null && res.exitCode !== 0);

      if (res.timedOut) {
        const isBudgetClamped = execTimeoutMs < 45_000;
        const timeoutMsg = isBudgetClamped
          ? `${rawOut || "(empty ghidra_decompile output)"}\n[GHIDRA BUDGET-CLAMPED TIMEOUT after ${Math.round(execTimeoutMs / 1000)}s] ` +
            `Remaining solve wall-clock budget was too short to complete this Ghidra query (NOT a binary complexity failure). ` +
            `Use existing /tmp/ghidra_cache exports or fast native tools (objdump -d, readelf, strings, gdb_probe).`
          : `${rawOut || "(empty ghidra_decompile output)"}\n[GHIDRA TIMEOUT after ${Math.round(execTimeoutMs / 1000)}s] ` +
            `Binary '${batch.binaryPath}' is likely large or statically linked (e.g. Rust/Go). ` +
            `Switch to fast native tools (objdump -d, readelf -s, nm, strings, radare2, or gdb -batch) instead of retrying Ghidra.`;
        let timeoutSha = verifiedSha;
        if (ctx.jobId && !timeoutSha && !batchAbort.signal.aborted) {
          try {
            const shaRes = await ctx.sandbox.exec(
              `sha256sum ${shellQuote(batch.binaryPath)} 2>/dev/null | cut -c1-32`,
              { timeoutMs: 4_000, maxOutputBytes: 256, signal: batchAbort.signal },
            );
            const cand = shaRes.stdout.trim().split(/\s+/)[0] ?? "";
            if (/^[0-9a-f]{32}$/i.test(cand)) timeoutSha = cand.toLowerCase();
          } catch {
            // Non-fatal
          }
        }
        if (ctx.jobId && timeoutSha && execTimeoutMs >= 45_000) {
          hostGhidraKnownJobs.add(ctx.jobId);
          setHostGhidraCacheEntry(`${ctx.jobId}::${timeoutSha}::GHIDRA_TIMEOUT`, { ok: false, text: timeoutMsg });
        }
        resolveWithHostCacheFallback(timeoutMsg, res.exitCode, true);
        return;
      }

      let parsed: {
        ok?: boolean;
        error?: string;
        binary_sha256?: string;
        project_ready?: boolean;
        results?: Record<string, { ok: boolean; cached: boolean; text: string }>;
        auto_cached?: Record<string, string>;
        auto_sidecars?: Record<string, string>;
      } | null = null;
      try {
        const jsonLine = res.stdout.trim().split("\n").reverse().find((l) => l.trim().startsWith("{"));
        if (jsonLine) parsed = JSON.parse(jsonLine);
      } catch {
        parsed = null;
      }

      if (parsed && parsed.results && typeof parsed.results === "object") {
        const sha = (parsed.binary_sha256 ?? verifiedSha)?.toLowerCase();
        const resultValues = Object.values(parsed.results);
        const anyOk = resultValues.some((r) => Boolean(r?.ok));
        const isPyTimeout =
          !parsed.ok &&
          !anyOk &&
          resultValues.length === 0 &&
          /timed out/i.test(parsed.error ?? "");
        if (anyOk && parsed.project_ready !== false) {
          hostGhidraKnownContainers.add(containerPathKey);
        }
        if (ctx.jobId && sha && /^[0-9a-f]{16,}$/i.test(sha)) {
          hostGhidraKnownJobs.add(ctx.jobId);
          if (isPyTimeout && execTimeoutMs >= 45_000) {
            const pyTimeoutMsg =
              `${parsed.error ?? "ERROR: Ghidra headless timed out"}\n[GHIDRA TIMEOUT] ` +
              `Binary '${batch.binaryPath}' timed out in Ghidra headless. ` +
              `Switch to fast native tools (objdump -d, readelf -s, nm, strings, radare2, or gdb -batch) instead of retrying Ghidra.`;
            setHostGhidraCacheEntry(`${ctx.jobId}::${sha}::GHIDRA_TIMEOUT`, { ok: false, text: pyTimeoutMsg });
          } else {
            for (const item of missingItems) {
              const r = parsed.results[item.id];
              if (r && r.ok && r.text) {
                setHostGhidraCacheEntry(
                  `${ctx.jobId}::${sha}::${GHIDRA_HOST_CACHE_VERSION}::${item.key}`,
                  { ok: true, text: r.text },
                );
              }
            }
            if (parsed.auto_cached && typeof parsed.auto_cached === "object") {
              for (const [fnName, expText] of Object.entries(parsed.auto_cached)) {
                if (fnName && typeof expText === "string" && expText.trim()) {
                  setHostGhidraCacheEntry(
                    `${ctx.jobId}::${sha}::${GHIDRA_HOST_CACHE_VERSION}::decompile|${fnName}|0`,
                    { ok: true, text: expText },
                  );
                }
              }
            }
            if (parsed.auto_sidecars && typeof parsed.auto_sidecars === "object") {
              for (const [scPath, scText] of Object.entries(parsed.auto_sidecars)) {
                if (scPath && typeof scText === "string" && scText.trim()) {
                  setHostGhidraCacheEntry(
                    `${ctx.jobId}::${sha}::${GHIDRA_HOST_CACHE_VERSION}::sidecar|${scPath}`,
                    { ok: true, text: scText },
                  );
                }
              }
            }
          }
        }

        for (const caller of batch.callers) {
          const perItem = caller.items.map((item) => {
            const hostHit = hostCachedByKey.get(item.key);
            if (hostHit) return hostHit;
            const id = idByKey.get(item.key)!;
            return (
              parsed!.results![id] ?? {
                ok: false,
                cached: false,
                text: /timed out/i.test(parsed!.error ?? "")
                  ? `ERROR: Query '${item.action}(${item.target})' did not complete before batch timeout (${parsed!.error})`
                  : parsed!.error ?? `ERROR: Missing batch result for '${item.action}(${item.target})'`,
              }
            );
          });
          const allFailed = perItem.every((r) => !r.ok);
          const allCached = perItem.length > 0 && perItem.every((r) => r.cached);
          const joinedText =
            perItem.length === 1
              ? perItem[0]!.text
              : perItem.map((r) => r.text).join(`\n\n${"=".repeat(60)}\n\n`);
          caller.resolve({
            content: [{ type: "text", text: joinedText || "(empty ghidra_decompile output)" }],
            details: {
              exitCode: allFailed ? (res.exitCode ?? 1) : 0,
              timedOut: false,
              cached: allCached,
              binarySha256: sha ?? parsed.binary_sha256,
              coalescedBatchSize: batch.callers.length,
              queryCount: uniqueItems.length,
            },
            ...(allFailed ? { isError: true } : {}),
          });
        }
        return;
      }

      if (!failed && batch.callers.length === 1 && uniqueItems.length === 1) {
        batch.callers[0]!.resolve({
          content: [{ type: "text", text: rawOut || "(empty ghidra_decompile output)" }],
          details: { exitCode: res.exitCode, timedOut: false, cached: false, coalescedBatchSize: 1 },
        });
        return;
      }

      resolveWithHostCacheFallback(rawOut || "(empty ghidra_decompile output)", res.exitCode, false);
    };

    try {
      // Serialize across containers ONLY when this container hasn't warmed the binary yet (prevents
      // redundant cold imports / populates host cache first); once warm, let separate racer containers
      // execute disjoint Ghidra queries in parallel locked strictly per `(containerId, binaryPath)`!
      const containerWarmKey = `${ctx.sandbox.containerId}::${batch.binaryPath}`;
      const crossContainerLockKey =
        ctx.jobId && !hostGhidraKnownContainers.has(containerWarmKey)
          ? `${ctx.jobId}::${batch.binaryPath}`
          : undefined;
      const runLocked = () =>
        crossContainerLockKey
          ? withHostJobBinaryLock(crossContainerLockKey, () => withBinaryLock(batchKey, runLockedBatch))
          : withBinaryLock(batchKey, runLockedBatch);
      // Race lock acquisition against batchAbort so an aborted job never stalls behind another container's Ghidra run
      await new Promise<void>((resolveWait, rejectWait) => {
        let settled = false;
        const onAbort = () => {
          if (settled) return;
          settled = true;
          resolveWithHostCacheFallback("ERROR: ghidra_decompile aborted while waiting for lock.", 130, false);
          resolveWait();
        };
        if (batchAbort.signal.aborted) {
          onAbort();
          return;
        }
        batchAbort.signal.addEventListener("abort", onAbort, { once: true });
        runLocked()
          .then(() => {
            batchAbort.signal.removeEventListener("abort", onAbort);
            if (!settled) {
              settled = true;
              resolveWait();
            }
          })
          .catch((e) => {
            batchAbort.signal.removeEventListener("abort", onAbort);
            if (!settled) {
              settled = true;
              rejectWait(e);
            }
          });
      });
    } catch (err) {
      resolveWithHostCacheFallback(
        `ERROR: ghidra_decompile execution failed: ${err instanceof Error ? err.message : String(err)}`,
        1,
        false,
      );
    } finally {
      for (const fn of signalCleanups) fn();
    }
  };

  const scopeTtyName = (rawName: string): string => {
    if ((ctx.depth ?? 0) >= 1) {
      const subTag = (ctx.workerId || "sub").replace(/[^a-zA-Z0-9]/g, "").slice(-6) || "sub";
      return `sub_${subTag}_${rawName}`;
    }
    return rawName;
  };

  return (pi) => {
    pi.registerTool(
      defineTool({
        name: "tty_open",
        label: "Open interactive TTY",
        description:
          "Start a stateful interactive terminal session inside the challenge container via tmux. Use this for gdb, nc/netcat interactive services, ssh, or interactive Python/Sage REPLs.",
        promptSnippet: "Open a stateful interactive terminal session (gdb, nc, ssh, REPL) via tmux",
        promptGuidelines: [
          "Use tty_open + tty_send for interactive programs (gdb, interactive nc, REPLs) instead of running them directly inside bash.",
        ],
        parameters: Type.Object({
          name: Type.String({ description: "Short session identifier, e.g. 'gdb1' or 'nc1'" }),
          command: Type.String({ description: "Command to launch in the interactive pane" }),
        }),
        execute: async (_id, params) => {
          const output = await ctx.sandbox.ttyOpen(scopeTtyName(params.name), params.command);
          return {
            content: [{ type: "text", text: output }],
            details: { session: params.name },
          };
        },
      }),
    );

    pi.registerTool(
      defineTool({
        name: "tty_send",
        label: "Send input to interactive TTY",
        description:
          "Send text or a control/navigation key to an active tty_open session and return the updated terminal screen.",
        promptSnippet: "Send text or control keys to an open interactive TTY session",
        parameters: Type.Object({
          name: Type.String({ description: "Active TTY session name" }),
          input: Type.Optional(Type.String({ description: "Literal text to type into the pane" })),
          pressEnter: Type.Optional(Type.Boolean({ description: "Press Enter after input (default true)" })),
          specialKey: Type.Optional(
            Type.Union([
              Type.Literal("C-c"),
              Type.Literal("C-d"),
              Type.Literal("C-z"),
              Type.Literal("Escape"),
              Type.Literal("Enter"),
              Type.Literal("Tab"),
              Type.Literal("Up"),
              Type.Literal("Down"),
              Type.Literal("Left"),
              Type.Literal("Right"),
              Type.Literal("Space"),
              Type.Literal("BSpace"),
              Type.Literal("PageUp"),
              Type.Literal("PageDown"),
            ]),
          ),
          waitMs: Type.Optional(Type.Number({ minimum: 100, maximum: 10_000 })),
          lines: Type.Optional(Type.Number({ minimum: 10, maximum: 400 })),
        }),
        execute: async (_id, params) => {
          const output = await ctx.sandbox.ttySend(scopeTtyName(params.name), params.input ?? "", {
            pressEnter: params.pressEnter,
            specialKey: params.specialKey,
            waitMs: params.waitMs,
            lines: params.lines,
          });
          return {
            content: [{ type: "text", text: output }],
            details: { session: params.name },
          };
        },
      }),
    );

    pi.registerTool(
      defineTool({
        name: "tty_read",
        label: "Read interactive TTY screen",
        description: "Capture the current screen buffer of an active interactive TTY session.",
        promptSnippet: "Read current screen output from an active TTY session",
        parameters: Type.Object({
          name: Type.String(),
          lines: Type.Optional(Type.Number({ minimum: 10, maximum: 400 })),
        }),
        execute: async (_id, params) => {
          const output = await ctx.sandbox.ttyRead(scopeTtyName(params.name), params.lines);
          return {
            content: [{ type: "text", text: output }],
            details: { session: params.name },
          };
        },
      }),
    );

    pi.registerTool(
      defineTool({
        name: "tty_close",
        label: "Close interactive TTY",
        description: "Terminate an active interactive TTY session.",
        promptSnippet: "Close an active interactive TTY session",
        parameters: Type.Object({
          name: Type.String(),
        }),
        execute: async (_id, params) => {
          await ctx.sandbox.ttyClose(scopeTtyName(params.name));
          return {
            content: [{ type: "text", text: `Closed TTY session '${params.name}'.` }],
            details: { session: params.name },
          };
        },
      }),
    );

    // Host-side embedded CVE knowledge base lookup
    if (ctx.cveKb) {
      const cveKb = ctx.cveKb;
      pi.registerTool(
        defineTool({
          name: "search_cve",
          label: "Search local CVE knowledge base",
          description:
            "Search the host-side embedded CVE hybrid vector+FTS5 knowledge base by software product, exact version, CWE, or vulnerability keywords. Returns compact advisory cards (<=2000 tokens).",
          promptSnippet: "Query local CVE knowledge base once you identify a component and version",
          parameters: Type.Object({
            product: Type.Optional(Type.String({ description: "Software/package name, e.g. 'next.js', 'apache', 'lodash'" })),
            version: Type.Optional(Type.String({ description: "Detected version string for SemVer range filtering, e.g. '14.2.20'" })),
            query: Type.Optional(Type.String({ description: "Free-text keywords or CVE ID" })),
            cwe: Type.Optional(Type.String({ description: "Optional CWE filter, e.g. 'CWE-22'" })),
            topK: Type.Optional(Type.Number({ minimum: 1, maximum: 10, description: "Max cards to return (default 5)" })),
          }),
          execute: async (_id, params) => {
            const hits = await cveKb.search({
              product: params.product,
              version: params.version,
              query: params.query,
              cwe: params.cwe,
              topK: params.topK ?? 5,
            });
            const markdown = formatCveCardsMarkdown(hits, 2000);
            return {
              content: [{ type: "text", text: markdown }],
              details: { count: hits.length, cveIds: hits.map((h) => h.entry.cveId) },
            };
          },
        }),
      );
    }

    // Controlled dynamic container image upgrade (preserves /work artifacts across profile switch)
    if (ctx.upgradeSandbox && (ctx.depth ?? 0) === 0) {
      const upgradeFn = ctx.upgradeSandbox;
      pi.registerTool(
        defineTool({
          name: "upgrade_sandbox",
          label: "Upgrade sandbox container to specialized toolchain",
          description:
            "Hot-swap the current container to a specialized layered image while preserving all files in /work: 'ctf-rev-pwn' (Ghidra Headless, angr, UPX, pycdc, pyinstxtractor, .NET monodis), 'ctf-crypto' (SageMath, fpylll, gmpy2, sympy), or 'ctf-web' (Playwright Chromium browser_eval, jwt_tool, mitmproxy). Useful when a Forensics/Misc challenge contains embedded binaries, .NET malware, or lattice crypto.",
          promptSnippet:
            "Switch container to ctf-rev-pwn / ctf-crypto / ctf-web while keeping /work files when specialized tools are needed",
          parameters: Type.Object({
            target_profile: Type.Union([
              Type.Literal("ctf-rev-pwn"),
              Type.Literal("ctf-crypto"),
              Type.Literal("ctf-web"),
            ]),
            reason: Type.String({ minLength: 3, description: "Brief technical reason why the specialized toolchain is needed" }),
          }),
          execute: async (_id, params) => {
            const outcome = await upgradeFn(params.target_profile, params.reason);
            return {
              content: [{ type: "text", text: outcome.message }],
              details: outcome,
            };
          },
        }),
      );
    }

    // Conditionally mounted for ctf-web (or dynamically enabled after upgrade_sandbox): Playwright browser automation
    if (ctx.sandbox.imageProfile === "ctf-web" || Boolean(ctx.upgradeSandbox)) {
      pi.registerTool(
        defineTool({
          name: "browser_eval",
          label: "Run headless Playwright browser evaluation",
          description:
            "Navigate a web page in Chromium (Playwright) with realistic desktop UA/headers, execute DOM actions/JS, and capture console logs, network requests, cookies, and visible DOM summary.",
          promptSnippet: "Inspect JS-rendered web targets, cookies, network traffic, and DOM via Playwright",
          parameters: Type.Object({
            url: Type.String({ minLength: 4, description: "Target URL to load" }),
            session: Type.Optional(Type.String({ description: "Optional persistent browser session name (saves/restores cookies & localStorage across calls)" })),
            js: Type.Optional(Type.String({ description: "Optional JavaScript expression/function body to evaluate in page context" })),
            actions: Type.Optional(
              Type.Array(
                Type.Object({
                  type: Type.Union([
                    Type.Literal("click"),
                    Type.Literal("fill"),
                    Type.Literal("select"),
                    Type.Literal("press"),
                    Type.Literal("wait"),
                    Type.Literal("wait_for_selector"),
                    Type.Literal("wait_for_networkidle"),
                    Type.Literal("goto"),
                    Type.Literal("screenshot"),
                  ]),
                  selector: Type.Optional(Type.String()),
                  value: Type.Optional(Type.String()),
                  ms: Type.Optional(Type.Number({ minimum: 50, maximum: 15_000 })),
                }),
              ),
            ),
            headers: Type.Optional(Type.Record(Type.String(), Type.String())),
            cookies: Type.Optional(
              Type.Array(
                Type.Object({
                  name: Type.String(),
                  value: Type.String(),
                  url: Type.Optional(Type.String()),
                }),
              ),
            ),
            timeout_sec: Type.Optional(Type.Number({ minimum: 5, maximum: 45 })),
          }),
          execute: async (_id, params, signal) => {
            if (ctx.sandbox.imageProfile !== "ctf-web") {
              return {
                content: [
                  {
                    type: "text",
                    text: `ERROR: Current container profile is '${ctx.sandbox.imageProfile}'. Call upgrade_sandbox({ target_profile: 'ctf-web', reason: '...' }) first to enable Playwright browser_eval.`,
                  },
                ],
                details: { exitCode: 1, timedOut: false },
                isError: true,
              };
            }
            const staged = await ensureBrowserEvalStaged(ctx.sandbox);
            const payloadB64 = Buffer.from(JSON.stringify(params), "utf8").toString("base64");
            const timeoutMs = ((params.timeout_sec ?? 25) + 5) * 1000;
            const browserCmd = staged
              ? `RUNNER=${shellQuote(WEB_STAGE_PY)}; [ -f "$RUNNER" ] || RUNNER=/opt/claptheflag/browser_eval.py; ` +
                `if [ ! -f "$RUNNER" ]; then echo "ERROR: browser_eval.py missing in container"; exit 1; fi; ` +
                `python3 "$RUNNER" --payload-b64 ${shellQuote(payloadB64)}`
              : `if [ ! -f /opt/claptheflag/browser_eval.py ]; then echo "ERROR: /opt/claptheflag/browser_eval.py missing in container"; exit 1; fi; ` +
                `python3 /opt/claptheflag/browser_eval.py --payload-b64 ${shellQuote(payloadB64)}`;
            const res = await ctx.sandbox.exec(browserCmd, { timeoutMs, maxOutputBytes: 32_768, signal });
            const text = res.stdout.trim() || res.combined.trim() || "(empty browser_eval output)";
            const failed = res.timedOut || (res.exitCode !== null && res.exitCode !== 0);
            return {
              content: [{ type: "text", text }],
              details: { exitCode: res.exitCode, timedOut: res.timedOut },
              ...(failed ? { isError: true } : {}),
            };
          },
        }),
      );
    }

    // Conditionally mount stdlib `http_probe` for web/HTTP targets or upgradeable sandboxes with a target host/port
    // (keeps offline/pure-local crypto/pwn/rev prompts lean while ensuring `upgrade_sandbox("ctf-web")` works immediately).
    if (
      ctx.sandbox.imageProfile === "ctf-web" ||
      ctx.challenge?.category === "web" ||
      Boolean(ctx.challenge?.target?.url) ||
      (Boolean(ctx.upgradeSandbox) && Boolean(ctx.challenge?.target?.host && ctx.challenge?.target?.port))
    ) {
      pi.registerTool(
        defineTool({
          name: "http_probe",
          label: "Raw non-normalizing batched HTTP probe & response differ",
          description:
            "Send 1-30 HTTP requests in one fast stdlib call (works in ANY container profile). " +
            "Three modes: (1) standard `path` (non-normalizing `/../`, `/..;/`, `%2f`, `//` over http.client, auto-falling back to raw socket on non-RFC chars/schemes); " +
            "(2) wire-faithful `raw_path` / `wire_mode` / `http_version` / `extra_headers` for arbitrary request-targets (absolute-URI, malformed scheme, control bytes, non-standard headers/methods); " +
            "(3) `raw_http` / `raw_http_b64` + optional batch `keep_alive=true` for framing/pipelining/smuggling over a shared TCP/TLS socket. " +
            "Supports persistent cookie jars (`session_name`) and automatic status, reason-phrase, proxy-header, length, and normalized-body diffing (`baseline_label` or `diff_from_first=true`).",
          promptSnippet:
            "Batched raw non-normalizing HTTP prober with wire-faithful raw_path/raw_http, keep_alive socket reuse, cookie jars, and status/reason/header/body diffing",
          promptGuidelines: [
            "Call `http_probe` directly as a tool — NEVER `import http_probe` in Python scripts.",
            "For standard origin-form probes (`/..;/x`, `%2f`), pass `path`. For absolute-URI targets (`http://host/x`, `http:///x`), non-slash targets, control bytes, whitespace, or custom HTTP versions/headers, ALWAYS use `raw_path` (or `wire_mode=true` / `raw_http` / `raw_http_b64`) with `base_url`. In `raw_http`, `{HOST}` auto-expands to the target Host header.",
            "Set `keep_alive=true` when testing connection-reused follow-up requests, pipelining, or request-smuggling desync across requests in one batch.",
          ],
          parameters: Type.Object({
            base_url: Type.Optional(
              Type.String({ description: "Optional base URL (defaults to TARGET_URL env var if omitted)" }),
            ),
            session_name: Type.Optional(
              Type.String({ description: "Optional persistent cookie jar name under /tmp/_ctf_web_http_sessions/<name>.json" }),
            ),
            baseline_label: Type.Optional(
              Type.String({ description: "Label of baseline request to diff all other responses against" }),
            ),
            diff_from_first: Type.Optional(
              Type.Boolean({ description: "If true, diff all subsequent requests against the first request" }),
            ),
            keep_alive: Type.Optional(
              Type.Boolean({
                description:
                  "If true, send sequential requests in this batch over one persistent TCP/TLS socket (auto-reconnecting on server close) to test HTTP/1.1 connection reuse, pipelining, or smuggling desync",
              }),
            ),
            max_body_chars: Type.Optional(Type.Number({ minimum: 80, maximum: 4000 })),
            timeout_sec: Type.Optional(Type.Number({ minimum: 1, maximum: 20 })),
            requests: Type.Array(
              Type.Object({
                label: Type.Optional(Type.String()),
                method: Type.Optional(Type.String({ description: "HTTP method (default GET)" })),
                path: Type.Optional(
                  Type.String({
                    description:
                      "Origin-form raw path (e.g. '/..;/admin') or full http(s):// URL to connect to. For raw absolute-URI request-targets sent TO base_url (e.g. 'http:///admin' or 'http://other/path'), use `raw_path` instead.",
                  }),
                ),
                raw_path: Type.Optional(
                  Type.String({
                    description:
                      "Exact request-target sent verbatim on the HTTP request line over raw TCP/TLS socket to `base_url` (zero normalization, no slash prepend, no #fragment/scheme/whitespace stripping — use for absolute-URI targets, malformed schemes, spaces/tabs/control bytes)",
                  }),
                ),
                wire_mode: Type.Optional(
                  Type.Boolean({
                    description:
                      "Send request over raw TCP/TLS socket bypassing http.client RFC validation (auto-enabled when raw_path, http_version, omit_host, preserve_method_case, or non-RFC path characters are used)",
                  }),
                ),
                http_version: Type.Optional(
                  Type.String({ description: "HTTP protocol version token in wire_mode (default 'HTTP/1.1', e.g. 'HTTP/1.0')" }),
                ),
                preserve_method_case: Type.Optional(
                  Type.Boolean({ description: "If true, send method string verbatim without uppercasing" }),
                ),
                omit_default_headers: Type.Optional(
                  Type.Boolean({ description: "If true, omit default User-Agent and Accept headers" }),
                ),
                omit_host: Type.Optional(
                  Type.Boolean({ description: "If true in wire_mode, do not auto-insert Host header" }),
                ),
                omit_content_length: Type.Optional(
                  Type.Boolean({ description: "If true in wire_mode, do not auto-insert Content-Length header when sending a body" }),
                ),
                headers: Type.Optional(Type.Record(Type.String(), Type.String())),
                extra_headers: Type.Optional(
                  Type.Array(Type.String(), {
                    maxItems: 16,
                    description:
                      "Raw 'Name: Value' header lines (allows duplicate header names, whitespace anomalies, or malformed syntax; preserved byte-for-byte in wire_mode)",
                  }),
                ),
                body: Type.Optional(Type.String()),
                body_b64: Type.Optional(Type.String()),
                raw_http: Type.Optional(
                  Type.String({ description: "Raw wire HTTP request sent directly over TCP/TLS socket (`{HOST}` auto-expands to target Host header)" }),
                ),
                raw_http_b64: Type.Optional(
                  Type.String({ description: "Base64-encoded raw bytes sent verbatim over TCP/TLS socket (exact byte fidelity)" }),
                ),
                preserve_line_endings: Type.Optional(
                  Type.Boolean({ description: "If true for raw_http, do NOT convert bare LF (\\n) to CRLF (\\r\\n)" }),
                ),
                preserve_path: Type.Optional(
                  Type.Boolean({ description: "Default true: send exact raw path without dot-segment normalization" }),
                ),
                follow_redirects: Type.Optional(Type.Boolean({ description: "Default false" })),
                replace_cookies: Type.Optional(
                  Type.Boolean({ description: "If true, custom headers.Cookie replaces session_name jar instead of merging" }),
                ),
                timeout_sec: Type.Optional(Type.Number({ minimum: 1, maximum: 20 })),
              }),
              { minItems: 1, maxItems: 30 },
            ),
          }),
          execute: async (_id, params, signal) => {
            const staged = await ensureHttpProbeStaged(ctx.sandbox);
            if (!staged) {
              return {
                content: [{ type: "text", text: "ERROR: Failed to stage http_probe.py into container." }],
                details: { exitCode: 1, timedOut: false },
                isError: true,
              };
            }
            const perReq = params.timeout_sec ?? 8;
            const totalTimeoutMs = Math.min(45_000, Math.max(15_000, Math.ceil(perReq * Math.min(params.requests.length, 6) * 1000) + 5_000));
            const maxTotalSec = Math.max(5, Math.floor((totalTimeoutMs - 3_000) / 1000));
            const payloadB64 = Buffer.from(
              JSON.stringify({ ...params, max_total_sec: maxTotalSec }),
              "utf8",
            ).toString("base64");
            const res = await ctx.sandbox.exec(
              `python3 ${shellQuote(HTTP_PROBE_STAGE_PY)} --payload-b64 ${shellQuote(payloadB64)}`,
              { timeoutMs: totalTimeoutMs, maxOutputBytes: 32_768, signal },
            );
            const text = res.stdout.trim() || res.combined.trim() || "(empty http_probe output)";
            const failed = res.timedOut || (res.exitCode !== null && res.exitCode !== 0);
            return {
              content: [{ type: "text", text }],
              details: { exitCode: res.exitCode, timedOut: res.timedOut },
              ...(failed ? { isError: true } : {}),
            };
          },
        }),
      );
    }

    // Conditionally mounted for ctf-rev-pwn (or dynamically enabled after upgrade_sandbox): Cached batch Ghidra Headless
    if (ctx.sandbox.imageProfile === "ctf-rev-pwn" || Boolean(ctx.upgradeSandbox)) {
      pi.registerTool(
        defineTool({
          name: "ghidra_decompile",
          label: "Decompile binary via cached Ghidra Headless",
          description:
            "Analyze and decompile an ELF/PE binary or kernel module (.ko/.o) using cached Ghidra Headless. " +
            "Use action='overview' first to get top non-thunk functions, call graph from main, non-standard executable sections (.text2), .init_array constructors, declaration-trimmed previews of main + top 2 helper/table functions, and full exported `.c` files under `/tmp/ghidra_cache/.../exports/` in ONE JVM run. " +
            "Pass targets=['fn1','fn2',...] (or comma-separated target) for 'decompile', 'xrefs' (works on functions AND data symbols/addresses like DAT_... or 0x...), or 'disasm' (post-relocation disassembly with resolved symbol+offset operands).",
          promptSnippet:
            "Inspect binary overview (top functions, constructors, main), list functions, batch-decompile to pseudo-C, disassemble with resolved relocations, or query function/data xrefs via cached Ghidra Headless",
          parameters: Type.Object({
            binary_path: Type.String({ minLength: 1, description: "Path to binary inside container, e.g. /work/chall" }),
            action: Type.Union([
              Type.Literal("overview"),
              Type.Literal("list_functions"),
              Type.Literal("decompile"),
              Type.Literal("xrefs"),
              Type.Literal("disasm"),
              Type.Literal("search_strings"),
            ]),
            target: Type.Optional(
              Type.String({ description: "Function/data symbol name, Ghidra VA or ELF offset (0x...), comma-separated list, or substring for search_strings" }),
            ),
            targets: Type.Optional(
              Type.Array(Type.String({ minLength: 1 }), {
                maxItems: 12,
                description: "Batch of function/data names or hex addresses to decompile/xref/disasm in ONE JVM run",
              }),
            ),
            filter: Type.Optional(
              Type.String({ description: "Optional case-insensitive substring filter for action='list_functions' or 'search_strings'" }),
            ),
            offset: Type.Optional(
              Type.Number({ minimum: 0, description: "Optional pagination start offset for action='list_functions'" }),
            ),
            limit: Type.Optional(Type.Number({ minimum: 1, maximum: 300 })),
          }),
          execute: async (_id, params, signal) => {
            if (signal?.aborted) {
              return {
                content: [{ type: "text", text: "ERROR: ghidra_decompile aborted before execution." }],
                details: { exitCode: 130, timedOut: false, cached: false },
                isError: true,
              };
            }
            if (ctx.sandbox.imageProfile !== "ctf-rev-pwn") {
              return {
                content: [
                  {
                    type: "text",
                    text: `ERROR: Current container profile is '${ctx.sandbox.imageProfile}'. Call upgrade_sandbox({ target_profile: 'ctf-rev-pwn', reason: '...' }) first to enable Ghidra Headless.`,
                  },
                ],
                details: { exitCode: 1, timedOut: false, cached: false },
                isError: true,
              };
            }
            const normalized = normalizeGhidraItems(params);
            if (!normalized.items) {
              return {
                content: [{ type: "text", text: normalized.error ?? "ERROR: Invalid ghidra_decompile parameters." }],
                details: { exitCode: 1, timedOut: false, cached: false },
                isError: true,
              };
            }
            const binaryPath = normalizeBinaryPath(params.binary_path);
            const batchKey = `${ctx.sandbox.containerId}::${binaryPath}`;

            return new Promise<GhidraToolResult>((resolveCaller) => {
              let batch = pendingGhidraBatches.get(batchKey);
              if (!batch) {
                const timer = setTimeout(() => {
                  void flushGhidraBatch(batchKey);
                }, GHIDRA_COALESCE_WINDOW_MS);
                timer.unref?.();
                batch = { binaryPath, callers: [], timer };
                pendingGhidraBatches.set(batchKey, batch);
              }
              batch.callers.push({ items: normalized.items!, resolve: resolveCaller, signal });

              const queuedUnique = new Set<string>();
              for (const c of batch.callers) {
                for (const it of c.items) queuedUnique.add(it.key);
              }
              if (queuedUnique.size >= GHIDRA_MAX_BATCH_QUERIES) {
                void flushGhidraBatch(batchKey);
              }
            });
          },
        }),
      );

      pi.registerTool(
        defineTool({
          name: "gdb_probe",
          label: "Deterministic GDB crash triage & breakpoint probe",
          description:
            "Run a binary non-interactively under `gdb -nx -batch` (~1s) to inspect exact cyclic crash offsets, PIE/libc/ld/heap/stack base addresses, `rsp % 16` stack alignment, stack annotations, disassembly, custom inspect commands, OR multi-hit dynamic function/breakpoint tracing (`action='trace'` with `max_hits`, `ignore_hits`, `start_after_bp`, `start_after_hits`, `start_after_cond`, `bp_cond`, `trace_cmds`, `log_return`, `ret_cmds`, `skip_loader`, `dedup`, and automatic soft-deadline flushing). " +
            "Automatically runs `/tmp/pwn_env/<bin>` when Phase 0 staged bundled libc/ld (set use_pwn_env=false to override). " +
            "Breakpoints accept symbol names (e.g. 'main', 'memcmp'), absolute `*0x...`, PIE-relative `*+0x1234`, or Ghidra synthetic names (`FUN_<hex>`). By default `skip_loader=true` advances past ld.so startup to AT_ENTRY and filters dynamic-linker hits.",
          promptSnippet:
            "Deterministic GDB crash triage, breakpoint inspection, and multi-hit dynamic function/loop tracing (`action='trace'`, `max_hits`, `ignore_hits`, `start_after_bp`, `start_after_hits`, `start_after_cond`, `bp_cond`, `trace_cmds`, `log_return`, `ret_cmds`, `skip_loader`, `dedup`)",
          parameters: Type.Object({
            binary_path: Type.String({ minLength: 1, description: "Path to ELF binary inside container, e.g. /work/vuln" }),
            action: Type.Optional(
              Type.Union([
                Type.Literal("crash_triage"),
                Type.Literal("breakpoints"),
                Type.Literal("trace"),
                Type.Literal("script"),
              ]),
            ),
            cyclic_len: Type.Optional(
              Type.Number({ minimum: 8, maximum: 16384, description: "Auto-generate a cyclic De Bruijn stdin pattern of this length and resolve exact crash register/stack offsets" }),
            ),
            stdin_text: Type.Optional(Type.String({ description: "UTF-8 stdin text to feed to the binary" })),
            stdin_b64: Type.Optional(Type.String({ description: "Base64-encoded raw binary stdin payload" })),
            stdin_file: Type.Optional(Type.String({ description: "Path to file inside container to pass as stdin" })),
            args: Type.Optional(Type.Array(Type.String(), { maxItems: 16 })),
            env: Type.Optional(Type.Record(Type.String(), Type.String())),
            breakpoints: Type.Optional(
              Type.Array(Type.String({ minLength: 1 }), {
                maxItems: 8,
                description: "Breakpoints: symbol name (e.g. 'main', 'memcmp'), absolute ('*0x401234'), PIE-relative ('*+0x1234'), or Ghidra synthetic ('FUN_00401234')",
              }),
            ),
            inspect_cmds: Type.Optional(
              Type.Array(Type.String({ minLength: 1 }), {
                maxItems: 10,
                description: "Extra GDB commands to run at stop (e.g. ['x/16gx $rsp', 'x/s $rdi'])",
              }),
            ),
            max_hits: Type.Optional(
              Type.Number({
                minimum: 1,
                maximum: 500,
                description: "For action='trace' (or multi-hit breakpoints): max breakpoint hits to record before stopping cleanly (default 1; e.g. 100)",
              }),
            ),
            ignore_hits: Type.Optional(
              Type.Number({
                minimum: 0,
                maximum: 5000,
                description: "For action='trace': skip the first N hits of target breakpoints before recording (avoids saturating max_hits during initialization loops)",
              }),
            ),
            start_after_bp: Type.Optional(
              Type.String({
                minLength: 1,
                description: "Optional trigger breakpoint (e.g. '*0x...' from ghidra_decompile overview `I/O sites [@0x...]`, 'FUN_<hex>', 'getline', 'fgets', 'read') that must fire BEFORE target `breakpoints` are armed (fails fast with symbol suggestions if unbound; prefer exact I/O call-site VAs when generic symbols also fire during file loading)",
              }),
            ),
            start_after_hits: Type.Optional(
              Type.Number({
                minimum: 1,
                maximum: 5000,
                description: "Wait for the Nth hit of `start_after_bp` before arming target breakpoints (default 1 — use e.g. to skip N file-loading calls before user input)",
              }),
            ),
            start_after_cond: Type.Optional(
              Type.String({
                minLength: 1,
                description: "Optional GDB breakpoint condition on `start_after_bp` (e.g. '$rdi == 0' for fd=stdin)",
              }),
            ),
            bp_cond: Type.Optional(
              Type.String({
                minLength: 1,
                description: "Optional GDB breakpoint condition applied to target `breakpoints` (e.g. '$rdi != $rsi' or '*(char*)$rsi == 0x66')",
              }),
            ),
            trace_cmds: Type.Optional(
              Type.Array(Type.String({ minLength: 1 }), {
                maxItems: 6,
                description: "Concise GDB commands/expressions evaluated on every trace hit (e.g. ['x/s $rdi', 'x/s $rsi', 'p/x $rax'])",
              }),
            ),
            log_return: Type.Optional(
              Type.Boolean({
                description: "For action='trace': also capture each traced function's return value ($rax/$eax/$x0) via lightweight return-address breakpoint",
              }),
            ),
            ret_cmds: Type.Optional(
              Type.Array(Type.String({ minLength: 1 }), {
                maxItems: 4,
                description: "For action='trace': GDB commands evaluated at callee return (entry arg registers saved in $__arg0..$__arg3 — ideal for inspecting C++ sret / std::string / out-buffers like ['x/s *(char**)$__arg0'])",
              }),
            ),
            skip_loader: Type.Optional(
              Type.Boolean({
                description: "Default true: advance past ld.so startup to program AT_ENTRY before installing breakpoints and skip dynamic-linker internal hits so libc breakpoints (e.g. memcmp/strcmp) only trace program execution",
              }),
            ),
            dedup: Type.Optional(
              Type.Boolean({
                description: "For action='trace': collapse identical hit records with counts ([xN]) so tight loops stay compact (default true for trace)",
              }),
            ),
            use_pwn_env: Type.Optional(
              Type.Boolean({ description: "Default true: auto-use patched /tmp/pwn_env/<bin> for target glibc/ld parity when present" }),
            ),
            timeout_sec: Type.Optional(Type.Number({ minimum: 3, maximum: 45 })),
          }),
          execute: async (_id, params, signal) => {
            const staged = await ensureGdbProbeStaged(ctx.sandbox);
            if (!staged) {
              return {
                content: [{ type: "text", text: "ERROR: Failed to stage gdb_probe.py into container." }],
                details: { exitCode: 1, timedOut: false },
                isError: true,
              };
            }
            const payloadB64 = Buffer.from(JSON.stringify(params), "utf8").toString("base64");
            const timeoutMs = ((params.timeout_sec ?? (params.action === "trace" ? 20 : 12)) + 5) * 1000;
            const res = await ctx.sandbox.exec(
              `python3 ${shellQuote(GDB_STAGE_PY)} --payload-b64 ${shellQuote(payloadB64)}`,
              { timeoutMs, maxOutputBytes: 24_576, signal },
            );
            const text = res.stdout.trim() || res.combined.trim() || "(empty gdb_probe output)";
            const failed = res.timedOut || (res.exitCode !== null && res.exitCode !== 0);
            return {
              content: [{ type: "text", text }],
              details: { exitCode: res.exitCode, timedOut: res.timedOut },
              ...(failed ? { isError: true } : {}),
            };
          },
        }),
      );
    }
  };
}
