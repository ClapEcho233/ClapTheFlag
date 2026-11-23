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

/**
 * `ext-ctf-aci` — Objective CTF tool mechanics (zero prescriptive solving playbooks):
 * - Always mounted: tmux interactive TTY (`tty_open`, `tty_send`, `tty_read`, `tty_close`)
 * - Mounted when CVE KB is attached: `search_cve`
 * - Conditionally mounted per image profile:
 *   - `ctf-web`: `browser_eval` (Playwright with standard desktop UA & throttling)
 *   - `ctf-rev-pwn`: `ghidra_decompile` (cached Ghidra Headless decompiler & xrefs)
 */
export function createCtfAciExtension(ctx: CtfExtensionContext): ExtensionFactory {
  // Serialize concurrent ghidra_decompile calls targeting the same binary so Ghidra Headless
  // never crashes with `ghidra.framework.store.LockException: Unable to lock project!`.
  // Also cache successful decompile/list/xref responses per (binary, action, target, limit)
  // so repeat queries (e.g. after branch/compaction) return in 0ms without another 4s JVM cold-start.
  const ghidraLocks = new Map<string, Promise<unknown>>();
  const ghidraCache = new Map<string, { text: string; exitCode: number | null }>();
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
          const output = await ctx.sandbox.ttyOpen(params.name, params.command);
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
          "Send text or a control key to an active tty_open session and return the updated terminal screen.",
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
            ]),
          ),
          waitMs: Type.Optional(Type.Number({ minimum: 100, maximum: 10_000 })),
          lines: Type.Optional(Type.Number({ minimum: 10, maximum: 400 })),
        }),
        execute: async (_id, params) => {
          const output = await ctx.sandbox.ttySend(params.name, params.input ?? "", {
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
          const output = await ctx.sandbox.ttyRead(params.name, params.lines);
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
          await ctx.sandbox.ttyClose(params.name);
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
            js: Type.Optional(Type.String({ description: "Optional JavaScript expression/function body to evaluate in page context" })),
            actions: Type.Optional(
              Type.Array(
                Type.Object({
                  type: Type.Union([
                    Type.Literal("click"),
                    Type.Literal("fill"),
                    Type.Literal("wait"),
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
          execute: async (_id, params) => {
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
            const payloadB64 = Buffer.from(JSON.stringify(params), "utf8").toString("base64");
            const timeoutMs = ((params.timeout_sec ?? 25) + 5) * 1000;
            const res = await ctx.sandbox.exec(
              `if [ ! -f /opt/claptheflag/browser_eval.py ]; then echo "ERROR: /opt/claptheflag/browser_eval.py missing in container"; exit 1; fi; ` +
                `python3 /opt/claptheflag/browser_eval.py --payload-b64 ${shellQuote(payloadB64)}`,
              { timeoutMs, maxOutputBytes: 32_768 },
            );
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

    // Conditionally mounted for ctf-rev-pwn (or dynamically enabled after upgrade_sandbox): Cached Ghidra Headless decompiler
    if (ctx.sandbox.imageProfile === "ctf-rev-pwn" || Boolean(ctx.upgradeSandbox)) {
      pi.registerTool(
        defineTool({
          name: "ghidra_decompile",
          label: "Decompile binary via cached Ghidra Headless",
          description:
            "Analyze and decompile an ELF/PE binary using cached Ghidra Headless. Supports listing functions, decompiling a function by name or hex address into pseudo-C, and querying cross-references.",
          promptSnippet: "List functions, decompile to pseudo-C, or inspect xrefs using cached Ghidra Headless",
          parameters: Type.Object({
            binary_path: Type.String({ minLength: 1, description: "Path to binary inside container, e.g. /work/chall" }),
            action: Type.Union([
              Type.Literal("list_functions"),
              Type.Literal("decompile"),
              Type.Literal("xrefs"),
            ]),
            target: Type.Optional(
              Type.String({ description: "Function name or hex address (required for 'decompile' and 'xrefs')" }),
            ),
            limit: Type.Optional(Type.Number({ minimum: 1, maximum: 200 })),
          }),
          execute: async (_id, params) => {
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
            const cacheKey = `${params.binary_path.trim()}|${params.action}|${params.target ?? ""}|${params.limit ?? ""}`;
            const cached = ghidraCache.get(cacheKey);
            if (cached) {
              return {
                content: [{ type: "text", text: cached.text }],
                details: { exitCode: cached.exitCode, timedOut: false, cached: true },
              };
            }
            return withBinaryLock(params.binary_path.trim(), async () => {
              const cachedAfterWait = ghidraCache.get(cacheKey);
              if (cachedAfterWait) {
                return {
                  content: [{ type: "text", text: cachedAfterWait.text }],
                  details: { exitCode: cachedAfterWait.exitCode, timedOut: false, cached: true },
                };
              }
              const args = [
                "python3 /opt/claptheflag/ghidra_decompile.py",
                `--binary ${shellQuote(params.binary_path)}`,
                `--action ${shellQuote(params.action)}`,
              ];
              if (params.target) args.push(`--target ${shellQuote(params.target)}`);
              if (params.limit) args.push(`--limit ${params.limit}`);

              const res = await ctx.sandbox.exec(
                `if [ ! -f /opt/claptheflag/ghidra_decompile.py ]; then echo "ERROR: /opt/claptheflag/ghidra_decompile.py missing in container"; exit 1; fi; ${args.join(" ")}`,
                { timeoutMs: 65_000, maxOutputBytes: 48_000 },
              );
              let text = res.stdout.trim() || res.combined.trim() || "(empty ghidra_decompile output)";
              const failed = res.timedOut || (res.exitCode !== null && res.exitCode !== 0);
              if (res.timedOut) {
                text +=
                  `\n[GHIDRA TIMEOUT after 65s] Binary '${params.binary_path}' is likely large or statically linked (e.g. Rust/Go). ` +
                  `Switch to fast native tools (objdump -d, readelf -s, nm, strings, radare2, or gdb -batch) instead of retrying Ghidra.`;
              } else if (!failed && text && text !== "(empty ghidra_decompile output)") {
                ghidraCache.set(cacheKey, { text, exitCode: res.exitCode });
              }
              return {
                content: [{ type: "text", text }],
                details: { exitCode: res.exitCode, timedOut: res.timedOut, cached: false },
                ...(failed ? { isError: true } : {}),
              };
            });
          },
        }),
      );
    }
  };
}
