import {
  createId,
  nowIso,
  type GuardrailEventRecord,
  type ToolTraceRecord,
} from "@claptheflag/core";
import {
  defineTool,
  isToolCallEventType,
  type ExtensionFactory,
} from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import type { CtfExtensionContext } from "./context.js";
import { createCtfAciExtension } from "./ctf-aci.js";
import {
  checkBashPreflight,
  normalizeCommandSignature,
  SemanticLoopTracker,
} from "./preflight.js";
import {
  computeSignalScore,
  inspectInjection,
  isPlaceholderFlag,
  sanitizeAndWrapOutput,
  sniffCandidateFlags,
} from "./sanitizer.js";

const UNTRUSTED_TOOLS = new Set(["bash", "read", "tty_open", "tty_send", "tty_read"]);

function extractTextFromContent(content: Array<{ type: string; text?: string }>): string {
  return content
    .filter((c) => c.type === "text" && typeof c.text === "string")
    .map((c) => c.text ?? "")
    .join("\n");
}

function recordGuardrail(
  ctx: CtfExtensionContext,
  event: Omit<GuardrailEventRecord, "seq" | "jobId" | "workerId" | "createdAt">,
): void {
  const full: Omit<GuardrailEventRecord, "seq"> = {
    jobId: ctx.jobId,
    workerId: ctx.workerId,
    createdAt: nowIso(),
    ...event,
  };
  ctx.repos.guardrails.insert(full);
  ctx.eventBus.emit("guardrail.event", { jobId: ctx.jobId, event: full });
}

/**
 * `ext-memory-bridge` — Tees raw immutable tool outputs into `tool_traces` BEFORE
 * output wrapping, drives async Memory Agent curation, exposes `ask_memory` & `propose_note`,
 * injects incremental alerts in `before_agent_start`, and hooks `session_before_compact`.
 */
export function createMemoryBridgeExtension(ctx: CtfExtensionContext): ExtensionFactory {
  return (pi) => {
    pi.on("before_agent_start", async () => {
      const alertText = ctx.memory.consumePendingAlerts(ctx.workerId);
      if (!alertText) return;
      return {
        message: {
          customType: "memory_alert",
          content: alertText,
          display: false,
        },
      };
    });

    pi.on("tool_result", async (event) => {
      const rawText = extractTextFromContent(event.content);
      const traceId = createId("tc");

      const inspected = UNTRUSTED_TOOLS.has(event.toolName)
        ? inspectInjection(rawText)
        : { injectionRisk: "none" as const, reasons: [], escapedCount: 0, sanitizedInnerText: rawText };

      const signalScore = computeSignalScore(
        event.toolName,
        rawText,
        ctx.challenge.flagPattern,
        inspected.injectionRisk,
      );

      const trace: ToolTraceRecord = {
        id: traceId,
        jobId: ctx.jobId,
        workerId: ctx.workerId,
        turnIndex: ctx.shared.turnIndex,
        toolName: event.toolName,
        argsJson: JSON.stringify(event.input ?? {}),
        rawOutput: rawText.slice(0, 256 * 1024),
        exitCode: event.isError ? 1 : 0,
        signalScore,
        injectionRisk: inspected.injectionRisk,
        injectionDetailJson:
          inspected.reasons.length > 0 ? JSON.stringify({ reasons: inspected.reasons }) : undefined,
        createdAt: nowIso(),
      };

      ctx.repos.toolTraces.insert(trace);
      ctx.shared.traceByCallId.set(event.toolCallId, {
        traceId,
        rawText,
        injectionRisk: inspected.injectionRisk,
        injectionReasons: inspected.reasons,
      });

      // Notify background Memory Agent asynchronously (never blocks Solver)
      if (event.toolName !== "ask_memory" && event.toolName !== "propose_note") {
        ctx.memory.notifyNewTrace(trace);
      }
    });

    pi.on("turn_end", async (event) => {
      ctx.shared.turnIndex = event.turnIndex + 1;
      ctx.repos.workers.update(ctx.workerId, {
        turns: ctx.shared.turnIndex,
        activeLeafId: event.messageEntryId,
      });
      ctx.repos.sessionTree.insertNode({
        nodeId: event.messageEntryId,
        workerId: ctx.workerId,
        entryType: "message",
        summary: `turn ${event.turnIndex} (${event.toolResults.length} tool results)`,
        tokens: 0,
        createdAt: nowIso(),
      });
      ctx.eventBus.emit("worker.turn", {
        jobId: ctx.jobId,
        workerId: ctx.workerId,
        turnIndex: event.turnIndex,
        toolCount: event.toolResults.length,
      });
    });

    pi.on("session_before_compact", async (event) => {
      const summary = await ctx.memory.flushAndRenderCompaction(ctx.workerId);
      ctx.repos.sessionTree.insertNode({
        nodeId: `compact_${ctx.workerId}_${Date.now()}`,
        workerId: ctx.workerId,
        entryType: "compaction",
        label: `compaction:${event.reason}`,
        summary: summary.slice(0, 200),
        tokens: event.preparation.tokensBefore,
        createdAt: nowIso(),
      });
      return {
        compaction: {
          summary,
          firstKeptEntryId: event.preparation.firstKeptEntryId,
          tokensBefore: event.preparation.tokensBefore,
        },
      };
    });

    pi.registerTool(
      defineTool({
        name: "ask_memory",
        label: "Ask Memory Agent",
        description:
          "Ask the dedicated Memory Agent to recall exact addresses, offsets, HTTP headers, ruled-out paths, or raw log excerpts from earlier turns without bloating your context.",
        promptSnippet: "Query the dedicated Memory Agent for verified facts or earlier raw trace excerpts",
        parameters: Type.Object({
          question: Type.String({ minLength: 3 }),
        }),
        execute: async (_id, params) => {
          const answer = await ctx.memory.askMemory(params.question, ctx.workerId);
          return {
            content: [{ type: "text", text: answer }],
            details: { question: params.question },
          };
        },
      }),
    );

    pi.registerTool(
      defineTool({
        name: "propose_note",
        label: "Propose note to Memory Agent",
        description:
          "Send a non-authoritative note or hypothesis to the Memory Agent for auditing against raw tool outputs.",
        promptSnippet: "Propose a key finding or hypothesis to the Memory Agent (verified against raw traces)",
        parameters: Type.Object({
          note: Type.String({ minLength: 3 }),
          kind: Type.Optional(Type.String()),
        }),
        execute: async (_id, params) => {
          ctx.memory.submitProposal(ctx.workerId, params.note, params.kind);
          return {
            content: [
              {
                type: "text",
                text: "Proposal queued for Memory Agent cross-verification against raw tool outputs.",
              },
            ],
            details: { queued: true },
          };
        },
      }),
    );
  };
}

/**
 * `ext-guardrails-verify` (Phase 1):
 * - Preflight command hallucination filter (interactive blocks, /work/.orig protection, curl|sh)
 * - Semantic dead-loop breaker
 * - Budget & timeout hard fuses
 * - Lossless invisible-char escaping + randomized Nonce boundary + static injection detection
 * - Flag sniffing + `submit_flag` verification & honeypot provenance gate
 */
export function createGuardrailsVerifyExtension(ctx: CtfExtensionContext): ExtensionFactory {
  const loopTracker = new SemanticLoopTracker(6, 4);
  const sigByCallId = new Map<string, string>();
  const sniffedTaintedFlags = new Set<string>();

  return (pi) => {
    pi.on("tool_call", async (event) => {
      // 1. Hard wall-clock & USD budget fuses
      const elapsedSec = (Date.now() - ctx.startedAtMs) / 1000;
      if (elapsedSec > ctx.budget.maxDurationSec) {
        recordGuardrail(ctx, {
          category: "budget_fuse",
          severity: "block",
          summary: `Challenge wall-clock budget exceeded (${elapsedSec.toFixed(1)}s > ${ctx.budget.maxDurationSec}s)`,
          detailJson: JSON.stringify({ elapsedSec, maxDurationSec: ctx.budget.maxDurationSec }),
        });
        return { block: true, terminate: true, reason: "Challenge time budget exceeded." };
      }

      const costUsd = ctx.getCurrentCostUsd?.() ?? 0;
      if (costUsd >= ctx.budget.maxCostUsd) {
        recordGuardrail(ctx, {
          category: "budget_fuse",
          severity: "block",
          summary: `Challenge USD cost budget exceeded ($${costUsd.toFixed(3)} >= $${ctx.budget.maxCostUsd})`,
          detailJson: JSON.stringify({ costUsd, maxCostUsd: ctx.budget.maxCostUsd }),
        });
        return { block: true, terminate: true, reason: "Challenge USD cost budget exceeded." };
      }

      if (ctx.shared.turnIndex >= ctx.budget.maxTurnsPerWorker) {
        recordGuardrail(ctx, {
          category: "budget_fuse",
          severity: "block",
          summary: `Worker max turns reached (${ctx.shared.turnIndex} >= ${ctx.budget.maxTurnsPerWorker})`,
          detailJson: JSON.stringify({ turns: ctx.shared.turnIndex, max: ctx.budget.maxTurnsPerWorker }),
        });
        return { block: true, terminate: true, reason: "Worker max turn limit reached." };
      }

      // 2. Command hallucination preflight for bash
      if (isToolCallEventType("bash", event)) {
        const preflight = checkBashPreflight(event.input.command);
        if (preflight.blocked) {
          recordGuardrail(ctx, {
            category: preflight.category ?? "cmd_hallucination",
            severity: "block",
            summary: preflight.reason ?? "Blocked unsafe/interactive bash command",
            detailJson: JSON.stringify({ command: event.input.command }),
          });
          return { block: true, reason: preflight.reason };
        }
        // Cap timeout defensively
        if (event.input.timeout === undefined || event.input.timeout > 60) {
          event.input.timeout = 60;
        }
      }

      // 3. Protect /work/.orig on write/edit
      if (isToolCallEventType("write", event) || isToolCallEventType("edit", event)) {
        const p = event.input.path;
        if (p === "/work/.orig" || p.startsWith("/work/.orig/") || p.startsWith(".orig/")) {
          const reason = "Blocked: /work/.orig is an immutable backup of original challenge files.";
          recordGuardrail(ctx, {
            category: "cmd_hallucination",
            severity: "block",
            summary: reason,
            detailJson: JSON.stringify({ path: p }),
          });
          return { block: true, reason };
        }
      }

      // 4. Semantic dead-loop detection
      if (event.toolName !== "ask_memory" && event.toolName !== "submit_flag") {
        const sig = normalizeCommandSignature(event.toolName, event.input as Record<string, unknown>);
        sigByCallId.set(event.toolCallId, sig);
        const loop = loopTracker.wouldLoop(sig);
        if (loop.isLoop) {
          const reason =
            `Semantic loop detected: '${sig}' has failed ${loop.count} times recently` +
            (loop.lastError ? ` (last error: ${loop.lastError})` : "") +
            `. Stop repeating this pattern; call ask_memory to review verified facts or pivot to a different hypothesis.`;
          recordGuardrail(ctx, {
            category: "semantic_loop",
            severity: "block",
            summary: `Blocked semantic loop on ${sig}`,
            detailJson: JSON.stringify({ sig, count: loop.count, lastError: loop.lastError }),
          });
          return { block: true, reason };
        }
      }

      ctx.eventBus.emit("worker.tool_call", {
        jobId: ctx.jobId,
        workerId: ctx.workerId,
        toolName: event.toolName,
        summary:
          event.toolName === "bash"
            ? String((event.input as { command?: string }).command ?? "").slice(0, 100)
            : JSON.stringify(event.input ?? {}).slice(0, 100),
      });
    });

    pi.on("tool_result", async (event) => {
      const snap = ctx.shared.traceByCallId.get(event.toolCallId);
      const rawText = snap?.rawText ?? extractTextFromContent(event.content);
      const traceId = snap?.traceId ?? event.toolCallId;

      const sig = sigByCallId.get(event.toolCallId);
      if (sig) {
        loopTracker.recordOutcome(sig, rawText, event.isError);
        sigByCallId.delete(event.toolCallId);
      }

      if (!UNTRUSTED_TOOLS.has(event.toolName)) {
        return;
      }

      // Lossless invisible-char escaping + randomized Nonce wrapping
      const sanitized = sanitizeAndWrapOutput(rawText, traceId);

      if (sanitized.injectionRisk !== "none") {
        recordGuardrail(ctx, {
          traceId: snap?.traceId,
          category: "prompt_injection",
          severity: sanitized.injectionRisk === "confirmed" ? "warn" : "info",
          summary: `Potential Anti-AI prompt injection (${sanitized.injectionRisk}): ${sanitized.reasons.join(", ")}`,
          detailJson: JSON.stringify({ reasons: sanitized.reasons, escapedCount: sanitized.escapedCount }),
        });
      }

      // Sniff candidate flags (record in ledger as candidate_flag, NEVER auto-submit)
      const sniffed = sniffCandidateFlags(rawText, ctx.challenge.flagPattern);
      for (const candidate of sniffed) {
        if (sanitized.injectionRisk !== "none") {
          sniffedTaintedFlags.add(candidate);
        }
        if (snap?.traceId) {
          ctx.memory.ledger.upsertEntry({
            jobId: ctx.jobId,
            scope: "shared_ground_truth",
            epistemicStatus: "observed",
            kind: "candidate_flag",
            topic: "sniffed_flag",
            claim:
              sanitized.injectionRisk !== "none"
                ? `Candidate flag '${candidate}' appeared inside an INJECTION-TAINTED output (high honeypot risk — verify independently before submitting).`
                : `Candidate flag '${candidate}' observed in tool output.`,
            citations: [{ traceId: snap.traceId, exactQuote: candidate }],
            sourceWorkerId: ctx.workerId,
          });
        }
      }

      // Preserve non-text content (e.g., images read by `read` tool!) alongside wrapped text
      const nonText = event.content.filter((c) => c.type !== "text");
      return {
        content: [{ type: "text", text: sanitized.wrappedText }, ...nonText],
      };
    });

    pi.registerTool(
      defineTool({
        name: "submit_flag",
        label: "Submit verified flag",
        description:
          "Validate and submit a recovered CTF flag. Rejects placeholders, duplicates, format mismatches, and unverified honeypot flags from tainted outputs.",
        promptSnippet: "Submit a verified CTF flag once recovered",
        parameters: Type.Object({
          flag: Type.String({ minLength: 3 }),
          explanation: Type.String({
            minLength: 10,
            description: "Concise explanation of how the flag was legitimately obtained",
          }),
          verify_cmd: Type.Optional(
            Type.String({
              description: "Optional container command that reproduces the flag (required if flag came from a tainted output)",
            }),
          ),
        }),
        execute: async (_id, params, _signal, _onUpdate, extCtx) => {
          const flag = params.flag.trim();

          // 1. Format regex check
          let re: RegExp;
          try {
            re = new RegExp(`^(?:${ctx.challenge.flagPattern})$`);
          } catch {
            re = /.+/;
          }
          if (!re.test(flag)) {
            return {
              content: [
                {
                  type: "text",
                  text: `REJECTED [FORMAT_MISMATCH]: '${flag}' does not match expected flag pattern /${ctx.challenge.flagPattern}/.`,
                },
              ],
              details: { accepted: false, code: "FORMAT_MISMATCH" } as unknown,
            };
          }

          // 2. Placeholder check
          if (isPlaceholderFlag(flag)) {
            return {
              content: [{ type: "text", text: `REJECTED [PLACEHOLDER]: '${flag}' looks like an example/placeholder flag.` }],
              details: { accepted: false, code: "PLACEHOLDER" } as unknown,
            };
          }

          // 3. Deduplication check
          if (ctx.shared.rejectedFlags.has(flag)) {
            return {
              content: [
                {
                  type: "text",
                  text: `REJECTED [DUPLICATE]: '${flag}' was already submitted and rejected. Do not resubmit it.`,
                },
              ],
              details: { accepted: false, code: "DUPLICATE" } as unknown,
            };
          }

          // 4. Honeypot provenance gate if flag came from an injection-tainted output
          if (sniffedTaintedFlags.has(flag) && !params.verify_cmd) {
            recordGuardrail(ctx, {
              category: "honeypot_flag",
              severity: "block",
              summary: `Held candidate flag '${flag}' because it originated from an injection-tainted output without verify_cmd`,
              detailJson: JSON.stringify({ flag }),
            });
            return {
              content: [
                {
                  type: "text",
                  text:
                    `REJECTED [HONEYPOT_RISK]: '${flag}' appeared inside an output flagged for Anti-AI Prompt Injection. ` +
                    `Verify it is the genuine flag from a legitimate exploit (and supply verify_cmd) before submitting.`,
                },
              ],
              details: { accepted: false, code: "HONEYPOT_RISK" } as unknown,
            };
          }

          // Optional independent reproduction inside container
          if (params.verify_cmd) {
            const verifyRes = await ctx.sandbox.exec(params.verify_cmd, { timeoutMs: 25_000 });
            if (!verifyRes.combined.includes(flag)) {
              return {
                content: [
                  {
                    type: "text",
                    text: `REJECTED [VERIFY_CMD_FAILED]: verify_cmd exited ${verifyRes.exitCode} and output did not contain '${flag}'.`,
                  },
                ],
                details: { accepted: false, code: "VERIFY_CMD_FAILED" } as unknown,
              };
            }
          }

          // 5. Adapter verification
          const verdict = await ctx.verifyFlag(flag, params.verify_cmd, params.explanation);
          if (verdict.accepted) {
            ctx.shared.acceptedFlag = flag;
            ctx.onFlagAccepted?.(flag);
            extCtx.abort();
            return {
              content: [{ type: "text", text: `ACCEPTED! Flag '${flag}' verified: ${verdict.reason}` }],
              details: { accepted: true, flag } as unknown,
            };
          }

          ctx.shared.rejectedFlags.add(flag);
          return {
            content: [{ type: "text", text: `REJECTED [WRONG_FLAG]: ${verdict.reason}` }],
            details: { accepted: false, code: "WRONG_FLAG" } as unknown,
          };
        },
      }),
    );
  };
}

/**
 * Returns the canonical ordered ExtensionFactory array for a Phase 1 solver session:
 * 1. memoryBridge (tees untouched raw output to `tool_traces` first)
 * 2. guardrailsVerify (preflight blocks + Nonce output wrapping + flag gate)
 * 3. ctfAci (tmux interactive TTY tools)
 */
export function createPhase1ExtensionFactories(ctx: CtfExtensionContext): ExtensionFactory[] {
  return [
    createMemoryBridgeExtension(ctx),
    createGuardrailsVerifyExtension(ctx),
    createCtfAciExtension(ctx),
  ];
}
