import {
  defineTool,
  type ExtensionFactory,
} from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import type { CtfExtensionContext } from "./context.js";

/**
 * `ext-subagent-spawner` — Controlled context-isolated sub-agents with strict maxDepth = 1.
 * Sub-agents reuse the same container under `/work/.sub/<id>`, receive only verified
 * ground-truth slices from Memory Agent, log all tool traces to `tool_traces`, and never
 * mount `ext-subagent-spawner` or `submit_flag`.
 */
export function createSubagentSpawnerExtension(ctx: CtfExtensionContext): ExtensionFactory {
  return (pi) => {
    // Hard invariant: maxDepth = 1 (sub-agents NEVER get spawn_subagent)
    if ((ctx.depth ?? 0) >= 1) {
      return;
    }

    pi.registerTool(
      defineTool({
        name: "spawn_subagent",
        label: "Spawn isolated sub-agent",
        description:
          "Delegate a focused, self-contained sub-task (e.g. reverse engineering a helper binary, writing a crypto/Z3 script, parsing a large pcap/log) to a context-isolated sub-agent sharing this container under /work/.sub/<id>. Strictly maxDepth=1; returns concise findings and created script paths.",
        promptSnippet:
          "Delegate a focused heavy sub-task (reversing, crypto math, large file triage) to a context-isolated sub-agent",
        parameters: Type.Object({
          goal: Type.String({
            minLength: 8,
            description: "Clear, specific sub-task objective and expected output",
          }),
          context: Type.Optional(
            Type.String({
              maxLength: 2000,
              description: "Optional concise verified context (addresses, cookies, endpoints, constraints) to hand off to the sub-agent",
            }),
          ),
          working_subdir: Type.Optional(
            Type.String({
              description: "Optional subdirectory name inside /work/.sub/ for this sub-agent's scripts",
            }),
          ),
          files: Type.Optional(
            Type.Array(Type.String(), {
              description: "Optional relevant container file paths to point the sub-agent to",
            }),
          ),
          model_tier: Type.Optional(
            Type.Union([Type.Literal("fast"), Type.Literal("standard"), Type.Literal("frontier")], {
              description:
                "Model tier for the sub-agent (fast/standard recommended for focused parallel scripting, reversing, or log/file triage)",
            }),
          ),
          timeout_sec: Type.Optional(
            Type.Number({
              minimum: 15,
              maximum: 80,
              description: "Optional wall-clock timeout in seconds (clamped to <=25% of parent remaining time, default 45s)",
            }),
          ),
          max_cost_usd: Type.Optional(
            Type.Number({
              minimum: 0.02,
              maximum: 2.0,
              description: "Optional USD cost cap for this sub-agent (clamped to budget.subagentMaxCostUsd)",
            }),
          ),
        }),
        execute: async (_id, params, signal) => {
          if (!ctx.spawnSubagent) {
            return {
              content: [
                {
                  type: "text",
                  text: "UNAVAILABLE: Sub-agent spawner runtime is not attached in this session.",
                },
              ],
              details: { ok: false, code: "SPAWNER_UNAVAILABLE" } as unknown,
            };
          }

          if (ctx.shared.subagentCallsUsed >= ctx.budget.maxSubagentCalls) {
            return {
              content: [
                {
                  type: "text",
                  text: `REJECTED [SUBAGENT_LIMIT]: Reached maximum sub-agent calls (${ctx.budget.maxSubagentCalls}) for this worker.`,
                },
              ],
              details: { ok: false, code: "SUBAGENT_LIMIT" } as unknown,
            };
          }

          const currentCost = ctx.getCurrentCostUsd?.() ?? 0;
          const remainingBudget = Math.max(0, ctx.budget.maxCostUsd - currentCost);
          if (remainingBudget < 0.02) {
            return {
              content: [
                {
                  type: "text",
                  text: "REJECTED [BUDGET_LOW]: Remaining challenge USD budget is too low to spawn a sub-agent.",
                },
              ],
              details: { ok: false, code: "BUDGET_LOW" } as unknown,
            };
          }

          const cappedCost = Math.min(
            params.max_cost_usd ?? ctx.budget.subagentMaxCostUsd,
            ctx.budget.subagentMaxCostUsd,
            remainingBudget,
          );

          // Atomically reserve slot BEFORE awaiting so parallel tool calls in one turn cannot bypass maxSubagentCalls
          ctx.shared.subagentCallsUsed += 1;
          let result;
          try {
            result = await ctx.spawnSubagent({
              goal: params.goal,
              context: params.context,
              workingSubdir: params.working_subdir,
              files: params.files,
              modelTier: params.model_tier,
              timeoutSec: params.timeout_sec,
              maxCostUsd: cappedCost,
              signal,
            });
          } catch (err) {
            ctx.shared.subagentCallsUsed = Math.max(0, ctx.shared.subagentCallsUsed - 1);
            throw err;
          }

          // Refund slot if pre-flight skipped execution without running any turn/cost
          if (result.turns === 0 && result.costUsd === 0 && result.status === "aborted") {
            ctx.shared.subagentCallsUsed = Math.max(0, ctx.shared.subagentCallsUsed - 1);
          }

          const artifactLines =
            result.artifacts.length > 0
              ? `\nArtifacts created:\n${result.artifacts.map((a) => `- ${a}`).join("\n")}`
              : "";
          const traceLines =
            result.topTraces && result.topTraces.length > 0
              ? `\nKey traces (call read_trace(id) for exact bytes): ${result.topTraces
                  .map((t) => `#${t.traceId} (${t.toolName}, ${t.chars}c)`)
                  .join(", ")}`
              : "";

          return {
            content: [
              {
                type: "text",
                text:
                  `[Sub-Agent ${result.subWorkerId} | status=${result.status}${result.terminationReason && result.terminationReason !== "finished" ? ` (${result.terminationReason})` : ""} | turns=${result.turns} | cost=$${result.costUsd.toFixed(4)}]\n` +
                  `${result.summary}${artifactLines}${traceLines}`,
              },
            ],
            details: result as unknown,
          };
        },
      }),
    );
  };
}
