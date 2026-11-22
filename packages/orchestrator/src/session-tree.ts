import { existsSync } from "node:fs";
import { SessionManager, type SessionEntry, type SessionTreeNode } from "@earendil-works/pi-coding-agent";
import type {
  LiveStreamItem,
  Repositories,
  SessionTreeGraph,
  SessionTreeNodeKind,
  SessionTreeNodeView,
  WorkerSessionRecord,
} from "@claptheflag/core";

function summarizeMessageEntry(entry: SessionEntry): {
  kind: SessionTreeNodeKind;
  summary: string;
  toolNames?: string[];
  tokens?: number;
} {
  if (entry.type === "compaction") {
    return {
      kind: "compaction",
      summary: `Compaction (${entry.tokensBefore ?? 0} tok): ${String(entry.summary ?? "").slice(0, 120)}`,
      tokens: entry.tokensBefore,
    };
  }
  if (entry.type === "branch_summary") {
    return {
      kind: "branch_summary",
      summary: `Branch Summary: ${String(entry.summary ?? "").slice(0, 140)}`,
    };
  }
  if (entry.type === "model_change") {
    return {
      kind: "model_change",
      summary: `Model -> ${entry.provider}/${entry.modelId}`,
    };
  }
  if (entry.type === "custom") {
    const data = entry.data as { label?: string; summary?: string } | undefined;
    if (entry.customType === "ctf_checkpoint") {
      return {
        kind: "checkpoint",
        summary: data?.summary
          ? `${data.label ?? "checkpoint"}: ${String(data.summary).slice(0, 120)}`
          : data?.label ?? "checkpoint",
      };
    }
    return {
      kind: "other",
      summary: `Custom (${entry.customType})`,
    };
  }
  if (entry.type === "message") {
    const msg = entry.message as {
      role?: string;
      content?: unknown;
      toolName?: string;
      usage?: { totalTokens?: number; input?: number; output?: number };
    };
    const role = msg?.role ?? "other";
    const tokens =
      msg?.usage?.totalTokens ??
      ((msg?.usage?.input ?? 0) + (msg?.usage?.output ?? 0) || undefined);

    if (role === "assistant") {
      const textParts: string[] = [];
      const toolNames: string[] = [];
      if (Array.isArray(msg.content)) {
        for (const c of msg.content) {
          if (!c || typeof c !== "object") continue;
          const b = c as { type?: string; text?: string; name?: string; arguments?: Record<string, unknown> };
          if (b.type === "text" && b.text?.trim()) {
            textParts.push(b.text.trim());
          } else if (b.type === "toolCall" && b.name) {
            toolNames.push(b.name);
          }
        }
      } else if (typeof msg.content === "string") {
        textParts.push(msg.content.trim());
      }
      const head =
        toolNames.length > 0
          ? `Call [${toolNames.join(", ")}]${textParts[0] ? ` — ${textParts[0].slice(0, 90)}` : ""}`
          : textParts[0]?.slice(0, 130) || "Assistant turn";
      return { kind: "assistant", summary: head, toolNames: toolNames.length ? toolNames : undefined, tokens };
    }

    if (role === "user") {
      let text = "";
      if (typeof msg.content === "string") text = msg.content;
      else if (Array.isArray(msg.content)) {
        text = msg.content
          .filter((c): c is { type?: string; text?: string } => Boolean(c && typeof c === "object"))
          .map((c) => c.text ?? "")
          .join(" ")
          .trim();
      }
      return { kind: "user", summary: text.slice(0, 120) || "User prompt" };
    }

    if (role === "toolResult") {
      return {
        kind: "tool_result",
        summary: `Result: ${msg.toolName ?? "tool"}`,
      };
    }

    return { kind: "other", summary: `${role} message` };
  }

  return { kind: "other", summary: entry.type };
}

/**
 * Reads a worker's full branching Session Tree from Pi's native JSONL session file,
 * enriched with SQLite `session_tree_nodes` markers (tainted dead-ends, stalled branches, checkpoints).
 * Falls back cleanly to SQLite `session_tree_nodes` when the JSONL file does not exist on disk.
 */
export function readWorkerSessionTree(
  worker: WorkerSessionRecord,
  repos: Repositories,
  opts?: { includeToolResults?: boolean },
): SessionTreeGraph {
  const dbNodes = repos.sessionTree.listByWorker(worker.id);
  const includeToolResults = opts?.includeToolResults ?? false;

  if (worker.piSessionFile && existsSync(worker.piSessionFile)) {
    try {
      const sm = SessionManager.open(worker.piSessionFile);
      const activeLeafId = sm.getLeafId() ?? worker.activeLeafId;
      const activeBranch = sm.getBranch(activeLeafId ?? undefined);
      const activePathSet = new Set(activeBranch.map((e) => e.id));
      const roots = sm.getTree();

      const outNodes: SessionTreeNodeView[] = [];
      const dbMarkByParent = new Map<string, typeof dbNodes>();
      for (const n of dbNodes) {
        if (n.entryType === "branch_mark" && n.parentNodeId) {
          const arr = dbMarkByParent.get(n.parentNodeId) ?? [];
          arr.push(n);
          dbMarkByParent.set(n.parentNodeId, arr);
        }
      }

      const visit = (node: SessionTreeNode, visibleParentId?: string) => {
        const entry = node.entry;
        // Skip internal noise entries (label, thinking_level_change, usage, system prompt) unless labeled
        const skipNoise =
          entry.type === "label" ||
          entry.type === "thinking_level_change" ||
          entry.type === "usage" ||
          entry.type === "session_info" ||
          (entry.type === "message" &&
            (entry.message as { role?: string })?.role === "system") ||
          (!includeToolResults &&
            entry.type === "message" &&
            (entry.message as { role?: string })?.role === "toolResult");

        if (skipNoise && !node.label) {
          for (const child of node.children) {
            visit(child, visibleParentId);
          }
          return;
        }

        const label = node.label ?? sm.getLabel(entry.id);
        const info = summarizeMessageEntry(entry);
        const isTainted = Boolean(label?.startsWith("tainted"));
        const isDeadEnd = Boolean(label?.startsWith("dead-end"));
        const isCheckpoint =
          info.kind === "checkpoint" || Boolean(label?.startsWith("checkpoint:"));

        let kind: SessionTreeNodeKind = info.kind;
        if (isTainted) kind = "tainted";
        else if (isDeadEnd) kind = "dead_end";
        else if (isCheckpoint) kind = "checkpoint";

        outNodes.push({
          id: entry.id,
          parentId: visibleParentId,
          kind,
          entryType: entry.type,
          label,
          summary: info.summary,
          timestamp: entry.timestamp,
          isActivePath: activePathSet.has(entry.id),
          isActiveLeaf: activeLeafId === entry.id,
          isTainted,
          isCheckpoint,
          toolNames: info.toolNames,
          tokens: info.tokens,
        });

        // Attach synthetic SQLite branch markers (tainted / dead-end) as child leaf indicators if present
        const extraMarks = dbMarkByParent.get(entry.id);
        if (extraMarks) {
          for (const m of extraMarks) {
            const markTainted = Boolean(m.label?.startsWith("tainted"));
            const markDeadEnd = Boolean(m.label?.startsWith("dead-end"));
            outNodes.push({
              id: m.nodeId,
              parentId: entry.id,
              kind: markTainted ? "tainted" : markDeadEnd ? "dead_end" : "checkpoint",
              entryType: m.entryType,
              label: m.label,
              summary: m.summary ?? m.label ?? "branch mark",
              timestamp: m.createdAt,
              isActivePath: false,
              isActiveLeaf: false,
              isTainted: markTainted,
              isCheckpoint: Boolean(m.label?.startsWith("checkpoint:")),
              tokens: m.tokens,
            });
          }
        }

        for (const child of node.children) {
          visit(child, entry.id);
        }
      };

      for (const root of roots) {
        visit(root, undefined);
      }

      if (outNodes.length > 0) {
        return {
          workerId: worker.id,
          role: worker.role,
          modelId: worker.modelId,
          status: worker.status,
          activeLeafId: activeLeafId ?? undefined,
          nodes: outNodes,
        };
      }
    } catch {
      // Fall back to SQLite nodes if JSONL cannot be parsed
    }
  }

  // Fallback reconstruction strictly from SQLite `session_tree_nodes`
  const nodes: SessionTreeNodeView[] = dbNodes.map((n, idx) => {
    const isTainted = Boolean(n.label?.startsWith("tainted"));
    const isDeadEnd = Boolean(n.label?.startsWith("dead-end"));
    const isCheckpoint = Boolean(n.label?.startsWith("checkpoint:"));
    const kind: SessionTreeNodeKind = isTainted
      ? "tainted"
      : isDeadEnd
        ? "dead_end"
        : isCheckpoint
          ? "checkpoint"
          : n.entryType === "compaction"
            ? "compaction"
            : "assistant";
    return {
      id: n.nodeId,
      parentId: n.parentNodeId ?? (idx > 0 ? dbNodes[idx - 1]!.nodeId : undefined),
      kind,
      entryType: n.entryType,
      label: n.label,
      summary: n.summary ?? n.label ?? n.entryType,
      timestamp: n.createdAt,
      isActivePath: !isTainted && !isDeadEnd,
      isActiveLeaf: worker.activeLeafId ? worker.activeLeafId === n.nodeId : idx === dbNodes.length - 1,
      isTainted,
      isCheckpoint,
      tokens: n.tokens,
    };
  });

  return {
    workerId: worker.id,
    role: worker.role,
    modelId: worker.modelId,
    status: worker.status,
    activeLeafId: worker.activeLeafId,
    nodes,
  };
}

/**
 * Reconstructs a chronological stream of tool traces, guardrails, memory audit events,
 * and assistant messages for any job (works for both active and historical completed jobs).
 */
export function buildJobStreamHistory(jobId: string, repos: Repositories, limit = 250): LiveStreamItem[] {
  const workers = repos.workers.listByJob(jobId);
  const roleByWorker = new Map(workers.map((w) => [w.id, w.role]));
  const items: LiveStreamItem[] = [];

  // 1. Tool execution traces
  const traces = repos.toolTraces.listByJob(jobId, limit);
  for (const t of traces) {
    let argsPreview = t.argsJson;
    try {
      const parsed = JSON.parse(t.argsJson) as Record<string, unknown>;
      if (t.toolName === "bash" && typeof parsed.command === "string") {
        argsPreview = parsed.command;
      } else if (typeof parsed.path === "string") {
        argsPreview = parsed.path;
      } else if (typeof parsed.question === "string") {
        argsPreview = parsed.question;
      }
    } catch {
      // keep raw
    }
    items.push({
      id: `trace_${t.id}`,
      jobId,
      workerId: t.workerId,
      role: roleByWorker.get(t.workerId),
      kind: "tool_result",
      title: `${t.toolName} (${t.exitCode === 0 || t.exitCode === undefined ? "ok" : `exit ${t.exitCode}`})`,
      body: `$ ${argsPreview.slice(0, 220)}\n${t.rawOutput.slice(0, 500)}`,
      traceId: t.id,
      injectionRisk: t.injectionRisk,
      metadata: {
        turnIndex: t.turnIndex,
        toolName: t.toolName,
        exitCode: t.exitCode,
        durationMs: t.durationMs,
        signalScore: t.signalScore,
      },
      createdAt: t.createdAt,
    });
  }

  // 2. Guardrail interceptions & rollbacks
  const guardrails = repos.guardrails.listByJob(jobId, 200);
  for (const g of guardrails) {
    items.push({
      id: `grd_${g.seq ?? g.createdAt}`,
      jobId,
      workerId: g.workerId,
      role: roleByWorker.get(g.workerId),
      kind: "guardrail",
      title: `[${g.severity.toUpperCase()}] ${g.category}`,
      body: g.summary,
      traceId: g.traceId,
      severity: g.severity,
      createdAt: g.createdAt,
    });
  }

  // 3. Memory curation & audit trail
  const audits = repos.memory.listAuditsByJob(jobId, 200);
  for (const a of audits) {
    items.push({
      id: `aud_${a.seq ?? a.createdAt}`,
      jobId,
      workerId: "memory_curator",
      role: "memory_curator",
      kind: "memory",
      title: `Memory ${a.action} (${a.actor})`,
      body: a.detailJson.slice(0, 400),
      metadata: { targetLedgerId: a.targetLedgerId, action: a.action, actor: a.actor },
      createdAt: a.createdAt,
    });
  }

  // 4. Assistant prose from Pi JSONL files (concise reasoning blocks)
  for (const w of workers) {
    if (!w.piSessionFile || !existsSync(w.piSessionFile)) continue;
    try {
      const sm = SessionManager.open(w.piSessionFile);
      for (const entry of sm.getEntries()) {
        if (entry.type !== "message") continue;
        const msg = entry.message as { role?: string; content?: unknown };
        if (msg.role !== "assistant") continue;
        const texts: string[] = [];
        const toolNames: string[] = [];
        if (Array.isArray(msg.content)) {
          for (const block of msg.content) {
            if (!block || typeof block !== "object") continue;
            const b = block as { type?: string; text?: string; name?: string };
            if (b.type === "text" && b.text?.trim()) texts.push(b.text.trim());
            else if (b.type === "toolCall" && b.name) toolNames.push(b.name);
          }
        }
        if (texts.length === 0) continue;
        items.push({
          id: `msg_${w.id}_${entry.id}`,
          jobId,
          workerId: w.id,
          role: w.role,
          kind: "assistant",
          title: toolNames.length > 0 ? `Assistant → ${toolNames.join(", ")}` : "Assistant",
          body: texts.join("\n").slice(0, 1200),
          metadata: { entryId: entry.id, toolNames, modelId: w.modelId },
          createdAt: entry.timestamp,
        });
      }
    } catch {
      // non-fatal
    }
  }

  items.sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  return items.slice(-limit);
}
