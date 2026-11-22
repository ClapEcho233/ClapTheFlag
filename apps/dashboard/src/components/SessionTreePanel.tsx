import { useMemo, useState } from "react";
import {
  Bookmark,
  GitBranch,
  Layers,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  XCircle,
} from "lucide-react";
import { api } from "../api.js";
import type { SessionTreeGraph, SessionTreeNodeView } from "../types.js";

interface SessionTreePanelProps {
  jobId: string;
  isActive: boolean;
  trees: SessionTreeGraph[];
  onRefresh: () => void;
}

interface PositionedNode {
  node: SessionTreeNodeView;
  x: number;
  y: number;
  col: number;
  row: number;
}

function layoutTree(nodes: SessionTreeNodeView[]): {
  positioned: PositionedNode[];
  edges: Array<{ from: PositionedNode; to: PositionedNode; isActive: boolean; isTainted: boolean }>;
  width: number;
  height: number;
} {
  if (nodes.length === 0) return { positioned: [], edges: [], width: 400, height: 180 };

  const byId = new Map(nodes.map((n) => [n.id, n]));
  const childrenMap = new Map<string, SessionTreeNodeView[]>();
  const roots: SessionTreeNodeView[] = [];

  for (const n of nodes) {
    if (n.parentId && byId.has(n.parentId)) {
      const list = childrenMap.get(n.parentId) ?? [];
      list.push(n);
      childrenMap.set(n.parentId, list);
    } else {
      roots.push(n);
    }
  }

  // Put active-path children first so the primary path stays cleanly on column 0
  for (const list of childrenMap.values()) {
    list.sort((a, b) => Number(b.isActivePath) - Number(a.isActivePath));
  }

  const colW = 240;
  const rowH = 74;
  const padX = 24;
  const padY = 24;

  const positionedMap = new Map<string, PositionedNode>();
  let maxColUsed = 0;
  let maxRowUsed = 0;
  let nextBranchCol = 0;

  const dfs = (node: SessionTreeNodeView, col: number, row: number): number => {
    maxColUsed = Math.max(maxColUsed, col);
    maxRowUsed = Math.max(maxRowUsed, row);
    positionedMap.set(node.id, {
      node,
      col,
      row,
      x: padX + col * colW,
      y: padY + row * rowH,
    });

    const kids = childrenMap.get(node.id) ?? [];
    if (kids.length === 0) return row;

    let deepest = row;
    kids.forEach((child, idx) => {
      const childCol = idx === 0 ? col : ++nextBranchCol;
      const d = dfs(child, childCol, row + 1);
      deepest = Math.max(deepest, d);
    });
    return deepest;
  };

  let curRow = 0;
  for (const r of roots) {
    curRow = dfs(r, nextBranchCol, curRow) + 1;
  }

  const positioned = [...positionedMap.values()];
  const edges: Array<{ from: PositionedNode; to: PositionedNode; isActive: boolean; isTainted: boolean }> = [];
  for (const p of positioned) {
    if (p.node.parentId) {
      const parent = positionedMap.get(p.node.parentId);
      if (parent) {
        edges.push({
          from: parent,
          to: p,
          isActive: parent.node.isActivePath && p.node.isActivePath,
          isTainted: p.node.isTainted,
        });
      }
    }
  }

  return {
    positioned,
    edges,
    width: Math.max(520, padX * 2 + (maxColUsed + 1) * colW),
    height: Math.max(220, padY * 2 + (maxRowUsed + 1) * rowH),
  };
}

function nodeStyles(n: SessionTreeNodeView, selected: boolean): string {
  const ring = selected ? "ring-2 ring-cyan-400" : "";
  if (n.isTainted) {
    return `border-rose-500/70 bg-rose-950/50 text-rose-100 ${ring}`;
  }
  if (n.kind === "dead_end") {
    return `border-amber-500/60 bg-amber-950/35 text-amber-100 ${ring}`;
  }
  if (n.isCheckpoint) {
    return `border-cyan-500/70 bg-cyan-950/40 text-cyan-100 ${ring}`;
  }
  if (n.kind === "compaction" || n.kind === "branch_summary") {
    return `border-violet-500/60 bg-violet-950/40 text-violet-100 ${ring}`;
  }
  if (n.isActiveLeaf) {
    return `border-emerald-400 bg-emerald-950/40 text-emerald-100 ${ring}`;
  }
  if (n.isActivePath) {
    return `border-zinc-700 bg-zinc-900/90 text-zinc-200 ${ring}`;
  }
  return `border-zinc-800 bg-zinc-900/45 text-zinc-400 ${ring}`;
}

export function SessionTreePanel({
  jobId,
  isActive,
  trees,
  onRefresh,
}: SessionTreePanelProps) {
  const [selectedWorkerIdx, setSelectedWorkerIdx] = useState(0);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [guidance, setGuidance] = useState("");
  const [branching, setBranching] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  const activeTree = trees[selectedWorkerIdx] ?? trees[0];
  const layout = useMemo(() => layoutTree(activeTree?.nodes ?? []), [activeTree]);

  const selectedNode = useMemo(
    () => activeTree?.nodes.find((n) => n.id === selectedNodeId) ?? null,
    [activeTree, selectedNodeId],
  );

  const handleBranchRetry = async () => {
    if (!activeTree || !selectedNode) return;
    setBranching(true);
    setFeedback(null);
    try {
      await api.branchRetry(jobId, selectedNode.id, guidance.trim() || undefined, activeTree.workerId);
      setFeedback(`Clean-room branch & retry queued from node ${selectedNode.id}.`);
      setGuidance("");
      onRefresh();
    } catch (e) {
      setFeedback(`Error: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBranching(false);
    }
  };

  if (trees.length === 0) {
    return (
      <div className="p-8 text-center text-xs text-zinc-500">
        No Pi Session Tree entries recorded for this job yet.
      </div>
    );
  }

  return (
    <div className="flex flex-col h-full min-h-0">
      {/* Worker selector & Legend */}
      <div className="px-3 py-2 border-b border-zinc-800 flex flex-wrap items-center justify-between gap-2 bg-zinc-900/40">
        <div className="flex items-center gap-1.5 flex-wrap">
          {trees.map((t, i) => (
            <button
              key={t.workerId}
              type="button"
              onClick={() => {
                setSelectedWorkerIdx(i);
                setSelectedNodeId(null);
              }}
              className={`px-2.5 py-1 rounded text-[11px] font-mono border cursor-pointer ${
                i === selectedWorkerIdx
                  ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                  : "border-zinc-800 bg-zinc-900 text-zinc-400 hover:text-zinc-200"
              }`}
            >
              {t.role}:{t.workerId.slice(-8)} ({t.nodes.length})
            </button>
          ))}
        </div>

        <div className="flex items-center gap-3 text-[10px] font-mono text-zinc-400">
          <span className="inline-flex items-center gap-1">
            <span className="w-2 h-2 rounded-full bg-cyan-400" /> Checkpoint
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="w-2 h-2 rounded-full bg-violet-400" /> Compaction
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="w-2 h-2 rounded-full bg-amber-400" /> Stalled Branch
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="w-2 h-2 rounded-full bg-rose-500" /> Tainted Rollback
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="w-2 h-2 rounded-full bg-emerald-400" /> Active Leaf
          </span>
          <button
            type="button"
            onClick={onRefresh}
            className="p-1 rounded hover:bg-zinc-800 text-zinc-400 hover:text-zinc-200 cursor-pointer"
            title="Refresh Session Tree"
          >
            <RefreshCw className="w-3 h-3" />
          </button>
        </div>
      </div>

      {/* Tree Canvas */}
      <div className="flex-1 overflow-auto p-3 bg-zinc-950/60">
        <div className="relative" style={{ width: layout.width, height: layout.height }}>
          <svg
            width={layout.width}
            height={layout.height}
            className="absolute inset-0 pointer-events-none"
          >
            {layout.edges.map((e, idx) => {
              const x1 = e.from.x + 105;
              const y1 = e.from.y + 52;
              const x2 = e.to.x + 105;
              const y2 = e.to.y;
              const midY = (y1 + y2) / 2;
              const d = `M ${x1} ${y1} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${y2}`;
              const stroke = e.isTainted
                ? "#f43f5e"
                : e.isActive
                  ? "#10b981"
                  : "#3f3f46";
              return (
                <path
                  key={idx}
                  d={d}
                  fill="none"
                  stroke={stroke}
                  strokeWidth={e.isActive || e.isTainted ? 2 : 1.25}
                  strokeDasharray={e.isTainted ? "4 3" : undefined}
                />
              );
            })}
          </svg>

          {layout.positioned.map(({ node, x, y }) => {
            const isSel = selectedNodeId === node.id;
            return (
              <button
                key={node.id}
                type="button"
                onClick={() => setSelectedNodeId(node.id)}
                style={{ left: x, top: y, width: 210, height: 54 }}
                className={`absolute rounded-lg border px-2.5 py-1.5 text-left transition-all hover:brightness-110 cursor-pointer overflow-hidden ${nodeStyles(
                  node,
                  isSel,
                )}`}
              >
                <div className="flex items-center justify-between gap-1 text-[10px] font-mono">
                  <span className="inline-flex items-center gap-1 truncate font-semibold">
                    {node.isTainted ? (
                      <ShieldAlert className="w-3 h-3 text-rose-400 shrink-0" />
                    ) : node.kind === "dead_end" ? (
                      <XCircle className="w-3 h-3 text-amber-400 shrink-0" />
                    ) : node.isCheckpoint ? (
                      <Bookmark className="w-3 h-3 text-cyan-400 shrink-0" />
                    ) : node.kind === "compaction" ? (
                      <Layers className="w-3 h-3 text-violet-400 shrink-0" />
                    ) : node.isActiveLeaf ? (
                      <Sparkles className="w-3 h-3 text-emerald-400 shrink-0" />
                    ) : (
                      <GitBranch className="w-3 h-3 text-zinc-500 shrink-0" />
                    )}
                    <span className="truncate">{node.label || node.kind}</span>
                  </span>
                  <span className="text-zinc-500 shrink-0">{node.id.slice(0, 6)}</span>
                </div>
                <div className="text-[11px] truncate opacity-85 mt-0.5">{node.summary}</div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Selected Node Detail & One-Click Branch & Retry */}
      {selectedNode && (
        <div className="p-3 border-t border-zinc-800 bg-zinc-900/80 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <span className="font-mono text-xs font-semibold text-zinc-100">
                Node {selectedNode.id}
              </span>
              {selectedNode.label && (
                <span className="px-1.5 py-0.5 rounded bg-zinc-800 text-cyan-300 font-mono text-[10px]">
                  {selectedNode.label}
                </span>
              )}
              <span className="text-[11px] font-mono text-zinc-400">
                {selectedNode.kind} · {selectedNode.entryType}
              </span>
            </div>
            <button
              type="button"
              onClick={() => setSelectedNodeId(null)}
              className="text-[11px] text-zinc-500 hover:text-zinc-200 cursor-pointer"
            >
              Close
            </button>
          </div>
          <p className="text-xs text-zinc-300 break-words">{selectedNode.summary}</p>

          {isActive && !selectedNode.isTainted && (
            <div className="flex items-center gap-2 pt-1">
              <input
                type="text"
                value={guidance}
                onChange={(e) => setGuidance(e.target.value)}
                placeholder="Optional clean-room retry guidance for new branch..."
                className="flex-1 rounded-md bg-zinc-950 border border-zinc-700 px-2.5 py-1.5 text-xs text-zinc-200 placeholder:text-zinc-500 focus:outline-none focus:border-cyan-500"
              />
              <button
                type="button"
                disabled={branching}
                onClick={handleBranchRetry}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/50 text-cyan-200 text-xs font-medium cursor-pointer disabled:opacity-50"
              >
                <GitBranch className="w-3.5 h-3.5" />
                {branching ? "Branching…" : "Branch & Retry Here"}
              </button>
            </div>
          )}
          {!isActive && (
            <div className="text-[11px] text-zinc-500">
              Historical job — Session Tree is read-only. Use &quot;Restart&quot; above to run a new solve.
            </div>
          )}
          {feedback && <div className="text-[11px] text-cyan-300 font-mono">{feedback}</div>}
        </div>
      )}
    </div>
  );
}
