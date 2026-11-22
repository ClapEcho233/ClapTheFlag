import {
  Activity,
  BarChart3,
  Bot,
  Cpu,
  Flag,
  PanelRightClose,
  PanelRightOpen,
  SearchCode,
  Wifi,
  WifiOff,
} from "lucide-react";
import type { CommanderMode } from "../types.js";

export type DashboardTab = "fleet" | "inspector" | "eval";

interface TopBarProps {
  activeTab: DashboardTab;
  onSelectTab: (tab: DashboardTab) => void;
  wsConnected: boolean;
  activeSandboxes: number;
  maxConcurrentSandboxes: number;
  sessionSpentUsd: number;
  globalMaxCostUsd: number;
  commanderOpen: boolean;
  onToggleCommander: () => void;
  commanderMode: CommanderMode;
  pendingApprovalCount: number;
  selectedJobName?: string;
}

export function TopBar({
  activeTab,
  onSelectTab,
  wsConnected,
  activeSandboxes,
  maxConcurrentSandboxes,
  sessionSpentUsd,
  globalMaxCostUsd,
  commanderOpen,
  onToggleCommander,
  commanderMode,
  pendingApprovalCount,
  selectedJobName,
}: TopBarProps) {
  const costRatio = globalMaxCostUsd > 0 ? Math.min(1, sessionSpentUsd / globalMaxCostUsd) : 0;
  const fuseBarColor =
    costRatio > 0.85 ? "bg-rose-500" : costRatio > 0.65 ? "bg-amber-400" : "bg-emerald-400";

  const tabs: Array<{ id: DashboardTab; label: string; icon: typeof Activity; sub?: string }> = [
    { id: "fleet", label: "Fleet Overview", icon: Activity },
    {
      id: "inspector",
      label: "Challenge Inspector",
      icon: SearchCode,
      sub: selectedJobName,
    },
    { id: "eval", label: "Eval Comparison", icon: BarChart3 },
  ];

  return (
    <header className="h-14 shrink-0 border-b border-zinc-800/90 bg-zinc-950/95 backdrop-blur px-4 flex items-center justify-between gap-4">
      <div className="flex items-center gap-3 xl:gap-5 min-w-0 flex-1 overflow-hidden">
        {/* Brand */}
        <div className="flex items-center gap-2 shrink-0">
          <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-emerald-500/25 to-cyan-500/25 border border-emerald-500/40 flex items-center justify-center">
            <Flag className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="leading-tight hidden sm:block">
            <div className="text-sm font-bold tracking-tight text-zinc-100">ClapTheFlag</div>
            <div className="text-[10px] font-mono text-zinc-500 hidden xl:block">
              PHASE 3 · COMMAND CENTER
            </div>
          </div>
        </div>

        {/* Navigation Tabs */}
        <nav className="flex items-center gap-1 bg-zinc-900/80 p-1 rounded-lg border border-zinc-800 overflow-x-auto min-w-0">
          {tabs.map((t) => {
            const Icon = t.icon;
            const active = activeTab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => onSelectTab(t.id)}
                className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer shrink-0 ${
                  active
                    ? "bg-zinc-800 text-zinc-100 shadow-xs"
                    : "text-zinc-400 hover:text-zinc-200 hover:bg-zinc-800/40"
                }`}
              >
                <Icon className={`w-3.5 h-3.5 ${active ? "text-emerald-400" : "text-zinc-500"}`} />
                <span className="whitespace-nowrap">{t.label}</span>
                {t.sub && (
                  <span className="hidden 2xl:inline-block max-w-[110px] truncate font-mono text-[10px] text-cyan-300/90 bg-cyan-500/10 px-1.5 py-0.5 rounded">
                    {t.sub}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      {/* Right Telemetry & Commander Toggle */}
      <div className="flex items-center gap-3 shrink-0">
        {/* Sandbox Slots */}
        <div
          className="hidden md:flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-zinc-800 bg-zinc-900/70 text-xs font-mono"
          title="Active Docker Sandboxes / Hard Max Concurrency Fuse"
        >
          <Cpu className={`w-3.5 h-3.5 ${activeSandboxes > 0 ? "text-cyan-400 animate-pulse" : "text-zinc-500"}`} />
          <span className="text-zinc-400">Slots</span>
          <span className="text-zinc-100 font-semibold">
            {activeSandboxes}/{maxConcurrentSandboxes}
          </span>
        </div>

        {/* Global Cost Fuse Bar */}
        <div
          className="hidden lg:flex flex-col gap-0.5 w-36 px-2.5 py-1 rounded-md border border-zinc-800 bg-zinc-900/70"
          title="Session Spend vs Hard Global Cost Fuse (cannot be bypassed by Commander)"
        >
          <div className="flex items-center justify-between text-[10px] font-mono">
            <span className="text-zinc-400">FUSE</span>
            <span className="text-zinc-200">
              ${sessionSpentUsd.toFixed(2)} / ${globalMaxCostUsd.toFixed(0)}
            </span>
          </div>
          <div className="h-1.5 w-full rounded-full bg-zinc-800 overflow-hidden">
            <div
              className={`h-full transition-all duration-300 ${fuseBarColor}`}
              style={{ width: `${Math.max(2, costRatio * 100)}%` }}
            />
          </div>
        </div>

        {/* WebSocket Indicator */}
        <div
          className={`flex items-center gap-1 px-2 py-1 rounded-md border text-[11px] font-mono ${
            wsConnected
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
              : "border-rose-500/30 bg-rose-500/10 text-rose-300"
          }`}
          title={wsConnected ? "Live WebSocket stream connected" : "WebSocket reconnecting..."}
        >
          {wsConnected ? <Wifi className="w-3 h-3" /> : <WifiOff className="w-3 h-3" />}
          <span className="hidden sm:inline">{wsConnected ? "LIVE" : "OFFLINE"}</span>
        </div>

        {/* Commander Toggle */}
        <button
          type="button"
          onClick={onToggleCommander}
          className={`relative flex items-center gap-2 px-3 py-1.5 rounded-lg border text-xs font-medium transition-colors cursor-pointer ${
            commanderOpen
              ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
              : "border-zinc-700 bg-zinc-900 hover:bg-zinc-800 text-zinc-200"
          }`}
        >
          <Bot className="w-3.5 h-3.5 text-emerald-400" />
          <span>Commander</span>
          <span
            className={`text-[10px] font-mono px-1.5 py-0.5 rounded uppercase ${
              commanderMode === "autonomous"
                ? "bg-emerald-500/20 text-emerald-300"
                : "bg-amber-500/20 text-amber-300"
            }`}
          >
            {commanderMode === "autonomous" ? "AUTO" : "APPR"}
          </span>
          {commanderOpen ? (
            <PanelRightClose className="w-3.5 h-3.5 text-zinc-400" />
          ) : (
            <PanelRightOpen className="w-3.5 h-3.5 text-zinc-400" />
          )}
          {pendingApprovalCount > 0 && (
            <span className="absolute -top-1.5 -right-1.5 min-w-[18px] h-[18px] px-1 rounded-full bg-amber-500 text-zinc-950 font-bold text-[10px] flex items-center justify-center animate-bounce">
              {pendingApprovalCount}
            </span>
          )}
        </button>
      </div>
    </header>
  );
}
