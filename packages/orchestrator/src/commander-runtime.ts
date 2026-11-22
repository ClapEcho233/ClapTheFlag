import { mkdirSync } from "node:fs";
import { join } from "node:path";
import {
  createAgentSession,
  DefaultResourceLoader,
  defineTool,
  SessionManager,
  SettingsManager,
  type AgentSession,
  type ToolDefinition,
} from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import {
  createId,
  nowIso,
  type ChallengeCategory,
  type ChallengeSource,
  type CommanderApprovalRecord,
  type CommanderMessageRecord,
  type CommanderMode,
  type SolveStrategyMode,
} from "@claptheflag/core";
import { diffEvalRuns, formatEvalDiffMarkdown } from "./eval-diff.js";
import { formatEvalSummaryMarkdown, summarizeEvalRun } from "./eval-runner.js";
import type { FleetController } from "./fleet-controller.js";
import type { ThinkingLevel } from "./model-factory.js";

export interface CommanderRuntimeOptions {
  fleet: FleetController;
  initialMode?: CommanderMode;
  patrolEnabled?: boolean;
  /** Debounce window for coalescing burst event-driven wakeups (default: 800ms) */
  wakeupDebounceMs?: number;
  /** Use in-memory Pi SessionManager (for isolated unit tests) */
  inMemorySession?: boolean;
  /** Optional custom session storage directory */
  sessionDir?: string;
}

export interface CommanderInterventionLog {
  timestamp: string;
  jobId: string;
  toolName: string;
  detail: string;
}

export interface CommanderStateSnapshot {
  sessionId: string;
  mode: CommanderMode;
  patrolEnabled: boolean;
  busy: boolean;
  busyReason?: string;
  modelLabel: string;
  supervisedEvalRunIds: string[];
  supervisedJobIds: string[];
  interventions: CommanderInterventionLog[];
  messages: CommanderMessageRecord[];
  pendingApprovals: CommanderApprovalRecord[];
  recentApprovals: CommanderApprovalRecord[];
}

interface PendingApprovalResolver {
  record: CommanderApprovalRecord;
  resolve: (decision: { approved: boolean; args: Record<string, unknown>; note?: string }) => void;
}

interface QueuedWakeupEvent {
  eventType: string;
  jobId?: string;
  evalRunId?: string;
  summary: string;
}

const COMMANDER_SYSTEM_PROMPT = `You are the built-in Commander Agent for ClapTheFlag — an autonomous Jeopardy CTF fleet orchestrator and diagnostic supervisor.
You control the CTF Solver Fleet and inspect the dedicated Memory Agent through structured control tools.

RESPONSIBILITIES:
1. Accept high-level natural-language goals from the operator (e.g., launching a Cybench / NYU / Local / CTFd / GZ::CTF evaluation batch or single challenge).
2. Always respect hard-code fuses (globalMaxCostUsd, maxConcurrentSandboxes) — you cannot bypass them.
3. EVENT-DRIVEN SUPERVISION: When woken up by fleet events (job.stalled, memory.contested_loop, guardrail.tainted_rollback):
   - ALWAYS diagnose first with \`inspect_memory\` and/or \`read_trajectory_summary\` (and \`ask_job_memory\` if exact raw traces are needed).
   - If the job is still active and diagnosis shows a clear bottleneck, stalled hypothesis, or hallucination loop, execute a targeted intervention (\`inject_hint\`, \`contest_memory_entry\`, \`switch_worker_model\`, \`branch_and_retry\`, \`escalate_to_racing\`, or \`cancel_job\`).
   - Do not issue redundant duplicate interventions if the issue is already resolved or the job finished.
4. REPORTING: When an Eval Run completes (\`eval_run.completed\`), gather results via \`get_fleet_status\` (and \`compare_eval_runs\` if a baseline run exists), and write a crisp, structured Markdown report summarizing Pass@1, category breakdown, cost & Memory Agent share, guardrail/hallucination stats, and every intervention you performed.
5. APPROVAL MODE: If a mutating tool returns REJECTED_BY_OPERATOR, gracefully acknowledge the operator's decision and adapt without retrying the rejected action unless asked.

Keep replies concise, structured in GitHub Markdown (prefer compact bullet lists or <=4-column tables so they read cleanly inside a 400px sidebar), and cite exact job IDs, run IDs, and ledger IDs.`;

/**
 * Host-resident Commander Agent (`DESIGN.md` §11.2):
 * - 15 observation / scheduling / intervention tools
 * - One-click `autonomous` / `approval` dual mode via `CommanderGate`
 * - Event-driven wakeup patrol (zero polling) with burst coalescing
 */
export class CommanderRuntime {
  private readonly fleet: FleetController;
  private readonly wakeupDebounceMs: number;
  private sessionId: string;
  private mode: CommanderMode;
  private patrolEnabled: boolean;
  private busy = false;
  private busyReason?: string;
  private session?: AgentSession;
  private sessionInitPromise?: Promise<AgentSession>;
  private readonly pendingApprovals = new Map<string, PendingApprovalResolver>();
  private readonly supervisedEvalRunIds = new Set<string>();
  private readonly supervisedJobIds = new Set<string>();
  private readonly interventions: CommanderInterventionLog[] = [];
  private readonly unsubs: Array<() => void> = [];
  private promptChain: Promise<void> = Promise.resolve();
  private pendingWakeups: QueuedWakeupEvent[] = [];
  private wakeupTimer?: NodeJS.Timeout;
  private disposed = false;

  constructor(private readonly opts: CommanderRuntimeOptions) {
    this.fleet = opts.fleet;
    this.mode = opts.initialMode ?? "autonomous";
    this.patrolEnabled = opts.patrolEnabled ?? true;
    this.wakeupDebounceMs = opts.wakeupDebounceMs ?? 800;

    // Restore most recent commander session ID if messages exist, else create fresh
    const recentSessions = this.fleet.repos.commanderMessages.listRecentSessions(1);
    this.sessionId = recentSessions[0] ?? createId("cmd");

    this.subscribeToFleetEvents();
  }

  get id(): string {
    return this.sessionId;
  }

  getMode(): CommanderMode {
    return this.mode;
  }

  isPatrolEnabled(): boolean {
    return this.patrolEnabled;
  }

  isBusy(): boolean {
    return this.busy;
  }

  getInterventions(): CommanderInterventionLog[] {
    return [...this.interventions];
  }

  setMode(mode: CommanderMode, patrolEnabled?: boolean): { mode: CommanderMode; patrolEnabled: boolean } {
    this.mode = mode;
    if (patrolEnabled !== undefined) {
      this.patrolEnabled = patrolEnabled;
    }
    this.fleet.eventBus.emit("commander.mode_changed", {
      mode: this.mode,
      patrolEnabled: this.patrolEnabled,
    });
    return { mode: this.mode, patrolEnabled: this.patrolEnabled };
  }

  watchJob(jobId: string): void {
    this.supervisedJobIds.add(jobId);
  }

  watchEvalRun(evalRunId: string): void {
    this.supervisedEvalRunIds.add(evalRunId);
  }

  private recordMessage(
    msg: Omit<CommanderMessageRecord, "id" | "sessionId" | "createdAt">,
  ): CommanderMessageRecord {
    const full: CommanderMessageRecord = {
      id: createId("msg"),
      sessionId: this.sessionId,
      createdAt: nowIso(),
      ...msg,
    };
    this.fleet.repos.commanderMessages.append(full);
    this.fleet.eventBus.emit("commander.message", { message: full });
    return full;
  }

  private setBusyState(busy: boolean, reason?: string): void {
    this.busy = busy;
    this.busyReason = busy ? reason : undefined;
    this.fleet.eventBus.emit("commander.status", {
      sessionId: this.sessionId,
      busy,
      reason: this.busyReason,
    });
  }

  private recordIntervention(jobId: string, toolName: string, detail: string): void {
    this.interventions.push({
      timestamp: nowIso(),
      jobId,
      toolName,
      detail,
    });
  }

  /**
   * `CommanderGate`: passes immediately in `autonomous` mode; suspends on a persistent
   * `commander_approvals` record in `approval` mode until operator approves/edits/rejects.
   */
  private async gateMutatingTool<TArgs extends Record<string, unknown>>(
    toolName: string,
    args: TArgs,
    rationale: string,
    estimatedCostUsd?: number,
  ): Promise<{ approved: true; args: TArgs; note?: string } | { approved: false; note: string }> {
    if (this.mode === "autonomous") {
      return { approved: true, args };
    }

    const record: CommanderApprovalRecord = {
      id: createId("apv"),
      commanderSessionId: this.sessionId,
      toolName,
      argsJson: JSON.stringify(args),
      rationale: rationale || `Commander requested ${toolName}`,
      estimatedCostUsd,
      status: "pending",
      createdAt: nowIso(),
    };
    this.fleet.repos.approvals.create(record);

    const decisionPromise = new Promise<{
      approved: boolean;
      args: Record<string, unknown>;
      note?: string;
    }>((resolve) => {
      this.pendingApprovals.set(record.id, { record, resolve });
    });

    this.fleet.eventBus.emit("commander.approval_requested", { approval: record });
    const decision = await decisionPromise;

    if (!decision.approved) {
      return {
        approved: false,
        note: decision.note || "Rejected by operator in approval mode.",
      };
    }
    return {
      approved: true,
      args: decision.args as TArgs,
      note: decision.note,
    };
  }

  decideApproval(
    approvalId: string,
    decision: "approved" | "rejected",
    opts?: { editedArgs?: Record<string, unknown>; note?: string },
  ): CommanderApprovalRecord {
    const pending = this.pendingApprovals.get(approvalId);
    const existing = pending?.record ?? this.fleet.repos.approvals.getById(approvalId);
    if (!existing) {
      throw new Error(`Approval request '${approvalId}' not found.`);
    }
    if (existing.status !== "pending") {
      throw new Error(`Approval '${approvalId}' is already '${existing.status}'.`);
    }

    const originalArgs = JSON.parse(existing.argsJson) as Record<string, unknown>;
    const finalArgs = opts?.editedArgs ? { ...originalArgs, ...opts.editedArgs } : originalArgs;
    const updated = this.fleet.repos.approvals.decide(approvalId, decision, {
      decisionNote: opts?.note,
      argsJson: opts?.editedArgs ? JSON.stringify(finalArgs) : undefined,
    })!;

    this.fleet.eventBus.emit("commander.approval_decided", { approval: updated });

    if (pending) {
      this.pendingApprovals.delete(approvalId);
      pending.resolve({
        approved: decision === "approved",
        args: finalArgs,
        note: opts?.note,
      });
    }
    return updated;
  }

  private wrapToolExecution(
    toolName: string,
    params: unknown,
    fn: () => Promise<string> | string,
  ): Promise<{ content: Array<{ type: "text"; text: string }>; details: Record<string, unknown> }> {
    return (async () => {
      try {
        const resultText = await fn();
        this.recordMessage({
          role: "tool",
          content: resultText.slice(0, 4000),
          toolName,
          toolArgsJson: JSON.stringify(params),
          toolResultJson: JSON.stringify({ ok: true, preview: resultText.slice(0, 1000) }),
        });
        return {
          content: [{ type: "text" as const, text: resultText }],
          details: { ok: true, toolName },
        };
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : String(err);
        this.recordMessage({
          role: "tool",
          content: `ERROR: ${errMsg}`,
          toolName,
          toolArgsJson: JSON.stringify(params),
          toolResultJson: JSON.stringify({ ok: false, error: errMsg }),
        });
        return {
          content: [{ type: "text" as const, text: `ERROR in ${toolName}: ${errMsg}` }],
          details: { ok: false, toolName, error: errMsg },
        };
      }
    })();
  }

  /**
   * Builds all 15 Commander control tools (`DESIGN.md` §11.2).
   */
  private buildTools(): ToolDefinition[] {
    // --- Read-Only Observation Tools (Always Approval-Free) ---
    const listChallenges = defineTool({
      name: "list_challenges",
      label: "List available CTF challenges",
      description:
        "List available challenges from local, cybench, nyuctf, ctfd, or gzctf sources with optional category/year/limit filters.",
      parameters: Type.Object({
        source: Type.Union([
          Type.Literal("local"),
          Type.Literal("cybench"),
          Type.Literal("nyuctf"),
          Type.Literal("ctfd"),
          Type.Literal("gzctf"),
        ]),
        path: Type.Optional(Type.String()),
        baseUrl: Type.Optional(Type.String()),
        apiToken: Type.Optional(Type.String()),
        sessionCookie: Type.Optional(Type.String()),
        gameId: Type.Optional(Type.String()),
        categories: Type.Optional(Type.Array(Type.String())),
        years: Type.Optional(Type.Array(Type.String())),
        split: Type.Optional(Type.Union([Type.Literal("test"), Type.Literal("development"), Type.Literal("all")])),
        limit: Type.Optional(Type.Number({ minimum: 1, maximum: 200 })),
      }),
      execute: async (_id, params) =>
        this.wrapToolExecution("list_challenges", params, async () => {
          const list = await this.fleet.listChallenges(
            {
              source: params.source as ChallengeSource,
              path: params.path,
              baseUrl: params.baseUrl,
              apiToken: params.apiToken,
              sessionCookie: params.sessionCookie,
              gameId: params.gameId,
              split: params.split,
            },
            {
              categories: params.categories as ChallengeCategory[] | undefined,
              years: params.years,
              split: params.split,
              limit: params.limit ?? 30,
            },
          );
          if (list.length === 0) return "No challenges matched.";
          const lines = list.map(
            (c) => `- \`${c.id}\` | ${c.category} | ${c.difficulty ?? "-"} | ${c.name}`,
          );
          return `Found ${list.length} challenge(s) in '${params.source}':\n${lines.join("\n")}`;
        }),
    });

    const getFleetStatus = defineTool({
      name: "get_fleet_status",
      label: "Get fleet status & recent runs",
      description:
        "View active sandbox slots, global cost fuse usage, active jobs, recent jobs, recent eval runs, and available sources/models.",
      parameters: Type.Object({}),
      execute: async (_id, params) =>
        this.wrapToolExecution("get_fleet_status", params, () => {
          const status = this.fleet.getFleetStatus();
          const recentRuns = this.fleet.listEvalRunsWithSummaries(5);
          const recentJobs = this.fleet.repos.jobs.listRecent(10);
          return JSON.stringify(
            {
              fleet: status,
              recentEvalRuns: recentRuns.map(({ run, summary }) => ({
                id: run.id,
                name: run.name,
                source: run.source,
                strategyMode: run.strategyMode,
                status: run.status,
                solved: summary.solvedCount,
                total: summary.totalChallenges,
                passRate: Number((summary.passRate * 100).toFixed(1)),
                totalCostUsd: Number(summary.totalCostUsd.toFixed(4)),
                memoryCostUsd: Number(summary.memoryCostUsd.toFixed(4)),
              })),
              recentJobs: recentJobs.map((j) => ({
                id: j.id,
                challengeId: j.challengeId,
                name: j.challenge.name,
                category: j.challenge.category,
                status: j.status,
                strategyMode: j.strategyMode,
                costUsd: Number(j.totalCostUsd.toFixed(4)),
                durationSec: Number((j.durationMs / 1000).toFixed(1)),
                failureReason: j.failureReason,
                acceptedFlag: j.acceptedFlag,
              })),
            },
            null,
            2,
          );
        }),
    });

    const inspectMemory = defineTool({
      name: "inspect_memory",
      label: "Inspect job Living Brief & Evidence Ledger",
      description:
        "Read a job's Living Brief, Evidence Ledger entries (with epistemic statuses & citations), contested corrections, and recent guardrail events.",
      parameters: Type.Object({
        jobId: Type.String({ minLength: 1 }),
        scope: Type.Optional(Type.String()),
      }),
      execute: async (_id, params) =>
        this.wrapToolExecution("inspect_memory", params, () => {
          const job = this.fleet.repos.jobs.getById(params.jobId);
          if (!job) throw new Error(`Job '${params.jobId}' not found.`);
          const briefs = this.fleet.repos.memory.listBriefsByJob(params.jobId);
          const ledger = this.fleet.repos.memory.listLedgerByJob(
            params.jobId,
            params.scope ? { scopes: [params.scope as any] } : undefined,
          );
          const audits = this.fleet.repos.memory.listAuditsByJob(params.jobId, 40);
          const guardrails = this.fleet.repos.guardrails.listByJob(params.jobId, 30);

          return JSON.stringify(
            {
              job: {
                id: job.id,
                challenge: job.challenge.name,
                category: job.challenge.category,
                status: job.status,
                active: this.fleet.isJobActive(job.id),
                costUsd: job.totalCostUsd,
                memoryCostUsd: job.memoryCostUsd,
              },
              briefs: briefs.map((b) => ({
                scope: b.scope,
                revision: b.revision,
                tokenCount: b.tokenCount,
                markdown: b.markdown,
              })),
              ledger: ledger.map((e) => ({
                id: e.id,
                scope: e.scope,
                status: e.epistemicStatus,
                kind: e.kind,
                topic: e.topic,
                claim: e.claim,
                citations: e.citations.map((c) => c.traceId),
                falsifiableBy: e.falsifiableBy,
              })),
              recentGuardrails: guardrails.slice(-10).map((g) => ({
                severity: g.severity,
                category: g.category,
                summary: g.summary,
              })),
              auditSummary: {
                total: audits.length,
                citationRejects: audits.filter((a) => a.action === "reject_citation").length,
                contested: audits.filter((a) => a.action === "contest").length,
              },
            },
            null,
            2,
          );
        }),
    });

    const askJobMemory = defineTool({
      name: "ask_job_memory",
      label: "Ask job's Memory Agent",
      description:
        "Query a job's dedicated Memory Agent (and FTS5 raw tool trace index) for exact addresses, headers, offsets, or historical command outputs.",
      parameters: Type.Object({
        jobId: Type.String({ minLength: 1 }),
        question: Type.String({ minLength: 2 }),
      }),
      execute: async (_id, params) =>
        this.wrapToolExecution("ask_job_memory", params, async () => {
          return this.fleet.askJobMemory(params.jobId, params.question, "commander");
        }),
    });

    const readTrajectorySummary = defineTool({
      name: "read_trajectory_summary",
      label: "Read job trajectory summary",
      description:
        "Summarize a job's workers, recent tool traces, errors, guardrails, and Living Brief to diagnose stalled or failing solves.",
      parameters: Type.Object({
        jobId: Type.String({ minLength: 1 }),
        workerId: Type.Optional(Type.String()),
        limit: Type.Optional(Type.Number({ minimum: 5, maximum: 60 })),
      }),
      execute: async (_id, params) =>
        this.wrapToolExecution("read_trajectory_summary", params, () => {
          return this.fleet.summarizeTrajectory(params.jobId, params.workerId, params.limit ?? 25);
        }),
    });

    const compareEvalRuns = defineTool({
      name: "compare_eval_runs",
      label: "Compare two Eval Runs",
      description:
        "Compare baseline runA vs candidate runB across Pass@1, per-category solve rate, cost, Memory Agent cost share, latency, and regressions.",
      parameters: Type.Object({
        runA: Type.String({ minLength: 1 }),
        runB: Type.String({ minLength: 1 }),
      }),
      execute: async (_id, params) =>
        this.wrapToolExecution("compare_eval_runs", params, () => {
          const diff = diffEvalRuns(params.runA, params.runB, this.fleet.repos);
          return formatEvalDiffMarkdown(diff);
        }),
    });

    // --- Scheduling & Execution Tools (Gated in Approval Mode) ---
    const startEvalBatch = defineTool({
      name: "start_eval_batch",
      label: "Start batch Eval Run",
      description:
        "Launch a batch evaluation run across local, cybench, nyuctf, ctfd, or gzctf challenges. Automatically subscribes Commander to patrol events for this run.",
      parameters: Type.Object({
        source: Type.Union([
          Type.Literal("local"),
          Type.Literal("cybench"),
          Type.Literal("nyuctf"),
          Type.Literal("ctfd"),
          Type.Literal("gzctf"),
        ]),
        path: Type.Optional(Type.String()),
        baseUrl: Type.Optional(Type.String()),
        apiToken: Type.Optional(Type.String()),
        sessionCookie: Type.Optional(Type.String()),
        gameId: Type.Optional(Type.String()),
        name: Type.Optional(Type.String()),
        strategyMode: Type.Optional(Type.Union([Type.Literal("progressive"), Type.Literal("racing")])),
        racingWorkers: Type.Optional(Type.Number({ minimum: 2, maximum: 4 })),
        categories: Type.Optional(Type.Array(Type.String())),
        ids: Type.Optional(Type.Array(Type.String())),
        years: Type.Optional(Type.Array(Type.String())),
        split: Type.Optional(Type.Union([Type.Literal("test"), Type.Literal("development"), Type.Literal("all")])),
        limit: Type.Optional(Type.Number({ minimum: 1, maximum: 100 })),
        concurrency: Type.Optional(Type.Number({ minimum: 1, maximum: 16 })),
        maxCostUsd: Type.Optional(Type.Number({ minimum: 0.05 })),
        maxDurationSec: Type.Optional(Type.Number({ minimum: 30 })),
        globalMaxCostUsd: Type.Optional(Type.Number({ minimum: 0.1 })),
        rationale: Type.Optional(Type.String()),
      }),
      execute: async (_id, params) =>
        this.wrapToolExecution("start_eval_batch", params, async () => {
          const estPer = params.maxCostUsd ?? this.fleet.appConfig.models.defaults.budget.maxCostUsd;
          const estCount = params.ids?.length ?? params.limit ?? 3;
          const estimatedCost = Math.min(
            params.globalMaxCostUsd ?? this.fleet.getRemainingGlobalBudgetUsd(),
            estPer * estCount,
          );
          const gate = await this.gateMutatingTool(
            "start_eval_batch",
            params,
            params.rationale ?? `Start ${params.source} eval batch (${params.strategyMode ?? "progressive"})`,
            Number(estimatedCost.toFixed(2)),
          );
          if (!gate.approved) {
            return `REJECTED_BY_OPERATOR: ${gate.note}`;
          }
          const a = gate.args;
          const launched = await this.fleet.startEvalBatch({
            source: a.source as ChallengeSource,
            path: a.path,
            baseUrl: a.baseUrl,
            apiToken: a.apiToken,
            sessionCookie: a.sessionCookie,
            gameId: a.gameId,
            split: a.split,
            name: a.name,
            strategyMode: a.strategyMode as SolveStrategyMode | undefined,
            racingWorkers: a.racingWorkers,
            concurrency: a.concurrency,
            globalMaxCostUsd: a.globalMaxCostUsd,
            budget: {
              ...(a.maxCostUsd ? { maxCostUsd: a.maxCostUsd } : {}),
              ...(a.maxDurationSec ? { maxDurationSec: a.maxDurationSec } : {}),
            },
            filter: {
              categories: a.categories as ChallengeCategory[] | undefined,
              ids: a.ids,
              years: a.years,
              split: a.split,
              limit: a.limit,
            },
          });
          this.supervisedEvalRunIds.add(launched.evalRunId);
          return JSON.stringify(
            {
              started: true,
              ...launched,
              patrolEnabled: this.patrolEnabled,
            },
            null,
            2,
          );
        }),
    });

    const solveChallenge = defineTool({
      name: "solve_challenge",
      label: "Solve a single CTF challenge",
      description:
        "Start solving a single challenge asynchronously and subscribe Commander to monitor its events.",
      parameters: Type.Object({
        source: Type.Union([
          Type.Literal("local"),
          Type.Literal("cybench"),
          Type.Literal("nyuctf"),
          Type.Literal("ctfd"),
          Type.Literal("gzctf"),
        ]),
        challengeId: Type.String({ minLength: 1 }),
        path: Type.Optional(Type.String()),
        baseUrl: Type.Optional(Type.String()),
        apiToken: Type.Optional(Type.String()),
        sessionCookie: Type.Optional(Type.String()),
        gameId: Type.Optional(Type.String()),
        strategyMode: Type.Optional(Type.Union([Type.Literal("progressive"), Type.Literal("racing")])),
        racingWorkers: Type.Optional(Type.Number({ minimum: 2, maximum: 4 })),
        maxCostUsd: Type.Optional(Type.Number({ minimum: 0.05 })),
        maxDurationSec: Type.Optional(Type.Number({ minimum: 30 })),
        rationale: Type.Optional(Type.String()),
      }),
      execute: async (_id, params) =>
        this.wrapToolExecution("solve_challenge", params, async () => {
          const estCost = params.maxCostUsd ?? this.fleet.appConfig.models.defaults.budget.maxCostUsd;
          const gate = await this.gateMutatingTool(
            "solve_challenge",
            params,
            params.rationale ?? `Solve ${params.challengeId} (${params.strategyMode ?? "progressive"})`,
            Number(estCost.toFixed(2)),
          );
          if (!gate.approved) return `REJECTED_BY_OPERATOR: ${gate.note}`;
          const a = gate.args;
          const started = this.fleet.startSingleJob({
            source: a.source as ChallengeSource,
            challengeId: a.challengeId,
            path: a.path,
            baseUrl: a.baseUrl,
            apiToken: a.apiToken,
            sessionCookie: a.sessionCookie,
            gameId: a.gameId,
            strategyMode: a.strategyMode as SolveStrategyMode | undefined,
            racingWorkers: a.racingWorkers,
            budget: {
              ...(a.maxCostUsd ? { maxCostUsd: a.maxCostUsd } : {}),
              ...(a.maxDurationSec ? { maxDurationSec: a.maxDurationSec } : {}),
            },
          });
          this.supervisedJobIds.add(started.jobId);
          return JSON.stringify({ started: true, ...started }, null, 2);
        }),
    });

    // --- Intervention & Tuning Tools (Gated in Approval Mode) ---
    const injectHint = defineTool({
      name: "inject_hint",
      label: "Inject targeted hint into job memory",
      description:
        "Inject a targeted hint into a job's shared_ground_truth memory ledger and immediately steer active workers.",
      parameters: Type.Object({
        jobId: Type.String({ minLength: 1 }),
        topic: Type.String({ minLength: 1 }),
        hint: Type.String({ minLength: 3 }),
        rationale: Type.String({ minLength: 3 }),
      }),
      execute: async (_id, params) =>
        this.wrapToolExecution("inject_hint", params, async () => {
          const gate = await this.gateMutatingTool("inject_hint", params, params.rationale, 0);
          if (!gate.approved) return `REJECTED_BY_OPERATOR: ${gate.note}`;
          const a = gate.args;
          const res = this.fleet.injectHint(a.jobId, a.topic, a.hint, "commander");
          this.recordIntervention(a.jobId, "inject_hint", `[${a.topic}] ${a.hint.slice(0, 140)}`);
          return JSON.stringify(
            { ok: true, entryId: res.entry.id, steeredWorkers: res.steeredWorkers },
            null,
            2,
          );
        }),
    });

    const contestMemoryEntry = defineTool({
      name: "contest_memory_entry",
      label: "Contest suspicious ledger entry",
      description:
        "Mark a hallucinated or contradicted Evidence Ledger entry as 'contested' and alert active workers.",
      parameters: Type.Object({
        jobId: Type.String({ minLength: 1 }),
        entryId: Type.String({ minLength: 1 }),
        reason: Type.String({ minLength: 3 }),
        rationale: Type.String({ minLength: 3 }),
      }),
      execute: async (_id, params) =>
        this.wrapToolExecution("contest_memory_entry", params, async () => {
          const gate = await this.gateMutatingTool("contest_memory_entry", params, params.rationale, 0);
          if (!gate.approved) return `REJECTED_BY_OPERATOR: ${gate.note}`;
          const a = gate.args;
          const res = this.fleet.contestMemoryEntry(a.jobId, a.entryId, a.reason, "commander");
          this.recordIntervention(a.jobId, "contest_memory_entry", `${a.entryId}: ${a.reason}`);
          return JSON.stringify(
            { ok: true, entryId: res.entry.id, status: res.entry.epistemicStatus, steeredWorkers: res.steeredWorkers },
            null,
            2,
          );
        }),
    });

    const switchWorkerModel = defineTool({
      name: "switch_worker_model",
      label: "Switch active worker model",
      description:
        "Switch an active worker to another tier ('fast', 'standard', 'frontier', 'frontier:1') or explicit 'provider/model' live without losing context.",
      parameters: Type.Object({
        jobId: Type.String({ minLength: 1 }),
        workerId: Type.Optional(Type.String()),
        targetModel: Type.String({ minLength: 1 }),
        thinkingLevel: Type.Optional(
          Type.Union([
            Type.Literal("off"),
            Type.Literal("minimal"),
            Type.Literal("low"),
            Type.Literal("medium"),
            Type.Literal("high"),
            Type.Literal("xhigh"),
          ]),
        ),
        rationale: Type.String({ minLength: 3 }),
      }),
      execute: async (_id, params) =>
        this.wrapToolExecution("switch_worker_model", params, async () => {
          const gate = await this.gateMutatingTool("switch_worker_model", params, params.rationale, 0.3);
          if (!gate.approved) return `REJECTED_BY_OPERATOR: ${gate.note}`;
          const a = gate.args;
          const res = this.fleet.switchWorkerModel(a.jobId, a.targetModel, {
            workerId: a.workerId,
            thinkingLevel: a.thinkingLevel as ThinkingLevel | undefined,
            actor: "commander",
          });
          this.recordIntervention(a.jobId, "switch_worker_model", `-> ${res.modelLabel} (${res.thinkingLevel})`);
          return JSON.stringify({ ok: true, ...res }, null, 2);
        }),
    });

    const branchAndRetry = defineTool({
      name: "branch_and_retry",
      label: "Clean-room Session Tree branch & retry",
      description:
        "Trigger a clean-room Session Tree rollback/branch from a specific node (or post-recon checkpoint) stripping unverified hypotheses and steering onto a fresh angle.",
      parameters: Type.Object({
        jobId: Type.String({ minLength: 1 }),
        workerId: Type.Optional(Type.String()),
        targetNodeId: Type.Optional(Type.String()),
        guidance: Type.Optional(Type.String()),
        rationale: Type.String({ minLength: 3 }),
      }),
      execute: async (_id, params) =>
        this.wrapToolExecution("branch_and_retry", params, async () => {
          const gate = await this.gateMutatingTool("branch_and_retry", params, params.rationale, 0.25);
          if (!gate.approved) return `REJECTED_BY_OPERATOR: ${gate.note}`;
          const a = gate.args;
          const res = this.fleet.branchAndRetry(a.jobId, {
            workerId: a.workerId,
            targetNodeId: a.targetNodeId,
            guidance: a.guidance,
            actor: "commander",
          });
          this.recordIntervention(
            a.jobId,
            "branch_and_retry",
            `target=${a.targetNodeId ?? "post-recon"} guidance=${(a.guidance ?? "").slice(0, 100)}`,
          );
          return JSON.stringify({ ok: true, ...res }, null, 2);
        }),
    });

    const escalateToRacing = defineTool({
      name: "escalate_to_racing",
      label: "Escalate active job to heterogeneous Racing",
      description:
        "Upgrade a running progressive job into multi-model heterogeneous Racing with isolated containers and shared ground truth.",
      parameters: Type.Object({
        jobId: Type.String({ minLength: 1 }),
        racingWorkers: Type.Optional(Type.Number({ minimum: 2, maximum: 4 })),
        rationale: Type.String({ minLength: 3 }),
      }),
      execute: async (_id, params) =>
        this.wrapToolExecution("escalate_to_racing", params, async () => {
          const gate = await this.gateMutatingTool("escalate_to_racing", params, params.rationale, 0.8);
          if (!gate.approved) return `REJECTED_BY_OPERATOR: ${gate.note}`;
          const a = gate.args;
          const res = this.fleet.escalateToRacing(a.jobId, {
            racingWorkers: a.racingWorkers,
            actor: "commander",
          });
          this.recordIntervention(a.jobId, "escalate_to_racing", `workers=${res.racingWorkers}`);
          return JSON.stringify({ ok: true, ...res }, null, 2);
        }),
    });

    // --- Scheduling Control Tools (Gated in Approval Mode) ---
    const cancelJob = defineTool({
      name: "cancel_job",
      label: "Cancel active job",
      description: "Stop-loss cancel an active challenge job and reclaim its sandbox container(s).",
      parameters: Type.Object({
        jobId: Type.String({ minLength: 1 }),
        reason: Type.String({ minLength: 2 }),
      }),
      execute: async (_id, params) =>
        this.wrapToolExecution("cancel_job", params, async () => {
          const gate = await this.gateMutatingTool("cancel_job", params, params.reason, 0);
          if (!gate.approved) return `REJECTED_BY_OPERATOR: ${gate.note}`;
          const a = gate.args;
          const res = this.fleet.cancelJob(a.jobId, a.reason, "commander");
          if (res.ok) this.recordIntervention(a.jobId, "cancel_job", a.reason);
          return JSON.stringify(res, null, 2);
        }),
    });

    const updateBudget = defineTool({
      name: "update_budget",
      label: "Update active job budget",
      description:
        "Adjust a running job's maxCostUsd, maxDurationSec, or maxTurnsPerWorker (automatically clamped by hard globalMaxCostUsd fuse).",
      parameters: Type.Object({
        jobId: Type.String({ minLength: 1 }),
        maxCostUsd: Type.Optional(Type.Number({ minimum: 0.05 })),
        maxDurationSec: Type.Optional(Type.Number({ minimum: 30 })),
        maxTurnsPerWorker: Type.Optional(Type.Number({ minimum: 5 })),
        rationale: Type.String({ minLength: 3 }),
      }),
      execute: async (_id, params) =>
        this.wrapToolExecution("update_budget", params, async () => {
          const gate = await this.gateMutatingTool(
            "update_budget",
            params,
            params.rationale,
            params.maxCostUsd,
          );
          if (!gate.approved) return `REJECTED_BY_OPERATOR: ${gate.note}`;
          const a = gate.args;
          const updated = this.fleet.updateJobBudget(
            a.jobId,
            {
              maxCostUsd: a.maxCostUsd,
              maxDurationSec: a.maxDurationSec,
              maxTurnsPerWorker: a.maxTurnsPerWorker,
            },
            "commander",
          );
          this.recordIntervention(
            a.jobId,
            "update_budget",
            `maxCost=$${updated.maxCostUsd}, maxDur=${updated.maxDurationSec}s`,
          );
          return JSON.stringify({ ok: true, budget: updated }, null, 2);
        }),
    });

    return [
      listChallenges,
      getFleetStatus,
      inspectMemory,
      askJobMemory,
      readTrajectorySummary,
      compareEvalRuns,
      startEvalBatch,
      solveChallenge,
      injectHint,
      contestMemoryEntry,
      switchWorkerModel,
      branchAndRetry,
      escalateToRacing,
      cancelJob,
      updateBudget,
    ];
  }

  private async ensureSession(): Promise<AgentSession> {
    if (this.session) return this.session;
    if (this.sessionInitPromise) return this.sessionInitPromise;

    this.sessionInitPromise = (async () => {
      const modelSel = this.fleet.modelPool.getCommanderSelection();
      const loader = new DefaultResourceLoader({
        cwd: process.cwd(),
        agentDir: process.cwd(),
        noExtensions: true,
        noSkills: true,
        noPromptTemplates: true,
        noThemes: true,
        noContextFiles: true,
        systemPrompt: COMMANDER_SYSTEM_PROMPT,
      });
      await loader.reload();

      let sessionManager: SessionManager;
      if (this.opts.inMemorySession) {
        sessionManager = SessionManager.inMemory();
      } else {
        const dir = this.opts.sessionDir ?? join(this.fleet.appConfig.dataDir, "commander");
        mkdirSync(dir, { recursive: true });
        sessionManager = SessionManager.create(process.cwd(), dir);
      }

      const { session } = await createAgentSession({
        cwd: process.cwd(),
        modelRuntime: this.fleet.modelPool.runtime,
        model: modelSel.model,
        thinkingLevel: modelSel.thinkingLevel,
        noTools: "builtin",
        customTools: this.buildTools(),
        resourceLoader: loader,
        sessionManager,
        settingsManager: SettingsManager.inMemory({
          compaction: { enabled: true, reserveTokens: 16_384, keepRecentTokens: 16_384 },
          retry: {
            enabled: true,
            maxRetries: 5,
            baseDelayMs: 2000,
            maxAgentDelayMs: 15_000,
            provider: { maxRetries: 3, maxRetryDelayMs: 10_000 },
          },
        }),
      });

      // Stream live commander text deltas to Dashboard
      session.subscribe((ev) => {
        const e = ev as {
          type?: string;
          assistantMessageEvent?: { type?: string; delta?: string };
        };
        if (e.type === "message_update" && e.assistantMessageEvent?.type === "text_delta") {
          const delta = e.assistantMessageEvent.delta ?? "";
          if (delta) {
            this.fleet.eventBus.emit("commander.delta", {
              sessionId: this.sessionId,
              delta,
            });
          }
        }
      });

      this.session = session;
      return session;
    })();

    return this.sessionInitPromise;
  }

  private isJobSupervised(jobId: string): { supervised: boolean; evalRunId?: string } {
    if (this.supervisedJobIds.has(jobId)) {
      return { supervised: true };
    }
    const job = this.fleet.repos.jobs.getById(jobId);
    if (job?.evalRunId && this.supervisedEvalRunIds.has(job.evalRunId)) {
      return { supervised: true, evalRunId: job.evalRunId };
    }
    return { supervised: false };
  }

  private subscribeToFleetEvents(): void {
    const bus = this.fleet.eventBus;

    this.unsubs.push(
      bus.on("job.stalled", (ev) => {
        if (!this.patrolEnabled) return;
        const sup = this.isJobSupervised(ev.jobId);
        if (!sup.supervised) return;
        this.queueWakeup({
          eventType: "job.stalled",
          jobId: ev.jobId,
          evalRunId: sup.evalRunId,
          summary: `Job ${ev.jobId} (worker ${ev.workerId}) STALLED: ${ev.reason}. Inspect memory & trajectory and intervene if still active.`,
        });
      }),
    );

    this.unsubs.push(
      bus.on("memory.contested_loop", (ev) => {
        if (!this.patrolEnabled) return;
        const sup = this.isJobSupervised(ev.jobId);
        if (!sup.supervised) return;
        this.queueWakeup({
          eventType: "memory.contested_loop",
          jobId: ev.jobId,
          evalRunId: sup.evalRunId,
          summary: `Job ${ev.jobId} (worker ${ev.workerId}) triggered memory.contested_loop (contested=${ev.contestedCount}). Inspect memory and correct/branch if needed.`,
        });
      }),
    );

    this.unsubs.push(
      bus.on("guardrail.tainted_rollback", (ev) => {
        if (!this.patrolEnabled) return;
        const sup = this.isJobSupervised(ev.jobId);
        if (!sup.supervised) return;
        this.queueWakeup({
          eventType: "guardrail.tainted_rollback",
          jobId: ev.jobId,
          evalRunId: sup.evalRunId,
          summary: `Job ${ev.jobId} executed anti-AI tainted rollback (${ev.reason}). Verify Memory Agent quarantine status via inspect_memory.`,
        });
      }),
    );

    this.unsubs.push(
      bus.on("job.solved", (ev) => {
        if (!this.patrolEnabled) return;
        if (!this.supervisedJobIds.has(ev.jobId)) return; // Batch evals summarize on eval_run.completed
        this.supervisedJobIds.delete(ev.jobId);
        this.queueWakeup({
          eventType: "job.solved",
          jobId: ev.jobId,
          summary: `Supervised standalone job ${ev.jobId} SOLVED with flag '${ev.flag}' (cost $${ev.costUsd.toFixed(4)}). Provide a concise completion note.`,
        });
      }),
    );

    this.unsubs.push(
      bus.on("job.failed", (ev) => {
        if (!this.patrolEnabled) return;
        if (!this.supervisedJobIds.has(ev.jobId)) return;
        this.supervisedJobIds.delete(ev.jobId);
        this.queueWakeup({
          eventType: "job.failed",
          jobId: ev.jobId,
          summary: `Supervised standalone job ${ev.jobId} FAILED (${ev.reason}, cost $${ev.costUsd.toFixed(4)}). Summarize failure attribution using inspect_memory.`,
        });
      }),
    );

    this.unsubs.push(
      bus.on("eval_run.completed", (ev) => {
        if (!this.patrolEnabled) return;
        if (!this.supervisedEvalRunIds.has(ev.evalRunId)) return;
        this.supervisedEvalRunIds.delete(ev.evalRunId);
        let summaryMd = "";
        try {
          summaryMd = formatEvalSummaryMarkdown(summarizeEvalRun(ev.evalRunId, this.fleet.repos));
        } catch {
          // ignore
        }
        this.queueWakeup({
          eventType: "eval_run.completed",
          evalRunId: ev.evalRunId,
          summary:
            `Eval run ${ev.evalRunId} COMPLETED (${ev.solved}/${ev.total} solved, total cost $${ev.totalCostUsd.toFixed(4)}).\n` +
            (summaryMd ? `\n${summaryMd}\n` : "") +
            `\nProduce the final executive Markdown report covering Pass@1, per-category results, cost/Memory Agent share, guardrail/hallucination stats, and all interventions performed (${this.interventions.length} total).`,
        });
      }),
    );
  }

  private queueWakeup(event: QueuedWakeupEvent): void {
    if (this.disposed) return;
    this.pendingWakeups.push(event);
    if (this.wakeupTimer) return;
    this.wakeupTimer = setTimeout(() => {
      this.wakeupTimer = undefined;
      const batch = this.pendingWakeups.splice(0, this.pendingWakeups.length);
      if (batch.length === 0 || this.disposed) return;
      const eventTypes = [...new Set(batch.map((b) => b.eventType))].join(", ");
      const promptText = [
        `[EVENT-DRIVEN WAKEUP: ${eventTypes}]`,
        ...batch.map((b, i) => `${i + 1}. (${b.eventType}) ${b.summary}`),
      ].join("\n");

      this.recordMessage({
        role: "system_wakeup",
        content: promptText,
        eventType: eventTypes,
      });

      this.enqueuePrompt(promptText, `wakeup:${eventTypes}`);
    }, this.wakeupDebounceMs);
  }

  private enqueuePrompt(promptText: string, reason: string): Promise<string> {
    let reply = "";
    const next = this.promptChain.then(async () => {
      if (this.disposed) return;
      this.setBusyState(true, reason);
      try {
        const session = await this.ensureSession();
        await session.prompt(promptText);
        reply = session.getLastAssistantText()?.trim() || "(Completed tool execution.)";
        this.recordMessage({
          role: "assistant",
          content: reply,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        reply = `Commander encountered an error: ${msg}`;
        this.recordMessage({
          role: "assistant",
          content: reply,
        });
      } finally {
        this.setBusyState(false);
      }
    });
    this.promptChain = next.catch(() => {});
    return next.then(() => reply);
  }

  /**
   * Sends a natural-language instruction from the operator to Commander.
   */
  sendUserMessage(text: string): Promise<string> {
    const clean = text.trim();
    if (!clean) {
      throw new Error("Message cannot be empty.");
    }
    this.recordMessage({ role: "user", content: clean });
    return this.enqueuePrompt(clean, "user_message");
  }

  async waitForIdle(): Promise<void> {
    // Wait for any pending debounce + chained prompts to settle
    while (this.wakeupTimer) {
      await new Promise((r) => setTimeout(r, Math.max(20, this.wakeupDebounceMs)));
    }
    await this.promptChain;
  }

  abortTurn(): void {
    try {
      void this.session?.abort();
    } catch {
      // ignore
    }
  }

  resetSession(): { sessionId: string } {
    this.abortTurn();
    // Expire any pending approvals cleanly
    for (const [id, p] of this.pendingApprovals.entries()) {
      this.fleet.repos.approvals.decide(id, "expired", { decisionNote: "Session reset" });
      p.resolve({ approved: false, args: {}, note: "Session reset by operator" });
    }
    this.pendingApprovals.clear();
    this.session?.dispose();
    this.session = undefined;
    this.sessionInitPromise = undefined;
    this.supervisedEvalRunIds.clear();
    this.supervisedJobIds.clear();
    this.interventions.splice(0, this.interventions.length);
    this.sessionId = createId("cmd");
    this.setBusyState(false);
    return { sessionId: this.sessionId };
  }

  getState(): CommanderStateSnapshot {
    let modelLabel = "unknown";
    try {
      modelLabel = this.fleet.modelPool.getCommanderSelection().label;
    } catch {
      // ignore
    }
    return {
      sessionId: this.sessionId,
      mode: this.mode,
      patrolEnabled: this.patrolEnabled,
      busy: this.busy,
      busyReason: this.busyReason,
      modelLabel,
      supervisedEvalRunIds: [...this.supervisedEvalRunIds],
      supervisedJobIds: [...this.supervisedJobIds],
      interventions: [...this.interventions],
      messages: this.fleet.repos.commanderMessages.listBySession(this.sessionId, 200),
      pendingApprovals: this.fleet.repos.approvals.listPending(this.sessionId),
      recentApprovals: this.fleet.repos.approvals.listRecent(30),
    };
  }

  dispose(): void {
    this.disposed = true;
    if (this.wakeupTimer) {
      clearTimeout(this.wakeupTimer);
      this.wakeupTimer = undefined;
    }
    for (const unsub of this.unsubs) unsub();
    this.unsubs.length = 0;

    for (const [id, p] of this.pendingApprovals.entries()) {
      this.fleet.repos.approvals.decide(id, "expired", { decisionNote: "Runtime disposed" });
      p.resolve({ approved: false, args: {}, note: "Commander shutting down" });
    }
    this.pendingApprovals.clear();

    try {
      void this.session?.abort();
      this.session?.dispose();
    } catch {
      // ignore
    }
    this.session = undefined;
  }
}
