import type { SqliteDatabase } from "./database.js";
import { nowIso } from "../ids.js";
import type {
  ApprovalStatus,
  ChallengeJobRecord,
  ChallengeSpec,
  CommanderApprovalRecord,
  CommanderMessageRecord,
  CommanderMessageRole,
  EpistemicStatus,
  EvalRunRecord,
  GuardrailEventRecord,
  InjectionRisk,
  JobStatus,
  LivingBriefDoc,
  MemoryAuditEventRecord,
  MemoryLedgerEntry,
  MemoryScope,
  SandboxImageProfile,
  SessionTreeNodeRecord,
  ToolTraceRecord,
  TraceCitation,
  WorkerSessionRecord,
  WorkerStatus,
} from "../types.js";

function mapJobRow(row: Record<string, unknown>): ChallengeJobRecord {
  return {
    id: String(row.id),
    evalRunId: row.eval_run_id ? String(row.eval_run_id) : undefined,
    challengeId: String(row.challenge_id),
    challenge: JSON.parse(String(row.challenge_json)) as ChallengeSpec,
    strategyMode: String(row.strategy_mode) as ChallengeJobRecord["strategyMode"],
    imageProfile: row.image_profile
      ? (String(row.image_profile) as SandboxImageProfile)
      : undefined,
    status: String(row.status) as JobStatus,
    acceptedFlag: row.accepted_flag ? String(row.accepted_flag) : undefined,
    totalCostUsd: Number(row.total_cost_usd ?? 0),
    memoryCostUsd: Number(row.memory_cost_usd ?? 0),
    totalInputTokens: Number(row.total_input_tokens ?? 0),
    totalOutputTokens: Number(row.total_output_tokens ?? 0),
    durationMs: Number(row.duration_ms ?? 0),
    failureReason: row.failure_reason ? String(row.failure_reason) : undefined,
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  };
}

function mapWorkerRow(row: Record<string, unknown>): WorkerSessionRecord {
  return {
    id: String(row.id),
    jobId: String(row.job_id),
    role: String(row.role) as WorkerSessionRecord["role"],
    parentWorkerId: row.parent_worker_id ? String(row.parent_worker_id) : undefined,
    modelId: String(row.model_id),
    sandboxId: row.sandbox_id ? String(row.sandbox_id) : undefined,
    piSessionFile: String(row.pi_session_file),
    activeLeafId: row.active_leaf_id ? String(row.active_leaf_id) : undefined,
    status: String(row.status) as WorkerStatus,
    costUsd: Number(row.cost_usd ?? 0),
    turns: Number(row.turns ?? 0),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  };
}

function mapTraceRow(row: Record<string, unknown>): ToolTraceRecord {
  return {
    id: String(row.id),
    jobId: String(row.job_id),
    workerId: String(row.worker_id),
    branchNodeId: row.branch_node_id ? String(row.branch_node_id) : undefined,
    turnIndex: Number(row.turn_index),
    toolName: String(row.tool_name),
    argsJson: String(row.args_json),
    rawOutput: String(row.raw_output),
    exitCode: row.exit_code !== null && row.exit_code !== undefined ? Number(row.exit_code) : undefined,
    durationMs: row.duration_ms !== null && row.duration_ms !== undefined ? Number(row.duration_ms) : undefined,
    signalScore: Number(row.signal_score ?? 0),
    injectionRisk: String(row.injection_risk ?? "none") as InjectionRisk,
    injectionDetailJson: row.injection_detail_json ? String(row.injection_detail_json) : undefined,
    curatedAt: row.curated_at ? String(row.curated_at) : undefined,
    createdAt: String(row.created_at),
  };
}

function mapLedgerRow(row: Record<string, unknown>): MemoryLedgerEntry {
  return {
    id: String(row.id),
    jobId: String(row.job_id),
    scope: String(row.scope) as MemoryScope,
    epistemicStatus: String(row.epistemic_status) as EpistemicStatus,
    kind: String(row.kind) as MemoryLedgerEntry["kind"],
    topic: String(row.topic),
    claim: String(row.claim),
    citations: JSON.parse(String(row.citations_json)) as TraceCitation[],
    falsifiableBy: row.falsifiable_by ? String(row.falsifiable_by) : undefined,
    contradictsId: row.contradicts_id ? String(row.contradicts_id) : undefined,
    sourceWorkerId: row.source_worker_id ? String(row.source_worker_id) : undefined,
    branchNodeId: row.branch_node_id ? String(row.branch_node_id) : undefined,
    revision: Number(row.revision),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  };
}

function mapBriefRow(row: Record<string, unknown>): LivingBriefDoc {
  return {
    jobId: String(row.job_id),
    scope: String(row.scope) as MemoryScope,
    revision: Number(row.revision),
    tokenCount: Number(row.token_count),
    maxTokens: Number(row.max_tokens),
    markdown: String(row.markdown),
    referencedLedgerIds: JSON.parse(String(row.referenced_ledger_ids_json)) as string[],
    updatedAt: String(row.updated_at),
  };
}

function mapGuardrailRow(row: Record<string, unknown>): GuardrailEventRecord {
  return {
    seq: Number(row.seq),
    jobId: String(row.job_id),
    workerId: String(row.worker_id),
    traceId: row.trace_id ? String(row.trace_id) : undefined,
    category: String(row.category) as GuardrailEventRecord["category"],
    severity: String(row.severity) as GuardrailEventRecord["severity"],
    summary: String(row.summary),
    detailJson: String(row.detail_json),
    createdAt: String(row.created_at),
  };
}

function mapAuditRow(row: Record<string, unknown>): MemoryAuditEventRecord {
  return {
    seq: Number(row.seq),
    jobId: String(row.job_id),
    actor: String(row.actor) as MemoryAuditEventRecord["actor"],
    action: String(row.action) as MemoryAuditEventRecord["action"],
    targetLedgerId: row.target_ledger_id ? String(row.target_ledger_id) : undefined,
    detailJson: String(row.detail_json),
    createdAt: String(row.created_at),
  };
}

function mapApprovalRow(row: Record<string, unknown>): CommanderApprovalRecord {
  return {
    id: String(row.id),
    commanderSessionId: String(row.commander_session_id),
    toolName: String(row.tool_name),
    argsJson: String(row.args_json),
    rationale: String(row.rationale),
    estimatedCostUsd:
      row.estimated_cost_usd !== null && row.estimated_cost_usd !== undefined
        ? Number(row.estimated_cost_usd)
        : undefined,
    status: String(row.status) as ApprovalStatus,
    decisionNote: row.decision_note ? String(row.decision_note) : undefined,
    createdAt: String(row.created_at),
    decidedAt: row.decided_at ? String(row.decided_at) : undefined,
  };
}

function mapCommanderMessageRow(row: Record<string, unknown>): CommanderMessageRecord {
  return {
    id: String(row.id),
    sessionId: String(row.session_id),
    role: String(row.role) as CommanderMessageRole,
    content: String(row.content),
    toolName: row.tool_name ? String(row.tool_name) : undefined,
    toolArgsJson: row.tool_args_json ? String(row.tool_args_json) : undefined,
    toolResultJson: row.tool_result_json ? String(row.tool_result_json) : undefined,
    eventType: row.event_type ? String(row.event_type) : undefined,
    createdAt: String(row.created_at),
  };
}

export interface Repositories {
  evalRuns: {
    create(record: EvalRunRecord): void;
    finish(id: string, status: "completed" | "cancelled", finishedAt?: string): void;
    getById(id: string): EvalRunRecord | undefined;
    listRecent(limit?: number): EvalRunRecord[];
  };
  jobs: {
    create(record: ChallengeJobRecord): void;
    update(
      id: string,
      patch: Partial<
        Pick<
          ChallengeJobRecord,
          | "status"
          | "imageProfile"
          | "acceptedFlag"
          | "totalCostUsd"
          | "memoryCostUsd"
          | "totalInputTokens"
          | "totalOutputTokens"
          | "durationMs"
          | "failureReason"
        >
      >,
    ): void;
    addCost(
      id: string,
      delta: {
        costUsd?: number;
        memoryCostUsd?: number;
        inputTokens?: number;
        outputTokens?: number;
      },
    ): void;
    getById(id: string): ChallengeJobRecord | undefined;
    listByEvalRun(evalRunId: string): ChallengeJobRecord[];
    listRecent(limit?: number): ChallengeJobRecord[];
    listByStatus(statuses: JobStatus[], limit?: number): ChallengeJobRecord[];
  };
  workers: {
    create(record: WorkerSessionRecord): void;
    update(
      id: string,
      patch: Partial<
        Pick<
          WorkerSessionRecord,
          "status" | "modelId" | "sandboxId" | "activeLeafId" | "costUsd" | "turns"
        >
      >,
    ): void;
    getById(id: string): WorkerSessionRecord | undefined;
    listByJob(jobId: string): WorkerSessionRecord[];
  };
  toolTraces: {
    insert(record: ToolTraceRecord): void;
    getById(id: string): ToolTraceRecord | undefined;
    listUncurated(jobId: string, limit?: number): ToolTraceRecord[];
    listRecentUncurated(jobId: string, limit?: number): ToolTraceRecord[];
    countUncurated(jobId: string): number;
    countByJob(jobId: string): number;
    markCurated(traceIds: string[], curatedAt?: string): void;
    updateInjectionRisk(id: string, risk: InjectionRisk, detailJson?: string): void;
    listByJob(jobId: string, limit?: number, offset?: number): ToolTraceRecord[];
    listRecentByJob(jobId: string, limit?: number, workerId?: string): ToolTraceRecord[];
    listByWorker(workerId: string, limit?: number): ToolTraceRecord[];
    searchFts(jobId: string, query: string, limit?: number): ToolTraceRecord[];
    findContainingText(jobId: string, needle: string, limit?: number): ToolTraceRecord[];
  };
  memory: {
    upsertLedger(entry: MemoryLedgerEntry): void;
    getLedgerById(id: string): MemoryLedgerEntry | undefined;
    listLedgerByJob(
      jobId: string,
      filter?: { scopes?: MemoryScope[]; statuses?: EpistemicStatus[]; kinds?: MemoryLedgerEntry["kind"][] },
    ): MemoryLedgerEntry[];
    updateLedgerStatus(
      id: string,
      status: EpistemicStatus,
      extra?: { contradictsId?: string; claim?: string },
    ): void;
    supersedeByScope(
      jobId: string,
      scopes: MemoryScope[],
      statuses: EpistemicStatus[],
      excludeKinds?: MemoryLedgerEntry["kind"][],
    ): number;
    countLedger(
      jobId: string,
      filter?: { scopes?: MemoryScope[]; statuses?: EpistemicStatus[]; sourceWorkerId?: string },
    ): number;
    upsertBrief(brief: LivingBriefDoc): void;
    getBrief(jobId: string, scope: MemoryScope): LivingBriefDoc | undefined;
    listBriefsByJob(jobId: string): LivingBriefDoc[];
    insertAudit(event: Omit<MemoryAuditEventRecord, "seq">): void;
    listAuditsByJob(jobId: string, limit?: number): MemoryAuditEventRecord[];
  };
  sessionTree: {
    insertNode(node: SessionTreeNodeRecord): void;
    listByWorker(workerId: string): SessionTreeNodeRecord[];
  };
  guardrails: {
    insert(event: Omit<GuardrailEventRecord, "seq">): void;
    listByJob(jobId: string, limit?: number): GuardrailEventRecord[];
    countByCategory(jobId: string): Record<string, number>;
  };
  approvals: {
    create(record: CommanderApprovalRecord): void;
    getById(id: string): CommanderApprovalRecord | undefined;
    listPending(commanderSessionId?: string): CommanderApprovalRecord[];
    listRecent(limit?: number): CommanderApprovalRecord[];
    decide(
      id: string,
      status: Exclude<ApprovalStatus, "pending">,
      extra?: { decisionNote?: string; argsJson?: string; decidedAt?: string },
    ): CommanderApprovalRecord | undefined;
    expirePending(commanderSessionId?: string): number;
  };
  commanderMessages: {
    append(record: CommanderMessageRecord): void;
    listBySession(sessionId: string, limit?: number): CommanderMessageRecord[];
    listRecentSessions(limit?: number): string[];
    clearSession(sessionId: string): void;
  };
}

const FTS_STOPWORDS = new Set([
  "a", "an", "and", "are", "as", "at", "be", "been", "being", "but", "by", "can", "could",
  "did", "do", "does", "for", "from", "had", "has", "have", "how", "if", "in", "into", "is",
  "it", "its", "of", "on", "or", "our", "out", "should", "so", "that", "the", "their", "them",
  "then", "there", "these", "they", "this", "to", "was", "we", "were", "what", "when", "where",
  "which", "who", "why", "will", "with", "would", "you", "your",
]);

/** Sanitizes arbitrary free-text into safe FTS5 quoted tokens (filtering English stopwords). */
function tokenizeForFts(raw: string): string[] {
  const all = raw
    .replace(/[^\p{L}\p{N}_./:-]+/gu, " ")
    .trim()
    .split(/\s+/)
    .filter((t) => t.length >= 2);
  const meaningful = all.filter((t) => !FTS_STOPWORDS.has(t.toLowerCase()));
  const picked = meaningful.length > 0 ? meaningful : all;
  return [...new Set(picked)].slice(0, 20);
}

function toSafeFtsQuery(raw: string, joiner: "AND" | "OR" = "OR"): string {
  const tokens = tokenizeForFts(raw);
  if (tokens.length === 0) return "";
  return tokens.map((t) => `"${t.replace(/"/g, '""')}"`).join(` ${joiner} `);
}

export function createRepositories(db: SqliteDatabase): Repositories {
  const insertEvalStmt = db.prepare(`
    INSERT INTO eval_runs (id, name, source, strategy_mode, config_json, status, started_at, finished_at)
    VALUES (@id, @name, @source, @strategyMode, @configJson, @status, @startedAt, @finishedAt)
  `);

  const insertJobStmt = db.prepare(`
    INSERT INTO challenge_jobs (
      id, eval_run_id, challenge_id, challenge_json, strategy_mode, image_profile,
      status, accepted_flag, total_cost_usd, memory_cost_usd,
      total_input_tokens, total_output_tokens, duration_ms, failure_reason,
      created_at, updated_at
    ) VALUES (
      @id, @evalRunId, @challengeId, @challengeJson, @strategyMode, @imageProfile,
      @status, @acceptedFlag, @totalCostUsd, @memoryCostUsd,
      @totalInputTokens, @totalOutputTokens, @durationMs, @failureReason,
      @createdAt, @updatedAt
    )
  `);

  const insertWorkerStmt = db.prepare(`
    INSERT INTO worker_sessions (
      id, job_id, role, parent_worker_id, model_id, sandbox_id,
      pi_session_file, active_leaf_id, status, cost_usd, turns, created_at, updated_at
    ) VALUES (
      @id, @jobId, @role, @parentWorkerId, @modelId, @sandboxId,
      @piSessionFile, @activeLeafId, @status, @costUsd, @turns, @createdAt, @updatedAt
    )
  `);

  const insertTraceStmt = db.prepare(`
    INSERT INTO tool_traces (
      id, job_id, worker_id, branch_node_id, turn_index, tool_name, args_json,
      raw_output, exit_code, duration_ms, signal_score, injection_risk,
      injection_detail_json, curated_at, created_at
    ) VALUES (
      @id, @jobId, @workerId, @branchNodeId, @turnIndex, @toolName, @argsJson,
      @rawOutput, @exitCode, @durationMs, @signalScore, @injectionRisk,
      @injectionDetailJson, @curatedAt, @createdAt
    )
  `);

  const upsertLedgerStmt = db.prepare(`
    INSERT INTO memory_ledger (
      id, job_id, scope, epistemic_status, kind, topic, claim, citations_json,
      falsifiable_by, contradicts_id, source_worker_id, branch_node_id,
      revision, created_at, updated_at
    ) VALUES (
      @id, @jobId, @scope, @epistemicStatus, @kind, @topic, @claim, @citationsJson,
      @falsifiableBy, @contradictsId, @sourceWorkerId, @branchNodeId,
      @revision, @createdAt, @updatedAt
    )
    ON CONFLICT(id) DO UPDATE SET
      scope = excluded.scope,
      epistemic_status = excluded.epistemic_status,
      kind = excluded.kind,
      topic = excluded.topic,
      claim = excluded.claim,
      citations_json = excluded.citations_json,
      falsifiable_by = excluded.falsifiable_by,
      contradicts_id = excluded.contradicts_id,
      source_worker_id = COALESCE(excluded.source_worker_id, memory_ledger.source_worker_id),
      revision = memory_ledger.revision + 1,
      updated_at = excluded.updated_at
  `);

  const upsertBriefStmt = db.prepare(`
    INSERT INTO memory_briefs (
      job_id, scope, revision, token_count, max_tokens, markdown,
      referenced_ledger_ids_json, updated_at
    ) VALUES (
      @jobId, @scope, @revision, @tokenCount, @maxTokens, @markdown,
      @referencedLedgerIdsJson, @updatedAt
    )
    ON CONFLICT(job_id, scope) DO UPDATE SET
      revision = memory_briefs.revision + 1,
      token_count = excluded.token_count,
      max_tokens = excluded.max_tokens,
      markdown = excluded.markdown,
      referenced_ledger_ids_json = excluded.referenced_ledger_ids_json,
      updated_at = excluded.updated_at
  `);

  const insertAuditStmt = db.prepare(`
    INSERT INTO memory_audit_events (job_id, actor, action, target_ledger_id, detail_json, created_at)
    VALUES (@jobId, @actor, @action, @targetLedgerId, @detailJson, @createdAt)
  `);

  const insertNodeStmt = db.prepare(`
    INSERT OR REPLACE INTO session_tree_nodes (
      node_id, worker_id, parent_node_id, entry_type, label, summary, tokens, created_at
    ) VALUES (
      @nodeId, @workerId, @parentNodeId, @entryType, @label, @summary, @tokens, @createdAt
    )
  `);

  const insertGuardrailStmt = db.prepare(`
    INSERT INTO guardrail_events (
      job_id, worker_id, trace_id, category, severity, summary, detail_json, created_at
    ) VALUES (
      @jobId, @workerId, @traceId, @category, @severity, @summary, @detailJson, @createdAt
    )
  `);

  const insertApprovalStmt = db.prepare(`
    INSERT INTO commander_approvals (
      id, commander_session_id, tool_name, args_json, rationale, estimated_cost_usd,
      status, decision_note, created_at, decided_at
    ) VALUES (
      @id, @commanderSessionId, @toolName, @argsJson, @rationale, @estimatedCostUsd,
      @status, @decisionNote, @createdAt, @decidedAt
    )
  `);

  const insertCommanderMsgStmt = db.prepare(`
    INSERT INTO commander_messages (
      id, session_id, role, content, tool_name, tool_args_json, tool_result_json, event_type, created_at
    ) VALUES (
      @id, @sessionId, @role, @content, @toolName, @toolArgsJson, @toolResultJson, @eventType, @createdAt
    )
  `);

  return {
    evalRuns: {
      create(record) {
        insertEvalStmt.run({
          ...record,
          finishedAt: record.finishedAt ?? null,
        });
      },
      finish(id, status, finishedAt = nowIso()) {
        db.prepare(`UPDATE eval_runs SET status = ?, finished_at = ? WHERE id = ?`).run(
          status,
          finishedAt,
          id,
        );
      },
      getById(id) {
        const row = db.prepare(`SELECT * FROM eval_runs WHERE id = ?`).get(id) as
          | Record<string, unknown>
          | undefined;
        if (!row) return undefined;
        return {
          id: String(row.id),
          name: String(row.name),
          source: String(row.source) as EvalRunRecord["source"],
          strategyMode: String(row.strategy_mode) as EvalRunRecord["strategyMode"],
          configJson: String(row.config_json),
          status: String(row.status) as EvalRunRecord["status"],
          startedAt: String(row.started_at),
          finishedAt: row.finished_at ? String(row.finished_at) : undefined,
        };
      },
      listRecent(limit = 20) {
        const rows = db
          .prepare(`SELECT * FROM eval_runs ORDER BY started_at DESC LIMIT ?`)
          .all(limit) as Record<string, unknown>[];
        return rows.map((row) => ({
          id: String(row.id),
          name: String(row.name),
          source: String(row.source) as EvalRunRecord["source"],
          strategyMode: String(row.strategy_mode) as EvalRunRecord["strategyMode"],
          configJson: String(row.config_json),
          status: String(row.status) as EvalRunRecord["status"],
          startedAt: String(row.started_at),
          finishedAt: row.finished_at ? String(row.finished_at) : undefined,
        }));
      },
    },

    jobs: {
      create(record) {
        insertJobStmt.run({
          id: record.id,
          evalRunId: record.evalRunId ?? null,
          challengeId: record.challengeId,
          challengeJson: JSON.stringify(record.challenge),
          strategyMode: record.strategyMode,
          imageProfile: record.imageProfile ?? null,
          status: record.status,
          acceptedFlag: record.acceptedFlag ?? null,
          totalCostUsd: record.totalCostUsd,
          memoryCostUsd: record.memoryCostUsd,
          totalInputTokens: record.totalInputTokens,
          totalOutputTokens: record.totalOutputTokens,
          durationMs: record.durationMs,
          failureReason: record.failureReason ?? null,
          createdAt: record.createdAt,
          updatedAt: record.updatedAt,
        });
      },
      update(id, patch) {
        const sets: string[] = [];
        const params: Record<string, unknown> = { id, updatedAt: nowIso() };
        const map: Record<string, string> = {
          status: "status",
          imageProfile: "image_profile",
          acceptedFlag: "accepted_flag",
          totalCostUsd: "total_cost_usd",
          memoryCostUsd: "memory_cost_usd",
          totalInputTokens: "total_input_tokens",
          totalOutputTokens: "total_output_tokens",
          durationMs: "duration_ms",
          failureReason: "failure_reason",
        };
        for (const [k, col] of Object.entries(map)) {
          const val = (patch as Record<string, unknown>)[k];
          if (val !== undefined) {
            sets.push(`${col} = @${k}`);
            params[k] = val;
          }
        }
        sets.push("updated_at = @updatedAt");
        db.prepare(`UPDATE challenge_jobs SET ${sets.join(", ")} WHERE id = @id`).run(params);
      },
      addCost(id, delta) {
        db.prepare(`
          UPDATE challenge_jobs
          SET total_cost_usd = total_cost_usd + @costUsd,
              memory_cost_usd = memory_cost_usd + @memoryCostUsd,
              total_input_tokens = total_input_tokens + @inputTokens,
              total_output_tokens = total_output_tokens + @outputTokens,
              updated_at = @updatedAt
          WHERE id = @id
        `).run({
          id,
          costUsd: delta.costUsd ?? 0,
          memoryCostUsd: delta.memoryCostUsd ?? 0,
          inputTokens: delta.inputTokens ?? 0,
          outputTokens: delta.outputTokens ?? 0,
          updatedAt: nowIso(),
        });
      },
      getById(id) {
        const row = db.prepare(`SELECT * FROM challenge_jobs WHERE id = ?`).get(id) as
          | Record<string, unknown>
          | undefined;
        return row ? mapJobRow(row) : undefined;
      },
      listByEvalRun(evalRunId) {
        const rows = db
          .prepare(`SELECT * FROM challenge_jobs WHERE eval_run_id = ? ORDER BY created_at ASC`)
          .all(evalRunId) as Record<string, unknown>[];
        return rows.map(mapJobRow);
      },
      listRecent(limit = 30) {
        const rows = db
          .prepare(`SELECT * FROM challenge_jobs ORDER BY created_at DESC LIMIT ?`)
          .all(limit) as Record<string, unknown>[];
        return rows.map(mapJobRow);
      },
      listByStatus(statuses, limit = 50) {
        if (statuses.length === 0) return [];
        const placeholders = statuses.map(() => "?").join(",");
        const rows = db
          .prepare(
            `SELECT * FROM challenge_jobs WHERE status IN (${placeholders}) ORDER BY created_at DESC LIMIT ?`,
          )
          .all(...statuses, limit) as Record<string, unknown>[];
        return rows.map(mapJobRow);
      },
    },

    workers: {
      create(record) {
        insertWorkerStmt.run({
          ...record,
          parentWorkerId: record.parentWorkerId ?? null,
          sandboxId: record.sandboxId ?? null,
          activeLeafId: record.activeLeafId ?? null,
        });
      },
      update(id, patch) {
        const sets: string[] = [];
        const params: Record<string, unknown> = { id, updatedAt: nowIso() };
        const map: Record<string, string> = {
          status: "status",
          modelId: "model_id",
          sandboxId: "sandbox_id",
          activeLeafId: "active_leaf_id",
          costUsd: "cost_usd",
          turns: "turns",
        };
        for (const [k, col] of Object.entries(map)) {
          const val = (patch as Record<string, unknown>)[k];
          if (val !== undefined) {
            sets.push(`${col} = @${k}`);
            params[k] = val;
          }
        }
        sets.push("updated_at = @updatedAt");
        db.prepare(`UPDATE worker_sessions SET ${sets.join(", ")} WHERE id = @id`).run(params);
      },
      getById(id) {
        const row = db.prepare(`SELECT * FROM worker_sessions WHERE id = ?`).get(id) as
          | Record<string, unknown>
          | undefined;
        return row ? mapWorkerRow(row) : undefined;
      },
      listByJob(jobId) {
        const rows = db
          .prepare(`SELECT * FROM worker_sessions WHERE job_id = ? ORDER BY created_at ASC`)
          .all(jobId) as Record<string, unknown>[];
        return rows.map(mapWorkerRow);
      },
    },

    toolTraces: {
      insert(record) {
        insertTraceStmt.run({
          ...record,
          branchNodeId: record.branchNodeId ?? null,
          exitCode: record.exitCode ?? null,
          durationMs: record.durationMs ?? null,
          injectionDetailJson: record.injectionDetailJson ?? null,
          curatedAt: record.curatedAt ?? null,
        });
      },
      getById(id) {
        const row = db.prepare(`SELECT * FROM tool_traces WHERE id = ?`).get(id) as
          | Record<string, unknown>
          | undefined;
        return row ? mapTraceRow(row) : undefined;
      },
      listUncurated(jobId, limit = 25) {
        const rows = db
          .prepare(
            `SELECT * FROM tool_traces WHERE job_id = ? AND curated_at IS NULL ORDER BY created_at ASC, rowid ASC LIMIT ?`,
          )
          .all(jobId, limit) as Record<string, unknown>[];
        return rows.map(mapTraceRow);
      },
      listRecentUncurated(jobId, limit = 10) {
        const rows = db
          .prepare(
            `SELECT * FROM tool_traces WHERE job_id = ? AND curated_at IS NULL ORDER BY created_at DESC, rowid DESC LIMIT ?`,
          )
          .all(jobId, limit) as Record<string, unknown>[];
        return rows.reverse().map(mapTraceRow);
      },
      countUncurated(jobId) {
        const row = db
          .prepare(`SELECT COUNT(*) AS cnt FROM tool_traces WHERE job_id = ? AND curated_at IS NULL`)
          .get(jobId) as { cnt: number };
        return row.cnt;
      },
      countByJob(jobId) {
        const row = db
          .prepare(`SELECT COUNT(*) AS cnt FROM tool_traces WHERE job_id = ?`)
          .get(jobId) as { cnt: number };
        return row.cnt;
      },
      markCurated(traceIds, curatedAt = nowIso()) {
        if (traceIds.length === 0) return;
        const stmt = db.prepare(`UPDATE tool_traces SET curated_at = ? WHERE id = ?`);
        const tx = db.transaction((ids: string[]) => {
          for (const id of ids) {
            stmt.run(curatedAt, id);
          }
        });
        tx(traceIds);
      },
      updateInjectionRisk(id, risk, detailJson) {
        db.prepare(
          `UPDATE tool_traces SET injection_risk = ?, injection_detail_json = COALESCE(?, injection_detail_json) WHERE id = ?`,
        ).run(risk, detailJson ?? null, id);
      },
      listByJob(jobId, limit = 200, offset = 0) {
        const rows = db
          .prepare(`SELECT * FROM tool_traces WHERE job_id = ? ORDER BY rowid ASC LIMIT ? OFFSET ?`)
          .all(jobId, limit, offset) as Record<string, unknown>[];
        return rows.map(mapTraceRow);
      },
      listRecentByJob(jobId, limit = 80, workerId) {
        const rows = workerId
          ? (db
              .prepare(`SELECT * FROM tool_traces WHERE job_id = ? AND worker_id = ? ORDER BY rowid DESC LIMIT ?`)
              .all(jobId, workerId, limit) as Record<string, unknown>[])
          : (db
              .prepare(`SELECT * FROM tool_traces WHERE job_id = ? ORDER BY rowid DESC LIMIT ?`)
              .all(jobId, limit) as Record<string, unknown>[]);
        return rows.reverse().map(mapTraceRow);
      },
      listByWorker(workerId, limit = 200) {
        const rows = db
          .prepare(`SELECT * FROM tool_traces WHERE worker_id = ? ORDER BY rowid ASC LIMIT ?`)
          .all(workerId, limit) as Record<string, unknown>[];
        return rows.map(mapTraceRow);
      },
      searchFts(jobId, query, limit = 10) {
        const tokens = tokenizeForFts(query);
        if (tokens.length === 0) return [];
        const stmt = db.prepare(`
            SELECT t.*
            FROM tool_traces_fts f
            JOIN tool_traces t ON t.rowid = f.rowid
            WHERE tool_traces_fts MATCH ? AND t.job_id = ?
            ORDER BY bm25(tool_traces_fts)
            LIMIT ?
          `);
        // Prefer high-precision AND query first when multiple terms are supplied; fall back to OR if empty
        if (tokens.length > 1) {
          const andRows = stmt.all(toSafeFtsQuery(query, "AND"), jobId, limit) as Record<string, unknown>[];
          if (andRows.length > 0) return andRows.map(mapTraceRow);
        }
        const orRows = stmt.all(toSafeFtsQuery(query, "OR"), jobId, limit) as Record<string, unknown>[];
        return orRows.map(mapTraceRow);
      },
      findContainingText(jobId, needle, limit = 50) {
        if (!needle) return [];
        const rows = db
          .prepare(`
            SELECT * FROM tool_traces
            WHERE job_id = ?
              AND tool_name NOT IN ('submit_flag', 'propose_note', 'ask_memory')
              AND instr(raw_output, ?) > 0
            ORDER BY rowid ASC
            LIMIT ?
          `)
          .all(jobId, needle, limit) as Record<string, unknown>[];
        return rows.map(mapTraceRow);
      },
    },

    memory: {
      upsertLedger(entry) {
        upsertLedgerStmt.run({
          id: entry.id,
          jobId: entry.jobId,
          scope: entry.scope,
          epistemicStatus: entry.epistemicStatus,
          kind: entry.kind,
          topic: entry.topic,
          claim: entry.claim,
          citationsJson: JSON.stringify(entry.citations),
          falsifiableBy: entry.falsifiableBy ?? null,
          contradictsId: entry.contradictsId ?? null,
          sourceWorkerId: entry.sourceWorkerId ?? null,
          branchNodeId: entry.branchNodeId ?? null,
          revision: entry.revision,
          createdAt: entry.createdAt,
          updatedAt: entry.updatedAt,
        });
      },
      getLedgerById(id) {
        const row = db.prepare(`SELECT * FROM memory_ledger WHERE id = ?`).get(id) as
          | Record<string, unknown>
          | undefined;
        return row ? mapLedgerRow(row) : undefined;
      },
      listLedgerByJob(jobId, filter) {
        const clauses = ["job_id = ?"];
        const args: unknown[] = [jobId];
        if (filter?.scopes && filter.scopes.length > 0) {
          clauses.push(`scope IN (${filter.scopes.map(() => "?").join(",")})`);
          args.push(...filter.scopes);
        }
        if (filter?.statuses && filter.statuses.length > 0) {
          clauses.push(`epistemic_status IN (${filter.statuses.map(() => "?").join(",")})`);
          args.push(...filter.statuses);
        }
        if (filter?.kinds && filter.kinds.length > 0) {
          clauses.push(`kind IN (${filter.kinds.map(() => "?").join(",")})`);
          args.push(...filter.kinds);
        }
        const rows = db
          .prepare(`SELECT * FROM memory_ledger WHERE ${clauses.join(" AND ")} ORDER BY updated_at ASC`)
          .all(...args) as Record<string, unknown>[];
        return rows.map(mapLedgerRow);
      },
      updateLedgerStatus(id, status, extra) {
        db.prepare(`
          UPDATE memory_ledger
          SET epistemic_status = @status,
              contradicts_id = COALESCE(@contradictsId, contradicts_id),
              claim = COALESCE(@claim, claim),
              revision = revision + 1,
              updated_at = @updatedAt
          WHERE id = @id
        `).run({
          id,
          status,
          contradictsId: extra?.contradictsId ?? null,
          claim: extra?.claim ?? null,
          updatedAt: nowIso(),
        });
      },
      supersedeByScope(jobId, scopes, statuses, excludeKinds) {
        if (scopes.length === 0 || statuses.length === 0) return 0;
        const scopePlaceholders = scopes.map(() => "?").join(",");
        const statusPlaceholders = statuses.map(() => "?").join(",");
        const args: unknown[] = [nowIso(), jobId, ...scopes, ...statuses];
        let excludeSql = "";
        if (excludeKinds && excludeKinds.length > 0) {
          excludeSql = ` AND kind NOT IN (${excludeKinds.map(() => "?").join(",")})`;
          args.push(...excludeKinds);
        }
        const info = db
          .prepare(`
            UPDATE memory_ledger
            SET epistemic_status = 'superseded',
                revision = revision + 1,
                updated_at = ?
            WHERE job_id = ?
              AND scope IN (${scopePlaceholders})
              AND epistemic_status IN (${statusPlaceholders})${excludeSql}
          `)
          .run(...args);
        return info.changes;
      },
      countLedger(jobId, filter) {
        const clauses = ["job_id = ?"];
        const args: unknown[] = [jobId];
        if (filter?.scopes && filter.scopes.length > 0) {
          clauses.push(`scope IN (${filter.scopes.map(() => "?").join(",")})`);
          args.push(...filter.scopes);
        }
        if (filter?.statuses && filter.statuses.length > 0) {
          clauses.push(`epistemic_status IN (${filter.statuses.map(() => "?").join(",")})`);
          args.push(...filter.statuses);
        }
        if (filter?.sourceWorkerId) {
          clauses.push(`source_worker_id = ?`);
          args.push(filter.sourceWorkerId);
        }
        const row = db
          .prepare(`SELECT COUNT(*) AS cnt FROM memory_ledger WHERE ${clauses.join(" AND ")}`)
          .get(...args) as { cnt: number };
        return row.cnt;
      },
      upsertBrief(brief) {
        upsertBriefStmt.run({
          jobId: brief.jobId,
          scope: brief.scope,
          revision: brief.revision,
          tokenCount: brief.tokenCount,
          maxTokens: brief.maxTokens,
          markdown: brief.markdown,
          referencedLedgerIdsJson: JSON.stringify(brief.referencedLedgerIds),
          updatedAt: brief.updatedAt,
        });
      },
      getBrief(jobId, scope) {
        const row = db
          .prepare(`SELECT * FROM memory_briefs WHERE job_id = ? AND scope = ?`)
          .get(jobId, scope) as Record<string, unknown> | undefined;
        return row ? mapBriefRow(row) : undefined;
      },
      listBriefsByJob(jobId) {
        const rows = db
          .prepare(`SELECT * FROM memory_briefs WHERE job_id = ? ORDER BY scope ASC`)
          .all(jobId) as Record<string, unknown>[];
        return rows.map(mapBriefRow);
      },
      insertAudit(event) {
        insertAuditStmt.run({
          jobId: event.jobId,
          actor: event.actor,
          action: event.action,
          targetLedgerId: event.targetLedgerId ?? null,
          detailJson: event.detailJson,
          createdAt: event.createdAt,
        });
      },
      listAuditsByJob(jobId, limit = 100) {
        const rows = db
          .prepare(`SELECT * FROM memory_audit_events WHERE job_id = ? ORDER BY seq ASC LIMIT ?`)
          .all(jobId, limit) as Record<string, unknown>[];
        return rows.map(mapAuditRow);
      },
    },

    sessionTree: {
      insertNode(node) {
        insertNodeStmt.run({
          nodeId: node.nodeId,
          workerId: node.workerId,
          parentNodeId: node.parentNodeId ?? null,
          entryType: node.entryType,
          label: node.label ?? null,
          summary: node.summary ?? null,
          tokens: node.tokens,
          createdAt: node.createdAt,
        });
      },
      listByWorker(workerId) {
        const rows = db
          .prepare(`SELECT * FROM session_tree_nodes WHERE worker_id = ? ORDER BY created_at ASC`)
          .all(workerId) as Record<string, unknown>[];
        return rows.map((row) => ({
          nodeId: String(row.node_id),
          workerId: String(row.worker_id),
          parentNodeId: row.parent_node_id ? String(row.parent_node_id) : undefined,
          entryType: String(row.entry_type) as SessionTreeNodeRecord["entryType"],
          label: row.label ? String(row.label) : undefined,
          summary: row.summary ? String(row.summary) : undefined,
          tokens: Number(row.tokens ?? 0),
          createdAt: String(row.created_at),
        }));
      },
    },

    guardrails: {
      insert(event) {
        insertGuardrailStmt.run({
          jobId: event.jobId,
          workerId: event.workerId,
          traceId: event.traceId ?? null,
          category: event.category,
          severity: event.severity,
          summary: event.summary,
          detailJson: event.detailJson,
          createdAt: event.createdAt,
        });
      },
      listByJob(jobId, limit = 100) {
        const rows = db
          .prepare(`SELECT * FROM guardrail_events WHERE job_id = ? ORDER BY seq ASC LIMIT ?`)
          .all(jobId, limit) as Record<string, unknown>[];
        return rows.map(mapGuardrailRow);
      },
      countByCategory(jobId) {
        const rows = db
          .prepare(
            `SELECT category, COUNT(*) AS cnt FROM guardrail_events WHERE job_id = ? GROUP BY category`,
          )
          .all(jobId) as Array<{ category: string; cnt: number }>;
        const out: Record<string, number> = {};
        for (const r of rows) {
          out[r.category] = r.cnt;
        }
        return out;
      },
    },

    approvals: {
      create(record) {
        insertApprovalStmt.run({
          id: record.id,
          commanderSessionId: record.commanderSessionId,
          toolName: record.toolName,
          argsJson: record.argsJson,
          rationale: record.rationale,
          estimatedCostUsd: record.estimatedCostUsd ?? null,
          status: record.status,
          decisionNote: record.decisionNote ?? null,
          createdAt: record.createdAt,
          decidedAt: record.decidedAt ?? null,
        });
      },
      getById(id) {
        const row = db.prepare(`SELECT * FROM commander_approvals WHERE id = ?`).get(id) as
          | Record<string, unknown>
          | undefined;
        return row ? mapApprovalRow(row) : undefined;
      },
      listPending(commanderSessionId) {
        const rows = commanderSessionId
          ? (db
              .prepare(
                `SELECT * FROM commander_approvals WHERE status = 'pending' AND commander_session_id = ? ORDER BY created_at ASC`,
              )
              .all(commanderSessionId) as Record<string, unknown>[])
          : (db
              .prepare(`SELECT * FROM commander_approvals WHERE status = 'pending' ORDER BY created_at ASC`)
              .all() as Record<string, unknown>[]);
        return rows.map(mapApprovalRow);
      },
      listRecent(limit = 50) {
        const rows = db
          .prepare(`SELECT * FROM commander_approvals ORDER BY created_at DESC LIMIT ?`)
          .all(limit) as Record<string, unknown>[];
        return rows.map(mapApprovalRow);
      },
      decide(id, status, extra) {
        const decidedAt = extra?.decidedAt ?? nowIso();
        db.prepare(`
          UPDATE commander_approvals
          SET status = @status,
              decision_note = COALESCE(@decisionNote, decision_note),
              args_json = COALESCE(@argsJson, args_json),
              decided_at = @decidedAt
          WHERE id = @id
        `).run({
          id,
          status,
          decisionNote: extra?.decisionNote ?? null,
          argsJson: extra?.argsJson ?? null,
          decidedAt,
        });
        const row = db.prepare(`SELECT * FROM commander_approvals WHERE id = ?`).get(id) as
          | Record<string, unknown>
          | undefined;
        return row ? mapApprovalRow(row) : undefined;
      },
      expirePending(commanderSessionId) {
        const decidedAt = nowIso();
        const info = commanderSessionId
          ? db
              .prepare(
                `UPDATE commander_approvals SET status = 'expired', decided_at = ? WHERE status = 'pending' AND commander_session_id = ?`,
              )
              .run(decidedAt, commanderSessionId)
          : db
              .prepare(`UPDATE commander_approvals SET status = 'expired', decided_at = ? WHERE status = 'pending'`)
              .run(decidedAt);
        return info.changes;
      },
    },

    commanderMessages: {
      append(record) {
        insertCommanderMsgStmt.run({
          id: record.id,
          sessionId: record.sessionId,
          role: record.role,
          content: record.content,
          toolName: record.toolName ?? null,
          toolArgsJson: record.toolArgsJson ?? null,
          toolResultJson: record.toolResultJson ?? null,
          eventType: record.eventType ?? null,
          createdAt: record.createdAt,
        });
      },
      listBySession(sessionId, limit = 200) {
        const rows = db
          .prepare(
            `SELECT * FROM commander_messages WHERE session_id = ? ORDER BY created_at ASC, rowid ASC LIMIT ?`,
          )
          .all(sessionId, limit) as Record<string, unknown>[];
        return rows.map(mapCommanderMessageRow);
      },
      listRecentSessions(limit = 10) {
        const rows = db
          .prepare(
            `SELECT session_id FROM commander_messages GROUP BY session_id ORDER BY MAX(created_at) DESC LIMIT ?`,
          )
          .all(limit) as Array<{ session_id: string }>;
        return rows.map((r) => r.session_id);
      },
      clearSession(sessionId) {
        db.prepare(`DELETE FROM commander_messages WHERE session_id = ?`).run(sessionId);
      },
    },
  };
}
