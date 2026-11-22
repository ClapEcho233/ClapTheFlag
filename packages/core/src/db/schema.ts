export const SCHEMA_SQL = `
-- 1. Eval / Competition runs
CREATE TABLE IF NOT EXISTS eval_runs (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  source TEXT NOT NULL,
  strategy_mode TEXT NOT NULL,
  config_json TEXT NOT NULL,
  status TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT
);

-- 2. Single challenge jobs
CREATE TABLE IF NOT EXISTS challenge_jobs (
  id TEXT PRIMARY KEY,
  eval_run_id TEXT REFERENCES eval_runs(id),
  challenge_id TEXT NOT NULL,
  challenge_json TEXT NOT NULL,
  strategy_mode TEXT NOT NULL,
  image_profile TEXT,
  status TEXT NOT NULL,
  accepted_flag TEXT,
  total_cost_usd REAL DEFAULT 0,
  memory_cost_usd REAL DEFAULT 0,
  total_input_tokens INTEGER DEFAULT 0,
  total_output_tokens INTEGER DEFAULT 0,
  duration_ms INTEGER DEFAULT 0,
  failure_reason TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_challenge_jobs_eval_run ON challenge_jobs(eval_run_id);
CREATE INDEX IF NOT EXISTS idx_challenge_jobs_status ON challenge_jobs(status);

-- 3. Worker sessions
CREATE TABLE IF NOT EXISTS worker_sessions (
  id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES challenge_jobs(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  parent_worker_id TEXT,
  model_id TEXT NOT NULL,
  sandbox_id TEXT,
  pi_session_file TEXT NOT NULL,
  active_leaf_id TEXT,
  status TEXT NOT NULL,
  cost_usd REAL DEFAULT 0,
  turns INTEGER DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_worker_sessions_job ON worker_sessions(job_id);

-- 4. Immutable raw tool execution traces
CREATE TABLE IF NOT EXISTS tool_traces (
  id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES challenge_jobs(id) ON DELETE CASCADE,
  worker_id TEXT NOT NULL REFERENCES worker_sessions(id) ON DELETE CASCADE,
  branch_node_id TEXT,
  turn_index INTEGER NOT NULL,
  tool_name TEXT NOT NULL,
  args_json TEXT NOT NULL,
  raw_output TEXT NOT NULL,
  exit_code INTEGER,
  duration_ms INTEGER,
  signal_score INTEGER DEFAULT 0,
  injection_risk TEXT DEFAULT 'none',
  injection_detail_json TEXT,
  curated_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tool_traces_job_curated ON tool_traces(job_id, curated_at);
CREATE INDEX IF NOT EXISTS idx_tool_traces_worker ON tool_traces(worker_id, turn_index);

CREATE VIRTUAL TABLE IF NOT EXISTS tool_traces_fts USING fts5(
  id UNINDEXED,
  job_id UNINDEXED,
  tool_name,
  args_json,
  raw_output,
  content='tool_traces',
  content_rowid='rowid'
);

CREATE TRIGGER IF NOT EXISTS tool_traces_ai AFTER INSERT ON tool_traces BEGIN
  INSERT INTO tool_traces_fts(rowid, id, job_id, tool_name, args_json, raw_output)
  VALUES (new.rowid, new.id, new.job_id, new.tool_name, new.args_json, new.raw_output);
END;

CREATE TRIGGER IF NOT EXISTS tool_traces_ad AFTER DELETE ON tool_traces BEGIN
  INSERT INTO tool_traces_fts(tool_traces_fts, rowid, id, job_id, tool_name, args_json, raw_output)
  VALUES ('delete', old.rowid, old.id, old.job_id, old.tool_name, old.args_json, old.raw_output);
END;

CREATE TRIGGER IF NOT EXISTS tool_traces_au AFTER UPDATE OF tool_name, args_json, raw_output ON tool_traces BEGIN
  INSERT INTO tool_traces_fts(tool_traces_fts, rowid, id, job_id, tool_name, args_json, raw_output)
  VALUES ('delete', old.rowid, old.id, old.job_id, old.tool_name, old.args_json, old.raw_output);
  INSERT INTO tool_traces_fts(rowid, id, job_id, tool_name, args_json, raw_output)
  VALUES (new.rowid, new.id, new.job_id, new.tool_name, new.args_json, new.raw_output);
END;

-- 5. Evidence ledger
CREATE TABLE IF NOT EXISTS memory_ledger (
  id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES challenge_jobs(id) ON DELETE CASCADE,
  scope TEXT NOT NULL,
  epistemic_status TEXT NOT NULL,
  kind TEXT NOT NULL,
  topic TEXT NOT NULL,
  claim TEXT NOT NULL,
  citations_json TEXT NOT NULL,
  falsifiable_by TEXT,
  contradicts_id TEXT,
  source_worker_id TEXT,
  branch_node_id TEXT,
  revision INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_memory_ledger_job_scope ON memory_ledger(job_id, scope, epistemic_status);

-- 6. Living briefs
CREATE TABLE IF NOT EXISTS memory_briefs (
  job_id TEXT NOT NULL REFERENCES challenge_jobs(id) ON DELETE CASCADE,
  scope TEXT NOT NULL,
  revision INTEGER NOT NULL,
  token_count INTEGER NOT NULL,
  max_tokens INTEGER NOT NULL,
  markdown TEXT NOT NULL,
  referenced_ledger_ids_json TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (job_id, scope)
);

-- 7. Memory curation & citation audit trail
CREATE TABLE IF NOT EXISTS memory_audit_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id TEXT NOT NULL REFERENCES challenge_jobs(id) ON DELETE CASCADE,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target_ledger_id TEXT,
  detail_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_memory_audit_job ON memory_audit_events(job_id, seq);

-- 8. Session tree node index
CREATE TABLE IF NOT EXISTS session_tree_nodes (
  node_id TEXT PRIMARY KEY,
  worker_id TEXT NOT NULL REFERENCES worker_sessions(id) ON DELETE CASCADE,
  parent_node_id TEXT,
  entry_type TEXT NOT NULL,
  label TEXT,
  summary TEXT,
  tokens INTEGER DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_session_tree_worker ON session_tree_nodes(worker_id);

-- 9. Commander approvals queue
CREATE TABLE IF NOT EXISTS commander_approvals (
  id TEXT PRIMARY KEY,
  commander_session_id TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  args_json TEXT NOT NULL,
  rationale TEXT NOT NULL,
  estimated_cost_usd REAL,
  status TEXT NOT NULL,
  decision_note TEXT,
  created_at TEXT NOT NULL,
  decided_at TEXT
);

-- 10. Guardrail interceptions & rollbacks
CREATE TABLE IF NOT EXISTS guardrail_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id TEXT NOT NULL REFERENCES challenge_jobs(id) ON DELETE CASCADE,
  worker_id TEXT NOT NULL REFERENCES worker_sessions(id) ON DELETE CASCADE,
  trace_id TEXT REFERENCES tool_traces(id),
  category TEXT NOT NULL,
  severity TEXT NOT NULL,
  summary TEXT NOT NULL,
  detail_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_guardrail_events_job ON guardrail_events(job_id, seq);

-- 11. Commander conversation & event-wakeup log
CREATE TABLE IF NOT EXISTS commander_messages (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  role TEXT NOT NULL,
  content TEXT NOT NULL,
  tool_name TEXT,
  tool_args_json TEXT,
  tool_result_json TEXT,
  event_type TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_commander_messages_session ON commander_messages(session_id, created_at);
CREATE INDEX IF NOT EXISTS idx_commander_approvals_status ON commander_approvals(status, created_at);
`;
