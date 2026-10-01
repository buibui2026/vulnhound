"""内嵌 schema：v1（M0 八表）。迁移向前兼容，版本号落 PRAGMA user_version。"""

SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS targets(
  id INTEGER PRIMARY KEY, url TEXT UNIQUE NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS authorizations(
  id INTEGER PRIMARY KEY, target_pattern TEXT NOT NULL, scope_json TEXT NOT NULL,
  allowed_check_ids_json TEXT NOT NULL, expires_at TEXT NOT NULL,
  approved_by TEXT NOT NULL, notes TEXT);
CREATE TABLE IF NOT EXISTS scans(
  id TEXT PRIMARY KEY, target_id TEXT NOT NULL, state TEXT NOT NULL,
  phase TEXT, requested_checks_json TEXT NOT NULL,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL, error_ctx TEXT);
CREATE TABLE IF NOT EXISTS scan_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT NOT NULL,
  from_state TEXT NOT NULL, to_state TEXT NOT NULL, phase TEXT,
  trigger TEXT NOT NULL, reason TEXT, ts TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS http_trace(
  id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, method TEXT NOT NULL, url TEXT NOT NULL,
  status INTEGER, latency_ms REAL, initiator TEXT NOT NULL,
  finding_id TEXT, ts TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS findings(
  id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, check_id TEXT NOT NULL, entry_id TEXT NOT NULL,
  severity TEXT NOT NULL, cwe TEXT, status TEXT NOT NULL, triage_reason TEXT);
CREATE TABLE IF NOT EXISTS evidence(
  id TEXT PRIMARY KEY, finding_id TEXT NOT NULL, request_snippet TEXT,
  response_snippet TEXT, poc_steps_json TEXT, http_trace_ids_json TEXT);
CREATE TABLE IF NOT EXISTS agent_traces(
  id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, role TEXT NOT NULL,
  messages_digest TEXT, tool_calls_json TEXT, tokens_in INTEGER, tokens_out INTEGER,
  output_digest TEXT, ts TEXT NOT NULL);
"""
