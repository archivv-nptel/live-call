-- R27-F51: Deterministic Call-Session Replay & Diff
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_replay_sessions_f51 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_name TEXT NOT NULL,
    call_id TEXT NOT NULL,
    format_mode TEXT NOT NULL DEFAULT 'opus_event_json' CHECK (format_mode IN ('opus_event_json', 'event_json_only_fallback')),
    pii_masked INTEGER NOT NULL DEFAULT 1 CHECK (pii_masked IN (0, 1)),
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f51_sessions_tenant_status
    ON live_call_replay_sessions_f51 (tenant_id, status, updated_at);

CREATE INDEX IF NOT EXISTS idx_f51_sessions_tenant_call
    ON live_call_replay_sessions_f51 (tenant_id, call_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_replay_diffs_f51 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL REFERENCES live_call_replay_sessions_f51(id) ON DELETE CASCADE,
    baseline_turn_ms INTEGER NOT NULL,
    candidate_turn_ms INTEGER NOT NULL,
    delta_ms INTEGER NOT NULL,
    replay_mode TEXT NOT NULL,
    deterministic_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f51_diffs_tenant_session
    ON live_call_replay_diffs_f51 (tenant_id, session_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_replay_idempotency_f51 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_replay_usage_ledger_f51 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    session_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f51_ledger_tenant_created
    ON live_call_replay_usage_ledger_f51 (tenant_id, created_at);
