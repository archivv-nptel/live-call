-- R27-F70: Voice-Agent Prompt & Latency Canary Roll
-- Compatible with SQLite WAL and PostgreSQL.

CREATE TABLE IF NOT EXISTS live_call_f70_rollouts (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    rollout_name TEXT NOT NULL,
    prompt_version TEXT NOT NULL,
    traffic_percent INTEGER NOT NULL DEFAULT 5,
    min_eval_calls INTEGER NOT NULL DEFAULT 50,
    min_mos_threshold REAL NOT NULL DEFAULT 3.6,
    max_p95_latency_ms REAL NOT NULL DEFAULT 350.0,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f70_rollouts_tenant_name
    ON live_call_f70_rollouts (tenant_id, rollout_name);

CREATE TABLE IF NOT EXISTS live_call_f70_evaluations (
    eval_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    rollout_id TEXT NOT NULL,
    sample_calls INTEGER NOT NULL,
    canary_mos REAL NOT NULL,
    canary_p95_latency_ms REAL NOT NULL,
    decision TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (rollout_id) REFERENCES live_call_f70_rollouts(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f70_evals_tenant_rollout
    ON live_call_f70_evaluations (tenant_id, rollout_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_f70_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_f70_ledger (
    entry_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    rollout_id TEXT,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f70_ledger_tenant_created
    ON live_call_f70_ledger (tenant_id, created_at);
