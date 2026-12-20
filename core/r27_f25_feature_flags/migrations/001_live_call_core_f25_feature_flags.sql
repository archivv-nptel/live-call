-- R27-F25: R16 Feature Flags & Controlled Rollout SDK
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_feature_flags_f25 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    flag_key TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    rollout_pct INTEGER NOT NULL DEFAULT 0,
    kill_switch INTEGER NOT NULL DEFAULT 0,
    default_variant TEXT NOT NULL DEFAULT 'control',
    treatment_variant TEXT NOT NULL DEFAULT 'treatment',
    salt TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f25_flags_tenant_status
    ON live_call_feature_flags_f25 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_experiment_assignments_f25 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    flag_id TEXT NOT NULL REFERENCES live_call_feature_flags_f25(id) ON DELETE CASCADE,
    subject_key TEXT NOT NULL,
    bucket INTEGER NOT NULL,
    assigned_variant TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f25_assign_tenant_flag
    ON live_call_experiment_assignments_f25 (tenant_id, flag_id, subject_key);

CREATE TABLE IF NOT EXISTS live_call_flags_usage_ledger_f25 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    flag_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f25_ledger_tenant_created
    ON live_call_flags_usage_ledger_f25 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_flags_idempotency_f25 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
