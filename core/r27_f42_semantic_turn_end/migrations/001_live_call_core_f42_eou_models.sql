-- R27-F42: Semantic Turn-End Prediction Model
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_eou_profiles_f42 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    profile_name TEXT NOT NULL,
    locale TEXT NOT NULL DEFAULT 'en-US',
    eou_threshold REAL NOT NULL DEFAULT 0.65,
    silence_fallback_ms INTEGER NOT NULL DEFAULT 750,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f42_profiles_tenant_status
    ON live_call_eou_profiles_f42 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_eou_predictions_f42 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    profile_id TEXT NOT NULL REFERENCES live_call_eou_profiles_f42(id) ON DELETE CASCADE,
    transcript_tail TEXT NOT NULL,
    silence_ms INTEGER NOT NULL,
    eou_score REAL NOT NULL,
    turn_ended INTEGER NOT NULL,
    inference_ms INTEGER NOT NULL,
    engine_mode TEXT NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f42_predictions_tenant_profile
    ON live_call_eou_predictions_f42 (tenant_id, profile_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_eou_usage_ledger_f42 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    profile_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f42_ledger_tenant_created
    ON live_call_eou_usage_ledger_f42 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_eou_idempotency_f42 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
