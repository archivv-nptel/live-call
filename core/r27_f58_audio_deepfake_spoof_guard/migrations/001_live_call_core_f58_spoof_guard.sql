-- R27-F58: Real-Time Audio Deepfake & Spoof Guard
-- SQLite WAL + PostgreSQL compatible schema with tenant-scoped indexes & ON DELETE CASCADE

CREATE TABLE IF NOT EXISTS live_call_spoof_policies_f58 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    policy_name TEXT NOT NULL,
    spoof_threshold REAL NOT NULL DEFAULT 0.75 CHECK (spoof_threshold >= 0.0 AND spoof_threshold <= 1.0),
    onnx_model_id TEXT NOT NULL DEFAULT 'aasist-onnx-int8',
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'disabled')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f58_policies_tenant_status
    ON live_call_spoof_policies_f58 (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS live_call_spoof_alerts_f58 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    call_id TEXT NOT NULL,
    spoof_score REAL NOT NULL CHECK (spoof_score >= 0.0 AND spoof_score <= 1.0),
    action_taken TEXT NOT NULL,
    inference_ms REAL NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    FOREIGN KEY (policy_id) REFERENCES live_call_spoof_policies_f58(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f58_alerts_tenant_policy
    ON live_call_spoof_alerts_f58 (tenant_id, policy_id, created_at DESC);

CREATE TABLE IF NOT EXISTS live_call_spoof_idempotency_f58 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_spoof_usage_ledger_f58 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    policy_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f58_ledger_tenant_created
    ON live_call_spoof_usage_ledger_f58 (tenant_id, created_at DESC);
