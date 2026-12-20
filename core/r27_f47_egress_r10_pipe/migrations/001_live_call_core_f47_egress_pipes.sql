-- R27-F47: Real-Time Egress Live-Stream R10 Pipe
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_egress_pipes_f47 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    pipe_name TEXT NOT NULL,
    sample_rate_hz INTEGER NOT NULL DEFAULT 16000,
    ring_buffer_frames INTEGER NOT NULL DEFAULT 64,
    r22_consent_required INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f47_pipes_tenant_status
    ON live_call_egress_pipes_f47 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_egress_frames_f47 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    pipe_id TEXT NOT NULL REFERENCES live_call_egress_pipes_f47(id) ON DELETE CASCADE,
    room_id TEXT NOT NULL,
    frames_pushed INTEGER NOT NULL,
    dropped_frames INTEGER NOT NULL,
    latency_ms INTEGER NOT NULL,
    backpressure_mode TEXT NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f47_frames_tenant_pipe
    ON live_call_egress_frames_f47 (tenant_id, pipe_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_egress_usage_ledger_f47 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    pipe_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f47_ledger_tenant_created
    ON live_call_egress_usage_ledger_f47 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_egress_idempotency_f47 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
