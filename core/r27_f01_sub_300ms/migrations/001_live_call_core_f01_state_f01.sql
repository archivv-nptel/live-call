-- Postgres-compatible DDL for R27-F01: Sub-300ms Full-Duplex Voice Turn-Taking
-- Entity: live_call_core_f01_state_f01 + room E2EE guard + immutable usage ledger

CREATE TABLE IF NOT EXISTS live_call_core_f01_state_f01 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    room_id TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    response_json TEXT NOT NULL,
    events_json TEXT NOT NULL,
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
    server_latency_ms REAL NOT NULL DEFAULT 0.0,
    correlation_id TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_f01_tenant_status
    ON live_call_core_f01_state_f01 (tenant_id, status, updated_at);

CREATE INDEX IF NOT EXISTS idx_f01_tenant_room
    ON live_call_core_f01_state_f01 (tenant_id, room_id);

CREATE TABLE IF NOT EXISTS live_call_core_f01_checkpoints (
    execution_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    step_index INTEGER NOT NULL,
    node_id TEXT NOT NULL,
    state TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, execution_id, step_index)
);

CREATE TABLE IF NOT EXISTS live_call_core_f01_room_e2ee (
    tenant_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    e2ee_enabled INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, room_id)
);

CREATE TABLE IF NOT EXISTS live_call_core_f01_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    execution_id TEXT NOT NULL,
    units_consumed INTEGER NOT NULL DEFAULT 1,
    recorded_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f01_usage_tenant
    ON live_call_core_f01_usage_ledger (tenant_id, recorded_at);
