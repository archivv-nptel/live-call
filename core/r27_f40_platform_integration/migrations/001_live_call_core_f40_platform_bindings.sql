-- R27-F40: P4 Sonora Voice Cloud Platform Integration
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_platform_bindings_f40 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    binding_name TEXT NOT NULL,
    wave_tag TEXT NOT NULL DEFAULT 'wave-1',
    stages_json TEXT NOT NULL,
    standalone_verified INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f40_bindings_tenant_status
    ON live_call_platform_bindings_f40 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_platform_dispatches_f40 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    binding_id TEXT NOT NULL REFERENCES live_call_platform_bindings_f40(id) ON DELETE CASCADE,
    call_session_id TEXT NOT NULL,
    executed_stages_json TEXT NOT NULL,
    dispatch_mode TEXT NOT NULL CHECK (dispatch_mode IN ('p4_integrated', 'standalone_l1_only')),
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f40_dispatches_tenant_binding
    ON live_call_platform_dispatches_f40 (tenant_id, binding_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_platform_usage_ledger_f40 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    binding_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f40_ledger_tenant_created
    ON live_call_platform_usage_ledger_f40 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_platform_idempotency_f40 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
