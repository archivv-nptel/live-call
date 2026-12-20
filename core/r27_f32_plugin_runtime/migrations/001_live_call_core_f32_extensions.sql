-- R27-F32: Sandboxed Plugin & Marketplace Hook Runtime
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_installed_extensions_f32 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    plugin_slug TEXT NOT NULL,
    hook_event TEXT NOT NULL,
    capabilities_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f32_extensions_tenant_status
    ON live_call_installed_extensions_f32 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_plugin_invocations_f32 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    extension_id TEXT NOT NULL REFERENCES live_call_installed_extensions_f32(id) ON DELETE CASCADE,
    requested_capability TEXT NOT NULL,
    allowed INTEGER NOT NULL,
    cold_start_ms REAL NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f32_invocations_tenant_extension
    ON live_call_plugin_invocations_f32 (tenant_id, extension_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_plugin_usage_ledger_f32 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    extension_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f32_ledger_tenant_created
    ON live_call_plugin_usage_ledger_f32 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_plugin_idempotency_f32 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
