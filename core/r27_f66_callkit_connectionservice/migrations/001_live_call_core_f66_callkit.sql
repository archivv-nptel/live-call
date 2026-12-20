-- R27-F66: Cross-Platform CallKit & ConnectionService
-- Compatible with SQLite WAL and PostgreSQL.

CREATE TABLE IF NOT EXISTS live_call_f66_device_bindings (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    platform TEXT NOT NULL,
    push_transport TEXT NOT NULL,
    token_sha256 TEXT NOT NULL,
    device_label TEXT NOT NULL DEFAULT '',
    lock_screen_enabled INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f66_bindings_tenant_user
    ON live_call_f66_device_bindings (tenant_id, user_id);

CREATE INDEX IF NOT EXISTS idx_f66_bindings_tenant_platform
    ON live_call_f66_device_bindings (tenant_id, platform, status);

CREATE TABLE IF NOT EXISTS live_call_f66_wake_events (
    wake_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    binding_id TEXT NOT NULL,
    call_id TEXT NOT NULL,
    transport_used TEXT NOT NULL,
    wake_latency_ms INTEGER NOT NULL,
    sla_met INTEGER NOT NULL,
    degraded_mode INTEGER NOT NULL DEFAULT 0,
    lock_screen_metadata_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (binding_id) REFERENCES live_call_f66_device_bindings(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f66_wake_tenant_binding
    ON live_call_f66_wake_events (tenant_id, binding_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_f66_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_f66_ledger (
    entry_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    binding_id TEXT,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f66_ledger_tenant_created
    ON live_call_f66_ledger (tenant_id, created_at);
