-- R27-F39: Standalone Desktop Application (Tauri 2 Pro SIP Softphone & Workbench)
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_desktop_profiles_f39 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    device_name TEXT NOT NULL,
    os_platform TEXT NOT NULL CHECK (os_platform IN ('macos', 'windows', 'linux')),
    audio_driver TEXT NOT NULL,
    air_gapped INTEGER NOT NULL DEFAULT 0,
    sync_revision INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f39_profiles_tenant_status
    ON live_call_desktop_profiles_f39 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_desktop_deltas_f39 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    profile_id TEXT NOT NULL REFERENCES live_call_desktop_profiles_f39(id) ON DELETE CASCADE,
    base_revision INTEGER NOT NULL,
    new_revision INTEGER NOT NULL,
    delta_json TEXT NOT NULL,
    reconcile_status TEXT NOT NULL CHECK (reconcile_status IN ('merged', 'local_airgapped')),
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f39_deltas_tenant_profile
    ON live_call_desktop_deltas_f39 (tenant_id, profile_id, new_revision);

CREATE TABLE IF NOT EXISTS live_call_desktop_usage_ledger_f39 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    profile_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f39_ledger_tenant_created
    ON live_call_desktop_usage_ledger_f39 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_desktop_idempotency_f39 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
