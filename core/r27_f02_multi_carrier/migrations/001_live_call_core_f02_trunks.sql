-- R27-F02: Multi-Carrier PSTN SIP Trunk Mesh
-- Postgres-compatible DDL for trunk mesh configuration and immutable usage ledger.

CREATE TABLE IF NOT EXISTS live_call_core_f02_trunks (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    trunk_name TEXT NOT NULL,
    carrier TEXT NOT NULL,
    sip_uri TEXT NOT NULL,
    priority INTEGER NOT NULL CHECK (priority >= 1),
    cooldown_until DOUBLE PRECISION NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_f02_trunks_tenant_priority
    ON live_call_core_f02_trunks (tenant_id, status, priority, id);

CREATE INDEX IF NOT EXISTS idx_f02_trunks_tenant_cooldown
    ON live_call_core_f02_trunks (tenant_id, cooldown_until);

CREATE TABLE IF NOT EXISTS live_call_core_f02_usage_ledger (
    entry_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    trunk_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    carrier TEXT NOT NULL,
    units INTEGER NOT NULL DEFAULT 1 CHECK (units >= 0),
    audit_checksum TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f02_usage_tenant_recorded
    ON live_call_core_f02_usage_ledger (tenant_id, recorded_at);
