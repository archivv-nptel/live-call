-- R27-F78: P4 Pulse + Multi-Platform RTC Fabric
-- Compatible with SQLite WAL and PostgreSQL.

CREATE TABLE IF NOT EXISTS f78_pulse_fabrics (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    platform_targets_json TEXT NOT NULL,
    sso_provider TEXT NOT NULL DEFAULT 'r22_authzed',
    bound_services_json TEXT NOT NULL,
    hipaa_e2ee_enforced INTEGER NOT NULL DEFAULT 1 CHECK (hipaa_e2ee_enforced = 1),
    ai_online INTEGER NOT NULL DEFAULT 1 CHECK (ai_online IN (0, 1)),
    bridge_mode TEXT NOT NULL DEFAULT 'p4_pulse_unified_spine',
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f78_fabrics_tenant_created
    ON f78_pulse_fabrics (tenant_id, created_at);

CREATE INDEX IF NOT EXISTS idx_f78_fabrics_tenant_status
    ON f78_pulse_fabrics (tenant_id, status);

CREATE TABLE IF NOT EXISTS f78_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS f78_usage_ledger (
    entry_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_id TEXT,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f78_ledger_tenant_created
    ON f78_usage_ledger (tenant_id, created_at);
