-- R27-F64: Multi-Tenant Concurrency & Burst Quotas
-- Compatible with SQLite WAL and PostgreSQL.

CREATE TABLE IF NOT EXISTS live_call_f64_quotas (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    pool_name TEXT NOT NULL,
    base_limit INTEGER NOT NULL,
    burst_limit INTEGER NOT NULL,
    active_slots INTEGER NOT NULL DEFAULT 0,
    burst_slots_used INTEGER NOT NULL DEFAULT 0,
    qos_tier TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f64_quotas_tenant_pool
    ON live_call_f64_quotas (tenant_id, pool_name);

CREATE TABLE IF NOT EXISTS live_call_f64_leases (
    lease_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    quota_id TEXT NOT NULL,
    call_id TEXT NOT NULL,
    is_burst INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    released_at TEXT,
    FOREIGN KEY (quota_id) REFERENCES live_call_f64_quotas(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f64_leases_tenant_quota
    ON live_call_f64_leases (tenant_id, quota_id, status);

CREATE TABLE IF NOT EXISTS live_call_f64_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_f64_ledger (
    entry_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    quota_id TEXT,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f64_ledger_tenant_created
    ON live_call_f64_ledger (tenant_id, created_at);
