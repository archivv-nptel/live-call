-- R27-F09: R22 Authzed ReBAC & Tenant Isolation
-- Compatible with SQLite 3 (WAL + foreign_keys=ON) and PostgreSQL 15+

CREATE TABLE IF NOT EXISTS live_call_core_f09_rebac_policies (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    zed_token TEXT NOT NULL,
    dag_json TEXT NOT NULL,
    rate_limit_rps INTEGER NOT NULL DEFAULT 100,
    burst_capacity INTEGER NOT NULL DEFAULT 200,
    status TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    policy_seal_sha256 TEXT NOT NULL,
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
    server_latency_ms REAL NOT NULL DEFAULT 0.0,
    created_by TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_f09_policies_tenant_status
    ON live_call_core_f09_rebac_policies (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_core_f09_rebac_tuples (
    tuple_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, tuple_id),
    FOREIGN KEY (tenant_id, policy_id)
        REFERENCES live_call_core_f09_rebac_policies (tenant_id, id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f09_tuples_lookup
    ON live_call_core_f09_rebac_tuples (tenant_id, policy_id, resource_type, resource_id, relation);

CREATE TABLE IF NOT EXISTS live_call_core_f09_usage_ledger (
    ledger_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    zed_token TEXT NOT NULL,
    server_latency_ms REAL NOT NULL DEFAULT 0.0,
    policy_seal_sha256 TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f09_ledger_tenant_time
    ON live_call_core_f09_usage_ledger (tenant_id, recorded_at);
