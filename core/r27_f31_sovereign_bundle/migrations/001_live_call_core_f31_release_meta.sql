-- R27-F31: Air-Gapped Sovereign Docker/Helm Bundle
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_deployment_release_meta_f31 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    release_name TEXT NOT NULL,
    chart_version TEXT NOT NULL,
    air_gapped INTEGER NOT NULL DEFAULT 1,
    images_json TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f31_releases_tenant_status
    ON live_call_deployment_release_meta_f31 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_gitops_reconciliations_f31 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    release_id TEXT NOT NULL REFERENCES live_call_deployment_release_meta_f31(id) ON DELETE CASCADE,
    target_cluster TEXT NOT NULL,
    reconcile_status TEXT NOT NULL CHECK (reconcile_status IN ('converged', 'degraded_readonly')),
    boot_estimate_s INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f31_reconciliations_tenant_release
    ON live_call_gitops_reconciliations_f31 (tenant_id, release_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_sovereign_usage_ledger_f31 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    release_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f31_ledger_tenant_created
    ON live_call_sovereign_usage_ledger_f31 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_sovereign_idempotency_f31 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
