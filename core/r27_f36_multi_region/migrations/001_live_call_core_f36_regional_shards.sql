-- R27-F36: Active-Active Multi-Region Geo-Replication
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_regional_shard_directory_f36 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    home_region TEXT NOT NULL,
    replica_regions_json TEXT NOT NULL,
    rpo_ms INTEGER NOT NULL DEFAULT 500,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f36_shards_tenant_status
    ON live_call_regional_shard_directory_f36 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_geo_route_probes_f36 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    shard_id TEXT NOT NULL REFERENCES live_call_regional_shard_directory_f36(id) ON DELETE CASCADE,
    client_region TEXT NOT NULL,
    routed_region TEXT NOT NULL,
    ttfb_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f36_probes_tenant_shard
    ON live_call_geo_route_probes_f36 (tenant_id, shard_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_multi_region_usage_ledger_f36 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    shard_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f36_ledger_tenant_created
    ON live_call_multi_region_usage_ledger_f36 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_multi_region_idempotency_f36 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
