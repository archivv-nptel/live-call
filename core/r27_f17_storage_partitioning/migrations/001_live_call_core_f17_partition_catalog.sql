-- R27-F17: Postgres/Object-Store Partitioning & Backup
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_storage_partition_catalog_f17 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    table_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    hash_buckets INTEGER NOT NULL DEFAULT 16,
    range_granularity TEXT NOT NULL CHECK (range_granularity IN ('daily', 'weekly', 'monthly')),
    retention_days INTEGER NOT NULL DEFAULT 90,
    object_store_bucket TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f17_catalog_tenant_status
    ON live_call_storage_partition_catalog_f17 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_storage_backups_f17 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    catalog_id TEXT NOT NULL REFERENCES live_call_storage_partition_catalog_f17(id) ON DELETE CASCADE,
    partition_key TEXT NOT NULL,
    snapshot_sha256 TEXT NOT NULL,
    byte_size INTEGER NOT NULL DEFAULT 0,
    verified INTEGER NOT NULL DEFAULT 0,
    backup_status TEXT NOT NULL CHECK (backup_status IN ('completed', 'verified', 'failed')),
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f17_backups_tenant_catalog
    ON live_call_storage_backups_f17 (tenant_id, catalog_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_storage_usage_ledger_f17 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    catalog_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f17_ledger_tenant_created
    ON live_call_storage_usage_ledger_f17 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_storage_idempotency_f17 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
