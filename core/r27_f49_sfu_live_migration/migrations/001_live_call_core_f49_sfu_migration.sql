-- R27-F49: Zero-Downtime Live-Call SFU Migration
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_sfu_drain_plans_f49 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    source_node TEXT NOT NULL,
    target_node TEXT NOT NULL,
    dual_publish_overlap_ms INTEGER NOT NULL DEFAULT 3000,
    preserve_sframe_keys INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f49_plans_tenant_status
    ON live_call_sfu_drain_plans_f49 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_sfu_handoffs_f49 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    plan_id TEXT NOT NULL REFERENCES live_call_sfu_drain_plans_f49(id) ON DELETE CASCADE,
    room_id TEXT NOT NULL,
    ice_handoff_ms INTEGER NOT NULL,
    sframe_key_hash TEXT NOT NULL,
    handoff_mode TEXT NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f49_handoffs_tenant_plan
    ON live_call_sfu_handoffs_f49 (tenant_id, plan_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_sfu_migration_usage_ledger_f49 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    plan_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f49_ledger_tenant_created
    ON live_call_sfu_migration_usage_ledger_f49 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_sfu_migration_idempotency_f49 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
