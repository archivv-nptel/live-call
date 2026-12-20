-- R27-F50: Dynamic SIP Trunk Least-Cost Router (LCR + MOS Health Failover)
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_sip_lcr_trunks_f50 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    carrier_name TEXT NOT NULL,
    country_prefix TEXT NOT NULL,
    rate_per_min_micros INTEGER NOT NULL,
    mos_score REAL NOT NULL DEFAULT 4.3,
    quarantined INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f50_trunks_tenant_prefix
    ON live_call_sip_lcr_trunks_f50 (tenant_id, country_prefix, rate_per_min_micros);

CREATE TABLE IF NOT EXISTS live_call_sip_lcr_decisions_f50 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    selected_trunk_id TEXT NOT NULL REFERENCES live_call_sip_lcr_trunks_f50(id) ON DELETE CASCADE,
    dest_prefix TEXT NOT NULL,
    routing_mode TEXT NOT NULL,
    effective_rate_micros INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f50_decisions_tenant_trunk
    ON live_call_sip_lcr_decisions_f50 (tenant_id, selected_trunk_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_sip_lcr_usage_ledger_f50 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    trunk_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f50_ledger_tenant_created
    ON live_call_sip_lcr_usage_ledger_f50 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_sip_lcr_idempotency_f50 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
