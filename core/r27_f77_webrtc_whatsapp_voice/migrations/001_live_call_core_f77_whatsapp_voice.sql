-- R27-F77: Native Carrier WebRTC-to-WhatsApp Voice
-- Compatible with SQLite WAL and PostgreSQL.

CREATE TABLE IF NOT EXISTS f77_whatsapp_bridges (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    wa_phone_number_id TEXT NOT NULL DEFAULT 'wa-num-001',
    region TEXT NOT NULL DEFAULT 'IN',
    meta_policy_verified INTEGER NOT NULL DEFAULT 1 CHECK (meta_policy_verified = 1),
    wa_to_agent_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 145.0,
    api_quota_exceeded INTEGER NOT NULL DEFAULT 0 CHECK (api_quota_exceeded IN (0, 1)),
    fallback_pstn_did TEXT NOT NULL DEFAULT '+14155550199',
    transport_mode TEXT NOT NULL DEFAULT 'whatsapp_webrtc_native',
    sla_breached INTEGER NOT NULL DEFAULT 0 CHECK (sla_breached IN (0, 1)),
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f77_bridges_tenant_created
    ON f77_whatsapp_bridges (tenant_id, created_at);

CREATE INDEX IF NOT EXISTS idx_f77_bridges_tenant_region_status
    ON f77_whatsapp_bridges (tenant_id, region, status);

CREATE TABLE IF NOT EXISTS f77_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS f77_usage_ledger (
    entry_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    bridge_id TEXT,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f77_ledger_tenant_created
    ON f77_usage_ledger (tenant_id, created_at);
