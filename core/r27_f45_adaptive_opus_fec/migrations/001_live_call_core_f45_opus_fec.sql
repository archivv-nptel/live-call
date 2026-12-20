-- R27-F45: Adaptive Opus DTX & Packet-Loss FEC
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_opus_fec_profiles_f45 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    profile_name TEXT NOT NULL,
    max_bitrate_kbps INTEGER NOT NULL DEFAULT 32,
    dtx_enabled INTEGER NOT NULL DEFAULT 1,
    lbrr_enabled INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f45_profiles_tenant_status
    ON live_call_opus_fec_profiles_f45 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_opus_adaptations_f45 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    profile_id TEXT NOT NULL REFERENCES live_call_opus_fec_profiles_f45(id) ON DELETE CASCADE,
    packet_loss_pct REAL NOT NULL,
    effective_bitrate_kbps INTEGER NOT NULL,
    red_redundancy_level INTEGER NOT NULL,
    predicted_mos REAL NOT NULL,
    codec_mode TEXT NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f45_adapt_tenant_profile
    ON live_call_opus_adaptations_f45 (tenant_id, profile_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_opus_usage_ledger_f45 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    profile_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f45_ledger_tenant_created
    ON live_call_opus_usage_ledger_f45 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_opus_idempotency_f45 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
