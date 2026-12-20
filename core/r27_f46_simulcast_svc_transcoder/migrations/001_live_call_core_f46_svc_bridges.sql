-- R27-F46: SIP-to-WebRTC Simulcast SVC Transcoder
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_svc_bridges_f46 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    bridge_name TEXT NOT NULL,
    target_codec TEXT NOT NULL DEFAULT 'vp9_svc' CHECK (target_codec IN ('vp9_svc', 'av1_svc')),
    spatial_layers INTEGER NOT NULL DEFAULT 3,
    srtp_mode TEXT NOT NULL DEFAULT 'srtp_to_dtls_srtp',
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f46_bridges_tenant_status
    ON live_call_svc_bridges_f46 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_svc_transcodes_f46 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    bridge_id TEXT NOT NULL REFERENCES live_call_svc_bridges_f46(id) ON DELETE CASCADE,
    sip_call_id TEXT NOT NULL,
    transcode_lag_ms INTEGER NOT NULL,
    active_layers INTEGER NOT NULL,
    acceleration_pool TEXT NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f46_transcodes_tenant_bridge
    ON live_call_svc_transcodes_f46 (tenant_id, bridge_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_svc_usage_ledger_f46 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    bridge_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f46_ledger_tenant_created
    ON live_call_svc_usage_ledger_f46 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_svc_idempotency_f46 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
