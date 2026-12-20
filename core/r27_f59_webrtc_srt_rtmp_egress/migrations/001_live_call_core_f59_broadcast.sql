-- R27-F59: WebRTC-to-SRT/RTMP Broadcast Egress (WHIP/WHEP + Signed Stream Keys)
-- SQLite WAL + PostgreSQL compatible schema with tenant-scoped indexes & ON DELETE CASCADE

CREATE TABLE IF NOT EXISTS live_call_broadcast_streams_f59 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    stream_name TEXT NOT NULL,
    protocol TEXT NOT NULL CHECK (protocol IN ('srt', 'rtmp', 'whep')),
    keyframe_interval_sec INTEGER NOT NULL DEFAULT 2 CHECK (keyframe_interval_sec >= 1 AND keyframe_interval_sec <= 10),
    max_whep_viewers INTEGER NOT NULL DEFAULT 50000 CHECK (max_whep_viewers >= 1),
    stream_key_sha256 TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f59_streams_tenant_status
    ON live_call_broadcast_streams_f59 (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS live_call_broadcast_fanout_f59 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    stream_id TEXT NOT NULL,
    encoder_profile TEXT NOT NULL,
    glass_lag_ms REAL NOT NULL,
    active_viewers INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    FOREIGN KEY (stream_id) REFERENCES live_call_broadcast_streams_f59(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f59_fanout_tenant_stream
    ON live_call_broadcast_fanout_f59 (tenant_id, stream_id, created_at DESC);

CREATE TABLE IF NOT EXISTS live_call_broadcast_idempotency_f59 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_broadcast_usage_ledger_f59 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    stream_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f59_ledger_tenant_created
    ON live_call_broadcast_usage_ledger_f59 (tenant_id, created_at DESC);
