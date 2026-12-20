-- R27-F55: Sub-Second Live Captions Data-Channel (WebRTC SCTP / WCAG 2.2 AA)
-- SQLite WAL + PostgreSQL compatible schema with tenant-scoped indexes & ON DELETE CASCADE

CREATE TABLE IF NOT EXISTS live_call_caption_channels_f55 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    channel_name TEXT NOT NULL,
    language_code TEXT NOT NULL DEFAULT 'en-US',
    sctp_ordered INTEGER NOT NULL DEFAULT 1 CHECK (sctp_ordered IN (0, 1)),
    transcript_opt_in INTEGER NOT NULL DEFAULT 0 CHECK (transcript_opt_in IN (0, 1)),
    wcag_profile TEXT NOT NULL DEFAULT 'wcag_2_2_aa',
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f55_channels_tenant_status
    ON live_call_caption_channels_f55 (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS live_call_caption_frames_f55 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    channel_id TEXT NOT NULL,
    seq_no INTEGER NOT NULL,
    speaker_label TEXT NOT NULL,
    caption_text TEXT NOT NULL,
    transport_mode TEXT NOT NULL,
    lag_ms REAL NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    FOREIGN KEY (channel_id) REFERENCES live_call_caption_channels_f55(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f55_frames_tenant_channel
    ON live_call_caption_frames_f55 (tenant_id, channel_id, seq_no ASC);

CREATE TABLE IF NOT EXISTS live_call_caption_idempotency_f55 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_caption_usage_ledger_f55 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    channel_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f55_ledger_tenant_created
    ON live_call_caption_usage_ledger_f55 (tenant_id, created_at DESC);
