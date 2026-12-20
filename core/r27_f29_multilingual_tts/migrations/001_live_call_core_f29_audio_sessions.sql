-- R27-F29: R02 Multilingual TTS & R10 Voice Command Mode
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_audio_media_sessions_f29 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_name TEXT NOT NULL,
    locale_code TEXT NOT NULL,
    codec TEXT NOT NULL CHECK (codec IN ('opus', 'pcm16')),
    vad_threshold_ms INTEGER NOT NULL DEFAULT 180,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f29_sessions_tenant_status
    ON live_call_audio_media_sessions_f29 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_voice_commands_f29 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL REFERENCES live_call_audio_media_sessions_f29(id) ON DELETE CASCADE,
    utterance_text TEXT NOT NULL,
    detected_intent TEXT NOT NULL,
    estimated_ttfa_ms INTEGER NOT NULL,
    chunk_count INTEGER NOT NULL,
    dispatch_mode TEXT NOT NULL CHECK (dispatch_mode IN ('streaming_opus', 'degraded_text_fallback')),
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f29_commands_tenant_session
    ON live_call_voice_commands_f29 (tenant_id, session_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_voice_usage_ledger_f29 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    session_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f29_ledger_tenant_created
    ON live_call_voice_usage_ledger_f29 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_voice_idempotency_f29 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
