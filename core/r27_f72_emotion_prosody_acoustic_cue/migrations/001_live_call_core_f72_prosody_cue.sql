-- R27-F72: Real-Time Emotion & Prosody Acoustic Cue
-- Compatible with SQLite WAL and PostgreSQL.

CREATE TABLE IF NOT EXISTS f72_prosody_sessions (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    call_session_id TEXT NOT NULL DEFAULT 'call-default',
    pitch_hz DOUBLE PRECISION NOT NULL DEFAULT 185.0,
    energy_dbfs DOUBLE PRECISION NOT NULL DEFAULT -18.0,
    speaking_rate_wpm INTEGER NOT NULL DEFAULT 145,
    signal_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 32.5,
    ephemeral_frame_digest TEXT NOT NULL DEFAULT '',
    advisory_only INTEGER NOT NULL DEFAULT 1 CHECK (advisory_only = 1),
    tone_hint TEXT NOT NULL DEFAULT 'neutral_steady',
    sla_breached INTEGER NOT NULL DEFAULT 0 CHECK (sla_breached IN (0, 1)),
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f72_sessions_tenant_created
    ON f72_prosody_sessions (tenant_id, created_at);

CREATE INDEX IF NOT EXISTS idx_f72_sessions_tenant_call_status
    ON f72_prosody_sessions (tenant_id, call_session_id, status);

CREATE TABLE IF NOT EXISTS f72_cue_events (
    cue_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    pitch_hz DOUBLE PRECISION NOT NULL,
    energy_dbfs DOUBLE PRECISION NOT NULL,
    speaking_rate_wpm INTEGER NOT NULL,
    signal_latency_ms DOUBLE PRECISION NOT NULL,
    ephemeral_frame_digest TEXT NOT NULL DEFAULT '',
    advisory_only INTEGER NOT NULL DEFAULT 1 CHECK (advisory_only = 1),
    tone_hint TEXT NOT NULL,
    effective_mode TEXT NOT NULL,
    sla_breached INTEGER NOT NULL CHECK (sla_breached IN (0, 1)),
    degraded_mode INTEGER NOT NULL DEFAULT 0 CHECK (degraded_mode IN (0, 1)),
    created_at TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES f72_prosody_sessions(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f72_cues_tenant_session_created
    ON f72_cue_events (tenant_id, session_id, created_at);

CREATE TABLE IF NOT EXISTS f72_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS f72_usage_ledger (
    entry_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_id TEXT,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f72_ledger_tenant_created
    ON f72_usage_ledger (tenant_id, created_at);
