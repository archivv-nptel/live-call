-- R27-F04: Live Avatar & Multimodal Video Agents
-- Postgres-compatible schema with composite tenant idempotency, cascading frames,
-- and an immutable append-only usage ledger.

CREATE TABLE IF NOT EXISTS live_call_core_f04_avatars (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    room_id TEXT NOT NULL,
    avatar_profile TEXT NOT NULL,
    fps_target INTEGER NOT NULL,
    lip_sync_score DOUBLE PRECISION NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_f04_avatars_tenant_created
    ON live_call_core_f04_avatars (tenant_id, created_at);

CREATE INDEX IF NOT EXISTS idx_f04_avatars_tenant_room
    ON live_call_core_f04_avatars (tenant_id, room_id);

CREATE TABLE IF NOT EXISTS live_call_core_f04_frames (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES live_call_core_f04_avatars (id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    frame_index INTEGER NOT NULL,
    audio_offset_ms DOUBLE PRECISION NOT NULL,
    viseme_alignment DOUBLE PRECISION NOT NULL,
    render_latency_ms DOUBLE PRECISION NOT NULL,
    fallback_mode TEXT NOT NULL,
    frame_attestation TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f04_frames_session_index
    ON live_call_core_f04_frames (session_id, frame_index);

CREATE INDEX IF NOT EXISTS idx_f04_frames_tenant_session
    ON live_call_core_f04_frames (tenant_id, session_id);

-- Immutable append-only usage ledger: intentionally has NO foreign-key cascade delete
-- so billing and audit telemetry survive session deletion.
CREATE TABLE IF NOT EXISTS live_call_core_f04_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    billable_frames INTEGER NOT NULL DEFAULT 0,
    render_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    fallback_used BOOLEAN NOT NULL DEFAULT FALSE,
    audit_checksum TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f04_usage_tenant_recorded
    ON live_call_core_f04_usage_ledger (tenant_id, recorded_at);
