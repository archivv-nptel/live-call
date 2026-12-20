-- R27-F61: Ambient Background-Soundscape Mixer
-- SQLite WAL + PostgreSQL compatible schema with tenant-scoped indexes & ON DELETE CASCADE

CREATE TABLE IF NOT EXISTS live_call_f61_soundscapes (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    profile_name TEXT NOT NULL,
    preset TEXT NOT NULL CHECK (preset IN ('office_ambience', 'soft_cafe', 'comfort_noise_pink', 'call_center_subtle')),
    floor_db REAL NOT NULL DEFAULT -42.0 CHECK (floor_db >= -60.0 AND floor_db <= -20.0),
    min_ducking_snr_db REAL NOT NULL DEFAULT 15.0 CHECK (min_ducking_snr_db >= 0.0 AND min_ducking_snr_db <= 40.0),
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f61_soundscapes_tenant_status
    ON live_call_f61_soundscapes (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS live_call_f61_mix_events (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    soundscape_id TEXT NOT NULL,
    active_speech_snr_db REAL NOT NULL,
    requested_floor_db REAL NOT NULL,
    applied_floor_db REAL NOT NULL,
    ducked INTEGER NOT NULL CHECK (ducked IN (0, 1)),
    applied_mode TEXT NOT NULL,
    mix_ms REAL NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    FOREIGN KEY (soundscape_id) REFERENCES live_call_f61_soundscapes(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f61_mix_events_tenant_soundscape
    ON live_call_f61_mix_events (tenant_id, soundscape_id, created_at DESC);

CREATE TABLE IF NOT EXISTS live_call_f61_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_f61_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    soundscape_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f61_ledger_tenant_created
    ON live_call_f61_ledger (tenant_id, created_at DESC);
