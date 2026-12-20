-- R27-F69: Spatial 3D Audio Mixing for Virtual Rooms
-- Compatible with SQLite WAL and PostgreSQL.

CREATE TABLE IF NOT EXISTS live_call_f69_rooms (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    room_name TEXT NOT NULL,
    hrtf_profile TEXT NOT NULL,
    max_mix_latency_ms REAL NOT NULL DEFAULT 10.0,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f69_rooms_tenant_name
    ON live_call_f69_rooms (tenant_id, room_name);

CREATE TABLE IF NOT EXISTS live_call_f69_mix_frames (
    frame_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    speaker_id TEXT NOT NULL,
    azimuth_deg REAL NOT NULL,
    elevation_deg REAL NOT NULL,
    distance_m REAL NOT NULL,
    output_mode TEXT NOT NULL,
    mix_latency_ms REAL NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (room_id) REFERENCES live_call_f69_rooms(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f69_frames_tenant_room
    ON live_call_f69_mix_frames (tenant_id, room_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_f69_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_f69_ledger (
    entry_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    room_id TEXT,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f69_ledger_tenant_created
    ON live_call_f69_ledger (tenant_id, created_at);
