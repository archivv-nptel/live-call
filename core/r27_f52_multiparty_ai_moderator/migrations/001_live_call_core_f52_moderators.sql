-- R27-F52: Multi-Party AI Moderator & Breakout SFU
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_moderator_rooms_f52 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    room_name TEXT NOT NULL,
    max_active_talkers INTEGER NOT NULL DEFAULT 10,
    spatial_mux_enabled INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f52_rooms_tenant_status
    ON live_call_moderator_rooms_f52 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_moderator_turns_f52 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    room_id TEXT NOT NULL REFERENCES live_call_moderator_rooms_f52(id) ON DELETE CASCADE,
    speaker_id TEXT NOT NULL,
    acl_allowed INTEGER NOT NULL,
    floor_lock_mode TEXT NOT NULL,
    active_talker_count INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f52_turns_tenant_room
    ON live_call_moderator_turns_f52 (tenant_id, room_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_moderator_idempotency_f52 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_moderator_usage_ledger_f52 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    room_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f52_ledger_tenant_created
    ON live_call_moderator_usage_ledger_f52 (tenant_id, created_at);
