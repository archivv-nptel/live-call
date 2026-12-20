-- R27-F71: Offline Air-Gapped Tactical LAN SFU Mode
-- Compatible with SQLite WAL and PostgreSQL.

CREATE TABLE IF NOT EXISTS f71_lan_sfu_rooms (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    lan_subnet_cidr TEXT NOT NULL,
    mdns_service_name TEXT NOT NULL,
    local_stt_endpoint TEXT NOT NULL,
    local_tts_endpoint TEXT NOT NULL,
    ntp_available INTEGER NOT NULL DEFAULT 0,
    clock_sync_mode TEXT NOT NULL,
    max_lan_peers INTEGER NOT NULL DEFAULT 32,
    external_egress_blocked INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f71_rooms_tenant_status
    ON f71_lan_sfu_rooms (tenant_id, status, created_at);

CREATE INDEX IF NOT EXISTS idx_f71_rooms_tenant_name
    ON f71_lan_sfu_rooms (tenant_id, name);

CREATE TABLE IF NOT EXISTS f71_lan_peers (
    peer_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    callsign TEXT NOT NULL,
    peer_ip TEXT NOT NULL,
    clock_sync_mode TEXT NOT NULL,
    degraded_mode INTEGER NOT NULL DEFAULT 0,
    effective_mode TEXT NOT NULL,
    joined_at TEXT NOT NULL,
    FOREIGN KEY (room_id) REFERENCES f71_lan_sfu_rooms(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f71_peers_tenant_room
    ON f71_lan_peers (tenant_id, room_id, joined_at);

CREATE TABLE IF NOT EXISTS f71_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS f71_usage_ledger (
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

CREATE INDEX IF NOT EXISTS idx_f71_ledger_tenant_created
    ON f71_usage_ledger (tenant_id, created_at);
