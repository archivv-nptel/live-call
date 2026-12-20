-- R27-F68: Dynamic SIP Emergency (E911/112) Routing
-- Compatible with SQLite WAL and PostgreSQL.

CREATE TABLE IF NOT EXISTS live_call_f68_e911_endpoints (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    did_number TEXT NOT NULL,
    emergency_code TEXT NOT NULL,
    psap_trunk TEXT NOT NULL,
    civic_address TEXT NOT NULL,
    country_code TEXT NOT NULL DEFAULT 'US',
    latitude REAL NOT NULL DEFAULT 37.7749,
    longitude REAL NOT NULL DEFAULT -122.4194,
    floor_label TEXT NOT NULL DEFAULT '',
    room_label TEXT NOT NULL DEFAULT '',
    address_verified INTEGER NOT NULL DEFAULT 0,
    direct_dial_enabled INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'pending',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f68_endpoints_tenant_did
    ON live_call_f68_e911_endpoints (tenant_id, did_number);

CREATE INDEX IF NOT EXISTS idx_f68_endpoints_tenant_status
    ON live_call_f68_e911_endpoints (tenant_id, status);

CREATE TABLE IF NOT EXISTS live_call_f68_psap_dispatches (
    dispatch_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    endpoint_id TEXT NOT NULL,
    call_id TEXT NOT NULL,
    emergency_code TEXT NOT NULL,
    selected_psap_trunk TEXT NOT NULL,
    pidf_lo_xml TEXT NOT NULL,
    dispatch_latency_ms REAL NOT NULL,
    sla_met INTEGER NOT NULL DEFAULT 1,
    degraded_mode INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (endpoint_id) REFERENCES live_call_f68_e911_endpoints(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f68_dispatches_tenant_endpoint
    ON live_call_f68_psap_dispatches (tenant_id, endpoint_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_f68_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_f68_ledger (
    entry_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    endpoint_id TEXT,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f68_ledger_tenant_created
    ON live_call_f68_ledger (tenant_id, created_at);
