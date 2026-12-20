-- R27-F41: Cascaded Geo-SFU Mesh Routing
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_sfu_mesh_topologies_f41 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    mesh_name TEXT NOT NULL,
    origin_region TEXT NOT NULL,
    cascade_regions_json TEXT NOT NULL,
    max_rtt_ms INTEGER NOT NULL DEFAULT 150,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f41_topologies_tenant_status
    ON live_call_sfu_mesh_topologies_f41 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_sfu_cascade_hops_f41 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    topology_id TEXT NOT NULL REFERENCES live_call_sfu_mesh_topologies_f41(id) ON DELETE CASCADE,
    caller_region TEXT NOT NULL,
    callee_region TEXT NOT NULL,
    hop_path_json TEXT NOT NULL,
    estimated_rtt_ms INTEGER NOT NULL,
    route_mode TEXT NOT NULL CHECK (route_mode IN ('cascaded_mesh', 'direct_origin', 'regional_fallback_room')),
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f41_hops_tenant_topology
    ON live_call_sfu_cascade_hops_f41 (tenant_id, topology_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_sfu_mesh_usage_ledger_f41 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    topology_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f41_ledger_tenant_created
    ON live_call_sfu_mesh_usage_ledger_f41 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_sfu_mesh_idempotency_f41 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
