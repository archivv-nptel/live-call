-- R27-F07: Multi-Region Edge TURN/SFU Routing
-- Compatible with SQLite 3 (WAL + foreign_keys=ON) and PostgreSQL 15+

CREATE TABLE IF NOT EXISTS live_call_core_f07_edge_nodes (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    region TEXT NOT NULL,
    turn_uri TEXT NOT NULL,
    sfu_uri TEXT NOT NULL,
    capacity_pct REAL NOT NULL DEFAULT 0.0,
    rtt_ms REAL NOT NULL DEFAULT 0.0,
    cooldown_until_epoch REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL,
    node_seal_sha256 TEXT NOT NULL,
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
    server_latency_ms REAL NOT NULL DEFAULT 0.0,
    created_by TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_f07_edge_nodes_tenant_region
    ON live_call_core_f07_edge_nodes (tenant_id, region, status);

CREATE TABLE IF NOT EXISTS live_call_core_f07_route_decisions (
    decision_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    call_session_id TEXT NOT NULL,
    caller_region TEXT NOT NULL,
    selected_region TEXT NOT NULL,
    route_score REAL NOT NULL,
    route_attestation_sha256 TEXT NOT NULL,
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
    server_latency_ms REAL NOT NULL DEFAULT 0.0,
    decided_by TEXT NOT NULL,
    decided_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, decision_id),
    FOREIGN KEY (tenant_id, node_id)
        REFERENCES live_call_core_f07_edge_nodes (tenant_id, id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f07_route_decisions_node
    ON live_call_core_f07_route_decisions (tenant_id, node_id, decided_at);

CREATE TABLE IF NOT EXISTS live_call_core_f07_usage_ledger (
    ledger_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    region TEXT NOT NULL,
    server_latency_ms REAL NOT NULL DEFAULT 0.0,
    seal_sha256 TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f07_ledger_tenant_time
    ON live_call_core_f07_usage_ledger (tenant_id, recorded_at);

CREATE TABLE IF NOT EXISTS live_call_core_f07_idempotency_keys (
    tenant_id TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_sha256 TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, endpoint, idempotency_key)
);
