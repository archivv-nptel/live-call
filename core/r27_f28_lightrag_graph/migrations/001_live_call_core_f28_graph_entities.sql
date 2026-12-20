-- R27-F28: R42 LightRAG Multi-Hop Context Enrichment
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_graph_sync_entities_f28 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    graph_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    nodes_json TEXT NOT NULL,
    edges_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f28_graphs_tenant_status
    ON live_call_graph_sync_entities_f28 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_graph_queries_f28 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    graph_id TEXT NOT NULL REFERENCES live_call_graph_sync_entities_f28(id) ON DELETE CASCADE,
    seed_node TEXT NOT NULL,
    max_hops INTEGER NOT NULL,
    matched_nodes_json TEXT NOT NULL,
    query_mode TEXT NOT NULL CHECK (query_mode IN ('hybrid_2hop', 'degraded_1hop')),
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f28_queries_tenant_graph
    ON live_call_graph_queries_f28 (tenant_id, graph_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_graph_usage_ledger_f28 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    graph_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f28_ledger_tenant_created
    ON live_call_graph_usage_ledger_f28 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_graph_idempotency_f28 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
