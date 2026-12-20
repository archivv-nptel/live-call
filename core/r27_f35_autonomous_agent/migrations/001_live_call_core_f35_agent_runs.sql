-- R27-F35: Self-Optimizing Autonomous Domain Agent v2
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_autonomous_agent_graphs_f35 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_name TEXT NOT NULL,
    max_steps INTEGER NOT NULL DEFAULT 8,
    nodes_json TEXT NOT NULL,
    edges_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f35_graphs_tenant_status
    ON live_call_autonomous_agent_graphs_f35 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_autonomous_agent_runs_f35 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    graph_id TEXT NOT NULL REFERENCES live_call_autonomous_agent_graphs_f35(id) ON DELETE CASCADE,
    goal_prompt TEXT NOT NULL,
    executed_steps_json TEXT NOT NULL,
    run_status TEXT NOT NULL CHECK (run_status IN ('completed', 'degraded_human_review')),
    spinup_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f35_runs_tenant_graph
    ON live_call_autonomous_agent_runs_f35 (tenant_id, graph_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_agent_usage_ledger_f35 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    graph_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f35_ledger_tenant_created
    ON live_call_agent_usage_ledger_f35 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_agent_idempotency_f35 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
