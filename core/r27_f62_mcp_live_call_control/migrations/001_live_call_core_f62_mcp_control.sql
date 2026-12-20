-- R27-F62: MCP Live-Call Control & Diagnostics
-- SQLite WAL + PostgreSQL compatible schema with tenant-scoped composite indexes & ON DELETE CASCADE

CREATE TABLE IF NOT EXISTS live_call_f62_mcp_bindings (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    binding_name TEXT NOT NULL,
    call_id TEXT NOT NULL,
    mcp_server_url TEXT NOT NULL,
    max_spend_usd_per_call REAL NOT NULL DEFAULT 5.0 CHECK (max_spend_usd_per_call >= 0.0),
    current_spend_usd REAL NOT NULL DEFAULT 0.0 CHECK (current_spend_usd >= 0.0),
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f62_bindings_tenant_status
    ON live_call_f62_mcp_bindings (tenant_id, status, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_f62_bindings_tenant_call
    ON live_call_f62_mcp_bindings (tenant_id, call_id);

CREATE TABLE IF NOT EXISTS live_call_f62_tool_invocations (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    binding_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    estimated_cost_usd REAL NOT NULL DEFAULT 0.0 CHECK (estimated_cost_usd >= 0.0),
    arguments_json TEXT NOT NULL,
    result_status TEXT NOT NULL,
    result_json TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    FOREIGN KEY (binding_id) REFERENCES live_call_f62_mcp_bindings(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f62_invocations_tenant_binding
    ON live_call_f62_tool_invocations (tenant_id, binding_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_f62_invocations_tenant_tool
    ON live_call_f62_tool_invocations (tenant_id, tool_name, created_at DESC);

CREATE TABLE IF NOT EXISTS live_call_f62_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_f62_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    binding_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f62_ledger_tenant_created
    ON live_call_f62_ledger (tenant_id, created_at DESC);
