-- R27-F12: Typed MCP Server & Tool-Schema Contract
-- Compatible with SQLite 3 (WAL + foreign_keys=ON) and PostgreSQL 15+

CREATE TABLE IF NOT EXISTS live_call_mcp_tool_invocations_f12 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'active',
    schema_json TEXT NOT NULL,
    required_capability TEXT NOT NULL DEFAULT '',
    requires_approval INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_f12_tools_tenant_status
    ON live_call_mcp_tool_invocations_f12 (tenant_id, status, updated_at);

CREATE INDEX IF NOT EXISTS idx_f12_tools_tenant_name
    ON live_call_mcp_tool_invocations_f12 (tenant_id, tool_name);

CREATE TABLE IF NOT EXISTS live_call_mcp_executions_f12 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    tool_id TEXT NOT NULL,
    arguments_json TEXT NOT NULL,
    approval_status TEXT NOT NULL DEFAULT 'pending',
    capability_token_hash TEXT NOT NULL DEFAULT '',
    approved_by TEXT NOT NULL DEFAULT '',
    result_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, tool_id)
        REFERENCES live_call_mcp_tool_invocations_f12 (tenant_id, id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f12_execs_tenant_tool_status
    ON live_call_mcp_executions_f12 (tenant_id, tool_id, approval_status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_mcp_usage_ledger_f12 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    tool_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f12_ledger_tenant_time
    ON live_call_mcp_usage_ledger_f12 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_mcp_idempotency_f12 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_f12_idempotency_tenant_created
    ON live_call_mcp_idempotency_f12 (tenant_id, created_at);
