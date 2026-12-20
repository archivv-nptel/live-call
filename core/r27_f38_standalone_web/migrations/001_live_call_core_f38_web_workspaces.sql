-- R27-F38: Standalone Web Application
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_web_workspaces_f38 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    workspace_name TEXT NOT NULL,
    theme_token TEXT NOT NULL DEFAULT 'system',
    enabled_routes_json TEXT NOT NULL,
    onboarding_completed INTEGER NOT NULL DEFAULT 0 CHECK (onboarding_completed IN (0, 1)),
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f38_workspaces_tenant_status
    ON live_call_web_workspaces_f38 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_web_route_bindings_f38 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL REFERENCES live_call_web_workspaces_f38(id) ON DELETE CASCADE,
    route_path TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f38_route_bindings_tenant_workspace
    ON live_call_web_route_bindings_f38 (tenant_id, workspace_id, route_path);

CREATE TABLE IF NOT EXISTS live_call_web_usage_ledger_f38 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    workspace_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f38_ledger_tenant_created
    ON live_call_web_usage_ledger_f38 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_web_idempotency_f38 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
