-- Core Auth & Membership Persistence Schema
-- Compatible with SQLite 3 (WAL + foreign_keys=ON) and PostgreSQL 15+

CREATE TABLE IF NOT EXISTS live_call_auth_api_keys (
    key_id TEXT PRIMARY KEY,
    key_hash TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    roles_json TEXT NOT NULL,
    label TEXT NOT NULL,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_api_keys_tenant
    ON live_call_auth_api_keys (tenant_id, revoked_at);

CREATE TABLE IF NOT EXISTS live_call_auth_memberships (
    tenant_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    roles_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, actor_id)
);

CREATE INDEX IF NOT EXISTS idx_auth_memberships_status
    ON live_call_auth_memberships (tenant_id, status);
