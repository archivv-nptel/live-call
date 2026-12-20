-- R27-F27: SSO SAML/OIDC, SCIM & Immutable Audit Log
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_sso_providers_f27 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    provider_name TEXT NOT NULL,
    protocol TEXT NOT NULL CHECK (protocol IN ('saml', 'oidc')),
    issuer_url TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f27_providers_tenant_status
    ON live_call_sso_providers_f27 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_enterprise_scim_sync_f27 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    provider_id TEXT NOT NULL REFERENCES live_call_sso_providers_f27(id) ON DELETE CASCADE,
    scim_group TEXT NOT NULL,
    rebac_relation TEXT NOT NULL,
    member_count INTEGER NOT NULL DEFAULT 0,
    sync_status TEXT NOT NULL CHECK (sync_status IN ('synced', 'degraded_paused')),
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f27_scim_sync_tenant_provider
    ON live_call_enterprise_scim_sync_f27 (tenant_id, provider_id, scim_group);

CREATE TABLE IF NOT EXISTS live_call_sso_immutable_audit_f27 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    provider_id TEXT,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f27_audit_tenant_created
    ON live_call_sso_immutable_audit_f27 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_sso_idempotency_f27 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
