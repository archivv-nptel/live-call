-- R27-F37: Cross-Org Federated Sharing & Data Marketplace
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_ecosystem_federation_links_f37 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    partner_org_id TEXT NOT NULL,
    offered_scopes_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f37_links_tenant_status
    ON live_call_ecosystem_federation_links_f37 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_federation_handshakes_f37 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    link_id TEXT NOT NULL REFERENCES live_call_ecosystem_federation_links_f37(id) ON DELETE CASCADE,
    requested_scopes_json TEXT NOT NULL,
    negotiated_scopes_json TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f37_handshakes_tenant_link
    ON live_call_federation_handshakes_f37 (tenant_id, link_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_federation_usage_ledger_f37 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    link_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f37_ledger_tenant_created
    ON live_call_federation_usage_ledger_f37 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_federation_idempotency_f37 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
