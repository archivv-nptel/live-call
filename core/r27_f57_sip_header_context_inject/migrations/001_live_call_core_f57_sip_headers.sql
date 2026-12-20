-- R27-F57: Programmable SIP Header & Context Inject
-- SQLite WAL + PostgreSQL compatible schema with tenant-scoped indexes & ON DELETE CASCADE

CREATE TABLE IF NOT EXISTS live_call_sip_header_rules_f57 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    pbx_vendor TEXT NOT NULL,
    allowlist_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'disabled')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f57_rules_tenant_status
    ON live_call_sip_header_rules_f57 (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS live_call_sip_header_injections_f57 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    uui_value TEXT NOT NULL,
    scrubbed_headers_json TEXT NOT NULL,
    injection_mode TEXT NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    FOREIGN KEY (rule_id) REFERENCES live_call_sip_header_rules_f57(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f57_injections_tenant_rule
    ON live_call_sip_header_injections_f57 (tenant_id, rule_id, created_at DESC);

CREATE TABLE IF NOT EXISTS live_call_sip_header_idempotency_f57 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_sip_header_usage_ledger_f57 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    rule_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f57_ledger_tenant_created
    ON live_call_sip_header_usage_ledger_f57 (tenant_id, created_at DESC);
