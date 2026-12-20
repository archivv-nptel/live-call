-- R27-F26: R25 Branded Email Edge & Inbound Reply Pipe
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_email_domains_f26 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    sender_domain TEXT NOT NULL,
    dkim_selector TEXT NOT NULL,
    mta_sts_mode TEXT NOT NULL CHECK (mta_sts_mode IN ('enforce', 'testing', 'none')),
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f26_domains_tenant_status
    ON live_call_email_domains_f26 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_comms_delivery_log_f26 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    domain_id TEXT NOT NULL REFERENCES live_call_email_domains_f26(id) ON DELETE CASCADE,
    direction TEXT NOT NULL CHECK (direction IN ('outbound', 'inbound')),
    recipient_email TEXT NOT NULL,
    subject TEXT NOT NULL,
    dkim_signature TEXT NOT NULL,
    delivery_status TEXT NOT NULL CHECK (delivery_status IN ('enqueued', 'queued_degraded', 'received')),
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f26_delivery_tenant_domain
    ON live_call_comms_delivery_log_f26 (tenant_id, domain_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_comms_usage_ledger_f26 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    domain_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f26_ledger_tenant_created
    ON live_call_comms_usage_ledger_f26 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_comms_idempotency_f26 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
