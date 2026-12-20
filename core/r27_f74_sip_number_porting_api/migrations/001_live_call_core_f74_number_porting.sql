-- R27-F74: Automated SIP Trunk Number-Porting API (SQLite WAL & Postgres compatible)

CREATE TABLE IF NOT EXISTS live_call_f74_port_orders (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    did_e164 TEXT NOT NULL,
    target_carrier TEXT NOT NULL,
    losing_carrier TEXT NOT NULL,
    account_number TEXT NOT NULL,
    billing_zip TEXT NOT NULL,
    loa_signed INTEGER NOT NULL DEFAULT 0,
    loa_signature_sha256 TEXT NOT NULL DEFAULT '',
    csr_lint_passed INTEGER NOT NULL DEFAULT 0,
    csr_lint_errors_json TEXT NOT NULL DEFAULT '[]',
    port_status TEXT NOT NULL DEFAULT 'draft',
    foc_date TEXT NOT NULL DEFAULT '',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f74_port_orders_tenant_created
    ON live_call_f74_port_orders (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_f74_port_orders_tenant_did
    ON live_call_f74_port_orders (tenant_id, did_e164);

CREATE TABLE IF NOT EXISTS live_call_f74_loa_audits (
    audit_id TEXT PRIMARY KEY,
    order_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    signer_name TEXT NOT NULL,
    loa_digest_sha256 TEXT NOT NULL,
    r33_esign_ref TEXT NOT NULL,
    verified_at TEXT NOT NULL,
    FOREIGN KEY (order_id) REFERENCES live_call_f74_port_orders(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f74_loa_audits_tenant_order
    ON live_call_f74_loa_audits (tenant_id, order_id);

CREATE TABLE IF NOT EXISTS live_call_f74_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_f74_ledger (
    entry_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    order_id TEXT,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f74_ledger_tenant_created
    ON live_call_f74_ledger (tenant_id, created_at DESC);
