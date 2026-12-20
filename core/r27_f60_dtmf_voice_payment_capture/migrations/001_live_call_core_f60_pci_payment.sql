-- R27-F60: Interactive DTMF & Voice Payment Capture (PCI-DSS Level 1, 0 PAN Digits in Logs)
-- SQLite WAL + PostgreSQL compatible schema with tenant-scoped indexes & ON DELETE CASCADE

CREATE TABLE IF NOT EXISTS live_call_pci_sessions_f60 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_name TEXT NOT NULL,
    vault_provider TEXT NOT NULL CHECK (vault_provider IN ('stripe_pci_vault', 'adyen_pci_vault', 'r20_vault')),
    asr_pause_enforced INTEGER NOT NULL DEFAULT 1 CHECK (asr_pause_enforced IN (0, 1)),
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f60_sessions_tenant_status
    ON live_call_pci_sessions_f60 (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS live_call_pci_tokens_f60 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    pci_token TEXT NOT NULL,
    capture_channel TEXT NOT NULL,
    last4_masked TEXT NOT NULL,
    capture_ms REAL NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES live_call_pci_sessions_f60(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f60_tokens_tenant_session
    ON live_call_pci_tokens_f60 (tenant_id, session_id, created_at DESC);

CREATE TABLE IF NOT EXISTS live_call_pci_idempotency_f60 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_pci_usage_ledger_f60 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    session_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f60_ledger_tenant_created
    ON live_call_pci_usage_ledger_f60 (tenant_id, created_at DESC);
