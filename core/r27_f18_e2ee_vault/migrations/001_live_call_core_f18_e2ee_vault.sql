-- R27-F18: R08 Zero-Knowledge E2EE Sensitive Vault Mode
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_e2ee_vaults_f18 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    vault_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    key_version INTEGER NOT NULL DEFAULT 1,
    wrapped_dek_b64 TEXT NOT NULL,
    nonce_b64 TEXT NOT NULL,
    aad_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f18_vaults_tenant_status
    ON live_call_e2ee_vaults_f18 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_e2ee_blobs_f18 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    vault_id TEXT NOT NULL REFERENCES live_call_e2ee_vaults_f18(id) ON DELETE CASCADE,
    blob_label TEXT NOT NULL,
    ciphertext_b64 TEXT NOT NULL,
    nonce_b64 TEXT NOT NULL,
    key_version INTEGER NOT NULL,
    ciphertext_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f18_blobs_tenant_vault
    ON live_call_e2ee_blobs_f18 (tenant_id, vault_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_security_audit_ledger_f18 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    vault_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f18_ledger_tenant_created
    ON live_call_security_audit_ledger_f18 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_e2ee_idempotency_f18 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
