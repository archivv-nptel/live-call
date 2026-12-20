-- R27-F54: Encrypted SIP-REC Compliance Archiving (MiFID II / FINRA / HIPAA WORM)
-- SQLite WAL + PostgreSQL compatible schema with tenant-scoped indexes & ON DELETE CASCADE

CREATE TABLE IF NOT EXISTS live_call_sip_rec_archives_f54 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    archive_name TEXT NOT NULL,
    compliance_regime TEXT NOT NULL CHECK (compliance_regime IN ('mifid_ii', 'finra', 'hipaa')),
    worm_locked INTEGER NOT NULL DEFAULT 1 CHECK (worm_locked IN (0, 1)),
    retention_days INTEGER NOT NULL DEFAULT 2555 CHECK (retention_days >= 1),
    e2ee_key_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f54_archives_tenant_status
    ON live_call_sip_rec_archives_f54 (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS live_call_sip_rec_captures_f54 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    archive_id TEXT NOT NULL,
    sip_rec_session_id TEXT NOT NULL,
    storage_tier TEXT NOT NULL,
    ciphertext_sha256 TEXT NOT NULL,
    capture_ms REAL NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    FOREIGN KEY (archive_id) REFERENCES live_call_sip_rec_archives_f54(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f54_captures_tenant_archive
    ON live_call_sip_rec_captures_f54 (tenant_id, archive_id, created_at DESC);

CREATE TABLE IF NOT EXISTS live_call_sip_rec_idempotency_f54 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_sip_rec_usage_ledger_f54 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    archive_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f54_ledger_tenant_created
    ON live_call_sip_rec_usage_ledger_f54 (tenant_id, created_at DESC);
