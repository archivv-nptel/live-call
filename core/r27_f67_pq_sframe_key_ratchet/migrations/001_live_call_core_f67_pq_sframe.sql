-- R27-F67: R08 Post-Quantum SFrame Key Ratchet
-- Compatible with SQLite WAL and PostgreSQL.

CREATE TABLE IF NOT EXISTS live_call_f67_ratchet_sessions (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    call_id TEXT NOT NULL,
    cipher_suite TEXT NOT NULL,
    effective_suite TEXT NOT NULL,
    fallback_used INTEGER NOT NULL DEFAULT 0,
    supports_ml_kem INTEGER NOT NULL DEFAULT 1,
    allow_hybrid_x25519_fallback INTEGER NOT NULL DEFAULT 0,
    rotation_interval_seconds INTEGER NOT NULL DEFAULT 60,
    current_epoch INTEGER NOT NULL DEFAULT 1,
    current_key_fingerprint TEXT NOT NULL,
    client_kem_pubkey_sha256 TEXT NOT NULL,
    last_frame_crypto_ms REAL NOT NULL DEFAULT 0.0,
    sla_breach INTEGER NOT NULL DEFAULT 0,
    degraded_override INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f67_sessions_tenant_call
    ON live_call_f67_ratchet_sessions (tenant_id, call_id);

CREATE TABLE IF NOT EXISTS live_call_f67_key_epochs (
    epoch_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    key_fingerprint TEXT NOT NULL,
    prev_fingerprint TEXT NOT NULL,
    client_kem_pubkey_sha256 TEXT NOT NULL,
    effective_suite TEXT NOT NULL,
    frame_crypto_ms REAL NOT NULL DEFAULT 0.0,
    sla_breach INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES live_call_f67_ratchet_sessions(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f67_epochs_tenant_session
    ON live_call_f67_key_epochs (tenant_id, session_id, epoch);

CREATE TABLE IF NOT EXISTS live_call_f67_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_f67_ledger (
    entry_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_id TEXT,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f67_ledger_tenant_created
    ON live_call_f67_ledger (tenant_id, created_at);
