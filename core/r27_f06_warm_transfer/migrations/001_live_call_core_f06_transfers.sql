-- R27-F06: Warm Human-Agent SIP Transfer & Whisper
-- Compatible with SQLite 3 (WAL + foreign_keys=ON) and PostgreSQL 15+

CREATE TABLE IF NOT EXISTS live_call_core_f06_transfers (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    idempotency_key TEXT,
    idempotency_payload_sha256 TEXT NOT NULL,
    call_session_id TEXT NOT NULL,
    target_sip_uri TEXT NOT NULL,
    agent_queue TEXT NOT NULL,
    whisper_brief TEXT NOT NULL,
    status TEXT NOT NULL,
    rrf_rank_score REAL NOT NULL DEFAULT 0.0,
    transfer_seal_sha256 TEXT NOT NULL,
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
    server_latency_ms REAL NOT NULL DEFAULT 0.0,
    created_by TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_f06_transfers_tenant_status
    ON live_call_core_f06_transfers (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_core_f06_whisper_notes (
    note_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    transfer_id TEXT NOT NULL,
    author_id TEXT NOT NULL,
    category TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, note_id),
    FOREIGN KEY (tenant_id, transfer_id)
        REFERENCES live_call_core_f06_transfers (tenant_id, id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f06_whisper_notes_transfer
    ON live_call_core_f06_whisper_notes (tenant_id, transfer_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_core_f06_usage_ledger (
    ledger_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    transfer_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    status_after TEXT NOT NULL,
    rrf_rank_score REAL NOT NULL DEFAULT 0.0,
    server_latency_ms REAL NOT NULL DEFAULT 0.0,
    transfer_seal_sha256 TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f06_ledger_tenant_time
    ON live_call_core_f06_usage_ledger (tenant_id, recorded_at);
