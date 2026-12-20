-- R27-F05: Call Recording, PII/DTMF Redaction & PCI-DSS/HIPAA Compliance Vault
-- Compatible with SQLite 3 (WAL + foreign_keys=ON) and PostgreSQL 15+

CREATE TABLE IF NOT EXISTS live_call_core_f05_recordings (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    call_session_id TEXT NOT NULL,
    title TEXT NOT NULL,
    compliance_profile TEXT NOT NULL,
    storage_uri TEXT NOT NULL,
    retention_days INTEGER NOT NULL,
    legal_hold INTEGER NOT NULL DEFAULT 0,
    redaction_mode TEXT NOT NULL,
    status TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    total_duration_ms INTEGER NOT NULL DEFAULT 0,
    redacted_span_count INTEGER NOT NULL DEFAULT 0,
    compliance_seal_sha256 TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
    server_latency_ms REAL NOT NULL DEFAULT 0.0,
    created_by TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_f05_recordings_tenant_status
    ON live_call_core_f05_recordings (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_core_f05_redaction_segments (
    segment_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    recording_id TEXT NOT NULL,
    category TEXT NOT NULL,
    start_ms INTEGER NOT NULL,
    end_ms INTEGER NOT NULL,
    replacement_token TEXT NOT NULL,
    detector_confidence REAL NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, segment_id),
    FOREIGN KEY (tenant_id, recording_id)
        REFERENCES live_call_core_f05_recordings (tenant_id, id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f05_segments_recording
    ON live_call_core_f05_redaction_segments (tenant_id, recording_id, start_ms);

CREATE TABLE IF NOT EXISTS live_call_core_f05_usage_ledger (
    ledger_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    recording_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    redacted_bytes INTEGER NOT NULL DEFAULT 0,
    server_latency_ms REAL NOT NULL DEFAULT 0.0,
    compliance_seal_sha256 TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f05_ledger_tenant_time
    ON live_call_core_f05_usage_ledger (tenant_id, recorded_at);
