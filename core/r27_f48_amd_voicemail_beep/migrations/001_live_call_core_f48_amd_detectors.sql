-- R27-F48: Answering-Machine & Voicemail-Beep AMD
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_amd_detectors_f48 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    detector_name TEXT NOT NULL,
    beep_freq_hz INTEGER NOT NULL DEFAULT 1000,
    max_detect_ms INTEGER NOT NULL DEFAULT 1100,
    tcpa_compliant INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f48_detectors_tenant_status
    ON live_call_amd_detectors_f48 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_amd_verdicts_f48 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    detector_id TEXT NOT NULL REFERENCES live_call_amd_detectors_f48(id) ON DELETE CASCADE,
    call_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    detect_ms INTEGER NOT NULL,
    human_override_triggered INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f48_verdicts_tenant_detector
    ON live_call_amd_verdicts_f48 (tenant_id, detector_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_amd_usage_ledger_f48 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    detector_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f48_ledger_tenant_created
    ON live_call_amd_usage_ledger_f48 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_amd_idempotency_f48 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
