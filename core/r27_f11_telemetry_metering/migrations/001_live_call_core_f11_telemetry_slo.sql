-- R27-F11: R07 Telemetry, Error & Usage Metering Hook
-- Compatible with SQLite 3 (WAL + foreign_keys=ON) and PostgreSQL 15+

CREATE TABLE IF NOT EXISTS live_call_telemetry_slo_windows_f11 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    sample_rate_pct REAL NOT NULL DEFAULT 10.0,
    error_sample_pct REAL NOT NULL DEFAULT 100.0,
    latency_threshold_ms REAL NOT NULL DEFAULT 500.0,
    cost_anomaly_multiplier REAL NOT NULL DEFAULT 3.0,
    head_sample_count INTEGER NOT NULL DEFAULT 0,
    tail_preserved_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_f11_windows_tenant_status
    ON live_call_telemetry_slo_windows_f11 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_telemetry_spans_f11 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    window_id TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    span_name TEXT NOT NULL,
    duration_ms REAL NOT NULL,
    is_error INTEGER NOT NULL DEFAULT 0,
    cost_microusd INTEGER NOT NULL DEFAULT 0,
    sampling_decision TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, window_id)
        REFERENCES live_call_telemetry_slo_windows_f11 (tenant_id, id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f11_spans_tenant_window
    ON live_call_telemetry_spans_f11 (tenant_id, window_id, created_at);

CREATE INDEX IF NOT EXISTS idx_f11_spans_tenant_trace
    ON live_call_telemetry_spans_f11 (tenant_id, trace_id);

CREATE TABLE IF NOT EXISTS live_call_telemetry_usage_ledger_f11 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    window_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f11_ledger_tenant_time
    ON live_call_telemetry_usage_ledger_f11 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_telemetry_idempotency_f11 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_f11_idempotency_tenant_created
    ON live_call_telemetry_idempotency_f11 (tenant_id, created_at);
