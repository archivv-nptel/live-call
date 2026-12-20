-- R27-F65: Automated Post-Call QA & MOS Anomaly
-- Compatible with SQLite WAL and PostgreSQL.

CREATE TABLE IF NOT EXISTS live_call_f65_monitors (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    monitor_name TEXT NOT NULL,
    min_mos_threshold REAL NOT NULL DEFAULT 3.2,
    max_jitter_ms REAL NOT NULL DEFAULT 40.0,
    alert_channel TEXT NOT NULL DEFAULT 'r07_telemetry',
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f65_monitors_tenant_name
    ON live_call_f65_monitors (tenant_id, monitor_name);

CREATE TABLE IF NOT EXISTS live_call_f65_evaluations (
    eval_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    monitor_id TEXT NOT NULL,
    call_id TEXT NOT NULL,
    mos_score REAL NOT NULL,
    jitter_ms REAL NOT NULL,
    anomalies_json TEXT NOT NULL,
    alert_triggered INTEGER NOT NULL DEFAULT 0,
    qa_mode TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (monitor_id) REFERENCES live_call_f65_monitors(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f65_evaluations_tenant_monitor
    ON live_call_f65_evaluations (tenant_id, monitor_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_f65_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_f65_ledger (
    entry_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    monitor_id TEXT,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f65_ledger_tenant_created
    ON live_call_f65_ledger (tenant_id, created_at);
