-- R27-F08: Real-Time MOS/Jitter Telemetry R07
-- Compatible with SQLite 3 (WAL + foreign_keys=ON) and PostgreSQL 15+

CREATE TABLE IF NOT EXISTS live_call_core_f08_telemetry_sessions (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    call_session_id TEXT NOT NULL,
    codec TEXT NOT NULL,
    status TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    sample_count INTEGER NOT NULL DEFAULT 0,
    latest_rtt_ms REAL NOT NULL DEFAULT 0.0,
    latest_jitter_ms REAL NOT NULL DEFAULT 0.0,
    latest_packet_loss_pct REAL NOT NULL DEFAULT 0.0,
    latest_r_factor REAL NOT NULL DEFAULT 93.2,
    latest_mos REAL NOT NULL DEFAULT 4.4,
    anomaly_state TEXT NOT NULL DEFAULT 'healthy',
    telemetry_seal_sha256 TEXT NOT NULL,
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
    server_latency_ms REAL NOT NULL DEFAULT 0.0,
    created_by TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_f08_sessions_tenant_anomaly
    ON live_call_core_f08_telemetry_sessions (tenant_id, anomaly_state, updated_at);

CREATE TABLE IF NOT EXISTS live_call_core_f08_mos_samples (
    sample_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    rtt_ms REAL NOT NULL,
    jitter_ms REAL NOT NULL,
    packet_loss_pct REAL NOT NULL,
    r_factor REAL NOT NULL,
    mos REAL NOT NULL,
    anomaly_state TEXT NOT NULL,
    sampled_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, sample_id),
    FOREIGN KEY (tenant_id, session_id)
        REFERENCES live_call_core_f08_telemetry_sessions (tenant_id, id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f08_samples_session
    ON live_call_core_f08_mos_samples (tenant_id, session_id, sampled_at);

CREATE TABLE IF NOT EXISTS live_call_core_f08_usage_ledger (
    ledger_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    sample_count_delta INTEGER NOT NULL DEFAULT 0,
    latest_mos REAL NOT NULL DEFAULT 0.0,
    anomaly_state TEXT NOT NULL,
    server_latency_ms REAL NOT NULL DEFAULT 0.0,
    telemetry_seal_sha256 TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f08_ledger_tenant_time
    ON live_call_core_f08_usage_ledger (tenant_id, recorded_at);
