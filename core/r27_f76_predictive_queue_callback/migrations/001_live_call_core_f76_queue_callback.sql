-- R27-F76: Predictive Call-Queue Wait-Time & Callback
-- Compatible with SQLite WAL and PostgreSQL.

CREATE TABLE IF NOT EXISTS f76_queues (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    queue_depth INTEGER NOT NULL DEFAULT 12,
    agents_active INTEGER NOT NULL DEFAULT 4,
    avg_handle_sec DOUBLE PRECISION NOT NULL DEFAULT 180.0,
    estimated_wait_sec DOUBLE PRECISION NOT NULL DEFAULT 90.0,
    actual_wait_sec DOUBLE PRECISION,
    eta_error_pct DOUBLE PRECISION,
    eta_sla_breached INTEGER NOT NULL DEFAULT 0 CHECK (eta_sla_breached IN (0, 1)),
    callback_opt_in INTEGER NOT NULL DEFAULT 1 CHECK (callback_opt_in IN (0, 1)),
    schedule_callback INTEGER NOT NULL DEFAULT 0 CHECK (schedule_callback IN (0, 1)),
    spike_threshold INTEGER NOT NULL DEFAULT 25,
    ai_resolution_offered INTEGER NOT NULL DEFAULT 0 CHECK (ai_resolution_offered IN (0, 1)),
    effective_mode TEXT NOT NULL DEFAULT 'predictive_callback_routing',
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f76_queues_tenant_created
    ON f76_queues (tenant_id, created_at);

CREATE INDEX IF NOT EXISTS idx_f76_queues_tenant_status
    ON f76_queues (tenant_id, status);

CREATE TABLE IF NOT EXISTS f76_callback_events (
    callback_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    queue_id TEXT NOT NULL,
    queue_depth INTEGER NOT NULL,
    agents_active INTEGER NOT NULL,
    avg_handle_sec DOUBLE PRECISION NOT NULL,
    estimated_wait_sec DOUBLE PRECISION NOT NULL,
    actual_wait_sec DOUBLE PRECISION,
    eta_error_pct DOUBLE PRECISION,
    eta_sla_breached INTEGER NOT NULL CHECK (eta_sla_breached IN (0, 1)),
    callback_opt_in INTEGER NOT NULL CHECK (callback_opt_in IN (0, 1)),
    schedule_callback INTEGER NOT NULL CHECK (schedule_callback IN (0, 1)),
    ai_resolution_offered INTEGER NOT NULL CHECK (ai_resolution_offered IN (0, 1)),
    effective_mode TEXT NOT NULL,
    degraded_mode INTEGER NOT NULL DEFAULT 0 CHECK (degraded_mode IN (0, 1)),
    created_at TEXT NOT NULL,
    FOREIGN KEY (queue_id) REFERENCES f76_queues(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f76_callbacks_tenant_queue_created
    ON f76_callback_events (tenant_id, queue_id, created_at);

CREATE TABLE IF NOT EXISTS f76_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS f76_usage_ledger (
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

CREATE INDEX IF NOT EXISTS idx_f76_ledger_tenant_created
    ON f76_usage_ledger (tenant_id, created_at);
