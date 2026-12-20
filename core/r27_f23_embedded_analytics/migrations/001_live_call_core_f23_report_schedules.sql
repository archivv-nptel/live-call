-- R27-F23: R37 Embedded Analytics & Executive Dashboards
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_report_schedules_f23 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    dashboard_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    cron_expr TEXT NOT NULL,
    widget_ids_json TEXT NOT NULL DEFAULT '[]',
    embed_ttl_sec INTEGER NOT NULL DEFAULT 900 CHECK (embed_ttl_sec >= 60 AND embed_ttl_sec <= 3600),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f23_schedules_tenant_status
    ON live_call_report_schedules_f23 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_embed_tokens_f23 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    schedule_id TEXT NOT NULL REFERENCES live_call_report_schedules_f23(id) ON DELETE CASCADE,
    token_sha256 TEXT NOT NULL,
    issued_to TEXT NOT NULL,
    expires_at_epoch INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f23_embed_tokens_tenant_schedule
    ON live_call_embed_tokens_f23 (tenant_id, schedule_id, expires_at_epoch);

CREATE TABLE IF NOT EXISTS live_call_analytics_usage_ledger_f23 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    schedule_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f23_ledger_tenant_created
    ON live_call_analytics_usage_ledger_f23 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_analytics_idempotency_f23 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
