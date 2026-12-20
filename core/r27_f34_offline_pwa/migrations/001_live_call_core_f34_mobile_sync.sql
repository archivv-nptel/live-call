-- R27-F34: Offline-First Responsive PWA & Push Alerts
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_mobile_sync_cursors_f34 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    cursor_seq INTEGER NOT NULL DEFAULT 0,
    push_endpoint TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f34_cursors_tenant_status
    ON live_call_mobile_sync_cursors_f34 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_pwa_mutation_queue_f34 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    cursor_id TEXT NOT NULL REFERENCES live_call_mobile_sync_cursors_f34(id) ON DELETE CASCADE,
    client_seq INTEGER NOT NULL,
    mutation_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    sync_state TEXT NOT NULL CHECK (sync_state IN ('applied', 'queued_degraded')),
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f34_queue_tenant_cursor
    ON live_call_pwa_mutation_queue_f34 (tenant_id, cursor_id, client_seq);

CREATE TABLE IF NOT EXISTS live_call_pwa_usage_ledger_f34 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    cursor_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f34_ledger_tenant_created
    ON live_call_pwa_usage_ledger_f34 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_pwa_idempotency_f34 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
