-- R27-F13: R03 CloudEvents & Durable Workflow Bridge
-- Compatible with SQLite 3 (WAL + foreign_keys=ON) and PostgreSQL 15+

CREATE TABLE IF NOT EXISTS live_call_cloudevents_workflows_f13 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    target_webhook_url TEXT NOT NULL,
    retry_limit INTEGER NOT NULL DEFAULT 3 CHECK (retry_limit >= 1),
    backoff_ms INTEGER NOT NULL DEFAULT 250 CHECK (backoff_ms >= 0),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_f13_workflows_tenant_status
    ON live_call_cloudevents_workflows_f13 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_cloudevents_outbox_f13 (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    workflow_id TEXT NOT NULL,
    cloudevent_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    source TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    delivery_status TEXT NOT NULL CHECK (delivery_status IN ('pending', 'dispatched', 'dead_letter')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, workflow_id)
        REFERENCES live_call_cloudevents_workflows_f13 (tenant_id, id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f13_outbox_tenant_status
    ON live_call_cloudevents_outbox_f13 (tenant_id, delivery_status, created_at);

CREATE INDEX IF NOT EXISTS idx_f13_outbox_tenant_workflow
    ON live_call_cloudevents_outbox_f13 (tenant_id, workflow_id, delivery_status);

CREATE TABLE IF NOT EXISTS live_call_cloudevents_ledger_f13 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    workflow_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f13_ledger_tenant_time
    ON live_call_cloudevents_ledger_f13 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_cloudevents_idempotency_f13 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_f13_idempotency_tenant_time
    ON live_call_cloudevents_idempotency_f13 (tenant_id, created_at);
