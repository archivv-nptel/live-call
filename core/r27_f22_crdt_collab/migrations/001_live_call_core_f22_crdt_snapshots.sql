-- R27-F22: R11 CRDT Multiplayer Co-Editing & Presence
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_collab_crdt_snapshots_f22 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    doc_title TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    state_vector_json TEXT NOT NULL DEFAULT '{}',
    content_map_json TEXT NOT NULL DEFAULT '{}',
    max_editors INTEGER NOT NULL DEFAULT 16,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f22_snapshots_tenant_status
    ON live_call_collab_crdt_snapshots_f22 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_collab_deltas_f22 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    doc_id TEXT NOT NULL REFERENCES live_call_collab_crdt_snapshots_f22(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL,
    clock_seq INTEGER NOT NULL,
    key_name TEXT NOT NULL,
    value_text TEXT NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f22_deltas_tenant_doc_clock
    ON live_call_collab_deltas_f22 (tenant_id, doc_id, clock_seq);

CREATE TABLE IF NOT EXISTS live_call_collab_usage_ledger_f22 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    doc_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f22_ledger_tenant_created
    ON live_call_collab_usage_ledger_f22 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_collab_idempotency_f22 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
