-- R27-F14: R24 Hybrid Lexical-Vector Search Adapter
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_search_sync_checkpoints_f14 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    index_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    rrf_k INTEGER NOT NULL DEFAULT 60,
    bm25_weight REAL NOT NULL DEFAULT 0.5,
    vector_weight REAL NOT NULL DEFAULT 0.5,
    last_checkpoint_seq INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f14_indexes_tenant_status
    ON live_call_search_sync_checkpoints_f14 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_search_documents_f14 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    index_id TEXT NOT NULL REFERENCES live_call_search_sync_checkpoints_f14(id) ON DELETE CASCADE,
    external_id TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    embedding_json TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f14_docs_tenant_index
    ON live_call_search_documents_f14 (tenant_id, index_id, updated_at);

CREATE TABLE IF NOT EXISTS live_call_search_usage_ledger_f14 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    index_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f14_ledger_tenant_created
    ON live_call_search_usage_ledger_f14 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_search_idempotency_f14 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
