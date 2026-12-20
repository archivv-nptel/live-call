-- R27-F30: R34 Neural OCR & R43 Attachment Ingestion
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_ocr_pipelines_f30 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    pipeline_name TEXT NOT NULL,
    confidence_threshold REAL NOT NULL DEFAULT 0.85,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f30_pipelines_tenant_status
    ON live_call_ocr_pipelines_f30 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_ocr_extraction_jobs_f30 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    pipeline_id TEXT NOT NULL REFERENCES live_call_ocr_pipelines_f30(id) ON DELETE CASCADE,
    filename TEXT NOT NULL,
    selected_engine TEXT NOT NULL,
    confidence_score REAL NOT NULL,
    word_boxes_json TEXT NOT NULL,
    markdown_table TEXT NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f30_jobs_tenant_pipeline
    ON live_call_ocr_extraction_jobs_f30 (tenant_id, pipeline_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_ocr_usage_ledger_f30 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    pipeline_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f30_ledger_tenant_created
    ON live_call_ocr_usage_ledger_f30 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_ocr_idempotency_f30 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
