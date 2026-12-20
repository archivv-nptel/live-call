-- R27-F24: R01 Deterministic PDF & Branded Report Export
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_document_export_templates_f24 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    template_name TEXT NOT NULL,
    brand_title TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    page_format TEXT NOT NULL CHECK (page_format IN ('A4', 'LETTER')),
    pdf_a_compliant INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f24_templates_tenant_status
    ON live_call_document_export_templates_f24 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_document_export_jobs_f24 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    template_id TEXT NOT NULL REFERENCES live_call_document_export_templates_f24(id) ON DELETE CASCADE,
    report_title TEXT NOT NULL,
    output_format TEXT NOT NULL CHECK (output_format IN ('pdf', 'html')),
    artifact_sha256 TEXT NOT NULL,
    byte_size INTEGER NOT NULL,
    job_status TEXT NOT NULL CHECK (job_status IN ('rendered', 'degraded_html')),
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f24_jobs_tenant_template
    ON live_call_document_export_jobs_f24 (tenant_id, template_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_pdf_usage_ledger_f24 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    template_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f24_ledger_tenant_created
    ON live_call_pdf_usage_ledger_f24 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_pdf_idempotency_f24 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
