-- R27-F19: Zero-Friction Importer & Interactive Templates
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_onboarding_progress_f19 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    template_name TEXT NOT NULL,
    category TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    stage TEXT NOT NULL CHECK (stage IN ('draft', 'validated', 'imported', 'published')),
    version INTEGER NOT NULL DEFAULT 1,
    variables_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f19_templates_tenant_status
    ON live_call_onboarding_progress_f19 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_import_jobs_f19 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    template_id TEXT NOT NULL REFERENCES live_call_onboarding_progress_f19(id) ON DELETE CASCADE,
    source_format TEXT NOT NULL CHECK (source_format IN ('json', 'csv', 'yaml')),
    records_total INTEGER NOT NULL,
    records_valid INTEGER NOT NULL,
    records_rejected INTEGER NOT NULL,
    job_status TEXT NOT NULL CHECK (job_status IN ('completed', 'partial', 'failed')),
    errors_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f19_jobs_tenant_template
    ON live_call_import_jobs_f19 (tenant_id, template_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_importer_usage_ledger_f19 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    template_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f19_ledger_tenant_created
    ON live_call_importer_usage_ledger_f19 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_importer_idempotency_f19 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
