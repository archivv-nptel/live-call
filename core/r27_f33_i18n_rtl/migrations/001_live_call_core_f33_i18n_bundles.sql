-- R27-F33: Full i18n, RTL & Regional Compliance Pack
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_i18n_override_bundles_f33 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    locale_code TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('ltr', 'rtl')),
    region_pack TEXT NOT NULL,
    messages_json TEXT NOT NULL,
    gzip_bytes INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f33_bundles_tenant_locale
    ON live_call_i18n_override_bundles_f33 (tenant_id, locale_code, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_i18n_usage_ledger_f33 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    bundle_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f33_ledger_tenant_created
    ON live_call_i18n_usage_ledger_f33 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_i18n_idempotency_f33 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
