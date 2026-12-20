-- R27-F03: R02 TTS & R10/Whisper STT Plugin Bus persistence schema.
-- Postgres-compatible DDL (also directly executable on SQLite WAL).

CREATE TABLE IF NOT EXISTS live_call_core_f03_plugins (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    plugin_name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('tts', 'stt')),
    provider_model TEXT NOT NULL,
    dag_json TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_f03_plugins_tenant_created
    ON live_call_core_f03_plugins (tenant_id, created_at);

CREATE INDEX IF NOT EXISTS idx_f03_plugins_tenant_kind
    ON live_call_core_f03_plugins (tenant_id, kind);

-- Append-only immutable usage ledger. Intentionally has no CASCADE delete
-- from live_call_core_f03_plugins so deleting a plugin never decrements or
-- erases historical usage accounting.
CREATE TABLE IF NOT EXISTS live_call_core_f03_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    plugin_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('tts', 'stt')),
    provider_model TEXT NOT NULL,
    operation TEXT NOT NULL,
    measured_latency_ms DOUBLE PRECISION NOT NULL CHECK (measured_latency_ms >= 0),
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0 CHECK (degraded_fallback_used IN (0, 1)),
    fallback_reason TEXT,
    audit_checksum TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f03_usage_tenant_created
    ON live_call_core_f03_usage_ledger (tenant_id, created_at);

CREATE INDEX IF NOT EXISTS idx_f03_usage_tenant_plugin
    ON live_call_core_f03_usage_ledger (tenant_id, plugin_id);
