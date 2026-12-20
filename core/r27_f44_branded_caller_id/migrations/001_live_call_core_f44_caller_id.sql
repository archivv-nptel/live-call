-- R27-F44: Branded Caller-ID & CNAM Attestation (STIR/SHAKEN A-Level + RCD)
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_caller_id_profiles_f44 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    caller_e164 TEXT NOT NULL,
    brand_display_name TEXT NOT NULL,
    attestation_level TEXT NOT NULL CHECK (attestation_level IN ('A', 'B', 'C')),
    dnd_registry TEXT NOT NULL DEFAULT 'FCC_TRAI',
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f44_profiles_tenant_status
    ON live_call_caller_id_profiles_f44 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_stir_shaken_passports_f44 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    profile_id TEXT NOT NULL REFERENCES live_call_caller_id_profiles_f44(id) ON DELETE CASCADE,
    callee_e164 TEXT NOT NULL,
    attestation_level TEXT NOT NULL,
    passport_token TEXT NOT NULL,
    carrier_route TEXT NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f44_passports_tenant_profile
    ON live_call_stir_shaken_passports_f44 (tenant_id, profile_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_caller_id_usage_ledger_f44 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    profile_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f44_ledger_tenant_created
    ON live_call_caller_id_usage_ledger_f44 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_caller_id_idempotency_f44 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
