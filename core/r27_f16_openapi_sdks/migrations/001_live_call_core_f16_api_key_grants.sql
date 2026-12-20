-- R27-F16: Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_api_key_grants_f16 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    contract_name TEXT NOT NULL,
    semver TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    frozen_sha256 TEXT NOT NULL,
    openapi_spec_json TEXT NOT NULL,
    grpc_proto_idl TEXT NOT NULL,
    scopes_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f16_contracts_tenant_status
    ON live_call_api_key_grants_f16 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_sdk_artifacts_f16 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    contract_id TEXT NOT NULL REFERENCES live_call_api_key_grants_f16(id) ON DELETE CASCADE,
    target_lang TEXT NOT NULL CHECK (target_lang IN ('python', 'typescript', 'go')),
    generated_code TEXT NOT NULL,
    sha256_digest TEXT NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f16_sdks_tenant_contract
    ON live_call_sdk_artifacts_f16 (tenant_id, contract_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_sdk_usage_ledger_f16 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    contract_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f16_ledger_tenant_created
    ON live_call_sdk_usage_ledger_f16 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_sdk_idempotency_f16 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
