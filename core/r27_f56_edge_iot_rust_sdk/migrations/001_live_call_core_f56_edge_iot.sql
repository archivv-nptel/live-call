-- R27-F56: Edge IoT & Embedded Rust-SDK (ESP32/ARM)
-- SQLite WAL + PostgreSQL compatible schema with tenant-scoped indexes & ON DELETE CASCADE

CREATE TABLE IF NOT EXISTS live_call_iot_devices_f56 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    device_name TEXT NOT NULL,
    target_arch TEXT NOT NULL CHECK (target_arch IN ('esp32', 'arm64', 'armv7')),
    ram_budget_kb INTEGER NOT NULL DEFAULT 2048 CHECK (ram_budget_kb >= 256 AND ram_budget_kb <= 4096),
    mtls_cert_fingerprint TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'offline')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f56_devices_tenant_status
    ON live_call_iot_devices_f56 (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS live_call_iot_sessions_f56 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    codec_profile TEXT NOT NULL,
    rtt_ms REAL NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    FOREIGN KEY (device_id) REFERENCES live_call_iot_devices_f56(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f56_sessions_tenant_device
    ON live_call_iot_sessions_f56 (tenant_id, device_id, created_at DESC);

CREATE TABLE IF NOT EXISTS live_call_iot_idempotency_f56 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_iot_usage_ledger_f56 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    device_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f56_ledger_tenant_created
    ON live_call_iot_usage_ledger_f56 (tenant_id, created_at DESC);
