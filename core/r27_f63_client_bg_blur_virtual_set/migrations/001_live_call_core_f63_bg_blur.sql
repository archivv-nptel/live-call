-- R27-F63: Client-Side Background Blur & Virtual Set (On-Device Privacy, Graceful Fallback)
-- SQLite WAL + PostgreSQL compatible schema with composite tenant-scoped indexes & ON DELETE CASCADE

CREATE TABLE IF NOT EXISTS live_call_f63_video_profiles (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    profile_name TEXT NOT NULL,
    effect TEXT NOT NULL CHECK (effect IN ('blur_light', 'blur_studio', 'virtual_set_office', 'virtual_set_brand', 'none')),
    processing_location TEXT NOT NULL DEFAULT 'on_device' CHECK (processing_location = 'on_device'),
    target_fps INTEGER NOT NULL DEFAULT 30 CHECK (target_fps >= 15 AND target_fps <= 60),
    cpu_budget_percent REAL NOT NULL DEFAULT 8.0 CHECK (cpu_budget_percent > 0.0 AND cpu_budget_percent <= 25.0),
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f63_profiles_tenant_status
    ON live_call_f63_video_profiles (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS live_call_f63_telemetry_events (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    requested_effect TEXT NOT NULL CHECK (requested_effect IN ('blur_light', 'blur_studio', 'virtual_set_office', 'virtual_set_brand', 'none')),
    applied_effect TEXT NOT NULL CHECK (applied_effect IN ('blur_light', 'blur_studio', 'virtual_set_office', 'virtual_set_brand', 'none')),
    processing_location TEXT NOT NULL CHECK (processing_location = 'on_device'),
    gpu_tier TEXT NOT NULL,
    cpu_percent REAL NOT NULL,
    target_fps INTEGER NOT NULL,
    fallback_triggered INTEGER NOT NULL DEFAULT 0 CHECK (fallback_triggered IN (0, 1)),
    fallback_reason TEXT,
    degraded_mode_active INTEGER NOT NULL DEFAULT 0 CHECK (degraded_mode_active IN (0, 1)),
    eval_ms REAL NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    FOREIGN KEY (profile_id) REFERENCES live_call_f63_video_profiles(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f63_telemetry_tenant_profile
    ON live_call_f63_telemetry_events (tenant_id, profile_id, created_at DESC);

CREATE TABLE IF NOT EXISTS live_call_f63_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_f63_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    profile_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f63_ledger_tenant_created
    ON live_call_f63_ledger (tenant_id, created_at DESC);
