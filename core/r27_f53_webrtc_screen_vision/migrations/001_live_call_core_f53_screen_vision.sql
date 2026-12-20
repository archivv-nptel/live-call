-- R27-F53: Hardware-Accelerated WebRTC Screen-Vision
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_screen_vision_pipelines_f53 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    pipeline_name TEXT NOT NULL,
    resolution TEXT NOT NULL DEFAULT '1080p',
    frame_diff_threshold_pct REAL NOT NULL DEFAULT 5.0,
    vlm_target TEXT NOT NULL DEFAULT 'r38_vlm',
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f53_pipelines_tenant_status
    ON live_call_screen_vision_pipelines_f53 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_screen_vision_frames_f53 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    pipeline_id TEXT NOT NULL REFERENCES live_call_screen_vision_pipelines_f53(id) ON DELETE CASCADE,
    frame_diff_pct REAL NOT NULL,
    pii_blur_applied INTEGER NOT NULL,
    dispatched_to_vlm INTEGER NOT NULL,
    resolution_used TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f53_frames_tenant_pipeline
    ON live_call_screen_vision_frames_f53 (tenant_id, pipeline_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_screen_vision_idempotency_f53 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_screen_vision_usage_ledger_f53 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    pipeline_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f53_ledger_tenant_created
    ON live_call_screen_vision_usage_ledger_f53 (tenant_id, created_at);
