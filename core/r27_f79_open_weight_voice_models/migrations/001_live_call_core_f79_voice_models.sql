-- R27-F79: Open-Weight AI Model Research & Commercial-Safe Voice Stack
-- Compatible with SQLite WAL and PostgreSQL.

CREATE TABLE IF NOT EXISTS live_call_f79_voice_stacks (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    combo_tier TEXT NOT NULL DEFAULT 'balanced_l40s',
    vad_model TEXT NOT NULL DEFAULT 'silero-vad',
    eot_model TEXT NOT NULL DEFAULT 'pipecat-smart-turn-v3.2',
    asr_model TEXT NOT NULL DEFAULT 'qwen3-asr-0.6b',
    talker_llm TEXT NOT NULL DEFAULT 'qwen3.5-9b-fp8',
    thinker_llm TEXT NOT NULL DEFAULT 'none',
    guard_model TEXT NOT NULL DEFAULT 'qwen3guard-stream',
    r02_tts_model TEXT NOT NULL DEFAULT 'qwen3-tts-1.7b',
    defer_until_eot INTEGER NOT NULL DEFAULT 1,
    p95_turn_latency_ms REAL NOT NULL DEFAULT 580.0,
    latency_sla_breached INTEGER NOT NULL DEFAULT 0,
    gpu_hourly_usd REAL NOT NULL DEFAULT 1.09,
    concurrent_channels INTEGER NOT NULL DEFAULT 40,
    est_cost_per_voice_min_usd REAL NOT NULL DEFAULT 0.0085,
    est_gross_margin_pct REAL NOT NULL DEFAULT 92.9,
    license_audit_sha256 TEXT NOT NULL,
    effective_mode TEXT NOT NULL DEFAULT 'balanced_l40s_stack',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f79_stacks_tenant_created
    ON live_call_f79_voice_stacks (tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS live_call_f79_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_f79_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    stack_id TEXT NOT NULL,
    action TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    details_json TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f79_ledger_tenant_created
    ON live_call_f79_usage_ledger (tenant_id, created_at DESC);
