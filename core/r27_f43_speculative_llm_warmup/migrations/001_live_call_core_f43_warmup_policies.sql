-- R27-F43: Speculative Pre-Utterance LLM Warmup
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_warmup_policies_f43 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    policy_name TEXT NOT NULL,
    confidence_gate REAL NOT NULL DEFAULT 0.75,
    max_prefetch_tokens INTEGER NOT NULL DEFAULT 128,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f43_policies_tenant_status
    ON live_call_warmup_policies_f43 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_warmup_prefetches_f43 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    policy_id TEXT NOT NULL REFERENCES live_call_warmup_policies_f43(id) ON DELETE CASCADE,
    interim_transcript TEXT NOT NULL,
    confidence REAL NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('prefetched', 'discarded_low_confidence', 'bypassed_degraded')),
    saved_latency_ms INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f43_prefetches_tenant_policy
    ON live_call_warmup_prefetches_f43 (tenant_id, policy_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_warmup_usage_ledger_f43 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    policy_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f43_ledger_tenant_created
    ON live_call_warmup_usage_ledger_f43 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_warmup_idempotency_f43 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
