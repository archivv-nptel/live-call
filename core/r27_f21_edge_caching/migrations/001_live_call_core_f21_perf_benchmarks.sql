-- R27-F21: Edge Caching, Streaming & Latency Optimization
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_perf_benchmark_runs_f21 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    policy_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    ttl_seconds INTEGER NOT NULL DEFAULT 60,
    stale_while_revalidate_sec INTEGER NOT NULL DEFAULT 15,
    singleflight_enabled INTEGER NOT NULL DEFAULT 1 CHECK (singleflight_enabled IN (0, 1)),
    baseline_p95_ms DOUBLE PRECISION NOT NULL DEFAULT 250.0,
    target_reduction_pct DOUBLE PRECISION NOT NULL DEFAULT 40.0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f21_policies_tenant_status
    ON live_call_perf_benchmark_runs_f21 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_edge_cache_entries_f21 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    policy_id TEXT NOT NULL REFERENCES live_call_perf_benchmark_runs_f21(id) ON DELETE CASCADE,
    cache_key TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 0,
    observed_p95_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    expires_at_epoch DOUBLE PRECISION NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f21_cache_entries_tenant_policy_key
    ON live_call_edge_cache_entries_f21 (tenant_id, policy_id, cache_key, expires_at_epoch);

CREATE TABLE IF NOT EXISTS live_call_perf_usage_ledger_f21 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    policy_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f21_ledger_tenant_created
    ON live_call_perf_usage_ledger_f21 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_perf_idempotency_f21 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
