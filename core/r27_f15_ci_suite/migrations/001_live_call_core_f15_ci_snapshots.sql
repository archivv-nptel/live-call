-- R27-F15: Automated Contract, Load & Regression CI Suite
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_ci_quality_snapshots_f15 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    suite_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    runtime_budget_sec INTEGER NOT NULL DEFAULT 480,
    p95_latency_budget_ms INTEGER NOT NULL DEFAULT 250,
    error_rate_budget_pct REAL NOT NULL DEFAULT 0.5,
    hermetic_isolation INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f15_suites_tenant_status
    ON live_call_ci_quality_snapshots_f15 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_ci_runs_f15 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    suite_id TEXT NOT NULL REFERENCES live_call_ci_quality_snapshots_f15(id) ON DELETE CASCADE,
    commit_sha TEXT NOT NULL,
    contract_passed INTEGER NOT NULL,
    total_tests INTEGER NOT NULL,
    failed_tests INTEGER NOT NULL,
    skipped_tests INTEGER NOT NULL,
    runtime_sec REAL NOT NULL,
    p95_latency_ms REAL NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('PASSED', 'FAILED')),
    failure_reasons_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f15_runs_tenant_suite
    ON live_call_ci_runs_f15 (tenant_id, suite_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_ci_usage_ledger_f15 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    suite_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f15_ledger_tenant_created
    ON live_call_ci_usage_ledger_f15 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_ci_idempotency_f15 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
