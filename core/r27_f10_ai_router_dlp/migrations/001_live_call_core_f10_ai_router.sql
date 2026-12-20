-- R27-F10: R38 Unified AI Router & DLP Guardrails
-- Compatible with SQLite 3 (WAL + foreign_keys=ON) and PostgreSQL 15+

CREATE TABLE IF NOT EXISTS live_call_core_f10_route_policies (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    optimization_mode TEXT NOT NULL,
    dlp_action TEXT NOT NULL,
    max_latency_ms INTEGER NOT NULL DEFAULT 350,
    max_cost_per_1k_usd REAL NOT NULL DEFAULT 0.02,
    candidates_json TEXT NOT NULL,
    status TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    policy_seal_sha256 TEXT NOT NULL,
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
    server_latency_ms REAL NOT NULL DEFAULT 0.0,
    created_by TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_f10_policies_tenant_status
    ON live_call_core_f10_route_policies (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_core_f10_dlp_traces (
    trace_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    selected_model TEXT NOT NULL,
    dlp_triggered INTEGER NOT NULL DEFAULT 0,
    dlp_findings_json TEXT NOT NULL,
    trace_seal_sha256 TEXT NOT NULL,
    server_latency_ms REAL NOT NULL DEFAULT 0.0,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, trace_id),
    FOREIGN KEY (tenant_id, policy_id)
        REFERENCES live_call_core_f10_route_policies (tenant_id, id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f10_traces_policy
    ON live_call_core_f10_dlp_traces (tenant_id, policy_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_core_f10_usage_ledger (
    ledger_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    selected_model TEXT NOT NULL,
    dlp_blocked INTEGER NOT NULL DEFAULT 0,
    server_latency_ms REAL NOT NULL DEFAULT 0.0,
    seal_sha256 TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f10_ledger_tenant_time
    ON live_call_core_f10_usage_ledger (tenant_id, recorded_at);
