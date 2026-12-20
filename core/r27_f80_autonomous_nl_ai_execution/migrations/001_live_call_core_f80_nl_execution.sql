-- R27-F80: Autonomous Natural-Language AI Execution
-- Compatible with SQLite WAL and PostgreSQL.

CREATE TABLE IF NOT EXISTS live_call_f80_nl_executions (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    nl_prompt TEXT NOT NULL DEFAULT 'Deploy 24/7 inbound voice agent with warm transfer',
    mcp_tools_json TEXT NOT NULL,
    dag_edges_json TEXT NOT NULL DEFAULT '[]',
    topo_order_json TEXT NOT NULL DEFAULT '[]',
    max_call_duration_min INTEGER NOT NULL DEFAULT 30,
    barge_in_vad INTEGER NOT NULL DEFAULT 1,
    pii_audio_redaction INTEGER NOT NULL DEFAULT 1,
    hard_transfer_to_human_keyword INTEGER NOT NULL DEFAULT 1,
    hitl_approval_status TEXT NOT NULL DEFAULT 'approved',
    worker_version TEXT NOT NULL DEFAULT 'v1.0.0',
    rollback_version TEXT NOT NULL DEFAULT 'v0.9.0',
    execution_mode TEXT NOT NULL DEFAULT 'autonomous_mcp_guarded',
    audit_digest_sha256 TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f80_executions_tenant_created
    ON live_call_f80_nl_executions (tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS live_call_f80_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_f80_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    execution_id TEXT NOT NULL,
    action TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    details_json TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f80_ledger_tenant_created
    ON live_call_f80_usage_ledger (tenant_id, created_at DESC);
