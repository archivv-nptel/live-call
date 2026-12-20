-- R27-F73: Instant Web-Widget Click-to-Call Embed
-- Compatible with SQLite WAL and PostgreSQL.

CREATE TABLE IF NOT EXISTS f73_web_widget_embeds (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    allowed_origin TEXT NOT NULL,
    target_room_uri TEXT NOT NULL,
    bundle_size_kb REAL NOT NULL,
    click_to_talk_ms REAL NOT NULL,
    mic_permission_granted INTEGER NOT NULL DEFAULT 1,
    fallback_mode TEXT NOT NULL,
    origin_token_signature TEXT NOT NULL,
    sla_breached INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f73_widgets_tenant_status
    ON f73_web_widget_embeds (tenant_id, status, created_at);

CREATE INDEX IF NOT EXISTS idx_f73_widgets_tenant_origin
    ON f73_web_widget_embeds (tenant_id, allowed_origin);

CREATE TABLE IF NOT EXISTS f73_widget_sessions (
    session_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    widget_id TEXT NOT NULL,
    request_origin TEXT NOT NULL,
    effective_mode TEXT NOT NULL,
    click_to_talk_ms REAL NOT NULL,
    sla_breached INTEGER NOT NULL DEFAULT 0,
    degraded_mode INTEGER NOT NULL DEFAULT 0,
    origin_verified INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    FOREIGN KEY (widget_id) REFERENCES f73_web_widget_embeds(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f73_sessions_tenant_widget
    ON f73_widget_sessions (tenant_id, widget_id, created_at);

CREATE TABLE IF NOT EXISTS f73_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS f73_usage_ledger (
    entry_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    widget_id TEXT,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f73_usage_ledger_tenant_created
    ON f73_usage_ledger (tenant_id, created_at);
