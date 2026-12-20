-- R27-F20: Stripe/Usage Metering & Self-Serve Billing
-- Compatible with SQLite WAL and PostgreSQL (IF NOT EXISTS, composite tenant indexes, ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS live_call_billing_entitlements_f20 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    plan_code TEXT NOT NULL CHECK (plan_code IN ('free', 'pro', 'team', 'enterprise')),
    status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'archived')),
    version INTEGER NOT NULL DEFAULT 1,
    monthly_minute_quota INTEGER NOT NULL DEFAULT 1000,
    used_minutes INTEGER NOT NULL DEFAULT 0,
    overage_cents_per_min INTEGER NOT NULL DEFAULT 5,
    stripe_customer_ref TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f20_entitlements_tenant_status
    ON live_call_billing_entitlements_f20 (tenant_id, status, updated_at);

CREATE TABLE IF NOT EXISTS live_call_billing_usage_events_f20 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    entitlement_id TEXT NOT NULL REFERENCES live_call_billing_entitlements_f20(id) ON DELETE CASCADE,
    call_id TEXT NOT NULL,
    minutes_billed INTEGER NOT NULL,
    overage_minutes INTEGER NOT NULL,
    charge_cents INTEGER NOT NULL,
    window_key TEXT NOT NULL,
    created_at TEXT NOT NULL,
    hmac_seal TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f20_usage_tenant_entitlement
    ON live_call_billing_usage_events_f20 (tenant_id, entitlement_id, window_key);

CREATE TABLE IF NOT EXISTS live_call_billing_usage_ledger_f20 (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    entitlement_id TEXT,
    payload_json TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f20_ledger_tenant_created
    ON live_call_billing_usage_ledger_f20 (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS live_call_billing_idempotency_f20 (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);
