-- R27-F75: Multi-Track Synchronized Video-Clip Export (SQLite WAL & Postgres compatible)

CREATE TABLE IF NOT EXISTS live_call_f75_export_jobs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    room_id TEXT NOT NULL,
    container_format TEXT NOT NULL,
    recording_acl_verified INTEGER NOT NULL DEFAULT 0,
    ntp_sr_offset_ms REAL NOT NULL DEFAULT 0.0,
    av_drift_ms REAL NOT NULL DEFAULT 0.0,
    drift_sla_breached INTEGER NOT NULL DEFAULT 0,
    export_mode TEXT NOT NULL DEFAULT 'iso_video_audio',
    r2_manifest_uri TEXT NOT NULL DEFAULT '',
    r23_r09_hook_status TEXT NOT NULL DEFAULT 'queued',
    track_count INTEGER NOT NULL DEFAULT 2,
    manifest_sha256 TEXT NOT NULL DEFAULT '',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f75_export_jobs_tenant_created
    ON live_call_f75_export_jobs (tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS live_call_f75_iso_tracks (
    track_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    participant_id TEXT NOT NULL,
    media_kind TEXT NOT NULL,
    codec TEXT NOT NULL,
    rtcp_sr_skew_ms REAL NOT NULL DEFAULT 0.0,
    track_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (job_id) REFERENCES live_call_f75_export_jobs(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_f75_iso_tracks_tenant_job
    ON live_call_f75_iso_tracks (tenant_id, job_id);

CREATE TABLE IF NOT EXISTS live_call_f75_idempotency (
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS live_call_f75_ledger (
    entry_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    job_id TEXT,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    hmac_seal TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_f75_ledger_tenant_created
    ON live_call_f75_ledger (tenant_id, created_at DESC);
