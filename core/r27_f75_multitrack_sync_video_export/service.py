"""R27-F75: 100% 4-layer hardened Multi-Track Synchronized Video-Clip Export."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, Header, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from core.auth.cloudevents import build_cloudevent
from core.auth.env_config import require_secret
from core.auth.live_call_auth import (
    AuthenticatedPrincipal,
    AuthError,
    LiveCallAuthGuard,
    RoleTier,
    auth_error_response,
)
from core.runtime import (
    SQLiteDegradedStateStore,
    attach_feature_hardening_routes,
    paginate_items,
)

from .ui import render_multitrack_export_console

FEATURE_ID = "R27-F75"
API_BASE_PATH = "/api/v2/live_call/multi-track-synchronized-video-clip-export"
UI_BASE_PATH = "/ui/r27-f75"
CLOUDEVENT_TYPE = "com.sonora.r27.multi_track_synchronized_video_clip_export.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f75_multitrack_export.sql"
)

ContainerFormat = Literal["iso_mp4_wav", "iso_mov_wav", "audio_wav_only"]
HookStatus = Literal["queued", "aligned", "exported_r2", "hook_dispatched"]

MAX_AV_DRIFT_SLA_MS = 5.0


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


class TokenBucketLimiter:
    """Thread-safe per-tenant adaptive token-bucket rate limiter."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._buckets: dict[str, tuple[float, float]] = {}

    def allow(self, tenant_id: str, *, rate_rps: int = 40, burst: int = 80) -> bool:
        ts = time.monotonic()
        with self._lock:
            tokens, last_ts = self._buckets.get(tenant_id, (float(burst), ts))
            elapsed = max(0.0, ts - last_ts)
            tokens = min(float(burst), tokens + elapsed * float(rate_rps))
            if tokens < 1.0:
                self._buckets[tenant_id] = (tokens, ts)
                return False
            self._buckets[tenant_id] = (tokens - 1.0, ts)
            return True


class CreateExportJobRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    room_id: str = Field(default="studio-room-01", min_length=1, max_length=128)
    container_format: ContainerFormat = "iso_mp4_wav"
    recording_acl_verified: bool = True
    ntp_sr_offset_ms: float = Field(default=1.2, ge=-500.0, le=500.0)
    av_drift_ms: float = Field(default=1.8, ge=0.0, le=200.0)
    participant_ids: list[str] = Field(default_factory=lambda: ["host_1", "guest_1"])


class UpdateExportJobRequest(BaseModel):
    version: int | None = Field(default=None, ge=1)
    expected_version: int | None = Field(default=None, ge=1)
    name: str | None = Field(default=None, min_length=1, max_length=128)
    r23_r09_hook_status: HookStatus | None = None
    av_drift_ms: float | None = Field(default=None, ge=0.0, le=200.0)


class DegradedModeRequest(BaseModel):
    enabled: bool


class MultitrackExportRepository:
    """SQLite WAL-backed repository for R27-F75 Multi-Track Synchronized Video-Clip Export."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=self._db_path,
            feature_id=FEATURE_ID,
            seal_secret=self._seal_secret,
        )
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        sql = MIGRATION_PATH.read_text(encoding="utf-8")
        with self._lock, self._connect() as conn:
            conn.executescript(sql)
            conn.commit()

    def _append_ledger_locked(
        self,
        conn: sqlite3.Connection,
        tenant_id: str,
        job_id: str | None,
        event_type: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        prev_row = conn.execute(
            """
            SELECT entry_hash FROM live_call_f75_ledger
            WHERE tenant_id = ?
            ORDER BY rowid DESC LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        prev_hash = str(prev_row["entry_hash"]) if prev_row else "0" * 64
        entry_id = f"led_f75_{uuid.uuid4().hex[:16]}"
        created_at = _utc_now_iso()
        canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        digest_input = f"{prev_hash}|{entry_id}|{tenant_id}|{event_type}|{canonical_payload}|{created_at}"
        entry_hash = hashlib.sha256(digest_input.encode()).hexdigest()
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "entry_id": entry_id,
                "tenant_id": tenant_id,
                "job_id": job_id,
                "event_type": event_type,
                "payload_json": canonical_payload,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "created_at": created_at,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_f75_ledger
                (entry_id, tenant_id, job_id, event_type, payload_json, prev_hash, entry_hash, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                tenant_id,
                job_id,
                event_type,
                canonical_payload,
                prev_hash,
                entry_hash,
                seal,
                created_at,
            ),
        )
        return {
            "entry_id": entry_id,
            "tenant_id": tenant_id,
            "job_id": job_id,
            "event_type": event_type,
            "entry_hash": entry_hash,
            "hmac_seal": seal,
            "created_at": created_at,
        }

    def _row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "name": str(row["name"]),
            "room_id": str(row["room_id"]),
            "container_format": str(row["container_format"]),
            "recording_acl_verified": bool(row["recording_acl_verified"]),
            "ntp_sr_offset_ms": float(row["ntp_sr_offset_ms"]),
            "av_drift_ms": float(row["av_drift_ms"]),
            "drift_sla_breached": bool(row["drift_sla_breached"]),
            "export_mode": str(row["export_mode"]),
            "r2_manifest_uri": str(row["r2_manifest_uri"]),
            "r23_r09_hook_status": str(row["r23_r09_hook_status"]),
            "track_count": int(row["track_count"]),
            "manifest_sha256": str(row["manifest_sha256"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def is_degraded(self, tenant_id: str) -> bool:
        return self._degraded_tenants.is_degraded(tenant_id)

    def set_degraded(self, tenant_id: str, enabled: bool) -> dict[str, Any]:
        self._degraded_tenants.set_degraded(tenant_id, enabled)
        with self._lock, self._connect() as conn:
            self._append_ledger_locked(
                conn,
                tenant_id,
                None,
                "degraded_mode_changed",
                {
                    "enabled": enabled,
                    "effective_mode": (
                        "audio_only_iso_fallback" if enabled else "iso_video_audio"
                    ),
                },
            )
            conn.commit()
        return {
            "tenant_id": tenant_id,
            "degraded_mode": enabled,
            "effective_mode": (
                "audio_only_iso_fallback" if enabled else "iso_video_audio"
            ),
        }

    def get_idempotent(
        self, tenant_id: str, idempotency_key: str
    ) -> tuple[int, dict[str, Any]] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT response_status, response_json FROM live_call_f75_idempotency
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
            if row is None:
                return None
            return int(row["response_status"]), json.loads(str(row["response_json"]))

    def create_job(
        self,
        tenant_id: str,
        req: CreateExportJobRequest,
        *,
        idempotency_key: str | None = None,
    ) -> tuple[dict[str, Any], str | None]:
        if not req.recording_acl_verified:
            return {}, "RECORDING_ACL_DENIED"

        now = _utc_now_iso()
        job_id = f"iso_{uuid.uuid4().hex[:16]}"
        degraded = self.is_degraded(tenant_id)
        export_mode = "audio_only_iso_fallback" if degraded else "iso_video_audio"
        effective_format = "audio_wav_only" if degraded else req.container_format
        drift_breached = req.av_drift_ms >= MAX_AV_DRIFT_SLA_MS
        r2_uri = f"r2://live-call-iso/{tenant_id}/{job_id}/manifest.json"

        participants = req.participant_ids or ["host_1"]
        track_digests: list[str] = []

        with self._lock, self._connect() as conn:
            manifest_seed = f"{tenant_id}|{job_id}|{req.room_id}|{effective_format}|{req.ntp_sr_offset_ms}"
            manifest_sha = hashlib.sha256(manifest_seed.encode()).hexdigest()

            conn.execute(
                """
                INSERT INTO live_call_f75_export_jobs (
                    id, tenant_id, name, room_id, container_format,
                    recording_acl_verified, ntp_sr_offset_ms, av_drift_ms,
                    drift_sla_breached, export_mode, r2_manifest_uri,
                    r23_r09_hook_status, track_count, manifest_sha256,
                    version, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, 'aligned', ?, ?, 1, ?, ?)
                """,
                (
                    job_id,
                    tenant_id,
                    req.name,
                    req.room_id,
                    effective_format,
                    req.ntp_sr_offset_ms,
                    req.av_drift_ms,
                    1 if drift_breached else 0,
                    export_mode,
                    r2_uri,
                    len(participants),
                    manifest_sha,
                    now,
                    now,
                ),
            )
            for idx, pid in enumerate(participants):
                media_kind = (
                    "audio"
                    if degraded
                    else ("video_audio" if idx % 2 == 0 else "audio")
                )
                codec = "pcm_s24le" if media_kind == "audio" else "h264_aac"
                track_sha = hashlib.sha256(
                    f"{job_id}|{pid}|{media_kind}|{req.ntp_sr_offset_ms}".encode()
                ).hexdigest()
                track_digests.append(track_sha)
                conn.execute(
                    """
                    INSERT INTO live_call_f75_iso_tracks
                        (track_id, job_id, tenant_id, participant_id, media_kind, codec, rtcp_sr_skew_ms, track_sha256, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"trk_{uuid.uuid4().hex[:14]}",
                        job_id,
                        tenant_id,
                        pid,
                        media_kind,
                        codec,
                        req.av_drift_ms,
                        track_sha,
                        now,
                    ),
                )

            row = conn.execute(
                "SELECT * FROM live_call_f75_export_jobs WHERE tenant_id = ? AND id = ?",
                (tenant_id, job_id),
            ).fetchone()
            assert row is not None
            record = self._row_to_dict(row)
            record["degraded_mode"] = degraded
            record["effective_mode"] = export_mode
            record["track_checksums"] = track_digests

            self._append_ledger_locked(
                conn,
                tenant_id,
                job_id,
                "iso_export_job_created",
                {
                    "room_id": req.room_id,
                    "av_drift_ms": req.av_drift_ms,
                    "drift_sla_breached": drift_breached,
                    "export_mode": export_mode,
                },
            )
            if idempotency_key:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO live_call_f75_idempotency
                        (tenant_id, idempotency_key, response_status, response_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        tenant_id,
                        idempotency_key,
                        201,
                        json.dumps(record, sort_keys=True),
                        now,
                    ),
                )
            conn.commit()
            return record, None

    def list_jobs(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_f75_export_jobs
                WHERE tenant_id = ?
                ORDER BY created_at DESC, id ASC
                """,
                (tenant_id,),
            ).fetchall()
            return [self._row_to_dict(r) for r in rows]

    def get_job(self, tenant_id: str, job_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f75_export_jobs WHERE tenant_id = ? AND id = ?",
                (tenant_id, job_id),
            ).fetchone()
            return self._row_to_dict(row) if row is not None else None

    def update_job(
        self, tenant_id: str, job_id: str, req: UpdateExportJobRequest
    ) -> tuple[dict[str, Any] | None, str | None]:
        expected_v = req.version if req.version is not None else req.expected_version
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f75_export_jobs WHERE tenant_id = ? AND id = ?",
                (tenant_id, job_id),
            ).fetchone()
            if row is None:
                return None, "NOT_FOUND"
            current_v = int(row["version"])
            if expected_v is not None and expected_v != current_v:
                return None, "VERSION_CONFLICT"

            new_name = str(row["name"]) if req.name is None else req.name
            new_hook = (
                str(row["r23_r09_hook_status"])
                if req.r23_r09_hook_status is None
                else req.r23_r09_hook_status
            )
            new_drift = (
                float(row["av_drift_ms"])
                if req.av_drift_ms is None
                else req.av_drift_ms
            )
            new_breach = 1 if new_drift >= MAX_AV_DRIFT_SLA_MS else 0
            now = _utc_now_iso()
            next_v = current_v + 1

            conn.execute(
                """
                UPDATE live_call_f75_export_jobs
                SET name = ?, r23_r09_hook_status = ?, av_drift_ms = ?,
                    drift_sla_breached = ?, version = ?, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    new_name,
                    new_hook,
                    new_drift,
                    new_breach,
                    next_v,
                    now,
                    tenant_id,
                    job_id,
                    current_v,
                ),
            )
            updated_row = conn.execute(
                "SELECT * FROM live_call_f75_export_jobs WHERE tenant_id = ? AND id = ?",
                (tenant_id, job_id),
            ).fetchone()
            assert updated_row is not None
            updated = self._row_to_dict(updated_row)
            self._append_ledger_locked(
                conn,
                tenant_id,
                job_id,
                "iso_export_job_updated",
                {
                    "version": next_v,
                    "r23_r09_hook_status": new_hook,
                    "av_drift_ms": new_drift,
                },
            )
            conn.commit()
            return updated, None

    def delete_job(self, tenant_id: str, job_id: str) -> bool:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT id FROM live_call_f75_export_jobs WHERE tenant_id = ? AND id = ?",
                (tenant_id, job_id),
            ).fetchone()
            if row is None:
                return False
            conn.execute(
                "DELETE FROM live_call_f75_export_jobs WHERE tenant_id = ? AND id = ?",
                (tenant_id, job_id),
            )
            self._append_ledger_locked(
                conn,
                tenant_id,
                job_id,
                "iso_export_job_deleted",
                {"job_id": job_id},
            )
            conn.commit()
            return True

    def list_ledger(self, tenant_id: str, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT entry_id, tenant_id, job_id, event_type, payload_json,
                       prev_hash, entry_hash, hmac_seal, created_at
                FROM live_call_f75_ledger
                WHERE tenant_id = ?
                ORDER BY rowid DESC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]


def create_multitrack_export_app(
    *,
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard | None = None,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the R27-F75 Multi-Track Synchronized Video-Clip Export FastAPI sub-application."""
    if seal_secret is None:
        resolved_secret = require_secret("LIVE_CALL_SEAL_SECRET")
    elif isinstance(seal_secret, bytes):
        resolved_secret = seal_secret
    else:
        resolved_secret = seal_secret.encode("utf-8")
    resolved_guard = (
        auth_guard
        if auth_guard is not None
        else LiveCallAuthGuard(signing_secret=require_secret("LIVE_CALL_AUTH_SECRET"))
    )

    repo = MultitrackExportRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="Live Call R27-F75 Multitrack ISO Export API", version="2.0.0")
    app.state.repo = repo

    def _auth(request: Request, required_tier: RoleTier) -> AuthenticatedPrincipal:
        return resolved_guard.authenticate_and_authorize(
            request.headers, required_tier=required_tier, cookies=request.cookies
        )

    def _error(status: int, code: str, message: str) -> JSONResponse:
        return JSONResponse(
            status_code=status,
            content={"code": code, "message": message},
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/health")
    def health(
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        degraded = repo.is_degraded(principal.tenant_id)
        return JSONResponse(
            status_code=200,
            content={
                "status": "ok",
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "degraded_mode": degraded,
                "effective_mode": (
                    "audio_only_iso_fallback" if degraded else "multitrack_iso_av_sync"
                ),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(UI_BASE_PATH, response_class=HTMLResponse, response_model=None)
    def ui_console(
        request: Request, x_correlation_id: str = Header(default="")
    ) -> HTMLResponse | JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        html_doc = render_multitrack_export_console(
            tenant_id=principal.tenant_id,
            api_base=API_BASE_PATH,
            degraded=repo.is_degraded(principal.tenant_id),
        )
        return HTMLResponse(
            content=html_doc, status_code=200, headers={"Cache-Control": "no-store"}
        )

    @app.post(f"{API_BASE_PATH}/exports")
    def create_export_job(
        req: CreateExportJobRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        if not limiter.allow(principal.tenant_id):
            return _error(429, "RATE_LIMITED", "Tenant rate limit exceeded")

        if idempotency_key:
            cached = repo.get_idempotent(principal.tenant_id, idempotency_key)
            if cached is not None:
                status_code, payload = cached
                return JSONResponse(
                    status_code=status_code,
                    content=payload,
                    headers={
                        "Cache-Control": "no-store",
                        "X-Idempotent-Replay": "true",
                    },
                )

        record, err_code = repo.create_job(
            principal.tenant_id, req, idempotency_key=idempotency_key
        )
        if err_code == "RECORDING_ACL_DENIED":
            return _error(
                403,
                "RECORDING_ACL_DENIED",
                "R22 recording ACL verification is required before ISO export",
            )

        envelope = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            tenant_id=principal.tenant_id,
            subject=record["id"],
            data=record,
        )
        return JSONResponse(
            status_code=201,
            content={**record, "cloudevent": envelope},
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/exports")
    def list_export_jobs(
        request: Request,
        limit: int = Query(default=25, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        all_items = repo.list_jobs(principal.tenant_id)
        page = paginate_items(all_items, limit=limit, offset=offset)
        degraded = repo.is_degraded(principal.tenant_id)
        return JSONResponse(
            status_code=200,
            content={
                **page,
                "degraded_mode": degraded,
                "effective_mode": (
                    "audio_only_iso_fallback" if degraded else "iso_video_audio"
                ),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def toggle_degraded_mode(
        req: DegradedModeRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        result = repo.set_degraded(principal.tenant_id, req.enabled)
        return JSONResponse(
            status_code=200, content=result, headers={"Cache-Control": "no-store"}
        )

    @app.get(f"{API_BASE_PATH}/events/stream", response_model=None)
    def stream_events(
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> StreamingResponse | JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        entries = repo.list_ledger(principal.tenant_id, limit=10)

        def _gen() -> Iterator[str]:
            if not entries:
                evt = build_cloudevent(
                    event_type=CLOUDEVENT_TYPE,
                    source=API_BASE_PATH,
                    tenant_id=principal.tenant_id,
                    subject=principal.tenant_id,
                    data={"status": "ready", "feature_id": FEATURE_ID},
                )
                yield f"event: {CLOUDEVENT_TYPE}\ndata: {json.dumps(evt)}\n\n"
                return
            for entry in entries:
                evt = build_cloudevent(
                    event_type=CLOUDEVENT_TYPE,
                    source=API_BASE_PATH,
                    tenant_id=principal.tenant_id,
                    subject=str(entry.get("job_id") or principal.tenant_id),
                    data=entry,
                )
                yield f"event: {CLOUDEVENT_TYPE}\ndata: {json.dumps(evt)}\n\n"

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    attach_feature_hardening_routes(
        app,
        api_base=API_BASE_PATH,
        feature_id=FEATURE_ID,
        auth_guard=resolved_guard,
        db_path=Path(db_path),
        seal_secret=resolved_secret,
        ledger_table="live_call_f75_ledger",
    )

    @app.get(f"{API_BASE_PATH}/exports/{{job_id}}")
    def get_export_job(
        job_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        record = repo.get_job(principal.tenant_id, job_id)
        if record is None:
            return _error(404, "NOT_FOUND", "Export job not found")
        return JSONResponse(
            status_code=200, content=record, headers={"Cache-Control": "no-store"}
        )

    @app.patch(f"{API_BASE_PATH}/exports/{{job_id}}")
    def patch_export_job(
        job_id: str,
        req: UpdateExportJobRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        updated, err_code = repo.update_job(principal.tenant_id, job_id, req)
        if err_code == "NOT_FOUND":
            return _error(404, "NOT_FOUND", "Export job not found")
        if err_code == "VERSION_CONFLICT":
            return _error(409, "VERSION_CONFLICT", "Optimistic lock version mismatch")
        assert updated is not None
        return JSONResponse(
            status_code=200, content=updated, headers={"Cache-Control": "no-store"}
        )

    @app.delete(f"{API_BASE_PATH}/exports/{{job_id}}")
    def delete_export_job(
        job_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        deleted = repo.delete_job(principal.tenant_id, job_id)
        if not deleted:
            return _error(404, "NOT_FOUND", "Export job not found")
        return JSONResponse(
            status_code=200,
            content={"deleted": True, "id": job_id},
            headers={"Cache-Control": "no-store"},
        )

    return app
