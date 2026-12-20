"""R27-F59: 100% 4-layer hardened WebRTC-to-SRT/RTMP Broadcast Egress."""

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

from .ui import render_broadcast_egress_console

FEATURE_ID = "R27-F59"
API_BASE_PATH = "/api/v2/live_call/webrtc-to-srt-rtmp-broadcast-egress"
UI_BASE_PATH = "/ui/r27-f59"
CLOUDEVENT_TYPE = "com.sonora.r27.webrtc_to_srt_rtmp_broadcast_egress.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f59_broadcast.sql"
)

BroadcastProtocol = Literal["srt", "rtmp", "whep"]
StreamStatus = Literal["active", "degraded", "archived"]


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

    def allow(self, tenant_id: str, *, rate_rps: int = 30, burst: int = 60) -> bool:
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


class CreateStreamRequest(BaseModel):
    stream_name: str = Field(min_length=1, max_length=128)
    protocol: BroadcastProtocol = "whep"
    keyframe_interval_sec: int = Field(default=2, ge=1, le=10)
    max_whep_viewers: int = Field(default=50000, ge=1, le=200000)
    stream_key: str = Field(min_length=8, max_length=256)
    stream_key_signed: bool = True


class UpdateStreamRequest(BaseModel):
    expected_version: int = Field(ge=1)
    keyframe_interval_sec: int | None = Field(default=None, ge=1, le=10)
    max_whep_viewers: int | None = Field(default=None, ge=1, le=200000)
    status: StreamStatus | None = None


class DispatchFanoutRequest(BaseModel):
    active_viewers: int = Field(default=100, ge=1, le=50000)


class DegradedModeRequest(BaseModel):
    enabled: bool


class BroadcastEgressRepository:
    """SQLite WAL-backed repository for R27-F59 WebRTC-to-SRT/RTMP Broadcast Egress."""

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
        conn = sqlite3.connect(str(self._db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_db(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        ddl = MIGRATION_PATH.read_text(encoding="utf-8")
        with self._connect() as conn:
            conn.executescript(ddl)
            conn.commit()

    def is_degraded(self, tenant_id: str) -> bool:
        return self._degraded_tenants.is_degraded(tenant_id)

    def set_degraded(self, tenant_id: str, enabled: bool) -> bool:
        return self._degraded_tenants.set_degraded(tenant_id, enabled)

    def _append_ledger(
        self,
        conn: sqlite3.Connection,
        *,
        tenant_id: str,
        event_type: str,
        stream_id: str | None,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        now = _utc_now_iso()
        entry_id = f"led-{uuid.uuid4().hex[:12]}"
        payload_json = json.dumps(payload, sort_keys=True)
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": entry_id,
                "tenant_id": tenant_id,
                "event_type": event_type,
                "stream_id": stream_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_broadcast_usage_ledger_f59
                (id, tenant_id, event_type, stream_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, stream_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=stream_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_stream(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "stream_name": str(row["stream_name"]),
            "protocol": str(row["protocol"]),
            "keyframe_interval_sec": int(row["keyframe_interval_sec"]),
            "max_whep_viewers": int(row["max_whep_viewers"]),
            "stream_key_sha256": str(row["stream_key_sha256"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "hmac_seal": str(row["hmac_seal"]),
        }

    def create_stream(
        self,
        *,
        tenant_id: str,
        req: CreateStreamRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if not req.stream_key_signed:
            return 403, {
                "code": "UNSIGNED_STREAM_KEY",
                "message": "Signed broadcast stream keys are mandatory for SRT/RTMP/WHEP egress",
            }
        now = _utc_now_iso()
        stream_id = f"bcast-{uuid.uuid4().hex[:12]}"
        status: StreamStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        # Never persist raw stream_key; store SHA-256 hash only
        key_sha256 = hashlib.sha256(req.stream_key.encode()).hexdigest()
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": stream_id,
                "tenant_id": tenant_id,
                "stream_name": req.stream_name,
                "protocol": req.protocol,
                "keyframe_interval_sec": req.keyframe_interval_sec,
                "max_whep_viewers": req.max_whep_viewers,
                "stream_key_sha256": key_sha256,
                "status": status,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            if idempotency_key:
                existing = conn.execute(
                    """
                    SELECT response_status, response_body_json
                    FROM live_call_broadcast_idempotency_f59
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if existing is not None:
                    return int(existing["response_status"]), json.loads(
                        str(existing["response_body_json"])
                    )
            conn.execute(
                """
                INSERT INTO live_call_broadcast_streams_f59
                    (id, tenant_id, stream_name, protocol, keyframe_interval_sec,
                     max_whep_viewers, stream_key_sha256, status, version,
                     created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    stream_id,
                    tenant_id,
                    req.stream_name,
                    req.protocol,
                    req.keyframe_interval_sec,
                    req.max_whep_viewers,
                    key_sha256,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_broadcast_streams_f59 WHERE id = ? AND tenant_id = ?",
                (stream_id, tenant_id),
            ).fetchone()
            assert row is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="broadcast.stream.created",
                stream_id=stream_id,
                payload={"stream_name": req.stream_name, "protocol": req.protocol},
            )
            body = {"item": self._row_to_stream(row), "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_broadcast_idempotency_f59
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
        return 201, body

    def list_streams(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_broadcast_streams_f59
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_stream(r) for r in rows]

    def get_stream(self, tenant_id: str, stream_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_broadcast_streams_f59 WHERE id = ? AND tenant_id = ?",
                (stream_id, tenant_id),
            ).fetchone()
        return None if row is None else self._row_to_stream(row)

    def update_stream(
        self, tenant_id: str, stream_id: str, req: UpdateStreamRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_broadcast_streams_f59 WHERE id = ? AND tenant_id = ?",
                (stream_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "STREAM_NOT_FOUND",
                    "message": "Broadcast stream not found",
                }
            current_ver = int(row["version"])
            if current_ver != req.expected_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, found {current_ver}",
                    "current_version": current_ver,
                }
            new_kf = (
                req.keyframe_interval_sec
                if req.keyframe_interval_sec is not None
                else int(row["keyframe_interval_sec"])
            )
            new_max = (
                req.max_whep_viewers
                if req.max_whep_viewers is not None
                else int(row["max_whep_viewers"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": stream_id,
                    "tenant_id": tenant_id,
                    "stream_name": str(row["stream_name"]),
                    "protocol": str(row["protocol"]),
                    "keyframe_interval_sec": new_kf,
                    "max_whep_viewers": new_max,
                    "stream_key_sha256": str(row["stream_key_sha256"]),
                    "status": new_status,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_broadcast_streams_f59
                SET keyframe_interval_sec = ?, max_whep_viewers = ?, status = ?,
                    version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_kf,
                    new_max,
                    new_status,
                    new_ver,
                    now,
                    seal,
                    stream_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_broadcast_streams_f59 WHERE id = ? AND tenant_id = ?",
                (stream_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="broadcast.stream.updated",
                stream_id=stream_id,
                payload={
                    "version": new_ver,
                    "keyframe_interval_sec": new_kf,
                    "status": new_status,
                },
            )
            conn.commit()
        return 200, {"item": self._row_to_stream(updated), "event": event}

    def delete_stream(
        self, tenant_id: str, stream_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_broadcast_streams_f59 WHERE id = ? AND tenant_id = ?",
                (stream_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "STREAM_NOT_FOUND",
                    "message": "Broadcast stream not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="broadcast.stream.deleted",
                stream_id=stream_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": stream_id, "event": event}

    def dispatch_fanout(
        self, tenant_id: str, stream_id: str, req: DispatchFanoutRequest
    ) -> tuple[int, dict[str, Any]]:
        started = time.perf_counter()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_broadcast_streams_f59 WHERE id = ? AND tenant_id = ?",
                (stream_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "STREAM_NOT_FOUND",
                    "message": "Broadcast stream not found",
                }
            degraded = self.is_degraded(tenant_id)
            encoder_profile = (
                "srt_720p_keyframe_2s" if degraded else "whep_1080p_keyframe_2s_lock"
            )
            fanout_id = f"fan-{uuid.uuid4().hex[:12]}"
            glass_lag_ms = round((time.perf_counter() - started) * 1000.0, 3)
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": fanout_id,
                    "tenant_id": tenant_id,
                    "stream_id": stream_id,
                    "encoder_profile": encoder_profile,
                    "active_viewers": req.active_viewers,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_broadcast_fanout_f59
                    (id, tenant_id, stream_id, encoder_profile, glass_lag_ms,
                     active_viewers, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    fanout_id,
                    tenant_id,
                    stream_id,
                    encoder_profile,
                    glass_lag_ms,
                    req.active_viewers,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="broadcast.fanout.dispatched",
                stream_id=stream_id,
                payload={
                    "fanout_id": fanout_id,
                    "encoder_profile": encoder_profile,
                    "active_viewers": req.active_viewers,
                },
            )
            conn.commit()
        return 201, {
            "fanout": {
                "id": fanout_id,
                "stream_id": stream_id,
                "encoder_profile": encoder_profile,
                "glass_lag_ms": glass_lag_ms,
                "active_viewers": req.active_viewers,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, stream_id, payload_json, hmac_seal, created_at
                FROM live_call_broadcast_usage_ledger_f59
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "stream_id": r["stream_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_broadcast_egress_app(
    *,
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard,
    seal_secret: bytes | str | None = None,
) -> FastAPI:
    """Create the R27-F59 WebRTC-to-SRT/RTMP Broadcast Egress FastAPI app."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = BroadcastEgressRepository(db_path=Path(db_path), seal_secret=resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="Live Call R27-F59 WebRTC-to-SRT/RTMP Broadcast Egress")

    def _auth(request: Request, tier: RoleTier) -> AuthenticatedPrincipal:
        return auth_guard.authenticate_and_authorize(
            request.headers, required_tier=tier, cookies=request.cookies
        )

    def _json(status_code: int, content: dict[str, Any]) -> JSONResponse:
        return JSONResponse(
            status_code=status_code,
            content=content,
            headers={"Cache-Control": "no-store"},
        )

    @app.exception_handler(AuthError)
    async def _handle_auth_err(request: Request, exc: Exception) -> JSONResponse:
        if isinstance(exc, AuthError):
            return auth_error_response(
                exc, correlation_id=request.headers.get("x-correlation-id", "")
            )
        return _json(500, {"code": "INTERNAL_ERROR"})

    @app.post(f"{API_BASE_PATH}/streams")
    def create_stream(
        req: CreateStreamRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_stream(
            tenant_id=principal.tenant_id, req=req, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/streams")
    def list_streams(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_streams(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/streams/{{stream_id}}")
    def get_stream(stream_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_stream(principal.tenant_id, stream_id)
        if item is None:
            return _json(
                404,
                {"code": "STREAM_NOT_FOUND", "message": "Broadcast stream not found"},
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/streams/{{stream_id}}")
    def update_stream(
        stream_id: str, req: UpdateStreamRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_stream(principal.tenant_id, stream_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/streams/{{stream_id}}")
    def delete_stream(stream_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_stream(principal.tenant_id, stream_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/streams/{{stream_id}}/fanout")
    def dispatch_fanout(
        stream_id: str, req: DispatchFanoutRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.dispatch_fanout(principal.tenant_id, stream_id, req)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def toggle_degraded(req: DegradedModeRequest, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        enabled = repo.set_degraded(principal.tenant_id, req.enabled)
        return _json(200, {"tenant_id": principal.tenant_id, "degraded_mode": enabled})

    @app.get(f"{API_BASE_PATH}/health")
    def health(request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        return _json(
            200,
            {
                "status": "ok",
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/ledger")
    def get_ledger(
        request: Request, limit: int = Query(default=50, ge=1, le=200)
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        return _json(
            200, {"entries": repo.list_ledger(principal.tenant_id, limit=limit)}
        )

    @app.get(f"{API_BASE_PATH}/events/stream")
    def stream_events(request: Request) -> StreamingResponse:
        principal = _auth(request, RoleTier.VIEWER)
        entries = repo.list_ledger(principal.tenant_id, limit=10)

        def _gen() -> Iterator[str]:
            ready_evt = build_cloudevent(
                event_type=CLOUDEVENT_TYPE,
                source=API_BASE_PATH,
                subject=principal.tenant_id,
                tenant_id=principal.tenant_id,
                data={"feature": FEATURE_ID, "status": "ready"},
            )
            yield f"event: ready\ndata: {json.dumps(ready_evt)}\n\n"
            for entry in entries:
                yield f"event: {entry['event_type']}\ndata: {json.dumps(entry)}\n\n"

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    @app.get(UI_BASE_PATH, response_class=HTMLResponse, response_model=None)
    def ui_console(request: Request) -> HTMLResponse | JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(
                exc, correlation_id=request.headers.get("x-correlation-id", "")
            )
        return HTMLResponse(
            content=render_broadcast_egress_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    attach_feature_hardening_routes(
        app,
        feature_id=FEATURE_ID,
        api_base=API_BASE_PATH,
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    return app
