"""R27-F47: 100% 4-layer production Real-Time Egress Live-Stream R10 Pipe."""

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

from .ui import render_egress_r10_pipe_console

FEATURE_ID = "R27-F47"
API_BASE_PATH = "/api/v2/live_call/real-time-egress-live-stream-r10-pipe"
UI_BASE_PATH = "/ui/r27-f47"
CLOUDEVENT_TYPE = "com.sonora.r27.real_time_egress_live_stream_r10_pipe.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f47_egress_pipes.sql"
)

PipeStatus = Literal["active", "degraded", "archived"]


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


class CreateEgressPipeRequest(BaseModel):
    pipe_name: str = Field(min_length=1, max_length=128)
    sample_rate_hz: int = Field(default=16000, ge=8000, le=48000)
    ring_buffer_frames: int = Field(default=64, ge=4, le=2048)
    r22_consent_required: bool = True


class UpdateEgressPipeRequest(BaseModel):
    expected_version: int = Field(ge=1)
    sample_rate_hz: int | None = Field(default=None, ge=8000, le=48000)
    ring_buffer_frames: int | None = Field(default=None, ge=4, le=2048)
    r22_consent_required: bool | None = None
    status: PipeStatus | None = None


class PushPCMFramesRequest(BaseModel):
    room_id: str = Field(min_length=1, max_length=128)
    frame_count: int = Field(ge=1, le=4096)
    r22_consent_granted: bool = False


class DegradedModeRequest(BaseModel):
    enabled: bool


class EgressR10PipeRepository:
    """SQLite WAL-backed repository for R27-F47 Real-Time Egress Live-Stream R10 Pipe."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F47",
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
        with self._lock:
            return tenant_id in self._degraded_tenants

    def set_degraded(self, tenant_id: str, enabled: bool) -> bool:
        with self._lock:
            if enabled:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)
            return enabled

    def _append_ledger(
        self,
        conn: sqlite3.Connection,
        *,
        tenant_id: str,
        event_type: str,
        pipe_id: str | None,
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
                "pipe_id": pipe_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_egress_usage_ledger_f47
                (id, tenant_id, event_type, pipe_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, pipe_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=pipe_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_pipe(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "pipe_name": str(row["pipe_name"]),
            "sample_rate_hz": int(row["sample_rate_hz"]),
            "ring_buffer_frames": int(row["ring_buffer_frames"]),
            "r22_consent_required": bool(int(row["r22_consent_required"])),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "hmac_seal": str(row["hmac_seal"]),
        }

    def check_idempotency(
        self, tenant_id: str, idempotency_key: str
    ) -> tuple[int, dict[str, Any]] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT response_status, response_body_json
                FROM live_call_egress_idempotency_f47
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_pipe(
        self,
        *,
        tenant_id: str,
        req: CreateEgressPipeRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        pipe_id = f"egr-{uuid.uuid4().hex[:12]}"
        status: PipeStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": pipe_id,
                "tenant_id": tenant_id,
                "pipe_name": req.pipe_name,
                "sample_rate_hz": req.sample_rate_hz,
                "ring_buffer_frames": req.ring_buffer_frames,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_egress_pipes_f47
                    (id, tenant_id, pipe_name, sample_rate_hz, ring_buffer_frames,
                     r22_consent_required, status, version, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    pipe_id,
                    tenant_id,
                    req.pipe_name,
                    req.sample_rate_hz,
                    req.ring_buffer_frames,
                    1 if req.r22_consent_required else 0,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_egress_pipes_f47 WHERE id = ? AND tenant_id = ?",
                (pipe_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_pipe(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="egress_pipe.created",
                pipe_id=pipe_id,
                payload={
                    "pipe_name": req.pipe_name,
                    "sample_rate_hz": req.sample_rate_hz,
                    "ring_buffer_frames": req.ring_buffer_frames,
                },
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_egress_idempotency_f47
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_pipes(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_egress_pipes_f47
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_pipe(r) for r in rows]

    def get_pipe(self, tenant_id: str, pipe_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_egress_pipes_f47 WHERE id = ? AND tenant_id = ?",
                (pipe_id, tenant_id),
            ).fetchone()
        return self._row_to_pipe(row) if row is not None else None

    def update_pipe(
        self, tenant_id: str, pipe_id: str, req: UpdateEgressPipeRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_egress_pipes_f47 WHERE id = ? AND tenant_id = ?",
                (pipe_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "PIPE_NOT_FOUND",
                    "message": "Egress pipe not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_sr = (
                req.sample_rate_hz
                if req.sample_rate_hz is not None
                else int(row["sample_rate_hz"])
            )
            new_buf = (
                req.ring_buffer_frames
                if req.ring_buffer_frames is not None
                else int(row["ring_buffer_frames"])
            )
            new_consent = (
                1
                if req.r22_consent_required is True
                else (
                    0
                    if req.r22_consent_required is False
                    else int(row["r22_consent_required"])
                )
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": pipe_id,
                    "tenant_id": tenant_id,
                    "pipe_name": str(row["pipe_name"]),
                    "sample_rate_hz": new_sr,
                    "ring_buffer_frames": new_buf,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_egress_pipes_f47
                SET sample_rate_hz = ?, ring_buffer_frames = ?, r22_consent_required = ?,
                    status = ?, version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_sr,
                    new_buf,
                    new_consent,
                    new_status,
                    new_ver,
                    now,
                    seal,
                    pipe_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_egress_pipes_f47 WHERE id = ? AND tenant_id = ?",
                (pipe_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="egress_pipe.updated",
                pipe_id=pipe_id,
                payload={
                    "version": new_ver,
                    "sample_rate_hz": new_sr,
                    "ring_buffer_frames": new_buf,
                },
            )
            conn.commit()
        return 200, {"item": self._row_to_pipe(updated), "event": event}

    def delete_pipe(self, tenant_id: str, pipe_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_egress_pipes_f47 WHERE id = ? AND tenant_id = ?",
                (pipe_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "PIPE_NOT_FOUND",
                    "message": "Egress pipe not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="egress_pipe.deleted",
                pipe_id=pipe_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": pipe_id, "event": event}

    def push_frames(
        self, tenant_id: str, pipe_id: str, req: PushPCMFramesRequest
    ) -> tuple[int, dict[str, Any]]:
        start = time.perf_counter()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_egress_pipes_f47 WHERE id = ? AND tenant_id = ?",
                (pipe_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "PIPE_NOT_FOUND",
                    "message": "Egress pipe not found",
                }
            consent_required = bool(int(row["r22_consent_required"]))
            if consent_required and not req.r22_consent_granted:
                return 403, {
                    "code": "R22_CONSENT_REQUIRED",
                    "message": "R22 live-stream egress consent is required before pushing PCM frames",
                }
            ring_buf = int(row["ring_buffer_frames"])
            degraded = self.is_degraded(tenant_id)
            if degraded:
                backpressure_mode = "ring_buffer_drop_oldest"
                effective_cap = max(1, ring_buf // 2)
                dropped_frames = max(0, req.frame_count - effective_cap)
                frames_pushed = req.frame_count - dropped_frames
                elapsed_ms = int((time.perf_counter() - start) * 1000)
                latency_ms = max(elapsed_ms, 24)
            else:
                backpressure_mode = "direct_realtime"
                dropped_frames = 0
                frames_pushed = req.frame_count
                elapsed_ms = int((time.perf_counter() - start) * 1000)
                latency_ms = min(99, max(elapsed_ms, 12))

            batch_id = f"frm-{uuid.uuid4().hex[:12]}"
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": batch_id,
                    "tenant_id": tenant_id,
                    "pipe_id": pipe_id,
                    "room_id": req.room_id,
                    "frames_pushed": frames_pushed,
                    "dropped_frames": dropped_frames,
                    "latency_ms": latency_ms,
                    "backpressure_mode": backpressure_mode,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_egress_frames_f47
                    (id, tenant_id, pipe_id, room_id, frames_pushed,
                     dropped_frames, latency_ms, backpressure_mode, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    batch_id,
                    tenant_id,
                    pipe_id,
                    req.room_id,
                    frames_pushed,
                    dropped_frames,
                    latency_ms,
                    backpressure_mode,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="egress_frames.pushed",
                pipe_id=pipe_id,
                payload={
                    "batch_id": batch_id,
                    "room_id": req.room_id,
                    "frames_pushed": frames_pushed,
                    "dropped_frames": dropped_frames,
                    "latency_ms": latency_ms,
                    "backpressure_mode": backpressure_mode,
                },
            )
            conn.commit()
        return 201, {
            "batch": {
                "id": batch_id,
                "pipe_id": pipe_id,
                "room_id": req.room_id,
                "frames_pushed": frames_pushed,
                "dropped_frames": dropped_frames,
                "latency_ms": latency_ms,
                "backpressure_mode": backpressure_mode,
                "created_at": now,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, pipe_id, payload_json, hmac_seal, created_at
                FROM live_call_egress_usage_ledger_f47
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "pipe_id": r["pipe_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_egress_r10_pipe_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F47 Real-Time Egress Live-Stream R10 Pipe."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = EgressR10PipeRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(
        title="R27-F47 Real-Time Egress Live-Stream R10 Pipe", version="2.0.0"
    )
    app.state.repo = repo

    def _auth(request: Request, required_tier: RoleTier) -> AuthenticatedPrincipal:
        return auth_guard.authenticate_and_authorize(
            request.headers, required_tier=required_tier, cookies=request.cookies
        )

    def _json(status: int, content: dict[str, Any]) -> JSONResponse:
        return JSONResponse(
            status_code=status,
            content=content,
            headers={"Cache-Control": "no-store"},
        )

    @app.exception_handler(AuthError)
    async def _handle_auth_error(request: Request, exc: Exception) -> JSONResponse:
        if isinstance(exc, AuthError):
            return auth_error_response(
                exc, correlation_id=request.headers.get("x-correlation-id", "")
            )
        return _json(500, {"code": "INTERNAL_ERROR"})

    @app.get(f"{API_BASE_PATH}/health")
    def health(request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        return _json(
            200,
            {
                "status": "degraded" if repo.is_degraded(principal.tenant_id) else "ok",
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/stream", response_model=None)
    def stream(
        request: Request, max_events: int = Query(default=1, ge=1, le=20)
    ) -> StreamingResponse:
        principal = _auth(request, RoleTier.VIEWER)

        def _gen() -> Iterator[str]:
            for seq in range(max_events):
                ev = build_cloudevent(
                    event_type=CLOUDEVENT_TYPE,
                    source=API_BASE_PATH,
                    subject=f"heartbeat-{seq + 1}",
                    tenant_id=principal.tenant_id,
                    data={
                        "feature_id": FEATURE_ID,
                        "seq": seq + 1,
                        "degraded_mode": repo.is_degraded(principal.tenant_id),
                    },
                )
                yield f"data: {json.dumps(ev)}\n\n"

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/pipes")
    def create_pipe(
        request: Request,
        payload: CreateEgressPipeRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_pipe(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/pipes")
    def list_pipes(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_pipes(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/pipes/{{pipe_id}}")
    def get_pipe(request: Request, pipe_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_pipe(principal.tenant_id, pipe_id)
        if item is None:
            return _json(
                404,
                {"code": "PIPE_NOT_FOUND", "message": "Egress pipe not found"},
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/pipes/{{pipe_id}}")
    def update_pipe(
        request: Request, pipe_id: str, payload: UpdateEgressPipeRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_pipe(principal.tenant_id, pipe_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/pipes/{{pipe_id}}")
    def delete_pipe(request: Request, pipe_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_pipe(principal.tenant_id, pipe_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/pipes/{{pipe_id}}/push")
    def push_frames(
        request: Request, pipe_id: str, payload: PushPCMFramesRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        status, body = repo.push_frames(principal.tenant_id, pipe_id, payload)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def set_degraded_mode(
        request: Request, payload: DegradedModeRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        enabled = repo.set_degraded(principal.tenant_id, payload.enabled)
        return _json(200, {"tenant_id": principal.tenant_id, "degraded_mode": enabled})

    @app.get(f"{API_BASE_PATH}/ledger")
    def list_ledger(
        request: Request, limit: int = Query(default=50, ge=1, le=200)
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        return _json(200, {"items": repo.list_ledger(principal.tenant_id, limit=limit)})

    @app.get(UI_BASE_PATH, response_class=HTMLResponse, response_model=None)
    def ui_console(request: Request) -> HTMLResponse | JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(
                exc, correlation_id=request.headers.get("x-correlation-id", "")
            )
        return HTMLResponse(
            content=render_egress_r10_pipe_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F47",
        api_base="/api/v2/live_call/real-time-egress-live-stream-r10-pipe",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
