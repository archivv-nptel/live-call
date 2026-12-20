"""R27-F52: Hardened production Multi-Party AI Moderator & Breakout SFU."""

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

from .ui import render_multiparty_moderator_console

FEATURE_ID = "R27-F52"
API_BASE_PATH = "/api/v2/live_call/multi-party-ai-moderator-breakout-sfu"
UI_BASE_PATH = "/ui/r27-f52"
CLOUDEVENT_TYPE = "com.sonora.r27.multi_party_ai_moderator_breakout_sfu.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f52_moderators.sql"
)

RoomStatus = Literal["active", "degraded", "archived"]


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


class CreateModeratorRoomRequest(BaseModel):
    room_name: str = Field(min_length=1, max_length=128)
    max_active_talkers: int = Field(default=10, ge=1, le=10)
    spatial_mux_enabled: bool = True


class UpdateModeratorRoomRequest(BaseModel):
    expected_version: int = Field(ge=1)
    room_name: str | None = Field(default=None, min_length=1, max_length=128)
    max_active_talkers: int | None = Field(default=None, ge=1, le=10)
    spatial_mux_enabled: bool | None = None
    status: RoomStatus | None = None


class ModerateTurnRequest(BaseModel):
    speaker_id: str = Field(min_length=1, max_length=128)
    acl_allowed: bool = True
    overlapping_talkers: int = Field(default=1, ge=1, le=100)


class DegradedModeRequest(BaseModel):
    enabled: bool


class MultipartyModeratorRepository:
    """SQLite WAL-backed repository for R27-F52 Multi-Party AI Moderator & Breakout SFU."""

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
        room_id: str | None,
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
                "room_id": room_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_moderator_usage_ledger_f52
                (id, tenant_id, event_type, room_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, room_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=room_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_room(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "room_name": str(row["room_name"]),
            "max_active_talkers": int(row["max_active_talkers"]),
            "spatial_mux_enabled": bool(int(row["spatial_mux_enabled"])),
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
                FROM live_call_moderator_idempotency_f52
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_room(
        self,
        *,
        tenant_id: str,
        req: CreateModeratorRoomRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        room_id = f"mod-{uuid.uuid4().hex[:12]}"
        status: RoomStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        spatial_mux_int = 1 if req.spatial_mux_enabled else 0
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": room_id,
                "tenant_id": tenant_id,
                "room_name": req.room_name,
                "max_active_talkers": req.max_active_talkers,
                "spatial_mux_enabled": spatial_mux_int,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_moderator_rooms_f52
                    (id, tenant_id, room_name, max_active_talkers, spatial_mux_enabled,
                     status, version, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    room_id,
                    tenant_id,
                    req.room_name,
                    req.max_active_talkers,
                    spatial_mux_int,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_moderator_rooms_f52 WHERE id = ? AND tenant_id = ?",
                (room_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_room(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="moderator_room.created",
                room_id=room_id,
                payload={
                    "room_name": req.room_name,
                    "max_active_talkers": req.max_active_talkers,
                    "spatial_mux_enabled": req.spatial_mux_enabled,
                },
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_moderator_idempotency_f52
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_rooms(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_moderator_rooms_f52
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_room(r) for r in rows]

    def get_room(self, tenant_id: str, room_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_moderator_rooms_f52 WHERE id = ? AND tenant_id = ?",
                (room_id, tenant_id),
            ).fetchone()
        return self._row_to_room(row) if row is not None else None

    def update_room(
        self, tenant_id: str, room_id: str, req: UpdateModeratorRoomRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_moderator_rooms_f52 WHERE id = ? AND tenant_id = ?",
                (room_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "ROOM_NOT_FOUND",
                    "message": "Moderator room not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_name = (
                req.room_name if req.room_name is not None else str(row["room_name"])
            )
            new_max = (
                req.max_active_talkers
                if req.max_active_talkers is not None
                else int(row["max_active_talkers"])
            )
            new_mux = (
                (1 if req.spatial_mux_enabled else 0)
                if req.spatial_mux_enabled is not None
                else int(row["spatial_mux_enabled"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": room_id,
                    "tenant_id": tenant_id,
                    "room_name": new_name,
                    "max_active_talkers": new_max,
                    "spatial_mux_enabled": new_mux,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_moderator_rooms_f52
                SET room_name = ?, max_active_talkers = ?, spatial_mux_enabled = ?,
                    status = ?, version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_name,
                    new_max,
                    new_mux,
                    new_status,
                    new_ver,
                    now,
                    seal,
                    room_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_moderator_rooms_f52 WHERE id = ? AND tenant_id = ?",
                (room_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="moderator_room.updated",
                room_id=room_id,
                payload={
                    "version": new_ver,
                    "room_name": new_name,
                    "max_active_talkers": new_max,
                    "spatial_mux_enabled": bool(new_mux),
                    "status": new_status,
                },
            )
            conn.commit()
        return 200, {"item": self._row_to_room(updated), "event": event}

    def delete_room(self, tenant_id: str, room_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_moderator_rooms_f52 WHERE id = ? AND tenant_id = ?",
                (room_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "ROOM_NOT_FOUND",
                    "message": "Moderator room not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="moderator_room.deleted",
                room_id=room_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": room_id, "event": event}

    def moderate_turn(
        self, tenant_id: str, room_id: str, req: ModerateTurnRequest
    ) -> tuple[int, dict[str, Any]]:
        if not req.acl_allowed:
            return 403, {
                "code": "PARTICIPANT_ACL_DENIED",
                "message": "Participant ACL denied floor access",
            }
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_moderator_rooms_f52 WHERE id = ? AND tenant_id = ?",
                (room_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "ROOM_NOT_FOUND",
                    "message": "Moderator room not found",
                }
            degraded = self.is_degraded(tenant_id)
            max_talkers = int(row["max_active_talkers"])
            spatial_mux_enabled = bool(int(row["spatial_mux_enabled"]))
            if degraded:
                floor_lock_mode = "strict_single_speaker_lock"
                active_talker_count = 1
            elif req.overlapping_talkers > max_talkers:
                floor_lock_mode = "active_speaker_priority_lock"
                active_talker_count = max_talkers
            else:
                floor_lock_mode = (
                    "spatial_mux_open" if spatial_mux_enabled else "open_floor"
                )
                active_talker_count = req.overlapping_talkers
            turn_id = f"trn-{uuid.uuid4().hex[:12]}"
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": turn_id,
                    "tenant_id": tenant_id,
                    "room_id": room_id,
                    "speaker_id": req.speaker_id,
                    "acl_allowed": 1,
                    "floor_lock_mode": floor_lock_mode,
                    "active_talker_count": active_talker_count,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_moderator_turns_f52
                    (id, tenant_id, room_id, speaker_id, acl_allowed,
                     floor_lock_mode, active_talker_count, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)
                """,
                (
                    turn_id,
                    tenant_id,
                    room_id,
                    req.speaker_id,
                    floor_lock_mode,
                    active_talker_count,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="moderator_room.moderated",
                room_id=room_id,
                payload={
                    "turn_id": turn_id,
                    "speaker_id": req.speaker_id,
                    "floor_lock_mode": floor_lock_mode,
                    "active_talker_count": active_talker_count,
                    "overlapping_talkers": req.overlapping_talkers,
                    "degraded_mode": degraded,
                },
            )
            conn.commit()
        return 201, {
            "turn": {
                "id": turn_id,
                "room_id": room_id,
                "speaker_id": req.speaker_id,
                "acl_allowed": True,
                "floor_lock_mode": floor_lock_mode,
                "active_talker_count": active_talker_count,
                "overlapping_talkers": req.overlapping_talkers,
                "degraded_mode": degraded,
                "created_at": now,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, room_id, payload_json, hmac_seal, created_at
                FROM live_call_moderator_usage_ledger_f52
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "room_id": r["room_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_multiparty_moderator_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F52 Multi-Party AI Moderator & Breakout SFU."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = MultipartyModeratorRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(
        title="R27-F52 Multi-Party AI Moderator & Breakout SFU",
        version="2.0.0",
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
        degraded = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                "status": "degraded" if degraded else "ok",
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "degraded_mode": degraded,
            },
        )

    @app.get(f"{API_BASE_PATH}/events/stream", response_model=None)
    def events_stream(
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

    @app.post(f"{API_BASE_PATH}/rooms")
    def create_room(
        request: Request,
        payload: CreateModeratorRoomRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        started = time.perf_counter()
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_room(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        body["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 3)
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/rooms")
    def list_rooms(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        started = time.perf_counter()
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_rooms(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
            },
        )

    @app.get(f"{API_BASE_PATH}/rooms/{{room_id}}")
    def get_room(request: Request, room_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_room(principal.tenant_id, room_id)
        if item is None:
            return _json(
                404,
                {"code": "ROOM_NOT_FOUND", "message": "Moderator room not found"},
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/rooms/{{room_id}}")
    def update_room(
        request: Request, room_id: str, payload: UpdateModeratorRoomRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_room(principal.tenant_id, room_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/rooms/{{room_id}}")
    def delete_room(request: Request, room_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_room(principal.tenant_id, room_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/rooms/{{room_id}}/moderate")
    def moderate_turn(
        request: Request, room_id: str, payload: ModerateTurnRequest
    ) -> JSONResponse:
        started = time.perf_counter()
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        status, body = repo.moderate_turn(principal.tenant_id, room_id, payload)
        body["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 3)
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
            content=render_multiparty_moderator_console(
                principal.tenant_id, API_BASE_PATH
            ),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id=FEATURE_ID,
        api_base=API_BASE_PATH,
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
