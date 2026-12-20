"""R27-F61: 100% 4-layer hardened Ambient Background-Soundscape Mixer."""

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

from .ui import render_soundscape_mixer_console

FEATURE_ID = "R27-F61"
API_BASE_PATH = "/api/v2/live_call/ambient-background-soundscape-mixer"
UI_BASE_PATH = "/ui/r27-f61"
CLOUDEVENT_TYPE = "com.sonora.r27.ambient_background_soundscape_mixer.v1"
DEGRADED_MODE_NAME = "comfort_noise_only_minus_42db"
DEFAULT_FLOOR_DB = -42.0
MIN_FLOOR_DB = -60.0
MAX_FLOOR_DB = -20.0
DUCK_TRIGGER_FLOOR_DB = -30.0
DUCKED_FLOOR_CEILING_DB = -42.0
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f61_soundscape.sql"
)

SoundscapePreset = Literal[
    "office_ambience",
    "soft_cafe",
    "comfort_noise_pink",
    "call_center_subtle",
]
SoundscapeStatus = Literal["active", "degraded", "archived"]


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


class CreateSoundscapeRequest(BaseModel):
    profile_name: str = Field(min_length=1, max_length=128)
    preset: SoundscapePreset = "office_ambience"
    floor_db: float = Field(default=DEFAULT_FLOOR_DB, ge=MIN_FLOOR_DB, le=MAX_FLOOR_DB)
    min_ducking_snr_db: float = Field(default=15.0, ge=0.0, le=40.0)


class UpdateSoundscapeRequest(BaseModel):
    expected_version: int = Field(ge=1)
    preset: SoundscapePreset | None = None
    floor_db: float | None = Field(default=None, ge=MIN_FLOOR_DB, le=MAX_FLOOR_DB)
    min_ducking_snr_db: float | None = Field(default=None, ge=0.0, le=40.0)
    status: SoundscapeStatus | None = None


class MixFrameRequest(BaseModel):
    active_speech_snr_db: float = Field(default=20.0, ge=-20.0, le=60.0)
    floor_db: float | None = Field(default=None, ge=MIN_FLOOR_DB, le=MAX_FLOOR_DB)


class DegradedModeRequest(BaseModel):
    enabled: bool


class SoundscapeMixerRepository:
    """SQLite WAL-backed repository for R27-F61 Ambient Background-Soundscape Mixer."""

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
        reason = DEGRADED_MODE_NAME if enabled else ""
        return self._degraded_tenants.set_degraded(tenant_id, enabled, reason=reason)

    def _append_ledger(
        self,
        conn: sqlite3.Connection,
        *,
        tenant_id: str,
        event_type: str,
        soundscape_id: str | None,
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
                "soundscape_id": soundscape_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_f61_ledger
                (id, tenant_id, event_type, soundscape_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, soundscape_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=soundscape_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_soundscape(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "profile_name": str(row["profile_name"]),
            "preset": str(row["preset"]),
            "floor_db": float(row["floor_db"]),
            "min_ducking_snr_db": float(row["min_ducking_snr_db"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "hmac_seal": str(row["hmac_seal"]),
        }

    def create_soundscape(
        self,
        *,
        tenant_id: str,
        req: CreateSoundscapeRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        item_id = f"snd-{uuid.uuid4().hex[:12]}"
        status: SoundscapeStatus = (
            "degraded" if self.is_degraded(tenant_id) else "active"
        )
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": item_id,
                "tenant_id": tenant_id,
                "profile_name": req.profile_name,
                "preset": req.preset,
                "floor_db": req.floor_db,
                "min_ducking_snr_db": req.min_ducking_snr_db,
                "status": status,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            if idempotency_key:
                existing = conn.execute(
                    """
                    SELECT response_status, response_body_json
                    FROM live_call_f61_idempotency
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
                INSERT INTO live_call_f61_soundscapes
                    (id, tenant_id, profile_name, preset, floor_db, min_ducking_snr_db,
                     status, version, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    item_id,
                    tenant_id,
                    req.profile_name,
                    req.preset,
                    req.floor_db,
                    req.min_ducking_snr_db,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_f61_soundscapes WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            ).fetchone()
            assert row is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="soundscape.created",
                soundscape_id=item_id,
                payload={
                    "profile_name": req.profile_name,
                    "preset": req.preset,
                    "floor_db": req.floor_db,
                    "min_ducking_snr_db": req.min_ducking_snr_db,
                },
            )
            body = {"item": self._row_to_soundscape(row), "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_f61_idempotency
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
        return 201, body

    def list_soundscapes(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_f61_soundscapes
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_soundscape(r) for r in rows]

    def get_soundscape(self, tenant_id: str, item_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f61_soundscapes WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            ).fetchone()
        return None if row is None else self._row_to_soundscape(row)

    def update_soundscape(
        self, tenant_id: str, item_id: str, req: UpdateSoundscapeRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f61_soundscapes WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "SOUNDSCAPE_NOT_FOUND",
                    "message": "Soundscape profile not found",
                }
            current_ver = int(row["version"])
            if current_ver != req.expected_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, found {current_ver}",
                    "current_version": current_ver,
                }
            new_preset = req.preset if req.preset is not None else str(row["preset"])
            new_floor_db = (
                req.floor_db if req.floor_db is not None else float(row["floor_db"])
            )
            new_min_snr = (
                req.min_ducking_snr_db
                if req.min_ducking_snr_db is not None
                else float(row["min_ducking_snr_db"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": item_id,
                    "tenant_id": tenant_id,
                    "profile_name": str(row["profile_name"]),
                    "preset": new_preset,
                    "floor_db": new_floor_db,
                    "min_ducking_snr_db": new_min_snr,
                    "status": new_status,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_f61_soundscapes
                SET preset = ?, floor_db = ?, min_ducking_snr_db = ?,
                    status = ?, version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_preset,
                    new_floor_db,
                    new_min_snr,
                    new_status,
                    new_ver,
                    now,
                    seal,
                    item_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_f61_soundscapes WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="soundscape.updated",
                soundscape_id=item_id,
                payload={
                    "version": new_ver,
                    "preset": new_preset,
                    "floor_db": new_floor_db,
                    "min_ducking_snr_db": new_min_snr,
                    "status": new_status,
                },
            )
            conn.commit()
        return 200, {"item": self._row_to_soundscape(updated), "event": event}

    def delete_soundscape(
        self, tenant_id: str, item_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_f61_soundscapes WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "SOUNDSCAPE_NOT_FOUND",
                    "message": "Soundscape profile not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="soundscape.deleted",
                soundscape_id=item_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": item_id, "event": event}

    def mix_frame(
        self, tenant_id: str, item_id: str, req: MixFrameRequest
    ) -> tuple[int, dict[str, Any]]:
        started = time.perf_counter()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f61_soundscapes WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "SOUNDSCAPE_NOT_FOUND",
                    "message": "Soundscape profile not found",
                }
            effective_floor_db = (
                req.floor_db if req.floor_db is not None else float(row["floor_db"])
            )
            min_ducking_snr_db = float(row["min_ducking_snr_db"])
            degraded = self.is_degraded(tenant_id)
            should_duck = (
                req.active_speech_snr_db < min_ducking_snr_db
                or effective_floor_db > DUCK_TRIGGER_FLOOR_DB
            )
            if degraded:
                applied_mode = DEGRADED_MODE_NAME
                applied_floor_db = min(effective_floor_db, DUCKED_FLOOR_CEILING_DB)
                ducked = should_duck or effective_floor_db > DUCKED_FLOOR_CEILING_DB
            elif should_duck:
                applied_mode = str(row["preset"])
                applied_floor_db = min(effective_floor_db, DUCKED_FLOOR_CEILING_DB)
                ducked = True
            else:
                applied_mode = str(row["preset"])
                applied_floor_db = effective_floor_db
                ducked = False

            mix_id = f"mix-{uuid.uuid4().hex[:12]}"
            mix_ms = round((time.perf_counter() - started) * 1000.0, 3)
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": mix_id,
                    "tenant_id": tenant_id,
                    "soundscape_id": item_id,
                    "active_speech_snr_db": req.active_speech_snr_db,
                    "requested_floor_db": effective_floor_db,
                    "applied_floor_db": applied_floor_db,
                    "ducked": 1 if ducked else 0,
                    "applied_mode": applied_mode,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_f61_mix_events
                    (id, tenant_id, soundscape_id, active_speech_snr_db,
                     requested_floor_db, applied_floor_db, ducked, applied_mode,
                     mix_ms, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    mix_id,
                    tenant_id,
                    item_id,
                    req.active_speech_snr_db,
                    effective_floor_db,
                    applied_floor_db,
                    1 if ducked else 0,
                    applied_mode,
                    mix_ms,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="soundscape.mix.ducked"
                if ducked
                else "soundscape.mix.applied",
                soundscape_id=item_id,
                payload={
                    "mix_event_id": mix_id,
                    "active_speech_snr_db": req.active_speech_snr_db,
                    "min_ducking_snr_db": min_ducking_snr_db,
                    "requested_floor_db": effective_floor_db,
                    "applied_floor_db": applied_floor_db,
                    "ducked": ducked,
                    "applied_mode": applied_mode,
                },
            )
            conn.commit()
        return 201, {
            "mix": {
                "id": mix_id,
                "soundscape_id": item_id,
                "active_speech_snr_db": req.active_speech_snr_db,
                "min_ducking_snr_db": min_ducking_snr_db,
                "requested_floor_db": effective_floor_db,
                "applied_floor_db": applied_floor_db,
                "ducked": ducked,
                "applied_mode": applied_mode,
                "mix_ms": mix_ms,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, soundscape_id, payload_json, hmac_seal, created_at
                FROM live_call_f61_ledger
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "soundscape_id": r["soundscape_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_f61_app(
    *,
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard,
    seal_secret: bytes | str | None = None,
) -> FastAPI:
    """Create the R27-F61 Ambient Background-Soundscape Mixer FastAPI app."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = SoundscapeMixerRepository(db_path=Path(db_path), seal_secret=resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="Live Call R27-F61 Ambient Background-Soundscape Mixer")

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

    @app.post(f"{API_BASE_PATH}/soundscapes")
    def create_soundscape(
        req: CreateSoundscapeRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_soundscape(
            tenant_id=principal.tenant_id, req=req, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/soundscapes")
    def list_soundscapes(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_soundscapes(principal.tenant_id), limit=limit, offset=offset
        )
        degraded = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                **page,
                "degraded_mode": degraded,
                "mode": DEGRADED_MODE_NAME if degraded else "normal",
            },
        )

    @app.get(f"{API_BASE_PATH}/soundscapes/{{item_id}}")
    def get_soundscape(item_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_soundscape(principal.tenant_id, item_id)
        if item is None:
            return _json(
                404,
                {
                    "code": "SOUNDSCAPE_NOT_FOUND",
                    "message": "Soundscape profile not found",
                },
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/soundscapes/{{item_id}}")
    def update_soundscape(
        item_id: str, req: UpdateSoundscapeRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_soundscape(principal.tenant_id, item_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/soundscapes/{{item_id}}")
    def delete_soundscape(item_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_soundscape(principal.tenant_id, item_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/soundscapes/{{item_id}}/mix")
    def mix_frame(item_id: str, req: MixFrameRequest, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.mix_frame(principal.tenant_id, item_id, req)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def toggle_degraded(req: DegradedModeRequest, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        enabled = repo.set_degraded(principal.tenant_id, req.enabled)
        return _json(
            200,
            {
                "tenant_id": principal.tenant_id,
                "degraded_mode": enabled,
                "mode": DEGRADED_MODE_NAME if enabled else "normal",
            },
        )

    @app.get(f"{API_BASE_PATH}/degraded-mode")
    def get_degraded(request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        enabled = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                "tenant_id": principal.tenant_id,
                "degraded_mode": enabled,
                "mode": DEGRADED_MODE_NAME if enabled else "normal",
            },
        )

    @app.get(f"{API_BASE_PATH}/health")
    def health(request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        degraded = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                "status": "ok",
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "degraded_mode": degraded,
                "mode": DEGRADED_MODE_NAME if degraded else "normal",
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
            content=render_soundscape_mixer_console(principal.tenant_id, API_BASE_PATH),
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
        ledger_table="live_call_f61_ledger",
    )
    return app
