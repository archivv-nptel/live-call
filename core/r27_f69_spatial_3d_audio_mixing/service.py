"""R27-F69: 100% 4-layer hardened Spatial 3D Audio Mixing for Virtual Rooms."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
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

from .ui import render_spatial_audio_console

FEATURE_ID = "R27-F69"
API_BASE_PATH = "/api/v2/live_call/spatial-3d-audio-mixing-virtual-rooms"
UI_BASE_PATH = "/ui/r27-f69"
CLOUDEVENT_TYPE = "com.sonora.r27.spatial_3d_audio_mixing_virtual_rooms.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f69_spatial_audio.sql"
)

HrtfProfile = Literal["kemar_binaural", "cipic_wide", "studio_nearfield"]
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


class CreateSpatialRoomRequest(BaseModel):
    room_name: str = Field(min_length=1, max_length=128)
    hrtf_profile: HrtfProfile = "kemar_binaural"
    max_mix_latency_ms: float = Field(default=10.0, ge=1.0, le=50.0)


class UpdateSpatialRoomRequest(BaseModel):
    expected_version: int = Field(ge=1)
    hrtf_profile: HrtfProfile | None = None
    max_mix_latency_ms: float | None = Field(default=None, ge=1.0, le=50.0)
    status: RoomStatus | None = None


class MixSpeakerRequest(BaseModel):
    speaker_id: str = Field(min_length=1, max_length=128)
    azimuth_deg: float = Field(ge=-180.0, le=180.0)
    elevation_deg: float = Field(default=0.0, ge=-90.0, le=90.0)
    distance_m: float = Field(default=1.5, ge=0.2, le=50.0)
    headphones_connected: bool = True
    mix_latency_ms: float = Field(default=4.5, ge=0.1, le=200.0)


class DegradedModeRequest(BaseModel):
    enabled: bool


class SpatialAudioRepository:
    """SQLite WAL-backed repository for R27-F69 Spatial 3D Audio Mixing."""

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
        room_id: str | None,
        event_type: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        prev_row = conn.execute(
            """
            SELECT entry_hash FROM live_call_f69_ledger
            WHERE tenant_id = ?
            ORDER BY rowid DESC LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        prev_hash = str(prev_row["entry_hash"]) if prev_row else "0" * 64
        entry_id = f"led_f69_{uuid.uuid4().hex[:16]}"
        created_at = _utc_now_iso()
        canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        digest_input = f"{prev_hash}|{entry_id}|{tenant_id}|{event_type}|{canonical_payload}|{created_at}"
        entry_hash = hashlib.sha256(digest_input.encode()).hexdigest()
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "entry_id": entry_id,
                "tenant_id": tenant_id,
                "room_id": room_id,
                "event_type": event_type,
                "payload_json": canonical_payload,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "created_at": created_at,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_f69_ledger
                (entry_id, tenant_id, room_id, event_type, payload_json, prev_hash, entry_hash, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                tenant_id,
                room_id,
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
            "room_id": room_id,
            "event_type": event_type,
            "entry_hash": entry_hash,
            "hmac_seal": seal,
            "created_at": created_at,
        }

    def _row_to_room(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "room_name": str(row["room_name"]),
            "hrtf_profile": str(row["hrtf_profile"]),
            "max_mix_latency_ms": float(row["max_mix_latency_ms"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def set_degraded(self, tenant_id: str, enabled: bool) -> bool:
        self._degraded_tenants.set_degraded(tenant_id, enabled)
        with self._lock, self._connect() as conn:
            self._append_ledger_locked(
                conn,
                tenant_id,
                None,
                "degraded_mode.updated",
                {
                    "enabled": enabled,
                    "mode": "stereo_collapse_only" if enabled else "hrtf_binaural",
                },
            )
            conn.commit()
        return enabled

    def is_degraded(self, tenant_id: str) -> bool:
        return self._degraded_tenants.is_degraded(tenant_id)

    def create_room(
        self,
        tenant_id: str,
        req: CreateSpatialRoomRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if idempotency_key:
                cached = conn.execute(
                    """
                    SELECT response_status, response_json
                    FROM live_call_f69_idempotency
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if cached is not None:
                    return int(cached["response_status"]), json.loads(
                        str(cached["response_json"])
                    )

            room_id = f"sp69_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO live_call_f69_rooms
                    (id, tenant_id, room_name, hrtf_profile, max_mix_latency_ms, status, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 'active', 1, ?, ?)
                """,
                (
                    room_id,
                    tenant_id,
                    req.room_name,
                    req.hrtf_profile,
                    req.max_mix_latency_ms,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_f69_rooms WHERE tenant_id = ? AND id = ?",
                (tenant_id, room_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_room(row)
            self._append_ledger_locked(
                conn,
                tenant_id,
                room_id,
                "room.created",
                {"room_name": req.room_name, "hrtf_profile": req.hrtf_profile},
            )
            body: dict[str, Any] = {"item": item}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_f69_idempotency
                        (tenant_id, idempotency_key, response_status, response_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
            return 201, body

    def list_rooms(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM live_call_f69_rooms WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
            return [self._row_to_room(r) for r in rows]

    def get_room(self, tenant_id: str, room_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f69_rooms WHERE tenant_id = ? AND id = ?",
                (tenant_id, room_id),
            ).fetchone()
            return self._row_to_room(row) if row is not None else None

    def update_room(
        self, tenant_id: str, room_id: str, req: UpdateSpatialRoomRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f69_rooms WHERE tenant_id = ? AND id = ?",
                (tenant_id, room_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "ROOM_NOT_FOUND",
                    "message": "Spatial room not found",
                }
            current_version = int(row["version"])
            if req.expected_version != current_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, got {current_version}",
                }
            new_profile = (
                req.hrtf_profile
                if req.hrtf_profile is not None
                else str(row["hrtf_profile"])
            )
            new_latency = (
                req.max_mix_latency_ms
                if req.max_mix_latency_ms is not None
                else float(row["max_mix_latency_ms"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            now = _utc_now_iso()
            conn.execute(
                """
                UPDATE live_call_f69_rooms
                SET hrtf_profile = ?, max_mix_latency_ms = ?, status = ?, version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    new_profile,
                    new_latency,
                    new_status,
                    now,
                    tenant_id,
                    room_id,
                    current_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_f69_rooms WHERE tenant_id = ? AND id = ?",
                (tenant_id, room_id),
            ).fetchone()
            assert updated is not None
            self._append_ledger_locked(
                conn,
                tenant_id,
                room_id,
                "room.updated",
                {
                    "version": current_version + 1,
                    "hrtf_profile": new_profile,
                    "status": new_status,
                },
            )
            conn.commit()
            return 200, {"item": self._row_to_room(updated)}

    def delete_room(self, tenant_id: str, room_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_f69_rooms WHERE tenant_id = ? AND id = ?",
                (tenant_id, room_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "ROOM_NOT_FOUND",
                    "message": "Spatial room not found",
                }
            self._append_ledger_locked(
                conn,
                tenant_id,
                None,
                "room.deleted",
                {"deleted_room_id": room_id},
            )
            conn.commit()
            return 200, {"deleted": True, "id": room_id}

    def mix_speaker(
        self, tenant_id: str, room_id: str, req: MixSpeakerRequest
    ) -> tuple[int, dict[str, Any]]:
        degraded = self.is_degraded(tenant_id)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f69_rooms WHERE tenant_id = ? AND id = ?",
                (tenant_id, room_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "ROOM_NOT_FOUND",
                    "message": "Spatial room not found",
                }
            max_latency = float(row["max_mix_latency_ms"])

            # Headphone off or degraded mode -> automatic stereo collapse
            stereo_collapsed = degraded or (not req.headphones_connected)
            output_mode = "stereo_collapse" if stereo_collapsed else "hrtf_binaural_3d"
            attenuation = round(1.0 / max(1.0, req.distance_m), 4)
            pan_rad = math.radians(max(-90.0, min(90.0, req.azimuth_deg)))
            if stereo_collapsed:
                left_gain = round(0.7071 * attenuation, 4)
                right_gain = round(0.7071 * attenuation, 4)
            else:
                left_gain = round(
                    math.cos((pan_rad + math.pi / 2) / 2) * attenuation, 4
                )
                right_gain = round(
                    math.sin((pan_rad + math.pi / 2) / 2) * attenuation, 4
                )
            sla_ok = req.mix_latency_ms <= max_latency

            frame_id = f"frm69_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO live_call_f69_mix_frames
                    (frame_id, tenant_id, room_id, speaker_id, azimuth_deg, elevation_deg, distance_m, output_mode, mix_latency_ms, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    frame_id,
                    tenant_id,
                    room_id,
                    req.speaker_id,
                    req.azimuth_deg,
                    req.elevation_deg,
                    req.distance_m,
                    output_mode,
                    req.mix_latency_ms,
                    now,
                ),
            )
            self._append_ledger_locked(
                conn,
                tenant_id,
                room_id,
                "spatial.mixed",
                {
                    "frame_id": frame_id,
                    "speaker_id": req.speaker_id,
                    "output_mode": output_mode,
                    "sla_ok": sla_ok,
                },
            )
            conn.commit()
            return 200, {
                "frame_id": frame_id,
                "room_id": room_id,
                "speaker_id": req.speaker_id,
                "output_mode": output_mode,
                "stereo_collapsed": stereo_collapsed,
                "left_gain": left_gain,
                "right_gain": right_gain,
                "mix_latency_ms": req.mix_latency_ms,
                "sla_ok": sla_ok,
                "degraded_mode": degraded,
            }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT entry_id, tenant_id, room_id, event_type, payload_json, prev_hash, entry_hash, hmac_seal, created_at
                FROM live_call_f69_ledger
                WHERE tenant_id = ?
                ORDER BY rowid DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
            return [
                {
                    "entry_id": str(r["entry_id"]),
                    "tenant_id": str(r["tenant_id"]),
                    "room_id": str(r["room_id"]) if r["room_id"] is not None else None,
                    "event_type": str(r["event_type"]),
                    "payload": json.loads(str(r["payload_json"])),
                    "prev_hash": str(r["prev_hash"]),
                    "entry_hash": str(r["entry_hash"]),
                    "hmac_seal": str(r["hmac_seal"]),
                    "created_at": str(r["created_at"]),
                }
                for r in rows
            ]


def create_spatial_audio_app(
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard,
    seal_secret: bytes | None = None,
) -> FastAPI:
    """Create the R27-F69 Spatial 3D Audio Mixing FastAPI sub-app."""
    resolved_secret = (
        seal_secret
        if seal_secret is not None
        else require_secret("LIVE_CALL_SEAL_SECRET")
    )
    repo = SpatialAudioRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F69 Spatial 3D Audio Mixing for Virtual Rooms")
    app.state.repo = repo

    def _json(status_code: int, payload: dict[str, Any]) -> JSONResponse:
        return JSONResponse(
            status_code=status_code,
            content=payload,
            headers={"Cache-Control": "no-store"},
        )

    def _auth(request: Request, required_tier: RoleTier) -> AuthenticatedPrincipal:
        return auth_guard.authenticate_and_authorize(
            request.headers, required_tier=required_tier, cookies=request.cookies
        )

    @app.exception_handler(AuthError)
    async def _handle_auth_error(request: Request, exc: Exception) -> JSONResponse:
        if isinstance(exc, AuthError):
            return auth_error_response(
                exc, correlation_id=request.headers.get("x-correlation-id", "")
            )
        return _json(500, {"code": "INTERNAL_ERROR"})

    @app.post(f"{API_BASE_PATH}/rooms")
    def create_room(
        req: CreateSpatialRoomRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_room(
            principal.tenant_id, req, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/rooms")
    def list_rooms(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_rooms(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200, {**page, "degraded_mode": repo.is_degraded(principal.tenant_id)}
        )

    @app.get(f"{API_BASE_PATH}/rooms/{{room_id}}")
    def get_room(room_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_room(principal.tenant_id, room_id)
        if item is None:
            return _json(
                404, {"code": "ROOM_NOT_FOUND", "message": "Spatial room not found"}
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/rooms/{{room_id}}")
    def update_room(
        room_id: str, req: UpdateSpatialRoomRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_room(principal.tenant_id, room_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/rooms/{{room_id}}")
    def delete_room(room_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_room(principal.tenant_id, room_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/rooms/{{room_id}}/mix")
    def mix_speaker(
        room_id: str, req: MixSpeakerRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.mix_speaker(principal.tenant_id, room_id, req)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def toggle_degraded(req: DegradedModeRequest, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        enabled = repo.set_degraded(principal.tenant_id, req.enabled)
        return _json(200, {"tenant_id": principal.tenant_id, "degraded_mode": enabled})

    @app.get(f"{API_BASE_PATH}/degraded-mode")
    def get_degraded(request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        return _json(
            200,
            {
                "tenant_id": principal.tenant_id,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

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
            content=render_spatial_audio_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    attach_feature_hardening_routes(
        app,
        feature_id=FEATURE_ID,
        api_base=API_BASE_PATH,
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=resolved_secret,
    )
    return app
