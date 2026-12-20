"""R27-F63: 4-layer hardened Client-Side Background Blur & Virtual Set."""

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
    SlidingWindowCircuitBreaker,
    SQLiteDegradedStateStore,
    attach_feature_hardening_routes,
    paginate_items,
)

from .ui import render_bg_blur_console

FEATURE_ID = "R27-F63"
API_BASE_PATH = "/api/v2/live_call/client-side-background-blur-virtual-set"
UI_BASE_PATH = "/ui/r27-f63"
CLOUDEVENT_TYPE = "com.sonora.r27.client_side_background_blur_virtual_set.v1"
DEGRADED_MODE_NAME = "passthrough_no_segmentation"
DEFAULT_TARGET_FPS = 30
DEFAULT_CPU_BUDGET_PERCENT = 8.0
MAX_CPU_PERCENT_THRESHOLD = 25.0
MIN_TARGET_FPS = 15
MAX_TARGET_FPS = 60
LEDGER_TABLE_NAME = "live_call_f63_ledger"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f63_bg_blur.sql"
)

BackgroundEffect = Literal[
    "blur_light",
    "blur_studio",
    "virtual_set_office",
    "virtual_set_brand",
    "none",
]
ProfileStatus = Literal["active", "degraded", "archived"]
GpuTier = Literal["high_end", "mid_range", "low_end"]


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


class CreateVideoProfileRequest(BaseModel):
    profile_name: str = Field(min_length=1, max_length=128)
    effect: BackgroundEffect = "blur_light"
    processing_location: str = Field(default="on_device", min_length=1, max_length=64)
    target_fps: int = Field(
        default=DEFAULT_TARGET_FPS, ge=MIN_TARGET_FPS, le=MAX_TARGET_FPS
    )
    cpu_budget_percent: float = Field(
        default=DEFAULT_CPU_BUDGET_PERCENT, gt=0.0, le=MAX_CPU_PERCENT_THRESHOLD
    )


class UpdateVideoProfileRequest(BaseModel):
    expected_version: int = Field(ge=1)
    profile_name: str | None = Field(default=None, min_length=1, max_length=128)
    effect: BackgroundEffect | None = None
    processing_location: str | None = Field(default=None, min_length=1, max_length=64)
    target_fps: int | None = Field(default=None, ge=MIN_TARGET_FPS, le=MAX_TARGET_FPS)
    cpu_budget_percent: float | None = Field(
        default=None, gt=0.0, le=MAX_CPU_PERCENT_THRESHOLD
    )
    status: ProfileStatus | None = None


class EvaluateTelemetryRequest(BaseModel):
    requested_effect: BackgroundEffect | None = None
    processing_location: str = Field(default="on_device", min_length=1, max_length=64)
    gpu_tier: GpuTier = "mid_range"
    cpu_percent: float = Field(default=6.0, ge=0.0, le=100.0)
    target_fps: int = Field(default=DEFAULT_TARGET_FPS, ge=1, le=MAX_TARGET_FPS)


class DegradedModeRequest(BaseModel):
    enabled: bool
    reason: str = Field(default="", max_length=256)


class BackgroundBlurRepository:
    """SQLite WAL-backed repository for R27-F63 Client-Side Background Blur & Virtual Set."""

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

    def set_degraded(self, tenant_id: str, enabled: bool, *, reason: str = "") -> bool:
        return self._degraded_tenants.set_degraded(tenant_id, enabled, reason=reason)

    def _append_ledger(
        self,
        conn: sqlite3.Connection,
        *,
        tenant_id: str,
        event_type: str,
        profile_id: str | None,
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
                "profile_id": profile_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_f63_ledger
                (id, tenant_id, event_type, profile_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, profile_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=profile_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_profile(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "profile_name": str(row["profile_name"]),
            "effect": str(row["effect"]),
            "processing_location": str(row["processing_location"]),
            "target_fps": int(row["target_fps"]),
            "cpu_budget_percent": float(row["cpu_budget_percent"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "hmac_seal": str(row["hmac_seal"]),
        }

    def _validate_on_device(
        self, processing_location: str
    ) -> tuple[int, dict[str, Any]] | None:
        if processing_location != "on_device":
            return 403, {
                "code": "ON_DEVICE_PRIVACY_REQUIRED",
                "message": (
                    "Client-side background blur and virtual sets must run on_device; "
                    "cloud or server frame upload is prohibited"
                ),
            }
        return None

    def create_profile(
        self,
        *,
        tenant_id: str,
        req: CreateVideoProfileRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        privacy_err = self._validate_on_device(req.processing_location)
        if privacy_err is not None:
            return privacy_err

        now = _utc_now_iso()
        profile_id = f"bgpr-{uuid.uuid4().hex[:12]}"
        status: ProfileStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": profile_id,
                "tenant_id": tenant_id,
                "profile_name": req.profile_name,
                "effect": req.effect,
                "processing_location": req.processing_location,
                "target_fps": req.target_fps,
                "cpu_budget_percent": req.cpu_budget_percent,
                "status": status,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            if idempotency_key:
                existing = conn.execute(
                    """
                    SELECT response_status, response_body_json
                    FROM live_call_f63_idempotency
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
                INSERT INTO live_call_f63_video_profiles
                    (id, tenant_id, profile_name, effect, processing_location,
                     target_fps, cpu_budget_percent, status, version,
                     created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    profile_id,
                    tenant_id,
                    req.profile_name,
                    req.effect,
                    req.processing_location,
                    req.target_fps,
                    req.cpu_budget_percent,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_f63_video_profiles WHERE id = ? AND tenant_id = ?",
                (profile_id, tenant_id),
            ).fetchone()
            assert row is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="bg_blur.profile.created",
                profile_id=profile_id,
                payload={
                    "profile_name": req.profile_name,
                    "effect": req.effect,
                    "processing_location": req.processing_location,
                    "target_fps": req.target_fps,
                },
            )
            body = {"item": self._row_to_profile(row), "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_f63_idempotency
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
        return 201, body

    def list_profiles(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_f63_video_profiles
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_profile(r) for r in rows]

    def get_profile(self, tenant_id: str, profile_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f63_video_profiles WHERE id = ? AND tenant_id = ?",
                (profile_id, tenant_id),
            ).fetchone()
        return None if row is None else self._row_to_profile(row)

    def update_profile(
        self, tenant_id: str, profile_id: str, req: UpdateVideoProfileRequest
    ) -> tuple[int, dict[str, Any]]:
        if req.processing_location is not None:
            privacy_err = self._validate_on_device(req.processing_location)
            if privacy_err is not None:
                return privacy_err

        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f63_video_profiles WHERE id = ? AND tenant_id = ?",
                (profile_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "PROFILE_NOT_FOUND",
                    "message": "Video background profile not found",
                }
            current_ver = int(row["version"])
            if current_ver != req.expected_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, found {current_ver}",
                    "current_version": current_ver,
                }
            new_name = (
                req.profile_name
                if req.profile_name is not None
                else str(row["profile_name"])
            )
            new_effect = req.effect if req.effect is not None else str(row["effect"])
            new_loc = (
                req.processing_location
                if req.processing_location is not None
                else str(row["processing_location"])
            )
            new_fps = (
                req.target_fps if req.target_fps is not None else int(row["target_fps"])
            )
            new_cpu_budget = (
                req.cpu_budget_percent
                if req.cpu_budget_percent is not None
                else float(row["cpu_budget_percent"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": profile_id,
                    "tenant_id": tenant_id,
                    "profile_name": new_name,
                    "effect": new_effect,
                    "processing_location": new_loc,
                    "target_fps": new_fps,
                    "cpu_budget_percent": new_cpu_budget,
                    "status": new_status,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_f63_video_profiles
                SET profile_name = ?, effect = ?, processing_location = ?,
                    target_fps = ?, cpu_budget_percent = ?, status = ?,
                    version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_name,
                    new_effect,
                    new_loc,
                    new_fps,
                    new_cpu_budget,
                    new_status,
                    new_ver,
                    now,
                    seal,
                    profile_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_f63_video_profiles WHERE id = ? AND tenant_id = ?",
                (profile_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="bg_blur.profile.updated",
                profile_id=profile_id,
                payload={
                    "version": new_ver,
                    "effect": new_effect,
                    "target_fps": new_fps,
                    "status": new_status,
                },
            )
            conn.commit()
        return 200, {"item": self._row_to_profile(updated), "event": event}

    def delete_profile(
        self, tenant_id: str, profile_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_f63_video_profiles WHERE id = ? AND tenant_id = ?",
                (profile_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "PROFILE_NOT_FOUND",
                    "message": "Video background profile not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="bg_blur.profile.deleted",
                profile_id=profile_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": profile_id, "event": event}

    def evaluate_telemetry(
        self, tenant_id: str, profile_id: str, req: EvaluateTelemetryRequest
    ) -> tuple[int, dict[str, Any]]:
        started = time.perf_counter()
        privacy_err = self._validate_on_device(req.processing_location)
        if privacy_err is not None:
            return privacy_err

        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f63_video_profiles WHERE id = ? AND tenant_id = ?",
                (profile_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "PROFILE_NOT_FOUND",
                    "message": "Video background profile not found",
                }

            requested_effect = (
                req.requested_effect
                if req.requested_effect is not None
                else str(row["effect"])
            )
            degraded = self.is_degraded(tenant_id)
            fallback_triggered = False
            fallback_reason: str | None = None
            applied_effect = requested_effect

            if degraded:
                applied_effect = "none"
                fallback_triggered = True
                fallback_reason = DEGRADED_MODE_NAME
            elif (
                req.gpu_tier == "low_end"
                or req.cpu_percent > MAX_CPU_PERCENT_THRESHOLD
                or req.target_fps < MIN_TARGET_FPS
            ):
                applied_effect = "none"
                fallback_triggered = True
                fallback_reason = "low_end_gpu_or_cpu_budget"

            telemetry_id = f"bgtel-{uuid.uuid4().hex[:12]}"
            eval_ms = round((time.perf_counter() - started) * 1000.0, 3)
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": telemetry_id,
                    "tenant_id": tenant_id,
                    "profile_id": profile_id,
                    "requested_effect": requested_effect,
                    "applied_effect": applied_effect,
                    "processing_location": req.processing_location,
                    "gpu_tier": req.gpu_tier,
                    "cpu_percent": req.cpu_percent,
                    "target_fps": req.target_fps,
                    "fallback_triggered": 1 if fallback_triggered else 0,
                    "fallback_reason": fallback_reason,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_f63_telemetry_events
                    (id, tenant_id, profile_id, requested_effect, applied_effect,
                     processing_location, gpu_tier, cpu_percent, target_fps,
                     fallback_triggered, fallback_reason, degraded_mode_active,
                     eval_ms, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    telemetry_id,
                    tenant_id,
                    profile_id,
                    requested_effect,
                    applied_effect,
                    req.processing_location,
                    req.gpu_tier,
                    req.cpu_percent,
                    req.target_fps,
                    1 if fallback_triggered else 0,
                    fallback_reason,
                    1 if degraded else 0,
                    eval_ms,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="bg_blur.telemetry.evaluated",
                profile_id=profile_id,
                payload={
                    "telemetry_id": telemetry_id,
                    "requested_effect": requested_effect,
                    "applied_effect": applied_effect,
                    "fallback_triggered": fallback_triggered,
                    "fallback_reason": fallback_reason,
                },
            )
            conn.commit()

        return 200, {
            "evaluation": {
                "id": telemetry_id,
                "profile_id": profile_id,
                "requested_effect": requested_effect,
                "applied_effect": applied_effect,
                "processing_location": req.processing_location,
                "gpu_tier": req.gpu_tier,
                "cpu_percent": req.cpu_percent,
                "target_fps": req.target_fps,
                "fallback_triggered": fallback_triggered,
                "fallback_reason": fallback_reason,
                "degraded_mode_active": degraded,
                "degraded_mode": DEGRADED_MODE_NAME if degraded else None,
                "eval_ms": eval_ms,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, profile_id, payload_json, hmac_seal, created_at
                FROM live_call_f63_ledger
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "profile_id": r["profile_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]

    def count_telemetry_events(self, tenant_id: str, profile_id: str) -> int:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM live_call_f63_telemetry_events
                WHERE tenant_id = ? AND profile_id = ?
                """,
                (tenant_id, profile_id),
            ).fetchone()
        return 0 if row is None else int(row["cnt"])


def create_f63_app(
    *,
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard,
    seal_secret: bytes | str | None = None,
) -> FastAPI:
    """Create the R27-F63 Client-Side Background Blur & Virtual Set FastAPI app."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    resolved_db_path = Path(db_path)
    repo = BackgroundBlurRepository(
        db_path=resolved_db_path, seal_secret=resolved_secret
    )
    limiter = TokenBucketLimiter()
    circuit_breaker = SlidingWindowCircuitBreaker()
    app = FastAPI(title="Live Call R27-F63 Client-Side Background Blur & Virtual Set")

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

    @app.post(f"{API_BASE_PATH}/profiles")
    def create_profile(
        req: CreateVideoProfileRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not circuit_breaker.allow(principal.tenant_id):
            return _json(
                503,
                {
                    "code": "CIRCUIT_OPEN",
                    "message": f"Circuit breaker is OPEN for {FEATURE_ID}",
                },
            )
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_profile(
            tenant_id=principal.tenant_id, req=req, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/profiles")
    def list_profiles(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_profiles(principal.tenant_id), limit=limit, offset=offset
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

    @app.get(f"{API_BASE_PATH}/profiles/{{item_id}}")
    def get_profile(item_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_profile(principal.tenant_id, item_id)
        if item is None:
            return _json(
                404,
                {
                    "code": "PROFILE_NOT_FOUND",
                    "message": "Video background profile not found",
                },
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/profiles/{{item_id}}")
    def update_profile(
        item_id: str, req: UpdateVideoProfileRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_profile(principal.tenant_id, item_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/profiles/{{item_id}}")
    def delete_profile(item_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_profile(principal.tenant_id, item_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/profiles/{{item_id}}/evaluate")
    def evaluate_telemetry(
        item_id: str, req: EvaluateTelemetryRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not circuit_breaker.allow(principal.tenant_id):
            return _json(
                503,
                {
                    "code": "CIRCUIT_OPEN",
                    "message": f"Circuit breaker is OPEN for {FEATURE_ID}",
                },
            )
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.evaluate_telemetry(principal.tenant_id, item_id, req)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def toggle_degraded(req: DegradedModeRequest, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        enabled = repo.set_degraded(principal.tenant_id, req.enabled, reason=req.reason)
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
            content=render_bg_blur_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    attach_feature_hardening_routes(
        app,
        feature_id=FEATURE_ID,
        api_base=API_BASE_PATH,
        db_path=resolved_db_path,
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
        circuit_breaker=circuit_breaker,
        ledger_table=LEDGER_TABLE_NAME,
    )
    return app
