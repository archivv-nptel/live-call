"""R27-F25: 100% 4-layer production R16 Feature Flags & Controlled Rollout SDK."""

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

from .ui import render_feature_flags_console

FEATURE_ID = "R27-F25"
API_BASE_PATH = "/api/v2/live_call/r16-feature-flags-controlled-rollout-sdk"
UI_BASE_PATH = "/ui/r27-f25"
CLOUDEVENT_TYPE = "com.sonora.r27.r16_feature_flags_controlled_rollout_sdk.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f25_feature_flags.sql"
)

FlagStatus = Literal["active", "degraded", "archived"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def compute_sticky_bucket(tenant_id: str, salt: str, subject_key: str) -> int:
    """Deterministic SHA-256 sticky bucketing in [0, 99]."""
    digest = hashlib.sha256(f"{tenant_id}:{salt}:{subject_key}".encode()).digest()
    return int.from_bytes(digest[:4], "big") % 100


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


class CreateFlagRequest(BaseModel):
    flag_key: str = Field(min_length=1, max_length=128)
    rollout_pct: int = Field(default=0, ge=0, le=100)
    kill_switch: bool = False
    default_variant: str = Field(default="control", min_length=1, max_length=64)
    treatment_variant: str = Field(default="treatment", min_length=1, max_length=64)


class UpdateFlagRequest(BaseModel):
    expected_version: int = Field(ge=1)
    status: FlagStatus | None = None
    rollout_pct: int | None = Field(default=None, ge=0, le=100)
    kill_switch: bool | None = None
    default_variant: str | None = Field(default=None, min_length=1, max_length=64)
    treatment_variant: str | None = Field(default=None, min_length=1, max_length=64)


class EvaluateFlagRequest(BaseModel):
    subject_key: str = Field(min_length=1, max_length=128)


class DegradedModeRequest(BaseModel):
    enabled: bool


class FeatureFlagsRepository:
    """SQLite WAL-backed repository for R27-F25 feature flags & sticky bucketing."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F25",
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
        flag_id: str | None,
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
                "flag_id": flag_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_flags_usage_ledger_f25
                (id, tenant_id, event_type, flag_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, flag_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=flag_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_flag(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "flag_key": str(row["flag_key"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "rollout_pct": int(row["rollout_pct"]),
            "kill_switch": bool(int(row["kill_switch"])),
            "default_variant": str(row["default_variant"]),
            "treatment_variant": str(row["treatment_variant"]),
            "salt": str(row["salt"]),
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
                FROM live_call_flags_idempotency_f25
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_flag(
        self,
        *,
        tenant_id: str,
        req: CreateFlagRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        flag_id = f"flg-{uuid.uuid4().hex[:12]}"
        salt = uuid.uuid4().hex[:16]
        status: FlagStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": flag_id,
                "tenant_id": tenant_id,
                "flag_key": req.flag_key,
                "status": status,
                "version": 1,
                "rollout_pct": req.rollout_pct,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_feature_flags_f25
                    (id, tenant_id, flag_key, status, version, rollout_pct, kill_switch,
                     default_variant, treatment_variant, salt, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    flag_id,
                    tenant_id,
                    req.flag_key,
                    status,
                    req.rollout_pct,
                    1 if req.kill_switch else 0,
                    req.default_variant,
                    req.treatment_variant,
                    salt,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_feature_flags_f25 WHERE id = ? AND tenant_id = ?",
                (flag_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_flag(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="flag.created",
                flag_id=flag_id,
                payload={"flag_key": req.flag_key, "rollout_pct": req.rollout_pct},
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_flags_idempotency_f25
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_flags(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_feature_flags_f25
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_flag(r) for r in rows]

    def get_flag(self, tenant_id: str, flag_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_feature_flags_f25 WHERE id = ? AND tenant_id = ?",
                (flag_id, tenant_id),
            ).fetchone()
        return self._row_to_flag(row) if row is not None else None

    def update_flag(
        self, tenant_id: str, flag_id: str, req: UpdateFlagRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_feature_flags_f25 WHERE id = ? AND tenant_id = ?",
                (flag_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "FLAG_NOT_FOUND",
                    "message": "Feature flag not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_status = req.status if req.status is not None else str(row["status"])
            new_pct = (
                req.rollout_pct
                if req.rollout_pct is not None
                else int(row["rollout_pct"])
            )
            new_kill = (
                (1 if req.kill_switch else 0)
                if req.kill_switch is not None
                else int(row["kill_switch"])
            )
            new_def = (
                req.default_variant
                if req.default_variant is not None
                else str(row["default_variant"])
            )
            new_trt = (
                req.treatment_variant
                if req.treatment_variant is not None
                else str(row["treatment_variant"])
            )
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": flag_id,
                    "tenant_id": tenant_id,
                    "flag_key": str(row["flag_key"]),
                    "status": new_status,
                    "version": new_ver,
                    "rollout_pct": new_pct,
                },
            )
            conn.execute(
                """
                UPDATE live_call_feature_flags_f25
                SET status = ?, version = ?, rollout_pct = ?, kill_switch = ?,
                    default_variant = ?, treatment_variant = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_status,
                    new_ver,
                    new_pct,
                    new_kill,
                    new_def,
                    new_trt,
                    now,
                    seal,
                    flag_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_feature_flags_f25 WHERE id = ? AND tenant_id = ?",
                (flag_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="flag.updated",
                flag_id=flag_id,
                payload={
                    "version": new_ver,
                    "rollout_pct": new_pct,
                    "kill_switch": bool(new_kill),
                },
            )
            conn.commit()
        return 200, {"item": self._row_to_flag(updated), "event": event}

    def delete_flag(self, tenant_id: str, flag_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_feature_flags_f25 WHERE id = ? AND tenant_id = ?",
                (flag_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "FLAG_NOT_FOUND",
                    "message": "Feature flag not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="flag.deleted",
                flag_id=flag_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": flag_id, "event": event}

    def evaluate_flag(
        self, tenant_id: str, flag_id: str, req: EvaluateFlagRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_feature_flags_f25 WHERE id = ? AND tenant_id = ?",
                (flag_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "FLAG_NOT_FOUND",
                    "message": "Feature flag not found",
                }

            degraded = self.is_degraded(tenant_id)
            bucket = compute_sticky_bucket(tenant_id, str(row["salt"]), req.subject_key)
            default_var = str(row["default_variant"])
            treatment_var = str(row["treatment_variant"])
            rollout_pct = int(row["rollout_pct"])
            kill_switch = bool(int(row["kill_switch"]))

            if degraded:
                variant = default_var
                reason = "degraded_fail_safe"
            elif kill_switch:
                variant = default_var
                reason = "kill_switch"
            elif bucket < rollout_pct:
                variant = treatment_var
                reason = "rollout_bucket_match"
            else:
                variant = default_var
                reason = "rollout_control"

            now = _utc_now_iso()
            assign_id = f"asg-{uuid.uuid4().hex[:12]}"
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": assign_id,
                    "tenant_id": tenant_id,
                    "flag_id": flag_id,
                    "subject_key": req.subject_key,
                    "bucket": bucket,
                    "assigned_variant": variant,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_experiment_assignments_f25
                    (id, tenant_id, flag_id, subject_key, bucket,
                     assigned_variant, reason, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    assign_id,
                    tenant_id,
                    flag_id,
                    req.subject_key,
                    bucket,
                    variant,
                    reason,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="flag.evaluated",
                flag_id=flag_id,
                payload={
                    "subject_key": req.subject_key,
                    "variant": variant,
                    "reason": reason,
                },
            )
            conn.commit()
        return 200, {
            "evaluation": {
                "id": assign_id,
                "flag_id": flag_id,
                "flag_key": str(row["flag_key"]),
                "subject_key": req.subject_key,
                "bucket": bucket,
                "assigned_variant": variant,
                "reason": reason,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, flag_id, payload_json, hmac_seal, created_at
                FROM live_call_flags_usage_ledger_f25
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "flag_id": r["flag_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_feature_flags_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F25 Feature Flags & Controlled Rollout SDK."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = FeatureFlagsRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F25 Feature Flags SDK", version="2.0.0")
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

    @app.post(f"{API_BASE_PATH}/flags")
    def create_flag(
        request: Request,
        payload: CreateFlagRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_flag(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/flags")
    def list_flags(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_flags(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/flags/{{flag_id}}")
    def get_flag(request: Request, flag_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_flag(principal.tenant_id, flag_id)
        if item is None:
            return _json(
                404, {"code": "FLAG_NOT_FOUND", "message": "Feature flag not found"}
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/flags/{{flag_id}}")
    def update_flag(
        request: Request, flag_id: str, payload: UpdateFlagRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_flag(principal.tenant_id, flag_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/flags/{{flag_id}}")
    def delete_flag(request: Request, flag_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_flag(principal.tenant_id, flag_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/flags/{{flag_id}}/evaluate")
    def evaluate_flag(
        request: Request, flag_id: str, payload: EvaluateFlagRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        status, body = repo.evaluate_flag(principal.tenant_id, flag_id, payload)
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
            content=render_feature_flags_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F25",
        api_base="/api/v2/live_call/r16-feature-flags-controlled-rollout-sdk",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
