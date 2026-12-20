"""R27-F58: 100% 4-layer hardened Real-Time Audio Deepfake & Spoof Guard."""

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

from .ui import render_deepfake_spoof_guard_console

FEATURE_ID = "R27-F58"
API_BASE_PATH = "/api/v2/live_call/real-time-audio-deepfake-spoof-guard"
UI_BASE_PATH = "/ui/r27-f58"
CLOUDEVENT_TYPE = "com.sonora.r27.real_time_audio_deepfake_spoof_guard.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f58_spoof_guard.sql"
)

PolicyStatus = Literal["active", "degraded", "disabled"]
SpoofAction = Literal["allow", "step_up_otp_r25", "step_up_otp_all"]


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


class CreatePolicyRequest(BaseModel):
    policy_name: str = Field(min_length=1, max_length=128)
    spoof_threshold: float = Field(default=0.75, ge=0.0, le=1.0)
    onnx_model_id: str = Field(default="aasist-onnx-int8", min_length=1, max_length=128)


class UpdatePolicyRequest(BaseModel):
    expected_version: int = Field(ge=1)
    spoof_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    onnx_model_id: str | None = Field(default=None, min_length=1, max_length=128)
    status: PolicyStatus | None = None


class ScoreAudioRequest(BaseModel):
    call_id: str = Field(min_length=1, max_length=128)
    spoof_score: float = Field(ge=0.0, le=1.0)


class DegradedModeRequest(BaseModel):
    enabled: bool


class DeepfakeSpoofGuardRepository:
    """SQLite WAL-backed repository for R27-F58 Real-Time Audio Deepfake & Spoof Guard."""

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
        policy_id: str | None,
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
                "policy_id": policy_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_spoof_usage_ledger_f58
                (id, tenant_id, event_type, policy_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, policy_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=policy_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_policy(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "policy_name": str(row["policy_name"]),
            "spoof_threshold": float(row["spoof_threshold"]),
            "onnx_model_id": str(row["onnx_model_id"]),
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
                FROM live_call_spoof_idempotency_f58
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_policy(
        self,
        *,
        tenant_id: str,
        req: CreatePolicyRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        policy_id = f"pol-{uuid.uuid4().hex[:12]}"
        status: PolicyStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": policy_id,
                "tenant_id": tenant_id,
                "policy_name": req.policy_name,
                "spoof_threshold": req.spoof_threshold,
                "onnx_model_id": req.onnx_model_id,
                "status": status,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            if idempotency_key:
                existing = conn.execute(
                    """
                    SELECT response_status, response_body_json
                    FROM live_call_spoof_idempotency_f58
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
                INSERT INTO live_call_spoof_policies_f58
                    (id, tenant_id, policy_name, spoof_threshold, onnx_model_id,
                     status, version, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    policy_id,
                    tenant_id,
                    req.policy_name,
                    req.spoof_threshold,
                    req.onnx_model_id,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_spoof_policies_f58 WHERE id = ? AND tenant_id = ?",
                (policy_id, tenant_id),
            ).fetchone()
            assert row is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="spoof_guard.policy.created",
                policy_id=policy_id,
                payload={
                    "policy_name": req.policy_name,
                    "spoof_threshold": req.spoof_threshold,
                    "onnx_model_id": req.onnx_model_id,
                },
            )
            body = {"item": self._row_to_policy(row), "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_spoof_idempotency_f58
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
        return 201, body

    def list_policies(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_spoof_policies_f58
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_policy(r) for r in rows]

    def get_policy(self, tenant_id: str, policy_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_spoof_policies_f58 WHERE id = ? AND tenant_id = ?",
                (policy_id, tenant_id),
            ).fetchone()
        return None if row is None else self._row_to_policy(row)

    def update_policy(
        self, tenant_id: str, policy_id: str, req: UpdatePolicyRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_spoof_policies_f58 WHERE id = ? AND tenant_id = ?",
                (policy_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "POLICY_NOT_FOUND",
                    "message": "Spoof guard policy not found",
                }
            current_ver = int(row["version"])
            if current_ver != req.expected_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, found {current_ver}",
                    "current_version": current_ver,
                }
            new_threshold = (
                req.spoof_threshold
                if req.spoof_threshold is not None
                else float(row["spoof_threshold"])
            )
            new_model = (
                req.onnx_model_id
                if req.onnx_model_id is not None
                else str(row["onnx_model_id"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": policy_id,
                    "tenant_id": tenant_id,
                    "policy_name": str(row["policy_name"]),
                    "spoof_threshold": new_threshold,
                    "onnx_model_id": new_model,
                    "status": new_status,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_spoof_policies_f58
                SET spoof_threshold = ?, onnx_model_id = ?, status = ?,
                    version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_threshold,
                    new_model,
                    new_status,
                    new_ver,
                    now,
                    seal,
                    policy_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_spoof_policies_f58 WHERE id = ? AND tenant_id = ?",
                (policy_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="spoof_guard.policy.updated",
                policy_id=policy_id,
                payload={
                    "version": new_ver,
                    "spoof_threshold": new_threshold,
                    "onnx_model_id": new_model,
                    "status": new_status,
                },
            )
            conn.commit()
        return 200, {"item": self._row_to_policy(updated), "event": event}

    def delete_policy(
        self, tenant_id: str, policy_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT id FROM live_call_spoof_policies_f58 WHERE id = ? AND tenant_id = ?",
                (policy_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "POLICY_NOT_FOUND",
                    "message": "Spoof guard policy not found",
                }
            conn.execute(
                "DELETE FROM live_call_spoof_policies_f58 WHERE id = ? AND tenant_id = ?",
                (policy_id, tenant_id),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="spoof_guard.policy.deleted",
                policy_id=policy_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": policy_id, "event": event}

    def score_audio(
        self, tenant_id: str, policy_id: str, req: ScoreAudioRequest
    ) -> tuple[int, dict[str, Any]]:
        started = time.perf_counter()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_spoof_policies_f58 WHERE id = ? AND tenant_id = ?",
                (policy_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "POLICY_NOT_FOUND",
                    "message": "Spoof guard policy not found",
                }
            degraded = self.is_degraded(tenant_id)
            threshold = float(row["spoof_threshold"])
            if degraded:
                action_taken: SpoofAction = "step_up_otp_all"
            elif req.spoof_score >= threshold:
                action_taken = "step_up_otp_r25"
            else:
                action_taken = "allow"

            alert_id = f"alt-{uuid.uuid4().hex[:12]}"
            inference_ms = round((time.perf_counter() - started) * 1000.0, 3)
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": alert_id,
                    "tenant_id": tenant_id,
                    "policy_id": policy_id,
                    "call_id": req.call_id,
                    "spoof_score": req.spoof_score,
                    "action_taken": action_taken,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_spoof_alerts_f58
                    (id, tenant_id, policy_id, call_id, spoof_score,
                     action_taken, inference_ms, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_id,
                    tenant_id,
                    policy_id,
                    req.call_id,
                    req.spoof_score,
                    action_taken,
                    inference_ms,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="spoof_guard.audio.scored",
                policy_id=policy_id,
                payload={
                    "alert_id": alert_id,
                    "call_id": req.call_id,
                    "spoof_score": req.spoof_score,
                    "spoof_threshold": threshold,
                    "action_taken": action_taken,
                    "degraded_mode": degraded,
                },
            )
            conn.commit()
        return 201, {
            "alert": {
                "id": alert_id,
                "policy_id": policy_id,
                "call_id": req.call_id,
                "spoof_score": req.spoof_score,
                "spoof_threshold": threshold,
                "action_taken": action_taken,
                "inference_ms": inference_ms,
                "degraded_mode": degraded,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, policy_id, payload_json, hmac_seal, created_at
                FROM live_call_spoof_usage_ledger_f58
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "policy_id": r["policy_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_deepfake_spoof_guard_app(
    *,
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard,
    seal_secret: bytes | str | None = None,
) -> FastAPI:
    """Create the R27-F58 Real-Time Audio Deepfake & Spoof Guard FastAPI app."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = DeepfakeSpoofGuardRepository(
        db_path=Path(db_path), seal_secret=resolved_secret
    )
    limiter = TokenBucketLimiter()
    app = FastAPI(title="Live Call R27-F58 Real-Time Audio Deepfake & Spoof Guard")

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

    @app.post(f"{API_BASE_PATH}/policies")
    def create_policy(
        req: CreatePolicyRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_policy(
            tenant_id=principal.tenant_id, req=req, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/policies")
    def list_policies(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_policies(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/policies/{{policy_id}}")
    def get_policy(policy_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_policy(principal.tenant_id, policy_id)
        if item is None:
            return _json(
                404,
                {"code": "POLICY_NOT_FOUND", "message": "Spoof guard policy not found"},
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/policies/{{policy_id}}")
    def update_policy(
        policy_id: str, req: UpdatePolicyRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_policy(principal.tenant_id, policy_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/policies/{{policy_id}}")
    def delete_policy(policy_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_policy(principal.tenant_id, policy_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/policies/{{policy_id}}/score")
    def score_audio(
        policy_id: str, req: ScoreAudioRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.score_audio(principal.tenant_id, policy_id, req)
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
            content=render_deepfake_spoof_guard_console(
                principal.tenant_id, API_BASE_PATH
            ),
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
