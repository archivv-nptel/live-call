"""R27-F40: 100% 4-layer production P4 Sonora Voice Cloud Platform Integration."""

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

from .ui import render_platform_integration_console

FEATURE_ID = "R27-F40"
API_BASE_PATH = "/api/v2/live_call/p4-sonora-voice-cloud-platform-integration"
UI_BASE_PATH = "/ui/r27-f40"
CLOUDEVENT_TYPE = "com.sonora.r27.p4_sonora_voice_cloud_platform_integration.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f40_platform_bindings.sql"
)

CANONICAL_P4_STAGES: tuple[str, ...] = (
    "R27_webrtc_sip",
    "R10_edge_vad_whisper",
    "R38_llm_turn_engine",
    "R02_multilingual_tts",
    "R03_post_call_workflow",
    "R26_crm_call_sync",
)
STANDALONE_L1_STAGES: tuple[str, ...] = ("R27_webrtc_sip",)
BindingStatus = Literal["active", "degraded", "archived"]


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


class CreateBindingRequest(BaseModel):
    binding_name: str = Field(min_length=1, max_length=128)
    wave_tag: str = Field(default="wave-1", min_length=2, max_length=32)
    stages: list[str] = Field(
        default_factory=lambda: list(CANONICAL_P4_STAGES), min_length=1
    )


class UpdateBindingRequest(BaseModel):
    expected_version: int = Field(ge=1)
    wave_tag: str | None = Field(default=None, min_length=2, max_length=32)
    stages: list[str] | None = Field(default=None, min_length=1)
    status: BindingStatus | None = None


class DispatchPipelineRequest(BaseModel):
    call_session_id: str = Field(min_length=1, max_length=128)


class DegradedModeRequest(BaseModel):
    enabled: bool


class PlatformIntegrationRepository:
    """SQLite WAL-backed repository for R27-F40 P4 Sonora Voice Cloud integration."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F40",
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
        binding_id: str | None,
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
                "binding_id": binding_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_platform_usage_ledger_f40
                (id, tenant_id, event_type, binding_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, binding_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=binding_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_binding(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "binding_name": str(row["binding_name"]),
            "wave_tag": str(row["wave_tag"]),
            "stages": json.loads(str(row["stages_json"])),
            "standalone_verified": bool(int(row["standalone_verified"])),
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
                FROM live_call_platform_idempotency_f40
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_binding(
        self,
        *,
        tenant_id: str,
        req: CreateBindingRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        unknown = [s for s in req.stages if s not in CANONICAL_P4_STAGES]
        if unknown or "R27_webrtc_sip" not in req.stages:
            return 400, {
                "code": "INVALID_PLATFORM_STAGES",
                "message": f"Unknown stages {unknown} or missing R27_webrtc_sip",
            }
        now = _utc_now_iso()
        binding_id = f"p4b-{uuid.uuid4().hex[:12]}"
        status: BindingStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        stages_json = json.dumps(req.stages)
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": binding_id,
                "tenant_id": tenant_id,
                "binding_name": req.binding_name,
                "wave_tag": req.wave_tag,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_platform_bindings_f40
                    (id, tenant_id, binding_name, wave_tag, stages_json,
                     standalone_verified, status, version, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, 1, ?, 1, ?, ?, ?)
                """,
                (
                    binding_id,
                    tenant_id,
                    req.binding_name,
                    req.wave_tag,
                    stages_json,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_platform_bindings_f40 WHERE id = ? AND tenant_id = ?",
                (binding_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_binding(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="platform_binding.created",
                binding_id=binding_id,
                payload={"binding_name": req.binding_name, "wave_tag": req.wave_tag},
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_platform_idempotency_f40
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_bindings(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_platform_bindings_f40
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_binding(r) for r in rows]

    def get_binding(self, tenant_id: str, binding_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_platform_bindings_f40 WHERE id = ? AND tenant_id = ?",
                (binding_id, tenant_id),
            ).fetchone()
        return self._row_to_binding(row) if row is not None else None

    def update_binding(
        self, tenant_id: str, binding_id: str, req: UpdateBindingRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_platform_bindings_f40 WHERE id = ? AND tenant_id = ?",
                (binding_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "BINDING_NOT_FOUND",
                    "message": "Platform binding not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_stages: list[str] = (
                req.stages
                if req.stages is not None
                else json.loads(str(row["stages_json"]))
            )
            if (
                any(s not in CANONICAL_P4_STAGES for s in new_stages)
                or "R27_webrtc_sip" not in new_stages
            ):
                return 400, {
                    "code": "INVALID_PLATFORM_STAGES",
                    "message": "Invalid stage list or missing R27_webrtc_sip",
                }
            new_wave = (
                req.wave_tag if req.wave_tag is not None else str(row["wave_tag"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": binding_id,
                    "tenant_id": tenant_id,
                    "binding_name": str(row["binding_name"]),
                    "wave_tag": new_wave,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_platform_bindings_f40
                SET wave_tag = ?, stages_json = ?, status = ?,
                    version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_wave,
                    json.dumps(new_stages),
                    new_status,
                    new_ver,
                    now,
                    seal,
                    binding_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_platform_bindings_f40 WHERE id = ? AND tenant_id = ?",
                (binding_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="platform_binding.updated",
                binding_id=binding_id,
                payload={"version": new_ver, "wave_tag": new_wave},
            )
            conn.commit()
        return 200, {"item": self._row_to_binding(updated), "event": event}

    def delete_binding(
        self, tenant_id: str, binding_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_platform_bindings_f40 WHERE id = ? AND tenant_id = ?",
                (binding_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "BINDING_NOT_FOUND",
                    "message": "Platform binding not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="platform_binding.deleted",
                binding_id=binding_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": binding_id, "event": event}

    def dispatch_pipeline(
        self, tenant_id: str, binding_id: str, req: DispatchPipelineRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_platform_bindings_f40 WHERE id = ? AND tenant_id = ?",
                (binding_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "BINDING_NOT_FOUND",
                    "message": "Platform binding not found",
                }
            degraded = self.is_degraded(tenant_id)
            if degraded:
                executed: list[str] = list(STANDALONE_L1_STAGES)
                dispatch_mode: Literal["p4_integrated", "standalone_l1_only"] = (
                    "standalone_l1_only"
                )
            else:
                executed = json.loads(str(row["stages_json"]))
                dispatch_mode = "p4_integrated"
            dispatch_id = f"dsp-{uuid.uuid4().hex[:12]}"
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": dispatch_id,
                    "tenant_id": tenant_id,
                    "binding_id": binding_id,
                    "call_session_id": req.call_session_id,
                    "dispatch_mode": dispatch_mode,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_platform_dispatches_f40
                    (id, tenant_id, binding_id, call_session_id,
                     executed_stages_json, dispatch_mode, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    dispatch_id,
                    tenant_id,
                    binding_id,
                    req.call_session_id,
                    json.dumps(executed),
                    dispatch_mode,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="platform_pipeline.dispatched",
                binding_id=binding_id,
                payload={
                    "dispatch_id": dispatch_id,
                    "dispatch_mode": dispatch_mode,
                    "stage_count": len(executed),
                },
            )
            conn.commit()
        return 201, {
            "dispatch": {
                "id": dispatch_id,
                "binding_id": binding_id,
                "call_session_id": req.call_session_id,
                "executed_stages": executed,
                "dispatch_mode": dispatch_mode,
                "standalone_l1_capable": True,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, binding_id, payload_json, hmac_seal, created_at
                FROM live_call_platform_usage_ledger_f40
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "binding_id": r["binding_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_platform_integration_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F40 P4 Sonora Voice Cloud Platform Integration."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = PlatformIntegrationRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(
        title="R27-F40 P4 Sonora Voice Cloud Platform Integration", version="2.0.0"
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

    @app.post(f"{API_BASE_PATH}/bindings")
    def create_binding(
        request: Request,
        payload: CreateBindingRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_binding(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/bindings")
    def list_bindings(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_bindings(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/bindings/{{binding_id}}")
    def get_binding(request: Request, binding_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_binding(principal.tenant_id, binding_id)
        if item is None:
            return _json(
                404,
                {"code": "BINDING_NOT_FOUND", "message": "Platform binding not found"},
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/bindings/{{binding_id}}")
    def update_binding(
        request: Request, binding_id: str, payload: UpdateBindingRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_binding(principal.tenant_id, binding_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/bindings/{{binding_id}}")
    def delete_binding(request: Request, binding_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_binding(principal.tenant_id, binding_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/bindings/{{binding_id}}/dispatch")
    def dispatch_pipeline(
        request: Request, binding_id: str, payload: DispatchPipelineRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.dispatch_pipeline(principal.tenant_id, binding_id, payload)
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
            content=render_platform_integration_console(
                principal.tenant_id, API_BASE_PATH
            ),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F40",
        api_base="/api/v2/live_call/p4-sonora-voice-cloud-platform-integration",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
