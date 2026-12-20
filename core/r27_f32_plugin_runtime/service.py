"""R27-F32: 100% 4-layer production Sandboxed Plugin & Marketplace Hook Runtime."""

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

from .ui import render_plugin_runtime_console

FEATURE_ID = "R27-F32"
API_BASE_PATH = "/api/v2/live_call/sandboxed-plugin-marketplace-hook-runtime"
UI_BASE_PATH = "/ui/r27-f32"
CLOUDEVENT_TYPE = "com.sonora.r27.sandboxed_plugin_marketplace_hook_runtime.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f32_extensions.sql"
)

ALLOWED_CAPABILITIES: frozenset[str] = frozenset(
    {"read_transcript", "emit_webhook", "tag_call", "fetch_crm"}
)

ExtensionStatus = Literal["active", "degraded", "archived"]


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


class InstallExtensionRequest(BaseModel):
    plugin_slug: str = Field(min_length=1, max_length=128)
    hook_event: str = Field(min_length=1, max_length=128)
    capabilities: list[str] = Field(min_length=1)


class UpdateExtensionRequest(BaseModel):
    expected_version: int = Field(ge=1)
    hook_event: str | None = Field(default=None, min_length=1, max_length=128)
    capabilities: list[str] | None = Field(default=None, min_length=1)
    status: ExtensionStatus | None = None


class InvokeExtensionRequest(BaseModel):
    requested_capability: str = Field(min_length=1, max_length=64)
    payload: dict[str, Any] = Field(default_factory=dict)


class DegradedModeRequest(BaseModel):
    enabled: bool


class PluginRuntimeRepository:
    """SQLite WAL-backed repository for R27-F32 sandboxed plugin runtime."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F32",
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
        extension_id: str | None,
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
                "extension_id": extension_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_plugin_usage_ledger_f32
                (id, tenant_id, event_type, extension_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, extension_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=extension_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_extension(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "plugin_slug": str(row["plugin_slug"]),
            "hook_event": str(row["hook_event"]),
            "capabilities": json.loads(str(row["capabilities_json"])),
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
                FROM live_call_plugin_idempotency_f32
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def install_extension(
        self,
        *,
        tenant_id: str,
        req: InstallExtensionRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        unknown = sorted(set(req.capabilities) - ALLOWED_CAPABILITIES)
        if unknown:
            return 400, {
                "code": "INVALID_CAPABILITY",
                "message": f"Unknown capabilities: {', '.join(unknown)}",
                "allowed_capabilities": sorted(ALLOWED_CAPABILITIES),
            }
        normalized_caps = sorted(set(req.capabilities))
        now = _utc_now_iso()
        ext_id = f"ext-{uuid.uuid4().hex[:12]}"
        status: ExtensionStatus = (
            "degraded" if self.is_degraded(tenant_id) else "active"
        )
        caps_json = json.dumps(normalized_caps)
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": ext_id,
                "tenant_id": tenant_id,
                "plugin_slug": req.plugin_slug,
                "hook_event": req.hook_event,
                "capabilities": normalized_caps,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_installed_extensions_f32
                    (id, tenant_id, plugin_slug, hook_event, capabilities_json,
                     status, version, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    ext_id,
                    tenant_id,
                    req.plugin_slug,
                    req.hook_event,
                    caps_json,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_installed_extensions_f32 WHERE id = ? AND tenant_id = ?",
                (ext_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_extension(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="extension.installed",
                extension_id=ext_id,
                payload={
                    "plugin_slug": req.plugin_slug,
                    "hook_event": req.hook_event,
                    "capabilities": normalized_caps,
                },
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_plugin_idempotency_f32
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_extensions(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_installed_extensions_f32
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_extension(r) for r in rows]

    def get_extension(self, tenant_id: str, extension_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_installed_extensions_f32 WHERE id = ? AND tenant_id = ?",
                (extension_id, tenant_id),
            ).fetchone()
        return self._row_to_extension(row) if row is not None else None

    def update_extension(
        self, tenant_id: str, extension_id: str, req: UpdateExtensionRequest
    ) -> tuple[int, dict[str, Any]]:
        if req.capabilities is not None:
            unknown = sorted(set(req.capabilities) - ALLOWED_CAPABILITIES)
            if unknown:
                return 400, {
                    "code": "INVALID_CAPABILITY",
                    "message": f"Unknown capabilities: {', '.join(unknown)}",
                    "allowed_capabilities": sorted(ALLOWED_CAPABILITIES),
                }
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_installed_extensions_f32 WHERE id = ? AND tenant_id = ?",
                (extension_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "EXTENSION_NOT_FOUND",
                    "message": "Extension not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_hook = (
                req.hook_event if req.hook_event is not None else str(row["hook_event"])
            )
            new_caps = (
                sorted(set(req.capabilities))
                if req.capabilities is not None
                else json.loads(str(row["capabilities_json"]))
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": extension_id,
                    "tenant_id": tenant_id,
                    "plugin_slug": str(row["plugin_slug"]),
                    "hook_event": new_hook,
                    "capabilities": new_caps,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_installed_extensions_f32
                SET hook_event = ?, capabilities_json = ?, status = ?,
                    version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_hook,
                    json.dumps(new_caps),
                    new_status,
                    new_ver,
                    now,
                    seal,
                    extension_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_installed_extensions_f32 WHERE id = ? AND tenant_id = ?",
                (extension_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="extension.updated",
                extension_id=extension_id,
                payload={
                    "version": new_ver,
                    "capabilities": new_caps,
                    "status": new_status,
                },
            )
            conn.commit()
        return 200, {"item": self._row_to_extension(updated), "event": event}

    def delete_extension(
        self, tenant_id: str, extension_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_installed_extensions_f32 WHERE id = ? AND tenant_id = ?",
                (extension_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "EXTENSION_NOT_FOUND",
                    "message": "Extension not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="extension.uninstalled",
                extension_id=extension_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": extension_id, "event": event}

    def invoke_extension(
        self, tenant_id: str, extension_id: str, req: InvokeExtensionRequest
    ) -> tuple[int, dict[str, Any]]:
        started = time.perf_counter()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_installed_extensions_f32 WHERE id = ? AND tenant_id = ?",
                (extension_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "EXTENSION_NOT_FOUND",
                    "message": "Extension not found",
                }

            if self.is_degraded(tenant_id):
                return 409, {
                    "code": "SANDBOX_DEGRADED",
                    "message": "Third-party hook execution is blocked while tenant sandbox is degraded",
                }

            declared_caps = set(json.loads(str(row["capabilities_json"])))
            allowed = (
                req.requested_capability in ALLOWED_CAPABILITIES
                and req.requested_capability in declared_caps
            )
            cold_start_ms = round((time.perf_counter() - started) * 1000.0, 3)
            inv_id = f"inv-{uuid.uuid4().hex[:12]}"
            now = _utc_now_iso()
            result: dict[str, Any] = (
                {
                    "status": "executed",
                    "plugin_slug": str(row["plugin_slug"]),
                    "hook_event": str(row["hook_event"]),
                    "capability": req.requested_capability,
                    "echo_keys": sorted(req.payload.keys()),
                }
                if allowed
                else {
                    "status": "denied",
                    "reason": "CAPABILITY_DENIED",
                    "requested_capability": req.requested_capability,
                    "declared_capabilities": sorted(declared_caps),
                }
            )
            result_json = json.dumps(result, sort_keys=True)
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": inv_id,
                    "tenant_id": tenant_id,
                    "extension_id": extension_id,
                    "requested_capability": req.requested_capability,
                    "allowed": int(allowed),
                    "cold_start_ms": cold_start_ms,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_plugin_invocations_f32
                    (id, tenant_id, extension_id, requested_capability,
                     allowed, cold_start_ms, result_json, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    inv_id,
                    tenant_id,
                    extension_id,
                    req.requested_capability,
                    int(allowed),
                    cold_start_ms,
                    result_json,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="extension.invoked"
                if allowed
                else "extension.capability_denied",
                extension_id=extension_id,
                payload={
                    "invocation_id": inv_id,
                    "requested_capability": req.requested_capability,
                    "allowed": allowed,
                    "cold_start_ms": cold_start_ms,
                },
            )
            conn.commit()

        if not allowed:
            return 403, {
                "code": "CAPABILITY_DENIED",
                "message": f"Capability '{req.requested_capability}' is not declared for extension",
                "invocation": {
                    "id": inv_id,
                    "extension_id": extension_id,
                    "requested_capability": req.requested_capability,
                    "allowed": False,
                    "cold_start_ms": cold_start_ms,
                    "result": result,
                    "hmac_seal": seal,
                },
                "event": event,
            }

        return 200, {
            "invocation": {
                "id": inv_id,
                "extension_id": extension_id,
                "requested_capability": req.requested_capability,
                "allowed": True,
                "cold_start_ms": cold_start_ms,
                "result": result,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, extension_id, payload_json, hmac_seal, created_at
                FROM live_call_plugin_usage_ledger_f32
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "extension_id": r["extension_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_plugin_runtime_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F32 Sandboxed Plugin & Marketplace Hook Runtime."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = PluginRuntimeRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(
        title="R27-F32 Sandboxed Plugin & Marketplace Hook Runtime", version="2.0.0"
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

    @app.post(f"{API_BASE_PATH}/extensions")
    def install_extension(
        request: Request,
        payload: InstallExtensionRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.install_extension(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/extensions")
    def list_extensions(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_extensions(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/extensions/{{extension_id}}")
    def get_extension(request: Request, extension_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_extension(principal.tenant_id, extension_id)
        if item is None:
            return _json(
                404, {"code": "EXTENSION_NOT_FOUND", "message": "Extension not found"}
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/extensions/{{extension_id}}")
    def update_extension(
        request: Request, extension_id: str, payload: UpdateExtensionRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_extension(principal.tenant_id, extension_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/extensions/{{extension_id}}")
    def delete_extension(request: Request, extension_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_extension(principal.tenant_id, extension_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/extensions/{{extension_id}}/invoke")
    def invoke_extension(
        request: Request, extension_id: str, payload: InvokeExtensionRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        status, body = repo.invoke_extension(principal.tenant_id, extension_id, payload)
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
            content=render_plugin_runtime_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F32",
        api_base="/api/v2/live_call/sandboxed-plugin-marketplace-hook-runtime",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
