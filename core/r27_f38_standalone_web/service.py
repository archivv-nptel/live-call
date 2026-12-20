"""R27-F38: 100% 4-layer production Standalone Web Application."""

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

from .ui import render_standalone_web_console

FEATURE_ID = "R27-F38"
API_BASE_PATH = "/api/v2/live_call/standalone-web-application"
UI_BASE_PATH = "/ui/r27-f38"
CLOUDEVENT_TYPE = "com.sonora.r27.standalone_web_application.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f38_web_workspaces.sql"
)

ALLOWED_ROUTES: frozenset[str] = frozenset(
    {"/rooms", "/sip", "/agents", "/recordings", "/telemetry", "/keys"}
)
DEFAULT_ROUTES: tuple[str, ...] = (
    "/rooms",
    "/sip",
    "/agents",
    "/recordings",
    "/telemetry",
    "/keys",
)

WorkspaceStatus = Literal["active", "degraded", "archived"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _validate_routes(routes: list[str]) -> tuple[bool, list[str], str]:
    if not routes:
        return False, [], "enabled_routes must contain at least one standalone L1 route"
    deduped: list[str] = []
    seen: set[str] = set()
    invalid: list[str] = []
    for route in routes:
        if route not in ALLOWED_ROUTES:
            invalid.append(route)
        elif route not in seen:
            seen.add(route)
            deduped.append(route)
    if invalid:
        return (
            False,
            [],
            f"Unsupported standalone L1 route(s): {', '.join(sorted(set(invalid)))}",
        )
    return True, deduped, ""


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


class CreateWorkspaceRequest(BaseModel):
    workspace_name: str = Field(min_length=1, max_length=128)
    theme_token: str = Field(default="system", min_length=1, max_length=64)
    enabled_routes: list[str] = Field(default_factory=lambda: list(DEFAULT_ROUTES))
    onboarding_completed: bool = False


class UpdateWorkspaceRequest(BaseModel):
    expected_version: int = Field(ge=1)
    workspace_name: str | None = Field(default=None, min_length=1, max_length=128)
    theme_token: str | None = Field(default=None, min_length=1, max_length=64)
    enabled_routes: list[str] | None = None
    onboarding_completed: bool | None = None
    status: WorkspaceStatus | None = None


class DegradedModeRequest(BaseModel):
    enabled: bool


class StandaloneWebRepository:
    """SQLite WAL-backed repository for R27-F38 standalone web workspaces."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F38",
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
        workspace_id: str | None,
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
                "workspace_id": workspace_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_web_usage_ledger_f38
                (id, tenant_id, event_type, workspace_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, workspace_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=workspace_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_workspace(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "workspace_name": str(row["workspace_name"]),
            "theme_token": str(row["theme_token"]),
            "enabled_routes": json.loads(str(row["enabled_routes_json"])),
            "onboarding_completed": bool(int(row["onboarding_completed"])),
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
                FROM live_call_web_idempotency_f38
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_workspace(
        self,
        *,
        tenant_id: str,
        req: CreateWorkspaceRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        valid, routes, err_msg = _validate_routes(req.enabled_routes)
        if not valid:
            return 400, {"code": "INVALID_ROUTE", "message": err_msg}
        now = _utc_now_iso()
        workspace_id = f"web-{uuid.uuid4().hex[:12]}"
        status: WorkspaceStatus = (
            "degraded" if self.is_degraded(tenant_id) else "active"
        )
        routes_json = json.dumps(routes)
        onboarding_int = 1 if req.onboarding_completed else 0
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": workspace_id,
                "tenant_id": tenant_id,
                "workspace_name": req.workspace_name,
                "theme_token": req.theme_token,
                "enabled_routes": routes,
                "onboarding_completed": req.onboarding_completed,
                "status": status,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_web_workspaces_f38
                    (id, tenant_id, workspace_name, theme_token, enabled_routes_json,
                     onboarding_completed, status, version, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    workspace_id,
                    tenant_id,
                    req.workspace_name,
                    req.theme_token,
                    routes_json,
                    onboarding_int,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            for route in routes:
                conn.execute(
                    """
                    INSERT INTO live_call_web_route_bindings_f38
                        (id, tenant_id, workspace_id, route_path, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        f"rtb-{uuid.uuid4().hex[:12]}",
                        tenant_id,
                        workspace_id,
                        route,
                        now,
                    ),
                )
            row = conn.execute(
                "SELECT * FROM live_call_web_workspaces_f38 WHERE id = ? AND tenant_id = ?",
                (workspace_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_workspace(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="workspace.created",
                workspace_id=workspace_id,
                payload={
                    "workspace_name": req.workspace_name,
                    "enabled_routes": routes,
                    "status": status,
                },
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_web_idempotency_f38
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_workspaces(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_web_workspaces_f38
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_workspace(r) for r in rows]

    def get_workspace(self, tenant_id: str, workspace_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_web_workspaces_f38 WHERE id = ? AND tenant_id = ?",
                (workspace_id, tenant_id),
            ).fetchone()
        return self._row_to_workspace(row) if row is not None else None

    def update_workspace(
        self, tenant_id: str, workspace_id: str, req: UpdateWorkspaceRequest
    ) -> tuple[int, dict[str, Any]]:
        validated_routes: list[str] | None = None
        if req.enabled_routes is not None:
            valid, routes, err_msg = _validate_routes(req.enabled_routes)
            if not valid:
                return 400, {"code": "INVALID_ROUTE", "message": err_msg}
            validated_routes = routes

        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_web_workspaces_f38 WHERE id = ? AND tenant_id = ?",
                (workspace_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "WORKSPACE_NOT_FOUND",
                    "message": "Workspace not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_name = (
                req.workspace_name
                if req.workspace_name is not None
                else str(row["workspace_name"])
            )
            new_theme = (
                req.theme_token
                if req.theme_token is not None
                else str(row["theme_token"])
            )
            new_routes = (
                validated_routes
                if validated_routes is not None
                else json.loads(str(row["enabled_routes_json"]))
            )
            new_onboarding = (
                req.onboarding_completed
                if req.onboarding_completed is not None
                else bool(int(row["onboarding_completed"]))
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": workspace_id,
                    "tenant_id": tenant_id,
                    "workspace_name": new_name,
                    "theme_token": new_theme,
                    "enabled_routes": new_routes,
                    "onboarding_completed": new_onboarding,
                    "status": new_status,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_web_workspaces_f38
                SET workspace_name = ?, theme_token = ?, enabled_routes_json = ?,
                    onboarding_completed = ?, status = ?, version = ?,
                    updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_name,
                    new_theme,
                    json.dumps(new_routes),
                    1 if new_onboarding else 0,
                    new_status,
                    new_ver,
                    now,
                    seal,
                    workspace_id,
                    tenant_id,
                    current_ver,
                ),
            )
            if validated_routes is not None:
                conn.execute(
                    "DELETE FROM live_call_web_route_bindings_f38 WHERE workspace_id = ? AND tenant_id = ?",
                    (workspace_id, tenant_id),
                )
                for route in validated_routes:
                    conn.execute(
                        """
                        INSERT INTO live_call_web_route_bindings_f38
                            (id, tenant_id, workspace_id, route_path, created_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            f"rtb-{uuid.uuid4().hex[:12]}",
                            tenant_id,
                            workspace_id,
                            route,
                            now,
                        ),
                    )
            updated = conn.execute(
                "SELECT * FROM live_call_web_workspaces_f38 WHERE id = ? AND tenant_id = ?",
                (workspace_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="workspace.updated",
                workspace_id=workspace_id,
                payload={"version": new_ver, "status": new_status},
            )
            conn.commit()
        return 200, {"item": self._row_to_workspace(updated), "event": event}

    def delete_workspace(
        self, tenant_id: str, workspace_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_web_workspaces_f38 WHERE id = ? AND tenant_id = ?",
                (workspace_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "WORKSPACE_NOT_FOUND",
                    "message": "Workspace not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="workspace.deleted",
                workspace_id=workspace_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": workspace_id, "event": event}

    def search_command_palette(
        self, tenant_id: str, query: str
    ) -> list[dict[str, str]]:
        needle = query.strip().lower()
        results: list[dict[str, str]] = []
        for route in DEFAULT_ROUTES:
            label = f"Route {route}"
            if not needle or needle in route.lower() or needle in label.lower():
                results.append({"kind": "route", "label": label, "target": route})
        for ws in self.list_workspaces(tenant_id):
            name = str(ws["workspace_name"])
            ws_id = str(ws["id"])
            if not needle or needle in name.lower() or needle in ws_id.lower():
                results.append(
                    {
                        "kind": "workspace",
                        "label": name,
                        "target": f"{API_BASE_PATH}/workspaces/{ws_id}",
                    }
                )
        return results

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, workspace_id, payload_json, hmac_seal, created_at
                FROM live_call_web_usage_ledger_f38
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "workspace_id": r["workspace_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_standalone_web_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F38 Standalone Web Application."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = StandaloneWebRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F38 Standalone Web Application", version="2.0.0")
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
                "routes": list(DEFAULT_ROUTES),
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

    @app.post(f"{API_BASE_PATH}/workspaces")
    def create_workspace(
        request: Request,
        payload: CreateWorkspaceRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_workspace(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/workspaces")
    def list_workspaces(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_workspaces(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/workspaces/{{workspace_id}}")
    def get_workspace(request: Request, workspace_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_workspace(principal.tenant_id, workspace_id)
        if item is None:
            return _json(
                404, {"code": "WORKSPACE_NOT_FOUND", "message": "Workspace not found"}
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/workspaces/{{workspace_id}}")
    def update_workspace(
        request: Request, workspace_id: str, payload: UpdateWorkspaceRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_workspace(principal.tenant_id, workspace_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/workspaces/{{workspace_id}}")
    def delete_workspace(request: Request, workspace_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_workspace(principal.tenant_id, workspace_id)
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/command-palette")
    def command_palette(
        request: Request, q: str = Query(default="", max_length=128)
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        return _json(
            200,
            {
                "query": q,
                "results": repo.search_command_palette(principal.tenant_id, q),
            },
        )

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
            content=render_standalone_web_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F38",
        api_base="/api/v2/live_call/standalone-web-application",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
