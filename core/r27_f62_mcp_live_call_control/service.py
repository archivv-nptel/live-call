"""R27-F62: 4-layer hardened MCP Live-Call Control & Diagnostics."""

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

from .ui import render_mcp_control_console

FEATURE_ID = "R27-F62"
API_BASE_PATH = "/api/v2/live_call/mcp-live-call-control-diagnostics"
UI_BASE_PATH = "/ui/r27-f62"
CLOUDEVENT_TYPE = "com.sonora.r27.mcp_live_call_control_diagnostics.v1"
DEGRADED_MODE_NAME = "read_only_diagnostics_only"
DEFAULT_MAX_SPEND_USD_PER_CALL = 5.0
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f62_mcp_control.sql"
)

ALLOWED_MCP_TOOLS: frozenset[str] = frozenset(
    {
        "dial_call",
        "transfer_call",
        "mute_track",
        "unmute_track",
        "inspect_room",
        "get_mos_stats",
        "send_dtmf",
        "start_recording",
        "stop_recording",
        "end_call",
    }
)
READ_ONLY_DIAGNOSTIC_TOOLS: frozenset[str] = frozenset(
    {"inspect_room", "get_mos_stats"}
)
MUTATING_TOOLS: frozenset[str] = ALLOWED_MCP_TOOLS - READ_ONLY_DIAGNOSTIC_TOOLS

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


class CreateMcpBindingRequest(BaseModel):
    binding_name: str = Field(min_length=1, max_length=128)
    call_id: str = Field(min_length=1, max_length=128)
    mcp_server_url: str = Field(min_length=1, max_length=256)
    max_spend_usd_per_call: float = Field(
        default=DEFAULT_MAX_SPEND_USD_PER_CALL, ge=0.0
    )


class UpdateMcpBindingRequest(BaseModel):
    expected_version: int = Field(ge=1)
    mcp_server_url: str | None = Field(default=None, min_length=1, max_length=256)
    max_spend_usd_per_call: float | None = Field(default=None, ge=0.0)
    status: BindingStatus | None = None


class InvokeMcpToolRequest(BaseModel):
    tool_name: str = Field(min_length=1, max_length=64)
    estimated_cost_usd: float = Field(default=0.0, ge=0.0)
    arguments: dict[str, Any] = Field(default_factory=dict)


class DegradedModeRequest(BaseModel):
    enabled: bool
    mode: str = Field(default=DEGRADED_MODE_NAME, min_length=1, max_length=64)


class McpLiveCallControlRepository:
    """SQLite WAL-backed repository for R27-F62 MCP Live-Call Control & Diagnostics."""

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

    def set_degraded(
        self, tenant_id: str, enabled: bool, *, mode: str = DEGRADED_MODE_NAME
    ) -> bool:
        return self._degraded_tenants.set_degraded(tenant_id, enabled, reason=mode)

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
            INSERT INTO live_call_f62_ledger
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
            "call_id": str(row["call_id"]),
            "mcp_server_url": str(row["mcp_server_url"]),
            "max_spend_usd_per_call": float(row["max_spend_usd_per_call"]),
            "current_spend_usd": float(row["current_spend_usd"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "hmac_seal": str(row["hmac_seal"]),
        }

    def create_binding(
        self,
        *,
        tenant_id: str,
        req: CreateMcpBindingRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        binding_id = f"mcpb-{uuid.uuid4().hex[:12]}"
        status: BindingStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": binding_id,
                "tenant_id": tenant_id,
                "binding_name": req.binding_name,
                "call_id": req.call_id,
                "mcp_server_url": req.mcp_server_url,
                "max_spend_usd_per_call": req.max_spend_usd_per_call,
                "current_spend_usd": 0.0,
                "status": status,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            if idempotency_key:
                existing = conn.execute(
                    """
                    SELECT response_status, response_body_json
                    FROM live_call_f62_idempotency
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
                INSERT INTO live_call_f62_mcp_bindings
                    (id, tenant_id, binding_name, call_id, mcp_server_url,
                     max_spend_usd_per_call, current_spend_usd, status, version,
                     created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, 0.0, ?, 1, ?, ?, ?)
                """,
                (
                    binding_id,
                    tenant_id,
                    req.binding_name,
                    req.call_id,
                    req.mcp_server_url,
                    req.max_spend_usd_per_call,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_f62_mcp_bindings WHERE id = ? AND tenant_id = ?",
                (binding_id, tenant_id),
            ).fetchone()
            assert row is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="mcp.binding.created",
                binding_id=binding_id,
                payload={
                    "binding_name": req.binding_name,
                    "call_id": req.call_id,
                    "max_spend_usd_per_call": req.max_spend_usd_per_call,
                },
            )
            body = {"item": self._row_to_binding(row), "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_f62_idempotency
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
        return 201, body

    def list_bindings(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_f62_mcp_bindings
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_binding(r) for r in rows]

    def get_binding(self, tenant_id: str, binding_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f62_mcp_bindings WHERE id = ? AND tenant_id = ?",
                (binding_id, tenant_id),
            ).fetchone()
        return None if row is None else self._row_to_binding(row)

    def update_binding(
        self, tenant_id: str, binding_id: str, req: UpdateMcpBindingRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f62_mcp_bindings WHERE id = ? AND tenant_id = ?",
                (binding_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "BINDING_NOT_FOUND",
                    "message": "MCP binding not found",
                }
            current_ver = int(row["version"])
            if current_ver != req.expected_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, found {current_ver}",
                    "current_version": current_ver,
                }
            new_url = (
                req.mcp_server_url
                if req.mcp_server_url is not None
                else str(row["mcp_server_url"])
            )
            new_max_spend = (
                req.max_spend_usd_per_call
                if req.max_spend_usd_per_call is not None
                else float(row["max_spend_usd_per_call"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            current_spend = float(row["current_spend_usd"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": binding_id,
                    "tenant_id": tenant_id,
                    "binding_name": str(row["binding_name"]),
                    "call_id": str(row["call_id"]),
                    "mcp_server_url": new_url,
                    "max_spend_usd_per_call": new_max_spend,
                    "current_spend_usd": current_spend,
                    "status": new_status,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_f62_mcp_bindings
                SET mcp_server_url = ?, max_spend_usd_per_call = ?, status = ?,
                    version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_url,
                    new_max_spend,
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
                "SELECT * FROM live_call_f62_mcp_bindings WHERE id = ? AND tenant_id = ?",
                (binding_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="mcp.binding.updated",
                binding_id=binding_id,
                payload={
                    "version": new_ver,
                    "status": new_status,
                    "max_spend_usd_per_call": new_max_spend,
                },
            )
            conn.commit()
        return 200, {"item": self._row_to_binding(updated), "event": event}

    def delete_binding(
        self, tenant_id: str, binding_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_f62_mcp_bindings WHERE id = ? AND tenant_id = ?",
                (binding_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "BINDING_NOT_FOUND",
                    "message": "MCP binding not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="mcp.binding.deleted",
                binding_id=binding_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": binding_id, "event": event}

    def invoke_tool(
        self, tenant_id: str, binding_id: str, req: InvokeMcpToolRequest
    ) -> tuple[int, dict[str, Any]]:
        started = time.perf_counter()
        if req.tool_name not in ALLOWED_MCP_TOOLS:
            return 403, {
                "code": "TOOL_NOT_ALLOWLISTED",
                "message": f"Tool '{req.tool_name}' is not in the R27-F62 MCP allowlist",
                "tool_name": req.tool_name,
            }

        degraded = self.is_degraded(tenant_id)
        if degraded and req.tool_name in MUTATING_TOOLS:
            return 503, {
                "code": "DEGRADED_READ_ONLY_MODE",
                "degraded_mode": DEGRADED_MODE_NAME,
                "message": (
                    f"Mutating tool '{req.tool_name}' is blocked while tenant is in "
                    f"{DEGRADED_MODE_NAME}"
                ),
                "tool_name": req.tool_name,
            }

        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f62_mcp_bindings WHERE id = ? AND tenant_id = ?",
                (binding_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "BINDING_NOT_FOUND",
                    "message": "MCP binding not found",
                }
            current_spend = float(row["current_spend_usd"])
            max_spend = float(row["max_spend_usd_per_call"])
            projected_spend = round(current_spend + req.estimated_cost_usd, 6)
            if projected_spend > max_spend:
                return 403, {
                    "code": "SPEND_CAP_EXCEEDED",
                    "message": (
                        f"Projected spend ${projected_spend:.4f} exceeds cap "
                        f"${max_spend:.4f}"
                    ),
                    "current_spend_usd": current_spend,
                    "estimated_cost_usd": req.estimated_cost_usd,
                    "max_spend_usd_per_call": max_spend,
                }

            now = _utc_now_iso()
            invocation_id = f"mcpi-{uuid.uuid4().hex[:12]}"
            result_status = "ok_degraded_readonly" if degraded else "ok"
            result_payload: dict[str, Any] = {
                "tool_name": req.tool_name,
                "call_id": str(row["call_id"]),
                "read_only": req.tool_name in READ_ONLY_DIAGNOSTIC_TOOLS,
                "degraded_mode": DEGRADED_MODE_NAME if degraded else None,
            }
            if req.tool_name == "get_mos_stats":
                result_payload["mos_score"] = 4.35
                result_payload["jitter_ms"] = 8.2
                result_payload["packet_loss_pct"] = 0.1
            elif req.tool_name == "inspect_room":
                result_payload["participants"] = 2
                result_payload["room_state"] = "active"

            arguments_json = json.dumps(req.arguments, sort_keys=True)
            result_json = json.dumps(result_payload, sort_keys=True)
            latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
            inv_seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": invocation_id,
                    "tenant_id": tenant_id,
                    "binding_id": binding_id,
                    "tool_name": req.tool_name,
                    "estimated_cost_usd": req.estimated_cost_usd,
                    "result_status": result_status,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_f62_tool_invocations
                    (id, tenant_id, binding_id, tool_name, estimated_cost_usd,
                     arguments_json, result_status, result_json, latency_ms,
                     created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    invocation_id,
                    tenant_id,
                    binding_id,
                    req.tool_name,
                    req.estimated_cost_usd,
                    arguments_json,
                    result_status,
                    result_json,
                    latency_ms,
                    now,
                    inv_seal,
                ),
            )
            new_seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": binding_id,
                    "tenant_id": tenant_id,
                    "binding_name": str(row["binding_name"]),
                    "call_id": str(row["call_id"]),
                    "mcp_server_url": str(row["mcp_server_url"]),
                    "max_spend_usd_per_call": max_spend,
                    "current_spend_usd": projected_spend,
                    "status": str(row["status"]),
                    "version": int(row["version"]),
                },
            )
            conn.execute(
                """
                UPDATE live_call_f62_mcp_bindings
                SET current_spend_usd = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ?
                """,
                (projected_spend, now, new_seal, binding_id, tenant_id),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="mcp.tool.invoked",
                binding_id=binding_id,
                payload={
                    "invocation_id": invocation_id,
                    "tool_name": req.tool_name,
                    "estimated_cost_usd": req.estimated_cost_usd,
                    "current_spend_usd": projected_spend,
                    "result_status": result_status,
                },
            )
            conn.commit()

        return 200, {
            "invocation": {
                "id": invocation_id,
                "binding_id": binding_id,
                "tool_name": req.tool_name,
                "estimated_cost_usd": req.estimated_cost_usd,
                "current_spend_usd": projected_spend,
                "max_spend_usd_per_call": max_spend,
                "result_status": result_status,
                "result": result_payload,
                "latency_ms": latency_ms,
                "hmac_seal": inv_seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, binding_id, payload_json, hmac_seal, created_at
                FROM live_call_f62_ledger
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


def create_f62_app(
    *,
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard,
    seal_secret: bytes | str | None = None,
) -> FastAPI:
    """Create the R27-F62 MCP Live-Call Control & Diagnostics FastAPI app."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = McpLiveCallControlRepository(
        db_path=Path(db_path), seal_secret=resolved_secret
    )
    limiter = TokenBucketLimiter()
    app = FastAPI(title="Live Call R27-F62 MCP Live-Call Control & Diagnostics")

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

    @app.post(f"{API_BASE_PATH}/bindings")
    def create_binding(
        req: CreateMcpBindingRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_binding(
            tenant_id=principal.tenant_id, req=req, idempotency_key=idempotency_key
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
        degraded = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                **page,
                "degraded_mode": degraded,
                "mode": DEGRADED_MODE_NAME if degraded else "normal",
            },
        )

    @app.get(f"{API_BASE_PATH}/bindings/{{item_id}}")
    def get_binding(item_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_binding(principal.tenant_id, item_id)
        if item is None:
            return _json(
                404, {"code": "BINDING_NOT_FOUND", "message": "MCP binding not found"}
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/bindings/{{item_id}}")
    def update_binding(
        item_id: str, req: UpdateMcpBindingRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_binding(principal.tenant_id, item_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/bindings/{{item_id}}")
    def delete_binding(item_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_binding(principal.tenant_id, item_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/bindings/{{item_id}}/invoke")
    def invoke_tool(
        item_id: str, req: InvokeMcpToolRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.invoke_tool(principal.tenant_id, item_id, req)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def toggle_degraded(req: DegradedModeRequest, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        enabled = repo.set_degraded(principal.tenant_id, req.enabled, mode=req.mode)
        return _json(
            200,
            {
                "tenant_id": principal.tenant_id,
                "degraded_mode": enabled,
                "mode": req.mode if enabled else "normal",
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
        enabled = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                "status": "ok",
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "degraded_mode": enabled,
                "mode": DEGRADED_MODE_NAME if enabled else "normal",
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
            content=render_mcp_control_console(principal.tenant_id, API_BASE_PATH),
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
        ledger_table="live_call_f62_ledger",
    )
    return app
