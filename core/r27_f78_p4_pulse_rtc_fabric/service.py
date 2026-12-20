"""R27-F78: 100% 4-layer hardened P4 Pulse + Multi-Platform RTC Fabric service."""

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
from core.auth.db_auth_repo import SQLiteAuthRepository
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

from .ui import render_p4_pulse_fabric_console

FEATURE_ID = "R27-F78"
FEATURE_SLUG = "p4-pulse-multi-platform-rtc-fabric"
API_BASE_PATH = f"/api/v2/live_call/{FEATURE_SLUG}"
UI_BASE_PATH = "/ui/r27-f78"
CLOUDEVENT_TYPE = "com.sonora.r27.p4_pulse_multi_platform_rtc_fabric.v1"
LEDGER_TABLE = "f78_usage_ledger"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f78_p4_pulse_fabric.sql"
)

ALLOWED_PLATFORM_TARGETS: frozenset[str] = frozenset({"P1", "P3", "P4", "P7", "P8"})
DEFAULT_PLATFORM_TARGETS: tuple[str, ...] = ("P1", "P3", "P4", "P7", "P8")
DEFAULT_BOUND_SERVICES: tuple[str, ...] = ("R02", "R10", "R21")

FabricStatus = Literal["active", "paused", "archived"]

NORMAL_EFFECTIVE_MODE = "p4_pulse_unified_spine"
DEGRADED_EFFECTIVE_MODE = "direct_pstn_human_bridge"


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _validate_platform_targets(
    platform_targets: list[str],
) -> tuple[int, dict[str, Any]] | None:
    if not platform_targets:
        return 422, {
            "code": "UNSUPPORTED_PLATFORM_TARGET",
            "message": (
                "platform_targets must be non-empty and contain only supported "
                "targets: P1, P3, P4, P7, P8."
            ),
        }
    invalid = [t for t in platform_targets if t not in ALLOWED_PLATFORM_TARGETS]
    if invalid:
        return 422, {
            "code": "UNSUPPORTED_PLATFORM_TARGET",
            "message": (
                f"Unsupported platform target(s): {', '.join(invalid)}. "
                "Allowed targets: P1, P3, P4, P7, P8."
            ),
        }
    return None


def _hipaa_e2ee_required_error() -> tuple[int, dict[str, Any]]:
    return 403, {
        "code": "HIPAA_E2EE_REQUIRED",
        "message": (
            "HIPAA/E2EE enforcement is mandatory for P4 Pulse multi-platform "
            "RTC fabrics."
        ),
    }


def _resolve_bridge_mode(*, ai_online: bool, degraded: bool) -> str:
    if not ai_online or degraded:
        return DEGRADED_EFFECTIVE_MODE
    return NORMAL_EFFECTIVE_MODE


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


class CreateFabricRequest(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    platform_targets: list[str] = Field(
        default_factory=lambda: list(DEFAULT_PLATFORM_TARGETS)
    )
    sso_provider: str = Field(default="r22_authzed", min_length=1, max_length=128)
    bound_services: list[str] = Field(
        default_factory=lambda: list(DEFAULT_BOUND_SERVICES)
    )
    hipaa_e2ee_enforced: bool = True
    ai_online: bool = True


class UpdateFabricRequest(BaseModel):
    expected_version: int = Field(ge=1)
    name: str | None = Field(default=None, min_length=1, max_length=160)
    platform_targets: list[str] | None = None
    sso_provider: str | None = Field(default=None, min_length=1, max_length=128)
    bound_services: list[str] | None = None
    hipaa_e2ee_enforced: bool | None = None
    ai_online: bool | None = None
    status: FabricStatus | None = None


class DegradedModeRequest(BaseModel):
    enabled: bool


class P4PulseRtcFabricRepository:
    """SQLite WAL-backed repository for R27-F78 P4 Pulse + Multi-Platform RTC Fabric."""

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
        fabric_id: str | None,
        event_type: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        prev_row = conn.execute(
            """
            SELECT entry_hash FROM f78_usage_ledger
            WHERE tenant_id = ?
            ORDER BY rowid DESC LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        prev_hash = str(prev_row["entry_hash"]) if prev_row else "0" * 64
        entry_id = f"led_f78_{uuid.uuid4().hex[:16]}"
        created_at = _utc_now_iso()
        canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        digest_input = (
            f"{prev_hash}|{entry_id}|{tenant_id}|{event_type}|"
            f"{canonical_payload}|{created_at}"
        )
        entry_hash = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "entry_id": entry_id,
                "tenant_id": tenant_id,
                "session_id": fabric_id,
                "event_type": event_type,
                "payload_json": canonical_payload,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "created_at": created_at,
            },
        )
        conn.execute(
            """
            INSERT INTO f78_usage_ledger
                (entry_id, tenant_id, session_id, event_type, payload_json,
                 prev_hash, entry_hash, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                tenant_id,
                fabric_id,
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
            "session_id": fabric_id,
            "event_type": event_type,
            "entry_hash": entry_hash,
            "hmac_seal": seal,
            "created_at": created_at,
        }

    def _row_to_fabric(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "name": str(row["name"]),
            "platform_targets": json.loads(str(row["platform_targets_json"])),
            "sso_provider": str(row["sso_provider"]),
            "bound_services": json.loads(str(row["bound_services_json"])),
            "hipaa_e2ee_enforced": bool(row["hipaa_e2ee_enforced"]),
            "ai_online": bool(row["ai_online"]),
            "bridge_mode": str(row["bridge_mode"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def effective_mode(self, tenant_id: str) -> str:
        return (
            DEGRADED_EFFECTIVE_MODE
            if self.is_degraded(tenant_id)
            else NORMAL_EFFECTIVE_MODE
        )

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
                    "effective_mode": (
                        DEGRADED_EFFECTIVE_MODE if enabled else NORMAL_EFFECTIVE_MODE
                    ),
                },
            )
            conn.commit()
        return enabled

    def is_degraded(self, tenant_id: str) -> bool:
        return self._degraded_tenants.is_degraded(tenant_id)

    def create_fabric(
        self,
        tenant_id: str,
        req: CreateFabricRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if not req.hipaa_e2ee_enforced:
            return _hipaa_e2ee_required_error()

        target_error = _validate_platform_targets(req.platform_targets)
        if target_error is not None:
            return target_error

        degraded = self.is_degraded(tenant_id)
        bridge_mode = _resolve_bridge_mode(ai_online=req.ai_online, degraded=degraded)
        platform_targets_json = json.dumps(req.platform_targets)
        bound_services_json = json.dumps(req.bound_services)

        with self._lock, self._connect() as conn:
            if idempotency_key:
                cached = conn.execute(
                    """
                    SELECT response_status, response_json
                    FROM f78_idempotency
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if cached is not None:
                    return int(cached["response_status"]), json.loads(
                        str(cached["response_json"])
                    )

            fabric_id = f"pf78_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO f78_pulse_fabrics
                    (id, tenant_id, name, platform_targets_json, sso_provider,
                     bound_services_json, hipaa_e2ee_enforced, ai_online,
                     bridge_mode, status, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, 'active', 1, ?, ?)
                """,
                (
                    fabric_id,
                    tenant_id,
                    req.name,
                    platform_targets_json,
                    req.sso_provider,
                    bound_services_json,
                    1 if req.ai_online else 0,
                    bridge_mode,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM f78_pulse_fabrics WHERE tenant_id = ? AND id = ?",
                (tenant_id, fabric_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_fabric(row)
            self._append_ledger_locked(
                conn,
                tenant_id,
                fabric_id,
                "fabric.created",
                {
                    "name": req.name,
                    "platform_targets": req.platform_targets,
                    "sso_provider": req.sso_provider,
                    "bound_services": req.bound_services,
                    "hipaa_e2ee_enforced": True,
                    "ai_online": req.ai_online,
                    "bridge_mode": bridge_mode,
                },
            )
            body: dict[str, Any] = {
                "item": item,
                "degraded_mode": degraded,
                "effective_mode": (
                    DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE
                ),
            }
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO f78_idempotency
                        (tenant_id, idempotency_key, response_status, response_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
            return 201, body

    def list_fabrics(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM f78_pulse_fabrics WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
            return [self._row_to_fabric(r) for r in rows]

    def get_fabric(self, tenant_id: str, fabric_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM f78_pulse_fabrics WHERE tenant_id = ? AND id = ?",
                (tenant_id, fabric_id),
            ).fetchone()
            return self._row_to_fabric(row) if row is not None else None

    def update_fabric(
        self, tenant_id: str, fabric_id: str, req: UpdateFabricRequest
    ) -> tuple[int, dict[str, Any]]:
        if req.hipaa_e2ee_enforced is False:
            return _hipaa_e2ee_required_error()

        if req.platform_targets is not None:
            target_error = _validate_platform_targets(req.platform_targets)
            if target_error is not None:
                return target_error

        degraded = self.is_degraded(tenant_id)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM f78_pulse_fabrics WHERE tenant_id = ? AND id = ?",
                (tenant_id, fabric_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "FABRIC_NOT_FOUND",
                    "message": "P4 Pulse RTC fabric not found",
                }
            current_version = int(row["version"])
            if req.expected_version != current_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, got {current_version}",
                }

            new_name = req.name if req.name is not None else str(row["name"])
            new_targets: list[str] = (
                req.platform_targets
                if req.platform_targets is not None
                else json.loads(str(row["platform_targets_json"]))
            )
            new_sso = (
                req.sso_provider
                if req.sso_provider is not None
                else str(row["sso_provider"])
            )
            new_services: list[str] = (
                req.bound_services
                if req.bound_services is not None
                else json.loads(str(row["bound_services_json"]))
            )
            new_ai_online = (
                req.ai_online if req.ai_online is not None else bool(row["ai_online"])
            )
            new_bridge_mode = _resolve_bridge_mode(
                ai_online=new_ai_online, degraded=degraded
            )
            new_status = req.status if req.status is not None else str(row["status"])
            now = _utc_now_iso()

            conn.execute(
                """
                UPDATE f78_pulse_fabrics
                SET name = ?, platform_targets_json = ?, sso_provider = ?,
                    bound_services_json = ?, hipaa_e2ee_enforced = 1,
                    ai_online = ?, bridge_mode = ?, status = ?,
                    version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    new_name,
                    json.dumps(new_targets),
                    new_sso,
                    json.dumps(new_services),
                    1 if new_ai_online else 0,
                    new_bridge_mode,
                    new_status,
                    now,
                    tenant_id,
                    fabric_id,
                    current_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM f78_pulse_fabrics WHERE tenant_id = ? AND id = ?",
                (tenant_id, fabric_id),
            ).fetchone()
            assert updated is not None
            self._append_ledger_locked(
                conn,
                tenant_id,
                fabric_id,
                "fabric.updated",
                {
                    "version": current_version + 1,
                    "platform_targets": new_targets,
                    "sso_provider": new_sso,
                    "bound_services": new_services,
                    "ai_online": new_ai_online,
                    "bridge_mode": new_bridge_mode,
                    "status": new_status,
                },
            )
            conn.commit()
            return 200, {
                "item": self._row_to_fabric(updated),
                "degraded_mode": degraded,
                "effective_mode": (
                    DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE
                ),
            }

    def delete_fabric(
        self, tenant_id: str, fabric_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM f78_pulse_fabrics WHERE tenant_id = ? AND id = ?",
                (tenant_id, fabric_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "FABRIC_NOT_FOUND",
                    "message": "P4 Pulse RTC fabric not found",
                }
            self._append_ledger_locked(
                conn,
                tenant_id,
                None,
                "fabric.deleted",
                {"deleted_fabric_id": fabric_id},
            )
            conn.commit()
            return 200, {"deleted": True, "id": fabric_id}

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT entry_id, tenant_id, session_id, event_type, payload_json,
                       prev_hash, entry_hash, hmac_seal, created_at
                FROM f78_usage_ledger
                WHERE tenant_id = ?
                ORDER BY rowid DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
            return [
                {
                    "entry_id": str(r["entry_id"]),
                    "tenant_id": str(r["tenant_id"]),
                    "session_id": (
                        str(r["session_id"]) if r["session_id"] is not None else None
                    ),
                    "event_type": str(r["event_type"]),
                    "payload": json.loads(str(r["payload_json"])),
                    "prev_hash": str(r["prev_hash"]),
                    "entry_hash": str(r["entry_hash"]),
                    "hmac_seal": str(r["hmac_seal"]),
                    "created_at": str(r["created_at"]),
                }
                for r in rows
            ]


def create_f78_app(
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard | None = None,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the R27-F78 P4 Pulse + Multi-Platform RTC Fabric FastAPI sub-app."""
    resolved_db = Path(db_path)
    if seal_secret is None:
        resolved_secret = require_secret("LIVE_CALL_SEAL_SECRET")
    elif isinstance(seal_secret, str):
        resolved_secret = seal_secret.encode("utf-8")
    else:
        resolved_secret = seal_secret

    resolved_auth = (
        auth_guard
        if auth_guard is not None
        else LiveCallAuthGuard(
            signing_secret=require_secret("LIVE_CALL_AUTH_SECRET"),
            auth_repo=SQLiteAuthRepository(resolved_db.parent / "auth.sqlite3"),
        )
    )

    repo = P4PulseRtcFabricRepository(resolved_db, resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F78 P4 Pulse + Multi-Platform RTC Fabric")
    app.state.repo = repo

    def _json(status_code: int, payload: dict[str, Any]) -> JSONResponse:
        return JSONResponse(
            status_code=status_code,
            content=payload,
            headers={"Cache-Control": "no-store"},
        )

    def _auth(request: Request, required_tier: RoleTier) -> AuthenticatedPrincipal:
        return resolved_auth.authenticate_and_authorize(
            request.headers, required_tier=required_tier, cookies=request.cookies
        )

    @app.exception_handler(AuthError)
    async def _handle_auth_error(request: Request, exc: Exception) -> JSONResponse:
        if isinstance(exc, AuthError):
            return auth_error_response(
                exc, correlation_id=request.headers.get("x-correlation-id", "")
            )
        return _json(500, {"code": "INTERNAL_ERROR"})

    @app.post(f"{API_BASE_PATH}/fabrics")
    def create_fabric(
        req: CreateFabricRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_fabric(
            principal.tenant_id, req, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/fabrics")
    def list_fabrics(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_fabrics(principal.tenant_id), limit=limit, offset=offset
        )
        degraded = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                **page,
                "degraded_mode": degraded,
                "effective_mode": (
                    DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE
                ),
            },
        )

    @app.get(f"{API_BASE_PATH}/fabrics/{{fabric_id}}")
    def get_fabric(fabric_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_fabric(principal.tenant_id, fabric_id)
        if item is None:
            return _json(
                404,
                {
                    "code": "FABRIC_NOT_FOUND",
                    "message": "P4 Pulse RTC fabric not found",
                },
            )
        degraded = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                "item": item,
                "degraded_mode": degraded,
                "effective_mode": (
                    DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE
                ),
            },
        )

    @app.patch(f"{API_BASE_PATH}/fabrics/{{fabric_id}}")
    def update_fabric(
        fabric_id: str, req: UpdateFabricRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_fabric(principal.tenant_id, fabric_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/fabrics/{{fabric_id}}")
    def delete_fabric(fabric_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_fabric(principal.tenant_id, fabric_id)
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
                "effective_mode": (
                    DEGRADED_EFFECTIVE_MODE if enabled else NORMAL_EFFECTIVE_MODE
                ),
            },
        )

    @app.get(f"{API_BASE_PATH}/degraded-mode")
    def get_degraded(request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        degraded = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                "tenant_id": principal.tenant_id,
                "degraded_mode": degraded,
                "effective_mode": (
                    DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE
                ),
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
                "effective_mode": (
                    DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE
                ),
                "allowed_platform_targets": sorted(ALLOWED_PLATFORM_TARGETS),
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

    @app.get(f"{API_BASE_PATH}/events/stream", response_model=None)
    def stream_events(request: Request) -> StreamingResponse:
        principal = _auth(request, RoleTier.VIEWER)
        entries = repo.list_ledger(principal.tenant_id, limit=10)

        def _gen() -> Iterator[str]:
            ready_evt = build_cloudevent(
                event_type=CLOUDEVENT_TYPE,
                source=API_BASE_PATH,
                subject=principal.tenant_id,
                tenant_id=principal.tenant_id,
                data={
                    "feature": FEATURE_ID,
                    "status": "ready",
                    "effective_mode": repo.effective_mode(principal.tenant_id),
                },
            )
            yield f"event: ready\ndata: {json.dumps(ready_evt)}\n\n"
            for entry in entries:
                evt = build_cloudevent(
                    event_type=CLOUDEVENT_TYPE,
                    source=API_BASE_PATH,
                    subject=principal.tenant_id,
                    tenant_id=principal.tenant_id,
                    data=entry,
                )
                yield f"event: {entry['event_type']}\ndata: {json.dumps(evt)}\n\n"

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
            content=render_p4_pulse_fabric_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    attach_feature_hardening_routes(
        app,
        feature_id=FEATURE_ID,
        api_base=API_BASE_PATH,
        db_path=resolved_db,
        auth_guard=resolved_auth,
        seal_secret=resolved_secret,
        ledger_table=LEDGER_TABLE,
    )
    return app
