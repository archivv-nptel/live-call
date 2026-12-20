"""R27-F66: 100% 4-layer hardened Cross-Platform CallKit & ConnectionService."""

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
from typing import Any, Literal, cast

from fastapi import FastAPI, Header, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field, field_validator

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

from .ui import render_callkit_console

FEATURE_ID = "R27-F66"
API_BASE_PATH = "/api/v2/live_call/cross-platform-callkit-connectionservice"
UI_BASE_PATH = "/ui/r27-f66"
CLOUDEVENT_TYPE = "com.sonora.r27.cross_platform_callkit_connectionservice.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f66_callkit.sql"
)

PlatformType = Literal["ios_callkit", "android_connectionservice"]
PushTransport = Literal["voip_apns_high_prio", "fcm_high_prio"]
BindingStatus = Literal["active", "suspended", "archived"]

MIN_PUSH_TOKEN_LENGTH = 16
WAKE_SLA_MS = 2000
DEGRADED_WAKE_TRANSPORT = "sms_push_fallback"

EXPECTED_TRANSPORT: dict[PlatformType, PushTransport] = {
    "ios_callkit": "voip_apns_high_prio",
    "android_connectionservice": "fcm_high_prio",
}


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _hash_push_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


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


class CreateBindingRequest(BaseModel):
    user_id: str = Field(min_length=1, max_length=128)
    platform: PlatformType
    push_transport: PushTransport
    push_token: str = Field(min_length=MIN_PUSH_TOKEN_LENGTH, max_length=512)
    device_label: str = Field(default="", max_length=128)
    lock_screen_enabled: bool = True

    @field_validator("push_token")
    @classmethod
    def _validate_push_token(cls, value: str) -> str:
        stripped = value.strip()
        if len(stripped) < MIN_PUSH_TOKEN_LENGTH:
            raise ValueError(
                f"push_token must be at least {MIN_PUSH_TOKEN_LENGTH} non-whitespace characters"
            )
        return stripped


class UpdateBindingRequest(BaseModel):
    expected_version: int = Field(ge=1)
    platform: PlatformType | None = None
    push_transport: PushTransport | None = None
    push_token: str | None = Field(
        default=None, min_length=MIN_PUSH_TOKEN_LENGTH, max_length=512
    )
    device_label: str | None = Field(default=None, max_length=128)
    lock_screen_enabled: bool | None = None
    status: BindingStatus | None = None

    @field_validator("push_token")
    @classmethod
    def _validate_optional_push_token(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if len(stripped) < MIN_PUSH_TOKEN_LENGTH:
            raise ValueError(
                f"push_token must be at least {MIN_PUSH_TOKEN_LENGTH} non-whitespace characters"
            )
        return stripped


class WakeDispatchRequest(BaseModel):
    call_id: str = Field(min_length=1, max_length=128)
    caller_display: str = Field(default="Incoming Call", min_length=1, max_length=128)
    reported_latency_ms: int | None = Field(default=None, ge=0, le=60000)


class DegradedModeRequest(BaseModel):
    enabled: bool


class CallKitRepository:
    """SQLite WAL-backed repository for R27-F66 Cross-Platform CallKit & ConnectionService."""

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
        binding_id: str | None,
        event_type: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        prev_row = conn.execute(
            """
            SELECT entry_hash FROM live_call_f66_ledger
            WHERE tenant_id = ?
            ORDER BY rowid DESC LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        prev_hash = str(prev_row["entry_hash"]) if prev_row else "0" * 64
        entry_id = f"led_f66_{uuid.uuid4().hex[:16]}"
        created_at = _utc_now_iso()
        canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        digest_input = f"{prev_hash}|{entry_id}|{tenant_id}|{event_type}|{canonical_payload}|{created_at}"
        entry_hash = hashlib.sha256(digest_input.encode()).hexdigest()
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "entry_id": entry_id,
                "tenant_id": tenant_id,
                "binding_id": binding_id,
                "event_type": event_type,
                "payload_json": canonical_payload,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "created_at": created_at,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_f66_ledger
                (entry_id, tenant_id, binding_id, event_type, payload_json, prev_hash, entry_hash, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                tenant_id,
                binding_id,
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
            "binding_id": binding_id,
            "event_type": event_type,
            "entry_hash": entry_hash,
            "hmac_seal": seal,
            "created_at": created_at,
        }

    def _row_to_binding(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "user_id": str(row["user_id"]),
            "platform": str(row["platform"]),
            "push_transport": str(row["push_transport"]),
            "token_sha256": str(row["token_sha256"]),
            "device_label": str(row["device_label"]),
            "lock_screen_enabled": bool(row["lock_screen_enabled"]),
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
                    "mode": DEGRADED_WAKE_TRANSPORT if enabled else "normal",
                },
            )
            conn.commit()
        return enabled

    def is_degraded(self, tenant_id: str) -> bool:
        return self._degraded_tenants.is_degraded(tenant_id)

    def create_binding(
        self,
        tenant_id: str,
        req: CreateBindingRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        expected = EXPECTED_TRANSPORT[req.platform]
        if req.push_transport != expected:
            return 400, {
                "code": "PLATFORM_TRANSPORT_MISMATCH",
                "message": (
                    f"Platform {req.platform} requires transport {expected}, "
                    f"got {req.push_transport}"
                ),
            }

        token_sha256 = _hash_push_token(req.push_token)
        with self._lock, self._connect() as conn:
            if idempotency_key:
                cached = conn.execute(
                    """
                    SELECT response_status, response_json
                    FROM live_call_f66_idempotency
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if cached is not None:
                    return int(cached["response_status"]), json.loads(
                        str(cached["response_json"])
                    )

            binding_id = f"ck66_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO live_call_f66_device_bindings
                    (id, tenant_id, user_id, platform, push_transport, token_sha256,
                     device_label, lock_screen_enabled, status, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?)
                """,
                (
                    binding_id,
                    tenant_id,
                    req.user_id,
                    req.platform,
                    req.push_transport,
                    token_sha256,
                    req.device_label,
                    1 if req.lock_screen_enabled else 0,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_f66_device_bindings WHERE tenant_id = ? AND id = ?",
                (tenant_id, binding_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_binding(row)
            self._append_ledger_locked(
                conn,
                tenant_id,
                binding_id,
                "binding.created",
                {
                    "user_id": req.user_id,
                    "platform": req.platform,
                    "push_transport": req.push_transport,
                    "token_sha256": token_sha256,
                },
            )
            body: dict[str, Any] = {"item": item}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_f66_idempotency
                        (tenant_id, idempotency_key, response_status, response_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
            return 201, body

    def list_bindings(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM live_call_f66_device_bindings WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
            return [self._row_to_binding(r) for r in rows]

    def get_binding(self, tenant_id: str, binding_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f66_device_bindings WHERE tenant_id = ? AND id = ?",
                (tenant_id, binding_id),
            ).fetchone()
            return self._row_to_binding(row) if row is not None else None

    def update_binding(
        self, tenant_id: str, binding_id: str, req: UpdateBindingRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f66_device_bindings WHERE tenant_id = ? AND id = ?",
                (tenant_id, binding_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "BINDING_NOT_FOUND",
                    "message": "Device binding not found",
                }
            current_version = int(row["version"])
            if req.expected_version != current_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, got {current_version}",
                }

            new_platform: PlatformType = (
                req.platform
                if req.platform is not None
                else cast(PlatformType, str(row["platform"]))
            )
            new_transport: PushTransport = (
                req.push_transport
                if req.push_transport is not None
                else cast(PushTransport, str(row["push_transport"]))
            )
            expected = EXPECTED_TRANSPORT[new_platform]
            if new_transport != expected:
                return 400, {
                    "code": "PLATFORM_TRANSPORT_MISMATCH",
                    "message": (
                        f"Platform {new_platform} requires transport {expected}, "
                        f"got {new_transport}"
                    ),
                }

            new_token_sha = (
                _hash_push_token(req.push_token)
                if req.push_token is not None
                else str(row["token_sha256"])
            )
            new_label = (
                req.device_label
                if req.device_label is not None
                else str(row["device_label"])
            )
            new_lock_screen = (
                (1 if req.lock_screen_enabled else 0)
                if req.lock_screen_enabled is not None
                else int(row["lock_screen_enabled"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            now = _utc_now_iso()
            conn.execute(
                """
                UPDATE live_call_f66_device_bindings
                SET platform = ?, push_transport = ?, token_sha256 = ?,
                    device_label = ?, lock_screen_enabled = ?, status = ?,
                    version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    new_platform,
                    new_transport,
                    new_token_sha,
                    new_label,
                    new_lock_screen,
                    new_status,
                    now,
                    tenant_id,
                    binding_id,
                    current_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_f66_device_bindings WHERE tenant_id = ? AND id = ?",
                (tenant_id, binding_id),
            ).fetchone()
            assert updated is not None
            self._append_ledger_locked(
                conn,
                tenant_id,
                binding_id,
                "binding.updated",
                {
                    "version": current_version + 1,
                    "platform": new_platform,
                    "push_transport": new_transport,
                    "token_sha256": new_token_sha,
                    "status": new_status,
                },
            )
            conn.commit()
            return 200, {"item": self._row_to_binding(updated)}

    def delete_binding(
        self, tenant_id: str, binding_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_f66_device_bindings WHERE tenant_id = ? AND id = ?",
                (tenant_id, binding_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "BINDING_NOT_FOUND",
                    "message": "Device binding not found",
                }
            self._append_ledger_locked(
                conn,
                tenant_id,
                None,
                "binding.deleted",
                {"deleted_binding_id": binding_id},
            )
            conn.commit()
            return 200, {"deleted": True, "id": binding_id}

    def dispatch_wake(
        self, tenant_id: str, binding_id: str, req: WakeDispatchRequest
    ) -> tuple[int, dict[str, Any]]:
        start = time.perf_counter()
        degraded = self.is_degraded(tenant_id)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f66_device_bindings WHERE tenant_id = ? AND id = ?",
                (tenant_id, binding_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "BINDING_NOT_FOUND",
                    "message": "Device binding not found",
                }
            platform = str(row["platform"])
            configured_transport = str(row["push_transport"])
            transport_used = (
                DEGRADED_WAKE_TRANSPORT if degraded else configured_transport
            )
            measured_ms = int((time.perf_counter() - start) * 1000)
            wake_latency_ms = (
                req.reported_latency_ms
                if req.reported_latency_ms is not None
                else measured_ms
            )
            sla_met = wake_latency_ms <= WAKE_SLA_MS
            lock_screen_metadata = {
                "enabled": bool(row["lock_screen_enabled"]),
                "caller_display": req.caller_display,
                "native_ui": (
                    "callkit_incoming_call"
                    if platform == "ios_callkit"
                    else "connectionservice_incoming_call"
                ),
                "high_priority_wake": True,
                "fallback_active": degraded,
            }
            wake_id = f"wk66_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO live_call_f66_wake_events
                    (wake_id, tenant_id, binding_id, call_id, transport_used,
                     wake_latency_ms, sla_met, degraded_mode, lock_screen_metadata_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    wake_id,
                    tenant_id,
                    binding_id,
                    req.call_id,
                    transport_used,
                    wake_latency_ms,
                    1 if sla_met else 0,
                    1 if degraded else 0,
                    json.dumps(lock_screen_metadata, sort_keys=True),
                    now,
                ),
            )
            self._append_ledger_locked(
                conn,
                tenant_id,
                binding_id,
                "binding.wake_dispatched",
                {
                    "wake_id": wake_id,
                    "call_id": req.call_id,
                    "transport_used": transport_used,
                    "wake_latency_ms": wake_latency_ms,
                    "sla_met": sla_met,
                    "degraded_mode": degraded,
                },
            )
            conn.commit()
            return 201, {
                "wake_id": wake_id,
                "binding_id": binding_id,
                "call_id": req.call_id,
                "platform": platform,
                "transport_used": transport_used,
                "wake_latency_ms": wake_latency_ms,
                "sla_threshold_ms": WAKE_SLA_MS,
                "sla_met": sla_met,
                "degraded_mode": degraded,
                "lock_screen_metadata": lock_screen_metadata,
                "created_at": now,
            }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT entry_id, tenant_id, binding_id, event_type, payload_json, prev_hash, entry_hash, hmac_seal, created_at
                FROM live_call_f66_ledger
                WHERE tenant_id = ?
                ORDER BY rowid DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
            return [
                {
                    "entry_id": str(r["entry_id"]),
                    "tenant_id": str(r["tenant_id"]),
                    "binding_id": (
                        str(r["binding_id"]) if r["binding_id"] is not None else None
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


def create_f66_app(
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard,
    seal_secret: bytes | None = None,
) -> FastAPI:
    """Create the R27-F66 Cross-Platform CallKit & ConnectionService FastAPI sub-app."""
    resolved_secret = (
        seal_secret
        if seal_secret is not None
        else require_secret("LIVE_CALL_SEAL_SECRET")
    )
    repo = CallKitRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F66 Cross-Platform CallKit & ConnectionService")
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

    @app.post(f"{API_BASE_PATH}/bindings")
    def create_binding(
        req: CreateBindingRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_binding(
            principal.tenant_id, req, idempotency_key=idempotency_key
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
            200, {**page, "degraded_mode": repo.is_degraded(principal.tenant_id)}
        )

    @app.get(f"{API_BASE_PATH}/bindings/{{binding_id}}")
    def get_binding(binding_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_binding(principal.tenant_id, binding_id)
        if item is None:
            return _json(
                404,
                {"code": "BINDING_NOT_FOUND", "message": "Device binding not found"},
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/bindings/{{binding_id}}")
    def update_binding(
        binding_id: str, req: UpdateBindingRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_binding(principal.tenant_id, binding_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/bindings/{{binding_id}}")
    def delete_binding(binding_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_binding(principal.tenant_id, binding_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/bindings/{{binding_id}}/wake")
    def dispatch_wake(
        binding_id: str, req: WakeDispatchRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.dispatch_wake(principal.tenant_id, binding_id, req)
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
            content=render_callkit_console(principal.tenant_id, API_BASE_PATH),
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
