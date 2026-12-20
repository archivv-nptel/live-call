"""R27-F64: 100% 4-layer hardened Multi-Tenant Concurrency & Burst Quotas."""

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

from .ui import render_concurrency_quota_console

FEATURE_ID = "R27-F64"
API_BASE_PATH = "/api/v2/live_call/multi-tenant-concurrency-burst-quotas"
UI_BASE_PATH = "/ui/r27-f64"
CLOUDEVENT_TYPE = "com.sonora.r27.multi_tenant_concurrency_burst_quotas.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f64_concurrency_quotas.sql"
)

QosTier = Literal["standard", "priority", "dedicated"]
QuotaStatus = Literal["active", "degraded", "archived"]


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


class CreateQuotaRequest(BaseModel):
    pool_name: str = Field(min_length=1, max_length=128)
    base_limit: int = Field(ge=1, le=10000)
    burst_limit: int = Field(default=0, ge=0, le=5000)
    qos_tier: QosTier = "standard"


class UpdateQuotaRequest(BaseModel):
    expected_version: int = Field(ge=1)
    base_limit: int | None = Field(default=None, ge=1, le=10000)
    burst_limit: int | None = Field(default=None, ge=0, le=5000)
    qos_tier: QosTier | None = None
    status: QuotaStatus | None = None


class AcquireSlotRequest(BaseModel):
    call_id: str = Field(min_length=1, max_length=128)


class DegradedModeRequest(BaseModel):
    enabled: bool


class ConcurrencyQuotaRepository:
    """SQLite WAL-backed repository for R27-F64 Multi-Tenant Concurrency & Burst Quotas."""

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
        quota_id: str | None,
        event_type: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        prev_row = conn.execute(
            """
            SELECT entry_hash FROM live_call_f64_ledger
            WHERE tenant_id = ?
            ORDER BY rowid DESC LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        prev_hash = str(prev_row["entry_hash"]) if prev_row else "0" * 64
        entry_id = f"led_f64_{uuid.uuid4().hex[:16]}"
        created_at = _utc_now_iso()
        canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        digest_input = f"{prev_hash}|{entry_id}|{tenant_id}|{event_type}|{canonical_payload}|{created_at}"
        entry_hash = hashlib.sha256(digest_input.encode()).hexdigest()
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "entry_id": entry_id,
                "tenant_id": tenant_id,
                "quota_id": quota_id,
                "event_type": event_type,
                "payload_json": canonical_payload,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "created_at": created_at,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_f64_ledger
                (entry_id, tenant_id, quota_id, event_type, payload_json, prev_hash, entry_hash, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                tenant_id,
                quota_id,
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
            "quota_id": quota_id,
            "event_type": event_type,
            "entry_hash": entry_hash,
            "hmac_seal": seal,
            "created_at": created_at,
        }

    def _row_to_quota(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "pool_name": str(row["pool_name"]),
            "base_limit": int(row["base_limit"]),
            "burst_limit": int(row["burst_limit"]),
            "active_slots": int(row["active_slots"]),
            "burst_slots_used": int(row["burst_slots_used"]),
            "qos_tier": str(row["qos_tier"]),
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
                    "mode": "strict_base_quota_only" if enabled else "normal",
                },
            )
            conn.commit()
        return enabled

    def is_degraded(self, tenant_id: str) -> bool:
        return self._degraded_tenants.is_degraded(tenant_id)

    def create_quota(
        self,
        tenant_id: str,
        req: CreateQuotaRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if idempotency_key:
                cached = conn.execute(
                    """
                    SELECT response_status, response_json
                    FROM live_call_f64_idempotency
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if cached is not None:
                    return int(cached["response_status"]), json.loads(
                        str(cached["response_json"])
                    )

            quota_id = f"q64_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO live_call_f64_quotas
                    (id, tenant_id, pool_name, base_limit, burst_limit, active_slots, burst_slots_used, qos_tier, status, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 0, 0, ?, 'active', 1, ?, ?)
                """,
                (
                    quota_id,
                    tenant_id,
                    req.pool_name,
                    req.base_limit,
                    req.burst_limit,
                    req.qos_tier,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_f64_quotas WHERE tenant_id = ? AND id = ?",
                (tenant_id, quota_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_quota(row)
            self._append_ledger_locked(
                conn,
                tenant_id,
                quota_id,
                "quota.created",
                {
                    "pool_name": req.pool_name,
                    "base_limit": req.base_limit,
                    "burst_limit": req.burst_limit,
                },
            )
            body: dict[str, Any] = {"item": item}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_f64_idempotency
                        (tenant_id, idempotency_key, response_status, response_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
            return 201, body

    def list_quotas(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM live_call_f64_quotas WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
            return [self._row_to_quota(r) for r in rows]

    def get_quota(self, tenant_id: str, quota_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f64_quotas WHERE tenant_id = ? AND id = ?",
                (tenant_id, quota_id),
            ).fetchone()
            return self._row_to_quota(row) if row is not None else None

    def update_quota(
        self, tenant_id: str, quota_id: str, req: UpdateQuotaRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f64_quotas WHERE tenant_id = ? AND id = ?",
                (tenant_id, quota_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "QUOTA_NOT_FOUND",
                    "message": "Quota pool not found",
                }
            current_version = int(row["version"])
            if req.expected_version != current_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, got {current_version}",
                }
            new_base = (
                req.base_limit if req.base_limit is not None else int(row["base_limit"])
            )
            new_burst = (
                req.burst_limit
                if req.burst_limit is not None
                else int(row["burst_limit"])
            )
            new_qos = req.qos_tier if req.qos_tier is not None else str(row["qos_tier"])
            new_status = req.status if req.status is not None else str(row["status"])
            now = _utc_now_iso()
            conn.execute(
                """
                UPDATE live_call_f64_quotas
                SET base_limit = ?, burst_limit = ?, qos_tier = ?, status = ?, version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    new_base,
                    new_burst,
                    new_qos,
                    new_status,
                    now,
                    tenant_id,
                    quota_id,
                    current_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_f64_quotas WHERE tenant_id = ? AND id = ?",
                (tenant_id, quota_id),
            ).fetchone()
            assert updated is not None
            self._append_ledger_locked(
                conn,
                tenant_id,
                quota_id,
                "quota.updated",
                {
                    "version": current_version + 1,
                    "base_limit": new_base,
                    "status": new_status,
                },
            )
            conn.commit()
            return 200, {"item": self._row_to_quota(updated)}

    def delete_quota(self, tenant_id: str, quota_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_f64_quotas WHERE tenant_id = ? AND id = ?",
                (tenant_id, quota_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "QUOTA_NOT_FOUND",
                    "message": "Quota pool not found",
                }
            self._append_ledger_locked(
                conn,
                tenant_id,
                None,
                "quota.deleted",
                {"deleted_quota_id": quota_id},
            )
            conn.commit()
            return 200, {"deleted": True, "id": quota_id}

    def acquire_slot(
        self, tenant_id: str, quota_id: str, req: AcquireSlotRequest
    ) -> tuple[int, dict[str, Any]]:
        degraded = self.is_degraded(tenant_id)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f64_quotas WHERE tenant_id = ? AND id = ?",
                (tenant_id, quota_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "QUOTA_NOT_FOUND",
                    "message": "Quota pool not found",
                }
            base_limit = int(row["base_limit"])
            burst_limit = 0 if degraded else int(row["burst_limit"])
            active_slots = int(row["active_slots"])
            burst_slots_used = int(row["burst_slots_used"])
            max_total = base_limit + burst_limit

            if active_slots >= max_total:
                self._append_ledger_locked(
                    conn,
                    tenant_id,
                    quota_id,
                    "quota.rejected",
                    {
                        "call_id": req.call_id,
                        "active_slots": active_slots,
                        "max_total": max_total,
                    },
                )
                conn.commit()
                return 429, {
                    "code": "CONCURRENCY_QUOTA_EXCEEDED",
                    "message": "Tenant concurrency and burst quota exhausted",
                    "degraded_mode": degraded,
                }

            is_burst = active_slots >= base_limit
            new_active = active_slots + 1
            new_burst_used = burst_slots_used + (1 if is_burst else 0)
            lease_id = f"lse_f64_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()
            conn.execute(
                """
                UPDATE live_call_f64_quotas
                SET active_slots = ?, burst_slots_used = ?, version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND id = ?
                """,
                (new_active, new_burst_used, now, tenant_id, quota_id),
            )
            conn.execute(
                """
                INSERT INTO live_call_f64_leases
                    (lease_id, tenant_id, quota_id, call_id, is_burst, status, created_at)
                VALUES (?, ?, ?, ?, ?, 'active', ?)
                """,
                (lease_id, tenant_id, quota_id, req.call_id, 1 if is_burst else 0, now),
            )
            self._append_ledger_locked(
                conn,
                tenant_id,
                quota_id,
                "quota.lease_acquired",
                {"lease_id": lease_id, "call_id": req.call_id, "is_burst": is_burst},
            )
            conn.commit()
            return 201, {
                "lease_id": lease_id,
                "quota_id": quota_id,
                "call_id": req.call_id,
                "is_burst": is_burst,
                "active_slots": new_active,
                "base_limit": base_limit,
                "burst_limit": burst_limit,
                "degraded_mode": degraded,
            }

    def release_slot(
        self, tenant_id: str, quota_id: str, lease_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            lease = conn.execute(
                """
                SELECT * FROM live_call_f64_leases
                WHERE tenant_id = ? AND quota_id = ? AND lease_id = ? AND status = 'active'
                """,
                (tenant_id, quota_id, lease_id),
            ).fetchone()
            if lease is None:
                return 404, {
                    "code": "LEASE_NOT_FOUND",
                    "message": "Active lease not found",
                }
            now = _utc_now_iso()
            conn.execute(
                "UPDATE live_call_f64_leases SET status = 'released', released_at = ? WHERE lease_id = ?",
                (now, lease_id),
            )
            conn.execute(
                """
                UPDATE live_call_f64_quotas
                SET active_slots = CASE WHEN active_slots > 0 THEN active_slots - 1 ELSE 0 END,
                    version = version + 1,
                    updated_at = ?
                WHERE tenant_id = ? AND id = ?
                """,
                (now, tenant_id, quota_id),
            )
            self._append_ledger_locked(
                conn,
                tenant_id,
                quota_id,
                "quota.lease_released",
                {"lease_id": lease_id},
            )
            conn.commit()
            return 200, {"released": True, "lease_id": lease_id, "quota_id": quota_id}

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT entry_id, tenant_id, quota_id, event_type, payload_json, prev_hash, entry_hash, hmac_seal, created_at
                FROM live_call_f64_ledger
                WHERE tenant_id = ?
                ORDER BY rowid DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
            return [
                {
                    "entry_id": str(r["entry_id"]),
                    "tenant_id": str(r["tenant_id"]),
                    "quota_id": str(r["quota_id"])
                    if r["quota_id"] is not None
                    else None,
                    "event_type": str(r["event_type"]),
                    "payload": json.loads(str(r["payload_json"])),
                    "prev_hash": str(r["prev_hash"]),
                    "entry_hash": str(r["entry_hash"]),
                    "hmac_seal": str(r["hmac_seal"]),
                    "created_at": str(r["created_at"]),
                }
                for r in rows
            ]


def create_concurrency_quota_app(
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard,
    seal_secret: bytes | None = None,
) -> FastAPI:
    """Create the R27-F64 Multi-Tenant Concurrency & Burst Quotas FastAPI sub-app."""
    resolved_secret = (
        seal_secret
        if seal_secret is not None
        else require_secret("LIVE_CALL_SEAL_SECRET")
    )
    repo = ConcurrencyQuotaRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F64 Multi-Tenant Concurrency & Burst Quotas")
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

    @app.post(f"{API_BASE_PATH}/quotas")
    def create_quota(
        req: CreateQuotaRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_quota(
            principal.tenant_id, req, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/quotas")
    def list_quotas(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_quotas(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200, {**page, "degraded_mode": repo.is_degraded(principal.tenant_id)}
        )

    @app.get(f"{API_BASE_PATH}/quotas/{{quota_id}}")
    def get_quota(quota_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_quota(principal.tenant_id, quota_id)
        if item is None:
            return _json(
                404, {"code": "QUOTA_NOT_FOUND", "message": "Quota pool not found"}
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/quotas/{{quota_id}}")
    def update_quota(
        quota_id: str, req: UpdateQuotaRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_quota(principal.tenant_id, quota_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/quotas/{{quota_id}}")
    def delete_quota(quota_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_quota(principal.tenant_id, quota_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/quotas/{{quota_id}}/acquire")
    def acquire_slot(
        quota_id: str, req: AcquireSlotRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.acquire_slot(principal.tenant_id, quota_id, req)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/quotas/{{quota_id}}/leases/{{lease_id}}/release")
    def release_slot(quota_id: str, lease_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.release_slot(principal.tenant_id, quota_id, lease_id)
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
            content=render_concurrency_quota_console(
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
        seal_secret=resolved_secret,
    )
    return app
