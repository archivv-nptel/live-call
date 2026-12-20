"""R27-F20: 100% 4-layer production Stripe/Usage Metering & Self-Serve Billing."""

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

from .ui import render_billing_metering_console

FEATURE_ID = "R27-F20"
API_BASE_PATH = "/api/v2/live_call/stripe-usage-metering-self-serve-billing"
UI_BASE_PATH = "/ui/r27-f20"
CLOUDEVENT_TYPE = "com.sonora.r27.stripe_usage_metering_self_serve_billing.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f20_billing.sql"
)

PlanCode = Literal["free", "pro", "team", "enterprise"]
EntitlementStatus = Literal["active", "degraded", "archived"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _current_window_key() -> str:
    return datetime.now(UTC).strftime("%Y-%m")


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def verify_stripe_webhook_signature(
    secret: bytes, payload_bytes: bytes, signature_hex: str
) -> bool:
    """Verify HMAC-SHA256 webhook signature in constant time."""
    expected = hmac.new(secret, payload_bytes, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_hex)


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


class CreateEntitlementRequest(BaseModel):
    plan_code: PlanCode = "pro"
    monthly_minute_quota: int = Field(default=1000, ge=1, le=10_000_000)
    overage_cents_per_min: int = Field(default=5, ge=0, le=10000)
    stripe_customer_ref: str = Field(min_length=3, max_length=128)


class UpdateEntitlementRequest(BaseModel):
    expected_version: int = Field(ge=1)
    plan_code: PlanCode | None = None
    status: EntitlementStatus | None = None
    monthly_minute_quota: int | None = Field(default=None, ge=1, le=10_000_000)
    overage_cents_per_min: int | None = Field(default=None, ge=0, le=10000)


class MeterUsageRequest(BaseModel):
    call_id: str = Field(min_length=1, max_length=128)
    minutes_billed: int = Field(ge=1, le=100_000)


class DegradedModeRequest(BaseModel):
    enabled: bool


class BillingMeteringRepository:
    """SQLite WAL-backed repository for R27-F20 billing entitlements & usage metering."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F20",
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
        entitlement_id: str | None,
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
                "entitlement_id": entitlement_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_billing_usage_ledger_f20
                (id, tenant_id, event_type, entitlement_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, entitlement_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=entitlement_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_entitlement(self, row: sqlite3.Row) -> dict[str, Any]:
        quota = int(row["monthly_minute_quota"])
        used = int(row["used_minutes"])
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "plan_code": str(row["plan_code"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "monthly_minute_quota": quota,
            "used_minutes": used,
            "remaining_minutes": max(0, quota - used),
            "overage_cents_per_min": int(row["overage_cents_per_min"]),
            "stripe_customer_ref": str(row["stripe_customer_ref"]),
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
                FROM live_call_billing_idempotency_f20
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_entitlement(
        self,
        *,
        tenant_id: str,
        req: CreateEntitlementRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        ent_id = f"ent-{uuid.uuid4().hex[:12]}"
        status: EntitlementStatus = (
            "degraded" if self.is_degraded(tenant_id) else "active"
        )
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": ent_id,
                "tenant_id": tenant_id,
                "plan_code": req.plan_code,
                "status": status,
                "version": 1,
                "monthly_minute_quota": req.monthly_minute_quota,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_billing_entitlements_f20
                    (id, tenant_id, plan_code, status, version, monthly_minute_quota,
                     used_minutes, overage_cents_per_min, stripe_customer_ref,
                     created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, 1, ?, 0, ?, ?, ?, ?, ?)
                """,
                (
                    ent_id,
                    tenant_id,
                    req.plan_code,
                    status,
                    req.monthly_minute_quota,
                    req.overage_cents_per_min,
                    req.stripe_customer_ref,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_billing_entitlements_f20 WHERE id = ? AND tenant_id = ?",
                (ent_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_entitlement(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="entitlement.created",
                entitlement_id=ent_id,
                payload={"plan_code": req.plan_code, "quota": req.monthly_minute_quota},
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_billing_idempotency_f20
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_entitlements(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_billing_entitlements_f20
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_entitlement(r) for r in rows]

    def get_entitlement(
        self, tenant_id: str, entitlement_id: str
    ) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_billing_entitlements_f20 WHERE id = ? AND tenant_id = ?",
                (entitlement_id, tenant_id),
            ).fetchone()
        return self._row_to_entitlement(row) if row is not None else None

    def update_entitlement(
        self, tenant_id: str, entitlement_id: str, req: UpdateEntitlementRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_billing_entitlements_f20 WHERE id = ? AND tenant_id = ?",
                (entitlement_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "ENTITLEMENT_NOT_FOUND",
                    "message": "Entitlement not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_plan = (
                req.plan_code if req.plan_code is not None else str(row["plan_code"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_quota = (
                req.monthly_minute_quota
                if req.monthly_minute_quota is not None
                else int(row["monthly_minute_quota"])
            )
            new_overage = (
                req.overage_cents_per_min
                if req.overage_cents_per_min is not None
                else int(row["overage_cents_per_min"])
            )
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": entitlement_id,
                    "tenant_id": tenant_id,
                    "plan_code": new_plan,
                    "status": new_status,
                    "version": new_ver,
                    "monthly_minute_quota": new_quota,
                },
            )
            conn.execute(
                """
                UPDATE live_call_billing_entitlements_f20
                SET plan_code = ?, status = ?, version = ?, monthly_minute_quota = ?,
                    overage_cents_per_min = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_plan,
                    new_status,
                    new_ver,
                    new_quota,
                    new_overage,
                    now,
                    seal,
                    entitlement_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_billing_entitlements_f20 WHERE id = ? AND tenant_id = ?",
                (entitlement_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="entitlement.updated",
                entitlement_id=entitlement_id,
                payload={"version": new_ver, "plan_code": new_plan},
            )
            conn.commit()
        return 200, {"item": self._row_to_entitlement(updated), "event": event}

    def delete_entitlement(
        self, tenant_id: str, entitlement_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_billing_entitlements_f20 WHERE id = ? AND tenant_id = ?",
                (entitlement_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "ENTITLEMENT_NOT_FOUND",
                    "message": "Entitlement not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="entitlement.deleted",
                entitlement_id=entitlement_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": entitlement_id, "event": event}

    def meter_usage(
        self, tenant_id: str, entitlement_id: str, req: MeterUsageRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_billing_entitlements_f20 WHERE id = ? AND tenant_id = ?",
                (entitlement_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "ENTITLEMENT_NOT_FOUND",
                    "message": "Entitlement not found",
                }
            degraded = self.is_degraded(tenant_id)
            plan_code = str(row["plan_code"])
            quota = int(row["monthly_minute_quota"])
            used_before = int(row["used_minutes"])
            overage_rate = int(row["overage_cents_per_min"])
            used_after = used_before + req.minutes_billed

            # Free plan blocks hard overage unless in degraded grace-window mode
            if plan_code == "free" and used_after > quota and not degraded:
                return 403, {
                    "code": "QUOTA_EXCEEDED",
                    "message": "Free plan monthly minute quota exceeded",
                }

            prev_overage = max(0, used_before - quota)
            new_overage = max(0, used_after - quota)
            incremental_overage = new_overage - prev_overage
            charge_cents = 0 if degraded else incremental_overage * overage_rate

            now = _utc_now_iso()
            window_key = _current_window_key()
            usage_id = f"usg-{uuid.uuid4().hex[:12]}"
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": usage_id,
                    "tenant_id": tenant_id,
                    "entitlement_id": entitlement_id,
                    "call_id": req.call_id,
                    "minutes_billed": req.minutes_billed,
                    "charge_cents": charge_cents,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_billing_usage_events_f20
                    (id, tenant_id, entitlement_id, call_id, minutes_billed,
                     overage_minutes, charge_cents, window_key, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    usage_id,
                    tenant_id,
                    entitlement_id,
                    req.call_id,
                    req.minutes_billed,
                    incremental_overage,
                    charge_cents,
                    window_key,
                    now,
                    seal,
                ),
            )
            conn.execute(
                """
                UPDATE live_call_billing_entitlements_f20
                SET used_minutes = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ?
                """,
                (used_after, now, entitlement_id, tenant_id),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="usage.metered",
                entitlement_id=entitlement_id,
                payload={
                    "usage_id": usage_id,
                    "minutes_billed": req.minutes_billed,
                    "overage_minutes": incremental_overage,
                    "charge_cents": charge_cents,
                },
            )
            conn.commit()
        return 201, {
            "usage": {
                "id": usage_id,
                "entitlement_id": entitlement_id,
                "call_id": req.call_id,
                "minutes_billed": req.minutes_billed,
                "overage_minutes": incremental_overage,
                "charge_cents": charge_cents,
                "used_minutes_total": used_after,
                "window_key": window_key,
                "grace_degraded": degraded,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, entitlement_id, payload_json, hmac_seal, created_at
                FROM live_call_billing_usage_ledger_f20
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "entitlement_id": r["entitlement_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_billing_metering_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F20 Stripe/Usage Metering & Self-Serve Billing."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = BillingMeteringRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F20 Billing & Metering", version="2.0.0")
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

    @app.post(f"{API_BASE_PATH}/entitlements")
    def create_entitlement(
        request: Request,
        payload: CreateEntitlementRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_entitlement(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/entitlements")
    def list_entitlements(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_entitlements(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/entitlements/{{entitlement_id}}")
    def get_entitlement(request: Request, entitlement_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_entitlement(principal.tenant_id, entitlement_id)
        if item is None:
            return _json(
                404,
                {"code": "ENTITLEMENT_NOT_FOUND", "message": "Entitlement not found"},
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/entitlements/{{entitlement_id}}")
    def update_entitlement(
        request: Request, entitlement_id: str, payload: UpdateEntitlementRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_entitlement(
            principal.tenant_id, entitlement_id, payload
        )
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/entitlements/{{entitlement_id}}")
    def delete_entitlement(request: Request, entitlement_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_entitlement(principal.tenant_id, entitlement_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/entitlements/{{entitlement_id}}/usage")
    def meter_usage(
        request: Request, entitlement_id: str, payload: MeterUsageRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.meter_usage(principal.tenant_id, entitlement_id, payload)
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
            content=render_billing_metering_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F20",
        api_base="/api/v2/live_call/stripe-usage-metering-self-serve-billing",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
