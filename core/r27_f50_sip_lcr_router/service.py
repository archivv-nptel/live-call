"""R27-F50: 100% 4-layer production Dynamic SIP Trunk Least-Cost Router."""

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

from .ui import render_sip_lcr_router_console

FEATURE_ID = "R27-F50"
API_BASE_PATH = "/api/v2/live_call/dynamic-sip-trunk-least-cost-router"
UI_BASE_PATH = "/ui/r27-f50"
CLOUDEVENT_TYPE = "com.sonora.r27.dynamic_sip_trunk_least_cost_router.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f50_sip_lcr.sql"
)

TrunkStatus = Literal["active", "degraded", "archived"]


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


class CreateTrunkRequest(BaseModel):
    carrier_name: str = Field(min_length=2, max_length=128)
    country_prefix: str = Field(min_length=2, max_length=8)
    rate_per_min_micros: int = Field(ge=100, le=10_000_000)
    mos_score: float = Field(default=4.3, ge=1.0, le=5.0)


class UpdateTrunkRequest(BaseModel):
    expected_version: int = Field(ge=1)
    rate_per_min_micros: int | None = Field(default=None, ge=100, le=10_000_000)
    mos_score: float | None = Field(default=None, ge=1.0, le=5.0)
    quarantined: bool | None = None
    status: TrunkStatus | None = None


class RouteCallRequest(BaseModel):
    dest_prefix: str = Field(min_length=2, max_length=8)
    min_mos: float = Field(default=3.8, ge=1.0, le=5.0)


class DegradedModeRequest(BaseModel):
    enabled: bool


class SIPLCRRouterRepository:
    """SQLite WAL-backed repository for R27-F50 dynamic SIP trunk LCR."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F50",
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
        trunk_id: str | None,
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
                "trunk_id": trunk_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_sip_lcr_usage_ledger_f50
                (id, tenant_id, event_type, trunk_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, trunk_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=trunk_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_trunk(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "carrier_name": str(row["carrier_name"]),
            "country_prefix": str(row["country_prefix"]),
            "rate_per_min_micros": int(row["rate_per_min_micros"]),
            "mos_score": float(row["mos_score"]),
            "quarantined": bool(int(row["quarantined"])),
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
                FROM live_call_sip_lcr_idempotency_f50
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_trunk(
        self,
        *,
        tenant_id: str,
        req: CreateTrunkRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if not req.country_prefix.startswith("+"):
            return 400, {
                "code": "INVALID_PREFIX",
                "message": "country_prefix must start with '+'",
            }
        now = _utc_now_iso()
        trunk_id = f"lcr-{uuid.uuid4().hex[:12]}"
        auto_quarantine = 1 if req.mos_score < 3.2 else 0
        status: TrunkStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": trunk_id,
                "tenant_id": tenant_id,
                "carrier_name": req.carrier_name,
                "country_prefix": req.country_prefix,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_sip_lcr_trunks_f50
                    (id, tenant_id, carrier_name, country_prefix, rate_per_min_micros,
                     mos_score, quarantined, status, version, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    trunk_id,
                    tenant_id,
                    req.carrier_name,
                    req.country_prefix,
                    req.rate_per_min_micros,
                    req.mos_score,
                    auto_quarantine,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_sip_lcr_trunks_f50 WHERE id = ? AND tenant_id = ?",
                (trunk_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_trunk(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="lcr_trunk.created",
                trunk_id=trunk_id,
                payload={
                    "carrier_name": req.carrier_name,
                    "quarantined": bool(auto_quarantine),
                },
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_sip_lcr_idempotency_f50
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_trunks(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_sip_lcr_trunks_f50
                WHERE tenant_id = ? ORDER BY rate_per_min_micros ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_trunk(r) for r in rows]

    def get_trunk(self, tenant_id: str, trunk_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_sip_lcr_trunks_f50 WHERE id = ? AND tenant_id = ?",
                (trunk_id, tenant_id),
            ).fetchone()
        return self._row_to_trunk(row) if row is not None else None

    def update_trunk(
        self, tenant_id: str, trunk_id: str, req: UpdateTrunkRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_sip_lcr_trunks_f50 WHERE id = ? AND tenant_id = ?",
                (trunk_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "TRUNK_NOT_FOUND",
                    "message": "SIP LCR trunk not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_rate = (
                req.rate_per_min_micros
                if req.rate_per_min_micros is not None
                else int(row["rate_per_min_micros"])
            )
            new_mos = (
                req.mos_score if req.mos_score is not None else float(row["mos_score"])
            )
            new_q = (
                1
                if (req.quarantined is True or new_mos < 3.2)
                else (0 if req.quarantined is False else int(row["quarantined"]))
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": trunk_id,
                    "tenant_id": tenant_id,
                    "carrier_name": str(row["carrier_name"]),
                    "rate_per_min_micros": new_rate,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_sip_lcr_trunks_f50
                SET rate_per_min_micros = ?, mos_score = ?, quarantined = ?, status = ?,
                    version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_rate,
                    new_mos,
                    new_q,
                    new_status,
                    new_ver,
                    now,
                    seal,
                    trunk_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_sip_lcr_trunks_f50 WHERE id = ? AND tenant_id = ?",
                (trunk_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="lcr_trunk.updated",
                trunk_id=trunk_id,
                payload={
                    "version": new_ver,
                    "rate_per_min_micros": new_rate,
                    "quarantined": bool(new_q),
                },
            )
            conn.commit()
        return 200, {"item": self._row_to_trunk(updated), "event": event}

    def delete_trunk(self, tenant_id: str, trunk_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_sip_lcr_trunks_f50 WHERE id = ? AND tenant_id = ?",
                (trunk_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "TRUNK_NOT_FOUND",
                    "message": "SIP LCR trunk not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="lcr_trunk.deleted",
                trunk_id=trunk_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": trunk_id, "event": event}

    def route_call(
        self, tenant_id: str, req: RouteCallRequest
    ) -> tuple[int, dict[str, Any]]:
        degraded = self.is_degraded(tenant_id)
        order_clause = (
            "mos_score DESC, rate_per_min_micros ASC"
            if degraded
            else "rate_per_min_micros ASC, mos_score DESC"
        )
        routing_mode = "mos_priority_degraded" if degraded else "least_cost_mos_healthy"
        with self._lock, self._connect() as conn:
            row = conn.execute(
                f"""
                SELECT * FROM live_call_sip_lcr_trunks_f50
                WHERE tenant_id = ? AND country_prefix = ?
                  AND quarantined = 0 AND status != 'archived' AND mos_score >= ?
                ORDER BY {order_clause}
                LIMIT 1
                """,
                (tenant_id, req.dest_prefix, req.min_mos),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "NO_HEALTHY_CARRIER",
                    "message": "No unquarantined healthy carrier trunk satisfies prefix and min_mos",
                }
            decision_id = f"dec-{uuid.uuid4().hex[:12]}"
            now = _utc_now_iso()
            trunk_id = str(row["id"])
            rate = int(row["rate_per_min_micros"])
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": decision_id,
                    "tenant_id": tenant_id,
                    "selected_trunk_id": trunk_id,
                    "routing_mode": routing_mode,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_sip_lcr_decisions_f50
                    (id, tenant_id, selected_trunk_id, dest_prefix, routing_mode,
                     effective_rate_micros, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    decision_id,
                    tenant_id,
                    trunk_id,
                    req.dest_prefix,
                    routing_mode,
                    rate,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="lcr_route.selected",
                trunk_id=trunk_id,
                payload={
                    "decision_id": decision_id,
                    "routing_mode": routing_mode,
                    "rate": rate,
                },
            )
            conn.commit()
        return 201, {
            "decision": {
                "id": decision_id,
                "selected_trunk_id": trunk_id,
                "carrier_name": str(row["carrier_name"]),
                "effective_rate_micros": rate,
                "mos_score": float(row["mos_score"]),
                "routing_mode": routing_mode,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, trunk_id, payload_json, hmac_seal, created_at
                FROM live_call_sip_lcr_usage_ledger_f50
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "trunk_id": r["trunk_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_sip_lcr_router_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F50 Dynamic SIP Trunk Least-Cost Router."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = SIPLCRRouterRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F50 Dynamic SIP Trunk Least-Cost Router", version="2.0.0")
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

    @app.post(f"{API_BASE_PATH}/trunks")
    def create_trunk(
        request: Request,
        payload: CreateTrunkRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_trunk(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/trunks")
    def list_trunks(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_trunks(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/trunks/{{trunk_id}}")
    def get_trunk(request: Request, trunk_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_trunk(principal.tenant_id, trunk_id)
        if item is None:
            return _json(
                404, {"code": "TRUNK_NOT_FOUND", "message": "SIP LCR trunk not found"}
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/trunks/{{trunk_id}}")
    def update_trunk(
        request: Request, trunk_id: str, payload: UpdateTrunkRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_trunk(principal.tenant_id, trunk_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/trunks/{{trunk_id}}")
    def delete_trunk(request: Request, trunk_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_trunk(principal.tenant_id, trunk_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/route")
    def route_call(request: Request, payload: RouteCallRequest) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.route_call(principal.tenant_id, payload)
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
            content=render_sip_lcr_router_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F50",
        api_base="/api/v2/live_call/dynamic-sip-trunk-least-cost-router",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
