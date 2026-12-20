"""R27-F37: 100% 4-layer production Cross-Org Federated Sharing & Data Marketplace."""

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

from .ui import render_federation_console

FEATURE_ID = "R27-F37"
API_BASE_PATH = "/api/v2/live_call/cross-org-federated-sharing-data-marketplace"
UI_BASE_PATH = "/ui/r27-f37"
CLOUDEVENT_TYPE = "com.sonora.r27.cross_org_federated_sharing_data_marketplace.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f37_federation_links.sql"
)

LinkStatus = Literal["active", "degraded", "archived"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _normalize_scopes(scopes: list[str]) -> list[str]:
    return sorted({s.strip() for s in scopes if s.strip()})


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


class CreateLinkRequest(BaseModel):
    partner_org_id: str = Field(min_length=1, max_length=128)
    offered_scopes: list[str] = Field(min_length=1)


class UpdateLinkRequest(BaseModel):
    expected_version: int = Field(ge=1)
    offered_scopes: list[str] | None = Field(default=None, min_length=1)
    status: LinkStatus | None = None


class HandshakeRequest(BaseModel):
    requested_scopes: list[str] = Field(min_length=1)


class DegradedModeRequest(BaseModel):
    enabled: bool


class FederationRepository:
    """SQLite WAL-backed repository for R27-F37 federation links & capability handshakes."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F37",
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
        link_id: str | None,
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
                "link_id": link_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_federation_usage_ledger_f37
                (id, tenant_id, event_type, link_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, link_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=link_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_link(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "partner_org_id": str(row["partner_org_id"]),
            "offered_scopes": json.loads(str(row["offered_scopes_json"])),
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
                FROM live_call_federation_idempotency_f37
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_link(
        self,
        *,
        tenant_id: str,
        req: CreateLinkRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        offered = _normalize_scopes(req.offered_scopes)
        if not offered:
            return 400, {
                "code": "INVALID_OFFERED_SCOPES",
                "message": "offered_scopes must contain at least one non-empty scope",
            }
        now = _utc_now_iso()
        link_id = f"fed-{uuid.uuid4().hex[:12]}"
        offered_json = json.dumps(offered)
        status: LinkStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": link_id,
                "tenant_id": tenant_id,
                "partner_org_id": req.partner_org_id,
                "offered_scopes": offered,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_ecosystem_federation_links_f37
                    (id, tenant_id, partner_org_id, offered_scopes_json,
                     status, version, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    link_id,
                    tenant_id,
                    req.partner_org_id,
                    offered_json,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_ecosystem_federation_links_f37 WHERE id = ? AND tenant_id = ?",
                (link_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_link(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="link.created",
                link_id=link_id,
                payload={
                    "partner_org_id": req.partner_org_id,
                    "offered_scopes": offered,
                },
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_federation_idempotency_f37
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_links(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_ecosystem_federation_links_f37
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_link(r) for r in rows]

    def get_link(self, tenant_id: str, link_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_ecosystem_federation_links_f37 WHERE id = ? AND tenant_id = ?",
                (link_id, tenant_id),
            ).fetchone()
        return self._row_to_link(row) if row is not None else None

    def update_link(
        self, tenant_id: str, link_id: str, req: UpdateLinkRequest
    ) -> tuple[int, dict[str, Any]]:
        new_offered: list[str] | None = None
        if req.offered_scopes is not None:
            new_offered = _normalize_scopes(req.offered_scopes)
            if not new_offered:
                return 400, {
                    "code": "INVALID_OFFERED_SCOPES",
                    "message": "offered_scopes must contain at least one non-empty scope",
                }
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_ecosystem_federation_links_f37 WHERE id = ? AND tenant_id = ?",
                (link_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {"code": "LINK_NOT_FOUND", "message": "Link not found"}
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            final_offered = (
                new_offered
                if new_offered is not None
                else json.loads(str(row["offered_scopes_json"]))
            )
            final_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": link_id,
                    "tenant_id": tenant_id,
                    "partner_org_id": str(row["partner_org_id"]),
                    "offered_scopes": final_offered,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_ecosystem_federation_links_f37
                SET offered_scopes_json = ?, status = ?, version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    json.dumps(final_offered),
                    final_status,
                    new_ver,
                    now,
                    seal,
                    link_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_ecosystem_federation_links_f37 WHERE id = ? AND tenant_id = ?",
                (link_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="link.updated",
                link_id=link_id,
                payload={"version": new_ver, "status": final_status},
            )
            conn.commit()
        return 200, {"item": self._row_to_link(updated), "event": event}

    def delete_link(self, tenant_id: str, link_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_ecosystem_federation_links_f37 WHERE id = ? AND tenant_id = ?",
                (link_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {"code": "LINK_NOT_FOUND", "message": "Link not found"}
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="link.revoked",
                link_id=link_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": link_id, "event": event}

    def handshake(
        self, tenant_id: str, link_id: str, req: HandshakeRequest
    ) -> tuple[int, dict[str, Any]]:
        started = time.perf_counter()
        requested = _normalize_scopes(req.requested_scopes)
        if not requested:
            return 400, {
                "code": "INVALID_REQUESTED_SCOPES",
                "message": "requested_scopes must contain at least one non-empty scope",
            }
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_ecosystem_federation_links_f37 WHERE id = ? AND tenant_id = ?",
                (link_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {"code": "LINK_NOT_FOUND", "message": "Link not found"}
            if self.is_degraded(tenant_id) or str(row["status"]) == "degraded":
                return 409, {
                    "code": "FEDERATION_DEGRADED",
                    "message": "Federation is in degraded mode; new handshakes are blocked",
                }
            offered = set(json.loads(str(row["offered_scopes_json"])))
            negotiated = sorted(offered.intersection(requested))
            if not negotiated:
                return 403, {
                    "code": "NO_OVERLAPPING_SCOPES",
                    "message": "No overlapping scopes between offered and requested sets",
                }
            handshake_id = f"hs-{uuid.uuid4().hex[:12]}"
            now = _utc_now_iso()
            latency_ms = max(0, int((time.perf_counter() - started) * 1000))
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": handshake_id,
                    "tenant_id": tenant_id,
                    "link_id": link_id,
                    "requested_scopes": requested,
                    "negotiated_scopes": negotiated,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_federation_handshakes_f37
                    (id, tenant_id, link_id, requested_scopes_json,
                     negotiated_scopes_json, latency_ms, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    handshake_id,
                    tenant_id,
                    link_id,
                    json.dumps(requested),
                    json.dumps(negotiated),
                    latency_ms,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="handshake.negotiated",
                link_id=link_id,
                payload={
                    "handshake_id": handshake_id,
                    "negotiated_scopes": negotiated,
                    "latency_ms": latency_ms,
                },
            )
            conn.commit()
        return 201, {
            "handshake": {
                "id": handshake_id,
                "link_id": link_id,
                "requested_scopes": requested,
                "negotiated_scopes": negotiated,
                "latency_ms": latency_ms,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, link_id, payload_json, hmac_seal, created_at
                FROM live_call_federation_usage_ledger_f37
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "link_id": r["link_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_federation_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F37 Cross-Org Federated Sharing & Data Marketplace."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = FederationRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(
        title="R27-F37 Cross-Org Federated Sharing & Data Marketplace",
        version="2.0.0",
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

    @app.post(f"{API_BASE_PATH}/links")
    def create_link(
        request: Request,
        payload: CreateLinkRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_link(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/links")
    def list_links(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_links(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/links/{{link_id}}")
    def get_link(request: Request, link_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_link(principal.tenant_id, link_id)
        if item is None:
            return _json(404, {"code": "LINK_NOT_FOUND", "message": "Link not found"})
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/links/{{link_id}}")
    def update_link(
        request: Request, link_id: str, payload: UpdateLinkRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_link(principal.tenant_id, link_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/links/{{link_id}}")
    def delete_link(request: Request, link_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_link(principal.tenant_id, link_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/links/{{link_id}}/handshake")
    def negotiate_handshake(
        request: Request, link_id: str, payload: HandshakeRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        status, body = repo.handshake(principal.tenant_id, link_id, payload)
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
            content=render_federation_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F37",
        api_base="/api/v2/live_call/cross-org-federated-sharing-data-marketplace",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
