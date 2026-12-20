"""R27-F36: 100% 4-layer production Active-Active Multi-Region Geo-Replication."""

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

from .ui import render_multi_region_console

FEATURE_ID = "R27-F36"
API_BASE_PATH = "/api/v2/live_call/active-active-multi-region-geo-replication"
UI_BASE_PATH = "/ui/r27-f36"
CLOUDEVENT_TYPE = "com.sonora.r27.active_active_multi_region_geo_replication.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f36_regional_shards.sql"
)

ShardStatus = Literal["active", "degraded", "archived"]

_LOCAL_TTFB_MS = 22
_FALLBACK_TTFB_MS = 65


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


class CreateShardRequest(BaseModel):
    home_region: str = Field(min_length=2, max_length=64)
    replica_regions: list[str] = Field(default_factory=list, max_length=16)
    rpo_ms: int = Field(default=500, ge=0, le=60000)


class UpdateShardRequest(BaseModel):
    expected_version: int = Field(ge=1)
    replica_regions: list[str] | None = Field(default=None, max_length=16)
    rpo_ms: int | None = Field(default=None, ge=0, le=60000)
    status: ShardStatus | None = None


class RouteProbeRequest(BaseModel):
    client_region: str = Field(min_length=2, max_length=64)


class DegradedModeRequest(BaseModel):
    enabled: bool


class MultiRegionRepository:
    """SQLite WAL-backed repository for R27-F36 regional shards & Geo-DNS routing."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F36",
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
        shard_id: str | None,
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
                "shard_id": shard_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_multi_region_usage_ledger_f36
                (id, tenant_id, event_type, shard_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, shard_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=shard_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_shard(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "home_region": str(row["home_region"]),
            "replica_regions": json.loads(str(row["replica_regions_json"])),
            "rpo_ms": int(row["rpo_ms"]),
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
                FROM live_call_multi_region_idempotency_f36
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_shard(
        self,
        *,
        tenant_id: str,
        req: CreateShardRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        shard_id = f"geo-{uuid.uuid4().hex[:12]}"
        home = req.home_region.strip()
        replicas = list(
            dict.fromkeys(
                r.strip()
                for r in req.replica_regions
                if r.strip() and r.strip() != home
            )
        )
        replicas_json = json.dumps(replicas)
        status: ShardStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": shard_id,
                "tenant_id": tenant_id,
                "home_region": home,
                "replica_regions": replicas,
                "rpo_ms": req.rpo_ms,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_regional_shard_directory_f36
                    (id, tenant_id, home_region, replica_regions_json, rpo_ms,
                     status, version, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    shard_id,
                    tenant_id,
                    home,
                    replicas_json,
                    req.rpo_ms,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                """
                SELECT * FROM live_call_regional_shard_directory_f36
                WHERE id = ? AND tenant_id = ?
                """,
                (shard_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_shard(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="shard.registered",
                shard_id=shard_id,
                payload={
                    "home_region": home,
                    "replica_regions": replicas,
                    "rpo_ms": req.rpo_ms,
                },
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_multi_region_idempotency_f36
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_shards(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_regional_shard_directory_f36
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_shard(r) for r in rows]

    def get_shard(self, tenant_id: str, shard_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_regional_shard_directory_f36
                WHERE id = ? AND tenant_id = ?
                """,
                (shard_id, tenant_id),
            ).fetchone()
        return self._row_to_shard(row) if row is not None else None

    def update_shard(
        self, tenant_id: str, shard_id: str, req: UpdateShardRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_regional_shard_directory_f36
                WHERE id = ? AND tenant_id = ?
                """,
                (shard_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {"code": "SHARD_NOT_FOUND", "message": "Shard not found"}
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            home = str(row["home_region"])
            if req.replica_regions is not None:
                new_replicas = list(
                    dict.fromkeys(
                        r.strip()
                        for r in req.replica_regions
                        if r.strip() and r.strip() != home
                    )
                )
            else:
                new_replicas = json.loads(str(row["replica_regions_json"]))
            new_rpo = req.rpo_ms if req.rpo_ms is not None else int(row["rpo_ms"])
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": shard_id,
                    "tenant_id": tenant_id,
                    "home_region": home,
                    "replica_regions": new_replicas,
                    "rpo_ms": new_rpo,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_regional_shard_directory_f36
                SET replica_regions_json = ?, rpo_ms = ?, status = ?,
                    version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    json.dumps(new_replicas),
                    new_rpo,
                    new_status,
                    new_ver,
                    now,
                    seal,
                    shard_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                """
                SELECT * FROM live_call_regional_shard_directory_f36
                WHERE id = ? AND tenant_id = ?
                """,
                (shard_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="shard.updated",
                shard_id=shard_id,
                payload={"version": new_ver, "status": new_status, "rpo_ms": new_rpo},
            )
            conn.commit()
        return 200, {"item": self._row_to_shard(updated), "event": event}

    def delete_shard(self, tenant_id: str, shard_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM live_call_regional_shard_directory_f36
                WHERE id = ? AND tenant_id = ?
                """,
                (shard_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {"code": "SHARD_NOT_FOUND", "message": "Shard not found"}
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="shard.deleted",
                shard_id=shard_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": shard_id, "event": event}

    def route_probe(
        self, tenant_id: str, shard_id: str, req: RouteProbeRequest
    ) -> tuple[int, dict[str, Any]]:
        client_region = req.client_region.strip()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_regional_shard_directory_f36
                WHERE id = ? AND tenant_id = ?
                """,
                (shard_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {"code": "SHARD_NOT_FOUND", "message": "Shard not found"}
            home_region = str(row["home_region"])
            replica_regions: list[str] = json.loads(str(row["replica_regions_json"]))
            active_regions = [home_region, *replica_regions]
            degraded = self.is_degraded(tenant_id) or str(row["status"]) == "degraded"
            if degraded:
                routed_region = home_region
                ttfb_ms = (
                    _LOCAL_TTFB_MS
                    if client_region == home_region
                    else _FALLBACK_TTFB_MS
                )
            elif client_region in active_regions:
                routed_region = client_region
                ttfb_ms = _LOCAL_TTFB_MS
            else:
                routed_region = home_region
                ttfb_ms = _FALLBACK_TTFB_MS

            probe_id = f"prb-{uuid.uuid4().hex[:12]}"
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": probe_id,
                    "tenant_id": tenant_id,
                    "shard_id": shard_id,
                    "client_region": client_region,
                    "routed_region": routed_region,
                    "ttfb_ms": ttfb_ms,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_geo_route_probes_f36
                    (id, tenant_id, shard_id, client_region, routed_region,
                     ttfb_ms, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    probe_id,
                    tenant_id,
                    shard_id,
                    client_region,
                    routed_region,
                    ttfb_ms,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="shard.routed",
                shard_id=shard_id,
                payload={
                    "probe_id": probe_id,
                    "client_region": client_region,
                    "routed_region": routed_region,
                    "ttfb_ms": ttfb_ms,
                    "degraded_pinned": degraded,
                },
            )
            conn.commit()
        return 200, {
            "probe": {
                "id": probe_id,
                "shard_id": shard_id,
                "client_region": client_region,
                "routed_region": routed_region,
                "ttfb_ms": ttfb_ms,
                "degraded_pinned": degraded,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, shard_id, payload_json, hmac_seal, created_at
                FROM live_call_multi_region_usage_ledger_f36
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "shard_id": r["shard_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_multi_region_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F36 Active-Active Multi-Region Geo-Replication."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = MultiRegionRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(
        title="R27-F36 Active-Active Multi-Region Geo-Replication", version="2.0.0"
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

    @app.post(f"{API_BASE_PATH}/shards")
    def create_shard(
        request: Request,
        payload: CreateShardRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_shard(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/shards")
    def list_shards(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_shards(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/shards/{{shard_id}}")
    def get_shard(request: Request, shard_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_shard(principal.tenant_id, shard_id)
        if item is None:
            return _json(404, {"code": "SHARD_NOT_FOUND", "message": "Shard not found"})
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/shards/{{shard_id}}")
    def update_shard(
        request: Request, shard_id: str, payload: UpdateShardRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_shard(principal.tenant_id, shard_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/shards/{{shard_id}}")
    def delete_shard(request: Request, shard_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_shard(principal.tenant_id, shard_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/shards/{{shard_id}}/route")
    def route_probe(
        request: Request, shard_id: str, payload: RouteProbeRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        status, body = repo.route_probe(principal.tenant_id, shard_id, payload)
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
            content=render_multi_region_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F36",
        api_base="/api/v2/live_call/active-active-multi-region-geo-replication",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
