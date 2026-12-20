"""R27-F21: 100% 4-layer production Edge Caching, Streaming & Latency Optimization."""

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

from .ui import render_edge_caching_console

FEATURE_ID = "R27-F21"
API_BASE_PATH = "/api/v2/live_call/edge-caching-streaming-latency-optimization"
UI_BASE_PATH = "/ui/r27-f21"
CLOUDEVENT_TYPE = "com.sonora.r27.edge_caching_streaming_latency_optimization.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f21_perf_benchmarks.sql"
)

PolicyStatus = Literal["active", "degraded", "archived"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _compute_payload_sha256(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hashlib.sha256(canonical).hexdigest()


def _compute_latency_reduction_pct(
    baseline_p95_ms: float, observed_p95_ms: float
) -> float:
    if baseline_p95_ms <= 0.0:
        return 0.0
    reduction = ((baseline_p95_ms - observed_p95_ms) / baseline_p95_ms) * 100.0
    return round(max(0.0, reduction), 2)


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


class CreatePolicyRequest(BaseModel):
    policy_name: str = Field(min_length=1, max_length=128)
    ttl_seconds: int = Field(default=60, ge=1, le=86400)
    stale_while_revalidate_sec: int = Field(default=15, ge=0, le=3600)
    singleflight_enabled: bool = True
    baseline_p95_ms: float = Field(default=250.0, gt=0.0)
    target_reduction_pct: float = Field(default=40.0, ge=0.0, le=99.9)


class UpdatePolicyRequest(BaseModel):
    expected_version: int = Field(ge=1)
    policy_name: str | None = Field(default=None, min_length=1, max_length=128)
    status: PolicyStatus | None = None
    ttl_seconds: int | None = Field(default=None, ge=1, le=86400)
    stale_while_revalidate_sec: int | None = Field(default=None, ge=0, le=3600)
    singleflight_enabled: bool | None = None
    baseline_p95_ms: float | None = Field(default=None, gt=0.0)
    target_reduction_pct: float | None = Field(default=None, ge=0.0, le=99.9)


class CoalesceCacheRequest(BaseModel):
    cache_key: str = Field(min_length=1, max_length=256)
    payload: dict[str, Any] = Field(default_factory=dict)
    observed_p95_ms: float = Field(default=50.0, ge=0.0)


class DegradedModeRequest(BaseModel):
    enabled: bool


class EdgeCachingRepository:
    """SQLite WAL-backed repository for R27-F21 edge caching & benchmarks."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F21",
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
        policy_id: str | None,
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
                "policy_id": policy_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_perf_usage_ledger_f21
                (id, tenant_id, event_type, policy_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, policy_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=policy_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_policy(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "policy_name": str(row["policy_name"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "ttl_seconds": int(row["ttl_seconds"]),
            "stale_while_revalidate_sec": int(row["stale_while_revalidate_sec"]),
            "singleflight_enabled": bool(int(row["singleflight_enabled"])),
            "baseline_p95_ms": float(row["baseline_p95_ms"]),
            "target_reduction_pct": float(row["target_reduction_pct"]),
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
                FROM live_call_perf_idempotency_f21
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_policy(
        self,
        *,
        tenant_id: str,
        req: CreatePolicyRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        policy_id = f"pol-{uuid.uuid4().hex[:12]}"
        status: PolicyStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        sf_int = 1 if req.singleflight_enabled else 0
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": policy_id,
                "tenant_id": tenant_id,
                "policy_name": req.policy_name,
                "status": status,
                "version": 1,
                "ttl_seconds": req.ttl_seconds,
                "baseline_p95_ms": req.baseline_p95_ms,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_perf_benchmark_runs_f21
                    (id, tenant_id, policy_name, status, version, ttl_seconds,
                     stale_while_revalidate_sec, singleflight_enabled,
                     baseline_p95_ms, target_reduction_pct, created_at, updated_at,
                     hmac_seal)
                VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    policy_id,
                    tenant_id,
                    req.policy_name,
                    status,
                    req.ttl_seconds,
                    req.stale_while_revalidate_sec,
                    sf_int,
                    req.baseline_p95_ms,
                    req.target_reduction_pct,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_perf_benchmark_runs_f21 WHERE id = ? AND tenant_id = ?",
                (policy_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_policy(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="policy.created",
                policy_id=policy_id,
                payload={
                    "policy_name": req.policy_name,
                    "ttl_seconds": req.ttl_seconds,
                    "singleflight_enabled": req.singleflight_enabled,
                },
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_perf_idempotency_f21
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_policies(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_perf_benchmark_runs_f21
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_policy(r) for r in rows]

    def get_policy(self, tenant_id: str, policy_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_perf_benchmark_runs_f21 WHERE id = ? AND tenant_id = ?",
                (policy_id, tenant_id),
            ).fetchone()
        return self._row_to_policy(row) if row is not None else None

    def update_policy(
        self, tenant_id: str, policy_id: str, req: UpdatePolicyRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_perf_benchmark_runs_f21 WHERE id = ? AND tenant_id = ?",
                (policy_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "POLICY_NOT_FOUND",
                    "message": "Policy not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_name = (
                req.policy_name
                if req.policy_name is not None
                else str(row["policy_name"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ttl = (
                req.ttl_seconds
                if req.ttl_seconds is not None
                else int(row["ttl_seconds"])
            )
            new_swr = (
                req.stale_while_revalidate_sec
                if req.stale_while_revalidate_sec is not None
                else int(row["stale_while_revalidate_sec"])
            )
            new_sf = (
                (1 if req.singleflight_enabled else 0)
                if req.singleflight_enabled is not None
                else int(row["singleflight_enabled"])
            )
            new_baseline = (
                req.baseline_p95_ms
                if req.baseline_p95_ms is not None
                else float(row["baseline_p95_ms"])
            )
            new_target = (
                req.target_reduction_pct
                if req.target_reduction_pct is not None
                else float(row["target_reduction_pct"])
            )
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": policy_id,
                    "tenant_id": tenant_id,
                    "policy_name": new_name,
                    "status": new_status,
                    "version": new_ver,
                    "ttl_seconds": new_ttl,
                    "baseline_p95_ms": new_baseline,
                },
            )
            conn.execute(
                """
                UPDATE live_call_perf_benchmark_runs_f21
                SET policy_name = ?, status = ?, version = ?, ttl_seconds = ?,
                    stale_while_revalidate_sec = ?, singleflight_enabled = ?,
                    baseline_p95_ms = ?, target_reduction_pct = ?,
                    updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_name,
                    new_status,
                    new_ver,
                    new_ttl,
                    new_swr,
                    new_sf,
                    new_baseline,
                    new_target,
                    now,
                    seal,
                    policy_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_perf_benchmark_runs_f21 WHERE id = ? AND tenant_id = ?",
                (policy_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="policy.updated",
                policy_id=policy_id,
                payload={"version": new_ver, "status": new_status},
            )
            conn.commit()
        return 200, {"item": self._row_to_policy(updated), "event": event}

    def delete_policy(
        self, tenant_id: str, policy_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_perf_benchmark_runs_f21 WHERE id = ? AND tenant_id = ?",
                (policy_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "POLICY_NOT_FOUND",
                    "message": "Policy not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="policy.deleted",
                policy_id=policy_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": policy_id, "event": event}

    def coalesce_cache(
        self, tenant_id: str, policy_id: str, req: CoalesceCacheRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            policy_row = conn.execute(
                "SELECT * FROM live_call_perf_benchmark_runs_f21 WHERE id = ? AND tenant_id = ?",
                (policy_id, tenant_id),
            ).fetchone()
            if policy_row is None:
                return 404, {
                    "code": "POLICY_NOT_FOUND",
                    "message": "Policy not found",
                }

            degraded = self.is_degraded(tenant_id) or (
                str(policy_row["status"]) == "degraded"
            )
            baseline_p95_ms = float(policy_row["baseline_p95_ms"])
            ttl_seconds = int(policy_row["ttl_seconds"])
            singleflight_enabled = bool(int(policy_row["singleflight_enabled"]))
            payload_sha256 = _compute_payload_sha256(req.payload)
            payload_json = json.dumps(req.payload, sort_keys=True)
            now_epoch = time.time()
            now_iso = _utc_now_iso()

            if degraded:
                event = self._append_ledger(
                    conn,
                    tenant_id=tenant_id,
                    event_type="cache.bypass_degraded",
                    policy_id=policy_id,
                    payload={
                        "cache_key": req.cache_key,
                        "payload_sha256": payload_sha256,
                        "observed_p95_ms": req.observed_p95_ms,
                    },
                )
                conn.commit()
                return 200, {
                    "entry": {
                        "policy_id": policy_id,
                        "cache_key": req.cache_key,
                        "payload": req.payload,
                        "payload_sha256": payload_sha256,
                        "hit": False,
                        "cache_status": "bypass_degraded",
                        "degraded_mode": True,
                        "hit_count": 0,
                        "singleflight_coalesced": False,
                        "baseline_p95_ms": baseline_p95_ms,
                        "observed_p95_ms": req.observed_p95_ms,
                        "latency_reduction_pct": 0.0,
                    },
                    "event": event,
                }

            existing = conn.execute(
                """
                SELECT * FROM live_call_edge_cache_entries_f21
                WHERE tenant_id = ? AND policy_id = ? AND cache_key = ?
                ORDER BY created_at DESC LIMIT 1
                """,
                (tenant_id, policy_id, req.cache_key),
            ).fetchone()

            if existing is not None and float(existing["expires_at_epoch"]) > now_epoch:
                entry_id = str(existing["id"])
                new_hit_count = int(existing["hit_count"]) + 1
                observed_p95_ms = float(req.observed_p95_ms)
                reduction_pct = _compute_latency_reduction_pct(
                    baseline_p95_ms, observed_p95_ms
                )
                conn.execute(
                    """
                    UPDATE live_call_edge_cache_entries_f21
                    SET hit_count = ?, observed_p95_ms = ?
                    WHERE id = ? AND tenant_id = ?
                    """,
                    (new_hit_count, observed_p95_ms, entry_id, tenant_id),
                )
                event = self._append_ledger(
                    conn,
                    tenant_id=tenant_id,
                    event_type="cache.hit",
                    policy_id=policy_id,
                    payload={
                        "entry_id": entry_id,
                        "cache_key": req.cache_key,
                        "hit_count": new_hit_count,
                        "latency_reduction_pct": reduction_pct,
                    },
                )
                conn.commit()
                return 200, {
                    "entry": {
                        "id": entry_id,
                        "policy_id": policy_id,
                        "cache_key": req.cache_key,
                        "payload": json.loads(str(existing["payload_json"])),
                        "payload_sha256": str(existing["payload_sha256"]),
                        "hit": True,
                        "cache_status": "hit",
                        "degraded_mode": False,
                        "hit_count": new_hit_count,
                        "singleflight_coalesced": singleflight_enabled,
                        "baseline_p95_ms": baseline_p95_ms,
                        "observed_p95_ms": observed_p95_ms,
                        "latency_reduction_pct": reduction_pct,
                        "expires_at_epoch": float(existing["expires_at_epoch"]),
                        "hmac_seal": str(existing["hmac_seal"]),
                    },
                    "event": event,
                }

            # Clean up any expired entry for this key before storing the fresh entry.
            if existing is not None:
                conn.execute(
                    """
                    DELETE FROM live_call_edge_cache_entries_f21
                    WHERE tenant_id = ? AND policy_id = ? AND cache_key = ?
                    """,
                    (tenant_id, policy_id, req.cache_key),
                )

            entry_id = f"cch-{uuid.uuid4().hex[:12]}"
            expires_at_epoch = now_epoch + float(ttl_seconds)
            reduction_pct = _compute_latency_reduction_pct(
                baseline_p95_ms, req.observed_p95_ms
            )
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": entry_id,
                    "tenant_id": tenant_id,
                    "policy_id": policy_id,
                    "cache_key": req.cache_key,
                    "payload_sha256": payload_sha256,
                    "expires_at_epoch": round(expires_at_epoch, 3),
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_edge_cache_entries_f21
                    (id, tenant_id, policy_id, cache_key, payload_json,
                     payload_sha256, hit_count, observed_p95_ms, expires_at_epoch,
                     created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
                """,
                (
                    entry_id,
                    tenant_id,
                    policy_id,
                    req.cache_key,
                    payload_json,
                    payload_sha256,
                    req.observed_p95_ms,
                    expires_at_epoch,
                    now_iso,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="cache.miss_stored",
                policy_id=policy_id,
                payload={
                    "entry_id": entry_id,
                    "cache_key": req.cache_key,
                    "payload_sha256": payload_sha256,
                    "latency_reduction_pct": reduction_pct,
                },
            )
            conn.commit()
        return 201, {
            "entry": {
                "id": entry_id,
                "policy_id": policy_id,
                "cache_key": req.cache_key,
                "payload": req.payload,
                "payload_sha256": payload_sha256,
                "hit": False,
                "cache_status": "miss",
                "degraded_mode": False,
                "hit_count": 0,
                "singleflight_coalesced": singleflight_enabled,
                "baseline_p95_ms": baseline_p95_ms,
                "observed_p95_ms": req.observed_p95_ms,
                "latency_reduction_pct": reduction_pct,
                "expires_at_epoch": expires_at_epoch,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, policy_id, payload_json, hmac_seal, created_at
                FROM live_call_perf_usage_ledger_f21
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "policy_id": r["policy_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_edge_caching_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F21 Edge Caching, Streaming & Latency Optimization."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = EdgeCachingRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(
        title="R27-F21 Edge Caching, Streaming & Latency Optimization",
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

    @app.post(f"{API_BASE_PATH}/policies")
    def create_policy(
        request: Request,
        payload: CreatePolicyRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_policy(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/policies")
    def list_policies(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_policies(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/policies/{{policy_id}}")
    def get_policy(request: Request, policy_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_policy(principal.tenant_id, policy_id)
        if item is None:
            return _json(
                404, {"code": "POLICY_NOT_FOUND", "message": "Policy not found"}
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/policies/{{policy_id}}")
    def update_policy(
        request: Request, policy_id: str, payload: UpdatePolicyRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_policy(principal.tenant_id, policy_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/policies/{{policy_id}}")
    def delete_policy(request: Request, policy_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_policy(principal.tenant_id, policy_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/policies/{{policy_id}}/coalesce")
    def coalesce_cache(
        request: Request, policy_id: str, payload: CoalesceCacheRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        status, body = repo.coalesce_cache(principal.tenant_id, policy_id, payload)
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
            content=render_edge_caching_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F21",
        api_base="/api/v2/live_call/edge-caching-streaming-latency-optimization",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
