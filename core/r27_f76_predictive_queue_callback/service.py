"""R27-F76: 100% 4-layer hardened Predictive Call-Queue Wait-Time & Callback service."""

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

from .ui import render_queue_callback_console

FEATURE_ID = "R27-F76"
FEATURE_SLUG = "predictive-call-queue-wait-time-callback"
API_BASE_PATH = f"/api/v2/live_call/{FEATURE_SLUG}"
UI_BASE_PATH = "/ui/r27-f76"
CLOUDEVENT_TYPE = "com.sonora.r27.predictive_call_queue_wait_time_callback.v1"
LEDGER_TABLE = "f76_usage_ledger"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f76_queue_callback.sql"
)

QueueStatus = Literal["active", "paused", "archived"]

ETA_SLA_ERROR_PCT = 15.0
NORMAL_EFFECTIVE_MODE = "predictive_callback_routing"
DEGRADED_EFFECTIVE_MODE = "ai_resolution_first_fallback"


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def estimate_wait_and_sla(
    queue_depth: int,
    agents_active: int,
    avg_handle_sec: float,
    actual_wait_sec: float | None,
) -> tuple[float, float | None, bool]:
    """Compute queue velocity ETA, optional error %, and <15% ETA error SLA breach."""
    estimated_wait_sec = round(
        (queue_depth / max(agents_active, 1)) * (avg_handle_sec / 6.0), 2
    )
    if actual_wait_sec is None:
        return estimated_wait_sec, None, False
    eta_error_pct = round(
        abs(estimated_wait_sec - actual_wait_sec) / max(actual_wait_sec, 1.0) * 100.0,
        2,
    )
    return estimated_wait_sec, eta_error_pct, eta_error_pct > ETA_SLA_ERROR_PCT


def resolve_spike_mode(
    queue_depth: int, spike_threshold: int, degraded: bool
) -> tuple[bool, str]:
    """Return (ai_resolution_offered, effective_mode) for spike/degraded handling."""
    if queue_depth >= spike_threshold or degraded:
        return True, DEGRADED_EFFECTIVE_MODE
    return False, NORMAL_EFFECTIVE_MODE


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


class CreateQueueRequest(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    queue_depth: int = Field(default=12, ge=0, le=100000)
    agents_active: int = Field(default=4, ge=0, le=10000)
    avg_handle_sec: float = Field(default=180.0, gt=0.0, le=86400.0)
    actual_wait_sec: float | None = Field(default=None, ge=0.0, le=86400.0)
    callback_opt_in: bool = True
    schedule_callback: bool = False
    spike_threshold: int = Field(default=25, ge=1, le=100000)


class UpdateQueueRequest(BaseModel):
    expected_version: int = Field(ge=1)
    name: str | None = Field(default=None, min_length=1, max_length=160)
    queue_depth: int | None = Field(default=None, ge=0, le=100000)
    agents_active: int | None = Field(default=None, ge=0, le=10000)
    avg_handle_sec: float | None = Field(default=None, gt=0.0, le=86400.0)
    actual_wait_sec: float | None = Field(default=None, ge=0.0, le=86400.0)
    callback_opt_in: bool | None = None
    schedule_callback: bool | None = None
    spike_threshold: int | None = Field(default=None, ge=1, le=100000)
    status: QueueStatus | None = None


class RecordCallbackRequest(BaseModel):
    queue_depth: int | None = Field(default=None, ge=0, le=100000)
    agents_active: int | None = Field(default=None, ge=0, le=10000)
    avg_handle_sec: float | None = Field(default=None, gt=0.0, le=86400.0)
    actual_wait_sec: float | None = Field(default=None, ge=0.0, le=86400.0)
    callback_opt_in: bool = True
    schedule_callback: bool = True


class DegradedModeRequest(BaseModel):
    enabled: bool


def _opt_in_required_error() -> tuple[int, dict[str, Any]]:
    return 403, {
        "code": "OPT_IN_CONSENT_REQUIRED",
        "message": (
            "Scheduling a callback requires explicit caller opt-in consent "
            "(callback_opt_in=True)."
        ),
    }


class PredictiveQueueCallbackRepository:
    """SQLite WAL-backed repository for R27-F76 Predictive Call-Queue Wait-Time & Callback."""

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
        session_id: str | None,
        event_type: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        prev_row = conn.execute(
            """
            SELECT entry_hash FROM f76_usage_ledger
            WHERE tenant_id = ?
            ORDER BY rowid DESC LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        prev_hash = str(prev_row["entry_hash"]) if prev_row else "0" * 64
        entry_id = f"led_f76_{uuid.uuid4().hex[:16]}"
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
                "session_id": session_id,
                "event_type": event_type,
                "payload_json": canonical_payload,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "created_at": created_at,
            },
        )
        conn.execute(
            """
            INSERT INTO f76_usage_ledger
                (entry_id, tenant_id, session_id, event_type, payload_json,
                 prev_hash, entry_hash, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                tenant_id,
                session_id,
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
            "session_id": session_id,
            "event_type": event_type,
            "entry_hash": entry_hash,
            "hmac_seal": seal,
            "created_at": created_at,
        }

    def _row_to_queue(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "name": str(row["name"]),
            "queue_depth": int(row["queue_depth"]),
            "agents_active": int(row["agents_active"]),
            "avg_handle_sec": float(row["avg_handle_sec"]),
            "estimated_wait_sec": float(row["estimated_wait_sec"]),
            "actual_wait_sec": (
                float(row["actual_wait_sec"])
                if row["actual_wait_sec"] is not None
                else None
            ),
            "eta_error_pct": (
                float(row["eta_error_pct"])
                if row["eta_error_pct"] is not None
                else None
            ),
            "eta_sla_breached": bool(row["eta_sla_breached"]),
            "callback_opt_in": bool(row["callback_opt_in"]),
            "schedule_callback": bool(row["schedule_callback"]),
            "spike_threshold": int(row["spike_threshold"]),
            "ai_resolution_offered": bool(row["ai_resolution_offered"]),
            "effective_mode": str(row["effective_mode"]),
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

    def create_queue(
        self,
        tenant_id: str,
        req: CreateQueueRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if req.schedule_callback and not req.callback_opt_in:
            return _opt_in_required_error()

        degraded = self.is_degraded(tenant_id)
        estimated_wait_sec, eta_error_pct, eta_sla_breached = estimate_wait_and_sla(
            req.queue_depth,
            req.agents_active,
            req.avg_handle_sec,
            req.actual_wait_sec,
        )
        ai_offered, mode = resolve_spike_mode(
            req.queue_depth, req.spike_threshold, degraded
        )

        with self._lock, self._connect() as conn:
            if idempotency_key:
                cached = conn.execute(
                    """
                    SELECT response_status, response_json
                    FROM f76_idempotency
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if cached is not None:
                    return int(cached["response_status"]), json.loads(
                        str(cached["response_json"])
                    )

            queue_id = f"pq76_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO f76_queues
                    (id, tenant_id, name, queue_depth, agents_active, avg_handle_sec,
                     estimated_wait_sec, actual_wait_sec, eta_error_pct,
                     eta_sla_breached, callback_opt_in, schedule_callback,
                     spike_threshold, ai_resolution_offered, effective_mode,
                     status, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?)
                """,
                (
                    queue_id,
                    tenant_id,
                    req.name,
                    req.queue_depth,
                    req.agents_active,
                    req.avg_handle_sec,
                    estimated_wait_sec,
                    req.actual_wait_sec,
                    eta_error_pct,
                    1 if eta_sla_breached else 0,
                    1 if req.callback_opt_in else 0,
                    1 if req.schedule_callback else 0,
                    req.spike_threshold,
                    1 if ai_offered else 0,
                    mode,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM f76_queues WHERE tenant_id = ? AND id = ?",
                (tenant_id, queue_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_queue(row)
            self._append_ledger_locked(
                conn,
                tenant_id,
                queue_id,
                "queue.created",
                {
                    "name": req.name,
                    "queue_depth": req.queue_depth,
                    "estimated_wait_sec": estimated_wait_sec,
                    "eta_error_pct": eta_error_pct,
                    "eta_sla_breached": eta_sla_breached,
                    "ai_resolution_offered": ai_offered,
                    "effective_mode": mode,
                },
            )
            body: dict[str, Any] = {
                "item": item,
                "degraded_mode": degraded,
                "effective_mode": mode,
            }
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO f76_idempotency
                        (tenant_id, idempotency_key, response_status, response_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
            return 201, body

    def list_queues(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM f76_queues WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
            return [self._row_to_queue(r) for r in rows]

    def get_queue(self, tenant_id: str, queue_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM f76_queues WHERE tenant_id = ? AND id = ?",
                (tenant_id, queue_id),
            ).fetchone()
            return self._row_to_queue(row) if row is not None else None

    def update_queue(
        self, tenant_id: str, queue_id: str, req: UpdateQueueRequest
    ) -> tuple[int, dict[str, Any]]:
        degraded = self.is_degraded(tenant_id)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM f76_queues WHERE tenant_id = ? AND id = ?",
                (tenant_id, queue_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "QUEUE_NOT_FOUND",
                    "message": "Call queue not found",
                }
            current_version = int(row["version"])
            if req.expected_version != current_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, got {current_version}",
                }

            new_opt_in = (
                req.callback_opt_in
                if req.callback_opt_in is not None
                else bool(row["callback_opt_in"])
            )
            new_schedule = (
                req.schedule_callback
                if req.schedule_callback is not None
                else bool(row["schedule_callback"])
            )
            if new_schedule and not new_opt_in:
                return _opt_in_required_error()

            new_name = req.name if req.name is not None else str(row["name"])
            new_depth = (
                req.queue_depth
                if req.queue_depth is not None
                else int(row["queue_depth"])
            )
            new_agents = (
                req.agents_active
                if req.agents_active is not None
                else int(row["agents_active"])
            )
            new_handle = (
                req.avg_handle_sec
                if req.avg_handle_sec is not None
                else float(row["avg_handle_sec"])
            )
            new_actual = (
                req.actual_wait_sec
                if req.actual_wait_sec is not None
                else (
                    float(row["actual_wait_sec"])
                    if row["actual_wait_sec"] is not None
                    else None
                )
            )
            new_threshold = (
                req.spike_threshold
                if req.spike_threshold is not None
                else int(row["spike_threshold"])
            )
            new_status = req.status if req.status is not None else str(row["status"])

            new_eta, new_err_pct, new_sla_breached = estimate_wait_and_sla(
                new_depth, new_agents, new_handle, new_actual
            )
            new_ai_offered, new_mode = resolve_spike_mode(
                new_depth, new_threshold, degraded
            )
            now = _utc_now_iso()

            conn.execute(
                """
                UPDATE f76_queues
                SET name = ?, queue_depth = ?, agents_active = ?, avg_handle_sec = ?,
                    estimated_wait_sec = ?, actual_wait_sec = ?, eta_error_pct = ?,
                    eta_sla_breached = ?, callback_opt_in = ?, schedule_callback = ?,
                    spike_threshold = ?, ai_resolution_offered = ?, effective_mode = ?,
                    status = ?, version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    new_name,
                    new_depth,
                    new_agents,
                    new_handle,
                    new_eta,
                    new_actual,
                    new_err_pct,
                    1 if new_sla_breached else 0,
                    1 if new_opt_in else 0,
                    1 if new_schedule else 0,
                    new_threshold,
                    1 if new_ai_offered else 0,
                    new_mode,
                    new_status,
                    now,
                    tenant_id,
                    queue_id,
                    current_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM f76_queues WHERE tenant_id = ? AND id = ?",
                (tenant_id, queue_id),
            ).fetchone()
            assert updated is not None
            self._append_ledger_locked(
                conn,
                tenant_id,
                queue_id,
                "queue.updated",
                {
                    "version": current_version + 1,
                    "queue_depth": new_depth,
                    "estimated_wait_sec": new_eta,
                    "eta_sla_breached": new_sla_breached,
                    "ai_resolution_offered": new_ai_offered,
                    "effective_mode": new_mode,
                    "status": new_status,
                },
            )
            conn.commit()
            return 200, {
                "item": self._row_to_queue(updated),
                "degraded_mode": degraded,
                "effective_mode": new_mode,
            }

    def delete_queue(self, tenant_id: str, queue_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM f76_queues WHERE tenant_id = ? AND id = ?",
                (tenant_id, queue_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "QUEUE_NOT_FOUND",
                    "message": "Call queue not found",
                }
            self._append_ledger_locked(
                conn,
                tenant_id,
                None,
                "queue.deleted",
                {"deleted_queue_id": queue_id},
            )
            conn.commit()
            return 200, {"deleted": True, "id": queue_id}

    def record_callback(
        self, tenant_id: str, queue_id: str, req: RecordCallbackRequest
    ) -> tuple[int, dict[str, Any]]:
        if req.schedule_callback and not req.callback_opt_in:
            return _opt_in_required_error()

        degraded = self.is_degraded(tenant_id)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM f76_queues WHERE tenant_id = ? AND id = ?",
                (tenant_id, queue_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "QUEUE_NOT_FOUND",
                    "message": "Call queue not found",
                }

            depth = (
                req.queue_depth
                if req.queue_depth is not None
                else int(row["queue_depth"])
            )
            agents = (
                req.agents_active
                if req.agents_active is not None
                else int(row["agents_active"])
            )
            handle = (
                req.avg_handle_sec
                if req.avg_handle_sec is not None
                else float(row["avg_handle_sec"])
            )
            threshold = int(row["spike_threshold"])
            estimated_wait_sec, eta_error_pct, eta_sla_breached = estimate_wait_and_sla(
                depth, agents, handle, req.actual_wait_sec
            )
            ai_offered, mode = resolve_spike_mode(depth, threshold, degraded)
            callback_id = f"cb76_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO f76_callback_events
                    (callback_id, tenant_id, queue_id, queue_depth, agents_active,
                     avg_handle_sec, estimated_wait_sec, actual_wait_sec,
                     eta_error_pct, eta_sla_breached, callback_opt_in,
                     schedule_callback, ai_resolution_offered, effective_mode,
                     degraded_mode, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    callback_id,
                    tenant_id,
                    queue_id,
                    depth,
                    agents,
                    handle,
                    estimated_wait_sec,
                    req.actual_wait_sec,
                    eta_error_pct,
                    1 if eta_sla_breached else 0,
                    1 if req.callback_opt_in else 0,
                    1 if req.schedule_callback else 0,
                    1 if ai_offered else 0,
                    mode,
                    1 if degraded else 0,
                    now,
                ),
            )
            self._append_ledger_locked(
                conn,
                tenant_id,
                queue_id,
                "callback.recorded",
                {
                    "callback_id": callback_id,
                    "estimated_wait_sec": estimated_wait_sec,
                    "eta_error_pct": eta_error_pct,
                    "eta_sla_breached": eta_sla_breached,
                    "callback_opt_in": req.callback_opt_in,
                    "schedule_callback": req.schedule_callback,
                    "ai_resolution_offered": ai_offered,
                    "effective_mode": mode,
                    "degraded_mode": degraded,
                },
            )
            conn.commit()
            return 201, {
                "callback_id": callback_id,
                "queue_id": queue_id,
                "queue_depth": depth,
                "agents_active": agents,
                "avg_handle_sec": handle,
                "estimated_wait_sec": estimated_wait_sec,
                "actual_wait_sec": req.actual_wait_sec,
                "eta_error_pct": eta_error_pct,
                "eta_sla_target_pct": ETA_SLA_ERROR_PCT,
                "eta_sla_breached": eta_sla_breached,
                "callback_opt_in": req.callback_opt_in,
                "schedule_callback": req.schedule_callback,
                "ai_resolution_offered": ai_offered,
                "degraded_mode": degraded,
                "effective_mode": mode,
                "created_at": now,
            }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT entry_id, tenant_id, session_id, event_type, payload_json,
                       prev_hash, entry_hash, hmac_seal, created_at
                FROM f76_usage_ledger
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


def create_f76_app(
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard | None = None,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the R27-F76 Predictive Call-Queue Wait-Time & Callback FastAPI sub-app."""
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

    repo = PredictiveQueueCallbackRepository(resolved_db, resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F76 Predictive Call-Queue Wait-Time & Callback")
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

    @app.post(f"{API_BASE_PATH}/queues")
    def create_queue(
        req: CreateQueueRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_queue(
            principal.tenant_id, req, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/queues")
    def list_queues(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_queues(principal.tenant_id), limit=limit, offset=offset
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

    @app.get(f"{API_BASE_PATH}/queues/{{queue_id}}")
    def get_queue(queue_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_queue(principal.tenant_id, queue_id)
        if item is None:
            return _json(
                404,
                {
                    "code": "QUEUE_NOT_FOUND",
                    "message": "Call queue not found",
                },
            )
        degraded = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                "item": item,
                "degraded_mode": degraded,
                "effective_mode": item["effective_mode"],
            },
        )

    @app.patch(f"{API_BASE_PATH}/queues/{{queue_id}}")
    def update_queue(
        queue_id: str, req: UpdateQueueRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_queue(principal.tenant_id, queue_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/queues/{{queue_id}}")
    def delete_queue(queue_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_queue(principal.tenant_id, queue_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/queues/{{queue_id}}/callbacks")
    def record_callback(
        queue_id: str, req: RecordCallbackRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.record_callback(principal.tenant_id, queue_id, req)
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
                "eta_sla_target_pct": ETA_SLA_ERROR_PCT,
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
            content=render_queue_callback_console(principal.tenant_id, API_BASE_PATH),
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
