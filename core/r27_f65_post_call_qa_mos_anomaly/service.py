"""R27-F65: 100% 4-layer hardened Automated Post-Call QA & MOS Anomaly."""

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

from .ui import render_post_call_qa_console

FEATURE_ID = "R27-F65"
API_BASE_PATH = "/api/v2/live_call/automated-post-call-qa-mos-anomaly"
UI_BASE_PATH = "/ui/r27-f65"
CLOUDEVENT_TYPE = "com.sonora.r27.automated_post_call_qa_mos_anomaly.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent / "migrations" / "001_live_call_core_f65_qa_mos.sql"
)

AlertChannel = Literal["r07_telemetry", "r21_ticket", "webhook"]
MonitorStatus = Literal["active", "degraded", "archived"]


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


class CreateMonitorRequest(BaseModel):
    monitor_name: str = Field(min_length=1, max_length=128)
    min_mos_threshold: float = Field(default=3.2, ge=1.0, le=5.0)
    max_jitter_ms: float = Field(default=40.0, ge=1.0, le=500.0)
    alert_channel: AlertChannel = "r07_telemetry"


class UpdateMonitorRequest(BaseModel):
    expected_version: int = Field(ge=1)
    min_mos_threshold: float | None = Field(default=None, ge=1.0, le=5.0)
    max_jitter_ms: float | None = Field(default=None, ge=1.0, le=500.0)
    alert_channel: AlertChannel | None = None
    status: MonitorStatus | None = None


class EvaluateCallRequest(BaseModel):
    call_id: str = Field(min_length=1, max_length=128)
    mos_score: float = Field(ge=1.0, le=5.0)
    jitter_ms: float = Field(ge=0.0, le=5000.0)
    rx_packets: int = Field(ge=0)
    tx_packets: int = Field(ge=0)
    silence_ratio: float = Field(default=0.0, ge=0.0, le=1.0)
    vad_energy_active: bool = True
    audio_retained: bool = False


class DegradedModeRequest(BaseModel):
    enabled: bool


class PostCallQaRepository:
    """SQLite WAL-backed repository for R27-F65 Automated Post-Call QA & MOS Anomaly."""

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
        monitor_id: str | None,
        event_type: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        prev_row = conn.execute(
            """
            SELECT entry_hash FROM live_call_f65_ledger
            WHERE tenant_id = ?
            ORDER BY rowid DESC LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        prev_hash = str(prev_row["entry_hash"]) if prev_row else "0" * 64
        entry_id = f"led_f65_{uuid.uuid4().hex[:16]}"
        created_at = _utc_now_iso()
        canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        digest_input = f"{prev_hash}|{entry_id}|{tenant_id}|{event_type}|{canonical_payload}|{created_at}"
        entry_hash = hashlib.sha256(digest_input.encode()).hexdigest()
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "entry_id": entry_id,
                "tenant_id": tenant_id,
                "monitor_id": monitor_id,
                "event_type": event_type,
                "payload_json": canonical_payload,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "created_at": created_at,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_f65_ledger
                (entry_id, tenant_id, monitor_id, event_type, payload_json, prev_hash, entry_hash, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                tenant_id,
                monitor_id,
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
            "monitor_id": monitor_id,
            "event_type": event_type,
            "entry_hash": entry_hash,
            "hmac_seal": seal,
            "created_at": created_at,
        }

    def _row_to_monitor(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "monitor_name": str(row["monitor_name"]),
            "min_mos_threshold": float(row["min_mos_threshold"]),
            "max_jitter_ms": float(row["max_jitter_ms"]),
            "alert_channel": str(row["alert_channel"]),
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
                    "mode": "metrics_only_no_llm_qa" if enabled else "normal",
                },
            )
            conn.commit()
        return enabled

    def is_degraded(self, tenant_id: str) -> bool:
        return self._degraded_tenants.is_degraded(tenant_id)

    def create_monitor(
        self,
        tenant_id: str,
        req: CreateMonitorRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if idempotency_key:
                cached = conn.execute(
                    """
                    SELECT response_status, response_json
                    FROM live_call_f65_idempotency
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if cached is not None:
                    return int(cached["response_status"]), json.loads(
                        str(cached["response_json"])
                    )

            monitor_id = f"m65_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO live_call_f65_monitors
                    (id, tenant_id, monitor_name, min_mos_threshold, max_jitter_ms, alert_channel, status, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 'active', 1, ?, ?)
                """,
                (
                    monitor_id,
                    tenant_id,
                    req.monitor_name,
                    req.min_mos_threshold,
                    req.max_jitter_ms,
                    req.alert_channel,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_f65_monitors WHERE tenant_id = ? AND id = ?",
                (tenant_id, monitor_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_monitor(row)
            self._append_ledger_locked(
                conn,
                tenant_id,
                monitor_id,
                "monitor.created",
                {
                    "monitor_name": req.monitor_name,
                    "min_mos_threshold": req.min_mos_threshold,
                },
            )
            body: dict[str, Any] = {"item": item}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_f65_idempotency
                        (tenant_id, idempotency_key, response_status, response_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
            return 201, body

    def list_monitors(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM live_call_f65_monitors WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
            return [self._row_to_monitor(r) for r in rows]

    def get_monitor(self, tenant_id: str, monitor_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f65_monitors WHERE tenant_id = ? AND id = ?",
                (tenant_id, monitor_id),
            ).fetchone()
            return self._row_to_monitor(row) if row is not None else None

    def update_monitor(
        self, tenant_id: str, monitor_id: str, req: UpdateMonitorRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f65_monitors WHERE tenant_id = ? AND id = ?",
                (tenant_id, monitor_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "MONITOR_NOT_FOUND",
                    "message": "QA monitor not found",
                }
            current_version = int(row["version"])
            if req.expected_version != current_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, got {current_version}",
                }
            new_mos = (
                req.min_mos_threshold
                if req.min_mos_threshold is not None
                else float(row["min_mos_threshold"])
            )
            new_jitter = (
                req.max_jitter_ms
                if req.max_jitter_ms is not None
                else float(row["max_jitter_ms"])
            )
            new_channel = (
                req.alert_channel
                if req.alert_channel is not None
                else str(row["alert_channel"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            now = _utc_now_iso()
            conn.execute(
                """
                UPDATE live_call_f65_monitors
                SET min_mos_threshold = ?, max_jitter_ms = ?, alert_channel = ?, status = ?, version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    new_mos,
                    new_jitter,
                    new_channel,
                    new_status,
                    now,
                    tenant_id,
                    monitor_id,
                    current_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_f65_monitors WHERE tenant_id = ? AND id = ?",
                (tenant_id, monitor_id),
            ).fetchone()
            assert updated is not None
            self._append_ledger_locked(
                conn,
                tenant_id,
                monitor_id,
                "monitor.updated",
                {
                    "version": current_version + 1,
                    "min_mos_threshold": new_mos,
                    "status": new_status,
                },
            )
            conn.commit()
            return 200, {"item": self._row_to_monitor(updated)}

    def delete_monitor(
        self, tenant_id: str, monitor_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_f65_monitors WHERE tenant_id = ? AND id = ?",
                (tenant_id, monitor_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "MONITOR_NOT_FOUND",
                    "message": "QA monitor not found",
                }
            self._append_ledger_locked(
                conn,
                tenant_id,
                None,
                "monitor.deleted",
                {"deleted_monitor_id": monitor_id},
            )
            conn.commit()
            return 200, {"deleted": True, "id": monitor_id}

    def evaluate_call(
        self, tenant_id: str, monitor_id: str, req: EvaluateCallRequest
    ) -> tuple[int, dict[str, Any]]:
        if req.audio_retained:
            return 403, {
                "code": "AUDIO_RETENTION_FORBIDDEN",
                "message": "R27-F65 requires zero audio retention during QA anomaly evaluation",
            }
        degraded = self.is_degraded(tenant_id)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f65_monitors WHERE tenant_id = ? AND id = ?",
                (tenant_id, monitor_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "MONITOR_NOT_FOUND",
                    "message": "QA monitor not found",
                }
            min_mos = float(row["min_mos_threshold"])
            max_jitter = float(row["max_jitter_ms"])
            alert_channel = str(row["alert_channel"])

            anomalies: list[str] = []
            if (req.rx_packets == 0 and req.tx_packets > 0) or (
                req.tx_packets == 0 and req.rx_packets > 0
            ):
                anomalies.append("one_way_audio")
            if req.mos_score < min_mos:
                anomalies.append("mos_below_threshold")
            if req.jitter_ms > max_jitter:
                anomalies.append("jitter_spike")
            if req.silence_ratio >= 0.85 and req.vad_energy_active:
                anomalies.append("silence_anomaly")

            alert_triggered = len(anomalies) > 0
            qa_mode = "metrics_only_no_llm_qa" if degraded else "full_qa_and_metrics"
            eval_id = f"ev65_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO live_call_f65_evaluations
                    (eval_id, tenant_id, monitor_id, call_id, mos_score, jitter_ms, anomalies_json, alert_triggered, qa_mode, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eval_id,
                    tenant_id,
                    monitor_id,
                    req.call_id,
                    req.mos_score,
                    req.jitter_ms,
                    json.dumps(anomalies),
                    1 if alert_triggered else 0,
                    qa_mode,
                    now,
                ),
            )
            self._append_ledger_locked(
                conn,
                tenant_id,
                monitor_id,
                "qa.evaluated",
                {
                    "eval_id": eval_id,
                    "call_id": req.call_id,
                    "anomalies": anomalies,
                    "alert_triggered": alert_triggered,
                    "audio_retained": False,
                },
            )
            conn.commit()
            return 200, {
                "eval_id": eval_id,
                "monitor_id": monitor_id,
                "call_id": req.call_id,
                "mos_score": req.mos_score,
                "jitter_ms": req.jitter_ms,
                "anomalies": anomalies,
                "alert_triggered": alert_triggered,
                "alert_channel": alert_channel if alert_triggered else None,
                "qa_mode": qa_mode,
                "audio_retained": False,
                "degraded_mode": degraded,
            }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT entry_id, tenant_id, monitor_id, event_type, payload_json, prev_hash, entry_hash, hmac_seal, created_at
                FROM live_call_f65_ledger
                WHERE tenant_id = ?
                ORDER BY rowid DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
            return [
                {
                    "entry_id": str(r["entry_id"]),
                    "tenant_id": str(r["tenant_id"]),
                    "monitor_id": str(r["monitor_id"])
                    if r["monitor_id"] is not None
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


def create_post_call_qa_app(
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard,
    seal_secret: bytes | None = None,
) -> FastAPI:
    """Create the R27-F65 Automated Post-Call QA & MOS Anomaly FastAPI sub-app."""
    resolved_secret = (
        seal_secret
        if seal_secret is not None
        else require_secret("LIVE_CALL_SEAL_SECRET")
    )
    repo = PostCallQaRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F65 Automated Post-Call QA & MOS Anomaly")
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

    @app.post(f"{API_BASE_PATH}/monitors")
    def create_monitor(
        req: CreateMonitorRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_monitor(
            principal.tenant_id, req, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/monitors")
    def list_monitors(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_monitors(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200, {**page, "degraded_mode": repo.is_degraded(principal.tenant_id)}
        )

    @app.get(f"{API_BASE_PATH}/monitors/{{monitor_id}}")
    def get_monitor(monitor_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_monitor(principal.tenant_id, monitor_id)
        if item is None:
            return _json(
                404, {"code": "MONITOR_NOT_FOUND", "message": "QA monitor not found"}
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/monitors/{{monitor_id}}")
    def update_monitor(
        monitor_id: str, req: UpdateMonitorRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_monitor(principal.tenant_id, monitor_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/monitors/{{monitor_id}}")
    def delete_monitor(monitor_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_monitor(principal.tenant_id, monitor_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/monitors/{{monitor_id}}/evaluate")
    def evaluate_call(
        monitor_id: str, req: EvaluateCallRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.evaluate_call(principal.tenant_id, monitor_id, req)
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
            content=render_post_call_qa_console(principal.tenant_id, API_BASE_PATH),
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
