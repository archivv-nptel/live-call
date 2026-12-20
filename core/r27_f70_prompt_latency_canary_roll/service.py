"""R27-F70: 100% 4-layer hardened Voice-Agent Prompt & Latency Canary Roll."""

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

from .ui import render_canary_rollout_console

FEATURE_ID = "R27-F70"
API_BASE_PATH = "/api/v2/live_call/voice-agent-prompt-latency-canary-roll"
UI_BASE_PATH = "/ui/r27-f70"
CLOUDEVENT_TYPE = "com.sonora.r27.voice_agent_prompt_latency_canary_roll.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f70_canary_roll.sql"
)

RolloutStatus = Literal["active", "rolled_back", "promoted", "archived"]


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


class CreateCanaryRolloutRequest(BaseModel):
    rollout_name: str = Field(min_length=1, max_length=128)
    prompt_version: str = Field(min_length=1, max_length=64)
    traffic_percent: int = Field(default=5, ge=1, le=50)
    min_eval_calls: int = Field(default=50, ge=10, le=5000)
    min_mos_threshold: float = Field(default=3.6, ge=1.0, le=5.0)
    max_p95_latency_ms: float = Field(default=350.0, ge=50.0, le=5000.0)


class UpdateCanaryRolloutRequest(BaseModel):
    expected_version: int = Field(ge=1)
    traffic_percent: int | None = Field(default=None, ge=0, le=100)
    min_eval_calls: int | None = Field(default=None, ge=10, le=5000)
    status: RolloutStatus | None = None


class EvaluateCanaryRequest(BaseModel):
    sample_calls: int = Field(ge=1, le=1000000)
    canary_mos: float = Field(ge=1.0, le=5.0)
    canary_p95_latency_ms: float = Field(ge=10.0, le=10000.0)


class DegradedModeRequest(BaseModel):
    enabled: bool


class CanaryRolloutRepository:
    """SQLite WAL-backed repository for R27-F70 Voice-Agent Prompt & Latency Canary Roll."""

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
        rollout_id: str | None,
        event_type: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        prev_row = conn.execute(
            """
            SELECT entry_hash FROM live_call_f70_ledger
            WHERE tenant_id = ?
            ORDER BY rowid DESC LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        prev_hash = str(prev_row["entry_hash"]) if prev_row else "0" * 64
        entry_id = f"led_f70_{uuid.uuid4().hex[:16]}"
        created_at = _utc_now_iso()
        canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        digest_input = f"{prev_hash}|{entry_id}|{tenant_id}|{event_type}|{canonical_payload}|{created_at}"
        entry_hash = hashlib.sha256(digest_input.encode()).hexdigest()
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "entry_id": entry_id,
                "tenant_id": tenant_id,
                "rollout_id": rollout_id,
                "event_type": event_type,
                "payload_json": canonical_payload,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "created_at": created_at,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_f70_ledger
                (entry_id, tenant_id, rollout_id, event_type, payload_json, prev_hash, entry_hash, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                tenant_id,
                rollout_id,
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
            "rollout_id": rollout_id,
            "event_type": event_type,
            "entry_hash": entry_hash,
            "hmac_seal": seal,
            "created_at": created_at,
        }

    def _row_to_rollout(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "rollout_name": str(row["rollout_name"]),
            "prompt_version": str(row["prompt_version"]),
            "traffic_percent": int(row["traffic_percent"]),
            "min_eval_calls": int(row["min_eval_calls"]),
            "min_mos_threshold": float(row["min_mos_threshold"]),
            "max_p95_latency_ms": float(row["max_p95_latency_ms"]),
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
                    "mode": "zero_canary_freeze" if enabled else "normal",
                },
            )
            conn.commit()
        return enabled

    def is_degraded(self, tenant_id: str) -> bool:
        return self._degraded_tenants.is_degraded(tenant_id)

    def create_rollout(
        self,
        tenant_id: str,
        req: CreateCanaryRolloutRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if idempotency_key:
                cached = conn.execute(
                    """
                    SELECT response_status, response_json
                    FROM live_call_f70_idempotency
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if cached is not None:
                    return int(cached["response_status"]), json.loads(
                        str(cached["response_json"])
                    )

            rollout_id = f"cn70_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO live_call_f70_rollouts
                    (id, tenant_id, rollout_name, prompt_version, traffic_percent, min_eval_calls, min_mos_threshold, max_p95_latency_ms, status, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?)
                """,
                (
                    rollout_id,
                    tenant_id,
                    req.rollout_name,
                    req.prompt_version,
                    req.traffic_percent,
                    req.min_eval_calls,
                    req.min_mos_threshold,
                    req.max_p95_latency_ms,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_f70_rollouts WHERE tenant_id = ? AND id = ?",
                (tenant_id, rollout_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_rollout(row)
            self._append_ledger_locked(
                conn,
                tenant_id,
                rollout_id,
                "rollout.created",
                {
                    "rollout_name": req.rollout_name,
                    "traffic_percent": req.traffic_percent,
                },
            )
            body: dict[str, Any] = {"item": item}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_f70_idempotency
                        (tenant_id, idempotency_key, response_status, response_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
            return 201, body

    def list_rollouts(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM live_call_f70_rollouts WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
            return [self._row_to_rollout(r) for r in rows]

    def get_rollout(self, tenant_id: str, rollout_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f70_rollouts WHERE tenant_id = ? AND id = ?",
                (tenant_id, rollout_id),
            ).fetchone()
            return self._row_to_rollout(row) if row is not None else None

    def update_rollout(
        self, tenant_id: str, rollout_id: str, req: UpdateCanaryRolloutRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f70_rollouts WHERE tenant_id = ? AND id = ?",
                (tenant_id, rollout_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "ROLLOUT_NOT_FOUND",
                    "message": "Canary rollout not found",
                }
            current_version = int(row["version"])
            if req.expected_version != current_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, got {current_version}",
                }
            new_traffic = (
                req.traffic_percent
                if req.traffic_percent is not None
                else int(row["traffic_percent"])
            )
            new_min_calls = (
                req.min_eval_calls
                if req.min_eval_calls is not None
                else int(row["min_eval_calls"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            now = _utc_now_iso()
            conn.execute(
                """
                UPDATE live_call_f70_rollouts
                SET traffic_percent = ?, min_eval_calls = ?, status = ?, version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    new_traffic,
                    new_min_calls,
                    new_status,
                    now,
                    tenant_id,
                    rollout_id,
                    current_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_f70_rollouts WHERE tenant_id = ? AND id = ?",
                (tenant_id, rollout_id),
            ).fetchone()
            assert updated is not None
            self._append_ledger_locked(
                conn,
                tenant_id,
                rollout_id,
                "rollout.updated",
                {
                    "version": current_version + 1,
                    "traffic_percent": new_traffic,
                    "status": new_status,
                },
            )
            conn.commit()
            return 200, {"item": self._row_to_rollout(updated)}

    def delete_rollout(
        self, tenant_id: str, rollout_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_f70_rollouts WHERE tenant_id = ? AND id = ?",
                (tenant_id, rollout_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "ROLLOUT_NOT_FOUND",
                    "message": "Canary rollout not found",
                }
            self._append_ledger_locked(
                conn,
                tenant_id,
                None,
                "rollout.deleted",
                {"deleted_rollout_id": rollout_id},
            )
            conn.commit()
            return 200, {"deleted": True, "id": rollout_id}

    def evaluate_canary(
        self, tenant_id: str, rollout_id: str, req: EvaluateCanaryRequest
    ) -> tuple[int, dict[str, Any]]:
        degraded = self.is_degraded(tenant_id)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f70_rollouts WHERE tenant_id = ? AND id = ?",
                (tenant_id, rollout_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "ROLLOUT_NOT_FOUND",
                    "message": "Canary rollout not found",
                }
            min_eval_calls = int(row["min_eval_calls"])
            min_mos = float(row["min_mos_threshold"])
            max_p95 = float(row["max_p95_latency_ms"])
            effective_traffic = int(row["traffic_percent"])
            now = _utc_now_iso()

            rolled_back = False
            if degraded:
                decision = "frozen_degraded_zero_canary"
                effective_traffic = 0
            elif req.sample_calls < min_eval_calls:
                decision = "hold_insufficient_sample"
            elif req.canary_mos < min_mos or req.canary_p95_latency_ms > max_p95:
                decision = "auto_rollback"
                rolled_back = True
                effective_traffic = 0
                conn.execute(
                    """
                    UPDATE live_call_f70_rollouts
                    SET traffic_percent = 0, status = 'rolled_back', version = version + 1, updated_at = ?
                    WHERE tenant_id = ? AND id = ?
                    """,
                    (now, tenant_id, rollout_id),
                )
            else:
                decision = "promote_eligible"

            eval_id = f"ev70_{uuid.uuid4().hex[:16]}"
            conn.execute(
                """
                INSERT INTO live_call_f70_evaluations
                    (eval_id, tenant_id, rollout_id, sample_calls, canary_mos, canary_p95_latency_ms, decision, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eval_id,
                    tenant_id,
                    rollout_id,
                    req.sample_calls,
                    req.canary_mos,
                    req.canary_p95_latency_ms,
                    decision,
                    now,
                ),
            )
            self._append_ledger_locked(
                conn,
                tenant_id,
                rollout_id,
                "canary.evaluated",
                {
                    "eval_id": eval_id,
                    "sample_calls": req.sample_calls,
                    "decision": decision,
                    "rolled_back": rolled_back,
                },
            )
            conn.commit()
            return 200, {
                "eval_id": eval_id,
                "rollout_id": rollout_id,
                "sample_calls": req.sample_calls,
                "min_eval_calls": min_eval_calls,
                "canary_mos": req.canary_mos,
                "canary_p95_latency_ms": req.canary_p95_latency_ms,
                "decision": decision,
                "rolled_back": rolled_back,
                "effective_traffic_percent": effective_traffic,
                "degraded_mode": degraded,
            }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT entry_id, tenant_id, rollout_id, event_type, payload_json, prev_hash, entry_hash, hmac_seal, created_at
                FROM live_call_f70_ledger
                WHERE tenant_id = ?
                ORDER BY rowid DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
            return [
                {
                    "entry_id": str(r["entry_id"]),
                    "tenant_id": str(r["tenant_id"]),
                    "rollout_id": str(r["rollout_id"])
                    if r["rollout_id"] is not None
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


def create_canary_rollout_app(
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard,
    seal_secret: bytes | None = None,
) -> FastAPI:
    """Create the R27-F70 Voice-Agent Prompt & Latency Canary Roll FastAPI sub-app."""
    resolved_secret = (
        seal_secret
        if seal_secret is not None
        else require_secret("LIVE_CALL_SEAL_SECRET")
    )
    repo = CanaryRolloutRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F70 Voice-Agent Prompt & Latency Canary Roll")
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

    @app.post(f"{API_BASE_PATH}/rollouts")
    def create_rollout(
        req: CreateCanaryRolloutRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_rollout(
            principal.tenant_id, req, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/rollouts")
    def list_rollouts(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_rollouts(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200, {**page, "degraded_mode": repo.is_degraded(principal.tenant_id)}
        )

    @app.get(f"{API_BASE_PATH}/rollouts/{{rollout_id}}")
    def get_rollout(rollout_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_rollout(principal.tenant_id, rollout_id)
        if item is None:
            return _json(
                404,
                {"code": "ROLLOUT_NOT_FOUND", "message": "Canary rollout not found"},
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/rollouts/{{rollout_id}}")
    def update_rollout(
        rollout_id: str, req: UpdateCanaryRolloutRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_rollout(principal.tenant_id, rollout_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/rollouts/{{rollout_id}}")
    def delete_rollout(rollout_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_rollout(principal.tenant_id, rollout_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/rollouts/{{rollout_id}}/evaluate")
    def evaluate_canary(
        rollout_id: str, req: EvaluateCanaryRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.evaluate_canary(principal.tenant_id, rollout_id, req)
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
            content=render_canary_rollout_console(principal.tenant_id, API_BASE_PATH),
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
