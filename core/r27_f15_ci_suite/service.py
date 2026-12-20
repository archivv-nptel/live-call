"""R27-F15: 100% 4-layer production Automated Contract, Load & Regression CI Suite."""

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

from .ui import render_ci_suite_console

FEATURE_ID = "R27-F15"
API_BASE_PATH = "/api/v2/live_call/automated-contract-load-regression-ci-suite"
UI_BASE_PATH = "/ui/r27-f15"
CLOUDEVENT_TYPE = "com.sonora.r27.automated_contract_load_regression_ci_suite.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f15_ci_snapshots.sql"
)

SuiteStatus = Literal["active", "degraded", "archived"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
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


class CreateSuiteRequest(BaseModel):
    suite_name: str = Field(min_length=1, max_length=128)
    runtime_budget_sec: int = Field(default=480, ge=10, le=3600)
    p95_latency_budget_ms: int = Field(default=250, ge=10, le=10000)
    error_rate_budget_pct: float = Field(default=0.5, ge=0.0, le=100.0)
    hermetic_isolation: bool = True


class UpdateSuiteRequest(BaseModel):
    expected_version: int = Field(ge=1)
    suite_name: str | None = Field(default=None, min_length=1, max_length=128)
    status: SuiteStatus | None = None
    runtime_budget_sec: int | None = Field(default=None, ge=10, le=3600)
    p95_latency_budget_ms: int | None = Field(default=None, ge=10, le=10000)
    error_rate_budget_pct: float | None = Field(default=None, ge=0.0, le=100.0)


class RecordRunRequest(BaseModel):
    commit_sha: str = Field(min_length=7, max_length=64)
    contract_passed: bool = True
    total_tests: int = Field(ge=1)
    failed_tests: int = Field(ge=0)
    skipped_tests: int = Field(ge=0)
    runtime_sec: float = Field(ge=0.0)
    p95_latency_ms: float = Field(ge=0.0)


class DegradedModeRequest(BaseModel):
    enabled: bool


class CISuiteRepository:
    """SQLite WAL-backed repository for R27-F15 CI quality snapshots."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F15",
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
        suite_id: str | None,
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
                "suite_id": suite_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_ci_usage_ledger_f15
                (id, tenant_id, event_type, suite_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, suite_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=suite_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_suite(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "suite_name": str(row["suite_name"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "runtime_budget_sec": int(row["runtime_budget_sec"]),
            "p95_latency_budget_ms": int(row["p95_latency_budget_ms"]),
            "error_rate_budget_pct": float(row["error_rate_budget_pct"]),
            "hermetic_isolation": bool(int(row["hermetic_isolation"])),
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
                FROM live_call_ci_idempotency_f15
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_suite(
        self,
        *,
        tenant_id: str,
        req: CreateSuiteRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        suite_id = f"ci-{uuid.uuid4().hex[:12]}"
        status: SuiteStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": suite_id,
                "tenant_id": tenant_id,
                "suite_name": req.suite_name,
                "status": status,
                "version": 1,
                "runtime_budget_sec": req.runtime_budget_sec,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_ci_quality_snapshots_f15
                    (id, tenant_id, suite_name, status, version, runtime_budget_sec,
                     p95_latency_budget_ms, error_rate_budget_pct, hermetic_isolation,
                     created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    suite_id,
                    tenant_id,
                    req.suite_name,
                    status,
                    req.runtime_budget_sec,
                    req.p95_latency_budget_ms,
                    req.error_rate_budget_pct,
                    1 if req.hermetic_isolation else 0,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_ci_quality_snapshots_f15 WHERE id = ? AND tenant_id = ?",
                (suite_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_suite(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="suite.created",
                suite_id=suite_id,
                payload={"suite_name": req.suite_name, "version": 1},
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_ci_idempotency_f15
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_suites(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_ci_quality_snapshots_f15
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_suite(r) for r in rows]

    def get_suite(self, tenant_id: str, suite_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_ci_quality_snapshots_f15
                WHERE id = ? AND tenant_id = ?
                """,
                (suite_id, tenant_id),
            ).fetchone()
        return self._row_to_suite(row) if row is not None else None

    def update_suite(
        self, tenant_id: str, suite_id: str, req: UpdateSuiteRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_ci_quality_snapshots_f15
                WHERE id = ? AND tenant_id = ?
                """,
                (suite_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {"code": "SUITE_NOT_FOUND", "message": "CI suite not found"}
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_name = (
                req.suite_name if req.suite_name is not None else str(row["suite_name"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_rt = (
                req.runtime_budget_sec
                if req.runtime_budget_sec is not None
                else int(row["runtime_budget_sec"])
            )
            new_lat = (
                req.p95_latency_budget_ms
                if req.p95_latency_budget_ms is not None
                else int(row["p95_latency_budget_ms"])
            )
            new_err = (
                req.error_rate_budget_pct
                if req.error_rate_budget_pct is not None
                else float(row["error_rate_budget_pct"])
            )
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": suite_id,
                    "tenant_id": tenant_id,
                    "suite_name": new_name,
                    "status": new_status,
                    "version": new_ver,
                    "runtime_budget_sec": new_rt,
                },
            )
            conn.execute(
                """
                UPDATE live_call_ci_quality_snapshots_f15
                SET suite_name = ?, status = ?, version = ?, runtime_budget_sec = ?,
                    p95_latency_budget_ms = ?, error_rate_budget_pct = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_name,
                    new_status,
                    new_ver,
                    new_rt,
                    new_lat,
                    new_err,
                    now,
                    seal,
                    suite_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_ci_quality_snapshots_f15 WHERE id = ? AND tenant_id = ?",
                (suite_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="suite.updated",
                suite_id=suite_id,
                payload={"version": new_ver, "status": new_status},
            )
            conn.commit()
        return 200, {"item": self._row_to_suite(updated), "event": event}

    def delete_suite(self, tenant_id: str, suite_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_ci_quality_snapshots_f15 WHERE id = ? AND tenant_id = ?",
                (suite_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {"code": "SUITE_NOT_FOUND", "message": "CI suite not found"}
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="suite.deleted",
                suite_id=suite_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": suite_id, "event": event}

    def record_run(
        self, tenant_id: str, suite_id: str, req: RecordRunRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            suite_row = conn.execute(
                "SELECT * FROM live_call_ci_quality_snapshots_f15 WHERE id = ? AND tenant_id = ?",
                (suite_id, tenant_id),
            ).fetchone()
            if suite_row is None:
                return 404, {"code": "SUITE_NOT_FOUND", "message": "CI suite not found"}

            degraded = self.is_degraded(tenant_id)
            reasons: list[str] = []
            if not req.contract_passed:
                reasons.append("CONTRACT_CHECK_FAILED")
            if req.failed_tests > 0:
                reasons.append(f"FAILED_TESTS:{req.failed_tests}")
            if req.skipped_tests > 0:
                reasons.append(f"SKIPPED_TESTS:{req.skipped_tests}")
            if not degraded:
                if req.runtime_sec > float(suite_row["runtime_budget_sec"]):
                    reasons.append("RUNTIME_BUDGET_EXCEEDED")
                if req.p95_latency_ms > float(suite_row["p95_latency_budget_ms"]):
                    reasons.append("P95_LATENCY_BUDGET_EXCEEDED")
                err_rate = (float(req.failed_tests) / float(req.total_tests)) * 100.0
                if err_rate > float(suite_row["error_rate_budget_pct"]):
                    reasons.append("ERROR_RATE_BUDGET_EXCEEDED")

            verdict: Literal["PASSED", "FAILED"] = "PASSED" if not reasons else "FAILED"
            now = _utc_now_iso()
            run_id = f"run-{uuid.uuid4().hex[:12]}"
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": run_id,
                    "tenant_id": tenant_id,
                    "suite_id": suite_id,
                    "commit_sha": req.commit_sha,
                    "verdict": verdict,
                    "failed_tests": req.failed_tests,
                    "skipped_tests": req.skipped_tests,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_ci_runs_f15
                    (id, tenant_id, suite_id, commit_sha, contract_passed,
                     total_tests, failed_tests, skipped_tests, runtime_sec,
                     p95_latency_ms, verdict, failure_reasons_json, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    tenant_id,
                    suite_id,
                    req.commit_sha,
                    1 if req.contract_passed else 0,
                    req.total_tests,
                    req.failed_tests,
                    req.skipped_tests,
                    req.runtime_sec,
                    req.p95_latency_ms,
                    verdict,
                    json.dumps(reasons),
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type=f"run.{verdict.lower()}",
                suite_id=suite_id,
                payload={
                    "run_id": run_id,
                    "commit_sha": req.commit_sha,
                    "reasons": reasons,
                },
            )
            conn.commit()
        return 201, {
            "run": {
                "id": run_id,
                "suite_id": suite_id,
                "commit_sha": req.commit_sha,
                "verdict": verdict,
                "failure_reasons": reasons,
                "degraded_mode": degraded,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_runs(self, tenant_id: str, suite_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_ci_runs_f15
                WHERE tenant_id = ? AND suite_id = ? ORDER BY created_at DESC
                """,
                (tenant_id, suite_id),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "suite_id": str(r["suite_id"]),
                "commit_sha": str(r["commit_sha"]),
                "verdict": str(r["verdict"]),
                "total_tests": int(r["total_tests"]),
                "failed_tests": int(r["failed_tests"]),
                "skipped_tests": int(r["skipped_tests"]),
                "runtime_sec": float(r["runtime_sec"]),
                "p95_latency_ms": float(r["p95_latency_ms"]),
                "failure_reasons": json.loads(str(r["failure_reasons_json"])),
                "hmac_seal": str(r["hmac_seal"]),
            }
            for r in rows
        ]

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, suite_id, payload_json, hmac_seal, created_at
                FROM live_call_ci_usage_ledger_f15
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "suite_id": r["suite_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_ci_suite_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F15 Automated Contract, Load & Regression CI Suite."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = CISuiteRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F15 CI Quality Suite", version="2.0.0")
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

    @app.post(f"{API_BASE_PATH}/suites")
    def create_suite(
        request: Request,
        payload: CreateSuiteRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_suite(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/suites")
    def list_suites(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_suites(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/suites/{{suite_id}}")
    def get_suite(request: Request, suite_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_suite(principal.tenant_id, suite_id)
        if item is None:
            return _json(
                404, {"code": "SUITE_NOT_FOUND", "message": "CI suite not found"}
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/suites/{{suite_id}}")
    def update_suite(
        request: Request, suite_id: str, payload: UpdateSuiteRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_suite(principal.tenant_id, suite_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/suites/{{suite_id}}")
    def delete_suite(request: Request, suite_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_suite(principal.tenant_id, suite_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/suites/{{suite_id}}/runs")
    def record_run(
        request: Request, suite_id: str, payload: RecordRunRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.record_run(principal.tenant_id, suite_id, payload)
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/suites/{{suite_id}}/runs")
    def list_runs(request: Request, suite_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        return _json(200, {"items": repo.list_runs(principal.tenant_id, suite_id)})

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
            content=render_ci_suite_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F15",
        api_base="/api/v2/live_call/automated-contract-load-regression-ci-suite",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
