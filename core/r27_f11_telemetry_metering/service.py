"""R27-F11: 100% 4-layer production R07 Telemetry, Error & Usage Metering Hook service."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
import time
import uuid
from collections import deque
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from fastapi import Body, FastAPI, Header, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from core.auth.cloudevents import (
    SlidingWindowCircuitBreaker,
    TenantTokenBucketLimiter,
    build_cloudevent,
)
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

from .ui import render_telemetry_metering_console

FEATURE_ID = "R27-F11"
API_BASE_PATH = "/api/v2/live_call/r07-telemetry-error-usage-metering-hook"
UI_BASE_PATH = "/ui/r27-f11"
CLOUDEVENT_TYPE = "com.sonora.r27.r07_telemetry_error_usage_metering_hook.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f11_telemetry_slo.sql"
)
DEFAULT_BASELINE_COST_MICROUSD: float = 1000.0
DEGRADED_HEAD_SAMPLE_CAP_PCT: float = 5.0

WindowStatus = Literal["active", "degraded", "archived"]
SamplingDecision = Literal[
    "tail_preserved_error",
    "tail_preserved_latency",
    "tail_preserved_cost_anomaly",
    "head_sampled",
    "head_dropped",
]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _deterministic_head_bucket(tenant_id: str, window_id: str, trace_id: str) -> int:
    """Compute a deterministic SHA-256 sampling bucket in [0, 9999]."""
    digest = hashlib.sha256(f"{tenant_id}:{window_id}:{trace_id}".encode()).digest()
    return int.from_bytes(digest[:4], "big") % 10000


class TelemetryWindowCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    sample_rate_pct: float = Field(default=10.0, ge=0.0, le=100.0)
    error_sample_pct: float = Field(default=100.0, ge=100.0, le=100.0)
    latency_threshold_ms: float = Field(default=500.0, gt=0.0, le=600000.0)
    cost_anomaly_multiplier: float = Field(default=3.0, ge=1.0, le=1000.0)


class TelemetryWindowUpdateRequest(BaseModel):
    expected_version: int = Field(ge=1)
    name: str | None = Field(default=None, min_length=2, max_length=160)
    status: WindowStatus | None = None
    sample_rate_pct: float | None = Field(default=None, ge=0.0, le=100.0)
    error_sample_pct: float | None = Field(default=None, ge=100.0, le=100.0)
    latency_threshold_ms: float | None = Field(default=None, gt=0.0, le=600000.0)
    cost_anomaly_multiplier: float | None = Field(default=None, ge=1.0, le=1000.0)


class TelemetrySpanCreateRequest(BaseModel):
    trace_id: str = Field(min_length=1, max_length=128)
    span_name: str = Field(min_length=1, max_length=160)
    duration_ms: float = Field(ge=0.0, le=3600000.0)
    is_error: bool = False
    cost_microusd: int = Field(default=0, ge=0, le=10**12)
    baseline_cost_microusd: int | None = Field(default=None, ge=1, le=10**12)


class DegradedModeRequest(BaseModel):
    enabled: bool | None = None
    degraded: bool | None = None


class TelemetryRepository:
    """SQLite WAL-backed durable repository for R27-F11."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_schema(self) -> None:
        sql = MIGRATION_PATH.read_text(encoding="utf-8")
        with self._lock, self._connect() as conn:
            conn.executescript(sql)

    def get_idempotency_record(
        self, tenant_id: str, idempotency_key: str
    ) -> tuple[int, dict[str, Any]] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT response_status, response_body_json
                FROM live_call_telemetry_idempotency_f11
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
            if row is None:
                return None
            return int(row["response_status"]), json.loads(
                str(row["response_body_json"])
            )

    def create_window(
        self,
        *,
        record: dict[str, Any],
        ledger_entry: dict[str, Any],
        idempotency_key: str | None = None,
        response_payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_telemetry_slo_windows_f11 (
                    id, tenant_id, name, status, version,
                    sample_rate_pct, error_sample_pct, latency_threshold_ms,
                    cost_anomaly_multiplier, head_sample_count, tail_preserved_count,
                    created_at, updated_at, hmac_seal
                ) VALUES (
                    :id, :tenant_id, :name, :status, :version,
                    :sample_rate_pct, :error_sample_pct, :latency_threshold_ms,
                    :cost_anomaly_multiplier, :head_sample_count, :tail_preserved_count,
                    :created_at, :updated_at, :hmac_seal
                )
                """,
                record,
            )
            self._insert_ledger(conn, ledger_entry)
            if idempotency_key and response_payload is not None:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO live_call_telemetry_idempotency_f11 (
                        tenant_id, idempotency_key, response_status,
                        response_body_json, created_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        record["tenant_id"],
                        idempotency_key,
                        201,
                        json.dumps(
                            response_payload, sort_keys=True, separators=(",", ":")
                        ),
                        record["created_at"],
                    ),
                )
            conn.commit()
        return self._hydrate_window(record)

    def get_window(self, tenant_id: str, window_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_telemetry_slo_windows_f11
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, window_id),
            ).fetchone()
            if row is None:
                return None
            return self._hydrate_window(dict(row))

    def list_windows(
        self, tenant_id: str, *, limit: int = 50, offset: int = 0
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_telemetry_slo_windows_f11
                WHERE tenant_id = ?
                ORDER BY updated_at DESC, id ASC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, limit, offset),
            ).fetchall()
            return [self._hydrate_window(dict(r)) for r in rows]

    def update_window(
        self,
        *,
        tenant_id: str,
        window_id: str,
        expected_version: int,
        updated_fields: dict[str, Any],
        ledger_entry: dict[str, Any],
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE live_call_telemetry_slo_windows_f11
                SET name = :name,
                    status = :status,
                    version = :version,
                    sample_rate_pct = :sample_rate_pct,
                    error_sample_pct = :error_sample_pct,
                    latency_threshold_ms = :latency_threshold_ms,
                    cost_anomaly_multiplier = :cost_anomaly_multiplier,
                    updated_at = :updated_at,
                    hmac_seal = :hmac_seal
                WHERE tenant_id = :tenant_id
                  AND id = :id
                  AND version = :expected_version
                """,
                {
                    **updated_fields,
                    "tenant_id": tenant_id,
                    "id": window_id,
                    "expected_version": expected_version,
                },
            )
            if cursor.rowcount == 0:
                conn.rollback()
                return None
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
        return self.get_window(tenant_id, window_id)

    def delete_window(
        self,
        *,
        tenant_id: str,
        window_id: str,
        ledger_entry: dict[str, Any],
    ) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                DELETE FROM live_call_telemetry_slo_windows_f11
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, window_id),
            )
            if cursor.rowcount == 0:
                conn.rollback()
                return False
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
            return True

    def average_span_cost(self, tenant_id: str, window_id: str) -> float | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT AVG(cost_microusd) AS avg_cost
                FROM live_call_telemetry_spans_f11
                WHERE tenant_id = ? AND window_id = ? AND cost_microusd > 0
                """,
                (tenant_id, window_id),
            ).fetchone()
            if row is None or row["avg_cost"] is None:
                return None
            return float(row["avg_cost"])

    def record_span(
        self,
        *,
        span_record: dict[str, Any],
        increment_head: bool,
        increment_tail: bool,
        updated_at: str,
        new_seal: str,
        ledger_entry: dict[str, Any],
    ) -> dict[str, Any]:
        head_inc = 1 if increment_head else 0
        tail_inc = 1 if increment_tail else 0
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_telemetry_spans_f11 (
                    id, tenant_id, window_id, trace_id, span_name,
                    duration_ms, is_error, cost_microusd, sampling_decision, created_at
                ) VALUES (
                    :id, :tenant_id, :window_id, :trace_id, :span_name,
                    :duration_ms, :is_error, :cost_microusd, :sampling_decision, :created_at
                )
                """,
                span_record,
            )
            conn.execute(
                """
                UPDATE live_call_telemetry_slo_windows_f11
                SET head_sample_count = head_sample_count + ?,
                    tail_preserved_count = tail_preserved_count + ?,
                    updated_at = ?,
                    hmac_seal = ?
                WHERE tenant_id = ? AND id = ?
                """,
                (
                    head_inc,
                    tail_inc,
                    updated_at,
                    new_seal,
                    span_record["tenant_id"],
                    span_record["window_id"],
                ),
            )
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
        return self._hydrate_span(span_record)

    def list_spans(
        self, tenant_id: str, window_id: str, *, limit: int = 100, offset: int = 0
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_telemetry_spans_f11
                WHERE tenant_id = ? AND window_id = ?
                ORDER BY created_at DESC, id ASC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, window_id, limit, offset),
            ).fetchall()
            return [self._hydrate_span(dict(r)) for r in rows]

    def count_spans(self, tenant_id: str, window_id: str) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM live_call_telemetry_spans_f11
                WHERE tenant_id = ? AND window_id = ?
                """,
                (tenant_id, window_id),
            ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def append_ledger(self, entry: dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            self._insert_ledger(conn, entry)
            conn.commit()

    def list_ledger(self, tenant_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_telemetry_usage_ledger_f11
                WHERE tenant_id = ?
                ORDER BY created_at DESC, id DESC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for row in rows:
                rd = dict(row)
                rd["payload"] = json.loads(str(rd["payload_json"]))
                out.append(rd)
            return out

    def _insert_ledger(self, conn: sqlite3.Connection, entry: dict[str, Any]) -> None:
        conn.execute(
            """
            INSERT INTO live_call_telemetry_usage_ledger_f11 (
                id, tenant_id, event_type, window_id, payload_json, hmac_seal, created_at
            ) VALUES (
                :id, :tenant_id, :event_type, :window_id, :payload_json, :hmac_seal, :created_at
            )
            """,
            entry,
        )

    @staticmethod
    def _hydrate_window(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "name": str(row["name"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "sample_rate_pct": float(row["sample_rate_pct"]),
            "error_sample_pct": float(row["error_sample_pct"]),
            "latency_threshold_ms": float(row["latency_threshold_ms"]),
            "cost_anomaly_multiplier": float(row["cost_anomaly_multiplier"]),
            "head_sample_count": int(row["head_sample_count"]),
            "tail_preserved_count": int(row["tail_preserved_count"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "hmac_seal": str(row["hmac_seal"]),
        }

    @staticmethod
    def _hydrate_span(row: dict[str, Any]) -> dict[str, Any]:
        decision = str(row["sampling_decision"])
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "window_id": str(row["window_id"]),
            "trace_id": str(row["trace_id"]),
            "span_name": str(row["span_name"]),
            "duration_ms": float(row["duration_ms"]),
            "is_error": bool(row["is_error"]),
            "cost_microusd": int(row["cost_microusd"]),
            "sampling_decision": decision,
            "preserved": decision != "head_dropped",
            "created_at": str(row["created_at"]),
        }


class TelemetryMeteringService:
    """Domain orchestrator for R27-F11 adaptive head+tail sampling and usage metering."""

    def __init__(
        self,
        *,
        db_path: str | Path,
        seal_secret: str | bytes | None = None,
        rate_rps: float = 100.0,
        rate_burst: float = 200.0,
    ) -> None:
        self.repo = TelemetryRepository(db_path)
        self._seal_secret: bytes = require_secret(
            "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
        )
        self.breaker = SlidingWindowCircuitBreaker(
            failure_threshold=5, window_seconds=30.0, open_seconds=15.0
        )
        self.limiter = TenantTokenBucketLimiter(rate_rps=rate_rps, burst=rate_burst)
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(db_path),
            feature_id="R27-F11",
            seal_secret=self._seal_secret,
        )
        self._recent_events: dict[str, deque[dict[str, Any]]] = {}
        self._state_lock = threading.Lock()

    def set_tenant_degraded(self, tenant_id: str, enabled: bool) -> bool:
        with self._state_lock:
            if enabled:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)
            return tenant_id in self._degraded_tenants

    def is_tenant_degraded(self, tenant_id: str) -> bool:
        with self._state_lock:
            return tenant_id in self._degraded_tenants

    def _record_event(self, tenant_id: str, event: dict[str, Any]) -> None:
        with self._state_lock:
            buf = self._recent_events.setdefault(tenant_id, deque(maxlen=50))
            buf.append(event)

    def recent_events(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._state_lock:
            return list(self._recent_events.get(tenant_id, ()))

    def _window_seal_payload(self, window: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": str(window["id"]),
            "tenant_id": str(window["tenant_id"]),
            "name": str(window["name"]),
            "status": str(window["status"]),
            "version": int(window["version"]),
            "sample_rate_pct": float(window["sample_rate_pct"]),
            "error_sample_pct": float(window["error_sample_pct"]),
            "latency_threshold_ms": float(window["latency_threshold_ms"]),
            "cost_anomaly_multiplier": float(window["cost_anomaly_multiplier"]),
            "head_sample_count": int(window["head_sample_count"]),
            "tail_preserved_count": int(window["tail_preserved_count"]),
        }

    def verify_window_seal(self, window: dict[str, Any]) -> bool:
        expected = _compute_hmac_seal(
            self._seal_secret, self._window_seal_payload(window)
        )
        return hmac.compare_digest(expected, str(window["hmac_seal"]))

    def _build_ledger_entry(
        self,
        *,
        tenant_id: str,
        event_type: str,
        window_id: str,
        payload: dict[str, Any],
        created_at: str,
    ) -> dict[str, Any]:
        ledger_id = f"led-{uuid.uuid4().hex[:12]}"
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": ledger_id,
                "tenant_id": tenant_id,
                "event_type": event_type,
                "window_id": window_id,
                "payload": payload,
                "created_at": created_at,
            },
        )
        return {
            "id": ledger_id,
            "tenant_id": tenant_id,
            "event_type": event_type,
            "window_id": window_id,
            "payload_json": payload_json,
            "hmac_seal": seal,
            "created_at": created_at,
        }

    def create_window(
        self,
        principal: AuthenticatedPrincipal,
        req: TelemetryWindowCreateRequest,
        *,
        idempotency_key: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        clean_key = idempotency_key.strip() if idempotency_key else None
        if clean_key:
            cached = self.repo.get_idempotency_record(principal.tenant_id, clean_key)
            if cached is not None:
                return cached[1], True

        window_id = f"slo-{uuid.uuid4().hex[:12]}"
        degraded = self.is_tenant_degraded(principal.tenant_id)
        status: WindowStatus = "degraded" if degraded else "active"
        now = _utc_now_iso()
        record: dict[str, Any] = {
            "id": window_id,
            "tenant_id": principal.tenant_id,
            "name": req.name,
            "status": status,
            "version": 1,
            "sample_rate_pct": float(req.sample_rate_pct),
            "error_sample_pct": float(req.error_sample_pct),
            "latency_threshold_ms": float(req.latency_threshold_ms),
            "cost_anomaly_multiplier": float(req.cost_anomaly_multiplier),
            "head_sample_count": 0,
            "tail_preserved_count": 0,
            "created_at": now,
            "updated_at": now,
        }
        record["hmac_seal"] = _compute_hmac_seal(
            self._seal_secret, self._window_seal_payload(record)
        )
        cloudevent = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=f"{API_BASE_PATH}/windows",
            subject=window_id,
            tenant_id=principal.tenant_id,
            data={
                "action": "CREATE_SLO_WINDOW",
                "window_id": window_id,
                "actor_id": principal.actor_id,
                "status": status,
                "version": 1,
            },
        )
        response_payload = {
            **record,
            "seal_verified": True,
            "cloudevent": cloudevent,
        }
        ledger_entry = self._build_ledger_entry(
            tenant_id=principal.tenant_id,
            event_type="CREATE_SLO_WINDOW",
            window_id=window_id,
            payload={
                "actor_id": principal.actor_id,
                "name": req.name,
                "sample_rate_pct": float(req.sample_rate_pct),
                "latency_threshold_ms": float(req.latency_threshold_ms),
                "cost_anomaly_multiplier": float(req.cost_anomaly_multiplier),
            },
            created_at=now,
        )
        self.repo.create_window(
            record=record,
            ledger_entry=ledger_entry,
            idempotency_key=clean_key,
            response_payload=response_payload,
        )
        self._record_event(principal.tenant_id, cloudevent)
        return response_payload, False

    def update_window(
        self,
        principal: AuthenticatedPrincipal,
        window_id: str,
        req: TelemetryWindowUpdateRequest,
    ) -> tuple[dict[str, Any] | None, str | None]:
        existing = self.repo.get_window(principal.tenant_id, window_id)
        if existing is None:
            return None, "NOT_FOUND"
        if int(existing["version"]) != req.expected_version:
            return None, "VERSION_CONFLICT"

        next_version = int(existing["version"]) + 1
        degraded = self.is_tenant_degraded(principal.tenant_id)
        name = req.name if req.name is not None else str(existing["name"])
        status: WindowStatus
        if req.status is not None:
            status = req.status
        elif degraded or existing["status"] == "degraded":
            status = "degraded"
        elif existing["status"] == "archived":
            status = "archived"
        else:
            status = "active"
        sample_rate_pct = (
            float(req.sample_rate_pct)
            if req.sample_rate_pct is not None
            else float(existing["sample_rate_pct"])
        )
        error_sample_pct = (
            float(req.error_sample_pct)
            if req.error_sample_pct is not None
            else float(existing["error_sample_pct"])
        )
        latency_threshold_ms = (
            float(req.latency_threshold_ms)
            if req.latency_threshold_ms is not None
            else float(existing["latency_threshold_ms"])
        )
        cost_anomaly_multiplier = (
            float(req.cost_anomaly_multiplier)
            if req.cost_anomaly_multiplier is not None
            else float(existing["cost_anomaly_multiplier"])
        )
        now = _utc_now_iso()
        candidate: dict[str, Any] = {
            **existing,
            "name": name,
            "status": status,
            "version": next_version,
            "sample_rate_pct": sample_rate_pct,
            "error_sample_pct": error_sample_pct,
            "latency_threshold_ms": latency_threshold_ms,
            "cost_anomaly_multiplier": cost_anomaly_multiplier,
            "updated_at": now,
        }
        new_seal = _compute_hmac_seal(
            self._seal_secret, self._window_seal_payload(candidate)
        )
        ledger_entry = self._build_ledger_entry(
            tenant_id=principal.tenant_id,
            event_type="UPDATE_SLO_WINDOW",
            window_id=window_id,
            payload={
                "actor_id": principal.actor_id,
                "version": next_version,
                "status": status,
                "sample_rate_pct": sample_rate_pct,
                "latency_threshold_ms": latency_threshold_ms,
                "cost_anomaly_multiplier": cost_anomaly_multiplier,
            },
            created_at=now,
        )
        updated = self.repo.update_window(
            tenant_id=principal.tenant_id,
            window_id=window_id,
            expected_version=req.expected_version,
            updated_fields={
                "name": name,
                "status": status,
                "version": next_version,
                "sample_rate_pct": sample_rate_pct,
                "error_sample_pct": error_sample_pct,
                "latency_threshold_ms": latency_threshold_ms,
                "cost_anomaly_multiplier": cost_anomaly_multiplier,
                "updated_at": now,
                "hmac_seal": new_seal,
            },
            ledger_entry=ledger_entry,
        )
        if updated is None:
            return None, "VERSION_CONFLICT"

        cloudevent = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=f"{API_BASE_PATH}/windows/{window_id}",
            subject=window_id,
            tenant_id=principal.tenant_id,
            data={
                "action": "UPDATE_SLO_WINDOW",
                "window_id": window_id,
                "actor_id": principal.actor_id,
                "version": next_version,
                "status": status,
            },
        )
        self._record_event(principal.tenant_id, cloudevent)
        return {
            **updated,
            "seal_verified": self.verify_window_seal(updated),
            "cloudevent": cloudevent,
        }, None

    def delete_window(
        self, principal: AuthenticatedPrincipal, window_id: str
    ) -> dict[str, Any] | None:
        existing = self.repo.get_window(principal.tenant_id, window_id)
        if existing is None:
            return None
        now = _utc_now_iso()
        ledger_entry = self._build_ledger_entry(
            tenant_id=principal.tenant_id,
            event_type="DELETE_SLO_WINDOW",
            window_id=window_id,
            payload={
                "actor_id": principal.actor_id,
                "previous_version": int(existing["version"]),
                "previous_seal": str(existing["hmac_seal"]),
            },
            created_at=now,
        )
        deleted = self.repo.delete_window(
            tenant_id=principal.tenant_id,
            window_id=window_id,
            ledger_entry=ledger_entry,
        )
        if not deleted:
            return None
        cloudevent = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=f"{API_BASE_PATH}/windows/{window_id}",
            subject=window_id,
            tenant_id=principal.tenant_id,
            data={
                "action": "DELETE_SLO_WINDOW",
                "window_id": window_id,
                "actor_id": principal.actor_id,
            },
        )
        self._record_event(principal.tenant_id, cloudevent)
        return {
            "deleted": True,
            "id": window_id,
            "tenant_id": principal.tenant_id,
            "cloudevent": cloudevent,
        }

    def record_span(
        self,
        principal: AuthenticatedPrincipal,
        window_id: str,
        req: TelemetrySpanCreateRequest,
    ) -> tuple[dict[str, Any] | None, str | None]:
        started = time.perf_counter()
        window = self.repo.get_window(principal.tenant_id, window_id)
        if window is None:
            return None, "NOT_FOUND"

        if req.baseline_cost_microusd is not None:
            baseline_cost = float(req.baseline_cost_microusd)
        else:
            avg_cost = self.repo.average_span_cost(principal.tenant_id, window_id)
            baseline_cost = (
                avg_cost if avg_cost is not None else DEFAULT_BASELINE_COST_MICROUSD
            )

        cost_threshold = baseline_cost * float(window["cost_anomaly_multiplier"])
        is_high_latency = float(req.duration_ms) >= float(
            window["latency_threshold_ms"]
        )
        is_cost_anomaly = (
            req.cost_microusd > 0 and float(req.cost_microusd) >= cost_threshold
        )

        degraded_active = (
            self.is_tenant_degraded(principal.tenant_id)
            or self.breaker.is_open(principal.tenant_id)
            or window["status"] == "degraded"
        )

        increment_head = False
        increment_tail = False
        decision: SamplingDecision
        if req.is_error:
            decision = "tail_preserved_error"
            increment_tail = True
            self.breaker.record_failure(principal.tenant_id)
        elif is_high_latency:
            decision = "tail_preserved_latency"
            increment_tail = True
        elif is_cost_anomaly:
            decision = "tail_preserved_cost_anomaly"
            increment_tail = True
        else:
            effective_rate_pct = (
                min(float(window["sample_rate_pct"]), DEGRADED_HEAD_SAMPLE_CAP_PCT)
                if degraded_active
                else float(window["sample_rate_pct"])
            )
            bucket = _deterministic_head_bucket(
                principal.tenant_id, window_id, req.trace_id
            )
            threshold = round(effective_rate_pct * 100.0)
            if bucket < threshold:
                decision = "head_sampled"
                increment_head = True
            else:
                decision = "head_dropped"

        now = _utc_now_iso()
        span_id = f"spn-{uuid.uuid4().hex[:12]}"
        next_window = {
            **window,
            "head_sample_count": int(window["head_sample_count"])
            + (1 if increment_head else 0),
            "tail_preserved_count": int(window["tail_preserved_count"])
            + (1 if increment_tail else 0),
            "updated_at": now,
        }
        new_seal = _compute_hmac_seal(
            self._seal_secret, self._window_seal_payload(next_window)
        )
        span_record = {
            "id": span_id,
            "tenant_id": principal.tenant_id,
            "window_id": window_id,
            "trace_id": req.trace_id,
            "span_name": req.span_name,
            "duration_ms": float(req.duration_ms),
            "is_error": int(req.is_error),
            "cost_microusd": int(req.cost_microusd),
            "sampling_decision": decision,
            "created_at": now,
        }
        ledger_entry = self._build_ledger_entry(
            tenant_id=principal.tenant_id,
            event_type="RECORD_TELEMETRY_SPAN",
            window_id=window_id,
            payload={
                "span_id": span_id,
                "trace_id": req.trace_id,
                "span_name": req.span_name,
                "duration_ms": float(req.duration_ms),
                "is_error": req.is_error,
                "cost_microusd": int(req.cost_microusd),
                "baseline_cost_microusd": baseline_cost,
                "sampling_decision": decision,
            },
            created_at=now,
        )
        stored_span = self.repo.record_span(
            span_record=span_record,
            increment_head=increment_head,
            increment_tail=increment_tail,
            updated_at=now,
            new_seal=new_seal,
            ledger_entry=ledger_entry,
        )
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        cloudevent = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=f"{API_BASE_PATH}/windows/{window_id}/spans",
            subject=span_id,
            tenant_id=principal.tenant_id,
            data={
                "action": "RECORD_TELEMETRY_SPAN",
                "window_id": window_id,
                "span_id": span_id,
                "trace_id": req.trace_id,
                "sampling_decision": decision,
                "preserved": decision != "head_dropped",
            },
        )
        self._record_event(principal.tenant_id, cloudevent)
        return {
            **stored_span,
            "baseline_cost_microusd": baseline_cost,
            "degraded_fallback_used": degraded_active,
            "server_latency_ms": latency_ms,
            "cloudevent": cloudevent,
        }, None

    def toggle_degraded(
        self, principal: AuthenticatedPrincipal, enabled: bool
    ) -> dict[str, Any]:
        active = self.set_tenant_degraded(principal.tenant_id, enabled)
        now = _utc_now_iso()
        ledger_entry = self._build_ledger_entry(
            tenant_id=principal.tenant_id,
            event_type="TOGGLE_DEGRADED_MODE",
            window_id="tenant-global",
            payload={
                "actor_id": principal.actor_id,
                "degraded_mode": active,
            },
            created_at=now,
        )
        self.repo.append_ledger(ledger_entry)
        cloudevent = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=f"{API_BASE_PATH}/degraded-mode",
            subject=principal.tenant_id,
            tenant_id=principal.tenant_id,
            data={
                "action": "TOGGLE_DEGRADED_MODE",
                "degraded_mode": active,
                "actor_id": principal.actor_id,
            },
        )
        self._record_event(principal.tenant_id, cloudevent)
        return {
            "tenant_id": principal.tenant_id,
            "degraded_mode": active,
            "cloudevent": cloudevent,
        }


def create_telemetry_metering_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Build the FastAPI v2 application for R27-F11 wired through LiveCallAuthGuard."""
    service = TelemetryMeteringService(db_path=db_path, seal_secret=seal_secret)
    app = FastAPI(
        title="Live Call R27-F11 R07 Telemetry, Error & Usage Metering Hook",
        version="2.0.0",
    )
    app.state.service = service
    app.state.auth_guard = auth_guard

    def _authenticate(request: Request, tier: RoleTier) -> AuthenticatedPrincipal:
        return auth_guard.authenticate_and_authorize(
            request.headers, required_tier=tier, cookies=request.cookies
        )

    def _err(
        status_code: int, code: str, message: str, correlation_id: str = ""
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status_code,
            content={
                "code": code,
                "message": message,
                "retryable": status_code == 429,
                "degraded_fallback_used": False,
                "correlation_id": correlation_id,
                "details": {},
            },
            headers={"Cache-Control": "no-store"},
        )

    def _check_rate_limit(tenant_id: str, correlation_id: str) -> JSONResponse | None:
        if not service.limiter.allow(tenant_id):
            return _err(
                429,
                "RATE_LIMIT_EXCEEDED",
                "Tenant telemetry metering rate limit exceeded",
                correlation_id,
            )
        return None

    @app.get(f"{API_BASE_PATH}/health")
    def health(
        request: Request, x_correlation_id: str = Header(default="")
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        degraded = service.is_tenant_degraded(principal.tenant_id)
        circuit_open = service.breaker.is_open(principal.tenant_id)
        return JSONResponse(
            status_code=200,
            content={
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "status": "degraded" if (degraded or circuit_open) else "healthy",
                "degraded_fallback_used": degraded or circuit_open,
                "circuit_open": circuit_open,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/stream", response_model=None)
    def stream_events(
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> StreamingResponse | JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)

        def _gen() -> Iterator[str]:
            connected_evt = build_cloudevent(
                event_type=CLOUDEVENT_TYPE,
                source=f"{API_BASE_PATH}/stream",
                subject=principal.tenant_id,
                tenant_id=principal.tenant_id,
                data={
                    "feature_id": FEATURE_ID,
                    "degraded_mode": service.is_tenant_degraded(principal.tenant_id),
                    "circuit_open": service.breaker.is_open(principal.tenant_id),
                    "status": "connected",
                },
            )
            yield f"event: {CLOUDEVENT_TYPE}\ndata: {json.dumps(connected_evt)}\n\n"
            for evt in service.recent_events(principal.tenant_id):
                yield f"event: {CLOUDEVENT_TYPE}\ndata: {json.dumps(evt)}\n\n"

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/windows", status_code=201)
    def create_window(
        payload: TelemetryWindowCreateRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        limited = _check_rate_limit(principal.tenant_id, x_correlation_id)
        if limited is not None:
            return limited
        created, replayed = service.create_window(
            principal, payload, idempotency_key=idempotency_key
        )
        headers = {"Cache-Control": "no-store"}
        if replayed:
            headers["Idempotency-Replayed"] = "true"
        return JSONResponse(status_code=201, content=created, headers=headers)

    @app.get(f"{API_BASE_PATH}/windows")
    def list_windows(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        limited = _check_rate_limit(principal.tenant_id, x_correlation_id)
        if limited is not None:
            return limited
        items = service.repo.list_windows(
            principal.tenant_id, limit=limit, offset=offset
        )
        return JSONResponse(
            status_code=200,
            content={
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "count": len(items),
                "degraded_fallback_used": service.is_tenant_degraded(
                    principal.tenant_id
                ),
                "items": items,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/windows/{{window_id}}")
    def get_window(
        window_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        limited = _check_rate_limit(principal.tenant_id, x_correlation_id)
        if limited is not None:
            return limited
        item = service.repo.get_window(principal.tenant_id, window_id)
        if item is None:
            return _err(
                404,
                "WINDOW_NOT_FOUND",
                "Telemetry SLO window not found",
                x_correlation_id,
            )
        return JSONResponse(
            status_code=200,
            content={**item, "seal_verified": service.verify_window_seal(item)},
            headers={"Cache-Control": "no-store"},
        )

    @app.patch(f"{API_BASE_PATH}/windows/{{window_id}}")
    def update_window(
        window_id: str,
        payload: TelemetryWindowUpdateRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        limited = _check_rate_limit(principal.tenant_id, x_correlation_id)
        if limited is not None:
            return limited
        updated, err_code = service.update_window(principal, window_id, payload)
        if err_code == "NOT_FOUND":
            return _err(
                404,
                "WINDOW_NOT_FOUND",
                "Telemetry SLO window not found",
                x_correlation_id,
            )
        if err_code == "VERSION_CONFLICT" or updated is None:
            return _err(
                409,
                "OPTIMISTIC_LOCK_CONFLICT",
                "Telemetry SLO window version mismatch",
                x_correlation_id,
            )
        return JSONResponse(
            status_code=200, content=updated, headers={"Cache-Control": "no-store"}
        )

    @app.delete(f"{API_BASE_PATH}/windows/{{window_id}}")
    def delete_window(
        window_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        limited = _check_rate_limit(principal.tenant_id, x_correlation_id)
        if limited is not None:
            return limited
        deleted = service.delete_window(principal, window_id)
        if deleted is None:
            return _err(
                404,
                "WINDOW_NOT_FOUND",
                "Telemetry SLO window not found",
                x_correlation_id,
            )
        return JSONResponse(
            status_code=200, content=deleted, headers={"Cache-Control": "no-store"}
        )

    @app.post(f"{API_BASE_PATH}/windows/{{window_id}}/spans", status_code=201)
    def record_span(
        window_id: str,
        payload: TelemetrySpanCreateRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        limited = _check_rate_limit(principal.tenant_id, x_correlation_id)
        if limited is not None:
            return limited
        result, err_code = service.record_span(principal, window_id, payload)
        if err_code == "NOT_FOUND" or result is None:
            return _err(
                404,
                "WINDOW_NOT_FOUND",
                "Telemetry SLO window not found",
                x_correlation_id,
            )
        return JSONResponse(
            status_code=201, content=result, headers={"Cache-Control": "no-store"}
        )

    @app.get(f"{API_BASE_PATH}/windows/{{window_id}}/spans")
    def list_spans(
        window_id: str,
        request: Request,
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        limited = _check_rate_limit(principal.tenant_id, x_correlation_id)
        if limited is not None:
            return limited
        window = service.repo.get_window(principal.tenant_id, window_id)
        if window is None:
            return _err(
                404,
                "WINDOW_NOT_FOUND",
                "Telemetry SLO window not found",
                x_correlation_id,
            )
        spans = service.repo.list_spans(
            principal.tenant_id, window_id, limit=limit, offset=offset
        )
        return JSONResponse(
            status_code=200,
            content={
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "window_id": window_id,
                "count": len(spans),
                "items": spans,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def toggle_degraded(
        request: Request,
        enabled: bool | None = Query(default=None),
        payload: DegradedModeRequest | None = Body(default=None),  # noqa: B008
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        target: bool | None = enabled
        if target is None and payload is not None:
            target = (
                payload.enabled if payload.enabled is not None else payload.degraded
            )
        if target is None:
            return _err(
                400,
                "MISSING_DEGRADED_FLAG",
                "Provide 'enabled' query parameter or JSON body field",
                x_correlation_id,
            )
        result = service.toggle_degraded(principal, target)
        return JSONResponse(
            status_code=200, content=result, headers={"Cache-Control": "no-store"}
        )

    @app.get(f"{API_BASE_PATH}/ledger")
    def list_ledger(
        request: Request,
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        entries = service.repo.list_ledger(principal.tenant_id, limit=limit)
        return JSONResponse(
            status_code=200,
            content={
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "entries": paginate_items(entries, limit=limit, offset=offset)["items"],
                "limit": limit,
                "offset": offset,
                "total": len(entries),
                "has_more": (offset + limit) < len(entries),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(UI_BASE_PATH, response_class=HTMLResponse, response_model=None)
    def render_ui(
        request: Request,
        state_override: str | None = Query(default=None),
        x_correlation_id: str = Header(default=""),
    ) -> HTMLResponse | JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        items = service.repo.list_windows(principal.tenant_id, limit=50, offset=0)
        if state_override in {"loading", "empty", "error", "active", "degraded"}:
            ui_state = state_override
        elif service.is_tenant_degraded(principal.tenant_id) or service.breaker.is_open(
            principal.tenant_id
        ):
            ui_state = "degraded"
        elif not items:
            ui_state = "empty"
        else:
            ui_state = "active"
        html_doc = render_telemetry_metering_console(
            principal.tenant_id,
            API_BASE_PATH,
            state=ui_state,
            windows=items,
            error_message="Simulated telemetry metering pipeline fault"
            if ui_state == "error"
            else "",
        )
        return HTMLResponse(
            content=html_doc, status_code=200, headers={"Cache-Control": "no-store"}
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F11",
        api_base="/api/v2/live_call/r07-telemetry-error-usage-metering-hook",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=service._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
