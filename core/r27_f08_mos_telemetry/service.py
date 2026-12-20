"""R27-F08: 100% 4-layer production Real-Time MOS/Jitter Telemetry R07 service."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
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

from .ui import render_mos_telemetry_console

FEATURE_ID = "R27-F08"
API_BASE_PATH = "/api/v2/live_call/real-time-mos-jitter-telemetry-r07"
UI_BASE_PATH = "/ui/r27-f08"
CLOUDEVENT_TYPE = "com.sonora.r27.real_time_mos_jitter_telemetry_r07.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f08_telemetry.sql"
)

CodecName = Literal["opus", "g711_ulaw", "g711_alaw", "g722", "evs"]
AnomalyState = Literal["healthy", "warning", "critical"]
SessionStatus = Literal["active", "degraded", "closed"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def compute_e_model_mos(
    rtt_ms: float,
    jitter_ms: float,
    packet_loss_pct: float,
) -> tuple[float, float, AnomalyState]:
    """Compute ITU-T G.107 E-Model R-factor, MOS bounded in [1.0, 4.5], and anomaly state."""
    if not (
        math.isfinite(rtt_ms)
        and math.isfinite(jitter_ms)
        and math.isfinite(packet_loss_pct)
    ):
        raise ValueError("TELEMETRY_METRIC_NON_FINITE: metrics must be finite numbers.")
    if rtt_ms < 0.0:
        raise ValueError("RTT_INVALID: rtt_ms must be >= 0.")
    if jitter_ms < 0.0:
        raise ValueError("JITTER_INVALID: jitter_ms must be >= 0.")
    if packet_loss_pct < 0.0 or packet_loss_pct > 100.0:
        raise ValueError(
            "PACKET_LOSS_INVALID: packet_loss_pct must be between 0 and 100."
        )

    # Effective one-way mouth-to-ear delay: half RTT + jitter buffer (2x jitter) + 10ms framing
    effective_delay_ms = (rtt_ms / 2.0) + (jitter_ms * 2.0) + 10.0

    # ITU-T G.107 delay impairment factor Id (Cole-Rosenbluth piecewise linear approximation)
    delay_excess = max(0.0, effective_delay_ms - 177.3)
    i_d = 0.024 * effective_delay_ms + 0.11 * delay_excess

    # Equipment & packet-loss impairment Ie_eff (baseline Ie=0, packet-loss robustness Bpl=10)
    i_e_eff = 95.0 * (packet_loss_pct / (packet_loss_pct + 10.0))

    raw_r = 93.2 - i_d - i_e_eff
    r_factor = max(0.0, min(100.0, raw_r))

    if r_factor <= 0.0:
        raw_mos = 1.0
    elif r_factor >= 100.0:
        raw_mos = 4.5
    else:
        raw_mos = (
            1.0
            + 0.035 * r_factor
            + r_factor * (r_factor - 60.0) * (100.0 - r_factor) * 7.0e-6
        )

    mos = max(1.0, min(4.5, raw_mos))
    rounded_r = round(r_factor, 2)
    rounded_mos = round(mos, 3)

    if rounded_mos < 3.0 or packet_loss_pct >= 5.0 or jitter_ms >= 60.0:
        anomaly: AnomalyState = "critical"
    elif rounded_mos < 3.8 or packet_loss_pct >= 1.5 or jitter_ms >= 30.0:
        anomaly = "warning"
    else:
        anomaly = "healthy"

    return rounded_r, rounded_mos, anomaly


class TelemetrySessionCreateRequest(BaseModel):
    call_session_id: str = Field(min_length=3, max_length=128)
    codec: CodecName = "opus"
    rtt_ms: float = Field(default=25.0, ge=0.0, le=30000.0)
    jitter_ms: float = Field(default=4.0, ge=0.0, le=10000.0)
    packet_loss_pct: float = Field(default=0.0, ge=0.0, le=100.0)


class TelemetrySampleIngestRequest(BaseModel):
    expected_version: int = Field(ge=1)
    rtt_ms: float = Field(ge=0.0, le=30000.0)
    jitter_ms: float = Field(ge=0.0, le=10000.0)
    packet_loss_pct: float = Field(ge=0.0, le=100.0)
    codec: CodecName | None = None
    status: SessionStatus | None = None


class MosTelemetryRepository:
    """SQLite WAL-backed durable persistence layer for R27-F08."""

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

    def create_session(
        self,
        *,
        record: dict[str, Any],
        initial_sample: dict[str, Any],
        ledger_entry: dict[str, Any],
    ) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_core_f08_telemetry_sessions (
                    id, tenant_id, call_session_id, codec, status, version,
                    sample_count, latest_rtt_ms, latest_jitter_ms,
                    latest_packet_loss_pct, latest_r_factor, latest_mos,
                    anomaly_state, telemetry_seal_sha256,
                    degraded_fallback_used, server_latency_ms,
                    created_by, updated_by, created_at, updated_at
                ) VALUES (
                    :id, :tenant_id, :call_session_id, :codec, :status, :version,
                    :sample_count, :latest_rtt_ms, :latest_jitter_ms,
                    :latest_packet_loss_pct, :latest_r_factor, :latest_mos,
                    :anomaly_state, :telemetry_seal_sha256,
                    :degraded_fallback_used, :server_latency_ms,
                    :created_by, :updated_by, :created_at, :updated_at
                )
                """,
                record,
            )
            self._insert_sample(conn, initial_sample)
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
        return self._hydrate(record, [initial_sample])

    def get_session(self, tenant_id: str, session_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_core_f08_telemetry_sessions
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, session_id),
            ).fetchone()
            if row is None:
                return None
            sample_rows = conn.execute(
                """
                SELECT sample_id, rtt_ms, jitter_ms, packet_loss_pct,
                       r_factor, mos, anomaly_state, sampled_at
                FROM live_call_core_f08_mos_samples
                WHERE tenant_id = ? AND session_id = ?
                ORDER BY sampled_at ASC, sample_id ASC
                """,
                (tenant_id, session_id),
            ).fetchall()
        return self._hydrate(dict(row), [dict(s) for s in sample_rows])

    def list_sessions(
        self, tenant_id: str, *, limit: int = 50, offset: int = 0
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_core_f08_telemetry_sessions
                WHERE tenant_id = ?
                ORDER BY updated_at DESC, id ASC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, limit, offset),
            ).fetchall()
            results: list[dict[str, Any]] = []
            for row in rows:
                row_dict = dict(row)
                sample_rows = conn.execute(
                    """
                    SELECT sample_id, rtt_ms, jitter_ms, packet_loss_pct,
                           r_factor, mos, anomaly_state, sampled_at
                    FROM live_call_core_f08_mos_samples
                    WHERE tenant_id = ? AND session_id = ?
                    ORDER BY sampled_at ASC, sample_id ASC
                    """,
                    (tenant_id, row_dict["id"]),
                ).fetchall()
                results.append(self._hydrate(row_dict, [dict(s) for s in sample_rows]))
        return results

    def ingest_sample(
        self,
        *,
        tenant_id: str,
        session_id: str,
        expected_version: int,
        updated_fields: dict[str, Any],
        sample: dict[str, Any],
        ledger_entry: dict[str, Any],
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE live_call_core_f08_telemetry_sessions
                SET codec = :codec,
                    status = :status,
                    version = :version,
                    sample_count = :sample_count,
                    latest_rtt_ms = :latest_rtt_ms,
                    latest_jitter_ms = :latest_jitter_ms,
                    latest_packet_loss_pct = :latest_packet_loss_pct,
                    latest_r_factor = :latest_r_factor,
                    latest_mos = :latest_mos,
                    anomaly_state = :anomaly_state,
                    telemetry_seal_sha256 = :telemetry_seal_sha256,
                    degraded_fallback_used = :degraded_fallback_used,
                    server_latency_ms = :server_latency_ms,
                    updated_by = :updated_by,
                    updated_at = :updated_at
                WHERE tenant_id = :tenant_id
                  AND id = :id
                  AND version = :expected_version
                """,
                {
                    **updated_fields,
                    "tenant_id": tenant_id,
                    "id": session_id,
                    "expected_version": expected_version,
                },
            )
            if cursor.rowcount == 0:
                conn.rollback()
                return None
            self._insert_sample(conn, sample)
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
        return self.get_session(tenant_id, session_id)

    def delete_session(
        self,
        *,
        tenant_id: str,
        session_id: str,
        ledger_entry: dict[str, Any],
    ) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                DELETE FROM live_call_core_f08_telemetry_sessions
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, session_id),
            )
            if cursor.rowcount == 0:
                conn.rollback()
                return False
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
            return True

    def list_ledger(self, tenant_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_core_f08_usage_ledger
                WHERE tenant_id = ?
                ORDER BY recorded_at DESC, ledger_id DESC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def count_samples(self, tenant_id: str, session_id: str) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM live_call_core_f08_mos_samples
                WHERE tenant_id = ? AND session_id = ?
                """,
                (tenant_id, session_id),
            ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def _insert_sample(self, conn: sqlite3.Connection, sample: dict[str, Any]) -> None:
        conn.execute(
            """
            INSERT INTO live_call_core_f08_mos_samples (
                sample_id, tenant_id, session_id, rtt_ms, jitter_ms,
                packet_loss_pct, r_factor, mos, anomaly_state, sampled_at
            ) VALUES (
                :sample_id, :tenant_id, :session_id, :rtt_ms, :jitter_ms,
                :packet_loss_pct, :r_factor, :mos, :anomaly_state, :sampled_at
            )
            """,
            sample,
        )

    def _insert_ledger(self, conn: sqlite3.Connection, entry: dict[str, Any]) -> None:
        conn.execute(
            """
            INSERT INTO live_call_core_f08_usage_ledger (
                ledger_id, tenant_id, session_id, actor_id, action,
                sample_count_delta, latest_mos, anomaly_state,
                server_latency_ms, telemetry_seal_sha256, recorded_at
            ) VALUES (
                :ledger_id, :tenant_id, :session_id, :actor_id, :action,
                :sample_count_delta, :latest_mos, :anomaly_state,
                :server_latency_ms, :telemetry_seal_sha256, :recorded_at
            )
            """,
            entry,
        )

    @staticmethod
    def _hydrate(row: dict[str, Any], samples: list[dict[str, Any]]) -> dict[str, Any]:
        clean_samples = [
            {
                "sample_id": s["sample_id"],
                "rtt_ms": float(s["rtt_ms"]),
                "jitter_ms": float(s["jitter_ms"]),
                "packet_loss_pct": float(s["packet_loss_pct"]),
                "r_factor": float(s["r_factor"]),
                "mos": float(s["mos"]),
                "anomaly_state": s["anomaly_state"],
                "sampled_at": s["sampled_at"],
            }
            for s in samples
        ]
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "call_session_id": row["call_session_id"],
            "codec": row["codec"],
            "status": row["status"],
            "version": int(row["version"]),
            "sample_count": int(row["sample_count"]),
            "latest_rtt_ms": float(row["latest_rtt_ms"]),
            "latest_jitter_ms": float(row["latest_jitter_ms"]),
            "latest_packet_loss_pct": float(row["latest_packet_loss_pct"]),
            "latest_r_factor": float(row["latest_r_factor"]),
            "latest_mos": float(row["latest_mos"]),
            "anomaly_state": row["anomaly_state"],
            "telemetry_seal_sha256": row["telemetry_seal_sha256"],
            "degraded_fallback_used": bool(row["degraded_fallback_used"]),
            "server_latency_ms": float(row["server_latency_ms"]),
            "created_by": row["created_by"],
            "updated_by": row["updated_by"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "samples": clean_samples,
        }


class MosTelemetryService:
    """Domain orchestrator for R27-F08 with ITU-T G.107 E-Model and HMAC attestation."""

    def __init__(
        self,
        *,
        db_path: str | Path,
        seal_secret: str | bytes | None = None,
    ) -> None:
        self.repo = MosTelemetryRepository(db_path)
        self._seal_secret: bytes = require_secret(
            "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
        )
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(db_path),
            feature_id="R27-F08",
            seal_secret=self._seal_secret,
        )
        self._state_lock = threading.Lock()

    def set_tenant_degraded(self, tenant_id: str, degraded: bool) -> bool:
        with self._state_lock:
            if degraded:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)
            return tenant_id in self._degraded_tenants

    def is_tenant_degraded(self, tenant_id: str) -> bool:
        with self._state_lock:
            return tenant_id in self._degraded_tenants

    def _seal_payload(
        self,
        *,
        session_id: str,
        tenant_id: str,
        call_session_id: str,
        codec: str,
        version: int,
        sample_count: int,
        latest_r_factor: float,
        latest_mos: float,
        anomaly_state: str,
    ) -> str:
        return _compute_hmac_seal(
            self._seal_secret,
            {
                "id": session_id,
                "tenant_id": tenant_id,
                "call_session_id": call_session_id,
                "codec": codec,
                "version": version,
                "sample_count": sample_count,
                "latest_r_factor": round(latest_r_factor, 2),
                "latest_mos": round(latest_mos, 3),
                "anomaly_state": anomaly_state,
            },
        )

    def verify_seal(self, session: dict[str, Any]) -> bool:
        expected = self._seal_payload(
            session_id=str(session["id"]),
            tenant_id=str(session["tenant_id"]),
            call_session_id=str(session["call_session_id"]),
            codec=str(session["codec"]),
            version=int(session["version"]),
            sample_count=int(session["sample_count"]),
            latest_r_factor=float(session["latest_r_factor"]),
            latest_mos=float(session["latest_mos"]),
            anomaly_state=str(session["anomaly_state"]),
        )
        return hmac.compare_digest(expected, str(session["telemetry_seal_sha256"]))

    def create(
        self,
        principal: AuthenticatedPrincipal,
        req: TelemetrySessionCreateRequest,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        degraded = self.is_tenant_degraded(principal.tenant_id)
        r_factor, mos, anomaly = compute_e_model_mos(
            req.rtt_ms, req.jitter_ms, req.packet_loss_pct
        )
        session_id = f"mos-{uuid.uuid4().hex[:12]}"
        now = _utc_now_iso()
        status: SessionStatus = "degraded" if degraded else "active"
        seal = self._seal_payload(
            session_id=session_id,
            tenant_id=principal.tenant_id,
            call_session_id=req.call_session_id,
            codec=req.codec,
            version=1,
            sample_count=1,
            latest_r_factor=r_factor,
            latest_mos=mos,
            anomaly_state=anomaly,
        )
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        record = {
            "id": session_id,
            "tenant_id": principal.tenant_id,
            "call_session_id": req.call_session_id,
            "codec": req.codec,
            "status": status,
            "version": 1,
            "sample_count": 1,
            "latest_rtt_ms": req.rtt_ms,
            "latest_jitter_ms": req.jitter_ms,
            "latest_packet_loss_pct": req.packet_loss_pct,
            "latest_r_factor": r_factor,
            "latest_mos": mos,
            "anomaly_state": anomaly,
            "telemetry_seal_sha256": seal,
            "degraded_fallback_used": int(degraded),
            "server_latency_ms": latency_ms,
            "created_by": principal.actor_id,
            "updated_by": principal.actor_id,
            "created_at": now,
            "updated_at": now,
        }
        initial_sample = {
            "sample_id": f"smp-{uuid.uuid4().hex[:12]}",
            "tenant_id": principal.tenant_id,
            "session_id": session_id,
            "rtt_ms": req.rtt_ms,
            "jitter_ms": req.jitter_ms,
            "packet_loss_pct": req.packet_loss_pct,
            "r_factor": r_factor,
            "mos": mos,
            "anomaly_state": anomaly,
            "sampled_at": now,
        }
        ledger_entry = {
            "ledger_id": f"led-{uuid.uuid4().hex[:12]}",
            "tenant_id": principal.tenant_id,
            "session_id": session_id,
            "actor_id": principal.actor_id,
            "action": "CREATE_SESSION",
            "sample_count_delta": 1,
            "latest_mos": mos,
            "anomaly_state": anomaly,
            "server_latency_ms": latency_ms,
            "telemetry_seal_sha256": seal,
            "recorded_at": now,
        }
        return self.repo.create_session(
            record=record,
            initial_sample=initial_sample,
            ledger_entry=ledger_entry,
        )

    def ingest(
        self,
        principal: AuthenticatedPrincipal,
        session_id: str,
        req: TelemetrySampleIngestRequest,
    ) -> tuple[dict[str, Any] | None, str | None]:
        started = time.perf_counter()
        existing = self.repo.get_session(principal.tenant_id, session_id)
        if existing is None:
            return None, "NOT_FOUND"
        if int(existing["version"]) != req.expected_version:
            return None, "VERSION_CONFLICT"

        degraded = self.is_tenant_degraded(principal.tenant_id)
        r_factor, mos, anomaly = compute_e_model_mos(
            req.rtt_ms, req.jitter_ms, req.packet_loss_pct
        )
        next_version = int(existing["version"]) + 1
        next_sample_count = int(existing["sample_count"]) + 1
        codec = req.codec if req.codec is not None else str(existing["codec"])
        status = (
            req.status
            if req.status is not None
            else ("degraded" if degraded else "active")
        )
        seal = self._seal_payload(
            session_id=session_id,
            tenant_id=principal.tenant_id,
            call_session_id=str(existing["call_session_id"]),
            codec=codec,
            version=next_version,
            sample_count=next_sample_count,
            latest_r_factor=r_factor,
            latest_mos=mos,
            anomaly_state=anomaly,
        )
        now = _utc_now_iso()
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        sample = {
            "sample_id": f"smp-{uuid.uuid4().hex[:12]}",
            "tenant_id": principal.tenant_id,
            "session_id": session_id,
            "rtt_ms": req.rtt_ms,
            "jitter_ms": req.jitter_ms,
            "packet_loss_pct": req.packet_loss_pct,
            "r_factor": r_factor,
            "mos": mos,
            "anomaly_state": anomaly,
            "sampled_at": now,
        }
        updated = self.repo.ingest_sample(
            tenant_id=principal.tenant_id,
            session_id=session_id,
            expected_version=req.expected_version,
            updated_fields={
                "codec": codec,
                "status": status,
                "version": next_version,
                "sample_count": next_sample_count,
                "latest_rtt_ms": req.rtt_ms,
                "latest_jitter_ms": req.jitter_ms,
                "latest_packet_loss_pct": req.packet_loss_pct,
                "latest_r_factor": r_factor,
                "latest_mos": mos,
                "anomaly_state": anomaly,
                "telemetry_seal_sha256": seal,
                "degraded_fallback_used": int(degraded),
                "server_latency_ms": latency_ms,
                "updated_by": principal.actor_id,
                "updated_at": now,
            },
            sample=sample,
            ledger_entry={
                "ledger_id": f"led-{uuid.uuid4().hex[:12]}",
                "tenant_id": principal.tenant_id,
                "session_id": session_id,
                "actor_id": principal.actor_id,
                "action": "INGEST_SAMPLE",
                "sample_count_delta": 1,
                "latest_mos": mos,
                "anomaly_state": anomaly,
                "server_latency_ms": latency_ms,
                "telemetry_seal_sha256": seal,
                "recorded_at": now,
            },
        )
        if updated is None:
            return None, "VERSION_CONFLICT"
        return updated, None

    def delete(
        self,
        principal: AuthenticatedPrincipal,
        session_id: str,
    ) -> tuple[bool, str | None]:
        started = time.perf_counter()
        existing = self.repo.get_session(principal.tenant_id, session_id)
        if existing is None:
            return False, "NOT_FOUND"
        now = _utc_now_iso()
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        deleted = self.repo.delete_session(
            tenant_id=principal.tenant_id,
            session_id=session_id,
            ledger_entry={
                "ledger_id": f"led-{uuid.uuid4().hex[:12]}",
                "tenant_id": principal.tenant_id,
                "session_id": session_id,
                "actor_id": principal.actor_id,
                "action": "DELETE_SESSION",
                "sample_count_delta": 0,
                "latest_mos": float(existing["latest_mos"]),
                "anomaly_state": str(existing["anomaly_state"]),
                "server_latency_ms": latency_ms,
                "telemetry_seal_sha256": str(existing["telemetry_seal_sha256"]),
                "recorded_at": now,
            },
        )
        if not deleted:
            return False, "NOT_FOUND"
        return True, None


def create_mos_telemetry_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Build the FastAPI v2 application for R27-F08 wired through LiveCallAuthGuard."""
    service = MosTelemetryService(db_path=db_path, seal_secret=seal_secret)
    app = FastAPI(
        title="Live Call R27-F08 Real-Time MOS/Jitter Telemetry R07",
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
                "retryable": False,
                "degraded_fallback_used": False,
                "correlation_id": correlation_id,
                "details": {},
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/health")
    def health(
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        degraded = service.is_tenant_degraded(principal.tenant_id)
        return JSONResponse(
            status_code=200,
            content={
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "status": "degraded" if degraded else "healthy",
                "degraded_fallback_used": degraded,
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
        degraded = service.is_tenant_degraded(principal.tenant_id)
        sessions = service.repo.list_sessions(principal.tenant_id, limit=10, offset=0)
        event = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=f"{API_BASE_PATH}/stream",
            subject=principal.tenant_id,
            tenant_id=principal.tenant_id,
            data={
                "feature_id": FEATURE_ID,
                "status": "degraded" if degraded else "healthy",
                "degraded_fallback_used": degraded,
                "session_count": len(sessions),
            },
        )

        def _event_generator() -> Iterator[str]:
            yield (
                f"event: {CLOUDEVENT_TYPE}\n"
                f"data: {json.dumps(event, separators=(',', ':'))}\n\n"
            )

        return StreamingResponse(
            _event_generator(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/sessions", status_code=201)
    def create_session(
        payload: TelemetrySessionCreateRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        try:
            created = service.create(principal, payload)
        except ValueError as exc:
            return _err(422, "VALIDATION_ERROR", str(exc), x_correlation_id)
        event = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=str(created["id"]),
            tenant_id=principal.tenant_id,
            data={
                "action": "CREATE_SESSION",
                "id": created["id"],
                "call_session_id": created["call_session_id"],
                "codec": created["codec"],
                "version": created["version"],
                "latest_mos": created["latest_mos"],
                "anomaly_state": created["anomaly_state"],
            },
        )
        return JSONResponse(
            status_code=201,
            content={**created, "cloudevent": event},
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/sessions")
    def list_sessions(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        items = service.repo.list_sessions(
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

    @app.get(f"{API_BASE_PATH}/sessions/{{session_id}}")
    def get_session(
        session_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        item = service.repo.get_session(principal.tenant_id, session_id)
        if item is None:
            return _err(
                404,
                "TELEMETRY_SESSION_NOT_FOUND",
                "Telemetry session not found",
                x_correlation_id,
            )
        return JSONResponse(
            status_code=200,
            content={
                **item,
                "seal_verified": service.verify_seal(item),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.patch(f"{API_BASE_PATH}/sessions/{{session_id}}")
    def ingest_sample(
        session_id: str,
        payload: TelemetrySampleIngestRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        try:
            updated, err_code = service.ingest(principal, session_id, payload)
        except ValueError as exc:
            return _err(422, "VALIDATION_ERROR", str(exc), x_correlation_id)
        if err_code == "NOT_FOUND":
            return _err(
                404,
                "TELEMETRY_SESSION_NOT_FOUND",
                "Telemetry session not found",
                x_correlation_id,
            )
        if err_code == "VERSION_CONFLICT" or updated is None:
            return _err(
                409,
                "OPTIMISTIC_LOCK_CONFLICT",
                "Telemetry session version mismatch; refresh and retry.",
                x_correlation_id,
            )
        event = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=session_id,
            tenant_id=principal.tenant_id,
            data={
                "action": "INGEST_SAMPLE",
                "id": updated["id"],
                "call_session_id": updated["call_session_id"],
                "codec": updated["codec"],
                "version": updated["version"],
                "latest_mos": updated["latest_mos"],
                "anomaly_state": updated["anomaly_state"],
            },
        )
        return JSONResponse(
            status_code=200,
            content={**updated, "cloudevent": event},
            headers={"Cache-Control": "no-store"},
        )

    @app.delete(f"{API_BASE_PATH}/sessions/{{session_id}}")
    def delete_session(
        session_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        deleted, err_code = service.delete(principal, session_id)
        if err_code == "NOT_FOUND":
            return _err(
                404,
                "TELEMETRY_SESSION_NOT_FOUND",
                "Telemetry session not found",
                x_correlation_id,
            )
        return JSONResponse(
            status_code=200,
            content={
                "deleted": deleted,
                "id": session_id,
                "tenant_id": principal.tenant_id,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def toggle_degraded_mode(
        request: Request,
        enabled: bool = Query(...),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        active = service.set_tenant_degraded(principal.tenant_id, enabled)
        event = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=f"degraded-mode:{principal.tenant_id}",
            tenant_id=principal.tenant_id,
            data={
                "action": "TOGGLE_DEGRADED_MODE",
                "degraded_mode": active,
            },
        )
        return JSONResponse(
            status_code=200,
            content={
                "tenant_id": principal.tenant_id,
                "degraded_mode": active,
                "cloudevent": event,
            },
            headers={"Cache-Control": "no-store"},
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
                "count": len(entries),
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
        items = service.repo.list_sessions(principal.tenant_id, limit=50, offset=0)
        if state_override in {"loading", "empty", "error", "active", "degraded"}:
            ui_state = state_override
        elif service.is_tenant_degraded(principal.tenant_id):
            ui_state = "degraded"
        elif not items:
            ui_state = "empty"
        else:
            ui_state = "active"
        html_doc = render_mos_telemetry_console(
            tenant_id=principal.tenant_id,
            state=ui_state,
            sessions=items,
            error_message="Simulated MOS telemetry collector fault"
            if ui_state == "error"
            else "",
            api_base_path=API_BASE_PATH,
        )
        return HTMLResponse(
            content=html_doc,
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F08",
        api_base="/api/v2/live_call/real-time-mos-jitter-telemetry-r07",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=service._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
