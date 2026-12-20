"""R27-F72: 100% 4-layer hardened Real-Time Emotion & Prosody Acoustic Cue service."""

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

from .ui import render_prosody_cue_console

FEATURE_ID = "R27-F72"
FEATURE_SLUG = "real-time-emotion-prosody-acoustic-cue"
API_BASE_PATH = f"/api/v2/live_call/{FEATURE_SLUG}"
UI_BASE_PATH = "/ui/r27-f72"
CLOUDEVENT_TYPE = "com.sonora.r27.real_time_emotion_prosody_acoustic_cue.v1"
LEDGER_TABLE = "f72_usage_ledger"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f72_prosody_cue.sql"
)

ToneHint = Literal[
    "deescalate_calm_empathy",
    "reassure_slow_pace",
    "match_enthusiastic",
    "neutral_steady",
]
SessionStatus = Literal["active", "paused", "archived"]

PROSODY_SLA_MS = 80.0
NORMAL_EFFECTIVE_MODE = "adaptive_prosody_soft_cue"
DEGRADED_EFFECTIVE_MODE = "neutral_advisory_passthrough"


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _digest_ephemeral_frame(raw_audio_sample: str | None) -> str:
    """Hash raw audio samples strictly in RAM so plaintext audio is never persisted."""
    if raw_audio_sample is None or raw_audio_sample == "":
        return ""
    return hashlib.sha256(raw_audio_sample.encode("utf-8")).hexdigest()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def classify_tone_hint(
    pitch_hz: float, energy_dbfs: float, speaking_rate_wpm: int
) -> ToneHint:
    """Deterministically map R10 acoustic prosody metrics to an R38 advisory soft cue."""
    if energy_dbfs >= -10.0 or (pitch_hz >= 250.0 and speaking_rate_wpm >= 170):
        return "deescalate_calm_empathy"
    if speaking_rate_wpm >= 175 or pitch_hz >= 230.0:
        return "reassure_slow_pace"
    if energy_dbfs >= -16.0 and pitch_hz >= 195.0 and 130 <= speaking_rate_wpm <= 174:
        return "match_enthusiastic"
    return "neutral_steady"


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


class CreateSessionRequest(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    call_session_id: str = Field(default="call-default", min_length=1, max_length=128)
    pitch_hz: float = Field(default=185.0, ge=50.0, le=600.0)
    energy_dbfs: float = Field(default=-18.0, ge=-96.0, le=0.0)
    speaking_rate_wpm: int = Field(default=145, ge=40, le=350)
    signal_latency_ms: float = Field(default=32.5, ge=0.0, le=10000.0)
    advisory_only: bool = True
    raw_audio_sample: str | None = Field(default=None, max_length=65536)


class UpdateSessionRequest(BaseModel):
    expected_version: int = Field(ge=1)
    name: str | None = Field(default=None, min_length=1, max_length=160)
    call_session_id: str | None = Field(default=None, min_length=1, max_length=128)
    pitch_hz: float | None = Field(default=None, ge=50.0, le=600.0)
    energy_dbfs: float | None = Field(default=None, ge=-96.0, le=0.0)
    speaking_rate_wpm: int | None = Field(default=None, ge=40, le=350)
    signal_latency_ms: float | None = Field(default=None, ge=0.0, le=10000.0)
    advisory_only: bool | None = None
    status: SessionStatus | None = None
    raw_audio_sample: str | None = Field(default=None, max_length=65536)


class RecordCueRequest(BaseModel):
    pitch_hz: float = Field(default=185.0, ge=50.0, le=600.0)
    energy_dbfs: float = Field(default=-18.0, ge=-96.0, le=0.0)
    speaking_rate_wpm: int = Field(default=145, ge=40, le=350)
    signal_latency_ms: float = Field(default=32.5, ge=0.0, le=10000.0)
    advisory_only: bool = True
    raw_audio_sample: str | None = Field(default=None, max_length=65536)


class DegradedModeRequest(BaseModel):
    enabled: bool


def _advisory_required_error() -> tuple[int, dict[str, Any]]:
    return 400, {
        "code": "ADVISORY_SOFT_CUE_REQUIRED",
        "message": (
            "Prosody cues must remain advisory_only=True so cultural variance "
            "never hard-gates routing."
        ),
    }


class ProsodyAcousticCueRepository:
    """SQLite WAL-backed repository for R27-F72 Real-Time Emotion & Prosody Acoustic Cue."""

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
            SELECT entry_hash FROM f72_usage_ledger
            WHERE tenant_id = ?
            ORDER BY rowid DESC LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        prev_hash = str(prev_row["entry_hash"]) if prev_row else "0" * 64
        entry_id = f"led_f72_{uuid.uuid4().hex[:16]}"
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
            INSERT INTO f72_usage_ledger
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

    def _row_to_session(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "name": str(row["name"]),
            "call_session_id": str(row["call_session_id"]),
            "pitch_hz": float(row["pitch_hz"]),
            "energy_dbfs": float(row["energy_dbfs"]),
            "speaking_rate_wpm": int(row["speaking_rate_wpm"]),
            "signal_latency_ms": float(row["signal_latency_ms"]),
            "ephemeral_frame_digest": str(row["ephemeral_frame_digest"]),
            "advisory_only": bool(row["advisory_only"]),
            "tone_hint": str(row["tone_hint"]),
            "sla_breached": bool(row["sla_breached"]),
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

    def create_session(
        self,
        tenant_id: str,
        req: CreateSessionRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if not req.advisory_only:
            return _advisory_required_error()

        frame_digest = _digest_ephemeral_frame(req.raw_audio_sample)
        degraded = self.is_degraded(tenant_id)
        tone_hint: ToneHint = (
            "neutral_steady"
            if degraded
            else classify_tone_hint(
                req.pitch_hz, req.energy_dbfs, req.speaking_rate_wpm
            )
        )
        sla_breached = req.signal_latency_ms >= PROSODY_SLA_MS

        with self._lock, self._connect() as conn:
            if idempotency_key:
                cached = conn.execute(
                    """
                    SELECT response_status, response_json
                    FROM f72_idempotency
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if cached is not None:
                    return int(cached["response_status"]), json.loads(
                        str(cached["response_json"])
                    )

            session_id = f"pc72_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO f72_prosody_sessions
                    (id, tenant_id, name, call_session_id, pitch_hz, energy_dbfs,
                     speaking_rate_wpm, signal_latency_ms, ephemeral_frame_digest,
                     advisory_only, tone_hint, sla_breached, status, version,
                     created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, 'active', 1, ?, ?)
                """,
                (
                    session_id,
                    tenant_id,
                    req.name,
                    req.call_session_id,
                    req.pitch_hz,
                    req.energy_dbfs,
                    req.speaking_rate_wpm,
                    req.signal_latency_ms,
                    frame_digest,
                    tone_hint,
                    1 if sla_breached else 0,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM f72_prosody_sessions WHERE tenant_id = ? AND id = ?",
                (tenant_id, session_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_session(row)
            self._append_ledger_locked(
                conn,
                tenant_id,
                session_id,
                "session.created",
                {
                    "name": req.name,
                    "call_session_id": req.call_session_id,
                    "tone_hint": tone_hint,
                    "sla_breached": sla_breached,
                    "ephemeral_frame_digest": frame_digest,
                    "advisory_only": True,
                },
            )
            body: dict[str, Any] = {
                "item": item,
                "degraded_mode": degraded,
                "effective_mode": (
                    DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE
                ),
            }
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO f72_idempotency
                        (tenant_id, idempotency_key, response_status, response_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
            return 201, body

    def list_sessions(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM f72_prosody_sessions WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
            return [self._row_to_session(r) for r in rows]

    def get_session(self, tenant_id: str, session_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM f72_prosody_sessions WHERE tenant_id = ? AND id = ?",
                (tenant_id, session_id),
            ).fetchone()
            return self._row_to_session(row) if row is not None else None

    def update_session(
        self, tenant_id: str, session_id: str, req: UpdateSessionRequest
    ) -> tuple[int, dict[str, Any]]:
        if req.advisory_only is False:
            return _advisory_required_error()

        degraded = self.is_degraded(tenant_id)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM f72_prosody_sessions WHERE tenant_id = ? AND id = ?",
                (tenant_id, session_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "SESSION_NOT_FOUND",
                    "message": "Prosody cue session not found",
                }
            current_version = int(row["version"])
            if req.expected_version != current_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, got {current_version}",
                }

            new_name = req.name if req.name is not None else str(row["name"])
            new_call_id = (
                req.call_session_id
                if req.call_session_id is not None
                else str(row["call_session_id"])
            )
            new_pitch = (
                req.pitch_hz if req.pitch_hz is not None else float(row["pitch_hz"])
            )
            new_energy = (
                req.energy_dbfs
                if req.energy_dbfs is not None
                else float(row["energy_dbfs"])
            )
            new_wpm = (
                req.speaking_rate_wpm
                if req.speaking_rate_wpm is not None
                else int(row["speaking_rate_wpm"])
            )
            new_latency = (
                req.signal_latency_ms
                if req.signal_latency_ms is not None
                else float(row["signal_latency_ms"])
            )
            new_digest = (
                _digest_ephemeral_frame(req.raw_audio_sample)
                if req.raw_audio_sample is not None
                else str(row["ephemeral_frame_digest"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_tone_hint: ToneHint = (
                "neutral_steady"
                if degraded
                else classify_tone_hint(new_pitch, new_energy, new_wpm)
            )
            new_sla_breached = new_latency >= PROSODY_SLA_MS
            now = _utc_now_iso()

            conn.execute(
                """
                UPDATE f72_prosody_sessions
                SET name = ?, call_session_id = ?, pitch_hz = ?, energy_dbfs = ?,
                    speaking_rate_wpm = ?, signal_latency_ms = ?,
                    ephemeral_frame_digest = ?, advisory_only = 1,
                    tone_hint = ?, sla_breached = ?, status = ?,
                    version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    new_name,
                    new_call_id,
                    new_pitch,
                    new_energy,
                    new_wpm,
                    new_latency,
                    new_digest,
                    new_tone_hint,
                    1 if new_sla_breached else 0,
                    new_status,
                    now,
                    tenant_id,
                    session_id,
                    current_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM f72_prosody_sessions WHERE tenant_id = ? AND id = ?",
                (tenant_id, session_id),
            ).fetchone()
            assert updated is not None
            self._append_ledger_locked(
                conn,
                tenant_id,
                session_id,
                "session.updated",
                {
                    "version": current_version + 1,
                    "tone_hint": new_tone_hint,
                    "sla_breached": new_sla_breached,
                    "ephemeral_frame_digest": new_digest,
                    "status": new_status,
                },
            )
            conn.commit()
            return 200, {
                "item": self._row_to_session(updated),
                "degraded_mode": degraded,
                "effective_mode": (
                    DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE
                ),
            }

    def delete_session(
        self, tenant_id: str, session_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM f72_prosody_sessions WHERE tenant_id = ? AND id = ?",
                (tenant_id, session_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "SESSION_NOT_FOUND",
                    "message": "Prosody cue session not found",
                }
            self._append_ledger_locked(
                conn,
                tenant_id,
                None,
                "session.deleted",
                {"deleted_session_id": session_id},
            )
            conn.commit()
            return 200, {"deleted": True, "id": session_id}

    def record_cue(
        self, tenant_id: str, session_id: str, req: RecordCueRequest
    ) -> tuple[int, dict[str, Any]]:
        if not req.advisory_only:
            return _advisory_required_error()

        frame_digest = _digest_ephemeral_frame(req.raw_audio_sample)
        degraded = self.is_degraded(tenant_id)
        mode = DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE
        tone_hint: ToneHint = (
            "neutral_steady"
            if degraded
            else classify_tone_hint(
                req.pitch_hz, req.energy_dbfs, req.speaking_rate_wpm
            )
        )
        sla_breached = req.signal_latency_ms >= PROSODY_SLA_MS

        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT id FROM f72_prosody_sessions WHERE tenant_id = ? AND id = ?",
                (tenant_id, session_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "SESSION_NOT_FOUND",
                    "message": "Prosody cue session not found",
                }
            cue_id = f"cue72_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO f72_cue_events
                    (cue_id, tenant_id, session_id, pitch_hz, energy_dbfs,
                     speaking_rate_wpm, signal_latency_ms, ephemeral_frame_digest,
                     advisory_only, tone_hint, effective_mode, sla_breached,
                     degraded_mode, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)
                """,
                (
                    cue_id,
                    tenant_id,
                    session_id,
                    req.pitch_hz,
                    req.energy_dbfs,
                    req.speaking_rate_wpm,
                    req.signal_latency_ms,
                    frame_digest,
                    tone_hint,
                    mode,
                    1 if sla_breached else 0,
                    1 if degraded else 0,
                    now,
                ),
            )
            self._append_ledger_locked(
                conn,
                tenant_id,
                session_id,
                "cue.recorded",
                {
                    "cue_id": cue_id,
                    "tone_hint": tone_hint,
                    "effective_mode": mode,
                    "signal_latency_ms": req.signal_latency_ms,
                    "sla_breached": sla_breached,
                    "ephemeral_frame_digest": frame_digest,
                    "degraded_mode": degraded,
                },
            )
            conn.commit()
            return 201, {
                "cue_id": cue_id,
                "session_id": session_id,
                "pitch_hz": req.pitch_hz,
                "energy_dbfs": req.energy_dbfs,
                "speaking_rate_wpm": req.speaking_rate_wpm,
                "signal_latency_ms": req.signal_latency_ms,
                "sla_target_ms": PROSODY_SLA_MS,
                "sla_breached": sla_breached,
                "ephemeral_frame_digest": frame_digest,
                "advisory_only": True,
                "tone_hint": tone_hint,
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
                FROM f72_usage_ledger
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


def create_f72_app(
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard | None = None,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the R27-F72 Real-Time Emotion & Prosody Acoustic Cue FastAPI sub-app."""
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

    repo = ProsodyAcousticCueRepository(resolved_db, resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F72 Real-Time Emotion & Prosody Acoustic Cue")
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

    @app.post(f"{API_BASE_PATH}/sessions")
    def create_session(
        req: CreateSessionRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_session(
            principal.tenant_id, req, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/sessions")
    def list_sessions(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_sessions(principal.tenant_id), limit=limit, offset=offset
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

    @app.get(f"{API_BASE_PATH}/sessions/{{session_id}}")
    def get_session(session_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_session(principal.tenant_id, session_id)
        if item is None:
            return _json(
                404,
                {
                    "code": "SESSION_NOT_FOUND",
                    "message": "Prosody cue session not found",
                },
            )
        degraded = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                "item": item,
                "degraded_mode": degraded,
                "effective_mode": (
                    DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE
                ),
            },
        )

    @app.patch(f"{API_BASE_PATH}/sessions/{{session_id}}")
    def update_session(
        session_id: str, req: UpdateSessionRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_session(principal.tenant_id, session_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/sessions/{{session_id}}")
    def delete_session(session_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_session(principal.tenant_id, session_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/sessions/{{session_id}}/cues")
    def record_cue(
        session_id: str, req: RecordCueRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.record_cue(principal.tenant_id, session_id, req)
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
                "sla_target_ms": PROSODY_SLA_MS,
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
            content=render_prosody_cue_console(principal.tenant_id, API_BASE_PATH),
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
