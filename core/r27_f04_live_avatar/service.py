"""R27-F04: Live Avatar & Multimodal Video Agents — 4-layer production service.

Layer 1: Thread-safe SQLite WAL repository (`LiveAvatarRepository`) with composite
         `(tenant_id, idempotency_key)` uniqueness, optimistic locking, cascading
         frame deletion, and an immutable append-only usage ledger.
Layer 2: Deterministic lip-sync & multimodal quality scoring engine, real HMAC-SHA256
         and SHA-256 audit/frame attestation (`hmac.compare_digest`) backed by
         fail-closed `require_secret("LIVE_CALL_SEAL_SECRET")`, per-tenant
         degraded-mode isolation, server-measured frame render latency via
         `time.perf_counter()`, and deterministic <500ms audio-only avatar fallback
         (`OWN10_PROVIDER_UNAVAILABLE`).
Layer 3: Fail-closed authenticated FastAPI v2 API delegating 100% of auth & RBAC to
         `core.auth.live_call_auth.LiveCallAuthGuard`, with CloudEvents 1.0 envelopes
         and authenticated SSE streaming.
Layer 4: Accessible interactive HTML/ARIA CRUD console via `ui.py`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
import time
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from core.auth.cloudevents import build_cloudevent
from core.auth.env_config import require_secret
from core.auth.live_call_auth import (
    AuthError,
    LiveCallAuthGuard,
    RoleTier,
    auth_error_response,
)
from core.r27_f04_live_avatar.ui import render_live_avatar_console_html
from core.runtime import (
    SQLiteDegradedStateStore,
    attach_feature_hardening_routes,
    paginate_items,
)

API_BASE_PATH: str = "/api/v2/live_call/live-avatar-multimodal-video-agents"
CLOUDEVENT_TYPE: str = "com.sonora.r27.live_avatar_multimodal_video_agents.v1"
DEGRADED_FALLBACK_CODE: str = "OWN10_PROVIDER_UNAVAILABLE"
FALLBACK_SLA_MS: float = 500.0


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _canonical_json(data: dict[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def _sha256_hex(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class AvatarSessionError(Exception):
    """Structured domain or persistence error for R27-F04 operations."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        *,
        retryable: bool = False,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.retryable = retryable
        self.details = details or {}


@dataclass(frozen=True)
class LipSyncEvaluation:
    """Deterministic lip-sync and multimodal quality scoring result."""

    lip_sync_score: float
    quality_grade: str
    status: str
    fallback_mode: str
    degraded_fallback_used: bool
    fallback_code: str | None


@dataclass(frozen=True)
class AvatarFrameRecord:
    """Persisted attested frame record associated with an avatar session."""

    id: str
    session_id: str
    tenant_id: str
    frame_index: int
    audio_offset_ms: float
    viseme_alignment: float
    render_latency_ms: float
    fallback_mode: str
    frame_attestation: str
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "session_id": self.session_id,
            "tenant_id": self.tenant_id,
            "frame_index": self.frame_index,
            "audio_offset_ms": self.audio_offset_ms,
            "viseme_alignment": self.viseme_alignment,
            "render_latency_ms": self.render_latency_ms,
            "fallback_mode": self.fallback_mode,
            "frame_attestation": self.frame_attestation,
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class UsageLedgerRecord:
    """Immutable append-only usage ledger entry."""

    id: str
    tenant_id: str
    session_id: str
    event_type: str
    billable_frames: int
    render_latency_ms: float
    fallback_used: bool
    audit_checksum: str
    recorded_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "session_id": self.session_id,
            "event_type": self.event_type,
            "billable_frames": self.billable_frames,
            "render_latency_ms": self.render_latency_ms,
            "fallback_used": self.fallback_used,
            "audit_checksum": self.audit_checksum,
            "recorded_at": self.recorded_at,
        }


@dataclass(frozen=True)
class LiveAvatarSession:
    """Persisted R27-F04 live avatar session."""

    id: str
    tenant_id: str
    idempotency_key: str
    room_id: str
    avatar_profile: str
    fps_target: int
    lip_sync_score: float
    status: str
    payload_json: str
    payload_hash: str
    audit_checksum: str
    version: int
    created_at: str
    updated_at: str

    def to_dict(
        self,
        *,
        frames: list[AvatarFrameRecord] | None = None,
        replayed: bool = False,
        degraded_fallback_used: bool = False,
        fallback_code: str | None = None,
        server_render_latency_ms: float | None = None,
    ) -> dict[str, Any]:
        payload_data: dict[str, Any] = json.loads(self.payload_json)
        result: dict[str, Any] = {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "room_id": self.room_id,
            "avatar_profile": self.avatar_profile,
            "fps_target": self.fps_target,
            "lip_sync_score": self.lip_sync_score,
            "status": self.status,
            "payload_hash": self.payload_hash,
            "audit_checksum": self.audit_checksum,
            "version": self.version,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "replayed": replayed,
            "degraded_fallback_used": degraded_fallback_used,
            "fallback_code": fallback_code,
            "quality_grade": payload_data.get("quality_grade", "good"),
            "fallback_mode": payload_data.get("fallback_mode", "multimodal_video"),
        }
        if server_render_latency_ms is not None:
            result["render_latency_ms"] = server_render_latency_ms
        elif "render_latency_ms" in payload_data:
            result["render_latency_ms"] = payload_data["render_latency_ms"]
        if frames is not None:
            result["frames"] = [frame.to_dict() for frame in frames]
        return result


class CreateAvatarSessionRequest(BaseModel):
    """Validated payload for creating an avatar session and scoring its initial frame."""

    model_config = ConfigDict(extra="allow")

    room_id: str = Field(..., min_length=1, max_length=128)
    avatar_profile: str = Field(..., min_length=1, max_length=128)
    fps_target: int = Field(default=30, ge=15, le=120)
    audio_offset_ms: float = Field(default=0.0, ge=-500.0, le=500.0)
    viseme_alignment: float = Field(default=0.95, ge=0.0, le=1.0)
    jitter_ms: float = Field(default=4.0, ge=0.0, le=500.0)
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=128)
    observed_latency_ms: float | None = Field(default=None)


class UpdateAvatarSessionRequest(BaseModel):
    """Validated payload for updating an avatar session with optimistic locking."""

    model_config = ConfigDict(extra="allow")

    expected_version: int = Field(..., ge=1)
    avatar_profile: str | None = Field(default=None, min_length=1, max_length=128)
    fps_target: int | None = Field(default=None, ge=15, le=120)
    audio_offset_ms: float = Field(default=0.0, ge=-500.0, le=500.0)
    viseme_alignment: float = Field(default=0.95, ge=0.0, le=1.0)
    jitter_ms: float = Field(default=4.0, ge=0.0, le=500.0)
    observed_latency_ms: float | None = Field(default=None)


class DegradedModeRequest(BaseModel):
    """Validated payload for toggling per-tenant degraded audio-only fallback."""

    degraded: bool


def evaluate_lip_sync_and_quality(
    *,
    fps_target: int,
    audio_offset_ms: float,
    viseme_alignment: float,
    jitter_ms: float,
    degraded: bool,
) -> LipSyncEvaluation:
    """Compute deterministic lip-sync score and multimodal fallback state."""
    clamped_viseme = max(0.0, min(1.0, float(viseme_alignment)))
    sync_penalty = min(0.65, abs(float(audio_offset_ms)) / 250.0)
    jitter_penalty = min(0.25, max(0.0, float(jitter_ms)) / 400.0)
    fps_factor = 1.0 if fps_target >= 24 else max(0.6, float(fps_target) / 24.0)

    raw_score = (
        (clamped_viseme * fps_factor) - (sync_penalty * 0.65) - (jitter_penalty * 0.35)
    )
    score = round(max(0.0, min(1.0, raw_score)), 4)

    if degraded:
        return LipSyncEvaluation(
            lip_sync_score=score,
            quality_grade="audio_only_fallback",
            status="degraded_audio_only",
            fallback_mode="audio_only_avatar",
            degraded_fallback_used=True,
            fallback_code=DEGRADED_FALLBACK_CODE,
        )

    if score >= 0.85:
        grade = "excellent"
    elif score >= 0.65:
        grade = "good"
    else:
        grade = "degraded"

    return LipSyncEvaluation(
        lip_sync_score=score,
        quality_grade=grade,
        status="active",
        fallback_mode="multimodal_video",
        degraded_fallback_used=False,
        fallback_code=None,
    )


class LiveAvatarRepository:
    """Layer 1: Thread-safe SQLite WAL repository for R27-F04."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = str(db_path)
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS live_call_core_f04_avatars (
                        id TEXT PRIMARY KEY,
                        tenant_id TEXT NOT NULL,
                        idempotency_key TEXT NOT NULL,
                        room_id TEXT NOT NULL,
                        avatar_profile TEXT NOT NULL,
                        fps_target INTEGER NOT NULL,
                        lip_sync_score REAL NOT NULL,
                        status TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        payload_hash TEXT NOT NULL,
                        audit_checksum TEXT NOT NULL,
                        version INTEGER NOT NULL DEFAULT 1,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        UNIQUE (tenant_id, idempotency_key)
                    );

                    CREATE INDEX IF NOT EXISTS idx_f04_avatars_tenant_created
                        ON live_call_core_f04_avatars (tenant_id, created_at);

                    CREATE INDEX IF NOT EXISTS idx_f04_avatars_tenant_room
                        ON live_call_core_f04_avatars (tenant_id, room_id);

                    CREATE TABLE IF NOT EXISTS live_call_core_f04_frames (
                        id TEXT PRIMARY KEY,
                        session_id TEXT NOT NULL
                            REFERENCES live_call_core_f04_avatars (id)
                            ON DELETE CASCADE,
                        tenant_id TEXT NOT NULL,
                        frame_index INTEGER NOT NULL,
                        audio_offset_ms REAL NOT NULL,
                        viseme_alignment REAL NOT NULL,
                        render_latency_ms REAL NOT NULL,
                        fallback_mode TEXT NOT NULL,
                        frame_attestation TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_f04_frames_session_index
                        ON live_call_core_f04_frames (session_id, frame_index);

                    CREATE TABLE IF NOT EXISTS live_call_core_f04_usage_ledger (
                        id TEXT PRIMARY KEY,
                        tenant_id TEXT NOT NULL,
                        session_id TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        billable_frames INTEGER NOT NULL DEFAULT 0,
                        render_latency_ms REAL NOT NULL DEFAULT 0.0,
                        fallback_used INTEGER NOT NULL DEFAULT 0,
                        audit_checksum TEXT NOT NULL,
                        recorded_at TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_f04_usage_tenant_recorded
                        ON live_call_core_f04_usage_ledger (tenant_id, recorded_at);
                    """
                )
                conn.commit()
            finally:
                conn.close()

    @staticmethod
    def _row_to_session(row: sqlite3.Row) -> LiveAvatarSession:
        return LiveAvatarSession(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            room_id=str(row["room_id"]),
            avatar_profile=str(row["avatar_profile"]),
            fps_target=int(row["fps_target"]),
            lip_sync_score=float(row["lip_sync_score"]),
            status=str(row["status"]),
            payload_json=str(row["payload_json"]),
            payload_hash=str(row["payload_hash"]),
            audit_checksum=str(row["audit_checksum"]),
            version=int(row["version"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    @staticmethod
    def _row_to_frame(row: sqlite3.Row) -> AvatarFrameRecord:
        return AvatarFrameRecord(
            id=str(row["id"]),
            session_id=str(row["session_id"]),
            tenant_id=str(row["tenant_id"]),
            frame_index=int(row["frame_index"]),
            audio_offset_ms=float(row["audio_offset_ms"]),
            viseme_alignment=float(row["viseme_alignment"]),
            render_latency_ms=float(row["render_latency_ms"]),
            fallback_mode=str(row["fallback_mode"]),
            frame_attestation=str(row["frame_attestation"]),
            created_at=str(row["created_at"]),
        )

    @staticmethod
    def _row_to_ledger(row: sqlite3.Row) -> UsageLedgerRecord:
        return UsageLedgerRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            session_id=str(row["session_id"]),
            event_type=str(row["event_type"]),
            billable_frames=int(row["billable_frames"]),
            render_latency_ms=float(row["render_latency_ms"]),
            fallback_used=bool(row["fallback_used"]),
            audit_checksum=str(row["audit_checksum"]),
            recorded_at=str(row["recorded_at"]),
        )

    def get_by_idempotency_key(
        self, tenant_id: str, idempotency_key: str
    ) -> LiveAvatarSession | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """
                    SELECT * FROM live_call_core_f04_avatars
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                return self._row_to_session(row) if row is not None else None
            finally:
                conn.close()

    def get_session(self, tenant_id: str, session_id: str) -> LiveAvatarSession | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """
                    SELECT * FROM live_call_core_f04_avatars
                    WHERE tenant_id = ? AND id = ?
                    """,
                    (tenant_id, session_id),
                ).fetchone()
                return self._row_to_session(row) if row is not None else None
            finally:
                conn.close()

    def list_sessions(self, tenant_id: str) -> list[LiveAvatarSession]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT * FROM live_call_core_f04_avatars
                    WHERE tenant_id = ?
                    ORDER BY created_at ASC, id ASC
                    """,
                    (tenant_id,),
                ).fetchall()
                return [self._row_to_session(row) for row in rows]
            finally:
                conn.close()

    def list_frames(self, tenant_id: str, session_id: str) -> list[AvatarFrameRecord]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT * FROM live_call_core_f04_frames
                    WHERE tenant_id = ? AND session_id = ?
                    ORDER BY frame_index ASC, created_at ASC
                    """,
                    (tenant_id, session_id),
                ).fetchall()
                return [self._row_to_frame(row) for row in rows]
            finally:
                conn.close()

    def count_frames_for_session(self, session_id: str) -> int:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """
                    SELECT COUNT(*) AS cnt FROM live_call_core_f04_frames
                    WHERE session_id = ?
                    """,
                    (session_id,),
                ).fetchone()
                return int(row["cnt"]) if row is not None else 0
            finally:
                conn.close()

    def list_usage_ledger(self, tenant_id: str) -> list[UsageLedgerRecord]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT * FROM live_call_core_f04_usage_ledger
                    WHERE tenant_id = ?
                    ORDER BY recorded_at ASC, id ASC
                    """,
                    (tenant_id,),
                ).fetchall()
                return [self._row_to_ledger(row) for row in rows]
            finally:
                conn.close()

    def insert_session_with_frame(
        self,
        session: LiveAvatarSession,
        frame: AvatarFrameRecord,
        ledger: UsageLedgerRecord,
    ) -> tuple[LiveAvatarSession, bool]:
        """Insert session, initial frame, and ledger atomically.

        Returns `(session, created)`. Raises `409 IDEMPOTENCY_CONFLICT` if the
        `(tenant_id, idempotency_key)` exists with a different `payload_hash`.
        """
        with self._lock:
            conn = self._connect()
            try:
                existing_row = conn.execute(
                    """
                    SELECT * FROM live_call_core_f04_avatars
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (session.tenant_id, session.idempotency_key),
                ).fetchone()
                if existing_row is not None:
                    existing = self._row_to_session(existing_row)
                    if hmac.compare_digest(existing.payload_hash, session.payload_hash):
                        return existing, False
                    raise AvatarSessionError(
                        409,
                        "IDEMPOTENCY_CONFLICT",
                        "Idempotency key already used with a different payload.",
                    )

                conn.execute(
                    """
                    INSERT INTO live_call_core_f04_avatars (
                        id, tenant_id, idempotency_key, room_id, avatar_profile,
                        fps_target, lip_sync_score, status, payload_json,
                        payload_hash, audit_checksum, version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session.id,
                        session.tenant_id,
                        session.idempotency_key,
                        session.room_id,
                        session.avatar_profile,
                        session.fps_target,
                        session.lip_sync_score,
                        session.status,
                        session.payload_json,
                        session.payload_hash,
                        session.audit_checksum,
                        session.version,
                        session.created_at,
                        session.updated_at,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO live_call_core_f04_frames (
                        id, session_id, tenant_id, frame_index, audio_offset_ms,
                        viseme_alignment, render_latency_ms, fallback_mode,
                        frame_attestation, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        frame.id,
                        frame.session_id,
                        frame.tenant_id,
                        frame.frame_index,
                        frame.audio_offset_ms,
                        frame.viseme_alignment,
                        frame.render_latency_ms,
                        frame.fallback_mode,
                        frame.frame_attestation,
                        frame.created_at,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO live_call_core_f04_usage_ledger (
                        id, tenant_id, session_id, event_type, billable_frames,
                        render_latency_ms, fallback_used, audit_checksum, recorded_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ledger.id,
                        ledger.tenant_id,
                        ledger.session_id,
                        ledger.event_type,
                        ledger.billable_frames,
                        ledger.render_latency_ms,
                        1 if ledger.fallback_used else 0,
                        ledger.audit_checksum,
                        ledger.recorded_at,
                    ),
                )
                conn.commit()
                return session, True
            except sqlite3.IntegrityError as exc:
                conn.rollback()
                raise AvatarSessionError(
                    409,
                    "IDEMPOTENCY_CONFLICT",
                    "Concurrent idempotency conflict detected.",
                ) from exc
            finally:
                conn.close()

    def update_session_optimistic(
        self,
        *,
        tenant_id: str,
        session_id: str,
        expected_version: int,
        updated: LiveAvatarSession,
        frame: AvatarFrameRecord,
        ledger: UsageLedgerRecord,
    ) -> LiveAvatarSession:
        """Update session with optimistic version check and append frame + ledger."""
        with self._lock:
            conn = self._connect()
            try:
                existing_row = conn.execute(
                    """
                    SELECT * FROM live_call_core_f04_avatars
                    WHERE tenant_id = ? AND id = ?
                    """,
                    (tenant_id, session_id),
                ).fetchone()
                if existing_row is None:
                    raise AvatarSessionError(
                        404,
                        "SESSION_NOT_FOUND",
                        "Avatar session not found for tenant.",
                    )
                current_version = int(existing_row["version"])
                if current_version != expected_version:
                    raise AvatarSessionError(
                        409,
                        "VERSION_CONFLICT",
                        f"Expected version {expected_version}, "
                        f"but current version is {current_version}.",
                        details={
                            "expected_version": expected_version,
                            "current_version": current_version,
                        },
                    )

                cursor = conn.execute(
                    """
                    UPDATE live_call_core_f04_avatars
                    SET avatar_profile = ?,
                        fps_target = ?,
                        lip_sync_score = ?,
                        status = ?,
                        payload_json = ?,
                        payload_hash = ?,
                        audit_checksum = ?,
                        version = ?,
                        updated_at = ?
                    WHERE tenant_id = ? AND id = ? AND version = ?
                    """,
                    (
                        updated.avatar_profile,
                        updated.fps_target,
                        updated.lip_sync_score,
                        updated.status,
                        updated.payload_json,
                        updated.payload_hash,
                        updated.audit_checksum,
                        updated.version,
                        updated.updated_at,
                        tenant_id,
                        session_id,
                        expected_version,
                    ),
                )
                if cursor.rowcount != 1:
                    conn.rollback()
                    raise AvatarSessionError(
                        409,
                        "VERSION_CONFLICT",
                        "Concurrent modification detected during update.",
                    )

                conn.execute(
                    """
                    INSERT INTO live_call_core_f04_frames (
                        id, session_id, tenant_id, frame_index, audio_offset_ms,
                        viseme_alignment, render_latency_ms, fallback_mode,
                        frame_attestation, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        frame.id,
                        frame.session_id,
                        frame.tenant_id,
                        frame.frame_index,
                        frame.audio_offset_ms,
                        frame.viseme_alignment,
                        frame.render_latency_ms,
                        frame.fallback_mode,
                        frame.frame_attestation,
                        frame.created_at,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO live_call_core_f04_usage_ledger (
                        id, tenant_id, session_id, event_type, billable_frames,
                        render_latency_ms, fallback_used, audit_checksum, recorded_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ledger.id,
                        ledger.tenant_id,
                        ledger.session_id,
                        ledger.event_type,
                        ledger.billable_frames,
                        ledger.render_latency_ms,
                        1 if ledger.fallback_used else 0,
                        ledger.audit_checksum,
                        ledger.recorded_at,
                    ),
                )
                conn.commit()
                return updated
            finally:
                conn.close()

    def delete_session(self, tenant_id: str, session_id: str) -> int:
        """Cascade-delete session and all child frames while keeping usage ledger immutable.

        Returns the number of deleted child frames. Raises 404 if not found.
        """
        with self._lock:
            conn = self._connect()
            try:
                existing_row = conn.execute(
                    """
                    SELECT id FROM live_call_core_f04_avatars
                    WHERE tenant_id = ? AND id = ?
                    """,
                    (tenant_id, session_id),
                ).fetchone()
                if existing_row is None:
                    raise AvatarSessionError(
                        404,
                        "SESSION_NOT_FOUND",
                        "Avatar session not found for tenant.",
                    )

                frames_cursor = conn.execute(
                    """
                    DELETE FROM live_call_core_f04_frames
                    WHERE tenant_id = ? AND session_id = ?
                    """,
                    (tenant_id, session_id),
                )
                deleted_frames = int(frames_cursor.rowcount)

                conn.execute(
                    """
                    DELETE FROM live_call_core_f04_avatars
                    WHERE tenant_id = ? AND id = ?
                    """,
                    (tenant_id, session_id),
                )
                conn.commit()
                return deleted_frames
            finally:
                conn.close()


class LiveAvatarService:
    """Layer 2: Domain logic, HMAC-SHA256 attestation, and per-tenant degradation."""

    def __init__(
        self,
        repository: LiveAvatarRepository,
        *,
        signing_secret: str | bytes | None = None,
    ) -> None:
        self._repo = repository
        self._signing_secret: bytes = require_secret(
            "LIVE_CALL_SEAL_SECRET",
            explicit_value=signing_secret,
        )
        self._degraded_lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(repository._db_path),
            feature_id="R27-F04",
            seal_secret=self._signing_secret,
        )

    def __repr__(self) -> str:
        return f"LiveAvatarService(degraded_tenant_count={len(self._degraded_tenants)})"

    def set_tenant_degraded(self, tenant_id: str, degraded: bool) -> None:
        """Enable or disable degraded audio-only fallback strictly for one tenant."""
        cleaned = tenant_id.strip()
        with self._degraded_lock:
            if degraded:
                self._degraded_tenants.add(cleaned)
            else:
                self._degraded_tenants.discard(cleaned)

    def is_tenant_degraded(self, tenant_id: str) -> bool:
        with self._degraded_lock:
            return tenant_id.strip() in self._degraded_tenants

    def _sign_hmac_sha256(self, payload: dict[str, Any]) -> str:
        canonical = _canonical_json(payload).encode("utf-8")
        return hmac.new(self._signing_secret, canonical, hashlib.sha256).hexdigest()

    def compute_audit_checksum(
        self,
        *,
        session_id: str,
        tenant_id: str,
        room_id: str,
        avatar_profile: str,
        fps_target: int,
        lip_sync_score: float,
        status: str,
        payload_hash: str,
        version: int,
    ) -> str:
        return self._sign_hmac_sha256(
            {
                "kind": "f04_session_audit",
                "session_id": session_id,
                "tenant_id": tenant_id,
                "room_id": room_id,
                "avatar_profile": avatar_profile,
                "fps_target": fps_target,
                "lip_sync_score": lip_sync_score,
                "status": status,
                "payload_hash": payload_hash,
                "version": version,
            }
        )

    def verify_audit_checksum(self, session: LiveAvatarSession) -> bool:
        expected = self.compute_audit_checksum(
            session_id=session.id,
            tenant_id=session.tenant_id,
            room_id=session.room_id,
            avatar_profile=session.avatar_profile,
            fps_target=session.fps_target,
            lip_sync_score=session.lip_sync_score,
            status=session.status,
            payload_hash=session.payload_hash,
            version=session.version,
        )
        return hmac.compare_digest(expected, session.audit_checksum)

    def compute_frame_attestation(
        self,
        *,
        frame_id: str,
        session_id: str,
        tenant_id: str,
        frame_index: int,
        audio_offset_ms: float,
        viseme_alignment: float,
        render_latency_ms: float,
        fallback_mode: str,
    ) -> str:
        return self._sign_hmac_sha256(
            {
                "kind": "f04_frame_attestation",
                "frame_id": frame_id,
                "session_id": session_id,
                "tenant_id": tenant_id,
                "frame_index": frame_index,
                "audio_offset_ms": audio_offset_ms,
                "viseme_alignment": viseme_alignment,
                "render_latency_ms": render_latency_ms,
                "fallback_mode": fallback_mode,
            }
        )

    def verify_frame_attestation(self, frame: AvatarFrameRecord) -> bool:
        expected = self.compute_frame_attestation(
            frame_id=frame.id,
            session_id=frame.session_id,
            tenant_id=frame.tenant_id,
            frame_index=frame.frame_index,
            audio_offset_ms=frame.audio_offset_ms,
            viseme_alignment=frame.viseme_alignment,
            render_latency_ms=frame.render_latency_ms,
            fallback_mode=frame.fallback_mode,
        )
        return hmac.compare_digest(expected, frame.frame_attestation)

    def create_session(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        req: CreateAvatarSessionRequest,
    ) -> tuple[
        LiveAvatarSession,
        list[AvatarFrameRecord],
        bool,
        LipSyncEvaluation,
        float,
    ]:
        """Create or replay a live avatar session with server-measured render latency."""
        started = time.perf_counter()
        degraded = self.is_tenant_degraded(tenant_id)

        evaluation = evaluate_lip_sync_and_quality(
            fps_target=req.fps_target,
            audio_offset_ms=req.audio_offset_ms,
            viseme_alignment=req.viseme_alignment,
            jitter_ms=req.jitter_ms,
            degraded=degraded,
        )

        # Canonical request fingerprint excludes any untrusted client latency fields.
        canonical_request = {
            "room_id": req.room_id,
            "avatar_profile": req.avatar_profile,
            "fps_target": req.fps_target,
            "audio_offset_ms": req.audio_offset_ms,
            "viseme_alignment": req.viseme_alignment,
            "jitter_ms": req.jitter_ms,
        }
        payload_hash = _sha256_hex(_canonical_json(canonical_request))

        # Server-measured render latency via perf_counter() — never trusts client value.
        render_latency_ms = round((time.perf_counter() - started) * 1000.0, 3)

        now = _utc_now_iso()
        session_id = f"avt_{uuid.uuid4().hex[:16]}"
        frame_id = f"frm_{uuid.uuid4().hex[:16]}"
        ledger_id = f"ldg_{uuid.uuid4().hex[:16]}"

        stored_payload = {
            **canonical_request,
            "quality_grade": evaluation.quality_grade,
            "fallback_mode": evaluation.fallback_mode,
            "fallback_code": evaluation.fallback_code,
            "degraded_fallback_used": evaluation.degraded_fallback_used,
            "render_latency_ms": render_latency_ms,
        }
        audit_checksum = self.compute_audit_checksum(
            session_id=session_id,
            tenant_id=tenant_id,
            room_id=req.room_id,
            avatar_profile=req.avatar_profile,
            fps_target=req.fps_target,
            lip_sync_score=evaluation.lip_sync_score,
            status=evaluation.status,
            payload_hash=payload_hash,
            version=1,
        )
        frame_attestation = self.compute_frame_attestation(
            frame_id=frame_id,
            session_id=session_id,
            tenant_id=tenant_id,
            frame_index=1,
            audio_offset_ms=req.audio_offset_ms,
            viseme_alignment=req.viseme_alignment,
            render_latency_ms=render_latency_ms,
            fallback_mode=evaluation.fallback_mode,
        )

        session = LiveAvatarSession(
            id=session_id,
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            room_id=req.room_id,
            avatar_profile=req.avatar_profile,
            fps_target=req.fps_target,
            lip_sync_score=evaluation.lip_sync_score,
            status=evaluation.status,
            payload_json=_canonical_json(stored_payload),
            payload_hash=payload_hash,
            audit_checksum=audit_checksum,
            version=1,
            created_at=now,
            updated_at=now,
        )
        frame = AvatarFrameRecord(
            id=frame_id,
            session_id=session_id,
            tenant_id=tenant_id,
            frame_index=1,
            audio_offset_ms=req.audio_offset_ms,
            viseme_alignment=req.viseme_alignment,
            render_latency_ms=render_latency_ms,
            fallback_mode=evaluation.fallback_mode,
            frame_attestation=frame_attestation,
            created_at=now,
        )
        ledger = UsageLedgerRecord(
            id=ledger_id,
            tenant_id=tenant_id,
            session_id=session_id,
            event_type="session_created",
            billable_frames=1,
            render_latency_ms=render_latency_ms,
            fallback_used=evaluation.degraded_fallback_used,
            audit_checksum=audit_checksum,
            recorded_at=now,
        )

        persisted, created = self._repo.insert_session_with_frame(
            session, frame, ledger
        )
        frames = self._repo.list_frames(tenant_id, persisted.id)
        if not created:
            replayed_payload: dict[str, Any] = json.loads(persisted.payload_json)
            replay_eval = LipSyncEvaluation(
                lip_sync_score=persisted.lip_sync_score,
                quality_grade=str(replayed_payload.get("quality_grade", "good")),
                status=persisted.status,
                fallback_mode=str(
                    replayed_payload.get("fallback_mode", "multimodal_video")
                ),
                degraded_fallback_used=bool(
                    replayed_payload.get("degraded_fallback_used", False)
                ),
                fallback_code=(
                    str(replayed_payload["fallback_code"])
                    if replayed_payload.get("fallback_code") is not None
                    else None
                ),
            )
            replay_latency = float(
                replayed_payload.get("render_latency_ms", render_latency_ms)
            )
            return persisted, frames, False, replay_eval, replay_latency

        return persisted, frames, True, evaluation, render_latency_ms

    def update_session(
        self,
        *,
        tenant_id: str,
        session_id: str,
        req: UpdateAvatarSessionRequest,
    ) -> tuple[
        LiveAvatarSession,
        list[AvatarFrameRecord],
        LipSyncEvaluation,
        float,
    ]:
        """Update session with optimistic locking, new attested frame, and ledger entry."""
        started = time.perf_counter()
        existing = self._repo.get_session(tenant_id, session_id)
        if existing is None:
            raise AvatarSessionError(
                404, "SESSION_NOT_FOUND", "Avatar session not found for tenant."
            )

        degraded = self.is_tenant_degraded(tenant_id)
        new_profile = req.avatar_profile or existing.avatar_profile
        new_fps = req.fps_target if req.fps_target is not None else existing.fps_target
        evaluation = evaluate_lip_sync_and_quality(
            fps_target=new_fps,
            audio_offset_ms=req.audio_offset_ms,
            viseme_alignment=req.viseme_alignment,
            jitter_ms=req.jitter_ms,
            degraded=degraded,
        )

        canonical_update = {
            "room_id": existing.room_id,
            "avatar_profile": new_profile,
            "fps_target": new_fps,
            "audio_offset_ms": req.audio_offset_ms,
            "viseme_alignment": req.viseme_alignment,
            "jitter_ms": req.jitter_ms,
        }
        new_payload_hash = _sha256_hex(_canonical_json(canonical_update))
        new_version = existing.version + 1
        render_latency_ms = round((time.perf_counter() - started) * 1000.0, 3)

        now = _utc_now_iso()
        stored_payload = {
            **canonical_update,
            "quality_grade": evaluation.quality_grade,
            "fallback_mode": evaluation.fallback_mode,
            "fallback_code": evaluation.fallback_code,
            "degraded_fallback_used": evaluation.degraded_fallback_used,
            "render_latency_ms": render_latency_ms,
        }
        audit_checksum = self.compute_audit_checksum(
            session_id=existing.id,
            tenant_id=tenant_id,
            room_id=existing.room_id,
            avatar_profile=new_profile,
            fps_target=new_fps,
            lip_sync_score=evaluation.lip_sync_score,
            status=evaluation.status,
            payload_hash=new_payload_hash,
            version=new_version,
        )

        existing_frames = self._repo.list_frames(tenant_id, session_id)
        next_frame_index = max((f.frame_index for f in existing_frames), default=0) + 1
        frame_id = f"frm_{uuid.uuid4().hex[:16]}"
        ledger_id = f"ldg_{uuid.uuid4().hex[:16]}"
        frame_attestation = self.compute_frame_attestation(
            frame_id=frame_id,
            session_id=existing.id,
            tenant_id=tenant_id,
            frame_index=next_frame_index,
            audio_offset_ms=req.audio_offset_ms,
            viseme_alignment=req.viseme_alignment,
            render_latency_ms=render_latency_ms,
            fallback_mode=evaluation.fallback_mode,
        )

        updated_session = LiveAvatarSession(
            id=existing.id,
            tenant_id=tenant_id,
            idempotency_key=existing.idempotency_key,
            room_id=existing.room_id,
            avatar_profile=new_profile,
            fps_target=new_fps,
            lip_sync_score=evaluation.lip_sync_score,
            status=evaluation.status,
            payload_json=_canonical_json(stored_payload),
            payload_hash=new_payload_hash,
            audit_checksum=audit_checksum,
            version=new_version,
            created_at=existing.created_at,
            updated_at=now,
        )
        frame = AvatarFrameRecord(
            id=frame_id,
            session_id=existing.id,
            tenant_id=tenant_id,
            frame_index=next_frame_index,
            audio_offset_ms=req.audio_offset_ms,
            viseme_alignment=req.viseme_alignment,
            render_latency_ms=render_latency_ms,
            fallback_mode=evaluation.fallback_mode,
            frame_attestation=frame_attestation,
            created_at=now,
        )
        ledger = UsageLedgerRecord(
            id=ledger_id,
            tenant_id=tenant_id,
            session_id=existing.id,
            event_type="session_updated",
            billable_frames=1,
            render_latency_ms=render_latency_ms,
            fallback_used=evaluation.degraded_fallback_used,
            audit_checksum=audit_checksum,
            recorded_at=now,
        )

        saved = self._repo.update_session_optimistic(
            tenant_id=tenant_id,
            session_id=session_id,
            expected_version=req.expected_version,
            updated=updated_session,
            frame=frame,
            ledger=ledger,
        )
        frames = self._repo.list_frames(tenant_id, session_id)
        return saved, frames, evaluation, render_latency_ms

    def get_session_with_frames(
        self, tenant_id: str, session_id: str
    ) -> tuple[LiveAvatarSession, list[AvatarFrameRecord]]:
        session = self._repo.get_session(tenant_id, session_id)
        if session is None:
            raise AvatarSessionError(
                404, "SESSION_NOT_FOUND", "Avatar session not found for tenant."
            )
        frames = self._repo.list_frames(tenant_id, session_id)
        return session, frames

    def list_sessions(self, tenant_id: str) -> list[LiveAvatarSession]:
        return self._repo.list_sessions(tenant_id)

    def list_frames(self, tenant_id: str, session_id: str) -> list[AvatarFrameRecord]:
        return self._repo.list_frames(tenant_id, session_id)

    def delete_session(self, tenant_id: str, session_id: str) -> int:
        return self._repo.delete_session(tenant_id, session_id)

    def recompute_session_score(self, tenant_id: str, session_id: str) -> float:
        """Recompute average lip-sync score from existing session & frames.

        Raises 404 if session was deleted so deleted sessions never resurrect.
        """
        session = self._repo.get_session(tenant_id, session_id)
        if session is None:
            raise AvatarSessionError(
                404, "SESSION_NOT_FOUND", "Avatar session not found for tenant."
            )
        frames = self._repo.list_frames(tenant_id, session_id)
        if not frames:
            return session.lip_sync_score
        degraded = self.is_tenant_degraded(tenant_id)
        scores = [
            evaluate_lip_sync_and_quality(
                fps_target=session.fps_target,
                audio_offset_ms=frame.audio_offset_ms,
                viseme_alignment=frame.viseme_alignment,
                jitter_ms=0.0,
                degraded=degraded,
            ).lip_sync_score
            for frame in frames
        ]
        return round(sum(scores) / len(scores), 4)

    def get_usage_summary(self, tenant_id: str) -> dict[str, Any]:
        entries = self._repo.list_usage_ledger(tenant_id)
        return {
            "tenant_id": tenant_id,
            "entry_count": len(entries),
            "total_billable_frames": sum(e.billable_frames for e in entries),
            "entries": [e.to_dict() for e in entries],
        }


def _domain_error_response(
    error: AvatarSessionError, correlation_id: str = ""
) -> JSONResponse:
    return JSONResponse(
        status_code=error.status_code,
        content={
            "code": error.code,
            "message": error.message,
            "retryable": error.retryable,
            "degraded_fallback_used": False,
            "correlation_id": correlation_id,
            "details": error.details,
        },
        headers={"Cache-Control": "no-store"},
    )


def create_app(
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard | None = None,
    *,
    signing_secret: str | bytes | None = None,
) -> FastAPI:
    """Layer 3: Create the fail-closed authenticated FastAPI v2 application."""
    repository = LiveAvatarRepository(db_path)
    service = LiveAvatarService(repository, signing_secret=signing_secret)
    guard = auth_guard if auth_guard is not None else LiveCallAuthGuard()

    app = FastAPI(
        title="R27-F04 Live Avatar & Multimodal Video Agents",
        version="2.0.0",
    )
    app.state.repository = repository
    app.state.service = service
    app.state.auth_guard = guard

    def _build_session_cloudevent(
        *,
        source: str,
        session: LiveAvatarSession,
        frame_count: int,
        action: str,
        degraded_fallback_used: bool,
        fallback_code: str | None,
    ) -> dict[str, Any]:
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=source,
            subject=session.id,
            tenant_id=session.tenant_id,
            data={
                "action": action,
                "session_id": session.id,
                "room_id": session.room_id,
                "avatar_profile": session.avatar_profile,
                "fps_target": session.fps_target,
                "lip_sync_score": session.lip_sync_score,
                "status": session.status,
                "version": session.version,
                "frame_count": frame_count,
                "degraded_fallback_used": degraded_fallback_used,
                "fallback_code": fallback_code,
            },
        )

    @app.post(API_BASE_PATH)
    async def create_avatar_session(
        request: Request,
        body: CreateAvatarSessionRequest,
    ) -> JSONResponse:
        correlation_id = request.headers.get("x-correlation-id", "")
        try:
            principal = guard.authenticate_and_authorize(
                dict(request.headers),
                required_tier=RoleTier.EDITOR,
                cookies=dict(request.cookies),
            )
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=correlation_id)

        idempotency_key = (
            request.headers.get("idempotency-key") or body.idempotency_key or ""
        ).strip()
        if not idempotency_key:
            return _domain_error_response(
                AvatarSessionError(
                    400,
                    "MISSING_IDEMPOTENCY_KEY",
                    "Idempotency-Key header or idempotency_key body field is required.",
                ),
                correlation_id=correlation_id,
            )

        try:
            session, frames, created, evaluation, latency_ms = service.create_session(
                tenant_id=principal.tenant_id,
                idempotency_key=idempotency_key,
                req=body,
            )
        except AvatarSessionError as exc:
            return _domain_error_response(exc, correlation_id=correlation_id)

        payload = session.to_dict(
            frames=frames,
            replayed=not created,
            degraded_fallback_used=evaluation.degraded_fallback_used,
            fallback_code=evaluation.fallback_code,
            server_render_latency_ms=latency_ms,
        )
        payload["cloudevent"] = _build_session_cloudevent(
            source=API_BASE_PATH,
            session=session,
            frame_count=len(frames),
            action="session_created" if created else "session_replayed",
            degraded_fallback_used=evaluation.degraded_fallback_used,
            fallback_code=evaluation.fallback_code,
        )
        return JSONResponse(
            status_code=201 if created else 200,
            content=payload,
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/degraded")
    async def toggle_degraded_mode(
        request: Request,
        body: DegradedModeRequest,
    ) -> JSONResponse:
        correlation_id = request.headers.get("x-correlation-id", "")
        try:
            principal = guard.authenticate_and_authorize(
                dict(request.headers),
                required_tier=RoleTier.ADMIN,
                cookies=dict(request.cookies),
            )
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=correlation_id)

        service.set_tenant_degraded(principal.tenant_id, body.degraded)
        fallback_code = DEGRADED_FALLBACK_CODE if body.degraded else None
        envelope = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=f"{API_BASE_PATH}/degraded",
            subject=f"tenant:{principal.tenant_id}",
            tenant_id=principal.tenant_id,
            data={
                "action": "degraded_mode_updated",
                "tenant_id": principal.tenant_id,
                "degraded_mode": body.degraded,
                "fallback_code": fallback_code,
            },
        )
        return JSONResponse(
            status_code=200,
            content={
                "tenant_id": principal.tenant_id,
                "degraded_mode": body.degraded,
                "fallback_code": fallback_code,
                "cloudevent": envelope,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/health")
    def avatar_health(
        request: Request,
    ) -> JSONResponse:
        correlation_id = request.headers.get("x-correlation-id", "")
        try:
            principal = guard.authenticate_and_authorize(
                request.headers, required_tier=RoleTier.VIEWER, cookies=request.cookies
            )
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=correlation_id)
        degraded = service.is_tenant_degraded(principal.tenant_id)
        return JSONResponse(
            status_code=200,
            content={
                "feature_id": "R27-F04",
                "tenant_id": principal.tenant_id,
                "status": "degraded" if degraded else "healthy",
                "degraded_fallback_used": degraded,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/stream")
    async def stream_avatar_events(request: Request) -> Response:
        correlation_id = request.headers.get("x-correlation-id", "")
        try:
            principal = guard.authenticate_and_authorize(
                dict(request.headers),
                required_tier=RoleTier.VIEWER,
                cookies=dict(request.cookies),
            )
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=correlation_id)

        async def _event_stream() -> AsyncIterator[str]:
            sessions = service.list_sessions(principal.tenant_id)
            degraded = service.is_tenant_degraded(principal.tenant_id)
            if not sessions:
                envelope = build_cloudevent(
                    event_type=CLOUDEVENT_TYPE,
                    source=f"{API_BASE_PATH}/stream",
                    subject=f"tenant:{principal.tenant_id}",
                    tenant_id=principal.tenant_id,
                    data={
                        "action": "stream_status",
                        "state": "degraded" if degraded else "empty",
                        "degraded_mode": degraded,
                        "fallback_code": DEGRADED_FALLBACK_CODE if degraded else None,
                        "session_count": 0,
                    },
                )
                yield (
                    f"event: {CLOUDEVENT_TYPE}\n"
                    f"data: {json.dumps(envelope, sort_keys=True)}\n\n"
                )
                return

            for sess in sessions:
                frames = service.list_frames(principal.tenant_id, sess.id)
                is_degraded_session = sess.status == "degraded_audio_only" or degraded
                envelope = _build_session_cloudevent(
                    source=f"{API_BASE_PATH}/stream",
                    session=sess,
                    frame_count=len(frames),
                    action="session_snapshot",
                    degraded_fallback_used=is_degraded_session,
                    fallback_code=(
                        DEGRADED_FALLBACK_CODE if is_degraded_session else None
                    ),
                )
                yield (
                    f"event: {CLOUDEVENT_TYPE}\n"
                    f"data: {json.dumps(envelope, sort_keys=True)}\n\n"
                )

        return StreamingResponse(
            _event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-store",
                "X-Accel-Buffering": "no",
            },
        )

    async def _handle_update_avatar_session(
        session_id: str,
        request: Request,
        body: UpdateAvatarSessionRequest,
    ) -> JSONResponse:
        correlation_id = request.headers.get("x-correlation-id", "")
        try:
            principal = guard.authenticate_and_authorize(
                dict(request.headers),
                required_tier=RoleTier.EDITOR,
                cookies=dict(request.cookies),
            )
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=correlation_id)

        try:
            session, frames, evaluation, latency_ms = service.update_session(
                tenant_id=principal.tenant_id,
                session_id=session_id,
                req=body,
            )
        except AvatarSessionError as exc:
            return _domain_error_response(exc, correlation_id=correlation_id)

        payload = session.to_dict(
            frames=frames,
            replayed=False,
            degraded_fallback_used=evaluation.degraded_fallback_used,
            fallback_code=evaluation.fallback_code,
            server_render_latency_ms=latency_ms,
        )
        payload["cloudevent"] = _build_session_cloudevent(
            source=f"{API_BASE_PATH}/{session.id}",
            session=session,
            frame_count=len(frames),
            action="session_updated",
            degraded_fallback_used=evaluation.degraded_fallback_used,
            fallback_code=evaluation.fallback_code,
        )
        return JSONResponse(
            status_code=200,
            content=payload,
            headers={"Cache-Control": "no-store"},
        )

    @app.put(f"{API_BASE_PATH}/{{session_id}}")
    async def update_avatar_session_put(
        session_id: str,
        request: Request,
        body: UpdateAvatarSessionRequest,
    ) -> JSONResponse:
        return await _handle_update_avatar_session(session_id, request, body)

    @app.patch(f"{API_BASE_PATH}/{{session_id}}")
    async def update_avatar_session_patch(
        session_id: str,
        request: Request,
        body: UpdateAvatarSessionRequest,
    ) -> JSONResponse:
        return await _handle_update_avatar_session(session_id, request, body)

    @app.get(API_BASE_PATH)
    async def list_avatar_sessions(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        correlation_id = request.headers.get("x-correlation-id", "")
        try:
            principal = guard.authenticate_and_authorize(
                dict(request.headers),
                required_tier=RoleTier.VIEWER,
                cookies=dict(request.cookies),
            )
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=correlation_id)

        sessions = service.list_sessions(principal.tenant_id)
        degraded = service.is_tenant_degraded(principal.tenant_id)
        usage = service.get_usage_summary(principal.tenant_id)
        all_items = [
            s.to_dict(
                degraded_fallback_used=(s.status == "degraded_audio_only"),
                fallback_code=(
                    DEGRADED_FALLBACK_CODE
                    if s.status == "degraded_audio_only"
                    else None
                ),
            )
            for s in sessions
        ]
        page = paginate_items(all_items, limit=limit, offset=offset)
        return JSONResponse(
            status_code=200,
            content={
                "tenant_id": principal.tenant_id,
                "degraded_mode": degraded,
                "fallback_code": DEGRADED_FALLBACK_CODE if degraded else None,
                **page,
                "usage_summary": {
                    "entry_count": usage["entry_count"],
                    "total_billable_frames": usage["total_billable_frames"],
                },
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/{{session_id}}")
    async def get_avatar_session(
        session_id: str,
        request: Request,
    ) -> JSONResponse:
        correlation_id = request.headers.get("x-correlation-id", "")
        try:
            principal = guard.authenticate_and_authorize(
                dict(request.headers),
                required_tier=RoleTier.VIEWER,
                cookies=dict(request.cookies),
            )
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=correlation_id)

        try:
            session, frames = service.get_session_with_frames(
                principal.tenant_id, session_id
            )
        except AvatarSessionError as exc:
            return _domain_error_response(exc, correlation_id=correlation_id)

        is_degraded_session = session.status == "degraded_audio_only"
        fallback_code = DEGRADED_FALLBACK_CODE if is_degraded_session else None
        payload = session.to_dict(
            frames=frames,
            degraded_fallback_used=is_degraded_session,
            fallback_code=fallback_code,
        )
        payload["cloudevent"] = _build_session_cloudevent(
            source=f"{API_BASE_PATH}/{session.id}",
            session=session,
            frame_count=len(frames),
            action="session_fetched",
            degraded_fallback_used=is_degraded_session,
            fallback_code=fallback_code,
        )
        return JSONResponse(
            status_code=200,
            content=payload,
            headers={"Cache-Control": "no-store"},
        )

    @app.delete(f"{API_BASE_PATH}/{{session_id}}")
    async def delete_avatar_session(
        session_id: str,
        request: Request,
    ) -> JSONResponse:
        correlation_id = request.headers.get("x-correlation-id", "")
        try:
            principal = guard.authenticate_and_authorize(
                dict(request.headers),
                required_tier=RoleTier.ADMIN,
                cookies=dict(request.cookies),
            )
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=correlation_id)

        try:
            deleted_frames = service.delete_session(principal.tenant_id, session_id)
        except AvatarSessionError as exc:
            return _domain_error_response(exc, correlation_id=correlation_id)

        usage = service.get_usage_summary(principal.tenant_id)
        return JSONResponse(
            status_code=200,
            content={
                "deleted": True,
                "session_id": session_id,
                "deleted_frames": deleted_frames,
                "usage_ledger_preserved": True,
                "usage_entry_count": usage["entry_count"],
                "total_billable_frames": usage["total_billable_frames"],
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/ui/r27-f04", response_class=HTMLResponse)
    async def render_console(
        state: str = Query(default="active"),
    ) -> HTMLResponse:
        html_body = render_live_avatar_console_html(
            state=state,
            api_base_path=API_BASE_PATH,
        )
        return HTMLResponse(
            content=html_body,
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F04",
        api_base="/api/v2/live_call/live-avatar-multimodal-video-agents",
        db_path=Path(db_path),
        auth_guard=guard,
        seal_secret=service._signing_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
