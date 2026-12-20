"""R27-F05: 100% 4-layer production Call Recording, PII/DTMF Redaction & PCI-DSS/HIPAA Compliance service."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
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

from .ui import render_call_recording_console

FEATURE_ID = "R27-F05"
EVENT_SCHEMA_TYPE = "com.sonora.r27.call_recording_redaction_compliance.v1"
API_BASE_PATH = "/api/v2/live_call/call-recording-redaction-compliance"
UI_BASE_PATH = "/ui/r27-f05"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f05_recordings.sql"
)

ComplianceProfile = Literal["PCI_DSS", "HIPAA", "PCI_HIPAA_DUAL", "GDPR_STANDARD"]
RedactionMode = Literal["strict_scrub", "dtmf_mute_and_pii", "audit_mask"]
RecordingStatus = Literal["active", "sealed", "degraded", "archived"]

_PAN_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_DTMF_RE = re.compile(r"\b(?:DTMF|PIN|CVV)\s*[:=#]?\s*([0-9*#]{3,12})\b", re.IGNORECASE)
_MRN_RE = re.compile(r"\bMRN[-:\s]?[A-Z0-9]{6,12}\b", re.IGNORECASE)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _compute_sha256(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class RedactionSpanInput(BaseModel):
    category: Literal["PAN", "SSN", "DTMF", "EMAIL", "MRN", "CUSTOM_PII"]
    start_ms: int = Field(ge=0)
    end_ms: int = Field(gt=0)
    replacement_token: str = Field(default="[REDACTED]", min_length=1, max_length=64)
    detector_confidence: float = Field(default=0.99, ge=0.0, le=1.0)


class RecordingCreateRequest(BaseModel):
    call_session_id: str = Field(min_length=3, max_length=128)
    title: str = Field(min_length=2, max_length=200)
    compliance_profile: ComplianceProfile = "PCI_HIPAA_DUAL"
    storage_uri: str = Field(min_length=8, max_length=512)
    retention_days: int = Field(default=365, ge=7, le=3650)
    legal_hold: bool = False
    redaction_mode: RedactionMode = "strict_scrub"
    total_duration_ms: int = Field(default=60000, ge=0, le=86400000)
    transcript_sample: str = Field(default="", max_length=32000)
    manual_spans: list[RedactionSpanInput] = Field(default_factory=list, max_length=256)


class RecordingUpdateRequest(BaseModel):
    expected_version: int = Field(ge=1)
    title: str | None = Field(default=None, min_length=2, max_length=200)
    compliance_profile: ComplianceProfile | None = None
    retention_days: int | None = Field(default=None, ge=7, le=3650)
    legal_hold: bool | None = None
    redaction_mode: RedactionMode | None = None
    status: RecordingStatus | None = None
    transcript_sample: str | None = Field(default=None, max_length=32000)
    manual_spans: list[RedactionSpanInput] | None = Field(default=None, max_length=256)


class RedactionResult(BaseModel):
    redacted_text: str
    spans: list[dict[str, Any]]
    redacted_bytes: int


def redact_transcript_and_spans(
    *,
    transcript: str,
    manual_spans: list[RedactionSpanInput],
    degraded: bool,
) -> RedactionResult:
    """Detect and scrub PCI-DSS / HIPAA / DTMF sensitive spans deterministically."""
    detected: list[dict[str, Any]] = []
    redacted = transcript
    redacted_bytes = 0

    def _replace_pan(match: re.Match[str]) -> str:
        nonlocal redacted_bytes
        raw = match.group(0)
        digits = re.sub(r"\D", "", raw)
        if not _luhn_valid(digits):
            return raw
        token = "[REDACTED_PAN]"
        redacted_bytes += len(raw.encode("utf-8"))
        detected.append(
            {
                "category": "PAN",
                "start_ms": match.start() * 10,
                "end_ms": max(match.end() * 10, match.start() * 10 + 10),
                "replacement_token": token,
                "detector_confidence": 0.96 if degraded else 0.995,
            }
        )
        return token

    redacted = _PAN_RE.sub(_replace_pan, redacted)

    for pattern, category, token in (
        (_SSN_RE, "SSN", "[REDACTED_SSN]"),
        (_DTMF_RE, "DTMF", "[REDACTED_DTMF]"),
        (_MRN_RE, "MRN", "[REDACTED_MRN]"),
        (_EMAIL_RE, "EMAIL", "[REDACTED_EMAIL]"),
    ):
        for m in pattern.finditer(redacted):
            redacted_bytes += len(m.group(0).encode("utf-8"))
            detected.append(
                {
                    "category": category,
                    "start_ms": m.start() * 10,
                    "end_ms": max(m.end() * 10, m.start() * 10 + 10),
                    "replacement_token": token,
                    "detector_confidence": 0.94 if degraded else 0.99,
                }
            )
        redacted = pattern.sub(token, redacted)

    for span in manual_spans:
        if span.end_ms <= span.start_ms:
            raise ValueError(
                "REDACTION_SPAN_INVALID: end_ms must be greater than start_ms"
            )
        detected.append(
            {
                "category": span.category,
                "start_ms": span.start_ms,
                "end_ms": span.end_ms,
                "replacement_token": span.replacement_token,
                "detector_confidence": span.detector_confidence,
            }
        )
        redacted_bytes += max(16, (span.end_ms - span.start_ms) // 10)

    return RedactionResult(
        redacted_text=redacted,
        spans=detected,
        redacted_bytes=redacted_bytes,
    )


class CallRecordingRepository:
    """SQLite WAL-backed durable persistence layer for R27-F05."""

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

    def create_recording(
        self,
        *,
        record: dict[str, Any],
        spans: list[dict[str, Any]],
        ledger_entry: dict[str, Any],
    ) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_core_f05_recordings (
                    id, tenant_id, call_session_id, title, compliance_profile,
                    storage_uri, retention_days, legal_hold, redaction_mode, status,
                    version, total_duration_ms, redacted_span_count,
                    compliance_seal_sha256, payload_sha256, degraded_fallback_used,
                    server_latency_ms, created_by, updated_by, created_at, updated_at
                ) VALUES (
                    :id, :tenant_id, :call_session_id, :title, :compliance_profile,
                    :storage_uri, :retention_days, :legal_hold, :redaction_mode, :status,
                    :version, :total_duration_ms, :redacted_span_count,
                    :compliance_seal_sha256, :payload_sha256, :degraded_fallback_used,
                    :server_latency_ms, :created_by, :updated_by, :created_at, :updated_at
                )
                """,
                record,
            )
            self._insert_spans(
                conn, record["tenant_id"], record["id"], spans, record["created_at"]
            )
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
        return self._hydrate(record, spans)

    def get_recording(self, tenant_id: str, recording_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_core_f05_recordings
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, recording_id),
            ).fetchone()
            if row is None:
                return None
            span_rows = conn.execute(
                """
                SELECT segment_id, category, start_ms, end_ms, replacement_token,
                       detector_confidence, created_at
                FROM live_call_core_f05_redaction_segments
                WHERE tenant_id = ? AND recording_id = ?
                ORDER BY start_ms ASC, segment_id ASC
                """,
                (tenant_id, recording_id),
            ).fetchall()
        return self._hydrate(dict(row), [dict(s) for s in span_rows])

    def list_recordings(
        self, tenant_id: str, *, limit: int = 50, offset: int = 0
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_core_f05_recordings
                WHERE tenant_id = ?
                ORDER BY updated_at DESC, id ASC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, limit, offset),
            ).fetchall()
            results: list[dict[str, Any]] = []
            for row in rows:
                row_dict = dict(row)
                span_rows = conn.execute(
                    """
                    SELECT segment_id, category, start_ms, end_ms, replacement_token,
                           detector_confidence, created_at
                    FROM live_call_core_f05_redaction_segments
                    WHERE tenant_id = ? AND recording_id = ?
                    ORDER BY start_ms ASC, segment_id ASC
                    """,
                    (tenant_id, row_dict["id"]),
                ).fetchall()
                results.append(self._hydrate(row_dict, [dict(s) for s in span_rows]))
        return results

    def update_recording(
        self,
        *,
        tenant_id: str,
        recording_id: str,
        expected_version: int,
        updated_fields: dict[str, Any],
        new_spans: list[dict[str, Any]] | None,
        ledger_entry: dict[str, Any],
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE live_call_core_f05_recordings
                SET title = :title,
                    compliance_profile = :compliance_profile,
                    retention_days = :retention_days,
                    legal_hold = :legal_hold,
                    redaction_mode = :redaction_mode,
                    status = :status,
                    version = :version,
                    redacted_span_count = :redacted_span_count,
                    compliance_seal_sha256 = :compliance_seal_sha256,
                    payload_sha256 = :payload_sha256,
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
                    "id": recording_id,
                    "expected_version": expected_version,
                },
            )
            if cursor.rowcount == 0:
                conn.rollback()
                return None
            if new_spans is not None:
                conn.execute(
                    """
                    DELETE FROM live_call_core_f05_redaction_segments
                    WHERE tenant_id = ? AND recording_id = ?
                    """,
                    (tenant_id, recording_id),
                )
                self._insert_spans(
                    conn,
                    tenant_id,
                    recording_id,
                    new_spans,
                    updated_fields["updated_at"],
                )
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
        return self.get_recording(tenant_id, recording_id)

    def delete_recording(
        self,
        *,
        tenant_id: str,
        recording_id: str,
        ledger_entry: dict[str, Any],
    ) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                DELETE FROM live_call_core_f05_recordings
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, recording_id),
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
                SELECT * FROM live_call_core_f05_usage_ledger
                WHERE tenant_id = ?
                ORDER BY recorded_at DESC, ledger_id DESC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def count_redaction_segments(self, tenant_id: str, recording_id: str) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM live_call_core_f05_redaction_segments
                WHERE tenant_id = ? AND recording_id = ?
                """,
                (tenant_id, recording_id),
            ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def _insert_spans(
        self,
        conn: sqlite3.Connection,
        tenant_id: str,
        recording_id: str,
        spans: list[dict[str, Any]],
        created_at: str,
    ) -> None:
        for span in spans:
            conn.execute(
                """
                INSERT INTO live_call_core_f05_redaction_segments (
                    segment_id, tenant_id, recording_id, category,
                    start_ms, end_ms, replacement_token, detector_confidence, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    span.get("segment_id") or f"seg-{uuid.uuid4().hex[:12]}",
                    tenant_id,
                    recording_id,
                    span["category"],
                    int(span["start_ms"]),
                    int(span["end_ms"]),
                    str(span["replacement_token"]),
                    float(span["detector_confidence"]),
                    created_at,
                ),
            )

    def _insert_ledger(self, conn: sqlite3.Connection, entry: dict[str, Any]) -> None:
        conn.execute(
            """
            INSERT INTO live_call_core_f05_usage_ledger (
                ledger_id, tenant_id, recording_id, actor_id, action,
                redacted_bytes, server_latency_ms, compliance_seal_sha256, recorded_at
            ) VALUES (
                :ledger_id, :tenant_id, :recording_id, :actor_id, :action,
                :redacted_bytes, :server_latency_ms, :compliance_seal_sha256, :recorded_at
            )
            """,
            entry,
        )

    @staticmethod
    def _hydrate(row: dict[str, Any], spans: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "call_session_id": row["call_session_id"],
            "title": row["title"],
            "compliance_profile": row["compliance_profile"],
            "storage_uri": row["storage_uri"],
            "retention_days": int(row["retention_days"]),
            "legal_hold": bool(row["legal_hold"]),
            "redaction_mode": row["redaction_mode"],
            "status": row["status"],
            "version": int(row["version"]),
            "total_duration_ms": int(row["total_duration_ms"]),
            "redacted_span_count": int(row["redacted_span_count"]),
            "compliance_seal_sha256": row["compliance_seal_sha256"],
            "payload_sha256": row["payload_sha256"],
            "degraded_fallback_used": bool(row["degraded_fallback_used"]),
            "server_latency_ms": float(row["server_latency_ms"]),
            "created_by": row["created_by"],
            "updated_by": row["updated_by"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "redaction_segments": spans,
        }


class CallRecordingService:
    """Domain orchestrator for R27-F05 with per-tenant degraded-mode isolation and HMAC sealing."""

    def __init__(
        self,
        *,
        db_path: str | Path,
        seal_secret: str | bytes | None = None,
    ) -> None:
        self.repo = CallRecordingRepository(db_path)
        self._seal_secret: bytes = require_secret(
            "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
        )
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(db_path),
            feature_id="R27-F05",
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

    def verify_seal(self, recording: dict[str, Any]) -> bool:
        expected = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": recording["id"],
                "tenant_id": recording["tenant_id"],
                "call_session_id": recording["call_session_id"],
                "compliance_profile": recording["compliance_profile"],
                "retention_days": recording["retention_days"],
                "legal_hold": recording["legal_hold"],
                "redaction_mode": recording["redaction_mode"],
                "version": recording["version"],
                "payload_sha256": recording["payload_sha256"],
            },
        )
        return hmac.compare_digest(expected, str(recording["compliance_seal_sha256"]))

    def create(
        self,
        principal: AuthenticatedPrincipal,
        req: RecordingCreateRequest,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        if not req.storage_uri.startswith(("s3://", "gs://", "vault://")):
            raise ValueError("STORAGE_URI_INVALID: must use s3://, gs://, or vault://")
        degraded = self.is_tenant_degraded(principal.tenant_id)
        redaction = redact_transcript_and_spans(
            transcript=req.transcript_sample,
            manual_spans=req.manual_spans,
            degraded=degraded,
        )
        rec_id = f"rec-{uuid.uuid4().hex[:12]}"
        now = _utc_now_iso()
        payload_sha256 = _compute_sha256(
            json.dumps(
                {
                    "redacted_text": redaction.redacted_text,
                    "storage_uri": req.storage_uri,
                    "spans": redaction.spans,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
        )
        status: RecordingStatus = "degraded" if degraded else "sealed"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": rec_id,
                "tenant_id": principal.tenant_id,
                "call_session_id": req.call_session_id,
                "compliance_profile": req.compliance_profile,
                "retention_days": req.retention_days,
                "legal_hold": req.legal_hold,
                "redaction_mode": req.redaction_mode,
                "version": 1,
                "payload_sha256": payload_sha256,
            },
        )
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        record = {
            "id": rec_id,
            "tenant_id": principal.tenant_id,
            "call_session_id": req.call_session_id,
            "title": req.title,
            "compliance_profile": req.compliance_profile,
            "storage_uri": req.storage_uri,
            "retention_days": req.retention_days,
            "legal_hold": int(req.legal_hold),
            "redaction_mode": req.redaction_mode,
            "status": status,
            "version": 1,
            "total_duration_ms": req.total_duration_ms,
            "redacted_span_count": len(redaction.spans),
            "compliance_seal_sha256": seal,
            "payload_sha256": payload_sha256,
            "degraded_fallback_used": int(degraded),
            "server_latency_ms": latency_ms,
            "created_by": principal.actor_id,
            "updated_by": principal.actor_id,
            "created_at": now,
            "updated_at": now,
        }
        ledger_entry = {
            "ledger_id": f"led-{uuid.uuid4().hex[:12]}",
            "tenant_id": principal.tenant_id,
            "recording_id": rec_id,
            "actor_id": principal.actor_id,
            "action": "CREATE_RECORDING",
            "redacted_bytes": redaction.redacted_bytes,
            "server_latency_ms": latency_ms,
            "compliance_seal_sha256": seal,
            "recorded_at": now,
        }
        created = self.repo.create_recording(
            record=record,
            spans=redaction.spans,
            ledger_entry=ledger_entry,
        )
        created["redacted_preview"] = redaction.redacted_text
        created["cloudevent"] = build_cloudevent(
            event_type=EVENT_SCHEMA_TYPE,
            source=API_BASE_PATH,
            subject=rec_id,
            tenant_id=principal.tenant_id,
            data={
                "recording_id": rec_id,
                "compliance_profile": req.compliance_profile,
                "status": status,
            },
        )
        return created

    def update(
        self,
        principal: AuthenticatedPrincipal,
        recording_id: str,
        req: RecordingUpdateRequest,
    ) -> tuple[dict[str, Any] | None, str | None]:
        started = time.perf_counter()
        existing = self.repo.get_recording(principal.tenant_id, recording_id)
        if existing is None:
            return None, "NOT_FOUND"
        if existing["version"] != req.expected_version:
            return None, "VERSION_CONFLICT"

        degraded = self.is_tenant_degraded(principal.tenant_id)
        new_spans: list[dict[str, Any]] | None = None
        redacted_bytes = 0
        payload_sha256 = str(existing["payload_sha256"])
        redacted_span_count = int(existing["redacted_span_count"])
        redacted_preview: str | None = None

        if req.transcript_sample is not None or req.manual_spans is not None:
            redaction = redact_transcript_and_spans(
                transcript=req.transcript_sample or "",
                manual_spans=req.manual_spans or [],
                degraded=degraded,
            )
            new_spans = redaction.spans
            redacted_bytes = redaction.redacted_bytes
            redacted_span_count = len(redaction.spans)
            redacted_preview = redaction.redacted_text
            payload_sha256 = _compute_sha256(
                json.dumps(
                    {
                        "redacted_text": redaction.redacted_text,
                        "storage_uri": existing["storage_uri"],
                        "spans": redaction.spans,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
            )

        next_version = int(existing["version"]) + 1
        title = req.title if req.title is not None else str(existing["title"])
        compliance_profile = (
            req.compliance_profile
            if req.compliance_profile is not None
            else str(existing["compliance_profile"])
        )
        retention_days = (
            req.retention_days
            if req.retention_days is not None
            else int(existing["retention_days"])
        )
        legal_hold = (
            req.legal_hold
            if req.legal_hold is not None
            else bool(existing["legal_hold"])
        )
        redaction_mode = (
            req.redaction_mode
            if req.redaction_mode is not None
            else str(existing["redaction_mode"])
        )
        status = (
            req.status
            if req.status is not None
            else ("degraded" if degraded else "sealed")
        )

        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": recording_id,
                "tenant_id": principal.tenant_id,
                "call_session_id": existing["call_session_id"],
                "compliance_profile": compliance_profile,
                "retention_days": retention_days,
                "legal_hold": legal_hold,
                "redaction_mode": redaction_mode,
                "version": next_version,
                "payload_sha256": payload_sha256,
            },
        )
        now = _utc_now_iso()
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        updated = self.repo.update_recording(
            tenant_id=principal.tenant_id,
            recording_id=recording_id,
            expected_version=req.expected_version,
            updated_fields={
                "title": title,
                "compliance_profile": compliance_profile,
                "retention_days": retention_days,
                "legal_hold": int(legal_hold),
                "redaction_mode": redaction_mode,
                "status": status,
                "version": next_version,
                "redacted_span_count": redacted_span_count,
                "compliance_seal_sha256": seal,
                "payload_sha256": payload_sha256,
                "degraded_fallback_used": int(degraded),
                "server_latency_ms": latency_ms,
                "updated_by": principal.actor_id,
                "updated_at": now,
            },
            new_spans=new_spans,
            ledger_entry={
                "ledger_id": f"led-{uuid.uuid4().hex[:12]}",
                "tenant_id": principal.tenant_id,
                "recording_id": recording_id,
                "actor_id": principal.actor_id,
                "action": "UPDATE_RECORDING",
                "redacted_bytes": redacted_bytes,
                "server_latency_ms": latency_ms,
                "compliance_seal_sha256": seal,
                "recorded_at": now,
            },
        )
        if updated is None:
            return None, "VERSION_CONFLICT"
        if redacted_preview is not None:
            updated["redacted_preview"] = redacted_preview
        return updated, None

    def delete(
        self,
        principal: AuthenticatedPrincipal,
        recording_id: str,
    ) -> tuple[bool, str | None]:
        started = time.perf_counter()
        existing = self.repo.get_recording(principal.tenant_id, recording_id)
        if existing is None:
            return False, "NOT_FOUND"
        if bool(existing["legal_hold"]):
            return False, "LEGAL_HOLD_ACTIVE"
        now = _utc_now_iso()
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        deleted = self.repo.delete_recording(
            tenant_id=principal.tenant_id,
            recording_id=recording_id,
            ledger_entry={
                "ledger_id": f"led-{uuid.uuid4().hex[:12]}",
                "tenant_id": principal.tenant_id,
                "recording_id": recording_id,
                "actor_id": principal.actor_id,
                "action": "DELETE_RECORDING",
                "redacted_bytes": 0,
                "server_latency_ms": latency_ms,
                "compliance_seal_sha256": str(existing["compliance_seal_sha256"]),
                "recorded_at": now,
            },
        )
        if not deleted:
            return False, "NOT_FOUND"
        return True, None


def create_call_recording_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Build the FastAPI v2 application for R27-F05 wired through LiveCallAuthGuard."""
    service = CallRecordingService(db_path=db_path, seal_secret=seal_secret)
    app = FastAPI(
        title="Live Call R27-F05 Call Recording & Redaction Compliance", version="2.0.0"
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

    @app.post(f"{API_BASE_PATH}/recordings", status_code=201)
    def create_recording(
        payload: RecordingCreateRequest,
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
        return JSONResponse(
            status_code=201,
            content=created,
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/recordings")
    def list_recordings(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        items = service.repo.list_recordings(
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

    @app.get(f"{API_BASE_PATH}/recordings/{{recording_id}}")
    def get_recording(
        recording_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        item = service.repo.get_recording(principal.tenant_id, recording_id)
        if item is None:
            return _err(
                404, "RECORDING_NOT_FOUND", "Recording not found", x_correlation_id
            )
        return JSONResponse(
            status_code=200,
            content={
                **item,
                "seal_verified": service.verify_seal(item),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.patch(f"{API_BASE_PATH}/recordings/{{recording_id}}")
    def update_recording(
        recording_id: str,
        payload: RecordingUpdateRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        try:
            updated, err_code = service.update(principal, recording_id, payload)
        except ValueError as exc:
            return _err(422, "VALIDATION_ERROR", str(exc), x_correlation_id)
        if err_code == "NOT_FOUND":
            return _err(
                404, "RECORDING_NOT_FOUND", "Recording not found", x_correlation_id
            )
        if err_code == "VERSION_CONFLICT" or updated is None:
            return _err(
                409,
                "OPTIMISTIC_LOCK_CONFLICT",
                "Recording version mismatch; refresh and retry.",
                x_correlation_id,
            )
        return JSONResponse(
            status_code=200,
            content=updated,
            headers={"Cache-Control": "no-store"},
        )

    @app.delete(f"{API_BASE_PATH}/recordings/{{recording_id}}")
    def delete_recording(
        recording_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        deleted, err_code = service.delete(principal, recording_id)
        if err_code == "NOT_FOUND":
            return _err(
                404, "RECORDING_NOT_FOUND", "Recording not found", x_correlation_id
            )
        if err_code == "LEGAL_HOLD_ACTIVE":
            return _err(
                409,
                "LEGAL_HOLD_ACTIVE",
                "Cannot delete a recording under active legal hold.",
                x_correlation_id,
            )
        return JSONResponse(
            status_code=200,
            content={
                "deleted": deleted,
                "id": recording_id,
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
        return JSONResponse(
            status_code=200,
            content={
                "tenant_id": principal.tenant_id,
                "degraded_mode": active,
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
            evt = build_cloudevent(
                event_type=EVENT_SCHEMA_TYPE,
                source=API_BASE_PATH,
                subject=principal.tenant_id,
                tenant_id=principal.tenant_id,
                data={
                    "feature_id": FEATURE_ID,
                    "degraded": service.is_tenant_degraded(principal.tenant_id),
                },
            )
            yield f"event: {EVENT_SCHEMA_TYPE}\ndata: {json.dumps(evt)}\n\n"

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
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
        items = service.repo.list_recordings(principal.tenant_id, limit=50, offset=0)
        if state_override in {"loading", "empty", "error", "active", "degraded"}:
            ui_state = state_override
        elif service.is_tenant_degraded(principal.tenant_id):
            ui_state = "degraded"
        elif not items:
            ui_state = "empty"
        else:
            ui_state = "active"
        html_doc = render_call_recording_console(
            tenant_id=principal.tenant_id,
            state=ui_state,
            recordings=items,
            error_message="Simulated compliance vault fault"
            if ui_state == "error"
            else "",
        )
        return HTMLResponse(
            content=html_doc,
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F05",
        api_base="/api/v2/live_call/call-recording-redaction-compliance",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=service._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
