"""R27-F06: 100% 4-layer production Warm Human-Agent SIP Transfer & Whisper service."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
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

from .ui import render_warm_transfer_console

FEATURE_ID = "R27-F06"
API_BASE_PATH = "/api/v2/live_call/warm-human-agent-sip-transfer-whisper"
UI_BASE_PATH = "/ui/r27-f06"
CLOUDEVENT_TYPE = "com.sonora.r27.warm_human_agent_sip_transfer_whisper.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f06_transfers.sql"
)

TransferStatus = Literal[
    "ringing", "whisper_briefing", "bridged", "completed", "aborted"
]
WhisperNoteCategory = Literal[
    "context", "sentiment", "compliance", "escalation", "handoff"
]

ALLOWED_STATUS_TRANSITIONS: dict[TransferStatus, frozenset[TransferStatus]] = {
    "ringing": frozenset({"whisper_briefing", "aborted"}),
    "whisper_briefing": frozenset({"bridged", "aborted"}),
    "bridged": frozenset({"completed", "aborted"}),
    "completed": frozenset(),
    "aborted": frozenset(),
}

_RRF_K = 60
_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SIP_USER_RE = re.compile(r"^[A-Za-z0-9._!~*'()&=+$,;?/-]{1,128}$")
_FORBIDDEN_HOST_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _compute_sha256(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _is_forbidden_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_forbidden_ip(ip.ipv4_mapped)
    return bool(
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


def validate_sip_uri(uri: str) -> str:
    """Validate that a SIP URI uses sip:/sips: and targets a public, SSRF-safe host."""
    cleaned = uri.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError("SSRF_UNSAFE_SIP_URI: SIP URI must not contain whitespace.")

    lower_uri = cleaned.lower()
    if lower_uri.startswith("sips:"):
        remainder = cleaned[5:]
    elif lower_uri.startswith("sip:"):
        remainder = cleaned[4:]
    else:
        raise ValueError(
            "SSRF_UNSAFE_SIP_URI: target_sip_uri must start with sip: or sips:."
        )

    # Strip SIP URI parameters (;...) and headers (?...)
    authority = remainder.split("?", 1)[0].split(";", 1)[0]
    if not authority:
        raise ValueError("SSRF_UNSAFE_SIP_URI: missing SIP authority.")

    if "@" in authority:
        user_part, hostport = authority.rsplit("@", 1)
        if not user_part or not _SIP_USER_RE.match(user_part):
            raise ValueError("SSRF_UNSAFE_SIP_URI: invalid SIP userinfo.")
    else:
        hostport = authority

    if not hostport:
        raise ValueError("SSRF_UNSAFE_SIP_URI: missing SIP host.")

    host: str
    port_str: str | None = None
    if hostport.startswith("["):
        end_bracket = hostport.find("]")
        if end_bracket == -1:
            raise ValueError("SSRF_UNSAFE_SIP_URI: malformed IPv6 literal.")
        host = hostport[1:end_bracket]
        after = hostport[end_bracket + 1 :]
        if after:
            if not after.startswith(":"):
                raise ValueError("SSRF_UNSAFE_SIP_URI: malformed IPv6 hostport.")
            port_str = after[1:]
    elif ":" in hostport:
        host, port_str = hostport.rsplit(":", 1)
    else:
        host = hostport

    if port_str is not None:
        if not port_str.isdigit():
            raise ValueError("SSRF_UNSAFE_SIP_URI: invalid SIP port.")
        port_val = int(port_str)
        if not (1 <= port_val <= 65535):
            raise ValueError("SSRF_UNSAFE_SIP_URI: SIP port out of range.")

    normalized_host = host.strip().lower().rstrip(".")
    if not normalized_host:
        raise ValueError("SSRF_UNSAFE_SIP_URI: empty SIP host.")

    if normalized_host == "localhost" or normalized_host.endswith(
        _FORBIDDEN_HOST_SUFFIXES
    ):
        raise ValueError(
            "SSRF_UNSAFE_SIP_URI: loopback or internal hostname is forbidden."
        )

    # Reject IP literals in loopback, RFC1918 private, link-local, or non-global ranges
    parsed_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        parsed_ip = ipaddress.ip_address(normalized_host)
    except ValueError:
        parsed_ip = None

    if parsed_ip is not None:
        if _is_forbidden_ip(parsed_ip):
            raise ValueError("SSRF_UNSAFE_SIP_URI: non-public IP address is forbidden.")
        return cleaned

    # Require a valid multi-label public DNS hostname
    labels = normalized_host.split(".")
    if len(labels) < 2:
        raise ValueError("SSRF_UNSAFE_SIP_URI: single-label hostnames are forbidden.")
    if labels[-1].isdigit():
        raise ValueError("SSRF_UNSAFE_SIP_URI: numeric-only TLD is forbidden.")
    for label in labels:
        if not _HOSTNAME_LABEL_RE.match(label):
            raise ValueError(
                "SSRF_UNSAFE_SIP_URI: invalid DNS hostname label in SIP URI."
            )

    return cleaned


class QueueCandidateInput(BaseModel):
    queue_id: str = Field(min_length=2, max_length=64)
    skill_match_rank: int = Field(default=1, ge=1, le=1000)
    wait_time_rank: int = Field(default=1, ge=1, le=1000)
    csat_rank: int = Field(default=1, ge=1, le=1000)


class WhisperNoteInput(BaseModel):
    category: WhisperNoteCategory = "context"
    content: str = Field(min_length=1, max_length=2000)


class TransferCreateRequest(BaseModel):
    call_session_id: str = Field(min_length=3, max_length=128)
    target_sip_uri: str = Field(min_length=6, max_length=512)
    agent_queue: str = Field(default="tier2-escalation", min_length=2, max_length=64)
    whisper_brief: str = Field(min_length=4, max_length=4000)
    idempotency_key: str | None = Field(default=None, min_length=4, max_length=128)
    queue_candidates: list[QueueCandidateInput] = Field(
        default_factory=list, max_length=64
    )
    whisper_notes: list[WhisperNoteInput] = Field(default_factory=list, max_length=64)


class TransferUpdateRequest(BaseModel):
    expected_version: int = Field(ge=1)
    status: TransferStatus | None = None
    target_sip_uri: str | None = Field(default=None, min_length=6, max_length=512)
    agent_queue: str | None = Field(default=None, min_length=2, max_length=64)
    whisper_brief: str | None = Field(default=None, min_length=4, max_length=4000)
    append_notes: list[WhisperNoteInput] = Field(default_factory=list, max_length=64)


def compute_rrf_queue_score(
    *,
    default_queue: str,
    candidates: list[QueueCandidateInput],
    degraded: bool,
) -> tuple[str, float, list[dict[str, Any]]]:
    """Deterministically rank human-agent queues via Reciprocal Rank Fusion (RRF, k=60)."""
    effective_candidates = (
        candidates
        if candidates
        else [
            QueueCandidateInput(
                queue_id=default_queue,
                skill_match_rank=1,
                wait_time_rank=1,
                csat_rank=1,
            )
        ]
    )

    scored: list[dict[str, Any]] = []
    for cand in effective_candidates:
        if degraded:
            # Degraded deterministic fallback uses wait-time signal only
            score = round(1.0 / (_RRF_K + cand.wait_time_rank), 6)
        else:
            score = round(
                (1.0 / (_RRF_K + cand.skill_match_rank))
                + (1.0 / (_RRF_K + cand.wait_time_rank))
                + (1.0 / (_RRF_K + cand.csat_rank)),
                6,
            )
        scored.append(
            {
                "queue_id": cand.queue_id,
                "rrf_rank_score": score,
                "skill_match_rank": cand.skill_match_rank,
                "wait_time_rank": cand.wait_time_rank,
                "csat_rank": cand.csat_rank,
            }
        )

    scored.sort(
        key=lambda item: (-float(item["rrf_rank_score"]), str(item["queue_id"]))
    )
    winner = scored[0]
    return str(winner["queue_id"]), float(winner["rrf_rank_score"]), scored


class WarmTransferRepository:
    """SQLite WAL-backed durable persistence layer for R27-F06."""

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

    def get_by_idempotency_key(
        self, tenant_id: str, idempotency_key: str
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_core_f06_transfers
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
            if row is None:
                return None
            row_dict = dict(row)
            notes = self._fetch_notes(conn, tenant_id, str(row_dict["id"]))
        return self._hydrate(row_dict, notes)

    def create_transfer(
        self,
        *,
        record: dict[str, Any],
        notes: list[dict[str, Any]],
        ledger_entry: dict[str, Any],
    ) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_core_f06_transfers (
                    id, tenant_id, version, idempotency_key, idempotency_payload_sha256,
                    call_session_id, target_sip_uri, agent_queue, whisper_brief, status,
                    rrf_rank_score, transfer_seal_sha256, degraded_fallback_used,
                    server_latency_ms, created_by, updated_by, created_at, updated_at
                ) VALUES (
                    :id, :tenant_id, :version, :idempotency_key, :idempotency_payload_sha256,
                    :call_session_id, :target_sip_uri, :agent_queue, :whisper_brief, :status,
                    :rrf_rank_score, :transfer_seal_sha256, :degraded_fallback_used,
                    :server_latency_ms, :created_by, :updated_by, :created_at, :updated_at
                )
                """,
                record,
            )
            inserted_notes = self._insert_notes(
                conn,
                str(record["tenant_id"]),
                str(record["id"]),
                notes,
                str(record["created_at"]),
            )
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
        return self._hydrate(record, inserted_notes)

    def get_transfer(self, tenant_id: str, transfer_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_core_f06_transfers
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, transfer_id),
            ).fetchone()
            if row is None:
                return None
            notes = self._fetch_notes(conn, tenant_id, transfer_id)
        return self._hydrate(dict(row), notes)

    def list_transfers(
        self, tenant_id: str, *, limit: int = 50, offset: int = 0
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_core_f06_transfers
                WHERE tenant_id = ?
                ORDER BY updated_at DESC, id ASC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, limit, offset),
            ).fetchall()
            results: list[dict[str, Any]] = []
            for row in rows:
                row_dict = dict(row)
                notes = self._fetch_notes(conn, tenant_id, str(row_dict["id"]))
                results.append(self._hydrate(row_dict, notes))
        return results

    def update_transfer(
        self,
        *,
        tenant_id: str,
        transfer_id: str,
        expected_version: int,
        updated_fields: dict[str, Any],
        append_notes: list[dict[str, Any]],
        ledger_entry: dict[str, Any],
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE live_call_core_f06_transfers
                SET target_sip_uri = :target_sip_uri,
                    agent_queue = :agent_queue,
                    whisper_brief = :whisper_brief,
                    status = :status,
                    version = :version,
                    transfer_seal_sha256 = :transfer_seal_sha256,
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
                    "id": transfer_id,
                    "expected_version": expected_version,
                },
            )
            if cursor.rowcount == 0:
                conn.rollback()
                return None
            if append_notes:
                self._insert_notes(
                    conn,
                    tenant_id,
                    transfer_id,
                    append_notes,
                    str(updated_fields["updated_at"]),
                )
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
        return self.get_transfer(tenant_id, transfer_id)

    def delete_transfer(
        self,
        *,
        tenant_id: str,
        transfer_id: str,
        ledger_entry: dict[str, Any],
    ) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                DELETE FROM live_call_core_f06_transfers
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, transfer_id),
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
                SELECT * FROM live_call_core_f06_usage_ledger
                WHERE tenant_id = ?
                ORDER BY recorded_at DESC, ledger_id DESC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def count_whisper_notes(self, tenant_id: str, transfer_id: str) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM live_call_core_f06_whisper_notes
                WHERE tenant_id = ? AND transfer_id = ?
                """,
                (tenant_id, transfer_id),
            ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def _fetch_notes(
        self, conn: sqlite3.Connection, tenant_id: str, transfer_id: str
    ) -> list[dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT note_id, author_id, category, content, created_at
            FROM live_call_core_f06_whisper_notes
            WHERE tenant_id = ? AND transfer_id = ?
            ORDER BY created_at ASC, note_id ASC
            """,
            (tenant_id, transfer_id),
        ).fetchall()
        return [dict(r) for r in rows]

    def _insert_notes(
        self,
        conn: sqlite3.Connection,
        tenant_id: str,
        transfer_id: str,
        notes: list[dict[str, Any]],
        created_at: str,
    ) -> list[dict[str, Any]]:
        inserted: list[dict[str, Any]] = []
        for note in notes:
            note_id = str(note.get("note_id") or f"wsp-{uuid.uuid4().hex[:12]}")
            row_data = {
                "note_id": note_id,
                "author_id": str(note["author_id"]),
                "category": str(note["category"]),
                "content": str(note["content"]),
                "created_at": created_at,
            }
            conn.execute(
                """
                INSERT INTO live_call_core_f06_whisper_notes (
                    note_id, tenant_id, transfer_id, author_id, category, content, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row_data["note_id"],
                    tenant_id,
                    transfer_id,
                    row_data["author_id"],
                    row_data["category"],
                    row_data["content"],
                    row_data["created_at"],
                ),
            )
            inserted.append(row_data)
        return inserted

    def _insert_ledger(self, conn: sqlite3.Connection, entry: dict[str, Any]) -> None:
        conn.execute(
            """
            INSERT INTO live_call_core_f06_usage_ledger (
                ledger_id, tenant_id, transfer_id, actor_id, action, status_after,
                rrf_rank_score, server_latency_ms, transfer_seal_sha256, recorded_at
            ) VALUES (
                :ledger_id, :tenant_id, :transfer_id, :actor_id, :action, :status_after,
                :rrf_rank_score, :server_latency_ms, :transfer_seal_sha256, :recorded_at
            )
            """,
            entry,
        )

    @staticmethod
    def _hydrate(row: dict[str, Any], notes: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "version": int(row["version"]),
            "idempotency_key": row["idempotency_key"],
            "idempotency_payload_sha256": row["idempotency_payload_sha256"],
            "call_session_id": row["call_session_id"],
            "target_sip_uri": row["target_sip_uri"],
            "agent_queue": row["agent_queue"],
            "whisper_brief": row["whisper_brief"],
            "status": row["status"],
            "rrf_rank_score": float(row["rrf_rank_score"]),
            "transfer_seal_sha256": row["transfer_seal_sha256"],
            "degraded_fallback_used": bool(row["degraded_fallback_used"]),
            "server_latency_ms": float(row["server_latency_ms"]),
            "created_by": row["created_by"],
            "updated_by": row["updated_by"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "whisper_notes": notes,
        }


class WarmTransferService:
    """Domain orchestrator for R27-F06 with RRF queue scoring, SSRF guard, and HMAC sealing."""

    def __init__(
        self,
        *,
        db_path: str | Path,
        seal_secret: str | bytes | None = None,
    ) -> None:
        self.repo = WarmTransferRepository(db_path)
        self._seal_secret: bytes = require_secret(
            "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
        )
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(db_path),
            feature_id="R27-F06",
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

    def _build_seal(self, payload: dict[str, Any]) -> str:
        return _compute_hmac_seal(
            self._seal_secret,
            {
                "id": payload["id"],
                "tenant_id": payload["tenant_id"],
                "version": int(payload["version"]),
                "call_session_id": payload["call_session_id"],
                "target_sip_uri": payload["target_sip_uri"],
                "agent_queue": payload["agent_queue"],
                "whisper_brief": payload["whisper_brief"],
                "status": payload["status"],
                "rrf_rank_score": round(float(payload["rrf_rank_score"]), 6),
            },
        )

    def verify_seal(self, transfer: dict[str, Any]) -> bool:
        expected = self._build_seal(transfer)
        return hmac.compare_digest(expected, str(transfer["transfer_seal_sha256"]))

    def create(
        self,
        principal: AuthenticatedPrincipal,
        req: TransferCreateRequest,
        *,
        header_idempotency_key: str | None = None,
    ) -> tuple[dict[str, Any] | None, str | None, bool]:
        """Create a warm SIP transfer with idempotency replay/conflict handling.

        Returns ``(transfer, error_code, is_replay)``.
        """
        started = time.perf_counter()
        validated_uri = validate_sip_uri(req.target_sip_uri)

        effective_key = (
            header_idempotency_key.strip()
            if header_idempotency_key and header_idempotency_key.strip()
            else (req.idempotency_key.strip() if req.idempotency_key else None)
        )

        payload_digest = _compute_sha256(
            json.dumps(
                {
                    "call_session_id": req.call_session_id,
                    "target_sip_uri": validated_uri,
                    "agent_queue": req.agent_queue,
                    "whisper_brief": req.whisper_brief,
                    "queue_candidates": [c.model_dump() for c in req.queue_candidates],
                    "whisper_notes": [n.model_dump() for n in req.whisper_notes],
                },
                sort_keys=True,
                separators=(",", ":"),
            )
        )

        if effective_key is not None:
            existing = self.repo.get_by_idempotency_key(
                principal.tenant_id, effective_key
            )
            if existing is not None:
                if existing["idempotency_payload_sha256"] == payload_digest:
                    return existing, None, True
                return None, "IDEMPOTENCY_CONFLICT", False

        degraded = self.is_tenant_degraded(principal.tenant_id)
        selected_queue, rrf_score, ranked_candidates = compute_rrf_queue_score(
            default_queue=req.agent_queue,
            candidates=req.queue_candidates,
            degraded=degraded,
        )

        transfer_id = f"xfr-{uuid.uuid4().hex[:12]}"
        now = _utc_now_iso()
        initial_status: TransferStatus = "ringing"

        seal = self._build_seal(
            {
                "id": transfer_id,
                "tenant_id": principal.tenant_id,
                "version": 1,
                "call_session_id": req.call_session_id,
                "target_sip_uri": validated_uri,
                "agent_queue": selected_queue,
                "whisper_brief": req.whisper_brief,
                "status": initial_status,
                "rrf_rank_score": rrf_score,
            }
        )
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)

        record = {
            "id": transfer_id,
            "tenant_id": principal.tenant_id,
            "version": 1,
            "idempotency_key": effective_key,
            "idempotency_payload_sha256": payload_digest,
            "call_session_id": req.call_session_id,
            "target_sip_uri": validated_uri,
            "agent_queue": selected_queue,
            "whisper_brief": req.whisper_brief,
            "status": initial_status,
            "rrf_rank_score": rrf_score,
            "transfer_seal_sha256": seal,
            "degraded_fallback_used": int(degraded),
            "server_latency_ms": latency_ms,
            "created_by": principal.actor_id,
            "updated_by": principal.actor_id,
            "created_at": now,
            "updated_at": now,
        }
        notes = [
            {
                "author_id": principal.actor_id,
                "category": note.category,
                "content": note.content,
            }
            for note in req.whisper_notes
        ]
        ledger_entry = {
            "ledger_id": f"led-{uuid.uuid4().hex[:12]}",
            "tenant_id": principal.tenant_id,
            "transfer_id": transfer_id,
            "actor_id": principal.actor_id,
            "action": "CREATE_TRANSFER",
            "status_after": initial_status,
            "rrf_rank_score": rrf_score,
            "server_latency_ms": latency_ms,
            "transfer_seal_sha256": seal,
            "recorded_at": now,
        }
        try:
            created = self.repo.create_transfer(
                record=record, notes=notes, ledger_entry=ledger_entry
            )
        except sqlite3.IntegrityError:
            if effective_key is not None:
                existing = self.repo.get_by_idempotency_key(
                    principal.tenant_id, effective_key
                )
                if existing is not None:
                    if existing["idempotency_payload_sha256"] == payload_digest:
                        return existing, None, True
                    return None, "IDEMPOTENCY_CONFLICT", False
            raise

        created["ranked_candidates"] = ranked_candidates
        return created, None, False

    def update(
        self,
        principal: AuthenticatedPrincipal,
        transfer_id: str,
        req: TransferUpdateRequest,
    ) -> tuple[dict[str, Any] | None, str | None]:
        started = time.perf_counter()
        existing = self.repo.get_transfer(principal.tenant_id, transfer_id)
        if existing is None:
            return None, "NOT_FOUND"
        if int(existing["version"]) != req.expected_version:
            return None, "VERSION_CONFLICT"

        current_status: TransferStatus = existing["status"]
        next_status: TransferStatus = (
            req.status if req.status is not None else current_status
        )
        if next_status != current_status:
            allowed_next = ALLOWED_STATUS_TRANSITIONS[current_status]
            if next_status not in allowed_next:
                raise ValueError(
                    f"INVALID_STATE_TRANSITION: cannot transition from '{current_status}' to '{next_status}'."
                )

        target_sip_uri = (
            validate_sip_uri(req.target_sip_uri)
            if req.target_sip_uri is not None
            else str(existing["target_sip_uri"])
        )
        agent_queue = (
            req.agent_queue
            if req.agent_queue is not None
            else str(existing["agent_queue"])
        )
        whisper_brief = (
            req.whisper_brief
            if req.whisper_brief is not None
            else str(existing["whisper_brief"])
        )
        next_version = int(existing["version"]) + 1
        degraded = self.is_tenant_degraded(principal.tenant_id)
        rrf_score = float(existing["rrf_rank_score"])

        seal = self._build_seal(
            {
                "id": transfer_id,
                "tenant_id": principal.tenant_id,
                "version": next_version,
                "call_session_id": existing["call_session_id"],
                "target_sip_uri": target_sip_uri,
                "agent_queue": agent_queue,
                "whisper_brief": whisper_brief,
                "status": next_status,
                "rrf_rank_score": rrf_score,
            }
        )
        now = _utc_now_iso()
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)

        append_notes = [
            {
                "author_id": principal.actor_id,
                "category": note.category,
                "content": note.content,
            }
            for note in req.append_notes
        ]

        updated = self.repo.update_transfer(
            tenant_id=principal.tenant_id,
            transfer_id=transfer_id,
            expected_version=req.expected_version,
            updated_fields={
                "target_sip_uri": target_sip_uri,
                "agent_queue": agent_queue,
                "whisper_brief": whisper_brief,
                "status": next_status,
                "version": next_version,
                "transfer_seal_sha256": seal,
                "degraded_fallback_used": int(degraded),
                "server_latency_ms": latency_ms,
                "updated_by": principal.actor_id,
                "updated_at": now,
            },
            append_notes=append_notes,
            ledger_entry={
                "ledger_id": f"led-{uuid.uuid4().hex[:12]}",
                "tenant_id": principal.tenant_id,
                "transfer_id": transfer_id,
                "actor_id": principal.actor_id,
                "action": "UPDATE_TRANSFER",
                "status_after": next_status,
                "rrf_rank_score": rrf_score,
                "server_latency_ms": latency_ms,
                "transfer_seal_sha256": seal,
                "recorded_at": now,
            },
        )
        if updated is None:
            return None, "VERSION_CONFLICT"
        return updated, None

    def delete(
        self,
        principal: AuthenticatedPrincipal,
        transfer_id: str,
    ) -> tuple[bool, str | None]:
        started = time.perf_counter()
        existing = self.repo.get_transfer(principal.tenant_id, transfer_id)
        if existing is None:
            return False, "NOT_FOUND"
        now = _utc_now_iso()
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        deleted = self.repo.delete_transfer(
            tenant_id=principal.tenant_id,
            transfer_id=transfer_id,
            ledger_entry={
                "ledger_id": f"led-{uuid.uuid4().hex[:12]}",
                "tenant_id": principal.tenant_id,
                "transfer_id": transfer_id,
                "actor_id": principal.actor_id,
                "action": "DELETE_TRANSFER",
                "status_after": "deleted",
                "rrf_rank_score": float(existing["rrf_rank_score"]),
                "server_latency_ms": latency_ms,
                "transfer_seal_sha256": str(existing["transfer_seal_sha256"]),
                "recorded_at": now,
            },
        )
        if not deleted:
            return False, "NOT_FOUND"
        return True, None


def create_warm_transfer_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Build the FastAPI v2 application for R27-F06 wired through LiveCallAuthGuard."""
    service = WarmTransferService(db_path=db_path, seal_secret=seal_secret)
    app = FastAPI(
        title="Live Call R27-F06 Warm Human-Agent SIP Transfer & Whisper",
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
    def stream_transfers(
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> StreamingResponse | JSONResponse:
        try:
            principal = auth_guard.authenticate_and_authorize(
                request.headers,
                required_tier=RoleTier.VIEWER,
                cookies=request.cookies,
            )
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)

        items = service.repo.list_transfers(principal.tenant_id, limit=25, offset=0)
        degraded = service.is_tenant_degraded(principal.tenant_id)
        snapshot_event = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=f"{API_BASE_PATH}/stream",
            subject=f"tenant/{principal.tenant_id}/snapshot",
            tenant_id=principal.tenant_id,
            data={
                "feature_id": FEATURE_ID,
                "degraded_mode": degraded,
                "transfer_count": len(items),
                "transfers": [
                    {
                        "id": item["id"],
                        "call_session_id": item["call_session_id"],
                        "agent_queue": item["agent_queue"],
                        "status": item["status"],
                        "version": item["version"],
                    }
                    for item in items
                ],
            },
        )

        def _event_stream() -> Iterator[str]:
            payload = json.dumps(snapshot_event, separators=(",", ":"))
            yield f"event: {CLOUDEVENT_TYPE}\ndata: {payload}\n\n"

        return StreamingResponse(
            _event_stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/transfers", status_code=201)
    def create_transfer(
        payload: TransferCreateRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        try:
            created, err_code, is_replay = service.create(
                principal,
                payload,
                header_idempotency_key=idempotency_key,
            )
        except ValueError as exc:
            return _err(422, "VALIDATION_ERROR", str(exc), x_correlation_id)
        if err_code == "IDEMPOTENCY_CONFLICT" or created is None:
            return _err(
                409,
                "IDEMPOTENCY_KEY_CONFLICT",
                "Idempotency key was already used with a different transfer payload.",
                x_correlation_id,
            )
        event = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=f"transfer/{created['id']}",
            tenant_id=principal.tenant_id,
            data={
                "action": "replay" if is_replay else "created",
                "transfer_id": created["id"],
                "call_session_id": created["call_session_id"],
                "agent_queue": created["agent_queue"],
                "status": created["status"],
                "version": created["version"],
                "rrf_rank_score": created["rrf_rank_score"],
                "degraded_fallback_used": created["degraded_fallback_used"],
            },
        )
        return JSONResponse(
            status_code=200 if is_replay else 201,
            content={
                **created,
                "idempotent_replay": is_replay,
                "cloudevent": event,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/transfers")
    def list_transfers(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        items = service.repo.list_transfers(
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

    @app.get(f"{API_BASE_PATH}/transfers/{{transfer_id}}")
    def get_transfer(
        transfer_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        item = service.repo.get_transfer(principal.tenant_id, transfer_id)
        if item is None:
            return _err(
                404, "TRANSFER_NOT_FOUND", "Transfer not found", x_correlation_id
            )
        return JSONResponse(
            status_code=200,
            content={
                **item,
                "seal_verified": service.verify_seal(item),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.patch(f"{API_BASE_PATH}/transfers/{{transfer_id}}")
    def update_transfer(
        transfer_id: str,
        payload: TransferUpdateRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        try:
            updated, err_code = service.update(principal, transfer_id, payload)
        except ValueError as exc:
            return _err(422, "VALIDATION_ERROR", str(exc), x_correlation_id)
        if err_code == "NOT_FOUND":
            return _err(
                404, "TRANSFER_NOT_FOUND", "Transfer not found", x_correlation_id
            )
        if err_code == "VERSION_CONFLICT" or updated is None:
            return _err(
                409,
                "OPTIMISTIC_LOCK_CONFLICT",
                "Transfer version mismatch; refresh and retry.",
                x_correlation_id,
            )
        event = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=f"transfer/{updated['id']}",
            tenant_id=principal.tenant_id,
            data={
                "action": "updated",
                "transfer_id": updated["id"],
                "call_session_id": updated["call_session_id"],
                "agent_queue": updated["agent_queue"],
                "status": updated["status"],
                "version": updated["version"],
                "rrf_rank_score": updated["rrf_rank_score"],
                "degraded_fallback_used": updated["degraded_fallback_used"],
            },
        )
        return JSONResponse(
            status_code=200,
            content={
                **updated,
                "cloudevent": event,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.delete(f"{API_BASE_PATH}/transfers/{{transfer_id}}")
    def delete_transfer(
        transfer_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        deleted, err_code = service.delete(principal, transfer_id)
        if err_code == "NOT_FOUND":
            return _err(
                404, "TRANSFER_NOT_FOUND", "Transfer not found", x_correlation_id
            )
        return JSONResponse(
            status_code=200,
            content={
                "deleted": deleted,
                "id": transfer_id,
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
            subject=f"degraded-mode/{principal.tenant_id}",
            tenant_id=principal.tenant_id,
            data={
                "action": "degraded_mode_toggled",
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
        items = service.repo.list_transfers(principal.tenant_id, limit=50, offset=0)
        if state_override in {"loading", "empty", "error", "active", "degraded"}:
            ui_state = state_override
        elif service.is_tenant_degraded(principal.tenant_id):
            ui_state = "degraded"
        elif not items:
            ui_state = "empty"
        else:
            ui_state = "active"
        html_doc = render_warm_transfer_console(
            tenant_id=principal.tenant_id,
            state=ui_state,
            transfers=items,
            error_message="Simulated SIP signaling fault"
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
        feature_id="R27-F06",
        api_base="/api/v2/live_call/warm-human-agent-sip-transfer-whisper",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=service._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
