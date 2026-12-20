"""R27-F67: 100% 4-layer hardened R08 Post-Quantum SFrame Key Ratchet."""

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

from .ui import render_pq_sframe_console

FEATURE_ID = "R27-F67"
API_BASE_PATH = "/api/v2/live_call/r08-post-quantum-sframe-key-ratchet"
UI_BASE_PATH = "/ui/r27-f67"
CLOUDEVENT_TYPE = "com.sonora.r27.r08_post_quantum_sframe_key_ratchet.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f67_pq_sframe.sql"
)

FALLBACK_SUITE = "hybrid_x25519_aes_256_gcm"
FRAME_CRYPTO_SLA_MS = 4.0
GENESIS_FINGERPRINT = "0" * 64

CipherSuite = Literal[
    "ml_kem_768_aes_256_gcm",
    "hybrid_ml_kem_768_x25519_aes_256_gcm",
]
SessionStatus = Literal["active", "degraded", "rotated", "closed"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def derive_epoch_fingerprint(
    seal_secret: bytes,
    session_id: str,
    epoch: int,
    prev_fingerprint: str,
    client_kem_pubkey_sha256: str,
) -> str:
    """Derive the next epoch key fingerprint without persisting raw key material."""
    msg = f"{session_id}|{epoch}|{prev_fingerprint}|{client_kem_pubkey_sha256}".encode()
    return hmac.new(seal_secret, msg, hashlib.sha256).hexdigest()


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
    call_id: str = Field(min_length=1, max_length=128)
    cipher_suite: CipherSuite = "ml_kem_768_aes_256_gcm"
    client_kem_pubkey_sha256: str = Field(min_length=64, max_length=64)
    rotation_interval_seconds: int = Field(default=60, ge=10, le=300)
    supports_ml_kem: bool = True
    allow_hybrid_x25519_fallback: bool = False
    frame_crypto_ms: float = Field(default=0.0, ge=0.0)


class UpdateSessionRequest(BaseModel):
    expected_version: int = Field(ge=1)
    cipher_suite: CipherSuite | None = None
    rotation_interval_seconds: int | None = Field(default=None, ge=10, le=300)
    allow_hybrid_x25519_fallback: bool | None = None
    status: SessionStatus | None = None


class RatchetRequest(BaseModel):
    client_kem_pubkey_sha256: str = Field(min_length=64, max_length=64)
    frame_crypto_ms: float = Field(default=0.0, ge=0.0)


class DegradedModeRequest(BaseModel):
    enabled: bool


class PqSFrameRatchetRepository:
    """SQLite WAL-backed repository for R27-F67 Post-Quantum SFrame Key Ratchet."""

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
            SELECT entry_hash FROM live_call_f67_ledger
            WHERE tenant_id = ?
            ORDER BY rowid DESC LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        prev_hash = str(prev_row["entry_hash"]) if prev_row else "0" * 64
        entry_id = f"led_f67_{uuid.uuid4().hex[:16]}"
        created_at = _utc_now_iso()
        canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        digest_input = f"{prev_hash}|{entry_id}|{tenant_id}|{event_type}|{canonical_payload}|{created_at}"
        entry_hash = hashlib.sha256(digest_input.encode()).hexdigest()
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
            INSERT INTO live_call_f67_ledger
                (entry_id, tenant_id, session_id, event_type, payload_json, prev_hash, entry_hash, hmac_seal, created_at)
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
            "call_id": str(row["call_id"]),
            "cipher_suite": str(row["cipher_suite"]),
            "effective_suite": str(row["effective_suite"]),
            "fallback_used": bool(row["fallback_used"]),
            "supports_ml_kem": bool(row["supports_ml_kem"]),
            "allow_hybrid_x25519_fallback": bool(row["allow_hybrid_x25519_fallback"]),
            "rotation_interval_seconds": int(row["rotation_interval_seconds"]),
            "epoch": int(row["current_epoch"]),
            "key_fingerprint": str(row["current_key_fingerprint"]),
            "client_kem_pubkey_sha256": str(row["client_kem_pubkey_sha256"]),
            "frame_crypto_ms": float(row["last_frame_crypto_ms"]),
            "sla_breach": bool(row["sla_breach"]),
            "degraded_override": bool(row["degraded_override"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def _row_to_epoch(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "epoch_id": str(row["epoch_id"]),
            "tenant_id": str(row["tenant_id"]),
            "session_id": str(row["session_id"]),
            "epoch": int(row["epoch"]),
            "key_fingerprint": str(row["key_fingerprint"]),
            "prev_fingerprint": str(row["prev_fingerprint"]),
            "client_kem_pubkey_sha256": str(row["client_kem_pubkey_sha256"]),
            "effective_suite": str(row["effective_suite"]),
            "frame_crypto_ms": float(row["frame_crypto_ms"]),
            "sla_breach": bool(row["sla_breach"]),
            "created_at": str(row["created_at"]),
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
                    "mode": FALLBACK_SUITE if enabled else "normal",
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
        degraded = self.is_degraded(tenant_id)
        with self._lock, self._connect() as conn:
            if idempotency_key:
                cached = conn.execute(
                    """
                    SELECT response_status, response_json
                    FROM live_call_f67_idempotency
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if cached is not None:
                    return int(cached["response_status"]), json.loads(
                        str(cached["response_json"])
                    )

            if not req.supports_ml_kem and not req.allow_hybrid_x25519_fallback:
                self._append_ledger_locked(
                    conn,
                    tenant_id,
                    None,
                    "session.handshake_rejected",
                    {
                        "call_id": req.call_id,
                        "cipher_suite": req.cipher_suite,
                        "code": "PQ_HANDSHAKE_REQUIRED",
                    },
                )
                conn.commit()
                return 403, {
                    "code": "PQ_HANDSHAKE_REQUIRED",
                    "message": "ML-KEM-768 handshake required when hybrid X25519 fallback is disabled",
                }

            fallback_used = False
            degraded_override = False
            effective_suite: str = req.cipher_suite
            if not req.supports_ml_kem and req.allow_hybrid_x25519_fallback:
                effective_suite = FALLBACK_SUITE
                fallback_used = True
            if degraded:
                effective_suite = FALLBACK_SUITE
                degraded_override = True

            session_id = f"pq67_{uuid.uuid4().hex[:16]}"
            epoch_id = f"ep67_{uuid.uuid4().hex[:16]}"
            epoch = 1
            key_fingerprint = derive_epoch_fingerprint(
                self._seal_secret,
                session_id,
                epoch,
                GENESIS_FINGERPRINT,
                req.client_kem_pubkey_sha256,
            )
            sla_breach = req.frame_crypto_ms > FRAME_CRYPTO_SLA_MS
            status: str = "degraded" if degraded else "active"
            now = _utc_now_iso()

            conn.execute(
                """
                INSERT INTO live_call_f67_ratchet_sessions
                    (id, tenant_id, call_id, cipher_suite, effective_suite, fallback_used,
                     supports_ml_kem, allow_hybrid_x25519_fallback, rotation_interval_seconds,
                     current_epoch, current_key_fingerprint, client_kem_pubkey_sha256,
                     last_frame_crypto_ms, sla_breach, degraded_override, status, version,
                     created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    session_id,
                    tenant_id,
                    req.call_id,
                    req.cipher_suite,
                    effective_suite,
                    1 if fallback_used else 0,
                    1 if req.supports_ml_kem else 0,
                    1 if req.allow_hybrid_x25519_fallback else 0,
                    req.rotation_interval_seconds,
                    epoch,
                    key_fingerprint,
                    req.client_kem_pubkey_sha256,
                    req.frame_crypto_ms,
                    1 if sla_breach else 0,
                    1 if degraded_override else 0,
                    status,
                    now,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO live_call_f67_key_epochs
                    (epoch_id, tenant_id, session_id, epoch, key_fingerprint, prev_fingerprint,
                     client_kem_pubkey_sha256, effective_suite, frame_crypto_ms, sla_breach, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    epoch_id,
                    tenant_id,
                    session_id,
                    epoch,
                    key_fingerprint,
                    GENESIS_FINGERPRINT,
                    req.client_kem_pubkey_sha256,
                    effective_suite,
                    req.frame_crypto_ms,
                    1 if sla_breach else 0,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_f67_ratchet_sessions WHERE tenant_id = ? AND id = ?",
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
                    "call_id": req.call_id,
                    "effective_suite": effective_suite,
                    "fallback_used": fallback_used,
                    "degraded_override": degraded_override,
                    "epoch": epoch,
                    "key_fingerprint": key_fingerprint,
                    "sla_breach": sla_breach,
                },
            )
            body: dict[str, Any] = {"item": item}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_f67_idempotency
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
                "SELECT * FROM live_call_f67_ratchet_sessions WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
            return [self._row_to_session(r) for r in rows]

    def get_session(
        self, tenant_id: str, session_id: str
    ) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f67_ratchet_sessions WHERE tenant_id = ? AND id = ?",
                (tenant_id, session_id),
            ).fetchone()
            if row is None:
                return None, []
            epoch_rows = conn.execute(
                """
                SELECT * FROM live_call_f67_key_epochs
                WHERE tenant_id = ? AND session_id = ?
                ORDER BY epoch ASC
                """,
                (tenant_id, session_id),
            ).fetchall()
            return self._row_to_session(row), [
                self._row_to_epoch(r) for r in epoch_rows
            ]

    def update_session(
        self, tenant_id: str, session_id: str, req: UpdateSessionRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f67_ratchet_sessions WHERE tenant_id = ? AND id = ?",
                (tenant_id, session_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "SESSION_NOT_FOUND",
                    "message": "Ratchet session not found",
                }
            current_version = int(row["version"])
            if req.expected_version != current_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, got {current_version}",
                }
            new_suite = (
                req.cipher_suite
                if req.cipher_suite is not None
                else str(row["cipher_suite"])
            )
            new_interval = (
                req.rotation_interval_seconds
                if req.rotation_interval_seconds is not None
                else int(row["rotation_interval_seconds"])
            )
            new_allow_fallback = (
                (1 if req.allow_hybrid_x25519_fallback else 0)
                if req.allow_hybrid_x25519_fallback is not None
                else int(row["allow_hybrid_x25519_fallback"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            now = _utc_now_iso()
            conn.execute(
                """
                UPDATE live_call_f67_ratchet_sessions
                SET cipher_suite = ?, rotation_interval_seconds = ?,
                    allow_hybrid_x25519_fallback = ?, status = ?,
                    version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    new_suite,
                    new_interval,
                    new_allow_fallback,
                    new_status,
                    now,
                    tenant_id,
                    session_id,
                    current_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_f67_ratchet_sessions WHERE tenant_id = ? AND id = ?",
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
                    "cipher_suite": new_suite,
                    "rotation_interval_seconds": new_interval,
                    "status": new_status,
                },
            )
            conn.commit()
            return 200, {"item": self._row_to_session(updated)}

    def delete_session(
        self, tenant_id: str, session_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_f67_ratchet_sessions WHERE tenant_id = ? AND id = ?",
                (tenant_id, session_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "SESSION_NOT_FOUND",
                    "message": "Ratchet session not found",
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

    def ratchet_session(
        self, tenant_id: str, session_id: str, req: RatchetRequest
    ) -> tuple[int, dict[str, Any]]:
        degraded = self.is_degraded(tenant_id)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f67_ratchet_sessions WHERE tenant_id = ? AND id = ?",
                (tenant_id, session_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "SESSION_NOT_FOUND",
                    "message": "Ratchet session not found",
                }
            prev_epoch = int(row["current_epoch"])
            prev_fingerprint = str(row["current_key_fingerprint"])
            next_epoch = prev_epoch + 1
            effective_suite = (
                FALLBACK_SUITE if degraded else str(row["effective_suite"])
            )
            degraded_override = degraded or bool(row["degraded_override"])
            next_fingerprint = derive_epoch_fingerprint(
                self._seal_secret,
                session_id,
                next_epoch,
                prev_fingerprint,
                req.client_kem_pubkey_sha256,
            )
            sla_breach = req.frame_crypto_ms > FRAME_CRYPTO_SLA_MS
            epoch_id = f"ep67_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()

            conn.execute(
                """
                UPDATE live_call_f67_ratchet_sessions
                SET current_epoch = ?, current_key_fingerprint = ?,
                    client_kem_pubkey_sha256 = ?, effective_suite = ?,
                    last_frame_crypto_ms = ?, sla_breach = ?,
                    degraded_override = ?, version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND id = ?
                """,
                (
                    next_epoch,
                    next_fingerprint,
                    req.client_kem_pubkey_sha256,
                    effective_suite,
                    req.frame_crypto_ms,
                    1 if sla_breach else 0,
                    1 if degraded_override else 0,
                    now,
                    tenant_id,
                    session_id,
                ),
            )
            conn.execute(
                """
                INSERT INTO live_call_f67_key_epochs
                    (epoch_id, tenant_id, session_id, epoch, key_fingerprint, prev_fingerprint,
                     client_kem_pubkey_sha256, effective_suite, frame_crypto_ms, sla_breach, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    epoch_id,
                    tenant_id,
                    session_id,
                    next_epoch,
                    next_fingerprint,
                    prev_fingerprint,
                    req.client_kem_pubkey_sha256,
                    effective_suite,
                    req.frame_crypto_ms,
                    1 if sla_breach else 0,
                    now,
                ),
            )
            self._append_ledger_locked(
                conn,
                tenant_id,
                session_id,
                "session.ratcheted",
                {
                    "epoch": next_epoch,
                    "key_fingerprint": next_fingerprint,
                    "effective_suite": effective_suite,
                    "frame_crypto_ms": req.frame_crypto_ms,
                    "sla_breach": sla_breach,
                    "degraded_mode": degraded,
                },
            )
            conn.commit()
            return 200, {
                "session_id": session_id,
                "epoch_id": epoch_id,
                "epoch": next_epoch,
                "key_fingerprint": next_fingerprint,
                "effective_suite": effective_suite,
                "frame_crypto_ms": req.frame_crypto_ms,
                "sla_breach": sla_breach,
                "degraded_mode": degraded,
            }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT entry_id, tenant_id, session_id, event_type, payload_json, prev_hash, entry_hash, hmac_seal, created_at
                FROM live_call_f67_ledger
                WHERE tenant_id = ?
                ORDER BY rowid DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
            return [
                {
                    "entry_id": str(r["entry_id"]),
                    "tenant_id": str(r["tenant_id"]),
                    "session_id": str(r["session_id"])
                    if r["session_id"] is not None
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


def create_f67_app(
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard,
    seal_secret: bytes | None = None,
) -> FastAPI:
    """Create the R27-F67 R08 Post-Quantum SFrame Key Ratchet FastAPI sub-app."""
    resolved_secret = (
        seal_secret
        if seal_secret is not None
        else require_secret("LIVE_CALL_SEAL_SECRET")
    )
    repo = PqSFrameRatchetRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F67 R08 Post-Quantum SFrame Key Ratchet")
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
        return _json(
            200, {**page, "degraded_mode": repo.is_degraded(principal.tenant_id)}
        )

    @app.get(f"{API_BASE_PATH}/sessions/{{session_id}}")
    def get_session(session_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item, epochs = repo.get_session(principal.tenant_id, session_id)
        if item is None:
            return _json(
                404,
                {"code": "SESSION_NOT_FOUND", "message": "Ratchet session not found"},
            )
        return _json(200, {"item": item, "epochs": epochs})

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

    @app.post(f"{API_BASE_PATH}/sessions/{{session_id}}/ratchet")
    def ratchet_session(
        session_id: str, req: RatchetRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.ratchet_session(principal.tenant_id, session_id, req)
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
                "effective_suite": FALLBACK_SUITE if enabled else "negotiated",
            },
        )

    @app.get(f"{API_BASE_PATH}/degraded-mode")
    def get_degraded(request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        enabled = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                "tenant_id": principal.tenant_id,
                "degraded_mode": enabled,
                "effective_suite": FALLBACK_SUITE if enabled else "negotiated",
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
            content=render_pq_sframe_console(principal.tenant_id, API_BASE_PATH),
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
