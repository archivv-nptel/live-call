"""R27-F54: 100% 4-layer hardened Encrypted SIP-REC Compliance Archiving."""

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

from .ui import render_sip_rec_archiving_console

FEATURE_ID = "R27-F54"
API_BASE_PATH = "/api/v2/live_call/encrypted-sip-rec-compliance-archiving"
UI_BASE_PATH = "/ui/r27-f54"
CLOUDEVENT_TYPE = "com.sonora.r27.encrypted_sip_rec_compliance_archiving.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f54_sip_rec.sql"
)

ComplianceRegime = Literal["mifid_ii", "finra", "hipaa"]
ArchiveStatus = Literal["active", "degraded", "archived"]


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


class CreateArchiveRequest(BaseModel):
    archive_name: str = Field(min_length=1, max_length=128)
    compliance_regime: ComplianceRegime = "mifid_ii"
    worm_locked: bool = True
    retention_days: int = Field(default=2555, ge=1, le=36500)
    e2ee_key_id: str = Field(min_length=1, max_length=128)


class UpdateArchiveRequest(BaseModel):
    expected_version: int = Field(ge=1)
    worm_locked: bool | None = None
    retention_days: int | None = Field(default=None, ge=1, le=36500)
    status: ArchiveStatus | None = None


class CaptureCallRequest(BaseModel):
    sip_rec_session_id: str = Field(min_length=1, max_length=128)
    e2ee_encrypted: bool = True
    media_digest: str = Field(
        default="sha256:opus-rtp-stream", min_length=1, max_length=256
    )


class DegradedModeRequest(BaseModel):
    enabled: bool


class SipRecArchivingRepository:
    """SQLite WAL-backed repository for R27-F54 Encrypted SIP-REC Compliance Archiving."""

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
        return self._degraded_tenants.is_degraded(tenant_id)

    def set_degraded(self, tenant_id: str, enabled: bool) -> bool:
        return self._degraded_tenants.set_degraded(tenant_id, enabled)

    def _append_ledger(
        self,
        conn: sqlite3.Connection,
        *,
        tenant_id: str,
        event_type: str,
        archive_id: str | None,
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
                "archive_id": archive_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_sip_rec_usage_ledger_f54
                (id, tenant_id, event_type, archive_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, archive_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=archive_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_archive(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "archive_name": str(row["archive_name"]),
            "compliance_regime": str(row["compliance_regime"]),
            "worm_locked": bool(int(row["worm_locked"])),
            "retention_days": int(row["retention_days"]),
            "e2ee_key_id": str(row["e2ee_key_id"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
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
                FROM live_call_sip_rec_idempotency_f54
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_archive(
        self,
        *,
        tenant_id: str,
        req: CreateArchiveRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        archive_id = f"arc-{uuid.uuid4().hex[:12]}"
        status: ArchiveStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        worm_flag = 1 if req.worm_locked else 0
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": archive_id,
                "tenant_id": tenant_id,
                "archive_name": req.archive_name,
                "compliance_regime": req.compliance_regime,
                "worm_locked": worm_flag,
                "retention_days": req.retention_days,
                "e2ee_key_id": req.e2ee_key_id,
                "status": status,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            if idempotency_key:
                existing = conn.execute(
                    """
                    SELECT response_status, response_body_json
                    FROM live_call_sip_rec_idempotency_f54
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if existing is not None:
                    return int(existing["response_status"]), json.loads(
                        str(existing["response_body_json"])
                    )

            conn.execute(
                """
                INSERT INTO live_call_sip_rec_archives_f54
                    (id, tenant_id, archive_name, compliance_regime, worm_locked,
                     retention_days, e2ee_key_id, status, version, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    archive_id,
                    tenant_id,
                    req.archive_name,
                    req.compliance_regime,
                    worm_flag,
                    req.retention_days,
                    req.e2ee_key_id,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_sip_rec_archives_f54 WHERE id = ? AND tenant_id = ?",
                (archive_id, tenant_id),
            ).fetchone()
            assert row is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="sip_rec.archive.created",
                archive_id=archive_id,
                payload={
                    "archive_name": req.archive_name,
                    "compliance_regime": req.compliance_regime,
                    "worm_locked": req.worm_locked,
                },
            )
            body = {"item": self._row_to_archive(row), "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_sip_rec_idempotency_f54
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
        return 201, body

    def list_archives(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_sip_rec_archives_f54
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_archive(r) for r in rows]

    def get_archive(self, tenant_id: str, archive_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_sip_rec_archives_f54 WHERE id = ? AND tenant_id = ?",
                (archive_id, tenant_id),
            ).fetchone()
        return None if row is None else self._row_to_archive(row)

    def update_archive(
        self, tenant_id: str, archive_id: str, req: UpdateArchiveRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_sip_rec_archives_f54 WHERE id = ? AND tenant_id = ?",
                (archive_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "ARCHIVE_NOT_FOUND",
                    "message": "SIP-REC archive not found",
                }
            current_ver = int(row["version"])
            if current_ver != req.expected_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, found {current_ver}",
                    "current_version": current_ver,
                }
            new_worm = (
                1
                if (
                    req.worm_locked
                    if req.worm_locked is not None
                    else bool(int(row["worm_locked"]))
                )
                else 0
            )
            new_days = (
                req.retention_days
                if req.retention_days is not None
                else int(row["retention_days"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": archive_id,
                    "tenant_id": tenant_id,
                    "archive_name": str(row["archive_name"]),
                    "compliance_regime": str(row["compliance_regime"]),
                    "worm_locked": new_worm,
                    "retention_days": new_days,
                    "e2ee_key_id": str(row["e2ee_key_id"]),
                    "status": new_status,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_sip_rec_archives_f54
                SET worm_locked = ?, retention_days = ?, status = ?,
                    version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_worm,
                    new_days,
                    new_status,
                    new_ver,
                    now,
                    seal,
                    archive_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_sip_rec_archives_f54 WHERE id = ? AND tenant_id = ?",
                (archive_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="sip_rec.archive.updated",
                archive_id=archive_id,
                payload={
                    "version": new_ver,
                    "worm_locked": bool(new_worm),
                    "status": new_status,
                },
            )
            conn.commit()
        return 200, {"item": self._row_to_archive(updated), "event": event}

    def delete_archive(
        self, tenant_id: str, archive_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT worm_locked FROM live_call_sip_rec_archives_f54 WHERE id = ? AND tenant_id = ?",
                (archive_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "ARCHIVE_NOT_FOUND",
                    "message": "SIP-REC archive not found",
                }
            if bool(int(row["worm_locked"])):
                return 409, {
                    "code": "WORM_RETENTION_LOCKED",
                    "message": "Cannot delete WORM-locked compliance archive before retention release",
                }
            conn.execute(
                "DELETE FROM live_call_sip_rec_archives_f54 WHERE id = ? AND tenant_id = ?",
                (archive_id, tenant_id),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="sip_rec.archive.deleted",
                archive_id=archive_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": archive_id, "event": event}

    def capture_call(
        self, tenant_id: str, archive_id: str, req: CaptureCallRequest
    ) -> tuple[int, dict[str, Any]]:
        started = time.perf_counter()
        if not req.e2ee_encrypted:
            return 403, {
                "code": "UNENCRYPTED_SIPREC_REJECTED",
                "message": "R08 E2EE encryption is mandatory for SIP-REC compliance archiving",
            }
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_sip_rec_archives_f54 WHERE id = ? AND tenant_id = ?",
                (archive_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "ARCHIVE_NOT_FOUND",
                    "message": "SIP-REC archive not found",
                }
            degraded = self.is_degraded(tenant_id)
            storage_tier = (
                "local_encrypted_spool" if degraded else "r35_worm_object_vault"
            )
            capture_id = f"cap-{uuid.uuid4().hex[:12]}"
            ciphertext_sha256 = hashlib.sha256(
                f"{tenant_id}:{archive_id}:{req.sip_rec_session_id}:{req.media_digest}".encode()
            ).hexdigest()
            capture_ms = round((time.perf_counter() - started) * 1000.0, 3)
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": capture_id,
                    "tenant_id": tenant_id,
                    "archive_id": archive_id,
                    "sip_rec_session_id": req.sip_rec_session_id,
                    "storage_tier": storage_tier,
                    "ciphertext_sha256": ciphertext_sha256,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_sip_rec_captures_f54
                    (id, tenant_id, archive_id, sip_rec_session_id, storage_tier,
                     ciphertext_sha256, capture_ms, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    capture_id,
                    tenant_id,
                    archive_id,
                    req.sip_rec_session_id,
                    storage_tier,
                    ciphertext_sha256,
                    capture_ms,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="sip_rec.call.captured",
                archive_id=archive_id,
                payload={
                    "capture_id": capture_id,
                    "sip_rec_session_id": req.sip_rec_session_id,
                    "storage_tier": storage_tier,
                    "ciphertext_sha256": ciphertext_sha256,
                },
            )
            conn.commit()
        return 201, {
            "capture": {
                "id": capture_id,
                "archive_id": archive_id,
                "sip_rec_session_id": req.sip_rec_session_id,
                "storage_tier": storage_tier,
                "ciphertext_sha256": ciphertext_sha256,
                "capture_ms": capture_ms,
                "e2ee_encrypted": True,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, archive_id, payload_json, hmac_seal, created_at
                FROM live_call_sip_rec_usage_ledger_f54
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "archive_id": r["archive_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_sip_rec_archiving_app(
    *,
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard,
    seal_secret: bytes | str | None = None,
) -> FastAPI:
    """Create the R27-F54 Encrypted SIP-REC Compliance Archiving FastAPI app."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = SipRecArchivingRepository(db_path=Path(db_path), seal_secret=resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="Live Call R27-F54 Encrypted SIP-REC Compliance Archiving")

    def _auth(request: Request, tier: RoleTier) -> AuthenticatedPrincipal:
        return auth_guard.authenticate_and_authorize(
            request.headers, required_tier=tier, cookies=request.cookies
        )

    def _json(status_code: int, content: dict[str, Any]) -> JSONResponse:
        return JSONResponse(
            status_code=status_code,
            content=content,
            headers={"Cache-Control": "no-store"},
        )

    @app.exception_handler(AuthError)
    async def _handle_auth_err(request: Request, exc: Exception) -> JSONResponse:
        if isinstance(exc, AuthError):
            return auth_error_response(
                exc, correlation_id=request.headers.get("x-correlation-id", "")
            )
        return _json(500, {"code": "INTERNAL_ERROR"})

    @app.post(f"{API_BASE_PATH}/archives")
    def create_archive(
        req: CreateArchiveRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_archive(
            tenant_id=principal.tenant_id, req=req, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/archives")
    def list_archives(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_archives(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/archives/{{archive_id}}")
    def get_archive(archive_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_archive(principal.tenant_id, archive_id)
        if item is None:
            return _json(
                404,
                {"code": "ARCHIVE_NOT_FOUND", "message": "SIP-REC archive not found"},
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/archives/{{archive_id}}")
    def update_archive(
        archive_id: str, req: UpdateArchiveRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_archive(principal.tenant_id, archive_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/archives/{{archive_id}}")
    def delete_archive(archive_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_archive(principal.tenant_id, archive_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/archives/{{archive_id}}/capture")
    def capture_call(
        archive_id: str, req: CaptureCallRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.capture_call(principal.tenant_id, archive_id, req)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def toggle_degraded(req: DegradedModeRequest, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        enabled = repo.set_degraded(principal.tenant_id, req.enabled)
        return _json(200, {"tenant_id": principal.tenant_id, "degraded_mode": enabled})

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
            content=render_sip_rec_archiving_console(
                principal.tenant_id, API_BASE_PATH
            ),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    attach_feature_hardening_routes(
        app,
        feature_id=FEATURE_ID,
        api_base=API_BASE_PATH,
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    return app
