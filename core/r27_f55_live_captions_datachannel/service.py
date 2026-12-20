"""R27-F55: 100% 4-layer hardened Sub-Second Live Captions Data-Channel."""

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

from .ui import render_live_captions_console

FEATURE_ID = "R27-F55"
API_BASE_PATH = "/api/v2/live_call/sub-second-live-captions-data-channel"
UI_BASE_PATH = "/ui/r27-f55"
CLOUDEVENT_TYPE = "com.sonora.r27.sub_second_live_captions_data_channel.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f55_captions.sql"
)

ChannelStatus = Literal["active", "degraded", "archived"]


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


class CreateCaptionChannelRequest(BaseModel):
    channel_name: str = Field(min_length=1, max_length=128)
    language_code: str = Field(default="en-US", min_length=2, max_length=32)
    sctp_ordered: bool = True
    transcript_opt_in: bool = False
    wcag_profile: str = Field(default="wcag_2_2_aa", min_length=1, max_length=64)


class UpdateCaptionChannelRequest(BaseModel):
    expected_version: int = Field(ge=1)
    language_code: str | None = Field(default=None, min_length=2, max_length=32)
    sctp_ordered: bool | None = None
    transcript_opt_in: bool | None = None
    status: ChannelStatus | None = None


class EmitCaptionRequest(BaseModel):
    speaker_label: str = Field(min_length=1, max_length=64)
    caption_text: str = Field(min_length=1, max_length=1000)


class DegradedModeRequest(BaseModel):
    enabled: bool


class LiveCaptionsRepository:
    """SQLite WAL-backed repository for R27-F55 Sub-Second Live Captions Data-Channel."""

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
        channel_id: str | None,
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
                "channel_id": channel_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_caption_usage_ledger_f55
                (id, tenant_id, event_type, channel_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, channel_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=channel_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_channel(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "channel_name": str(row["channel_name"]),
            "language_code": str(row["language_code"]),
            "sctp_ordered": bool(int(row["sctp_ordered"])),
            "transcript_opt_in": bool(int(row["transcript_opt_in"])),
            "wcag_profile": str(row["wcag_profile"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "hmac_seal": str(row["hmac_seal"]),
        }

    def create_channel(
        self,
        *,
        tenant_id: str,
        req: CreateCaptionChannelRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        channel_id = f"capch-{uuid.uuid4().hex[:12]}"
        status: ChannelStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        ordered_flag = 1 if req.sctp_ordered else 0
        opt_in_flag = 1 if req.transcript_opt_in else 0
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": channel_id,
                "tenant_id": tenant_id,
                "channel_name": req.channel_name,
                "language_code": req.language_code,
                "sctp_ordered": ordered_flag,
                "transcript_opt_in": opt_in_flag,
                "wcag_profile": req.wcag_profile,
                "status": status,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            if idempotency_key:
                existing = conn.execute(
                    """
                    SELECT response_status, response_body_json
                    FROM live_call_caption_idempotency_f55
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
                INSERT INTO live_call_caption_channels_f55
                    (id, tenant_id, channel_name, language_code, sctp_ordered,
                     transcript_opt_in, wcag_profile, status, version, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    channel_id,
                    tenant_id,
                    req.channel_name,
                    req.language_code,
                    ordered_flag,
                    opt_in_flag,
                    req.wcag_profile,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_caption_channels_f55 WHERE id = ? AND tenant_id = ?",
                (channel_id, tenant_id),
            ).fetchone()
            assert row is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="captions.channel.created",
                channel_id=channel_id,
                payload={
                    "channel_name": req.channel_name,
                    "language_code": req.language_code,
                    "transcript_opt_in": req.transcript_opt_in,
                },
            )
            body = {"item": self._row_to_channel(row), "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_caption_idempotency_f55
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
        return 201, body

    def list_channels(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_caption_channels_f55
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_channel(r) for r in rows]

    def get_channel(self, tenant_id: str, channel_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_caption_channels_f55 WHERE id = ? AND tenant_id = ?",
                (channel_id, tenant_id),
            ).fetchone()
        return None if row is None else self._row_to_channel(row)

    def update_channel(
        self, tenant_id: str, channel_id: str, req: UpdateCaptionChannelRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_caption_channels_f55 WHERE id = ? AND tenant_id = ?",
                (channel_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "CHANNEL_NOT_FOUND",
                    "message": "Caption channel not found",
                }
            current_ver = int(row["version"])
            if current_ver != req.expected_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, found {current_ver}",
                    "current_version": current_ver,
                }
            new_lang = (
                req.language_code
                if req.language_code is not None
                else str(row["language_code"])
            )
            new_ord = (
                1
                if (
                    req.sctp_ordered
                    if req.sctp_ordered is not None
                    else bool(int(row["sctp_ordered"]))
                )
                else 0
            )
            new_opt = (
                1
                if (
                    req.transcript_opt_in
                    if req.transcript_opt_in is not None
                    else bool(int(row["transcript_opt_in"]))
                )
                else 0
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": channel_id,
                    "tenant_id": tenant_id,
                    "channel_name": str(row["channel_name"]),
                    "language_code": new_lang,
                    "sctp_ordered": new_ord,
                    "transcript_opt_in": new_opt,
                    "wcag_profile": str(row["wcag_profile"]),
                    "status": new_status,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_caption_channels_f55
                SET language_code = ?, sctp_ordered = ?, transcript_opt_in = ?,
                    status = ?, version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_lang,
                    new_ord,
                    new_opt,
                    new_status,
                    new_ver,
                    now,
                    seal,
                    channel_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_caption_channels_f55 WHERE id = ? AND tenant_id = ?",
                (channel_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="captions.channel.updated",
                channel_id=channel_id,
                payload={
                    "version": new_ver,
                    "language_code": new_lang,
                    "status": new_status,
                },
            )
            conn.commit()
        return 200, {"item": self._row_to_channel(updated), "event": event}

    def delete_channel(
        self, tenant_id: str, channel_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_caption_channels_f55 WHERE id = ? AND tenant_id = ?",
                (channel_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "CHANNEL_NOT_FOUND",
                    "message": "Caption channel not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="captions.channel.deleted",
                channel_id=channel_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": channel_id, "event": event}

    def emit_caption(
        self, tenant_id: str, channel_id: str, req: EmitCaptionRequest
    ) -> tuple[int, dict[str, Any]]:
        started = time.perf_counter()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_caption_channels_f55 WHERE id = ? AND tenant_id = ?",
                (channel_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "CHANNEL_NOT_FOUND",
                    "message": "Caption channel not found",
                }
            degraded = self.is_degraded(tenant_id)
            transport_mode = (
                "sctp_ordered_compact_text"
                if degraded
                else "sctp_ordered_reliable_json"
            )
            opt_in = bool(int(row["transcript_opt_in"]))
            seq_row = conn.execute(
                "SELECT COALESCE(MAX(seq_no), 0) AS max_seq FROM live_call_caption_frames_f55 WHERE channel_id = ?",
                (channel_id,),
            ).fetchone()
            seq_no = int(seq_row["max_seq"]) + 1 if seq_row is not None else 1
            frame_id = f"capf-{uuid.uuid4().hex[:12]}"
            lag_ms = round((time.perf_counter() - started) * 1000.0, 3)
            now = _utc_now_iso()
            stored_text = req.caption_text if opt_in else "[ephemeral_not_logged]"
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": frame_id,
                    "tenant_id": tenant_id,
                    "channel_id": channel_id,
                    "seq_no": seq_no,
                    "speaker_label": req.speaker_label,
                    "transport_mode": transport_mode,
                },
            )
            if opt_in:
                conn.execute(
                    """
                    INSERT INTO live_call_caption_frames_f55
                        (id, tenant_id, channel_id, seq_no, speaker_label, caption_text,
                         transport_mode, lag_ms, created_at, hmac_seal)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        frame_id,
                        tenant_id,
                        channel_id,
                        seq_no,
                        req.speaker_label,
                        stored_text,
                        transport_mode,
                        lag_ms,
                        now,
                        seal,
                    ),
                )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="captions.frame.emitted",
                channel_id=channel_id,
                payload={
                    "frame_id": frame_id,
                    "seq_no": seq_no,
                    "transport_mode": transport_mode,
                    "transcript_persisted": opt_in,
                },
            )
            conn.commit()
        return 201, {
            "caption": {
                "id": frame_id,
                "channel_id": channel_id,
                "seq_no": seq_no,
                "speaker_label": req.speaker_label,
                "caption_text": req.caption_text,
                "transport_mode": transport_mode,
                "wcag_profile": str(row["wcag_profile"]),
                "transcript_persisted": opt_in,
                "lag_ms": lag_ms,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, channel_id, payload_json, hmac_seal, created_at
                FROM live_call_caption_usage_ledger_f55
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "channel_id": r["channel_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_live_captions_app(
    *,
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard,
    seal_secret: bytes | str | None = None,
) -> FastAPI:
    """Create the R27-F55 Sub-Second Live Captions Data-Channel FastAPI app."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = LiveCaptionsRepository(db_path=Path(db_path), seal_secret=resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="Live Call R27-F55 Sub-Second Live Captions Data-Channel")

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

    @app.post(f"{API_BASE_PATH}/channels")
    def create_channel(
        req: CreateCaptionChannelRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_channel(
            tenant_id=principal.tenant_id, req=req, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/channels")
    def list_channels(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_channels(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/channels/{{channel_id}}")
    def get_channel(channel_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_channel(principal.tenant_id, channel_id)
        if item is None:
            return _json(
                404,
                {"code": "CHANNEL_NOT_FOUND", "message": "Caption channel not found"},
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/channels/{{channel_id}}")
    def update_channel(
        channel_id: str, req: UpdateCaptionChannelRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_channel(principal.tenant_id, channel_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/channels/{{channel_id}}")
    def delete_channel(channel_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_channel(principal.tenant_id, channel_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/channels/{{channel_id}}/captions")
    def emit_caption(
        channel_id: str, req: EmitCaptionRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.emit_caption(principal.tenant_id, channel_id, req)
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
            content=render_live_captions_console(principal.tenant_id, API_BASE_PATH),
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
