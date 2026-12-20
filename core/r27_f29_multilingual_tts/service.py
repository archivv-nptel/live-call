"""R27-F29: 100% 4-layer production R02 Multilingual TTS & R10 Voice Command Mode."""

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

from .ui import render_multilingual_tts_console

FEATURE_ID = "R27-F29"
API_BASE_PATH = "/api/v2/live_call/r02-multilingual-tts-r10-voice-command-mode"
UI_BASE_PATH = "/ui/r27-f29"
CLOUDEVENT_TYPE = "com.sonora.r27.r02_multilingual_tts_r10_voice_command_mode.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f29_audio_sessions.sql"
)

SessionStatus = Literal["active", "degraded", "archived"]
AudioCodec = Literal["opus", "pcm16"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def classify_voice_command(utterance_text: str) -> str:
    """Deterministic R10 voice command intent classifier."""
    lower = utterance_text.lower()
    if "transfer" in lower or "agent" in lower:
        return "transfer_call"
    if "mute" in lower or "silence" in lower:
        return "mute_audio"
    if "record" in lower or "stop" in lower:
        return "toggle_recording"
    return "general_response"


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


class CreateSessionRequest(BaseModel):
    session_name: str = Field(min_length=1, max_length=128)
    locale_code: str = Field(default="en-US", min_length=2, max_length=16)
    codec: AudioCodec = "opus"
    vad_threshold_ms: int = Field(default=180, ge=50, le=1000)


class UpdateSessionRequest(BaseModel):
    expected_version: int = Field(ge=1)
    locale_code: str | None = Field(default=None, min_length=2, max_length=16)
    codec: AudioCodec | None = None
    vad_threshold_ms: int | None = Field(default=None, ge=50, le=1000)
    status: SessionStatus | None = None


class VoiceCommandRequest(BaseModel):
    utterance_text: str = Field(min_length=1, max_length=2000)


class DegradedModeRequest(BaseModel):
    enabled: bool


class MultilingualTTSRepository:
    """SQLite WAL-backed repository for R27-F29 multilingual TTS & voice commands."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F29",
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
        session_id: str | None,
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
                "session_id": session_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_voice_usage_ledger_f29
                (id, tenant_id, event_type, session_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, session_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=session_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_session(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "session_name": str(row["session_name"]),
            "locale_code": str(row["locale_code"]),
            "codec": str(row["codec"]),
            "vad_threshold_ms": int(row["vad_threshold_ms"]),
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
                FROM live_call_voice_idempotency_f29
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_session(
        self,
        *,
        tenant_id: str,
        req: CreateSessionRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        session_id = f"tts-{uuid.uuid4().hex[:12]}"
        status: SessionStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": session_id,
                "tenant_id": tenant_id,
                "session_name": req.session_name,
                "locale_code": req.locale_code,
                "codec": req.codec,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_audio_media_sessions_f29
                    (id, tenant_id, session_name, locale_code, codec, vad_threshold_ms,
                     status, version, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    session_id,
                    tenant_id,
                    req.session_name,
                    req.locale_code,
                    req.codec,
                    req.vad_threshold_ms,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_audio_media_sessions_f29 WHERE id = ? AND tenant_id = ?",
                (session_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_session(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="session.created",
                session_id=session_id,
                payload={"locale_code": req.locale_code, "codec": req.codec},
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_voice_idempotency_f29
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_sessions(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_audio_media_sessions_f29
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_session(r) for r in rows]

    def get_session(self, tenant_id: str, session_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_audio_media_sessions_f29 WHERE id = ? AND tenant_id = ?",
                (session_id, tenant_id),
            ).fetchone()
        return self._row_to_session(row) if row is not None else None

    def update_session(
        self, tenant_id: str, session_id: str, req: UpdateSessionRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_audio_media_sessions_f29 WHERE id = ? AND tenant_id = ?",
                (session_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "SESSION_NOT_FOUND",
                    "message": "Session not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_locale = (
                req.locale_code
                if req.locale_code is not None
                else str(row["locale_code"])
            )
            new_codec = req.codec if req.codec is not None else str(row["codec"])
            new_vad = (
                req.vad_threshold_ms
                if req.vad_threshold_ms is not None
                else int(row["vad_threshold_ms"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": session_id,
                    "tenant_id": tenant_id,
                    "session_name": str(row["session_name"]),
                    "locale_code": new_locale,
                    "codec": new_codec,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_audio_media_sessions_f29
                SET locale_code = ?, codec = ?, vad_threshold_ms = ?, status = ?,
                    version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_locale,
                    new_codec,
                    new_vad,
                    new_status,
                    new_ver,
                    now,
                    seal,
                    session_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_audio_media_sessions_f29 WHERE id = ? AND tenant_id = ?",
                (session_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="session.updated",
                session_id=session_id,
                payload={"version": new_ver, "locale_code": new_locale},
            )
            conn.commit()
        return 200, {"item": self._row_to_session(updated), "event": event}

    def delete_session(
        self, tenant_id: str, session_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_audio_media_sessions_f29 WHERE id = ? AND tenant_id = ?",
                (session_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "SESSION_NOT_FOUND",
                    "message": "Session not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="session.deleted",
                session_id=session_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": session_id, "event": event}

    def process_command(
        self, tenant_id: str, session_id: str, req: VoiceCommandRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_audio_media_sessions_f29 WHERE id = ? AND tenant_id = ?",
                (session_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "SESSION_NOT_FOUND",
                    "message": "Session not found",
                }

            degraded = self.is_degraded(tenant_id)
            intent = classify_voice_command(req.utterance_text)
            chunk_count = max(1, (len(req.utterance_text) + 31) // 32)
            ttfa_ms = 140 if str(row["codec"]) == "opus" else 165
            mode: Literal["streaming_opus", "degraded_text_fallback"] = (
                "degraded_text_fallback" if degraded else "streaming_opus"
            )
            cmd_id = f"cmd-{uuid.uuid4().hex[:12]}"
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": cmd_id,
                    "tenant_id": tenant_id,
                    "session_id": session_id,
                    "detected_intent": intent,
                    "dispatch_mode": mode,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_voice_commands_f29
                    (id, tenant_id, session_id, utterance_text, detected_intent,
                     estimated_ttfa_ms, chunk_count, dispatch_mode, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cmd_id,
                    tenant_id,
                    session_id,
                    req.utterance_text,
                    intent,
                    ttfa_ms,
                    chunk_count,
                    mode,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="command.synthesized",
                session_id=session_id,
                payload={"cmd_id": cmd_id, "intent": intent, "mode": mode},
            )
            conn.commit()
        return 201, {
            "command": {
                "id": cmd_id,
                "session_id": session_id,
                "locale_code": str(row["locale_code"]),
                "detected_intent": intent,
                "estimated_ttfa_ms": ttfa_ms,
                "chunk_count": chunk_count,
                "dispatch_mode": mode,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, session_id, payload_json, hmac_seal, created_at
                FROM live_call_voice_usage_ledger_f29
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "session_id": r["session_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_multilingual_tts_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F29 Multilingual TTS & Voice Command Mode."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = MultilingualTTSRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F29 Multilingual TTS & Voice Mode", version="2.0.0")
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

    @app.post(f"{API_BASE_PATH}/sessions")
    def create_session(
        request: Request,
        payload: CreateSessionRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_session(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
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
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/sessions/{{session_id}}")
    def get_session(request: Request, session_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_session(principal.tenant_id, session_id)
        if item is None:
            return _json(
                404, {"code": "SESSION_NOT_FOUND", "message": "Session not found"}
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/sessions/{{session_id}}")
    def update_session(
        request: Request, session_id: str, payload: UpdateSessionRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_session(principal.tenant_id, session_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/sessions/{{session_id}}")
    def delete_session(request: Request, session_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_session(principal.tenant_id, session_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/sessions/{{session_id}}/commands")
    def process_command(
        request: Request, session_id: str, payload: VoiceCommandRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.process_command(principal.tenant_id, session_id, payload)
        return _json(status, body)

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
            content=render_multilingual_tts_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F29",
        api_base="/api/v2/live_call/r02-multilingual-tts-r10-voice-command-mode",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
