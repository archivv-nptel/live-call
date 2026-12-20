"""R27-F73: 100% 4-layer hardened Instant Web-Widget Click-to-Call Embed."""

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

from .ui import render_web_widget_console

FEATURE_ID = "R27-F73"
FEATURE_SLUG = "instant-web-widget-click-to-call-embed"
API_BASE_PATH = "/api/v2/live_call/instant-web-widget-click-to-call-embed"
UI_BASE_PATH = "/ui/r27-f73"
CLOUDEVENT_TYPE = "com.sonora.r27.instant_web_widget_click_to_call_embed.v1"
LEDGER_TABLE_NAME = "f73_usage_ledger"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f73_web_widget.sql"
)

WidgetStatus = Literal["active", "suspended", "archived"]
FallbackMode = Literal["webrtc_direct_audio", "instant_callback_form"]

MAX_BUNDLE_SIZE_KB = 15.0
CLICK_TO_TALK_SLA_MS = 500.0
DEGRADED_EFFECTIVE_MODE = "callback_form_only"
DEFAULT_ALLOWED_ORIGIN = "https://app.example.com"
DEFAULT_TARGET_ROOM_URI = "sip:ai-concierge@livecall.local"
DEFAULT_BUNDLE_SIZE_KB = 11.4
DEFAULT_CLICK_TO_TALK_MS = 280.0


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _compute_origin_token_signature(
    secret: bytes,
    *,
    tenant_id: str,
    widget_id: str,
    allowed_origin: str,
    target_room_uri: str,
) -> str:
    payload = {
        "allowed_origin": allowed_origin,
        "target_room_uri": target_room_uri,
        "tenant_id": tenant_id,
        "widget_id": widget_id,
    }
    return _compute_hmac_seal(secret, payload)


def _is_valid_allowed_origin(origin: str) -> bool:
    stripped = origin.strip()
    if not stripped or "*" in stripped:
        return False
    return stripped.startswith(("https://", "http://localhost", "http://127.0.0.1"))


def _fallback_mode_for_mic(mic_permission_granted: bool) -> FallbackMode:
    return "webrtc_direct_audio" if mic_permission_granted else "instant_callback_form"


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


class CreateWidgetRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    allowed_origin: str = Field(
        default=DEFAULT_ALLOWED_ORIGIN, min_length=1, max_length=256
    )
    target_room_uri: str = Field(
        default=DEFAULT_TARGET_ROOM_URI, min_length=1, max_length=256
    )
    bundle_size_kb: float = Field(default=DEFAULT_BUNDLE_SIZE_KB, gt=0.0)
    click_to_talk_ms: float = Field(default=DEFAULT_CLICK_TO_TALK_MS, ge=0.0)
    mic_permission_granted: bool = True


class UpdateWidgetRequest(BaseModel):
    expected_version: int = Field(ge=1)
    name: str | None = Field(default=None, min_length=1, max_length=128)
    allowed_origin: str | None = Field(default=None, min_length=1, max_length=256)
    target_room_uri: str | None = Field(default=None, min_length=1, max_length=256)
    bundle_size_kb: float | None = Field(default=None, gt=0.0)
    click_to_talk_ms: float | None = Field(default=None, ge=0.0)
    mic_permission_granted: bool | None = None
    status: WidgetStatus | None = None


class MintSessionRequest(BaseModel):
    request_origin: str = Field(min_length=1, max_length=256)
    origin_token_signature: str = Field(min_length=1, max_length=256)
    observed_click_to_talk_ms: float | None = Field(default=None, ge=0.0)


class DegradedModeRequest(BaseModel):
    enabled: bool


class WebWidgetEmbedRepository:
    """SQLite WAL-backed repository for R27-F73 Instant Web-Widget Click-to-Call Embed."""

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
        widget_id: str | None,
        event_type: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        prev_row = conn.execute(
            """
            SELECT entry_hash FROM f73_usage_ledger
            WHERE tenant_id = ?
            ORDER BY rowid DESC LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        prev_hash = str(prev_row["entry_hash"]) if prev_row else "0" * 64
        entry_id = f"led_f73_{uuid.uuid4().hex[:16]}"
        created_at = _utc_now_iso()
        canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        digest_input = (
            f"{prev_hash}|{entry_id}|{tenant_id}|{event_type}|"
            f"{canonical_payload}|{created_at}"
        )
        entry_hash = hashlib.sha256(digest_input.encode()).hexdigest()
        seal_payload: dict[str, Any] = {
            "entry_id": entry_id,
            "tenant_id": tenant_id,
            "widget_id": widget_id,
            "event_type": event_type,
            "payload_json": canonical_payload,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "created_at": created_at,
        }
        seal = _compute_hmac_seal(self._seal_secret, seal_payload)
        conn.execute(
            """
            INSERT INTO f73_usage_ledger
                (entry_id, tenant_id, widget_id, event_type, payload_json,
                 prev_hash, entry_hash, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                tenant_id,
                widget_id,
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
            "widget_id": widget_id,
            "event_type": event_type,
            "entry_hash": entry_hash,
            "hmac_seal": seal,
            "created_at": created_at,
        }

    def _row_to_widget(self, row: sqlite3.Row) -> dict[str, Any]:
        degraded = self.is_degraded(str(row["tenant_id"]))
        fallback_mode = str(row["fallback_mode"])
        effective_mode = DEGRADED_EFFECTIVE_MODE if degraded else fallback_mode
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "name": str(row["name"]),
            "allowed_origin": str(row["allowed_origin"]),
            "target_room_uri": str(row["target_room_uri"]),
            "bundle_size_kb": float(row["bundle_size_kb"]),
            "click_to_talk_ms": float(row["click_to_talk_ms"]),
            "mic_permission_granted": bool(row["mic_permission_granted"]),
            "fallback_mode": fallback_mode,
            "effective_mode": effective_mode,
            "degraded_mode": degraded,
            "origin_token_signature": str(row["origin_token_signature"]),
            "sla_breached": bool(row["sla_breached"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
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
                    "effective_mode": (
                        DEGRADED_EFFECTIVE_MODE if enabled else "webrtc_direct_audio"
                    ),
                },
            )
            conn.commit()
        return enabled

    def is_degraded(self, tenant_id: str) -> bool:
        return self._degraded_tenants.is_degraded(tenant_id)

    def create_widget(
        self,
        tenant_id: str,
        req: CreateWidgetRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        allowed_origin = req.allowed_origin.strip()
        if not _is_valid_allowed_origin(allowed_origin):
            return 400, {
                "code": "WILDCARD_ORIGIN_FORBIDDEN",
                "message": (
                    "allowed_origin must start with https://, http://localhost, "
                    "or http://127.0.0.1 and must not contain wildcard '*'"
                ),
            }
        if req.bundle_size_kb > MAX_BUNDLE_SIZE_KB:
            return 422, {
                "code": "WIDGET_BUNDLE_TOO_LARGE",
                "message": (
                    f"Widget bundle size {req.bundle_size_kb} KB exceeds "
                    f"maximum {MAX_BUNDLE_SIZE_KB} KB"
                ),
            }

        fallback_mode = _fallback_mode_for_mic(req.mic_permission_granted)
        sla_breached = req.click_to_talk_ms >= CLICK_TO_TALK_SLA_MS

        with self._lock, self._connect() as conn:
            if idempotency_key:
                cached = conn.execute(
                    """
                    SELECT response_status, response_json
                    FROM f73_idempotency
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if cached is not None:
                    return int(cached["response_status"]), json.loads(
                        str(cached["response_json"])
                    )

            widget_id = f"wdg73_{uuid.uuid4().hex[:16]}"
            signature = _compute_origin_token_signature(
                self._seal_secret,
                tenant_id=tenant_id,
                widget_id=widget_id,
                allowed_origin=allowed_origin,
                target_room_uri=req.target_room_uri,
            )
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO f73_web_widget_embeds
                    (id, tenant_id, name, allowed_origin, target_room_uri,
                     bundle_size_kb, click_to_talk_ms, mic_permission_granted,
                     fallback_mode, origin_token_signature, sla_breached,
                     status, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, ?, ?)
                """,
                (
                    widget_id,
                    tenant_id,
                    req.name,
                    allowed_origin,
                    req.target_room_uri,
                    req.bundle_size_kb,
                    req.click_to_talk_ms,
                    1 if req.mic_permission_granted else 0,
                    fallback_mode,
                    signature,
                    1 if sla_breached else 0,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM f73_web_widget_embeds WHERE tenant_id = ? AND id = ?",
                (tenant_id, widget_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_widget(row)
            self._append_ledger_locked(
                conn,
                tenant_id,
                widget_id,
                "widget.created",
                {
                    "name": req.name,
                    "allowed_origin": allowed_origin,
                    "bundle_size_kb": req.bundle_size_kb,
                    "click_to_talk_ms": req.click_to_talk_ms,
                    "fallback_mode": fallback_mode,
                    "sla_breached": sla_breached,
                },
            )
            body: dict[str, Any] = {"item": item}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO f73_idempotency
                        (tenant_id, idempotency_key, response_status, response_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
            return 201, body

    def list_widgets(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM f73_web_widget_embeds WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
            return [self._row_to_widget(r) for r in rows]

    def get_widget(self, tenant_id: str, widget_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM f73_web_widget_embeds WHERE tenant_id = ? AND id = ?",
                (tenant_id, widget_id),
            ).fetchone()
            return self._row_to_widget(row) if row is not None else None

    def update_widget(
        self, tenant_id: str, widget_id: str, req: UpdateWidgetRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM f73_web_widget_embeds WHERE tenant_id = ? AND id = ?",
                (tenant_id, widget_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "WIDGET_NOT_FOUND",
                    "message": "Web widget embed not found",
                }
            current_version = int(row["version"])
            if req.expected_version != current_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": (
                        f"Expected version {req.expected_version}, got {current_version}"
                    ),
                }

            new_origin = (
                req.allowed_origin.strip()
                if req.allowed_origin is not None
                else str(row["allowed_origin"])
            )
            if not _is_valid_allowed_origin(new_origin):
                return 400, {
                    "code": "WILDCARD_ORIGIN_FORBIDDEN",
                    "message": (
                        "allowed_origin must start with https://, http://localhost, "
                        "or http://127.0.0.1 and must not contain wildcard '*'"
                    ),
                }

            new_bundle_kb = (
                req.bundle_size_kb
                if req.bundle_size_kb is not None
                else float(row["bundle_size_kb"])
            )
            if new_bundle_kb > MAX_BUNDLE_SIZE_KB:
                return 422, {
                    "code": "WIDGET_BUNDLE_TOO_LARGE",
                    "message": (
                        f"Widget bundle size {new_bundle_kb} KB exceeds "
                        f"maximum {MAX_BUNDLE_SIZE_KB} KB"
                    ),
                }

            new_name = req.name if req.name is not None else str(row["name"])
            new_target_room = (
                req.target_room_uri
                if req.target_room_uri is not None
                else str(row["target_room_uri"])
            )
            new_click_ms = (
                req.click_to_talk_ms
                if req.click_to_talk_ms is not None
                else float(row["click_to_talk_ms"])
            )
            new_mic_granted = (
                req.mic_permission_granted
                if req.mic_permission_granted is not None
                else bool(row["mic_permission_granted"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_fallback = _fallback_mode_for_mic(new_mic_granted)
            new_sla_breached = new_click_ms >= CLICK_TO_TALK_SLA_MS
            new_signature = _compute_origin_token_signature(
                self._seal_secret,
                tenant_id=tenant_id,
                widget_id=widget_id,
                allowed_origin=new_origin,
                target_room_uri=new_target_room,
            )
            now = _utc_now_iso()
            conn.execute(
                """
                UPDATE f73_web_widget_embeds
                SET name = ?, allowed_origin = ?, target_room_uri = ?,
                    bundle_size_kb = ?, click_to_talk_ms = ?,
                    mic_permission_granted = ?, fallback_mode = ?,
                    origin_token_signature = ?, sla_breached = ?,
                    status = ?, version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    new_name,
                    new_origin,
                    new_target_room,
                    new_bundle_kb,
                    new_click_ms,
                    1 if new_mic_granted else 0,
                    new_fallback,
                    new_signature,
                    1 if new_sla_breached else 0,
                    new_status,
                    now,
                    tenant_id,
                    widget_id,
                    current_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM f73_web_widget_embeds WHERE tenant_id = ? AND id = ?",
                (tenant_id, widget_id),
            ).fetchone()
            assert updated is not None
            self._append_ledger_locked(
                conn,
                tenant_id,
                widget_id,
                "widget.updated",
                {
                    "version": current_version + 1,
                    "allowed_origin": new_origin,
                    "bundle_size_kb": new_bundle_kb,
                    "click_to_talk_ms": new_click_ms,
                    "fallback_mode": new_fallback,
                    "sla_breached": new_sla_breached,
                    "status": new_status,
                },
            )
            conn.commit()
            return 200, {"item": self._row_to_widget(updated)}

    def delete_widget(
        self, tenant_id: str, widget_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM f73_web_widget_embeds WHERE tenant_id = ? AND id = ?",
                (tenant_id, widget_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "WIDGET_NOT_FOUND",
                    "message": "Web widget embed not found",
                }
            self._append_ledger_locked(
                conn,
                tenant_id,
                None,
                "widget.deleted",
                {"deleted_widget_id": widget_id},
            )
            conn.commit()
            return 200, {"deleted": True, "id": widget_id}

    def mint_session(
        self, tenant_id: str, widget_id: str, req: MintSessionRequest
    ) -> tuple[int, dict[str, Any]]:
        request_origin = req.request_origin.strip()
        if not _is_valid_allowed_origin(request_origin):
            return 400, {
                "code": "WILDCARD_ORIGIN_FORBIDDEN",
                "message": "request_origin must be a valid non-wildcard origin",
            }
        degraded = self.is_degraded(tenant_id)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM f73_web_widget_embeds WHERE tenant_id = ? AND id = ?",
                (tenant_id, widget_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "WIDGET_NOT_FOUND",
                    "message": "Web widget embed not found",
                }
            allowed_origin = str(row["allowed_origin"])
            target_room_uri = str(row["target_room_uri"])
            if not hmac.compare_digest(request_origin, allowed_origin):
                return 403, {
                    "code": "ORIGIN_MISMATCH",
                    "message": (
                        f"Request origin {request_origin} does not match "
                        f"locked origin {allowed_origin}"
                    ),
                }
            expected_sig = _compute_origin_token_signature(
                self._seal_secret,
                tenant_id=tenant_id,
                widget_id=widget_id,
                allowed_origin=allowed_origin,
                target_room_uri=target_room_uri,
            )
            if not hmac.compare_digest(req.origin_token_signature, expected_sig):
                return 403, {
                    "code": "INVALID_ORIGIN_TOKEN",
                    "message": "Origin-locked JWT signature verification failed",
                }

            fallback_mode = str(row["fallback_mode"])
            effective_mode = DEGRADED_EFFECTIVE_MODE if degraded else fallback_mode
            click_to_talk_ms = (
                req.observed_click_to_talk_ms
                if req.observed_click_to_talk_ms is not None
                else float(row["click_to_talk_ms"])
            )
            sla_breached = click_to_talk_ms >= CLICK_TO_TALK_SLA_MS
            session_id = f"ses73_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO f73_widget_sessions
                    (session_id, tenant_id, widget_id, request_origin,
                     effective_mode, click_to_talk_ms, sla_breached,
                     degraded_mode, origin_verified, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    session_id,
                    tenant_id,
                    widget_id,
                    request_origin,
                    effective_mode,
                    click_to_talk_ms,
                    1 if sla_breached else 0,
                    1 if degraded else 0,
                    now,
                ),
            )
            self._append_ledger_locked(
                conn,
                tenant_id,
                widget_id,
                "widget.session_minted",
                {
                    "session_id": session_id,
                    "request_origin": request_origin,
                    "effective_mode": effective_mode,
                    "click_to_talk_ms": click_to_talk_ms,
                    "sla_breached": sla_breached,
                    "degraded_mode": degraded,
                },
            )
            conn.commit()
            return 201, {
                "session_id": session_id,
                "widget_id": widget_id,
                "allowed_origin": allowed_origin,
                "target_room_uri": target_room_uri,
                "origin_verified": True,
                "fallback_mode": fallback_mode,
                "effective_mode": effective_mode,
                "degraded_mode": degraded,
                "click_to_talk_ms": click_to_talk_ms,
                "sla_threshold_ms": CLICK_TO_TALK_SLA_MS,
                "sla_breached": sla_breached,
                "created_at": now,
            }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT entry_id, tenant_id, widget_id, event_type, payload_json,
                       prev_hash, entry_hash, hmac_seal, created_at
                FROM f73_usage_ledger
                WHERE tenant_id = ?
                ORDER BY rowid DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
            return [
                {
                    "entry_id": str(r["entry_id"]),
                    "tenant_id": str(r["tenant_id"]),
                    "widget_id": (
                        str(r["widget_id"]) if r["widget_id"] is not None else None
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


def create_f73_app(
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard | None = None,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the R27-F73 Instant Web-Widget Click-to-Call Embed FastAPI sub-app."""
    if seal_secret is None:
        resolved_secret = require_secret("LIVE_CALL_SEAL_SECRET")
    elif isinstance(seal_secret, bytes):
        resolved_secret = seal_secret
    else:
        resolved_secret = seal_secret.encode("utf-8")
    resolved_guard = (
        auth_guard
        if auth_guard is not None
        else LiveCallAuthGuard(signing_secret=resolved_secret)
    )
    repo = WebWidgetEmbedRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F73 Instant Web-Widget Click-to-Call Embed")
    app.state.repo = repo

    def _json(status_code: int, payload: dict[str, Any]) -> JSONResponse:
        return JSONResponse(
            status_code=status_code,
            content=payload,
            headers={"Cache-Control": "no-store"},
        )

    def _auth(request: Request, required_tier: RoleTier) -> AuthenticatedPrincipal:
        return resolved_guard.authenticate_and_authorize(
            request.headers, required_tier=required_tier, cookies=request.cookies
        )

    @app.exception_handler(AuthError)
    async def _handle_auth_error(request: Request, exc: Exception) -> JSONResponse:
        if isinstance(exc, AuthError):
            return auth_error_response(
                exc, correlation_id=request.headers.get("x-correlation-id", "")
            )
        return _json(500, {"code": "INTERNAL_ERROR"})

    @app.post(f"{API_BASE_PATH}/widgets")
    def create_widget(
        req: CreateWidgetRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_widget(
            principal.tenant_id, req, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/widgets")
    def list_widgets(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_widgets(principal.tenant_id), limit=limit, offset=offset
        )
        degraded = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                **page,
                "degraded_mode": degraded,
                "effective_mode": (
                    DEGRADED_EFFECTIVE_MODE if degraded else "webrtc_direct_audio"
                ),
            },
        )

    @app.get(f"{API_BASE_PATH}/widgets/{{widget_id}}")
    def get_widget(widget_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_widget(principal.tenant_id, widget_id)
        if item is None:
            return _json(
                404,
                {"code": "WIDGET_NOT_FOUND", "message": "Web widget embed not found"},
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/widgets/{{widget_id}}")
    def update_widget(
        widget_id: str, req: UpdateWidgetRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_widget(principal.tenant_id, widget_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/widgets/{{widget_id}}")
    def delete_widget(widget_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_widget(principal.tenant_id, widget_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/widgets/{{widget_id}}/sessions")
    def mint_session(
        widget_id: str, req: MintSessionRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.mint_session(principal.tenant_id, widget_id, req)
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
                    DEGRADED_EFFECTIVE_MODE if enabled else "webrtc_direct_audio"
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
                    DEGRADED_EFFECTIVE_MODE if degraded else "webrtc_direct_audio"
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
                    DEGRADED_EFFECTIVE_MODE if degraded else "webrtc_direct_audio"
                ),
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
            content=render_web_widget_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    attach_feature_hardening_routes(
        app,
        feature_id=FEATURE_ID,
        api_base=API_BASE_PATH,
        db_path=Path(db_path),
        auth_guard=resolved_guard,
        seal_secret=resolved_secret,
        ledger_table=LEDGER_TABLE_NAME,
    )
    return app
