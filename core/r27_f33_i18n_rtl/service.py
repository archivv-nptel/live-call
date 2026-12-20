"""R27-F33: 100% 4-layer production Full i18n, RTL & Regional Compliance Pack."""

from __future__ import annotations

import gzip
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

from .ui import render_i18n_rtl_console

FEATURE_ID = "R27-F33"
API_BASE_PATH = "/api/v2/live_call/full-i18n-rtl-regional-compliance-pack"
UI_BASE_PATH = "/ui/r27-f33"
CLOUDEVENT_TYPE = "com.sonora.r27.full_i18n_rtl_regional_compliance_pack.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f33_i18n_bundles.sql"
)

MAX_GZIP_BYTES = 15360
RTL_PREFIXES: tuple[str, ...] = ("ar", "he", "fa", "ur")
_PLACEHOLDER_RE = re.compile(r"\{([a-zA-Z0-9_]+)\}")

Direction = Literal["ltr", "rtl"]
BundleStatus = Literal["active", "degraded", "archived"]

DEFAULT_ENGLISH_MESSAGES: dict[str, str] = {
    "greeting": "Hello {name}",
    "call_started": "Call started for {caller}",
    "call_ended": "Call ended after {duration} seconds",
    "consent_prompt": "This call may be recorded in {region}.",
}


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def detect_direction(locale_code: str) -> Direction:
    """Auto-detect RTL direction for ar, he, fa, ur locale prefixes."""
    normalized = locale_code.strip().lower().replace("_", "-")
    primary = normalized.split("-", maxsplit=1)[0]
    return "rtl" if primary in RTL_PREFIXES else "ltr"


def measure_bundle_gzip_bytes(messages_json: str) -> int:
    """Compute real gzip-compressed byte size of the serialized message bundle."""
    return len(gzip.compress(messages_json.encode()))


def format_icu_message(template: str, params: dict[str, Any]) -> str:
    """Substitute simple ICU {placeholder} tokens using provided params."""

    def _replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name in params:
            return str(params[name])
        return match.group(0)

    return _PLACEHOLDER_RE.sub(_replace, template)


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


class CreateBundleRequest(BaseModel):
    locale_code: str = Field(min_length=2, max_length=32)
    region_pack: str = Field(default="global-default", min_length=1, max_length=64)
    messages: dict[str, str] = Field(default_factory=dict)


class UpdateBundleRequest(BaseModel):
    expected_version: int = Field(ge=1)
    region_pack: str | None = Field(default=None, min_length=1, max_length=64)
    messages: dict[str, str] | None = None
    status: BundleStatus | None = None


class RenderMessageRequest(BaseModel):
    key: str = Field(min_length=1, max_length=128)
    params: dict[str, Any] = Field(default_factory=dict)
    default_english: str | None = Field(default=None, max_length=2048)


class DegradedModeRequest(BaseModel):
    enabled: bool


class I18nRTLRepository:
    """SQLite WAL-backed repository for R27-F33 i18n override bundles & RTL compliance."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F33",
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
        bundle_id: str | None,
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
                "bundle_id": bundle_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_i18n_usage_ledger_f33
                (id, tenant_id, event_type, bundle_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, bundle_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=bundle_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_bundle(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "locale_code": str(row["locale_code"]),
            "direction": str(row["direction"]),
            "region_pack": str(row["region_pack"]),
            "messages": json.loads(str(row["messages_json"])),
            "gzip_bytes": int(row["gzip_bytes"]),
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
                FROM live_call_i18n_idempotency_f33
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_bundle(
        self,
        *,
        tenant_id: str,
        req: CreateBundleRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        messages_json = json.dumps(req.messages, sort_keys=True, ensure_ascii=False)
        gzip_bytes = measure_bundle_gzip_bytes(messages_json)
        if gzip_bytes >= MAX_GZIP_BYTES:
            return 400, {
                "code": "BUNDLE_TOO_LARGE",
                "message": (
                    f"Compressed bundle size {gzip_bytes} bytes exceeds "
                    f"SLA limit of {MAX_GZIP_BYTES} bytes"
                ),
                "gzip_bytes": gzip_bytes,
                "limit_bytes": MAX_GZIP_BYTES,
            }

        now = _utc_now_iso()
        bundle_id = f"i18n-{uuid.uuid4().hex[:12]}"
        direction = detect_direction(req.locale_code)
        status: BundleStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": bundle_id,
                "tenant_id": tenant_id,
                "locale_code": req.locale_code,
                "direction": direction,
                "region_pack": req.region_pack,
                "gzip_bytes": gzip_bytes,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_i18n_override_bundles_f33
                    (id, tenant_id, locale_code, direction, region_pack,
                     messages_json, gzip_bytes, status, version,
                     created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    bundle_id,
                    tenant_id,
                    req.locale_code,
                    direction,
                    req.region_pack,
                    messages_json,
                    gzip_bytes,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                """
                SELECT * FROM live_call_i18n_override_bundles_f33
                WHERE id = ? AND tenant_id = ?
                """,
                (bundle_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_bundle(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="bundle.created",
                bundle_id=bundle_id,
                payload={
                    "locale_code": req.locale_code,
                    "direction": direction,
                    "region_pack": req.region_pack,
                    "gzip_bytes": gzip_bytes,
                },
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_i18n_idempotency_f33
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_bundles(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_i18n_override_bundles_f33
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_bundle(r) for r in rows]

    def get_bundle(self, tenant_id: str, bundle_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_i18n_override_bundles_f33
                WHERE id = ? AND tenant_id = ?
                """,
                (bundle_id, tenant_id),
            ).fetchone()
        return self._row_to_bundle(row) if row is not None else None

    def update_bundle(
        self, tenant_id: str, bundle_id: str, req: UpdateBundleRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_i18n_override_bundles_f33
                WHERE id = ? AND tenant_id = ?
                """,
                (bundle_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "BUNDLE_NOT_FOUND",
                    "message": "Locale bundle not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            if req.messages is not None:
                new_messages_json = json.dumps(
                    req.messages, sort_keys=True, ensure_ascii=False
                )
                new_gzip_bytes = measure_bundle_gzip_bytes(new_messages_json)
                if new_gzip_bytes >= MAX_GZIP_BYTES:
                    return 400, {
                        "code": "BUNDLE_TOO_LARGE",
                        "message": (
                            f"Compressed bundle size {new_gzip_bytes} bytes exceeds "
                            f"SLA limit of {MAX_GZIP_BYTES} bytes"
                        ),
                        "gzip_bytes": new_gzip_bytes,
                        "limit_bytes": MAX_GZIP_BYTES,
                    }
            else:
                new_messages_json = str(row["messages_json"])
                new_gzip_bytes = int(row["gzip_bytes"])

            new_region_pack = (
                req.region_pack
                if req.region_pack is not None
                else str(row["region_pack"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": bundle_id,
                    "tenant_id": tenant_id,
                    "locale_code": str(row["locale_code"]),
                    "direction": str(row["direction"]),
                    "region_pack": new_region_pack,
                    "gzip_bytes": new_gzip_bytes,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_i18n_override_bundles_f33
                SET region_pack = ?, messages_json = ?, gzip_bytes = ?,
                    status = ?, version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_region_pack,
                    new_messages_json,
                    new_gzip_bytes,
                    new_status,
                    new_ver,
                    now,
                    seal,
                    bundle_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                """
                SELECT * FROM live_call_i18n_override_bundles_f33
                WHERE id = ? AND tenant_id = ?
                """,
                (bundle_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="bundle.updated",
                bundle_id=bundle_id,
                payload={
                    "version": new_ver,
                    "region_pack": new_region_pack,
                    "gzip_bytes": new_gzip_bytes,
                },
            )
            conn.commit()
        return 200, {"item": self._row_to_bundle(updated), "event": event}

    def delete_bundle(
        self, tenant_id: str, bundle_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM live_call_i18n_override_bundles_f33
                WHERE id = ? AND tenant_id = ?
                """,
                (bundle_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "BUNDLE_NOT_FOUND",
                    "message": "Locale bundle not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="bundle.deleted",
                bundle_id=bundle_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": bundle_id, "event": event}

    def render_message(
        self, tenant_id: str, bundle_id: str, req: RenderMessageRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_i18n_override_bundles_f33
                WHERE id = ? AND tenant_id = ?
                """,
                (bundle_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "BUNDLE_NOT_FOUND",
                    "message": "Locale bundle not found",
                }
            degraded = self.is_degraded(tenant_id)
            messages: dict[str, str] = json.loads(str(row["messages_json"]))
            english_default = (
                req.default_english
                if req.default_english is not None
                else DEFAULT_ENGLISH_MESSAGES.get(req.key, req.key)
            )
            if degraded or req.key not in messages:
                template = english_default
                fallback_used = True
                effective_locale = "en"
                effective_direction: Direction = "ltr"
            else:
                template = messages[req.key]
                fallback_used = False
                effective_locale = str(row["locale_code"])
                effective_direction = "rtl" if str(row["direction"]) == "rtl" else "ltr"
            rendered = format_icu_message(template, req.params)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="message.rendered",
                bundle_id=bundle_id,
                payload={
                    "key": req.key,
                    "locale_code": effective_locale,
                    "fallback_used": fallback_used,
                    "degraded_mode": degraded,
                },
            )
            conn.commit()
        return 200, {
            "bundle_id": bundle_id,
            "key": req.key,
            "rendered": rendered,
            "locale_code": effective_locale,
            "direction": effective_direction,
            "fallback_used": fallback_used,
            "degraded_mode": degraded,
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, bundle_id, payload_json, hmac_seal, created_at
                FROM live_call_i18n_usage_ledger_f33
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "bundle_id": r["bundle_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_i18n_rtl_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F33 Full i18n, RTL & Regional Compliance Pack."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = I18nRTLRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(
        title="R27-F33 Full i18n, RTL & Regional Compliance Pack", version="2.0.0"
    )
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

    @app.post(f"{API_BASE_PATH}/bundles")
    def create_bundle(
        request: Request,
        payload: CreateBundleRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_bundle(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/bundles")
    def list_bundles(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_bundles(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/bundles/{{bundle_id}}")
    def get_bundle(request: Request, bundle_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_bundle(principal.tenant_id, bundle_id)
        if item is None:
            return _json(
                404, {"code": "BUNDLE_NOT_FOUND", "message": "Locale bundle not found"}
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/bundles/{{bundle_id}}")
    def update_bundle(
        request: Request, bundle_id: str, payload: UpdateBundleRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_bundle(principal.tenant_id, bundle_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/bundles/{{bundle_id}}")
    def delete_bundle(request: Request, bundle_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_bundle(principal.tenant_id, bundle_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/bundles/{{bundle_id}}/render")
    def render_message(
        request: Request, bundle_id: str, payload: RenderMessageRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        status, body = repo.render_message(principal.tenant_id, bundle_id, payload)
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
            content=render_i18n_rtl_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F33",
        api_base="/api/v2/live_call/full-i18n-rtl-regional-compliance-pack",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
