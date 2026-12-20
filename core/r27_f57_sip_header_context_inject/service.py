"""R27-F57: 100% 4-layer hardened Programmable SIP Header & Context Inject."""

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

from .ui import render_sip_header_inject_console

FEATURE_ID = "R27-F57"
API_BASE_PATH = "/api/v2/live_call/programmable-sip-header-context-inject"
UI_BASE_PATH = "/ui/r27-f57"
CLOUDEVENT_TYPE = "com.sonora.r27.programmable_sip_header_context_inject.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f57_sip_headers.sql"
)

RuleStatus = Literal["active", "degraded", "disabled"]
InjectionMode = Literal["full_header_allowlist", "uui_ani_only"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _contains_crlf(value: str) -> bool:
    return "\r" in value or "\n" in value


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


class CreateRuleRequest(BaseModel):
    rule_name: str = Field(min_length=1, max_length=128)
    pbx_vendor: str = Field(default="genesys", min_length=1, max_length=64)
    allowlist: list[str] = Field(
        default_factory=lambda: ["X-Sonora-Context", "User-to-User"], max_length=64
    )


class UpdateRuleRequest(BaseModel):
    expected_version: int = Field(ge=1)
    pbx_vendor: str | None = Field(default=None, min_length=1, max_length=64)
    allowlist: list[str] | None = Field(default=None, max_length=64)
    status: RuleStatus | None = None


class InjectHeadersRequest(BaseModel):
    uui_value: str = Field(default="", max_length=256)
    headers: dict[str, str] = Field(default_factory=dict)


class DegradedModeRequest(BaseModel):
    enabled: bool


class SipHeaderInjectRepository:
    """SQLite WAL-backed repository for R27-F57 Programmable SIP Header & Context Inject."""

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
        rule_id: str | None,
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
                "rule_id": rule_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_sip_header_usage_ledger_f57
                (id, tenant_id, event_type, rule_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, rule_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=rule_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_rule(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "rule_name": str(row["rule_name"]),
            "pbx_vendor": str(row["pbx_vendor"]),
            "allowlist": json.loads(str(row["allowlist_json"])),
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
                FROM live_call_sip_header_idempotency_f57
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_rule(
        self,
        *,
        tenant_id: str,
        req: CreateRuleRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        for header_name in req.allowlist:
            if _contains_crlf(header_name):
                return 400, {
                    "code": "MALFORMED_SIP_HEADER",
                    "message": "CRLF characters are forbidden in SIP header allowlist names",
                }
        now = _utc_now_iso()
        rule_id = f"hdr-{uuid.uuid4().hex[:12]}"
        status: RuleStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        normalized_allowlist = [h.strip() for h in req.allowlist if h.strip()]
        allowlist_json = json.dumps(normalized_allowlist)
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": rule_id,
                "tenant_id": tenant_id,
                "rule_name": req.rule_name,
                "pbx_vendor": req.pbx_vendor,
                "allowlist_json": allowlist_json,
                "status": status,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            if idempotency_key:
                existing = conn.execute(
                    """
                    SELECT response_status, response_body_json
                    FROM live_call_sip_header_idempotency_f57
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
                INSERT INTO live_call_sip_header_rules_f57
                    (id, tenant_id, rule_name, pbx_vendor, allowlist_json,
                     status, version, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    rule_id,
                    tenant_id,
                    req.rule_name,
                    req.pbx_vendor,
                    allowlist_json,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_sip_header_rules_f57 WHERE id = ? AND tenant_id = ?",
                (rule_id, tenant_id),
            ).fetchone()
            assert row is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="sip_header.rule.created",
                rule_id=rule_id,
                payload={
                    "rule_name": req.rule_name,
                    "pbx_vendor": req.pbx_vendor,
                    "allowlist_count": len(normalized_allowlist),
                },
            )
            body = {"item": self._row_to_rule(row), "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_sip_header_idempotency_f57
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
        return 201, body

    def list_rules(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_sip_header_rules_f57
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_rule(r) for r in rows]

    def get_rule(self, tenant_id: str, rule_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_sip_header_rules_f57 WHERE id = ? AND tenant_id = ?",
                (rule_id, tenant_id),
            ).fetchone()
        return None if row is None else self._row_to_rule(row)

    def update_rule(
        self, tenant_id: str, rule_id: str, req: UpdateRuleRequest
    ) -> tuple[int, dict[str, Any]]:
        if req.allowlist is not None:
            for header_name in req.allowlist:
                if _contains_crlf(header_name):
                    return 400, {
                        "code": "MALFORMED_SIP_HEADER",
                        "message": "CRLF characters are forbidden in SIP header allowlist names",
                    }
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_sip_header_rules_f57 WHERE id = ? AND tenant_id = ?",
                (rule_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "RULE_NOT_FOUND",
                    "message": "SIP header injection rule not found",
                }
            current_ver = int(row["version"])
            if current_ver != req.expected_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, found {current_ver}",
                    "current_version": current_ver,
                }
            new_vendor = (
                req.pbx_vendor if req.pbx_vendor is not None else str(row["pbx_vendor"])
            )
            new_allowlist_json = (
                json.dumps([h.strip() for h in req.allowlist if h.strip()])
                if req.allowlist is not None
                else str(row["allowlist_json"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": rule_id,
                    "tenant_id": tenant_id,
                    "rule_name": str(row["rule_name"]),
                    "pbx_vendor": new_vendor,
                    "allowlist_json": new_allowlist_json,
                    "status": new_status,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_sip_header_rules_f57
                SET pbx_vendor = ?, allowlist_json = ?, status = ?,
                    version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_vendor,
                    new_allowlist_json,
                    new_status,
                    new_ver,
                    now,
                    seal,
                    rule_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_sip_header_rules_f57 WHERE id = ? AND tenant_id = ?",
                (rule_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="sip_header.rule.updated",
                rule_id=rule_id,
                payload={
                    "version": new_ver,
                    "pbx_vendor": new_vendor,
                    "status": new_status,
                },
            )
            conn.commit()
        return 200, {"item": self._row_to_rule(updated), "event": event}

    def delete_rule(self, tenant_id: str, rule_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT id FROM live_call_sip_header_rules_f57 WHERE id = ? AND tenant_id = ?",
                (rule_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "RULE_NOT_FOUND",
                    "message": "SIP header injection rule not found",
                }
            conn.execute(
                "DELETE FROM live_call_sip_header_rules_f57 WHERE id = ? AND tenant_id = ?",
                (rule_id, tenant_id),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="sip_header.rule.deleted",
                rule_id=rule_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": rule_id, "event": event}

    def inject_headers(
        self, tenant_id: str, rule_id: str, req: InjectHeadersRequest
    ) -> tuple[int, dict[str, Any]]:
        if _contains_crlf(req.uui_value):
            return 400, {
                "code": "MALFORMED_SIP_HEADER",
                "message": "CRLF injection detected in User-to-User value",
            }
        for key, value in req.headers.items():
            if _contains_crlf(key) or _contains_crlf(value):
                return 400, {
                    "code": "MALFORMED_SIP_HEADER",
                    "message": "CRLF injection detected in SIP header key or value",
                }

        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_sip_header_rules_f57 WHERE id = ? AND tenant_id = ?",
                (rule_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "RULE_NOT_FOUND",
                    "message": "SIP header injection rule not found",
                }
            allowlist: list[str] = json.loads(str(row["allowlist_json"]))
            allowed_keys_lower = {h.lower() for h in allowlist}
            degraded = self.is_degraded(tenant_id)
            injection_mode: InjectionMode = (
                "uui_ani_only" if degraded else "full_header_allowlist"
            )

            scrubbed_headers: dict[str, str] = {}
            dropped_headers: list[str] = []
            for key, value in req.headers.items():
                if degraded:
                    dropped_headers.append(key)
                elif key.lower() in allowed_keys_lower:
                    scrubbed_headers[key] = value
                else:
                    dropped_headers.append(key)

            scrubbed_headers_json = json.dumps(scrubbed_headers, sort_keys=True)
            injection_id = f"inj-{uuid.uuid4().hex[:12]}"
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": injection_id,
                    "tenant_id": tenant_id,
                    "rule_id": rule_id,
                    "uui_value": req.uui_value,
                    "scrubbed_headers_json": scrubbed_headers_json,
                    "injection_mode": injection_mode,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_sip_header_injections_f57
                    (id, tenant_id, rule_id, uui_value, scrubbed_headers_json,
                     injection_mode, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    injection_id,
                    tenant_id,
                    rule_id,
                    req.uui_value,
                    scrubbed_headers_json,
                    injection_mode,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="sip_header.context.injected",
                rule_id=rule_id,
                payload={
                    "injection_id": injection_id,
                    "injection_mode": injection_mode,
                    "kept_count": len(scrubbed_headers),
                    "dropped_count": len(dropped_headers),
                },
            )
            conn.commit()
        return 201, {
            "injection": {
                "id": injection_id,
                "rule_id": rule_id,
                "uui_value": req.uui_value,
                "scrubbed_headers": scrubbed_headers,
                "dropped_headers": dropped_headers,
                "injection_mode": injection_mode,
                "created_at": now,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, rule_id, payload_json, hmac_seal, created_at
                FROM live_call_sip_header_usage_ledger_f57
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "rule_id": r["rule_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_sip_header_inject_app(
    *,
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard,
    seal_secret: bytes | str | None = None,
) -> FastAPI:
    """Create the R27-F57 Programmable SIP Header & Context Inject FastAPI app."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = SipHeaderInjectRepository(db_path=Path(db_path), seal_secret=resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="Live Call R27-F57 Programmable SIP Header & Context Inject")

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

    @app.post(f"{API_BASE_PATH}/rules")
    def create_rule(
        req: CreateRuleRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_rule(
            tenant_id=principal.tenant_id, req=req, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/rules")
    def list_rules(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_rules(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/rules/{{rule_id}}")
    def get_rule(rule_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_rule(principal.tenant_id, rule_id)
        if item is None:
            return _json(
                404,
                {
                    "code": "RULE_NOT_FOUND",
                    "message": "SIP header injection rule not found",
                },
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/rules/{{rule_id}}")
    def update_rule(
        rule_id: str, req: UpdateRuleRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_rule(principal.tenant_id, rule_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/rules/{{rule_id}}")
    def delete_rule(rule_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_rule(principal.tenant_id, rule_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/rules/{{rule_id}}/inject")
    def inject_headers(
        rule_id: str, req: InjectHeadersRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.inject_headers(principal.tenant_id, rule_id, req)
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
            content=render_sip_header_inject_console(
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
