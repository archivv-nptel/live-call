"""R27-F23: 100% 4-layer production R37 Embedded Analytics & Executive Dashboards."""

from __future__ import annotations

import base64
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

from .ui import render_embedded_analytics_console

FEATURE_ID = "R27-F23"
API_BASE_PATH = "/api/v2/live_call/r37-embedded-analytics-executive-dashboards"
UI_BASE_PATH = "/ui/r27-f23"
CLOUDEVENT_TYPE = "com.sonora.r27.r37_embedded_analytics_executive_dashboards.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f23_report_schedules.sql"
)

MIN_EMBED_TTL_SEC = 60
MAX_EMBED_TTL_SEC = 3600

ScheduleStatus = Literal["active", "degraded", "archived"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def mint_embed_jwt(
    *,
    secret: bytes,
    tenant_id: str,
    schedule_id: str,
    issued_to: str,
    ttl_sec: int,
    token_id: str,
    now_epoch: int | None = None,
) -> tuple[str, int]:
    """Mint a short-lived HMAC-SHA256 signed JWT for embedded dashboards."""
    if ttl_sec < MIN_EMBED_TTL_SEC or ttl_sec > MAX_EMBED_TTL_SEC:
        raise ValueError(
            f"Embed TTL must be between {MIN_EMBED_TTL_SEC} and {MAX_EMBED_TTL_SEC} seconds"
        )
    iat = int(time.time()) if now_epoch is None else int(now_epoch)
    exp = iat + ttl_sec
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "jti": token_id,
        "iss": FEATURE_ID,
        "sub": issued_to,
        "tenant_id": tenant_id,
        "schedule_id": schedule_id,
        "iat": iat,
        "exp": exp,
    }
    header_b64 = _b64url_encode(
        json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    payload_b64 = _b64url_encode(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}", exp


def verify_embed_jwt(
    token: str,
    *,
    secret: bytes,
    now_epoch: int | None = None,
) -> dict[str, Any]:
    """Verify an HMAC-SHA256 signed embed JWT using constant-time digest comparison."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("INVALID_JWT_FORMAT")
    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = _b64url_encode(
        hmac.new(secret, signing_input, hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig_b64, expected_sig):
        raise ValueError("INVALID_JWT_SIGNATURE")
    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("INVALID_JWT_ENCODING") from exc
    if not isinstance(header, dict) or header.get("alg") != "HS256":
        raise ValueError("INVALID_JWT_ALG")
    if not isinstance(payload, dict) or not isinstance(payload.get("exp"), int):
        raise ValueError("INVALID_JWT_CLAIMS")  # noqa: TRY004
    current = int(time.time()) if now_epoch is None else int(now_epoch)
    if current >= int(payload["exp"]):
        raise ValueError("JWT_EXPIRED")
    return payload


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


class CreateScheduleRequest(BaseModel):
    dashboard_name: str = Field(min_length=1, max_length=128)
    cron_expr: str = Field(default="0 * * * *", min_length=5, max_length=64)
    widget_ids: list[str] = Field(default_factory=list)
    embed_ttl_sec: int = Field(default=900, ge=MIN_EMBED_TTL_SEC, le=MAX_EMBED_TTL_SEC)


class UpdateScheduleRequest(BaseModel):
    expected_version: int = Field(ge=1)
    dashboard_name: str | None = Field(default=None, min_length=1, max_length=128)
    status: ScheduleStatus | None = None
    cron_expr: str | None = Field(default=None, min_length=5, max_length=64)
    widget_ids: list[str] | None = None
    embed_ttl_sec: int | None = Field(
        default=None, ge=MIN_EMBED_TTL_SEC, le=MAX_EMBED_TTL_SEC
    )


class MintEmbedTokenRequest(BaseModel):
    issued_to: str = Field(min_length=1, max_length=128)
    ttl_sec: int | None = Field(
        default=None, ge=MIN_EMBED_TTL_SEC, le=MAX_EMBED_TTL_SEC
    )


class DegradedModeRequest(BaseModel):
    enabled: bool


class EmbeddedAnalyticsRepository:
    """SQLite WAL-backed repository for R27-F23 report schedules & embed tokens."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F23",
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
        schedule_id: str | None,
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
                "schedule_id": schedule_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_analytics_usage_ledger_f23
                (id, tenant_id, event_type, schedule_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, schedule_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=schedule_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_schedule(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "dashboard_name": str(row["dashboard_name"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "cron_expr": str(row["cron_expr"]),
            "widget_ids": json.loads(str(row["widget_ids_json"])),
            "embed_ttl_sec": int(row["embed_ttl_sec"]),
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
                FROM live_call_analytics_idempotency_f23
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_schedule(
        self,
        *,
        tenant_id: str,
        req: CreateScheduleRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        schedule_id = f"dsh-{uuid.uuid4().hex[:12]}"
        status: ScheduleStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        widgets_json = json.dumps(req.widget_ids)
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": schedule_id,
                "tenant_id": tenant_id,
                "dashboard_name": req.dashboard_name,
                "status": status,
                "version": 1,
                "cron_expr": req.cron_expr,
                "embed_ttl_sec": req.embed_ttl_sec,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_report_schedules_f23
                    (id, tenant_id, dashboard_name, status, version, cron_expr,
                     widget_ids_json, embed_ttl_sec, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
                """,
                (
                    schedule_id,
                    tenant_id,
                    req.dashboard_name,
                    status,
                    req.cron_expr,
                    widgets_json,
                    req.embed_ttl_sec,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_report_schedules_f23 WHERE id = ? AND tenant_id = ?",
                (schedule_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_schedule(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="dashboard.created",
                schedule_id=schedule_id,
                payload={
                    "dashboard_name": req.dashboard_name,
                    "cron_expr": req.cron_expr,
                },
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_analytics_idempotency_f23
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_schedules(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_report_schedules_f23
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_schedule(r) for r in rows]

    def get_schedule(self, tenant_id: str, schedule_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_report_schedules_f23 WHERE id = ? AND tenant_id = ?",
                (schedule_id, tenant_id),
            ).fetchone()
        return self._row_to_schedule(row) if row is not None else None

    def update_schedule(
        self, tenant_id: str, schedule_id: str, req: UpdateScheduleRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_report_schedules_f23 WHERE id = ? AND tenant_id = ?",
                (schedule_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "DASHBOARD_NOT_FOUND",
                    "message": "Dashboard schedule not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_name = (
                req.dashboard_name
                if req.dashboard_name is not None
                else str(row["dashboard_name"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_cron = (
                req.cron_expr if req.cron_expr is not None else str(row["cron_expr"])
            )
            new_widgets = (
                json.dumps(req.widget_ids)
                if req.widget_ids is not None
                else str(row["widget_ids_json"])
            )
            new_ttl = (
                req.embed_ttl_sec
                if req.embed_ttl_sec is not None
                else int(row["embed_ttl_sec"])
            )
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": schedule_id,
                    "tenant_id": tenant_id,
                    "dashboard_name": new_name,
                    "status": new_status,
                    "version": new_ver,
                    "cron_expr": new_cron,
                    "embed_ttl_sec": new_ttl,
                },
            )
            conn.execute(
                """
                UPDATE live_call_report_schedules_f23
                SET dashboard_name = ?, status = ?, version = ?, cron_expr = ?,
                    widget_ids_json = ?, embed_ttl_sec = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_name,
                    new_status,
                    new_ver,
                    new_cron,
                    new_widgets,
                    new_ttl,
                    now,
                    seal,
                    schedule_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_report_schedules_f23 WHERE id = ? AND tenant_id = ?",
                (schedule_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="dashboard.updated",
                schedule_id=schedule_id,
                payload={"version": new_ver, "status": new_status},
            )
            conn.commit()
        return 200, {"item": self._row_to_schedule(updated), "event": event}

    def delete_schedule(
        self, tenant_id: str, schedule_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_report_schedules_f23 WHERE id = ? AND tenant_id = ?",
                (schedule_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "DASHBOARD_NOT_FOUND",
                    "message": "Dashboard schedule not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="dashboard.deleted",
                schedule_id=schedule_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": schedule_id, "event": event}

    def mint_embed_token(
        self, tenant_id: str, schedule_id: str, req: MintEmbedTokenRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            sched = conn.execute(
                "SELECT * FROM live_call_report_schedules_f23 WHERE id = ? AND tenant_id = ?",
                (schedule_id, tenant_id),
            ).fetchone()
            if sched is None:
                return 404, {
                    "code": "DASHBOARD_NOT_FOUND",
                    "message": "Dashboard schedule not found",
                }
            ttl_sec = (
                req.ttl_sec if req.ttl_sec is not None else int(sched["embed_ttl_sec"])
            )
            token_record_id = f"emb-{uuid.uuid4().hex[:12]}"
            raw_token, expires_at_epoch = mint_embed_jwt(
                secret=self._seal_secret,
                tenant_id=tenant_id,
                schedule_id=schedule_id,
                issued_to=req.issued_to,
                ttl_sec=ttl_sec,
                token_id=token_record_id,
            )
            token_sha256 = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": token_record_id,
                    "tenant_id": tenant_id,
                    "schedule_id": schedule_id,
                    "token_sha256": token_sha256,
                    "issued_to": req.issued_to,
                    "expires_at_epoch": expires_at_epoch,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_embed_tokens_f23
                    (id, tenant_id, schedule_id, token_sha256, issued_to,
                     expires_at_epoch, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    token_record_id,
                    tenant_id,
                    schedule_id,
                    token_sha256,
                    req.issued_to,
                    expires_at_epoch,
                    now,
                    seal,
                ),
            )
            degraded = self.is_degraded(tenant_id)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="embed_token.minted",
                schedule_id=schedule_id,
                payload={
                    "token_id": token_record_id,
                    "issued_to": req.issued_to,
                    "ttl_sec": ttl_sec,
                    "token_sha256": token_sha256,
                    "degraded_mode": degraded,
                },
            )
            conn.commit()
        return 201, {
            "embed_token": {
                "id": token_record_id,
                "schedule_id": schedule_id,
                "issued_to": req.issued_to,
                "ttl_sec": ttl_sec,
                "expires_at_epoch": expires_at_epoch,
                "token_sha256": token_sha256,
                "token": raw_token,
                "degraded_mode": degraded,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, schedule_id, payload_json, hmac_seal, created_at
                FROM live_call_analytics_usage_ledger_f23
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "schedule_id": r["schedule_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_embedded_analytics_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F23 Embedded Analytics & Executive Dashboards."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = EmbeddedAnalyticsRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(
        title="R27-F23 R37 Embedded Analytics & Executive Dashboards",
        version="2.0.0",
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

    @app.post(f"{API_BASE_PATH}/dashboards")
    def create_dashboard(
        request: Request,
        payload: CreateScheduleRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_schedule(
            tenant_id=principal.tenant_id,
            req=payload,
            idempotency_key=idempotency_key,
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/dashboards")
    def list_dashboards(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_schedules(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/dashboards/{{dashboard_id}}")
    def get_dashboard(request: Request, dashboard_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_schedule(principal.tenant_id, dashboard_id)
        if item is None:
            return _json(
                404,
                {
                    "code": "DASHBOARD_NOT_FOUND",
                    "message": "Dashboard schedule not found",
                },
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/dashboards/{{dashboard_id}}")
    def update_dashboard(
        request: Request, dashboard_id: str, payload: UpdateScheduleRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_schedule(principal.tenant_id, dashboard_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/dashboards/{{dashboard_id}}")
    def delete_dashboard(request: Request, dashboard_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_schedule(principal.tenant_id, dashboard_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/dashboards/{{dashboard_id}}/embed-token")
    def mint_dashboard_embed_token(
        request: Request, dashboard_id: str, payload: MintEmbedTokenRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        status, body = repo.mint_embed_token(principal.tenant_id, dashboard_id, payload)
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
            content=render_embedded_analytics_console(
                principal.tenant_id, API_BASE_PATH
            ),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F23",
        api_base="/api/v2/live_call/r37-embedded-analytics-executive-dashboards",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
