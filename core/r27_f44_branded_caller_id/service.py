"""R27-F44: 100% 4-layer production Branded Caller-ID & CNAM Attestation."""

from __future__ import annotations

import base64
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

from .ui import render_branded_caller_id_console

FEATURE_ID = "R27-F44"
API_BASE_PATH = "/api/v2/live_call/branded-caller-id-cnam-attestation"
UI_BASE_PATH = "/ui/r27-f44"
CLOUDEVENT_TYPE = "com.sonora.r27.branded_caller_id_cnam_attestation.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f44_caller_id.sql"
)

_E164_RE = re.compile(r"^\+[1-9][0-9]{7,14}$")
AttestationLevel = Literal["A", "B", "C"]
ProfileStatus = Literal["active", "degraded", "archived"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _sign_passport_rcd(
    secret: bytes,
    *,
    orig_e164: str,
    dest_e164: str,
    brand_display_name: str,
    attestation_level: str,
) -> str:
    header = {"alg": "HS256", "ppt": "rcd", "typ": "passport"}
    payload = {
        "attest": attestation_level,
        "dest": {"tn": [dest_e164]},
        "iat": int(time.time()),
        "orig": {"tn": orig_e164},
        "rcd": {"nam": brand_display_name},
    }
    h_seg = _b64url(json.dumps(header, sort_keys=True, separators=(",", ":")).encode())
    p_seg = _b64url(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
    sig = hmac.new(secret, f"{h_seg}.{p_seg}".encode(), hashlib.sha256).digest()
    return f"{h_seg}.{p_seg}.{_b64url(sig)}"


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


class CreateCallerIDRequest(BaseModel):
    caller_e164: str = Field(min_length=9, max_length=16)
    brand_display_name: str = Field(min_length=1, max_length=32)
    attestation_level: AttestationLevel = "A"
    dnd_registry: str = Field(default="FCC_TRAI", min_length=2, max_length=32)


class UpdateCallerIDRequest(BaseModel):
    expected_version: int = Field(ge=1)
    brand_display_name: str | None = Field(default=None, min_length=1, max_length=32)
    attestation_level: AttestationLevel | None = None
    status: ProfileStatus | None = None


class AttestCallRequest(BaseModel):
    callee_e164: str = Field(min_length=9, max_length=16)
    dnd_blocked: bool = False


class DegradedModeRequest(BaseModel):
    enabled: bool


class BrandedCallerIDRepository:
    """SQLite WAL-backed repository for R27-F44 STIR/SHAKEN branded caller ID."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F44",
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
        profile_id: str | None,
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
                "profile_id": profile_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_caller_id_usage_ledger_f44
                (id, tenant_id, event_type, profile_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, profile_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=profile_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_profile(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "caller_e164": str(row["caller_e164"]),
            "brand_display_name": str(row["brand_display_name"]),
            "attestation_level": str(row["attestation_level"]),
            "dnd_registry": str(row["dnd_registry"]),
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
                FROM live_call_caller_id_idempotency_f44
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_profile(
        self,
        *,
        tenant_id: str,
        req: CreateCallerIDRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if not _E164_RE.match(req.caller_e164):
            return 400, {
                "code": "INVALID_E164",
                "message": "caller_e164 must be a valid E.164 phone number",
            }
        now = _utc_now_iso()
        profile_id = f"cid-{uuid.uuid4().hex[:12]}"
        status: ProfileStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": profile_id,
                "tenant_id": tenant_id,
                "caller_e164": req.caller_e164,
                "attestation_level": req.attestation_level,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_caller_id_profiles_f44
                    (id, tenant_id, caller_e164, brand_display_name, attestation_level,
                     dnd_registry, status, version, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    profile_id,
                    tenant_id,
                    req.caller_e164,
                    req.brand_display_name,
                    req.attestation_level,
                    req.dnd_registry,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_caller_id_profiles_f44 WHERE id = ? AND tenant_id = ?",
                (profile_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_profile(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="caller_id.registered",
                profile_id=profile_id,
                payload={
                    "caller_e164": req.caller_e164,
                    "attestation_level": req.attestation_level,
                },
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_caller_id_idempotency_f44
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_profiles(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_caller_id_profiles_f44
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_profile(r) for r in rows]

    def get_profile(self, tenant_id: str, profile_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_caller_id_profiles_f44 WHERE id = ? AND tenant_id = ?",
                (profile_id, tenant_id),
            ).fetchone()
        return self._row_to_profile(row) if row is not None else None

    def update_profile(
        self, tenant_id: str, profile_id: str, req: UpdateCallerIDRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_caller_id_profiles_f44 WHERE id = ? AND tenant_id = ?",
                (profile_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "PROFILE_NOT_FOUND",
                    "message": "Caller-ID profile not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_brand = (
                req.brand_display_name
                if req.brand_display_name is not None
                else str(row["brand_display_name"])
            )
            new_att = (
                req.attestation_level
                if req.attestation_level is not None
                else str(row["attestation_level"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": profile_id,
                    "tenant_id": tenant_id,
                    "caller_e164": str(row["caller_e164"]),
                    "attestation_level": new_att,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_caller_id_profiles_f44
                SET brand_display_name = ?, attestation_level = ?, status = ?,
                    version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_brand,
                    new_att,
                    new_status,
                    new_ver,
                    now,
                    seal,
                    profile_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_caller_id_profiles_f44 WHERE id = ? AND tenant_id = ?",
                (profile_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="caller_id.updated",
                profile_id=profile_id,
                payload={"version": new_ver, "brand_display_name": new_brand},
            )
            conn.commit()
        return 200, {"item": self._row_to_profile(updated), "event": event}

    def delete_profile(
        self, tenant_id: str, profile_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_caller_id_profiles_f44 WHERE id = ? AND tenant_id = ?",
                (profile_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "PROFILE_NOT_FOUND",
                    "message": "Caller-ID profile not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="caller_id.deleted",
                profile_id=profile_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": profile_id, "event": event}

    def attest_call(
        self, tenant_id: str, profile_id: str, req: AttestCallRequest
    ) -> tuple[int, dict[str, Any]]:
        if not _E164_RE.match(req.callee_e164):
            return 400, {
                "code": "INVALID_E164",
                "message": "callee_e164 must be a valid E.164 phone number",
            }
        if req.dnd_blocked:
            return 403, {
                "code": "DND_COMPLIANCE_BLOCKED",
                "message": "Outbound call blocked by FCC/TRAI DND compliance policy",
            }
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_caller_id_profiles_f44 WHERE id = ? AND tenant_id = ?",
                (profile_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "PROFILE_NOT_FOUND",
                    "message": "Caller-ID profile not found",
                }
            degraded = self.is_degraded(tenant_id)
            carrier_route = (
                "multi_carrier_fallback" if degraded else "primary_stir_shaken"
            )
            passport_token = _sign_passport_rcd(
                self._seal_secret,
                orig_e164=str(row["caller_e164"]),
                dest_e164=req.callee_e164,
                brand_display_name=str(row["brand_display_name"]),
                attestation_level=str(row["attestation_level"]),
            )
            passport_id = f"psp-{uuid.uuid4().hex[:12]}"
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": passport_id,
                    "tenant_id": tenant_id,
                    "profile_id": profile_id,
                    "callee_e164": req.callee_e164,
                    "carrier_route": carrier_route,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_stir_shaken_passports_f44
                    (id, tenant_id, profile_id, callee_e164, attestation_level,
                     passport_token, carrier_route, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    passport_id,
                    tenant_id,
                    profile_id,
                    req.callee_e164,
                    str(row["attestation_level"]),
                    passport_token,
                    carrier_route,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="caller_id.attested",
                profile_id=profile_id,
                payload={"passport_id": passport_id, "carrier_route": carrier_route},
            )
            conn.commit()
        return 201, {
            "passport": {
                "id": passport_id,
                "profile_id": profile_id,
                "attestation_level": str(row["attestation_level"]),
                "passport_token": passport_token,
                "carrier_route": carrier_route,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, profile_id, payload_json, hmac_seal, created_at
                FROM live_call_caller_id_usage_ledger_f44
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "profile_id": r["profile_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_branded_caller_id_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F44 Branded Caller-ID & CNAM Attestation."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = BrandedCallerIDRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F44 Branded Caller-ID & CNAM Attestation", version="2.0.0")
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

    @app.post(f"{API_BASE_PATH}/profiles")
    def create_profile(
        request: Request,
        payload: CreateCallerIDRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_profile(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/profiles")
    def list_profiles(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_profiles(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/profiles/{{profile_id}}")
    def get_profile(request: Request, profile_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_profile(principal.tenant_id, profile_id)
        if item is None:
            return _json(
                404,
                {"code": "PROFILE_NOT_FOUND", "message": "Caller-ID profile not found"},
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/profiles/{{profile_id}}")
    def update_profile(
        request: Request, profile_id: str, payload: UpdateCallerIDRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_profile(principal.tenant_id, profile_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/profiles/{{profile_id}}")
    def delete_profile(request: Request, profile_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_profile(principal.tenant_id, profile_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/profiles/{{profile_id}}/attest")
    def attest_call(
        request: Request, profile_id: str, payload: AttestCallRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.attest_call(principal.tenant_id, profile_id, payload)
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
            content=render_branded_caller_id_console(
                principal.tenant_id, API_BASE_PATH
            ),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F44",
        api_base="/api/v2/live_call/branded-caller-id-cnam-attestation",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
