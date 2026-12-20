"""R27-F77: 100% 4-layer hardened Native Carrier WebRTC-to-WhatsApp Voice service."""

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
from core.auth.db_auth_repo import SQLiteAuthRepository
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

from .ui import render_whatsapp_voice_console

FEATURE_ID = "R27-F77"
FEATURE_SLUG = "native-carrier-webrtc-to-whatsapp-voice"
API_BASE_PATH = f"/api/v2/live_call/{FEATURE_SLUG}"
UI_BASE_PATH = "/ui/r27-f77"
CLOUDEVENT_TYPE = "com.sonora.r27.native_carrier_webrtc_to_whatsapp_voice.v1"
LEDGER_TABLE = "f77_usage_ledger"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f77_whatsapp_voice.sql"
)

TransportMode = Literal["whatsapp_webrtc_native", "pstn_auto_fallback"]
BridgeStatus = Literal["active", "paused", "archived"]

WA_TO_AGENT_SLA_MS = 250.0
NORMAL_EFFECTIVE_MODE: TransportMode = "whatsapp_webrtc_native"
DEGRADED_EFFECTIVE_MODE: TransportMode = "pstn_auto_fallback"


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def resolve_transport_mode(
    *, api_quota_exceeded: bool, degraded: bool
) -> TransportMode:
    """Select native WhatsApp WebRTC or PSTN auto-fallback."""
    if api_quota_exceeded or degraded:
        return DEGRADED_EFFECTIVE_MODE
    return NORMAL_EFFECTIVE_MODE


def _meta_policy_required_error() -> tuple[int, dict[str, Any]]:
    return 403, {
        "code": "META_POLICY_COMPLIANCE_REQUIRED",
        "message": (
            "Meta policy verification is required before establishing "
            "a WhatsApp voice bridge."
        ),
    }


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


class CreateBridgeRequest(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    wa_phone_number_id: str = Field(default="wa-num-001", min_length=1, max_length=128)
    region: str = Field(default="IN", min_length=1, max_length=16)
    meta_policy_verified: bool = True
    wa_to_agent_latency_ms: float = Field(default=145.0, ge=0.0, le=60000.0)
    api_quota_exceeded: bool = False
    fallback_pstn_did: str = Field(default="+14155550199", min_length=1, max_length=32)


class UpdateBridgeRequest(BaseModel):
    expected_version: int = Field(ge=1)
    name: str | None = Field(default=None, min_length=1, max_length=160)
    wa_phone_number_id: str | None = Field(default=None, min_length=1, max_length=128)
    region: str | None = Field(default=None, min_length=1, max_length=16)
    meta_policy_verified: bool | None = None
    wa_to_agent_latency_ms: float | None = Field(default=None, ge=0.0, le=60000.0)
    api_quota_exceeded: bool | None = None
    fallback_pstn_did: str | None = Field(default=None, min_length=1, max_length=32)
    status: BridgeStatus | None = None


class DegradedModeRequest(BaseModel):
    enabled: bool


class WhatsAppVoiceBridgeRepository:
    """SQLite WAL-backed repository for R27-F77 Native Carrier WebRTC-to-WhatsApp Voice."""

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
        bridge_id: str | None,
        event_type: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        prev_row = conn.execute(
            """
            SELECT entry_hash FROM f77_usage_ledger
            WHERE tenant_id = ?
            ORDER BY rowid DESC LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        prev_hash = str(prev_row["entry_hash"]) if prev_row else "0" * 64
        entry_id = f"led_f77_{uuid.uuid4().hex[:16]}"
        created_at = _utc_now_iso()
        canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        digest_input = (
            f"{prev_hash}|{entry_id}|{tenant_id}|{event_type}|"
            f"{canonical_payload}|{created_at}"
        )
        entry_hash = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "entry_id": entry_id,
                "tenant_id": tenant_id,
                "bridge_id": bridge_id,
                "event_type": event_type,
                "payload_json": canonical_payload,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "created_at": created_at,
            },
        )
        conn.execute(
            """
            INSERT INTO f77_usage_ledger
                (entry_id, tenant_id, bridge_id, event_type, payload_json,
                 prev_hash, entry_hash, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                tenant_id,
                bridge_id,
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
            "bridge_id": bridge_id,
            "event_type": event_type,
            "entry_hash": entry_hash,
            "hmac_seal": seal,
            "created_at": created_at,
        }

    def _row_to_bridge(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "name": str(row["name"]),
            "wa_phone_number_id": str(row["wa_phone_number_id"]),
            "region": str(row["region"]),
            "meta_policy_verified": bool(row["meta_policy_verified"]),
            "wa_to_agent_latency_ms": float(row["wa_to_agent_latency_ms"]),
            "api_quota_exceeded": bool(row["api_quota_exceeded"]),
            "fallback_pstn_did": str(row["fallback_pstn_did"]),
            "transport_mode": str(row["transport_mode"]),
            "sla_breached": bool(row["sla_breached"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def effective_mode(self, tenant_id: str) -> TransportMode:
        return (
            DEGRADED_EFFECTIVE_MODE
            if self.is_degraded(tenant_id)
            else NORMAL_EFFECTIVE_MODE
        )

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
                        DEGRADED_EFFECTIVE_MODE if enabled else NORMAL_EFFECTIVE_MODE
                    ),
                },
            )
            conn.commit()
        return enabled

    def is_degraded(self, tenant_id: str) -> bool:
        return self._degraded_tenants.is_degraded(tenant_id)

    def create_bridge(
        self,
        tenant_id: str,
        req: CreateBridgeRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if not req.meta_policy_verified:
            return _meta_policy_required_error()

        degraded = self.is_degraded(tenant_id)
        transport_mode = resolve_transport_mode(
            api_quota_exceeded=req.api_quota_exceeded,
            degraded=degraded,
        )
        sla_breached = req.wa_to_agent_latency_ms >= WA_TO_AGENT_SLA_MS

        with self._lock, self._connect() as conn:
            if idempotency_key:
                cached = conn.execute(
                    """
                    SELECT response_status, response_json
                    FROM f77_idempotency
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if cached is not None:
                    return int(cached["response_status"]), json.loads(
                        str(cached["response_json"])
                    )

            bridge_id = f"wa77_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO f77_whatsapp_bridges
                    (id, tenant_id, name, wa_phone_number_id, region,
                     meta_policy_verified, wa_to_agent_latency_ms,
                     api_quota_exceeded, fallback_pstn_did, transport_mode,
                     sla_breached, status, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, 'active', 1, ?, ?)
                """,
                (
                    bridge_id,
                    tenant_id,
                    req.name,
                    req.wa_phone_number_id,
                    req.region,
                    req.wa_to_agent_latency_ms,
                    1 if req.api_quota_exceeded else 0,
                    req.fallback_pstn_did,
                    transport_mode,
                    1 if sla_breached else 0,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM f77_whatsapp_bridges WHERE tenant_id = ? AND id = ?",
                (tenant_id, bridge_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_bridge(row)
            self._append_ledger_locked(
                conn,
                tenant_id,
                bridge_id,
                "bridge.created",
                {
                    "name": req.name,
                    "wa_phone_number_id": req.wa_phone_number_id,
                    "region": req.region,
                    "meta_policy_verified": True,
                    "transport_mode": transport_mode,
                    "api_quota_exceeded": req.api_quota_exceeded,
                    "sla_breached": sla_breached,
                },
            )
            body: dict[str, Any] = {
                "item": item,
                "degraded_mode": degraded,
                "effective_mode": (
                    DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE
                ),
            }
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO f77_idempotency
                        (tenant_id, idempotency_key, response_status, response_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
            return 201, body

    def list_bridges(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM f77_whatsapp_bridges WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
            return [self._row_to_bridge(r) for r in rows]

    def get_bridge(self, tenant_id: str, bridge_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM f77_whatsapp_bridges WHERE tenant_id = ? AND id = ?",
                (tenant_id, bridge_id),
            ).fetchone()
            return self._row_to_bridge(row) if row is not None else None

    def update_bridge(
        self, tenant_id: str, bridge_id: str, req: UpdateBridgeRequest
    ) -> tuple[int, dict[str, Any]]:
        if req.meta_policy_verified is False:
            return _meta_policy_required_error()

        degraded = self.is_degraded(tenant_id)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM f77_whatsapp_bridges WHERE tenant_id = ? AND id = ?",
                (tenant_id, bridge_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "BRIDGE_NOT_FOUND",
                    "message": "WhatsApp voice bridge not found",
                }
            current_version = int(row["version"])
            if req.expected_version != current_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, got {current_version}",
                }

            new_name = req.name if req.name is not None else str(row["name"])
            new_wa_num = (
                req.wa_phone_number_id
                if req.wa_phone_number_id is not None
                else str(row["wa_phone_number_id"])
            )
            new_region = req.region if req.region is not None else str(row["region"])
            new_latency = (
                req.wa_to_agent_latency_ms
                if req.wa_to_agent_latency_ms is not None
                else float(row["wa_to_agent_latency_ms"])
            )
            new_quota_exceeded = (
                req.api_quota_exceeded
                if req.api_quota_exceeded is not None
                else bool(row["api_quota_exceeded"])
            )
            new_fallback_did = (
                req.fallback_pstn_did
                if req.fallback_pstn_did is not None
                else str(row["fallback_pstn_did"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_transport_mode = resolve_transport_mode(
                api_quota_exceeded=new_quota_exceeded,
                degraded=degraded,
            )
            new_sla_breached = new_latency >= WA_TO_AGENT_SLA_MS
            now = _utc_now_iso()

            conn.execute(
                """
                UPDATE f77_whatsapp_bridges
                SET name = ?, wa_phone_number_id = ?, region = ?,
                    meta_policy_verified = 1, wa_to_agent_latency_ms = ?,
                    api_quota_exceeded = ?, fallback_pstn_did = ?,
                    transport_mode = ?, sla_breached = ?, status = ?,
                    version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    new_name,
                    new_wa_num,
                    new_region,
                    new_latency,
                    1 if new_quota_exceeded else 0,
                    new_fallback_did,
                    new_transport_mode,
                    1 if new_sla_breached else 0,
                    new_status,
                    now,
                    tenant_id,
                    bridge_id,
                    current_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM f77_whatsapp_bridges WHERE tenant_id = ? AND id = ?",
                (tenant_id, bridge_id),
            ).fetchone()
            assert updated is not None
            self._append_ledger_locked(
                conn,
                tenant_id,
                bridge_id,
                "bridge.updated",
                {
                    "version": current_version + 1,
                    "transport_mode": new_transport_mode,
                    "api_quota_exceeded": new_quota_exceeded,
                    "sla_breached": new_sla_breached,
                    "status": new_status,
                },
            )
            conn.commit()
            return 200, {
                "item": self._row_to_bridge(updated),
                "degraded_mode": degraded,
                "effective_mode": (
                    DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE
                ),
            }

    def delete_bridge(
        self, tenant_id: str, bridge_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM f77_whatsapp_bridges WHERE tenant_id = ? AND id = ?",
                (tenant_id, bridge_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "BRIDGE_NOT_FOUND",
                    "message": "WhatsApp voice bridge not found",
                }
            self._append_ledger_locked(
                conn,
                tenant_id,
                None,
                "bridge.deleted",
                {"deleted_bridge_id": bridge_id},
            )
            conn.commit()
            return 200, {"deleted": True, "id": bridge_id}

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT entry_id, tenant_id, bridge_id, event_type, payload_json,
                       prev_hash, entry_hash, hmac_seal, created_at
                FROM f77_usage_ledger
                WHERE tenant_id = ?
                ORDER BY rowid DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
            return [
                {
                    "entry_id": str(r["entry_id"]),
                    "tenant_id": str(r["tenant_id"]),
                    "bridge_id": (
                        str(r["bridge_id"]) if r["bridge_id"] is not None else None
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


def create_f77_app(
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard | None = None,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the R27-F77 Native Carrier WebRTC-to-WhatsApp Voice FastAPI sub-app."""
    resolved_db = Path(db_path)
    if seal_secret is None:
        resolved_secret = require_secret("LIVE_CALL_SEAL_SECRET")
    elif isinstance(seal_secret, str):
        resolved_secret = seal_secret.encode("utf-8")
    else:
        resolved_secret = seal_secret

    resolved_auth = (
        auth_guard
        if auth_guard is not None
        else LiveCallAuthGuard(
            signing_secret=require_secret("LIVE_CALL_AUTH_SECRET"),
            auth_repo=SQLiteAuthRepository(resolved_db.parent / "auth.sqlite3"),
        )
    )

    repo = WhatsAppVoiceBridgeRepository(resolved_db, resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F77 Native Carrier WebRTC-to-WhatsApp Voice")
    app.state.repo = repo

    def _json(status_code: int, payload: dict[str, Any]) -> JSONResponse:
        return JSONResponse(
            status_code=status_code,
            content=payload,
            headers={"Cache-Control": "no-store"},
        )

    def _auth(request: Request, required_tier: RoleTier) -> AuthenticatedPrincipal:
        return resolved_auth.authenticate_and_authorize(
            request.headers, required_tier=required_tier, cookies=request.cookies
        )

    @app.exception_handler(AuthError)
    async def _handle_auth_error(request: Request, exc: Exception) -> JSONResponse:
        if isinstance(exc, AuthError):
            return auth_error_response(
                exc, correlation_id=request.headers.get("x-correlation-id", "")
            )
        return _json(500, {"code": "INTERNAL_ERROR"})

    @app.post(f"{API_BASE_PATH}/bridges")
    def create_bridge(
        req: CreateBridgeRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_bridge(
            principal.tenant_id, req, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/bridges")
    def list_bridges(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_bridges(principal.tenant_id), limit=limit, offset=offset
        )
        degraded = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                **page,
                "degraded_mode": degraded,
                "effective_mode": (
                    DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE
                ),
            },
        )

    @app.get(f"{API_BASE_PATH}/bridges/{{bridge_id}}")
    def get_bridge(bridge_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_bridge(principal.tenant_id, bridge_id)
        if item is None:
            return _json(
                404,
                {
                    "code": "BRIDGE_NOT_FOUND",
                    "message": "WhatsApp voice bridge not found",
                },
            )
        degraded = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                "item": item,
                "degraded_mode": degraded,
                "effective_mode": (
                    DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE
                ),
            },
        )

    @app.patch(f"{API_BASE_PATH}/bridges/{{bridge_id}}")
    def update_bridge(
        bridge_id: str, req: UpdateBridgeRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_bridge(principal.tenant_id, bridge_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/bridges/{{bridge_id}}")
    def delete_bridge(bridge_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_bridge(principal.tenant_id, bridge_id)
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
                    DEGRADED_EFFECTIVE_MODE if enabled else NORMAL_EFFECTIVE_MODE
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
                    DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE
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
                    DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE
                ),
                "sla_target_ms": WA_TO_AGENT_SLA_MS,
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

    @app.get(f"{API_BASE_PATH}/events/stream", response_model=None)
    def stream_events(request: Request) -> StreamingResponse:
        principal = _auth(request, RoleTier.VIEWER)
        entries = repo.list_ledger(principal.tenant_id, limit=10)

        def _gen() -> Iterator[str]:
            ready_evt = build_cloudevent(
                event_type=CLOUDEVENT_TYPE,
                source=API_BASE_PATH,
                subject=principal.tenant_id,
                tenant_id=principal.tenant_id,
                data={
                    "feature": FEATURE_ID,
                    "status": "ready",
                    "effective_mode": repo.effective_mode(principal.tenant_id),
                },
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
            content=render_whatsapp_voice_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    attach_feature_hardening_routes(
        app,
        feature_id=FEATURE_ID,
        api_base=API_BASE_PATH,
        db_path=resolved_db,
        auth_guard=resolved_auth,
        seal_secret=resolved_secret,
        ledger_table=LEDGER_TABLE,
    )
    return app
