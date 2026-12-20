"""R27-F27: 100% 4-layer production SSO SAML/OIDC, SCIM & Immutable Audit Log."""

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

from .ui import render_sso_scim_console

FEATURE_ID = "R27-F27"
API_BASE_PATH = "/api/v2/live_call/sso-saml-oidc-scim-immutable-audit-log"
UI_BASE_PATH = "/ui/r27-f27"
CLOUDEVENT_TYPE = "com.sonora.r27.sso_saml_oidc_scim_immutable_audit_log.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f27_scim_sync.sql"
)
GENESIS_HASH = "0" * 64

ProtocolType = Literal["saml", "oidc"]
ProviderStatus = Literal["active", "degraded", "archived"]
SyncStatus = Literal["synced", "degraded_paused"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _compute_audit_hash(
    *,
    tenant_id: str,
    prev_hash: str,
    event_type: str,
    provider_id: str | None,
    payload_json: str,
    created_at: str,
) -> str:
    material = (
        f"{tenant_id}|{prev_hash}|{event_type}|{provider_id or ''}|"
        f"{payload_json}|{created_at}"
    )
    return hashlib.sha256(material.encode()).hexdigest()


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


class CreateProviderRequest(BaseModel):
    provider_name: str = Field(min_length=1, max_length=128)
    protocol: ProtocolType
    issuer_url: str = Field(min_length=1, max_length=512)


class UpdateProviderRequest(BaseModel):
    expected_version: int = Field(ge=1)
    provider_name: str | None = Field(default=None, min_length=1, max_length=128)
    protocol: ProtocolType | None = None
    issuer_url: str | None = Field(default=None, min_length=1, max_length=512)
    status: ProviderStatus | None = None


class ScimSyncRequest(BaseModel):
    scim_group: str = Field(min_length=1, max_length=128)
    rebac_relation: str = Field(min_length=1, max_length=128)
    member_count: int = Field(default=0, ge=0, le=1_000_000)


class DegradedModeRequest(BaseModel):
    enabled: bool


class SsoScimRepository:
    """SQLite WAL-backed repository for R27-F27 SSO, SCIM & hash-chained audit log."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F27",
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

    def _append_audit(
        self,
        conn: sqlite3.Connection,
        *,
        tenant_id: str,
        event_type: str,
        provider_id: str | None,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        now = _utc_now_iso()
        entry_id = f"aud-{uuid.uuid4().hex[:12]}"
        payload_json = json.dumps(payload, sort_keys=True)
        prev_row = conn.execute(
            """
            SELECT entry_hash
            FROM live_call_sso_immutable_audit_f27
            WHERE tenant_id = ?
            ORDER BY rowid DESC
            LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        prev_hash = (
            str(prev_row["entry_hash"]) if prev_row is not None else GENESIS_HASH
        )
        entry_hash = _compute_audit_hash(
            tenant_id=tenant_id,
            prev_hash=prev_hash,
            event_type=event_type,
            provider_id=provider_id,
            payload_json=payload_json,
            created_at=now,
        )
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": entry_id,
                "tenant_id": tenant_id,
                "event_type": event_type,
                "provider_id": provider_id,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_sso_immutable_audit_f27
                (id, tenant_id, event_type, provider_id, prev_hash,
                 entry_hash, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                tenant_id,
                event_type,
                provider_id,
                prev_hash,
                entry_hash,
                payload_json,
                seal,
                now,
            ),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=provider_id or tenant_id,
            tenant_id=tenant_id,
            data={
                "event_type": event_type,
                "audit_id": entry_id,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "payload": payload,
            },
        )

    def _row_to_provider(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "provider_name": str(row["provider_name"]),
            "protocol": str(row["protocol"]),
            "issuer_url": str(row["issuer_url"]),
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
                FROM live_call_sso_idempotency_f27
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_provider(
        self,
        *,
        tenant_id: str,
        req: CreateProviderRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        provider_id = f"sso-{uuid.uuid4().hex[:12]}"
        status: ProviderStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": provider_id,
                "tenant_id": tenant_id,
                "provider_name": req.provider_name,
                "protocol": req.protocol,
                "issuer_url": req.issuer_url,
                "status": status,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_sso_providers_f27
                    (id, tenant_id, provider_name, protocol, issuer_url,
                     status, version, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    provider_id,
                    tenant_id,
                    req.provider_name,
                    req.protocol,
                    req.issuer_url,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                """
                SELECT * FROM live_call_sso_providers_f27
                WHERE id = ? AND tenant_id = ?
                """,
                (provider_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_provider(row)
            event = self._append_audit(
                conn,
                tenant_id=tenant_id,
                event_type="sso_provider.created",
                provider_id=provider_id,
                payload={
                    "provider_name": req.provider_name,
                    "protocol": req.protocol,
                    "issuer_url": req.issuer_url,
                },
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_sso_idempotency_f27
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_providers(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_sso_providers_f27
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_provider(r) for r in rows]

    def get_provider(self, tenant_id: str, provider_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_sso_providers_f27
                WHERE id = ? AND tenant_id = ?
                """,
                (provider_id, tenant_id),
            ).fetchone()
        return self._row_to_provider(row) if row is not None else None

    def update_provider(
        self, tenant_id: str, provider_id: str, req: UpdateProviderRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_sso_providers_f27
                WHERE id = ? AND tenant_id = ?
                """,
                (provider_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "PROVIDER_NOT_FOUND",
                    "message": "SSO provider not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_name = (
                req.provider_name
                if req.provider_name is not None
                else str(row["provider_name"])
            )
            new_proto = (
                req.protocol if req.protocol is not None else str(row["protocol"])
            )
            new_issuer = (
                req.issuer_url if req.issuer_url is not None else str(row["issuer_url"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": provider_id,
                    "tenant_id": tenant_id,
                    "provider_name": new_name,
                    "protocol": new_proto,
                    "issuer_url": new_issuer,
                    "status": new_status,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_sso_providers_f27
                SET provider_name = ?, protocol = ?, issuer_url = ?,
                    status = ?, version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_name,
                    new_proto,
                    new_issuer,
                    new_status,
                    new_ver,
                    now,
                    seal,
                    provider_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                """
                SELECT * FROM live_call_sso_providers_f27
                WHERE id = ? AND tenant_id = ?
                """,
                (provider_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_audit(
                conn,
                tenant_id=tenant_id,
                event_type="sso_provider.updated",
                provider_id=provider_id,
                payload={
                    "version": new_ver,
                    "status": new_status,
                    "protocol": new_proto,
                },
            )
            conn.commit()
        return 200, {"item": self._row_to_provider(updated), "event": event}

    def delete_provider(
        self, tenant_id: str, provider_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM live_call_sso_providers_f27
                WHERE id = ? AND tenant_id = ?
                """,
                (provider_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "PROVIDER_NOT_FOUND",
                    "message": "SSO provider not found",
                }
            event = self._append_audit(
                conn,
                tenant_id=tenant_id,
                event_type="sso_provider.deleted",
                provider_id=provider_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": provider_id, "event": event}

    def sync_scim(
        self,
        *,
        tenant_id: str,
        provider_id: str,
        req: ScimSyncRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_sso_providers_f27
                WHERE id = ? AND tenant_id = ?
                """,
                (provider_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "PROVIDER_NOT_FOUND",
                    "message": "SSO provider not found",
                }
            if self.is_degraded(tenant_id):
                event = self._append_audit(
                    conn,
                    tenant_id=tenant_id,
                    event_type="scim_sync.paused_degraded",
                    provider_id=provider_id,
                    payload={
                        "scim_group": req.scim_group,
                        "rebac_relation": req.rebac_relation,
                        "sync_status": "degraded_paused",
                    },
                )
                conn.commit()
                return 409, {
                    "code": "DEGRADED_SYNC_PAUSED",
                    "message": "SCIM sync paused while tenant is in degraded mode",
                    "event": event,
                }

            sync_id = f"scm-{uuid.uuid4().hex[:12]}"
            now = _utc_now_iso()
            sync_status: SyncStatus = "synced"
            rebac_tuple = {
                "namespace": "tenant",
                "object": tenant_id,
                "relation": req.rebac_relation,
                "subject": f"group:{provider_id}:{req.scim_group}#member",
                "member_count": req.member_count,
            }
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": sync_id,
                    "tenant_id": tenant_id,
                    "provider_id": provider_id,
                    "scim_group": req.scim_group,
                    "rebac_relation": req.rebac_relation,
                    "member_count": req.member_count,
                    "sync_status": sync_status,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_enterprise_scim_sync_f27
                    (id, tenant_id, provider_id, scim_group, rebac_relation,
                     member_count, sync_status, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sync_id,
                    tenant_id,
                    provider_id,
                    req.scim_group,
                    req.rebac_relation,
                    req.member_count,
                    sync_status,
                    now,
                    seal,
                ),
            )
            event = self._append_audit(
                conn,
                tenant_id=tenant_id,
                event_type="scim_sync.applied",
                provider_id=provider_id,
                payload={
                    "sync_id": sync_id,
                    "scim_group": req.scim_group,
                    "rebac_relation": req.rebac_relation,
                    "member_count": req.member_count,
                },
            )
            body: dict[str, Any] = {
                "sync": {
                    "id": sync_id,
                    "tenant_id": tenant_id,
                    "provider_id": provider_id,
                    "scim_group": req.scim_group,
                    "rebac_relation": req.rebac_relation,
                    "member_count": req.member_count,
                    "sync_status": sync_status,
                    "rebac_tuple": rebac_tuple,
                    "created_at": now,
                    "hmac_seal": seal,
                },
                "event": event,
            }
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_sso_idempotency_f27
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, provider_id, prev_hash,
                       entry_hash, payload_json, hmac_seal, created_at
                FROM live_call_sso_immutable_audit_f27
                WHERE tenant_id = ?
                ORDER BY rowid DESC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "provider_id": r["provider_id"],
                "prev_hash": str(r["prev_hash"]),
                "entry_hash": str(r["entry_hash"]),
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_sso_scim_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F27 SSO SAML/OIDC, SCIM & Audit Log."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = SsoScimRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F27 SSO SAML/OIDC, SCIM & Audit Log", version="2.0.0")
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

    @app.post(f"{API_BASE_PATH}/providers")
    def create_provider(
        request: Request,
        payload: CreateProviderRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_provider(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/providers")
    def list_providers(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_providers(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/providers/{{provider_id}}")
    def get_provider(request: Request, provider_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_provider(principal.tenant_id, provider_id)
        if item is None:
            return _json(
                404,
                {"code": "PROVIDER_NOT_FOUND", "message": "SSO provider not found"},
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/providers/{{provider_id}}")
    def update_provider(
        request: Request, provider_id: str, payload: UpdateProviderRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_provider(principal.tenant_id, provider_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/providers/{{provider_id}}")
    def delete_provider(request: Request, provider_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_provider(principal.tenant_id, provider_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/providers/{{provider_id}}/scim-sync")
    def sync_scim(
        request: Request,
        provider_id: str,
        payload: ScimSyncRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.sync_scim(
            tenant_id=principal.tenant_id,
            provider_id=provider_id,
            req=payload,
            idempotency_key=idempotency_key,
        )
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
            content=render_sso_scim_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F27",
        api_base="/api/v2/live_call/sso-saml-oidc-scim-immutable-audit-log",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
