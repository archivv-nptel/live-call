"""R27-F74: 100% 4-layer hardened Automated SIP Trunk Number-Porting API."""

from __future__ import annotations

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

from .ui import render_number_porting_console

FEATURE_ID = "R27-F74"
API_BASE_PATH = "/api/v2/live_call/automated-sip-trunk-number-porting-api"
UI_BASE_PATH = "/ui/r27-f74"
CLOUDEVENT_TYPE = "com.sonora.r27.automated_sip_trunk_number_porting_api.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f74_number_porting.sql"
)

TargetCarrier = Literal["telnyx", "bandwidth"]
PortStatus = Literal["draft", "csr_validated", "submitted", "foc_confirmed", "ported"]

_E164_RE = re.compile(r"^\+[1-9]\d{7,14}$")
_ZIP_RE = re.compile(r"^[A-Za-z0-9 -]{4,10}$")


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def lint_csr_fields(
    *,
    did_e164: str,
    losing_carrier: str,
    account_number: str,
    billing_zip: str,
) -> list[str]:
    """Validate Customer Service Record (CSR) fields to prevent carrier rejections."""
    errors: list[str] = []
    if not _E164_RE.fullmatch(did_e164.strip()):
        errors.append(
            "did_e164 must be valid E.164 format (+[1-9] followed by 7-14 digits)"
        )
    if len(losing_carrier.strip()) < 2:
        errors.append("losing_carrier must be at least 2 characters")
    if len(account_number.strip()) < 4:
        errors.append("account_number must be at least 4 characters")
    if not _ZIP_RE.fullmatch(billing_zip.strip()):
        errors.append("billing_zip must be 4-10 alphanumeric characters")
    return errors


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


class CreatePortOrderRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    did_e164: str = Field(default="+14155550199", min_length=1, max_length=32)
    target_carrier: TargetCarrier = "telnyx"
    losing_carrier: str = Field(default="LegacyTelco", min_length=1, max_length=128)
    account_number: str = Field(default="ACCT-994821", min_length=1, max_length=64)
    billing_zip: str = Field(default="94107", min_length=1, max_length=16)
    loa_signed: bool = True
    signer_name: str = Field(
        default="Authorized Telecom Admin", min_length=1, max_length=128
    )
    r33_esign_ref: str = Field(default="r33-loa-verified", min_length=1, max_length=128)
    submit_immediately: bool = False


class UpdatePortOrderRequest(BaseModel):
    version: int | None = Field(default=None, ge=1)
    expected_version: int | None = Field(default=None, ge=1)
    name: str | None = Field(default=None, min_length=1, max_length=128)
    port_status: PortStatus | None = None
    loa_signed: bool | None = None
    foc_date: str | None = Field(default=None, max_length=32)


class DegradedModeRequest(BaseModel):
    enabled: bool


class NumberPortingRepository:
    """SQLite WAL-backed repository for R27-F74 Automated SIP Trunk Number-Porting."""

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
        order_id: str | None,
        event_type: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        prev_row = conn.execute(
            """
            SELECT entry_hash FROM live_call_f74_ledger
            WHERE tenant_id = ?
            ORDER BY rowid DESC LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        prev_hash = str(prev_row["entry_hash"]) if prev_row else "0" * 64
        entry_id = f"led_f74_{uuid.uuid4().hex[:16]}"
        created_at = _utc_now_iso()
        canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        digest_input = f"{prev_hash}|{entry_id}|{tenant_id}|{event_type}|{canonical_payload}|{created_at}"
        entry_hash = hashlib.sha256(digest_input.encode()).hexdigest()
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "entry_id": entry_id,
                "tenant_id": tenant_id,
                "order_id": order_id,
                "event_type": event_type,
                "payload_json": canonical_payload,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "created_at": created_at,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_f74_ledger
                (entry_id, tenant_id, order_id, event_type, payload_json, prev_hash, entry_hash, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                tenant_id,
                order_id,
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
            "order_id": order_id,
            "event_type": event_type,
            "entry_hash": entry_hash,
            "hmac_seal": seal,
            "created_at": created_at,
        }

    def _row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "name": str(row["name"]),
            "did_e164": str(row["did_e164"]),
            "target_carrier": str(row["target_carrier"]),
            "losing_carrier": str(row["losing_carrier"]),
            "account_number": str(row["account_number"]),
            "billing_zip": str(row["billing_zip"]),
            "loa_signed": bool(row["loa_signed"]),
            "loa_signature_sha256": str(row["loa_signature_sha256"]),
            "csr_lint_passed": bool(row["csr_lint_passed"]),
            "csr_lint_errors": json.loads(str(row["csr_lint_errors_json"])),
            "port_status": str(row["port_status"]),
            "foc_date": str(row["foc_date"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def is_degraded(self, tenant_id: str) -> bool:
        return self._degraded_tenants.is_degraded(tenant_id)

    def set_degraded(self, tenant_id: str, enabled: bool) -> dict[str, Any]:
        self._degraded_tenants.set_degraded(tenant_id, enabled)
        with self._lock, self._connect() as conn:
            self._append_ledger_locked(
                conn,
                tenant_id,
                None,
                "degraded_mode_changed",
                {
                    "enabled": enabled,
                    "effective_mode": (
                        "manual_loa_queue_fallback"
                        if enabled
                        else "automated_carrier_porting"
                    ),
                },
            )
            conn.commit()
        return {
            "tenant_id": tenant_id,
            "degraded_mode": enabled,
            "effective_mode": (
                "manual_loa_queue_fallback" if enabled else "automated_carrier_porting"
            ),
        }

    def get_idempotent(
        self, tenant_id: str, idempotency_key: str
    ) -> tuple[int, dict[str, Any]] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT response_status, response_json FROM live_call_f74_idempotency
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
            if row is None:
                return None
            return int(row["response_status"]), json.loads(str(row["response_json"]))

    def create_order(
        self,
        tenant_id: str,
        req: CreatePortOrderRequest,
        *,
        idempotency_key: str | None = None,
    ) -> tuple[dict[str, Any], list[str], str | None]:
        csr_errors = lint_csr_fields(
            did_e164=req.did_e164,
            losing_carrier=req.losing_carrier,
            account_number=req.account_number,
            billing_zip=req.billing_zip,
        )
        if csr_errors:
            return {}, csr_errors, "CSR_LINT_FAILED"

        if req.submit_immediately and not req.loa_signed:
            return (
                {},
                ["LOA e-signature is required before carrier submission"],
                "LOA_VERIFICATION_REQUIRED",
            )

        now = _utc_now_iso()
        order_id = f"port_{uuid.uuid4().hex[:16]}"
        loa_digest = ""
        if req.loa_signed:
            loa_material = f"{tenant_id}|{order_id}|{req.did_e164}|{req.signer_name}|{req.r33_esign_ref}"
            loa_digest = hashlib.sha256(loa_material.encode()).hexdigest()

        degraded = self.is_degraded(tenant_id)
        if degraded:
            port_status: PortStatus = "draft"
        elif req.submit_immediately and req.loa_signed:
            port_status = "submitted"
        else:
            port_status = "csr_validated"

        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_f74_port_orders (
                    id, tenant_id, name, did_e164, target_carrier, losing_carrier,
                    account_number, billing_zip, loa_signed, loa_signature_sha256,
                    csr_lint_passed, csr_lint_errors_json, port_status, foc_date,
                    version, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    order_id,
                    tenant_id,
                    req.name,
                    req.did_e164.strip(),
                    req.target_carrier,
                    req.losing_carrier.strip(),
                    req.account_number.strip(),
                    req.billing_zip.strip(),
                    1 if req.loa_signed else 0,
                    loa_digest,
                    1,
                    "[]",
                    port_status,
                    "",
                    now,
                    now,
                ),
            )
            if req.loa_signed:
                conn.execute(
                    """
                    INSERT INTO live_call_f74_loa_audits
                        (audit_id, order_id, tenant_id, signer_name, loa_digest_sha256, r33_esign_ref, verified_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"loa_{uuid.uuid4().hex[:16]}",
                        order_id,
                        tenant_id,
                        req.signer_name,
                        loa_digest,
                        req.r33_esign_ref,
                        now,
                    ),
                )
            row = conn.execute(
                "SELECT * FROM live_call_f74_port_orders WHERE tenant_id = ? AND id = ?",
                (tenant_id, order_id),
            ).fetchone()
            assert row is not None
            record = self._row_to_dict(row)
            record["degraded_mode"] = degraded
            record["effective_mode"] = (
                "manual_loa_queue_fallback" if degraded else "automated_carrier_porting"
            )
            self._append_ledger_locked(
                conn,
                tenant_id,
                order_id,
                "port_order_created",
                {
                    "did_e164": record["did_e164"],
                    "target_carrier": record["target_carrier"],
                    "loa_signed": record["loa_signed"],
                    "port_status": record["port_status"],
                },
            )
            if idempotency_key:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO live_call_f74_idempotency
                        (tenant_id, idempotency_key, response_status, response_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        tenant_id,
                        idempotency_key,
                        201,
                        json.dumps(record, sort_keys=True),
                        now,
                    ),
                )
            conn.commit()
            return record, [], None

    def list_orders(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_f74_port_orders
                WHERE tenant_id = ?
                ORDER BY created_at DESC, id ASC
                """,
                (tenant_id,),
            ).fetchall()
            return [self._row_to_dict(r) for r in rows]

    def get_order(self, tenant_id: str, order_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f74_port_orders WHERE tenant_id = ? AND id = ?",
                (tenant_id, order_id),
            ).fetchone()
            return self._row_to_dict(row) if row is not None else None

    def update_order(
        self, tenant_id: str, order_id: str, req: UpdatePortOrderRequest
    ) -> tuple[dict[str, Any] | None, str | None]:
        expected_v = req.version if req.version is not None else req.expected_version
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f74_port_orders WHERE tenant_id = ? AND id = ?",
                (tenant_id, order_id),
            ).fetchone()
            if row is None:
                return None, "NOT_FOUND"
            current_v = int(row["version"])
            if expected_v is not None and expected_v != current_v:
                return None, "VERSION_CONFLICT"

            new_loa = (
                bool(row["loa_signed"]) if req.loa_signed is None else req.loa_signed
            )
            new_status = (
                str(row["port_status"]) if req.port_status is None else req.port_status
            )
            if new_status in ("submitted", "foc_confirmed", "ported") and not new_loa:
                return None, "LOA_VERIFICATION_REQUIRED"

            new_name = str(row["name"]) if req.name is None else req.name
            new_foc = str(row["foc_date"]) if req.foc_date is None else req.foc_date
            new_loa_digest = str(row["loa_signature_sha256"])
            if new_loa and not new_loa_digest:
                new_loa_digest = hashlib.sha256(
                    f"{tenant_id}|{order_id}|{row['did_e164']}|r33-patch".encode()
                ).hexdigest()

            now = _utc_now_iso()
            next_v = current_v + 1
            conn.execute(
                """
                UPDATE live_call_f74_port_orders
                SET name = ?, port_status = ?, loa_signed = ?, loa_signature_sha256 = ?,
                    foc_date = ?, version = ?, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    new_name,
                    new_status,
                    1 if new_loa else 0,
                    new_loa_digest,
                    new_foc,
                    next_v,
                    now,
                    tenant_id,
                    order_id,
                    current_v,
                ),
            )
            updated_row = conn.execute(
                "SELECT * FROM live_call_f74_port_orders WHERE tenant_id = ? AND id = ?",
                (tenant_id, order_id),
            ).fetchone()
            assert updated_row is not None
            updated = self._row_to_dict(updated_row)
            self._append_ledger_locked(
                conn,
                tenant_id,
                order_id,
                "port_order_updated",
                {"version": next_v, "port_status": new_status, "loa_signed": new_loa},
            )
            conn.commit()
            return updated, None

    def delete_order(self, tenant_id: str, order_id: str) -> bool:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT id FROM live_call_f74_port_orders WHERE tenant_id = ? AND id = ?",
                (tenant_id, order_id),
            ).fetchone()
            if row is None:
                return False
            conn.execute(
                "DELETE FROM live_call_f74_port_orders WHERE tenant_id = ? AND id = ?",
                (tenant_id, order_id),
            )
            self._append_ledger_locked(
                conn,
                tenant_id,
                order_id,
                "port_order_deleted",
                {"order_id": order_id},
            )
            conn.commit()
            return True

    def list_ledger(self, tenant_id: str, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT entry_id, tenant_id, order_id, event_type, payload_json,
                       prev_hash, entry_hash, hmac_seal, created_at
                FROM live_call_f74_ledger
                WHERE tenant_id = ?
                ORDER BY rowid DESC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]


def create_number_porting_app(
    *,
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard | None = None,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the R27-F74 Automated SIP Trunk Number-Porting FastAPI sub-application."""
    if seal_secret is None:
        resolved_secret = require_secret("LIVE_CALL_SEAL_SECRET")
    elif isinstance(seal_secret, bytes):
        resolved_secret = seal_secret
    else:
        resolved_secret = seal_secret.encode("utf-8")
    resolved_guard = (
        auth_guard
        if auth_guard is not None
        else LiveCallAuthGuard(signing_secret=require_secret("LIVE_CALL_AUTH_SECRET"))
    )

    repo = NumberPortingRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="Live Call R27-F74 Number Porting API", version="2.0.0")
    app.state.repo = repo

    def _auth(request: Request, required_tier: RoleTier) -> AuthenticatedPrincipal:
        return resolved_guard.authenticate_and_authorize(
            request.headers, required_tier=required_tier, cookies=request.cookies
        )

    def _error(
        status: int, code: str, message: str, extra: dict[str, Any] | None = None
    ) -> JSONResponse:
        body: dict[str, Any] = {"code": code, "message": message}
        if extra:
            body.update(extra)
        return JSONResponse(
            status_code=status, content=body, headers={"Cache-Control": "no-store"}
        )

    @app.get(f"{API_BASE_PATH}/health")
    def health(
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        degraded = repo.is_degraded(principal.tenant_id)
        return JSONResponse(
            status_code=200,
            content={
                "status": "ok",
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "degraded_mode": degraded,
                "effective_mode": (
                    "manual_loa_queue_fallback"
                    if degraded
                    else "automated_carrier_porting"
                ),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(UI_BASE_PATH, response_class=HTMLResponse, response_model=None)
    def ui_console(
        request: Request, x_correlation_id: str = Header(default="")
    ) -> HTMLResponse | JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        html_doc = render_number_porting_console(
            tenant_id=principal.tenant_id,
            api_base=API_BASE_PATH,
            degraded=repo.is_degraded(principal.tenant_id),
        )
        return HTMLResponse(
            content=html_doc, status_code=200, headers={"Cache-Control": "no-store"}
        )

    @app.post(f"{API_BASE_PATH}/orders")
    def create_port_order(
        req: CreatePortOrderRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        if not limiter.allow(principal.tenant_id):
            return _error(429, "RATE_LIMITED", "Tenant rate limit exceeded")

        if idempotency_key:
            cached = repo.get_idempotent(principal.tenant_id, idempotency_key)
            if cached is not None:
                status_code, payload = cached
                return JSONResponse(
                    status_code=status_code,
                    content=payload,
                    headers={
                        "Cache-Control": "no-store",
                        "X-Idempotent-Replay": "true",
                    },
                )

        record, errors, err_code = repo.create_order(
            principal.tenant_id, req, idempotency_key=idempotency_key
        )
        if err_code == "CSR_LINT_FAILED":
            return _error(
                422, "CSR_LINT_FAILED", "CSR validation failed", {"errors": errors}
            )
        if err_code == "LOA_VERIFICATION_REQUIRED":
            return _error(403, "LOA_VERIFICATION_REQUIRED", errors[0])

        envelope = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            tenant_id=principal.tenant_id,
            subject=record["id"],
            data=record,
        )
        return JSONResponse(
            status_code=201,
            content={**record, "cloudevent": envelope},
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/orders")
    def list_port_orders(
        request: Request,
        limit: int = Query(default=25, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        all_items = repo.list_orders(principal.tenant_id)
        page = paginate_items(all_items, limit=limit, offset=offset)
        degraded = repo.is_degraded(principal.tenant_id)
        return JSONResponse(
            status_code=200,
            content={
                **page,
                "degraded_mode": degraded,
                "effective_mode": (
                    "manual_loa_queue_fallback"
                    if degraded
                    else "automated_carrier_porting"
                ),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def toggle_degraded_mode(
        req: DegradedModeRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        result = repo.set_degraded(principal.tenant_id, req.enabled)
        return JSONResponse(
            status_code=200, content=result, headers={"Cache-Control": "no-store"}
        )

    @app.get(f"{API_BASE_PATH}/events/stream", response_model=None)
    def stream_events(
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> StreamingResponse | JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        entries = repo.list_ledger(principal.tenant_id, limit=10)

        def _gen() -> Iterator[str]:
            if not entries:
                evt = build_cloudevent(
                    event_type=CLOUDEVENT_TYPE,
                    source=API_BASE_PATH,
                    tenant_id=principal.tenant_id,
                    subject=principal.tenant_id,
                    data={"status": "ready", "feature_id": FEATURE_ID},
                )
                yield f"event: {CLOUDEVENT_TYPE}\ndata: {json.dumps(evt)}\n\n"
                return
            for entry in entries:
                evt = build_cloudevent(
                    event_type=CLOUDEVENT_TYPE,
                    source=API_BASE_PATH,
                    tenant_id=principal.tenant_id,
                    subject=str(entry.get("order_id") or principal.tenant_id),
                    data=entry,
                )
                yield f"event: {CLOUDEVENT_TYPE}\ndata: {json.dumps(evt)}\n\n"

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    attach_feature_hardening_routes(
        app,
        api_base=API_BASE_PATH,
        feature_id=FEATURE_ID,
        auth_guard=resolved_guard,
        db_path=Path(db_path),
        seal_secret=resolved_secret,
        ledger_table="live_call_f74_ledger",
    )

    @app.get(f"{API_BASE_PATH}/orders/{{order_id}}")
    def get_port_order(
        order_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        record = repo.get_order(principal.tenant_id, order_id)
        if record is None:
            return _error(404, "NOT_FOUND", "Port order not found")
        return JSONResponse(
            status_code=200, content=record, headers={"Cache-Control": "no-store"}
        )

    @app.patch(f"{API_BASE_PATH}/orders/{{order_id}}")
    def patch_port_order(
        order_id: str,
        req: UpdatePortOrderRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        updated, err_code = repo.update_order(principal.tenant_id, order_id, req)
        if err_code == "NOT_FOUND":
            return _error(404, "NOT_FOUND", "Port order not found")
        if err_code == "VERSION_CONFLICT":
            return _error(409, "VERSION_CONFLICT", "Optimistic lock version mismatch")
        if err_code == "LOA_VERIFICATION_REQUIRED":
            return _error(
                403,
                "LOA_VERIFICATION_REQUIRED",
                "Verified R33 LOA signature is required to submit or advance port order",
            )
        assert updated is not None
        return JSONResponse(
            status_code=200, content=updated, headers={"Cache-Control": "no-store"}
        )

    @app.delete(f"{API_BASE_PATH}/orders/{{order_id}}")
    def delete_port_order(
        order_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        deleted = repo.delete_order(principal.tenant_id, order_id)
        if not deleted:
            return _error(404, "NOT_FOUND", "Port order not found")
        return JSONResponse(
            status_code=200,
            content={"deleted": True, "id": order_id},
            headers={"Cache-Control": "no-store"},
        )

    return app
