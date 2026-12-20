"""R27-F24: 100% 4-layer production R01 Deterministic PDF & Branded Report Export."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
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

from .ui import render_pdf_export_console

FEATURE_ID = "R27-F24"
API_BASE_PATH = "/api/v2/live_call/r01-deterministic-pdf-branded-report-export"
UI_BASE_PATH = "/ui/r27-f24"
CLOUDEVENT_TYPE = "com.sonora.r27.r01_deterministic_pdf_branded_report_export.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f24_pdf_exports.sql"
)

TemplateStatus = Literal["active", "degraded", "archived"]
PageFormat = Literal["A4", "LETTER"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _escape_pdf_text(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def render_deterministic_pdf_bytes(
    *, brand_title: str, report_title: str, body_text: str, page_format: PageFormat
) -> bytes:
    """Serialize a deterministic, byte-identical minimal PDF 1.4 document."""
    width, height = (595, 842) if page_format == "A4" else (612, 792)
    lines = [brand_title, report_title, body_text[:400]]
    stream_cmds = ["BT", "/F1 12 Tf", "50 760 Td"]
    for idx, line in enumerate(lines):
        if idx > 0:
            stream_cmds.append("0 -18 Td")
        stream_cmds.append(f"({_escape_pdf_text(line)}) Tj")
    stream_cmds.append("ET")
    stream_bytes = "\n".join(stream_cmds).encode("latin-1", errors="replace")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            f"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {width} {height}] "
            "/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n"
        ).encode("ascii"),
        (
            f"4 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        ),
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(out)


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


class CreateTemplateRequest(BaseModel):
    template_name: str = Field(min_length=1, max_length=128)
    brand_title: str = Field(default="Live Call Report", min_length=1, max_length=128)
    page_format: PageFormat = "A4"
    pdf_a_compliant: bool = True


class UpdateTemplateRequest(BaseModel):
    expected_version: int = Field(ge=1)
    template_name: str | None = Field(default=None, min_length=1, max_length=128)
    brand_title: str | None = Field(default=None, min_length=1, max_length=128)
    status: TemplateStatus | None = None
    page_format: PageFormat | None = None


class RenderExportRequest(BaseModel):
    report_title: str = Field(min_length=1, max_length=160)
    body_text: str = Field(min_length=1, max_length=16000)


class DegradedModeRequest(BaseModel):
    enabled: bool


class PDFExportRepository:
    """SQLite WAL-backed repository for R27-F24 deterministic PDF exports."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F24",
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
        template_id: str | None,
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
                "template_id": template_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_pdf_usage_ledger_f24
                (id, tenant_id, event_type, template_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, template_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=template_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_template(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "template_name": str(row["template_name"]),
            "brand_title": str(row["brand_title"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "page_format": str(row["page_format"]),
            "pdf_a_compliant": bool(int(row["pdf_a_compliant"])),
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
                FROM live_call_pdf_idempotency_f24
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_template(
        self,
        *,
        tenant_id: str,
        req: CreateTemplateRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        tpl_id = f"pdf-{uuid.uuid4().hex[:12]}"
        status: TemplateStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": tpl_id,
                "tenant_id": tenant_id,
                "template_name": req.template_name,
                "status": status,
                "version": 1,
                "page_format": req.page_format,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_document_export_templates_f24
                    (id, tenant_id, template_name, brand_title, status, version,
                     page_format, pdf_a_compliant, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)
                """,
                (
                    tpl_id,
                    tenant_id,
                    req.template_name,
                    req.brand_title,
                    status,
                    req.page_format,
                    1 if req.pdf_a_compliant else 0,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_document_export_templates_f24 WHERE id = ? AND tenant_id = ?",
                (tpl_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_template(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="template.created",
                template_id=tpl_id,
                payload={"template_name": req.template_name, "version": 1},
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_pdf_idempotency_f24
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_templates(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_document_export_templates_f24
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_template(r) for r in rows]

    def get_template(self, tenant_id: str, template_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_document_export_templates_f24 WHERE id = ? AND tenant_id = ?",
                (template_id, tenant_id),
            ).fetchone()
        return self._row_to_template(row) if row is not None else None

    def update_template(
        self, tenant_id: str, template_id: str, req: UpdateTemplateRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_document_export_templates_f24 WHERE id = ? AND tenant_id = ?",
                (template_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "TEMPLATE_NOT_FOUND",
                    "message": "Template not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_name = (
                req.template_name
                if req.template_name is not None
                else str(row["template_name"])
            )
            new_brand = (
                req.brand_title
                if req.brand_title is not None
                else str(row["brand_title"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_fmt = (
                req.page_format
                if req.page_format is not None
                else str(row["page_format"])
            )
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": template_id,
                    "tenant_id": tenant_id,
                    "template_name": new_name,
                    "status": new_status,
                    "version": new_ver,
                    "page_format": new_fmt,
                },
            )
            conn.execute(
                """
                UPDATE live_call_document_export_templates_f24
                SET template_name = ?, brand_title = ?, status = ?, version = ?,
                    page_format = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_name,
                    new_brand,
                    new_status,
                    new_ver,
                    new_fmt,
                    now,
                    seal,
                    template_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_document_export_templates_f24 WHERE id = ? AND tenant_id = ?",
                (template_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="template.updated",
                template_id=template_id,
                payload={"version": new_ver, "page_format": new_fmt},
            )
            conn.commit()
        return 200, {"item": self._row_to_template(updated), "event": event}

    def delete_template(
        self, tenant_id: str, template_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_document_export_templates_f24 WHERE id = ? AND tenant_id = ?",
                (template_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "TEMPLATE_NOT_FOUND",
                    "message": "Template not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="template.deleted",
                template_id=template_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": template_id, "event": event}

    def render_export(
        self, tenant_id: str, template_id: str, req: RenderExportRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_document_export_templates_f24 WHERE id = ? AND tenant_id = ?",
                (template_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "TEMPLATE_NOT_FOUND",
                    "message": "Template not found",
                }

            degraded = self.is_degraded(tenant_id)
            brand_title = str(row["brand_title"])
            page_fmt: PageFormat = (
                "LETTER" if str(row["page_format"]) == "LETTER" else "A4"
            )

            if degraded:
                artifact_bytes = (
                    f"<!DOCTYPE html><html><body><h1>{html.escape(brand_title)}</h1>"
                    f"<h2>{html.escape(req.report_title)}</h2>"
                    f"<p>{html.escape(req.body_text)}</p></body></html>"
                ).encode()
                out_format: Literal["pdf", "html"] = "html"
                job_status: Literal["rendered", "degraded_html"] = "degraded_html"
            else:
                artifact_bytes = render_deterministic_pdf_bytes(
                    brand_title=brand_title,
                    report_title=req.report_title,
                    body_text=req.body_text,
                    page_format=page_fmt,
                )
                out_format = "pdf"
                job_status = "rendered"

            digest = hashlib.sha256(artifact_bytes).hexdigest()
            now = _utc_now_iso()
            job_id = f"exp-{uuid.uuid4().hex[:12]}"
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": job_id,
                    "tenant_id": tenant_id,
                    "template_id": template_id,
                    "artifact_sha256": digest,
                    "output_format": out_format,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_document_export_jobs_f24
                    (id, tenant_id, template_id, report_title, output_format,
                     artifact_sha256, byte_size, job_status, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    tenant_id,
                    template_id,
                    req.report_title,
                    out_format,
                    digest,
                    len(artifact_bytes),
                    job_status,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="export.rendered",
                template_id=template_id,
                payload={
                    "job_id": job_id,
                    "output_format": out_format,
                    "sha256": digest,
                },
            )
            conn.commit()
        return 201, {
            "job": {
                "id": job_id,
                "template_id": template_id,
                "output_format": out_format,
                "job_status": job_status,
                "artifact_sha256": digest,
                "byte_size": len(artifact_bytes),
                "artifact_b64": base64.b64encode(artifact_bytes).decode("ascii"),
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, template_id, payload_json, hmac_seal, created_at
                FROM live_call_pdf_usage_ledger_f24
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "template_id": r["template_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_pdf_export_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F24 Deterministic PDF & Branded Report Export."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = PDFExportRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F24 Deterministic PDF Export", version="2.0.0")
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

    @app.post(f"{API_BASE_PATH}/templates")
    def create_template(
        request: Request,
        payload: CreateTemplateRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_template(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/templates")
    def list_templates(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_templates(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/templates/{{template_id}}")
    def get_template(request: Request, template_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_template(principal.tenant_id, template_id)
        if item is None:
            return _json(
                404, {"code": "TEMPLATE_NOT_FOUND", "message": "Template not found"}
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/templates/{{template_id}}")
    def update_template(
        request: Request, template_id: str, payload: UpdateTemplateRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_template(principal.tenant_id, template_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/templates/{{template_id}}")
    def delete_template(request: Request, template_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_template(principal.tenant_id, template_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/templates/{{template_id}}/export")
    def render_export(
        request: Request, template_id: str, payload: RenderExportRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.render_export(principal.tenant_id, template_id, payload)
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
            content=render_pdf_export_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F24",
        api_base="/api/v2/live_call/r01-deterministic-pdf-branded-report-export",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
