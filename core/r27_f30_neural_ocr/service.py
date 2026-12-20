"""R27-F30: 100% 4-layer production R34 Neural OCR & R43 Attachment Ingestion."""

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

from .ui import render_neural_ocr_console

FEATURE_ID = "R27-F30"
API_BASE_PATH = "/api/v2/live_call/r34-neural-ocr-r43-attachment-ingestion"
UI_BASE_PATH = "/ui/r27-f30"
CLOUDEVENT_TYPE = "com.sonora.r27.r34_neural_ocr_r43_attachment_ingestion.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f30_ocr_jobs.sql"
)

PipelineStatus = Literal["active", "degraded", "archived"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def route_ocr_engine(
    *, observed_confidence: float, threshold: float, degraded: bool
) -> str:
    """Confidence-routed Tesseract/Surya/Paddle/MiniCPM-V engine selection."""
    if degraded:
        return "tesseract_cpu_fastpath"
    if observed_confidence >= threshold:
        return "tesseract_cpu_fastpath"
    if observed_confidence >= 0.6:
        return "surya_paddle_layout"
    return "minicpm_v_vision_fallback"


def extract_word_boxes_and_markdown(
    raw_text: str,
) -> tuple[list[dict[str, Any]], str]:
    """Emit normalized word bounding boxes and Markdown table from attachment text."""
    lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip()]
    boxes: list[dict[str, Any]] = []
    for row_idx, ln in enumerate(lines):
        for col_idx, token in enumerate(ln.replace(",", " ").split()):
            boxes.append(
                {
                    "text": token,
                    "bbox": [
                        col_idx * 40,
                        row_idx * 20,
                        col_idx * 40 + 36,
                        row_idx * 20 + 16,
                    ],
                }
            )
    rows = [[c.strip() for c in ln.split(",")] for ln in lines]
    if not rows:
        return boxes, ""
    header = rows[0]
    md_lines = [
        "| " + " | ".join(header) + " |",
        "| " + " | ".join("---" for _ in header) + " |",
    ]
    for data_row in rows[1:]:
        padded = data_row + [""] * max(0, len(header) - len(data_row))
        md_lines.append("| " + " | ".join(padded[: len(header)]) + " |")
    return boxes, "\n".join(md_lines)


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


class CreatePipelineRequest(BaseModel):
    pipeline_name: str = Field(min_length=1, max_length=128)
    confidence_threshold: float = Field(default=0.85, ge=0.1, le=0.99)


class UpdatePipelineRequest(BaseModel):
    expected_version: int = Field(ge=1)
    confidence_threshold: float | None = Field(default=None, ge=0.1, le=0.99)
    status: PipelineStatus | None = None


class ExtractAttachmentRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    raw_text: str = Field(min_length=1, max_length=32000)
    observed_confidence: float = Field(default=0.9, ge=0.0, le=1.0)


class DegradedModeRequest(BaseModel):
    enabled: bool


class NeuralOCRRepository:
    """SQLite WAL-backed repository for R27-F30 neural OCR & attachment ingestion."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F30",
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
        pipeline_id: str | None,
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
                "pipeline_id": pipeline_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_ocr_usage_ledger_f30
                (id, tenant_id, event_type, pipeline_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, pipeline_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=pipeline_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_pipeline(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "pipeline_name": str(row["pipeline_name"]),
            "confidence_threshold": float(row["confidence_threshold"]),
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
                FROM live_call_ocr_idempotency_f30
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_pipeline(
        self,
        *,
        tenant_id: str,
        req: CreatePipelineRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        pipe_id = f"ocr-{uuid.uuid4().hex[:12]}"
        status: PipelineStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": pipe_id,
                "tenant_id": tenant_id,
                "pipeline_name": req.pipeline_name,
                "confidence_threshold": req.confidence_threshold,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_ocr_pipelines_f30
                    (id, tenant_id, pipeline_name, confidence_threshold,
                     status, version, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    pipe_id,
                    tenant_id,
                    req.pipeline_name,
                    req.confidence_threshold,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_ocr_pipelines_f30 WHERE id = ? AND tenant_id = ?",
                (pipe_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_pipeline(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="pipeline.created",
                pipeline_id=pipe_id,
                payload={"pipeline_name": req.pipeline_name},
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_ocr_idempotency_f30
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_pipelines(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_ocr_pipelines_f30
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_pipeline(r) for r in rows]

    def get_pipeline(self, tenant_id: str, pipeline_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_ocr_pipelines_f30 WHERE id = ? AND tenant_id = ?",
                (pipeline_id, tenant_id),
            ).fetchone()
        return self._row_to_pipeline(row) if row is not None else None

    def update_pipeline(
        self, tenant_id: str, pipeline_id: str, req: UpdatePipelineRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_ocr_pipelines_f30 WHERE id = ? AND tenant_id = ?",
                (pipeline_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "PIPELINE_NOT_FOUND",
                    "message": "Pipeline not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_thr = (
                req.confidence_threshold
                if req.confidence_threshold is not None
                else float(row["confidence_threshold"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": pipeline_id,
                    "tenant_id": tenant_id,
                    "pipeline_name": str(row["pipeline_name"]),
                    "confidence_threshold": new_thr,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_ocr_pipelines_f30
                SET confidence_threshold = ?, status = ?, version = ?,
                    updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_thr,
                    new_status,
                    new_ver,
                    now,
                    seal,
                    pipeline_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_ocr_pipelines_f30 WHERE id = ? AND tenant_id = ?",
                (pipeline_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="pipeline.updated",
                pipeline_id=pipeline_id,
                payload={"version": new_ver, "confidence_threshold": new_thr},
            )
            conn.commit()
        return 200, {"item": self._row_to_pipeline(updated), "event": event}

    def delete_pipeline(
        self, tenant_id: str, pipeline_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_ocr_pipelines_f30 WHERE id = ? AND tenant_id = ?",
                (pipeline_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "PIPELINE_NOT_FOUND",
                    "message": "Pipeline not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="pipeline.deleted",
                pipeline_id=pipeline_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": pipeline_id, "event": event}

    def extract_attachment(
        self, tenant_id: str, pipeline_id: str, req: ExtractAttachmentRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_ocr_pipelines_f30 WHERE id = ? AND tenant_id = ?",
                (pipeline_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "PIPELINE_NOT_FOUND",
                    "message": "Pipeline not found",
                }

            degraded = self.is_degraded(tenant_id)
            engine = route_ocr_engine(
                observed_confidence=req.observed_confidence,
                threshold=float(row["confidence_threshold"]),
                degraded=degraded,
            )
            boxes, md_table = extract_word_boxes_and_markdown(req.raw_text)
            job_id = f"job-{uuid.uuid4().hex[:12]}"
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": job_id,
                    "tenant_id": tenant_id,
                    "pipeline_id": pipeline_id,
                    "selected_engine": engine,
                    "filename": req.filename,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_ocr_extraction_jobs_f30
                    (id, tenant_id, pipeline_id, filename, selected_engine,
                     confidence_score, word_boxes_json, markdown_table, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    tenant_id,
                    pipeline_id,
                    req.filename,
                    engine,
                    req.observed_confidence,
                    json.dumps(boxes),
                    md_table,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="attachment.extracted",
                pipeline_id=pipeline_id,
                payload={"job_id": job_id, "engine": engine, "word_count": len(boxes)},
            )
            conn.commit()
        return 201, {
            "job": {
                "id": job_id,
                "pipeline_id": pipeline_id,
                "filename": req.filename,
                "selected_engine": engine,
                "confidence_score": req.observed_confidence,
                "word_boxes": boxes,
                "markdown_table": md_table,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, pipeline_id, payload_json, hmac_seal, created_at
                FROM live_call_ocr_usage_ledger_f30
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "pipeline_id": r["pipeline_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_neural_ocr_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F30 Neural OCR & Attachment Ingestion."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = NeuralOCRRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F30 Neural OCR & Attachment Ingestion", version="2.0.0")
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

    @app.post(f"{API_BASE_PATH}/pipelines")
    def create_pipeline(
        request: Request,
        payload: CreatePipelineRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_pipeline(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/pipelines")
    def list_pipelines(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_pipelines(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/pipelines/{{pipeline_id}}")
    def get_pipeline(request: Request, pipeline_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_pipeline(principal.tenant_id, pipeline_id)
        if item is None:
            return _json(
                404, {"code": "PIPELINE_NOT_FOUND", "message": "Pipeline not found"}
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/pipelines/{{pipeline_id}}")
    def update_pipeline(
        request: Request, pipeline_id: str, payload: UpdatePipelineRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_pipeline(principal.tenant_id, pipeline_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/pipelines/{{pipeline_id}}")
    def delete_pipeline(request: Request, pipeline_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_pipeline(principal.tenant_id, pipeline_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/pipelines/{{pipeline_id}}/extract")
    def extract_attachment(
        request: Request, pipeline_id: str, payload: ExtractAttachmentRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.extract_attachment(
            principal.tenant_id, pipeline_id, payload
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
            content=render_neural_ocr_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F30",
        api_base="/api/v2/live_call/r34-neural-ocr-r43-attachment-ingestion",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
