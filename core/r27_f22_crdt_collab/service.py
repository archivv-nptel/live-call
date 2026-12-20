"""R27-F22: 100% 4-layer production R11 CRDT Multiplayer Co-Editing & Presence."""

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

from .ui import render_crdt_collab_console

FEATURE_ID = "R27-F22"
API_BASE_PATH = "/api/v2/live_call/r11-crdt-multiplayer-co-editing-presence"
UI_BASE_PATH = "/ui/r27-f22"
CLOUDEVENT_TYPE = "com.sonora.r27.r11_crdt_multiplayer_co_editing_presence.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f22_crdt_snapshots.sql"
)

DocStatus = Literal["active", "degraded", "archived"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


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


class CreateDocumentRequest(BaseModel):
    doc_title: str = Field(min_length=1, max_length=128)
    max_editors: int = Field(default=16, ge=1, le=500)


class UpdateDocumentRequest(BaseModel):
    expected_version: int = Field(ge=1)
    doc_title: str | None = Field(default=None, min_length=1, max_length=128)
    status: DocStatus | None = None
    max_editors: int | None = Field(default=None, ge=1, le=500)


class ApplyDeltaRequest(BaseModel):
    client_id: str = Field(min_length=1, max_length=64)
    clock_seq: int = Field(ge=0)
    key_name: str = Field(min_length=1, max_length=128)
    value_text: str = Field(max_length=4096)


class DegradedModeRequest(BaseModel):
    enabled: bool


def _merge_lww_delta(
    content_map: dict[str, Any],
    state_vector: dict[str, int],
    *,
    client_id: str,
    clock_seq: int,
    key_name: str,
    value_text: str,
) -> tuple[bool, dict[str, Any], dict[str, int], dict[str, Any]]:
    """Apply a deterministic LWW-Map CRDT delta.

    Higher ``(clock_seq, client_id)`` always wins, making merges commutative,
    associative, and idempotent regardless of delivery order.
    """
    existing_raw = content_map.get(key_name)
    incoming = {
        "value": value_text,
        "clock_seq": clock_seq,
        "client_id": client_id,
    }
    incoming_order = (clock_seq, client_id)
    prev_seq = int(state_vector.get(client_id, -1))
    next_vector = dict(state_vector)
    if clock_seq > prev_seq:
        next_vector[client_id] = clock_seq

    if isinstance(existing_raw, dict):
        existing_order = (
            int(existing_raw.get("clock_seq", -1)),
            str(existing_raw.get("client_id", "")),
        )
        if incoming_order <= existing_order:
            return False, dict(content_map), next_vector, dict(existing_raw)

    next_map = dict(content_map)
    next_map[key_name] = incoming
    return True, next_map, next_vector, incoming


class CrdtCollabRepository:
    """SQLite WAL-backed repository for R27-F22 CRDT snapshots & deltas."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F22",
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
        doc_id: str | None,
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
                "doc_id": doc_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_collab_usage_ledger_f22
                (id, tenant_id, event_type, doc_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, doc_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=doc_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_document(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "doc_title": str(row["doc_title"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "state_vector": json.loads(str(row["state_vector_json"])),
            "content_map": json.loads(str(row["content_map_json"])),
            "max_editors": int(row["max_editors"]),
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
                FROM live_call_collab_idempotency_f22
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_document(
        self,
        *,
        tenant_id: str,
        req: CreateDocumentRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        doc_id = f"doc-{uuid.uuid4().hex[:12]}"
        status: DocStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": doc_id,
                "tenant_id": tenant_id,
                "doc_title": req.doc_title,
                "status": status,
                "version": 1,
                "max_editors": req.max_editors,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_collab_crdt_snapshots_f22
                    (id, tenant_id, doc_title, status, version, state_vector_json,
                     content_map_json, max_editors, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, 1, '{}', '{}', ?, ?, ?, ?)
                """,
                (
                    doc_id,
                    tenant_id,
                    req.doc_title,
                    status,
                    req.max_editors,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_collab_crdt_snapshots_f22 WHERE id = ? AND tenant_id = ?",
                (doc_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_document(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="document.created",
                doc_id=doc_id,
                payload={"doc_title": req.doc_title, "max_editors": req.max_editors},
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_collab_idempotency_f22
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_documents(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_collab_crdt_snapshots_f22
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_document(r) for r in rows]

    def get_document(self, tenant_id: str, doc_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_collab_crdt_snapshots_f22 WHERE id = ? AND tenant_id = ?",
                (doc_id, tenant_id),
            ).fetchone()
        return self._row_to_document(row) if row is not None else None

    def update_document(
        self, tenant_id: str, doc_id: str, req: UpdateDocumentRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_collab_crdt_snapshots_f22 WHERE id = ? AND tenant_id = ?",
                (doc_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "DOCUMENT_NOT_FOUND",
                    "message": "Document not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_title = (
                req.doc_title if req.doc_title is not None else str(row["doc_title"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_max_editors = (
                req.max_editors
                if req.max_editors is not None
                else int(row["max_editors"])
            )
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": doc_id,
                    "tenant_id": tenant_id,
                    "doc_title": new_title,
                    "status": new_status,
                    "version": new_ver,
                    "max_editors": new_max_editors,
                },
            )
            conn.execute(
                """
                UPDATE live_call_collab_crdt_snapshots_f22
                SET doc_title = ?, status = ?, max_editors = ?, version = ?,
                    updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_title,
                    new_status,
                    new_max_editors,
                    new_ver,
                    now,
                    seal,
                    doc_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_collab_crdt_snapshots_f22 WHERE id = ? AND tenant_id = ?",
                (doc_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="document.updated",
                doc_id=doc_id,
                payload={"version": new_ver, "status": new_status},
            )
            conn.commit()
        return 200, {"item": self._row_to_document(updated), "event": event}

    def delete_document(
        self, tenant_id: str, doc_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_collab_crdt_snapshots_f22 WHERE id = ? AND tenant_id = ?",
                (doc_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "DOCUMENT_NOT_FOUND",
                    "message": "Document not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="document.deleted",
                doc_id=doc_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": doc_id, "event": event}

    def apply_delta(
        self, tenant_id: str, doc_id: str, req: ApplyDeltaRequest
    ) -> tuple[int, dict[str, Any]]:
        if self.is_degraded(tenant_id):
            return 409, {
                "code": "DEGRADED_READ_ONLY",
                "message": "Tenant is in degraded read-only mode; delta writes rejected",
            }
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_collab_crdt_snapshots_f22 WHERE id = ? AND tenant_id = ?",
                (doc_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "DOCUMENT_NOT_FOUND",
                    "message": "Document not found",
                }
            if str(row["status"]) == "degraded":
                return 409, {
                    "code": "DEGRADED_READ_ONLY",
                    "message": "Document is in degraded read-only mode; delta writes rejected",
                }

            current_map: dict[str, Any] = json.loads(str(row["content_map_json"]))
            current_vector: dict[str, int] = json.loads(str(row["state_vector_json"]))
            applied, next_map, next_vector, winner = _merge_lww_delta(
                current_map,
                current_vector,
                client_id=req.client_id,
                clock_seq=req.clock_seq,
                key_name=req.key_name,
                value_text=req.value_text,
            )
            now = _utc_now_iso()
            delta_id = f"dlt-{uuid.uuid4().hex[:12]}"
            delta_seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": delta_id,
                    "tenant_id": tenant_id,
                    "doc_id": doc_id,
                    "client_id": req.client_id,
                    "clock_seq": req.clock_seq,
                    "key_name": req.key_name,
                    "value_text": req.value_text,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_collab_deltas_f22
                    (id, tenant_id, doc_id, client_id, clock_seq, key_name,
                     value_text, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    delta_id,
                    tenant_id,
                    doc_id,
                    req.client_id,
                    req.clock_seq,
                    req.key_name,
                    req.value_text,
                    now,
                    delta_seal,
                ),
            )
            current_ver = int(row["version"])
            new_ver = current_ver + 1 if applied else current_ver
            doc_seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": doc_id,
                    "tenant_id": tenant_id,
                    "doc_title": str(row["doc_title"]),
                    "status": str(row["status"]),
                    "version": new_ver,
                    "state_vector": next_vector,
                    "content_map": next_map,
                },
            )
            conn.execute(
                """
                UPDATE live_call_collab_crdt_snapshots_f22
                SET state_vector_json = ?, content_map_json = ?, version = ?,
                    updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ?
                """,
                (
                    json.dumps(next_vector, sort_keys=True),
                    json.dumps(next_map, sort_keys=True),
                    new_ver,
                    now,
                    doc_seal,
                    doc_id,
                    tenant_id,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_collab_crdt_snapshots_f22 WHERE id = ? AND tenant_id = ?",
                (doc_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="delta.applied" if applied else "delta.ignored_stale",
                doc_id=doc_id,
                payload={
                    "delta_id": delta_id,
                    "client_id": req.client_id,
                    "clock_seq": req.clock_seq,
                    "key_name": req.key_name,
                    "applied": applied,
                },
            )
            conn.commit()
        return 200, {
            "applied": applied,
            "winner": winner,
            "delta": {
                "id": delta_id,
                "doc_id": doc_id,
                "client_id": req.client_id,
                "clock_seq": req.clock_seq,
                "key_name": req.key_name,
                "value_text": req.value_text,
                "hmac_seal": delta_seal,
            },
            "item": self._row_to_document(updated),
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, doc_id, payload_json, hmac_seal, created_at
                FROM live_call_collab_usage_ledger_f22
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "doc_id": r["doc_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_crdt_collab_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F22 R11 CRDT Multiplayer Co-Editing & Presence."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = CrdtCollabRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(
        title="R27-F22 R11 CRDT Multiplayer Co-Editing & Presence", version="2.0.0"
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
                    subject=f"presence-{seq + 1}",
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

    @app.post(f"{API_BASE_PATH}/documents")
    def create_document(
        request: Request,
        payload: CreateDocumentRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_document(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/documents")
    def list_documents(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_documents(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/documents/{{doc_id}}")
    def get_document(request: Request, doc_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_document(principal.tenant_id, doc_id)
        if item is None:
            return _json(
                404, {"code": "DOCUMENT_NOT_FOUND", "message": "Document not found"}
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/documents/{{doc_id}}")
    def update_document(
        request: Request, doc_id: str, payload: UpdateDocumentRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_document(principal.tenant_id, doc_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/documents/{{doc_id}}")
    def delete_document(request: Request, doc_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_document(principal.tenant_id, doc_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/documents/{{doc_id}}/deltas")
    def apply_delta(
        request: Request, doc_id: str, payload: ApplyDeltaRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        status, body = repo.apply_delta(principal.tenant_id, doc_id, payload)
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
            content=render_crdt_collab_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F22",
        api_base="/api/v2/live_call/r11-crdt-multiplayer-co-editing-presence",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
