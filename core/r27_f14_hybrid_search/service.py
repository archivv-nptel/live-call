"""R27-F14: 100% 4-layer production R24 Hybrid Lexical-Vector Search Adapter."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import sqlite3
import threading
import time
import uuid
from collections import Counter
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

from .ui import render_hybrid_search_console

FEATURE_ID = "R27-F14"
API_BASE_PATH = "/api/v2/live_call/r24-hybrid-lexical-vector-search-adapter"
UI_BASE_PATH = "/ui/r27-f14"
CLOUDEVENT_TYPE = "com.sonora.r27.r24_hybrid_lexical_vector_search_adapter.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f14_search_sync.sql"
)

IndexStatus = Literal["active", "degraded", "archived"]
_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def _cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b, strict=True))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


def _bm25_scores(
    query_tokens: list[str], doc_tokens_list: list[list[str]]
) -> list[float]:
    n_docs = len(doc_tokens_list)
    if n_docs == 0 or not query_tokens:
        return [0.0] * n_docs
    avgdl = sum(len(toks) for toks in doc_tokens_list) / float(n_docs)
    if avgdl == 0.0:
        return [0.0] * n_docs

    k1 = 1.5
    b = 0.75
    doc_freq: dict[str, int] = {}
    for tok in set(query_tokens):
        doc_freq[tok] = sum(1 for toks in doc_tokens_list if tok in toks)

    scores: list[float] = []
    for toks in doc_tokens_list:
        tf = Counter(toks)
        dl = float(len(toks))
        score = 0.0
        for tok in query_tokens:
            f = float(tf.get(tok, 0))
            if f == 0.0:
                continue
            df = float(doc_freq.get(tok, 0))
            idf = math.log(1.0 + (float(n_docs) - df + 0.5) / (df + 0.5))
            denom = f + k1 * (1.0 - b + b * dl / avgdl)
            score += idf * (f * (k1 + 1.0)) / denom
        scores.append(score)
    return scores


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


class CreateIndexRequest(BaseModel):
    index_name: str = Field(min_length=1, max_length=128)
    rrf_k: int = Field(default=60, ge=1, le=500)
    bm25_weight: float = Field(default=0.5, ge=0.0, le=1.0)
    vector_weight: float = Field(default=0.5, ge=0.0, le=1.0)


class UpdateIndexRequest(BaseModel):
    expected_version: int = Field(ge=1)
    index_name: str | None = Field(default=None, min_length=1, max_length=128)
    status: IndexStatus | None = None
    rrf_k: int | None = Field(default=None, ge=1, le=500)
    bm25_weight: float | None = Field(default=None, ge=0.0, le=1.0)
    vector_weight: float | None = Field(default=None, ge=0.0, le=1.0)


class DocumentInput(BaseModel):
    external_id: str | None = Field(default=None, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    content: str = Field(min_length=1, max_length=16000)
    embedding: list[float] = Field(default_factory=list, max_length=512)
    metadata: dict[str, Any] = Field(default_factory=dict)


class HybridSearchRequest(BaseModel):
    query_text: str = Field(min_length=1, max_length=1024)
    query_vector: list[float] = Field(default_factory=list, max_length=512)
    top_k: int = Field(default=5, ge=1, le=50)


class DegradedModeRequest(BaseModel):
    enabled: bool


class HybridSearchRepository:
    """SQLite WAL-backed repository for R27-F14 hybrid search indexes & documents."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F14",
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
        index_id: str | None,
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
                "index_id": index_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_search_usage_ledger_f14
                (id, tenant_id, event_type, index_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, index_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=index_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_index(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "index_name": str(row["index_name"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "rrf_k": int(row["rrf_k"]),
            "bm25_weight": float(row["bm25_weight"]),
            "vector_weight": float(row["vector_weight"]),
            "last_checkpoint_seq": int(row["last_checkpoint_seq"]),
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
                FROM live_call_search_idempotency_f14
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_index(
        self,
        *,
        tenant_id: str,
        req: CreateIndexRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        index_id = f"idx-{uuid.uuid4().hex[:12]}"
        status: IndexStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": index_id,
                "tenant_id": tenant_id,
                "index_name": req.index_name,
                "status": status,
                "version": 1,
                "rrf_k": req.rrf_k,
                "bm25_weight": req.bm25_weight,
                "vector_weight": req.vector_weight,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_search_sync_checkpoints_f14
                    (id, tenant_id, index_name, status, version, rrf_k,
                     bm25_weight, vector_weight, last_checkpoint_seq,
                     created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, 1, ?, ?, ?, 0, ?, ?, ?)
                """,
                (
                    index_id,
                    tenant_id,
                    req.index_name,
                    status,
                    req.rrf_k,
                    req.bm25_weight,
                    req.vector_weight,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_search_sync_checkpoints_f14 WHERE id = ? AND tenant_id = ?",
                (index_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_index(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="index.created",
                index_id=index_id,
                payload={"index_name": req.index_name, "version": 1},
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_search_idempotency_f14
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_indexes(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_search_sync_checkpoints_f14
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_index(r) for r in rows]

    def get_index(self, tenant_id: str, index_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_search_sync_checkpoints_f14
                WHERE id = ? AND tenant_id = ?
                """,
                (index_id, tenant_id),
            ).fetchone()
        return self._row_to_index(row) if row is not None else None

    def update_index(
        self, tenant_id: str, index_id: str, req: UpdateIndexRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_search_sync_checkpoints_f14
                WHERE id = ? AND tenant_id = ?
                """,
                (index_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {"code": "INDEX_NOT_FOUND", "message": "Index not found"}
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_name = (
                req.index_name if req.index_name is not None else str(row["index_name"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_rrf = req.rrf_k if req.rrf_k is not None else int(row["rrf_k"])
            new_bm25 = (
                req.bm25_weight
                if req.bm25_weight is not None
                else float(row["bm25_weight"])
            )
            new_vec = (
                req.vector_weight
                if req.vector_weight is not None
                else float(row["vector_weight"])
            )
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": index_id,
                    "tenant_id": tenant_id,
                    "index_name": new_name,
                    "status": new_status,
                    "version": new_ver,
                    "rrf_k": new_rrf,
                    "bm25_weight": new_bm25,
                    "vector_weight": new_vec,
                },
            )
            conn.execute(
                """
                UPDATE live_call_search_sync_checkpoints_f14
                SET index_name = ?, status = ?, version = ?, rrf_k = ?,
                    bm25_weight = ?, vector_weight = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_name,
                    new_status,
                    new_ver,
                    new_rrf,
                    new_bm25,
                    new_vec,
                    now,
                    seal,
                    index_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_search_sync_checkpoints_f14 WHERE id = ? AND tenant_id = ?",
                (index_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="index.updated",
                index_id=index_id,
                payload={"version": new_ver, "status": new_status},
            )
            conn.commit()
        return 200, {"item": self._row_to_index(updated), "event": event}

    def delete_index(self, tenant_id: str, index_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_search_sync_checkpoints_f14 WHERE id = ? AND tenant_id = ?",
                (index_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {"code": "INDEX_NOT_FOUND", "message": "Index not found"}
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="index.deleted",
                index_id=index_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": index_id, "event": event}

    def add_document(
        self, tenant_id: str, index_id: str, req: DocumentInput
    ) -> tuple[int, dict[str, Any]]:
        now = _utc_now_iso()
        doc_id = f"doc-{uuid.uuid4().hex[:12]}"
        external_id = req.external_id or doc_id
        emb_json = json.dumps(req.embedding)
        meta_json = json.dumps(req.metadata, sort_keys=True)
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": doc_id,
                "tenant_id": tenant_id,
                "index_id": index_id,
                "external_id": external_id,
                "title": req.title,
            },
        )
        with self._lock, self._connect() as conn:
            idx_row = conn.execute(
                "SELECT last_checkpoint_seq FROM live_call_search_sync_checkpoints_f14 WHERE id = ? AND tenant_id = ?",
                (index_id, tenant_id),
            ).fetchone()
            if idx_row is None:
                return 404, {"code": "INDEX_NOT_FOUND", "message": "Index not found"}
            next_seq = int(idx_row["last_checkpoint_seq"]) + 1
            conn.execute(
                """
                INSERT INTO live_call_search_documents_f14
                    (id, tenant_id, index_id, external_id, title, content,
                     embedding_json, metadata_json, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    doc_id,
                    tenant_id,
                    index_id,
                    external_id,
                    req.title,
                    req.content,
                    emb_json,
                    meta_json,
                    now,
                    now,
                    seal,
                ),
            )
            conn.execute(
                """
                UPDATE live_call_search_sync_checkpoints_f14
                SET last_checkpoint_seq = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ?
                """,
                (next_seq, now, index_id, tenant_id),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="document.indexed",
                index_id=index_id,
                payload={"doc_id": doc_id, "checkpoint_seq": next_seq},
            )
            conn.commit()
        return 201, {
            "document": {
                "id": doc_id,
                "index_id": index_id,
                "external_id": external_id,
                "title": req.title,
                "checkpoint_seq": next_seq,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def hybrid_search(
        self, tenant_id: str, index_id: str, req: HybridSearchRequest
    ) -> tuple[int, dict[str, Any]]:
        degraded = self.is_degraded(tenant_id)
        with self._connect() as conn:
            idx_row = conn.execute(
                "SELECT * FROM live_call_search_sync_checkpoints_f14 WHERE id = ? AND tenant_id = ?",
                (index_id, tenant_id),
            ).fetchone()
            if idx_row is None:
                return 404, {"code": "INDEX_NOT_FOUND", "message": "Index not found"}
            doc_rows = conn.execute(
                """
                SELECT id, external_id, title, content, embedding_json, metadata_json
                FROM live_call_search_documents_f14
                WHERE index_id = ? AND tenant_id = ?
                """,
                (index_id, tenant_id),
            ).fetchall()

        if not doc_rows:
            return 200, {
                "index_id": index_id,
                "mode": "lexical_only_degraded" if degraded else "hybrid_rrf",
                "hits": [],
            }

        rrf_k = int(idx_row["rrf_k"])
        bm25_w = float(idx_row["bm25_weight"])
        vec_w = 0.0 if degraded else float(idx_row["vector_weight"])

        q_tokens = _tokenize(req.query_text)
        doc_tokens = [_tokenize(f"{r['title']} {r['content']}") for r in doc_rows]
        bm25_vals = _bm25_scores(q_tokens, doc_tokens)

        vec_vals: list[float] = []
        for r in doc_rows:
            emb: list[float] = json.loads(str(r["embedding_json"]))
            if degraded or not req.query_vector or not emb:
                vec_vals.append(0.0)
            else:
                vec_vals.append(_cosine_similarity(req.query_vector, emb))

        bm25_order = sorted(
            range(len(doc_rows)), key=lambda i: bm25_vals[i], reverse=True
        )
        vec_order = sorted(
            range(len(doc_rows)), key=lambda i: vec_vals[i], reverse=True
        )

        bm25_rank = {idx: rank + 1 for rank, idx in enumerate(bm25_order)}
        vec_rank = {idx: rank + 1 for rank, idx in enumerate(vec_order)}

        scored: list[dict[str, Any]] = []
        for i, r in enumerate(doc_rows):
            rrf_score = bm25_w / float(rrf_k + bm25_rank[i])
            if vec_w > 0.0 and req.query_vector:
                rrf_score += vec_w / float(rrf_k + vec_rank[i])
            scored.append(
                {
                    "id": str(r["id"]),
                    "external_id": str(r["external_id"]),
                    "title": str(r["title"]),
                    "bm25_score": round(bm25_vals[i], 6),
                    "vector_score": round(vec_vals[i], 6),
                    "rrf_score": round(rrf_score, 6),
                    "metadata": json.loads(str(r["metadata_json"])),
                }
            )
        scored.sort(key=lambda h: float(h["rrf_score"]), reverse=True)
        return 200, {
            "index_id": index_id,
            "mode": "lexical_only_degraded" if degraded else "hybrid_rrf",
            "hits": scored[: req.top_k],
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, index_id, payload_json, hmac_seal, created_at
                FROM live_call_search_usage_ledger_f14
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "index_id": r["index_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_hybrid_search_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F14 Hybrid Lexical-Vector Search Adapter."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = HybridSearchRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F14 Hybrid Lexical-Vector Search", version="2.0.0")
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

    @app.post(f"{API_BASE_PATH}/indexes")
    def create_index(
        request: Request,
        payload: CreateIndexRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_index(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/indexes")
    def list_indexes(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_indexes(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/indexes/{{index_id}}")
    def get_index(request: Request, index_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_index(principal.tenant_id, index_id)
        if item is None:
            return _json(404, {"code": "INDEX_NOT_FOUND", "message": "Index not found"})
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/indexes/{{index_id}}")
    def update_index(
        request: Request, index_id: str, payload: UpdateIndexRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_index(principal.tenant_id, index_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/indexes/{{index_id}}")
    def delete_index(request: Request, index_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_index(principal.tenant_id, index_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/indexes/{{index_id}}/documents")
    def add_document(
        request: Request, index_id: str, payload: DocumentInput
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.add_document(principal.tenant_id, index_id, payload)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/indexes/{{index_id}}/search")
    def search(
        request: Request, index_id: str, payload: HybridSearchRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        status, body = repo.hybrid_search(principal.tenant_id, index_id, payload)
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
            content=render_hybrid_search_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F14",
        api_base="/api/v2/live_call/r24-hybrid-lexical-vector-search-adapter",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
