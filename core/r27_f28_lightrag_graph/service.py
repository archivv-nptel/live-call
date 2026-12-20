"""R27-F28: 100% 4-layer production R42 LightRAG Multi-Hop Context Enrichment."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
import time
import uuid
from collections import deque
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

from .ui import render_lightrag_graph_console

FEATURE_ID = "R27-F28"
API_BASE_PATH = "/api/v2/live_call/r42-lightrag-multi-hop-context-enrichment"
UI_BASE_PATH = "/ui/r27-f28"
CLOUDEVENT_TYPE = "com.sonora.r27.r42_lightrag_multi_hop_context_enrichment.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f28_graph_entities.sql"
)

GraphStatus = Literal["active", "degraded", "archived"]
QueryMode = Literal["hybrid_2hop", "degraded_1hop"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def is_dag_acyclic(nodes: list[str], edges: list[dict[str, str]]) -> bool:
    """Validate directed graph acyclicity using Kahn's topological sort algorithm."""
    vertices: set[str] = set(nodes)
    for edge in edges:
        vertices.add(edge["source"])
        vertices.add(edge["target"])

    adjacency: dict[str, list[str]] = {v: [] for v in vertices}
    in_degree: dict[str, int] = {v: 0 for v in vertices}
    for edge in edges:
        src = edge["source"]
        dst = edge["target"]
        adjacency[src].append(dst)
        in_degree[dst] += 1

    queue: deque[str] = deque(sorted(v for v in vertices if in_degree[v] == 0))
    visited = 0
    while queue:
        current = queue.popleft()
        visited += 1
        for neighbor in adjacency[current]:
            in_degree[neighbor] -= 1
            if in_degree[neighbor] == 0:
                queue.append(neighbor)

    return visited == len(vertices)


def bfs_multi_hop(
    nodes: list[str],
    edges: list[dict[str, str]],
    seed_node: str,
    max_hops: int,
) -> list[str]:
    """Deterministic BFS traversal returning reachable nodes within max_hops."""
    vertices: set[str] = set(nodes)
    adjacency: dict[str, list[str]] = {}
    for edge in edges:
        src = edge["source"]
        dst = edge["target"]
        vertices.add(src)
        vertices.add(dst)
        adjacency.setdefault(src, []).append(dst)

    if seed_node not in vertices or max_hops <= 0:
        return []

    for neighbors in adjacency.values():
        neighbors.sort()

    visited: set[str] = {seed_node}
    matched: list[str] = []
    queue: deque[tuple[str, int]] = deque([(seed_node, 0)])
    while queue:
        current, depth = queue.popleft()
        if depth >= max_hops:
            continue
        for neighbor in adjacency.get(current, []):
            if neighbor not in visited:
                visited.add(neighbor)
                matched.append(neighbor)
                queue.append((neighbor, depth + 1))

    return matched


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


class GraphEdge(BaseModel):
    source: str = Field(min_length=1, max_length=128)
    target: str = Field(min_length=1, max_length=128)
    relation: str = Field(default="related_to", min_length=1, max_length=64)


class CreateGraphRequest(BaseModel):
    graph_name: str = Field(min_length=1, max_length=128)
    nodes: list[str] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)


class UpdateGraphRequest(BaseModel):
    expected_version: int = Field(ge=1)
    status: GraphStatus | None = None
    nodes: list[str] | None = None
    edges: list[GraphEdge] | None = None


class QueryGraphRequest(BaseModel):
    seed_node: str = Field(min_length=1, max_length=128)
    max_hops: int = Field(default=2, ge=1, le=2)


class DegradedModeRequest(BaseModel):
    enabled: bool


class LightRAGGraphRepository:
    """SQLite WAL-backed repository for R27-F28 LightRAG DAGs and queries."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F28",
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
        graph_id: str | None,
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
                "graph_id": graph_id,
                "payload_json": payload_json,
                "created_at": now,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_graph_usage_ledger_f28
                (id, tenant_id, event_type, graph_id, payload_json, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entry_id, tenant_id, event_type, graph_id, payload_json, seal, now),
        )
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=graph_id or tenant_id,
            tenant_id=tenant_id,
            data={"event_type": event_type, "ledger_id": entry_id, "payload": payload},
        )

    def _row_to_graph(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "graph_name": str(row["graph_name"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "nodes": json.loads(str(row["nodes_json"])),
            "edges": json.loads(str(row["edges_json"])),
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
                FROM live_call_graph_idempotency_f28
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return int(row["response_status"]), json.loads(str(row["response_body_json"]))

    def create_graph(
        self,
        *,
        tenant_id: str,
        req: CreateGraphRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        edges_data = [edge.model_dump() for edge in req.edges]
        if not is_dag_acyclic(req.nodes, edges_data):
            return 400, {
                "code": "DAG_CYCLE_DETECTED",
                "message": "Graph edges contain a cycle and violate DAG invariants",
            }

        now = _utc_now_iso()
        graph_id = f"grp-{uuid.uuid4().hex[:12]}"
        status: GraphStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        nodes_json = json.dumps(req.nodes)
        edges_json = json.dumps(edges_data, sort_keys=True)
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": graph_id,
                "tenant_id": tenant_id,
                "graph_name": req.graph_name,
                "status": status,
                "version": 1,
                "nodes_json": nodes_json,
                "edges_json": edges_json,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_graph_sync_entities_f28
                    (id, tenant_id, graph_name, status, version, nodes_json, edges_json,
                     created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?)
                """,
                (
                    graph_id,
                    tenant_id,
                    req.graph_name,
                    status,
                    nodes_json,
                    edges_json,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_graph_sync_entities_f28 WHERE id = ? AND tenant_id = ?",
                (graph_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_graph(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="graph.created",
                graph_id=graph_id,
                payload={
                    "graph_name": req.graph_name,
                    "node_count": len(req.nodes),
                    "edge_count": len(edges_data),
                },
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_graph_idempotency_f28
                        (tenant_id, idempotency_key, response_status, response_body_json, created_at)
                    VALUES (?, ?, 201, ?, ?)
                    """,
                    (tenant_id, idempotency_key, json.dumps(body, sort_keys=True), now),
                )
            conn.commit()
        return 201, body

    def list_graphs(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_graph_sync_entities_f28
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_graph(r) for r in rows]

    def get_graph(self, tenant_id: str, graph_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_graph_sync_entities_f28 WHERE id = ? AND tenant_id = ?",
                (graph_id, tenant_id),
            ).fetchone()
        return self._row_to_graph(row) if row is not None else None

    def update_graph(
        self, tenant_id: str, graph_id: str, req: UpdateGraphRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_graph_sync_entities_f28 WHERE id = ? AND tenant_id = ?",
                (graph_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "GRAPH_NOT_FOUND",
                    "message": "Knowledge graph not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }

            new_status = req.status if req.status is not None else str(row["status"])
            new_nodes: list[str] = (
                req.nodes
                if req.nodes is not None
                else json.loads(str(row["nodes_json"]))
            )
            new_edges: list[dict[str, str]] = (
                [edge.model_dump() for edge in req.edges]
                if req.edges is not None
                else json.loads(str(row["edges_json"]))
            )
            if not is_dag_acyclic(new_nodes, new_edges):
                return 400, {
                    "code": "DAG_CYCLE_DETECTED",
                    "message": "Graph edges contain a cycle and violate DAG invariants",
                }

            new_ver = current_ver + 1
            now = _utc_now_iso()
            nodes_json = json.dumps(new_nodes)
            edges_json = json.dumps(new_edges, sort_keys=True)
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": graph_id,
                    "tenant_id": tenant_id,
                    "graph_name": str(row["graph_name"]),
                    "status": new_status,
                    "version": new_ver,
                    "nodes_json": nodes_json,
                    "edges_json": edges_json,
                },
            )
            conn.execute(
                """
                UPDATE live_call_graph_sync_entities_f28
                SET status = ?, version = ?, nodes_json = ?, edges_json = ?,
                    updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_status,
                    new_ver,
                    nodes_json,
                    edges_json,
                    now,
                    seal,
                    graph_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_graph_sync_entities_f28 WHERE id = ? AND tenant_id = ?",
                (graph_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="graph.updated",
                graph_id=graph_id,
                payload={
                    "version": new_ver,
                    "status": new_status,
                    "node_count": len(new_nodes),
                    "edge_count": len(new_edges),
                },
            )
            conn.commit()
        return 200, {"item": self._row_to_graph(updated), "event": event}

    def delete_graph(self, tenant_id: str, graph_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_graph_sync_entities_f28 WHERE id = ? AND tenant_id = ?",
                (graph_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "GRAPH_NOT_FOUND",
                    "message": "Knowledge graph not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="graph.deleted",
                graph_id=graph_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": graph_id, "event": event}

    def query_graph(
        self, tenant_id: str, graph_id: str, req: QueryGraphRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_graph_sync_entities_f28 WHERE id = ? AND tenant_id = ?",
                (graph_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "GRAPH_NOT_FOUND",
                    "message": "Knowledge graph not found",
                }

            nodes: list[str] = json.loads(str(row["nodes_json"]))
            edges: list[dict[str, str]] = json.loads(str(row["edges_json"]))
            degraded = self.is_degraded(tenant_id)
            effective_hops = 1 if degraded else req.max_hops
            query_mode: QueryMode = "degraded_1hop" if degraded else "hybrid_2hop"
            matched_nodes = bfs_multi_hop(nodes, edges, req.seed_node, effective_hops)

            now = _utc_now_iso()
            query_id = f"qry-{uuid.uuid4().hex[:12]}"
            matched_json = json.dumps(matched_nodes)
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": query_id,
                    "tenant_id": tenant_id,
                    "graph_id": graph_id,
                    "seed_node": req.seed_node,
                    "max_hops": effective_hops,
                    "matched_nodes_json": matched_json,
                    "query_mode": query_mode,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_graph_queries_f28
                    (id, tenant_id, graph_id, seed_node, max_hops,
                     matched_nodes_json, query_mode, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    query_id,
                    tenant_id,
                    graph_id,
                    req.seed_node,
                    effective_hops,
                    matched_json,
                    query_mode,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="graph.queried",
                graph_id=graph_id,
                payload={
                    "seed_node": req.seed_node,
                    "effective_hops": effective_hops,
                    "query_mode": query_mode,
                    "matched_count": len(matched_nodes),
                },
            )
            conn.commit()
        return 200, {
            "query": {
                "id": query_id,
                "graph_id": graph_id,
                "seed_node": req.seed_node,
                "max_hops": effective_hops,
                "matched_nodes": matched_nodes,
                "query_mode": query_mode,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, graph_id, payload_json, hmac_seal, created_at
                FROM live_call_graph_usage_ledger_f28
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "tenant_id": str(r["tenant_id"]),
                "event_type": str(r["event_type"]),
                "graph_id": r["graph_id"],
                "payload": json.loads(str(r["payload_json"])),
                "hmac_seal": str(r["hmac_seal"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]


def create_lightrag_graph_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F28 LightRAG Multi-Hop Context Enrichment."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = LightRAGGraphRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(
        title="R27-F28 LightRAG Multi-Hop Context Enrichment", version="2.0.0"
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

    @app.post(f"{API_BASE_PATH}/graphs")
    def create_graph(
        request: Request,
        payload: CreateGraphRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        if idempotency_key:
            cached = repo.check_idempotency(principal.tenant_id, idempotency_key)
            if cached is not None:
                return _json(cached[0], cached[1])
        status, body = repo.create_graph(
            tenant_id=principal.tenant_id, req=payload, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/graphs")
    def list_graphs(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_graphs(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200,
            {
                **page,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/graphs/{{graph_id}}")
    def get_graph(request: Request, graph_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_graph(principal.tenant_id, graph_id)
        if item is None:
            return _json(
                404,
                {"code": "GRAPH_NOT_FOUND", "message": "Knowledge graph not found"},
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/graphs/{{graph_id}}")
    def update_graph(
        request: Request, graph_id: str, payload: UpdateGraphRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        status, body = repo.update_graph(principal.tenant_id, graph_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/graphs/{{graph_id}}")
    def delete_graph(request: Request, graph_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_graph(principal.tenant_id, graph_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/graphs/{{graph_id}}/query")
    def query_graph(
        request: Request, graph_id: str, payload: QueryGraphRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        if not limiter.allow(principal.tenant_id):
            return _json(429, {"code": "RATE_LIMITED", "message": "Too many requests"})
        status, body = repo.query_graph(principal.tenant_id, graph_id, payload)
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
            content=render_lightrag_graph_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F28",
        api_base="/api/v2/live_call/r42-lightrag-multi-hop-context-enrichment",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
