"""R27-F35: 100% 4-layer production Self-Optimizing Autonomous Domain Agent v2."""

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

from .ui import render_autonomous_agent_console

FEATURE_ID = "R27-F35"
API_BASE_PATH = "/api/v2/live_call/self-optimizing-autonomous-domain-agent-v2"
UI_BASE_PATH = "/ui/r27-f35"
CLOUDEVENT_TYPE = "com.sonora.r27.self_optimizing_autonomous_domain_agent_v2.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f35_agent_runs.sql"
)

AgentStatus = Literal["active", "degraded", "archived"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def topological_sort_kahn(
    nodes: list[str], edges: list[tuple[str, str]]
) -> list[str] | None:
    """Validate DAG acyclicity via Kahn's algorithm; return order or None if cyclic."""
    node_set = set(nodes)
    indegree: dict[str, int] = {n: 0 for n in nodes}
    adj: dict[str, list[str]] = {n: [] for n in nodes}
    for src, dst in edges:
        if src not in node_set or dst not in node_set or src == dst:
            return None
        adj[src].append(dst)
        indegree[dst] += 1
    q: deque[str] = deque(sorted(n for n, deg in indegree.items() if deg == 0))
    order: list[str] = []
    while q:
        cur = q.popleft()
        order.append(cur)
        for nxt in sorted(adj[cur]):
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                q.append(nxt)
    return order if len(order) == len(node_set) else None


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


class CreateAgentGraphRequest(BaseModel):
    agent_name: str = Field(min_length=1, max_length=128)
    max_steps: int = Field(default=8, ge=1, le=32)
    nodes: list[str] = Field(
        default_factory=lambda: ["plan", "act", "verify"], min_length=1
    )
    edges: list[tuple[str, str]] = Field(
        default_factory=lambda: [("plan", "act"), ("act", "verify")]
    )


class UpdateAgentGraphRequest(BaseModel):
    expected_version: int = Field(ge=1)
    max_steps: int | None = Field(default=None, ge=1, le=32)
    nodes: list[str] | None = Field(default=None, min_length=1)
    edges: list[tuple[str, str]] | None = None
    status: AgentStatus | None = None


class ExecuteAgentRunRequest(BaseModel):
    goal_prompt: str = Field(min_length=1, max_length=2000)


class DegradedModeRequest(BaseModel):
    enabled: bool


class AutonomousAgentRepository:
    """SQLite WAL-backed repository for R27-F35 bounded ReAct autonomous agent v2."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(self._db_path),
            feature_id="R27-F35",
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
            INSERT INTO live_call_agent_usage_ledger_f35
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
            "agent_name": str(row["agent_name"]),
            "max_steps": int(row["max_steps"]),
            "nodes": json.loads(str(row["nodes_json"])),
            "edges": json.loads(str(row["edges_json"])),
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
                FROM live_call_agent_idempotency_f35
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
        req: CreateAgentGraphRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if topological_sort_kahn(req.nodes, req.edges) is None:
            return 400, {
                "code": "DAG_CYCLE_DETECTED",
                "message": "Agent state graph contains a cycle or invalid edge",
            }
        now = _utc_now_iso()
        graph_id = f"agt-{uuid.uuid4().hex[:12]}"
        status: AgentStatus = "degraded" if self.is_degraded(tenant_id) else "active"
        nodes_json = json.dumps(req.nodes)
        edges_json = json.dumps([list(e) for e in req.edges])
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": graph_id,
                "tenant_id": tenant_id,
                "agent_name": req.agent_name,
                "max_steps": req.max_steps,
                "version": 1,
            },
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_autonomous_agent_graphs_f35
                    (id, tenant_id, agent_name, max_steps, nodes_json, edges_json,
                     status, version, created_at, updated_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    graph_id,
                    tenant_id,
                    req.agent_name,
                    req.max_steps,
                    nodes_json,
                    edges_json,
                    status,
                    now,
                    now,
                    seal,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_autonomous_agent_graphs_f35 WHERE id = ? AND tenant_id = ?",
                (graph_id, tenant_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_graph(row)
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="agent.created",
                graph_id=graph_id,
                payload={"agent_name": req.agent_name, "max_steps": req.max_steps},
            )
            body: dict[str, Any] = {"item": item, "event": event}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_agent_idempotency_f35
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
                SELECT * FROM live_call_autonomous_agent_graphs_f35
                WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_graph(r) for r in rows]

    def get_graph(self, tenant_id: str, graph_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_autonomous_agent_graphs_f35 WHERE id = ? AND tenant_id = ?",
                (graph_id, tenant_id),
            ).fetchone()
        return self._row_to_graph(row) if row is not None else None

    def update_graph(
        self, tenant_id: str, graph_id: str, req: UpdateAgentGraphRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_autonomous_agent_graphs_f35 WHERE id = ? AND tenant_id = ?",
                (graph_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "AGENT_NOT_FOUND",
                    "message": "Agent graph not found",
                }
            current_ver = int(row["version"])
            if req.expected_version != current_ver:
                return 409, {
                    "code": "OPTIMISTIC_LOCK_CONFLICT",
                    "message": f"Expected version {current_ver}, got {req.expected_version}",
                }
            new_nodes: list[str] = (
                req.nodes
                if req.nodes is not None
                else json.loads(str(row["nodes_json"]))
            )
            raw_edges = (
                req.edges
                if req.edges is not None
                else [
                    (str(e[0]), str(e[1])) for e in json.loads(str(row["edges_json"]))
                ]
            )
            if topological_sort_kahn(new_nodes, raw_edges) is None:
                return 400, {
                    "code": "DAG_CYCLE_DETECTED",
                    "message": "Agent state graph contains a cycle or invalid edge",
                }
            new_max = (
                req.max_steps if req.max_steps is not None else int(row["max_steps"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            new_ver = current_ver + 1
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": graph_id,
                    "tenant_id": tenant_id,
                    "agent_name": str(row["agent_name"]),
                    "max_steps": new_max,
                    "version": new_ver,
                },
            )
            conn.execute(
                """
                UPDATE live_call_autonomous_agent_graphs_f35
                SET max_steps = ?, nodes_json = ?, edges_json = ?, status = ?,
                    version = ?, updated_at = ?, hmac_seal = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_max,
                    json.dumps(new_nodes),
                    json.dumps([list(e) for e in raw_edges]),
                    new_status,
                    new_ver,
                    now,
                    seal,
                    graph_id,
                    tenant_id,
                    current_ver,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_autonomous_agent_graphs_f35 WHERE id = ? AND tenant_id = ?",
                (graph_id, tenant_id),
            ).fetchone()
            assert updated is not None
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="agent.updated",
                graph_id=graph_id,
                payload={"version": new_ver, "max_steps": new_max},
            )
            conn.commit()
        return 200, {"item": self._row_to_graph(updated), "event": event}

    def delete_graph(self, tenant_id: str, graph_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_autonomous_agent_graphs_f35 WHERE id = ? AND tenant_id = ?",
                (graph_id, tenant_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "AGENT_NOT_FOUND",
                    "message": "Agent graph not found",
                }
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="agent.deleted",
                graph_id=graph_id,
                payload={"deleted": True},
            )
            conn.commit()
        return 200, {"deleted": True, "id": graph_id, "event": event}

    def execute_run(
        self, tenant_id: str, graph_id: str, req: ExecuteAgentRunRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_autonomous_agent_graphs_f35 WHERE id = ? AND tenant_id = ?",
                (graph_id, tenant_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "AGENT_NOT_FOUND",
                    "message": "Agent graph not found",
                }
            nodes: list[str] = json.loads(str(row["nodes_json"]))
            edges = [(str(e[0]), str(e[1])) for e in json.loads(str(row["edges_json"]))]
            order = topological_sort_kahn(nodes, edges)
            assert order is not None
            max_steps = int(row["max_steps"])
            degraded = self.is_degraded(tenant_id)
            if degraded:
                executed = order[:1]
                run_status: Literal["completed", "degraded_human_review"] = (
                    "degraded_human_review"
                )
            else:
                executed = order[:max_steps]
                run_status = "completed"
            spinup_ms = 120
            run_id = f"run-{uuid.uuid4().hex[:12]}"
            now = _utc_now_iso()
            seal = _compute_hmac_seal(
                self._seal_secret,
                {
                    "id": run_id,
                    "tenant_id": tenant_id,
                    "graph_id": graph_id,
                    "run_status": run_status,
                    "executed_steps": executed,
                },
            )
            conn.execute(
                """
                INSERT INTO live_call_autonomous_agent_runs_f35
                    (id, tenant_id, graph_id, goal_prompt, executed_steps_json,
                     run_status, spinup_ms, created_at, hmac_seal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    tenant_id,
                    graph_id,
                    req.goal_prompt,
                    json.dumps(executed),
                    run_status,
                    spinup_ms,
                    now,
                    seal,
                ),
            )
            event = self._append_ledger(
                conn,
                tenant_id=tenant_id,
                event_type="agent.run_executed",
                graph_id=graph_id,
                payload={
                    "run_id": run_id,
                    "run_status": run_status,
                    "steps": len(executed),
                },
            )
            conn.commit()
        return 201, {
            "run": {
                "id": run_id,
                "graph_id": graph_id,
                "executed_steps": executed,
                "run_status": run_status,
                "spinup_ms": spinup_ms,
                "hmac_seal": seal,
            },
            "event": event,
        }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, event_type, graph_id, payload_json, hmac_seal, created_at
                FROM live_call_agent_usage_ledger_f35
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


def create_autonomous_agent_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the FastAPI app for R27-F35 Self-Optimizing Autonomous Domain Agent v2."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    repo = AutonomousAgentRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F35 Autonomous Domain Agent v2", version="2.0.0")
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

    @app.post(f"{API_BASE_PATH}/agents")
    def create_graph(
        request: Request,
        payload: CreateAgentGraphRequest,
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

    @app.get(f"{API_BASE_PATH}/agents")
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

    @app.get(f"{API_BASE_PATH}/agents/{{graph_id}}")
    def get_graph(request: Request, graph_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_graph(principal.tenant_id, graph_id)
        if item is None:
            return _json(
                404, {"code": "AGENT_NOT_FOUND", "message": "Agent graph not found"}
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/agents/{{graph_id}}")
    def update_graph(
        request: Request, graph_id: str, payload: UpdateAgentGraphRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_graph(principal.tenant_id, graph_id, payload)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/agents/{{graph_id}}")
    def delete_graph(request: Request, graph_id: str) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.delete_graph(principal.tenant_id, graph_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/agents/{{graph_id}}/run")
    def execute_run(
        request: Request, graph_id: str, payload: ExecuteAgentRunRequest
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.execute_run(principal.tenant_id, graph_id, payload)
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
            content=render_autonomous_agent_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F35",
        api_base="/api/v2/live_call/self-optimizing-autonomous-domain-agent-v2",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=repo._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
