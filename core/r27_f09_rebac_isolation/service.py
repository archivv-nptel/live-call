"""R27-F09: 100% 4-layer production R22 Authzed ReBAC & Tenant Isolation service."""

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

from .ui import render_rebac_console

FEATURE_ID = "R27-F09"
API_BASE_PATH = "/api/v2/live_call/r22-authzed-rebac-tenant-isolation"
UI_BASE_PATH = "/ui/r27-f09"
CLOUDEVENT_TYPE = "com.sonora.r27.r22_authzed_rebac_tenant_isolation.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent / "migrations" / "001_live_call_core_f09_rebac.sql"
)

PolicyStatus = Literal["active", "degraded", "archived"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def validate_rebac_dag(nodes: list[str], edges: list[tuple[str, str]]) -> list[str]:
    """Validate role/resource inheritance graph using Kahn topological sort; reject cycles."""
    clean_nodes = sorted({n.strip() for n in nodes if n.strip()})
    if not clean_nodes:
        raise ValueError("REBAC_DAG_EMPTY: at least one node is required")
    node_set = set(clean_nodes)
    adj: dict[str, list[str]] = {n: [] for n in clean_nodes}
    in_degree: dict[str, int] = {n: 0 for n in clean_nodes}

    for src_raw, dst_raw in edges:
        src = src_raw.strip()
        dst = dst_raw.strip()
        if src not in node_set or dst not in node_set:
            raise ValueError(
                f"REBAC_DAG_UNKNOWN_NODE: edge ({src} -> {dst}) references unknown node"
            )
        if src == dst:
            raise ValueError(f"REBAC_DAG_CYCLE: self-loop detected on node '{src}'")
        adj[src].append(dst)
        in_degree[dst] += 1

    queue: deque[str] = deque(sorted(n for n, deg in in_degree.items() if deg == 0))
    order: list[str] = []
    while queue:
        current = queue.popleft()
        order.append(current)
        for nxt in sorted(adj[current]):
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                queue.append(nxt)

    if len(order) != len(clean_nodes):
        raise ValueError(
            "REBAC_DAG_CYCLE: cyclic inheritance detected in ReBAC policy graph"
        )
    return order


class TokenBucketLimiter:
    """Thread-safe per-tenant adaptive token-bucket rate limiter."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}

    def allow(
        self, tenant_id: str, *, rate_rps: int, burst: int, now: float | None = None
    ) -> bool:
        ts = time.monotonic() if now is None else now
        with self._lock:
            tokens, last_ts = self._buckets.get(tenant_id, (float(burst), ts))
            elapsed = max(0.0, ts - last_ts)
            tokens = min(float(burst), tokens + elapsed * float(rate_rps))
            if tokens < 1.0:
                self._buckets[tenant_id] = (tokens, ts)
                return False
            self._buckets[tenant_id] = (tokens - 1.0, ts)
            return True


class ReBACTupleInput(BaseModel):
    resource_type: str = Field(min_length=1, max_length=64)
    resource_id: str = Field(min_length=1, max_length=128)
    relation: str = Field(min_length=1, max_length=64)
    subject_id: str = Field(min_length=1, max_length=128)


class ReBACPolicyCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    dag_nodes: list[str] = Field(min_length=1, max_length=128)
    dag_edges: list[tuple[str, str]] = Field(default_factory=list, max_length=256)
    rate_limit_rps: int = Field(default=100, ge=1, le=10000)
    burst_capacity: int = Field(default=200, ge=1, le=20000)
    tuples: list[ReBACTupleInput] = Field(default_factory=list, max_length=256)


class ReBACPolicyUpdateRequest(BaseModel):
    expected_version: int = Field(ge=1)
    name: str | None = Field(default=None, min_length=2, max_length=160)
    dag_nodes: list[str] | None = Field(default=None, min_length=1, max_length=128)
    dag_edges: list[tuple[str, str]] | None = Field(default=None, max_length=256)
    rate_limit_rps: int | None = Field(default=None, ge=1, le=10000)
    burst_capacity: int | None = Field(default=None, ge=1, le=20000)
    status: PolicyStatus | None = None
    tuples: list[ReBACTupleInput] | None = Field(default=None, max_length=256)


class ReBACCheckRequest(BaseModel):
    policy_id: str = Field(min_length=3, max_length=128)
    resource_type: str = Field(min_length=1, max_length=64)
    resource_id: str = Field(min_length=1, max_length=128)
    relation: str = Field(min_length=1, max_length=64)
    subject_id: str = Field(min_length=1, max_length=128)


class ReBACRepository:
    """SQLite WAL-backed durable repository for R27-F09."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_schema(self) -> None:
        sql = MIGRATION_PATH.read_text(encoding="utf-8")
        with self._lock, self._connect() as conn:
            conn.executescript(sql)

    def create_policy(
        self,
        *,
        record: dict[str, Any],
        tuples: list[dict[str, Any]],
        ledger_entry: dict[str, Any],
    ) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_core_f09_rebac_policies (
                    id, tenant_id, name, zed_token, dag_json,
                    rate_limit_rps, burst_capacity, status, version,
                    policy_seal_sha256, degraded_fallback_used, server_latency_ms,
                    created_by, updated_by, created_at, updated_at
                ) VALUES (
                    :id, :tenant_id, :name, :zed_token, :dag_json,
                    :rate_limit_rps, :burst_capacity, :status, :version,
                    :policy_seal_sha256, :degraded_fallback_used, :server_latency_ms,
                    :created_by, :updated_by, :created_at, :updated_at
                )
                """,
                record,
            )
            self._insert_tuples(
                conn, record["tenant_id"], record["id"], tuples, record["created_at"]
            )
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
        return self._hydrate(record, tuples)

    def get_policy(self, tenant_id: str, policy_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_core_f09_rebac_policies
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, policy_id),
            ).fetchone()
            if row is None:
                return None
            tuple_rows = conn.execute(
                """
                SELECT tuple_id, resource_type, resource_id, relation, subject_id, created_at
                FROM live_call_core_f09_rebac_tuples
                WHERE tenant_id = ? AND policy_id = ?
                ORDER BY tuple_id ASC
                """,
                (tenant_id, policy_id),
            ).fetchall()
        return self._hydrate(dict(row), [dict(t) for t in tuple_rows])

    def list_policies(
        self, tenant_id: str, *, limit: int = 50, offset: int = 0
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_core_f09_rebac_policies
                WHERE tenant_id = ?
                ORDER BY updated_at DESC, id ASC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, limit, offset),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for row in rows:
                rd = dict(row)
                tuple_rows = conn.execute(
                    """
                    SELECT tuple_id, resource_type, resource_id, relation, subject_id, created_at
                    FROM live_call_core_f09_rebac_tuples
                    WHERE tenant_id = ? AND policy_id = ?
                    ORDER BY tuple_id ASC
                    """,
                    (tenant_id, rd["id"]),
                ).fetchall()
                out.append(self._hydrate(rd, [dict(t) for t in tuple_rows]))
        return out

    def update_policy(
        self,
        *,
        tenant_id: str,
        policy_id: str,
        expected_version: int,
        updated_fields: dict[str, Any],
        new_tuples: list[dict[str, Any]] | None,
        ledger_entry: dict[str, Any],
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE live_call_core_f09_rebac_policies
                SET name = :name,
                    zed_token = :zed_token,
                    dag_json = :dag_json,
                    rate_limit_rps = :rate_limit_rps,
                    burst_capacity = :burst_capacity,
                    status = :status,
                    version = :version,
                    policy_seal_sha256 = :policy_seal_sha256,
                    degraded_fallback_used = :degraded_fallback_used,
                    server_latency_ms = :server_latency_ms,
                    updated_by = :updated_by,
                    updated_at = :updated_at
                WHERE tenant_id = :tenant_id
                  AND id = :id
                  AND version = :expected_version
                """,
                {
                    **updated_fields,
                    "tenant_id": tenant_id,
                    "id": policy_id,
                    "expected_version": expected_version,
                },
            )
            if cursor.rowcount == 0:
                conn.rollback()
                return None
            if new_tuples is not None:
                conn.execute(
                    """
                    DELETE FROM live_call_core_f09_rebac_tuples
                    WHERE tenant_id = ? AND policy_id = ?
                    """,
                    (tenant_id, policy_id),
                )
                self._insert_tuples(
                    conn, tenant_id, policy_id, new_tuples, updated_fields["updated_at"]
                )
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
        return self.get_policy(tenant_id, policy_id)

    def delete_policy(
        self,
        *,
        tenant_id: str,
        policy_id: str,
        ledger_entry: dict[str, Any],
    ) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                DELETE FROM live_call_core_f09_rebac_policies
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, policy_id),
            )
            if cursor.rowcount == 0:
                conn.rollback()
                return False
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
            return True

    def count_tuples(self, tenant_id: str, policy_id: str) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM live_call_core_f09_rebac_tuples
                WHERE tenant_id = ? AND policy_id = ?
                """,
                (tenant_id, policy_id),
            ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def list_ledger(self, tenant_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_core_f09_usage_ledger
                WHERE tenant_id = ?
                ORDER BY recorded_at DESC, ledger_id DESC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def _insert_tuples(
        self,
        conn: sqlite3.Connection,
        tenant_id: str,
        policy_id: str,
        tuples: list[dict[str, Any]],
        created_at: str,
    ) -> None:
        for item in tuples:
            conn.execute(
                """
                INSERT INTO live_call_core_f09_rebac_tuples (
                    tuple_id, tenant_id, policy_id, resource_type,
                    resource_id, relation, subject_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item.get("tuple_id") or f"tup-{uuid.uuid4().hex[:12]}",
                    tenant_id,
                    policy_id,
                    item["resource_type"],
                    item["resource_id"],
                    item["relation"],
                    item["subject_id"],
                    created_at,
                ),
            )

    def _insert_ledger(self, conn: sqlite3.Connection, entry: dict[str, Any]) -> None:
        conn.execute(
            """
            INSERT INTO live_call_core_f09_usage_ledger (
                ledger_id, tenant_id, policy_id, actor_id, action,
                zed_token, server_latency_ms, policy_seal_sha256, recorded_at
            ) VALUES (
                :ledger_id, :tenant_id, :policy_id, :actor_id, :action,
                :zed_token, :server_latency_ms, :policy_seal_sha256, :recorded_at
            )
            """,
            entry,
        )

    @staticmethod
    def _hydrate(row: dict[str, Any], tuples: list[dict[str, Any]]) -> dict[str, Any]:
        dag_parsed = json.loads(str(row["dag_json"]))
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "name": row["name"],
            "zed_token": row["zed_token"],
            "dag": dag_parsed,
            "rate_limit_rps": int(row["rate_limit_rps"]),
            "burst_capacity": int(row["burst_capacity"]),
            "status": row["status"],
            "version": int(row["version"]),
            "policy_seal_sha256": row["policy_seal_sha256"],
            "degraded_fallback_used": bool(row["degraded_fallback_used"]),
            "server_latency_ms": float(row["server_latency_ms"]),
            "created_by": row["created_by"],
            "updated_by": row["updated_by"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "tuples": tuples,
        }


class ReBACIsolationService:
    """Domain orchestrator for R27-F09 with Kahn DAG validation, ZedTokens, and HMAC sealing."""

    def __init__(
        self,
        *,
        db_path: str | Path,
        seal_secret: str | bytes | None = None,
    ) -> None:
        self.repo = ReBACRepository(db_path)
        self._seal_secret: bytes = require_secret(
            "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
        )
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(db_path),
            feature_id="R27-F09",
            seal_secret=self._seal_secret,
        )
        self._state_lock = threading.Lock()
        self._zed_counter = 0
        self.limiter = TokenBucketLimiter()

    def _next_zed_token(self, tenant_id: str) -> str:
        with self._state_lock:
            self._zed_counter += 1
            seq = self._zed_counter
        digest = hashlib.sha256(f"{tenant_id}:{seq}".encode()).hexdigest()[:16]
        return f"zed_{seq:06d}_{digest}"

    def set_tenant_degraded(self, tenant_id: str, degraded: bool) -> bool:
        with self._state_lock:
            if degraded:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)
            return tenant_id in self._degraded_tenants

    def is_tenant_degraded(self, tenant_id: str) -> bool:
        with self._state_lock:
            return tenant_id in self._degraded_tenants

    def verify_seal(self, policy: dict[str, Any]) -> bool:
        expected = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": policy["id"],
                "tenant_id": policy["tenant_id"],
                "name": policy["name"],
                "zed_token": policy["zed_token"],
                "dag": policy["dag"],
                "version": policy["version"],
            },
        )
        return hmac.compare_digest(expected, str(policy["policy_seal_sha256"]))

    def create(
        self,
        principal: AuthenticatedPrincipal,
        req: ReBACPolicyCreateRequest,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        topo_order = validate_rebac_dag(req.dag_nodes, req.dag_edges)
        dag_obj = {
            "nodes": sorted({n.strip() for n in req.dag_nodes if n.strip()}),
            "edges": [[s.strip(), d.strip()] for s, d in req.dag_edges],
            "topological_order": topo_order,
        }
        policy_id = f"rebac-{uuid.uuid4().hex[:12]}"
        zed_token = self._next_zed_token(principal.tenant_id)
        degraded = self.is_tenant_degraded(principal.tenant_id)
        status: PolicyStatus = "degraded" if degraded else "active"
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": policy_id,
                "tenant_id": principal.tenant_id,
                "name": req.name,
                "zed_token": zed_token,
                "dag": dag_obj,
                "version": 1,
            },
        )
        now = _utc_now_iso()
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        tuples = [t.model_dump() for t in req.tuples]
        record = {
            "id": policy_id,
            "tenant_id": principal.tenant_id,
            "name": req.name,
            "zed_token": zed_token,
            "dag_json": json.dumps(dag_obj, sort_keys=True, separators=(",", ":")),
            "rate_limit_rps": req.rate_limit_rps,
            "burst_capacity": req.burst_capacity,
            "status": status,
            "version": 1,
            "policy_seal_sha256": seal,
            "degraded_fallback_used": int(degraded),
            "server_latency_ms": latency_ms,
            "created_by": principal.actor_id,
            "updated_by": principal.actor_id,
            "created_at": now,
            "updated_at": now,
        }
        ledger_entry = {
            "ledger_id": f"led-{uuid.uuid4().hex[:12]}",
            "tenant_id": principal.tenant_id,
            "policy_id": policy_id,
            "actor_id": principal.actor_id,
            "action": "CREATE_REBAC_POLICY",
            "zed_token": zed_token,
            "server_latency_ms": latency_ms,
            "policy_seal_sha256": seal,
            "recorded_at": now,
        }
        return self.repo.create_policy(
            record=record,
            tuples=tuples,
            ledger_entry=ledger_entry,
        )

    def update(
        self,
        principal: AuthenticatedPrincipal,
        policy_id: str,
        req: ReBACPolicyUpdateRequest,
    ) -> tuple[dict[str, Any] | None, str | None]:
        started = time.perf_counter()
        existing = self.repo.get_policy(principal.tenant_id, policy_id)
        if existing is None:
            return None, "NOT_FOUND"
        if int(existing["version"]) != req.expected_version:
            return None, "VERSION_CONFLICT"

        dag_obj: dict[str, Any] = existing["dag"]
        if req.dag_nodes is not None or req.dag_edges is not None:
            nodes = (
                req.dag_nodes if req.dag_nodes is not None else list(dag_obj["nodes"])
            )
            edges = (
                req.dag_edges
                if req.dag_edges is not None
                else [(e[0], e[1]) for e in dag_obj["edges"]]
            )
            topo = validate_rebac_dag(nodes, edges)
            dag_obj = {
                "nodes": sorted({n.strip() for n in nodes if n.strip()}),
                "edges": [[s.strip(), d.strip()] for s, d in edges],
                "topological_order": topo,
            }

        degraded = self.is_tenant_degraded(principal.tenant_id)
        next_version = int(existing["version"]) + 1
        zed_token = self._next_zed_token(principal.tenant_id)
        name = req.name if req.name is not None else str(existing["name"])
        rate_rps = (
            req.rate_limit_rps
            if req.rate_limit_rps is not None
            else int(existing["rate_limit_rps"])
        )
        burst = (
            req.burst_capacity
            if req.burst_capacity is not None
            else int(existing["burst_capacity"])
        )
        status = (
            req.status
            if req.status is not None
            else ("degraded" if degraded else "active")
        )
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": policy_id,
                "tenant_id": principal.tenant_id,
                "name": name,
                "zed_token": zed_token,
                "dag": dag_obj,
                "version": next_version,
            },
        )
        now = _utc_now_iso()
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        new_tuples = (
            [t.model_dump() for t in req.tuples] if req.tuples is not None else None
        )
        updated = self.repo.update_policy(
            tenant_id=principal.tenant_id,
            policy_id=policy_id,
            expected_version=req.expected_version,
            updated_fields={
                "name": name,
                "zed_token": zed_token,
                "dag_json": json.dumps(dag_obj, sort_keys=True, separators=(",", ":")),
                "rate_limit_rps": rate_rps,
                "burst_capacity": burst,
                "status": status,
                "version": next_version,
                "policy_seal_sha256": seal,
                "degraded_fallback_used": int(degraded),
                "server_latency_ms": latency_ms,
                "updated_by": principal.actor_id,
                "updated_at": now,
            },
            new_tuples=new_tuples,
            ledger_entry={
                "ledger_id": f"led-{uuid.uuid4().hex[:12]}",
                "tenant_id": principal.tenant_id,
                "policy_id": policy_id,
                "actor_id": principal.actor_id,
                "action": "UPDATE_REBAC_POLICY",
                "zed_token": zed_token,
                "server_latency_ms": latency_ms,
                "policy_seal_sha256": seal,
                "recorded_at": now,
            },
        )
        if updated is None:
            return None, "VERSION_CONFLICT"
        return updated, None

    def check_permission(
        self,
        principal: AuthenticatedPrincipal,
        req: ReBACCheckRequest,
    ) -> tuple[dict[str, Any] | None, str | None]:
        started = time.perf_counter()
        policy = self.repo.get_policy(principal.tenant_id, req.policy_id)
        if policy is None:
            return None, "NOT_FOUND"
        if not self.limiter.allow(
            principal.tenant_id,
            rate_rps=int(policy["rate_limit_rps"]),
            burst=int(policy["burst_capacity"]),
        ):
            return None, "RATE_LIMITED"

        # Expand reachable relations via DAG edges (e.g. owner -> editor -> viewer)
        adj: dict[str, list[str]] = {}
        for src, dst in policy["dag"]["edges"]:
            adj.setdefault(src, []).append(dst)

        subject_relations: set[str] = set()
        for tup in policy["tuples"]:
            if (
                tup["resource_type"] == req.resource_type
                and tup["resource_id"] == req.resource_id
                and tup["subject_id"] == req.subject_id
            ):
                subject_relations.add(str(tup["relation"]))

        reachable: set[str] = set(subject_relations)
        frontier: deque[str] = deque(subject_relations)
        while frontier:
            rel = frontier.popleft()
            for implied in adj.get(rel, []):
                if implied not in reachable:
                    reachable.add(implied)
                    frontier.append(implied)

        allowed = req.relation in reachable
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        return (
            {
                "allowed": allowed,
                "policy_id": policy["id"],
                "tenant_id": principal.tenant_id,
                "zed_token": policy["zed_token"],
                "degraded_fallback_used": self.is_tenant_degraded(principal.tenant_id),
                "server_latency_ms": latency_ms,
            },
            None,
        )

    def delete(self, principal: AuthenticatedPrincipal, policy_id: str) -> bool:
        started = time.perf_counter()
        existing = self.repo.get_policy(principal.tenant_id, policy_id)
        if existing is None:
            return False
        now = _utc_now_iso()
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        return self.repo.delete_policy(
            tenant_id=principal.tenant_id,
            policy_id=policy_id,
            ledger_entry={
                "ledger_id": f"led-{uuid.uuid4().hex[:12]}",
                "tenant_id": principal.tenant_id,
                "policy_id": policy_id,
                "actor_id": principal.actor_id,
                "action": "DELETE_REBAC_POLICY",
                "zed_token": str(existing["zed_token"]),
                "server_latency_ms": latency_ms,
                "policy_seal_sha256": str(existing["policy_seal_sha256"]),
                "recorded_at": now,
            },
        )


def create_rebac_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Build the FastAPI v2 application for R27-F09 wired through LiveCallAuthGuard."""
    service = ReBACIsolationService(db_path=db_path, seal_secret=seal_secret)
    app = FastAPI(
        title="Live Call R27-F09 R22 Authzed ReBAC & Tenant Isolation", version="2.0.0"
    )
    app.state.service = service
    app.state.auth_guard = auth_guard

    def _authenticate(request: Request, tier: RoleTier) -> AuthenticatedPrincipal:
        return auth_guard.authenticate_and_authorize(
            request.headers, required_tier=tier, cookies=request.cookies
        )

    def _err(
        status_code: int, code: str, message: str, correlation_id: str = ""
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status_code,
            content={
                "code": code,
                "message": message,
                "retryable": status_code == 429,
                "degraded_fallback_used": False,
                "correlation_id": correlation_id,
                "details": {},
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/health")
    def health(
        request: Request, x_correlation_id: str = Header(default="")
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        degraded = service.is_tenant_degraded(principal.tenant_id)
        return JSONResponse(
            status_code=200,
            content={
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "status": "degraded" if degraded else "healthy",
                "degraded_fallback_used": degraded,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/policies", status_code=201)
    def create_policy(
        payload: ReBACPolicyCreateRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        try:
            created = service.create(principal, payload)
        except ValueError as exc:
            return _err(400, "DAG_VALIDATION_ERROR", str(exc), x_correlation_id)
        return JSONResponse(
            status_code=201, content=created, headers={"Cache-Control": "no-store"}
        )

    @app.get(f"{API_BASE_PATH}/policies")
    def list_policies(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        items = service.repo.list_policies(
            principal.tenant_id, limit=limit, offset=offset
        )
        return JSONResponse(
            status_code=200,
            content={
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "count": len(items),
                "degraded_fallback_used": service.is_tenant_degraded(
                    principal.tenant_id
                ),
                "items": items,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/policies/{{policy_id}}")
    def get_policy(
        policy_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        item = service.repo.get_policy(principal.tenant_id, policy_id)
        if item is None:
            return _err(
                404, "POLICY_NOT_FOUND", "ReBAC policy not found", x_correlation_id
            )
        return JSONResponse(
            status_code=200,
            content={**item, "seal_verified": service.verify_seal(item)},
            headers={"Cache-Control": "no-store"},
        )

    @app.patch(f"{API_BASE_PATH}/policies/{{policy_id}}")
    def update_policy(
        policy_id: str,
        payload: ReBACPolicyUpdateRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        try:
            updated, err_code = service.update(principal, policy_id, payload)
        except ValueError as exc:
            return _err(400, "DAG_VALIDATION_ERROR", str(exc), x_correlation_id)
        if err_code == "NOT_FOUND":
            return _err(
                404, "POLICY_NOT_FOUND", "ReBAC policy not found", x_correlation_id
            )
        if err_code == "VERSION_CONFLICT" or updated is None:
            return _err(
                409,
                "OPTIMISTIC_LOCK_CONFLICT",
                "Policy version mismatch",
                x_correlation_id,
            )
        return JSONResponse(
            status_code=200, content=updated, headers={"Cache-Control": "no-store"}
        )

    @app.delete(f"{API_BASE_PATH}/policies/{{policy_id}}")
    def delete_policy(
        policy_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        deleted = service.delete(principal, policy_id)
        if not deleted:
            return _err(
                404, "POLICY_NOT_FOUND", "ReBAC policy not found", x_correlation_id
            )
        return JSONResponse(
            status_code=200,
            content={
                "deleted": True,
                "id": policy_id,
                "tenant_id": principal.tenant_id,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/check")
    def check_permission(
        payload: ReBACCheckRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        result, err_code = service.check_permission(principal, payload)
        if err_code == "NOT_FOUND":
            return _err(
                404, "POLICY_NOT_FOUND", "ReBAC policy not found", x_correlation_id
            )
        if err_code == "RATE_LIMITED" or result is None:
            return _err(
                429,
                "RATE_LIMIT_EXCEEDED",
                "Tenant ReBAC check rate limit exceeded",
                x_correlation_id,
            )
        return JSONResponse(
            status_code=200, content=result, headers={"Cache-Control": "no-store"}
        )

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def toggle_degraded(
        request: Request,
        enabled: bool = Query(...),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        active = service.set_tenant_degraded(principal.tenant_id, enabled)
        return JSONResponse(
            status_code=200,
            content={"tenant_id": principal.tenant_id, "degraded_mode": active},
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/ledger")
    def list_ledger(
        request: Request,
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        entries = service.repo.list_ledger(principal.tenant_id, limit=limit)
        return JSONResponse(
            status_code=200,
            content={
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "entries": paginate_items(entries, limit=limit, offset=offset)["items"],
                "limit": limit,
                "offset": offset,
                "total": len(entries),
                "has_more": (offset + limit) < len(entries),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/stream", response_model=None)
    def stream_rebac_events(
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> StreamingResponse | JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)

        def _gen() -> Iterator[str]:
            evt = build_cloudevent(
                event_type=CLOUDEVENT_TYPE,
                source=f"{API_BASE_PATH}/stream",
                subject=principal.tenant_id,
                tenant_id=principal.tenant_id,
                data={
                    "feature_id": FEATURE_ID,
                    "degraded_mode": service.is_tenant_degraded(principal.tenant_id),
                    "status": "connected",
                },
            )
            yield f"event: {CLOUDEVENT_TYPE}\ndata: {json.dumps(evt)}\n\n"

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    @app.get(UI_BASE_PATH, response_class=HTMLResponse, response_model=None)
    def render_ui(
        request: Request,
        state_override: str | None = Query(default=None),
        x_correlation_id: str = Header(default=""),
    ) -> HTMLResponse | JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        items = service.repo.list_policies(principal.tenant_id, limit=50, offset=0)
        if state_override in {"loading", "empty", "error", "active", "degraded"}:
            ui_state = state_override
        elif service.is_tenant_degraded(principal.tenant_id):
            ui_state = "degraded"
        elif not items:
            ui_state = "empty"
        else:
            ui_state = "active"
        html_doc = render_rebac_console(
            tenant_id=principal.tenant_id,
            state=ui_state,
            policies=items,
            error_message="Simulated ReBAC cluster fault"
            if ui_state == "error"
            else "",
        )
        return HTMLResponse(
            content=html_doc, status_code=200, headers={"Cache-Control": "no-store"}
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F09",
        api_base="/api/v2/live_call/r22-authzed-rebac-tenant-isolation",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=service._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
