"""R27-F01: 100% 4-layer production Sub-300ms Full-Duplex Voice Turn-Taking service."""

from __future__ import annotations

import hashlib
import heapq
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
from pydantic import BaseModel, Field, field_validator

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

from .ui import render_r27_f01_console

FEATURE_ID = "R27-F01"
OWNERSHIP_GROUP = "OWN-10"
API_BASE_PATH = "/api/v2/live_call/sub-300ms-full-duplex-voice-turn-taking"
EVENT_SCHEMA_TYPE = "com.sonora.r27.sub_300ms_full_duplex_voice_turn_taking.v1"
GENESIS_CHECKSUM = "0" * 64
MAX_DAG_NODES = 64
MAX_DAG_EDGES = 128
MAX_DAG_DEPTH = 16
TURN_BUDGET_LIMITS_MS: dict[str, int] = {
    "min_latency": 300,
    "balanced": 450,
    "max_accuracy": 650,
}


class DAGNode(BaseModel):
    node_id: str = Field(min_length=1, max_length=64)
    kind: Literal[
        "IDLE",
        "LISTENING",
        "VAD_ACTIVE",
        "ENDPOINTING",
        "BARGE_IN",
        "DUPLEX_SPEAKING",
        "FALLBACK_LOCAL",
        "TERMINAL",
    ]
    budget_ms: int = Field(ge=1, le=300)
    action: str = Field(min_length=1, max_length=128)


class DAGEdge(BaseModel):
    source: str
    target: str
    condition: str = Field(default="always", max_length=64)


class TurnTakingDAG(BaseModel):
    entry_node: str
    nodes: list[DAGNode]
    edges: list[DAGEdge]


class E2EEConfig(BaseModel):
    enabled: bool = False
    cipher_suite: Literal["AES_256_GCM", "CHACHA20_POLY1305"] = "AES_256_GCM"
    allow_downgrade: bool = False

    @field_validator("allow_downgrade")
    @classmethod
    def _reject_e2ee_downgrade(cls, value: bool, info: Any) -> bool:
        if value and info.data.get("enabled"):
            raise ValueError(
                "E2EE_DOWNGRADE_FORBIDDEN: cannot allow downgrade when E2EE is enabled"
            )
        return value


class TurnTakingRequest(BaseModel):
    schema_version: Literal["2.0"] = "2.0"
    room_id: str = Field(min_length=1, max_length=128)
    model: str = Field(default="openai/gpt-live-1", min_length=1, max_length=128)
    stt_model: Literal["aircaps-live-1"] = "aircaps-live-1"
    end_of_turn_mode: Literal["min_latency", "balanced", "max_accuracy"] = "min_latency"
    target_latency_ms: int = Field(default=240, ge=20, le=650)
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=128)
    e2ee: E2EEConfig = Field(default_factory=E2EEConfig)
    dag: TurnTakingDAG | None = None
    simulate_pool_degradation: bool = False
    observed_latency_ms: float | None = None  # Ignored: server always measures latency


class TurnTakingUpdateRequest(BaseModel):
    expected_version: int = Field(ge=1)
    end_of_turn_mode: Literal["min_latency", "balanced", "max_accuracy"] = "min_latency"
    target_latency_ms: int = Field(default=220, ge=20, le=650)


class DAGValidationError(ValueError):
    """Raised when a turn-taking DAG violates bounded complexity or acyclicity."""


class IdempotencyConflictError(Exception):
    """Raised when the same (tenant_id, idempotency_key) is reused with a different payload."""


class VersionConflictError(Exception):
    """Raised when optimistic locking expected_version does not match current persisted version."""


class E2EEDowngradeError(Exception):
    """Raised when an E2EE-enabled room attempts to downgrade to plaintext."""


def default_sub_300ms_dag() -> TurnTakingDAG:
    """Canonical 5-node sub-300ms full-duplex turn-taking DAG (240ms budget)."""
    return TurnTakingDAG(
        entry_node="idle",
        nodes=[
            DAGNode(node_id="idle", kind="IDLE", budget_ms=20, action="await_audio"),
            DAGNode(
                node_id="vad", kind="VAD_ACTIVE", budget_ms=50, action="detect_voice"
            ),
            DAGNode(
                node_id="eou",
                kind="ENDPOINTING",
                budget_ms=70,
                action="predict_turn_end",
            ),
            DAGNode(
                node_id="barge",
                kind="BARGE_IN",
                budget_ms=50,
                action="arbitrate_barge_in",
            ),
            DAGNode(
                node_id="commit",
                kind="TERMINAL",
                budget_ms=50,
                action="commit_duplex_turn",
            ),
        ],
        edges=[
            DAGEdge(source="idle", target="vad", condition="frame_rx"),
            DAGEdge(source="vad", target="eou", condition="speech_active"),
            DAGEdge(source="eou", target="barge", condition="turn_boundary"),
            DAGEdge(source="barge", target="commit", condition="arbiter_pass"),
        ],
    )


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compile_dag(dag: TurnTakingDAG, end_of_turn_mode: str) -> tuple[list[str], int]:
    """Compile and validate bounded-complexity DAG using Kahn's topological sort."""
    if not (1 <= len(dag.nodes) <= MAX_DAG_NODES):
        raise DAGValidationError(
            f"DAG node count must be between 1 and {MAX_DAG_NODES}."
        )
    if len(dag.edges) > MAX_DAG_EDGES:
        raise DAGValidationError(f"DAG edge count exceeds {MAX_DAG_EDGES}.")

    node_map: dict[str, DAGNode] = {}
    for node in dag.nodes:
        if node.node_id in node_map:
            raise DAGValidationError(f"Duplicate node_id '{node.node_id}'.")
        node_map[node.node_id] = node

    if dag.entry_node not in node_map:
        raise DAGValidationError(f"Missing entry_node '{dag.entry_node}'.")

    adj: dict[str, list[str]] = {nid: [] for nid in node_map}
    in_degree: dict[str, int] = dict.fromkeys(node_map, 0)
    for edge in dag.edges:
        if edge.source not in node_map or edge.target not in node_map:
            raise DAGValidationError(
                f"Unknown edge endpoint {edge.source}->{edge.target}."
            )
        if edge.source == edge.target:
            raise DAGValidationError(f"Self-loop detected on '{edge.source}'.")
        if node_map[edge.source].kind == "TERMINAL":
            raise DAGValidationError(
                f"Terminal node '{edge.source}' cannot have outgoing edges."
            )
        adj[edge.source].append(edge.target)
        in_degree[edge.target] += 1

    # Kahn's topological sort with deterministic lexicographic heap
    heap: list[str] = [nid for nid, deg in in_degree.items() if deg == 0]
    heapq.heapify(heap)
    order: list[str] = []
    while heap:
        curr = heapq.heappop(heap)
        order.append(curr)
        for nxt in sorted(adj[curr]):
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                heapq.heappush(heap, nxt)

    if len(order) != len(node_map):
        raise DAGValidationError("Cycle detected in turn-taking DAG.")

    # Reachability + critical path budget + depth check
    reachable: set[str] = {dag.entry_node}
    q: deque[str] = deque([dag.entry_node])
    while q:
        curr = q.popleft()
        for nxt in adj[curr]:
            if nxt not in reachable:
                reachable.add(nxt)
                q.append(nxt)
    if len(reachable) != len(node_map):
        raise DAGValidationError("Unreachable orphan nodes detected in DAG.")

    depth: dict[str, int] = dict.fromkeys(node_map, 1)
    budget: dict[str, int] = {nid: node_map[nid].budget_ms for nid in node_map}
    for curr in order:
        for nxt in adj[curr]:
            depth[nxt] = max(depth[nxt], depth[curr] + 1)
            budget[nxt] = max(budget[nxt], budget[curr] + node_map[nxt].budget_ms)

    if max(depth.values()) > MAX_DAG_DEPTH:
        raise DAGValidationError(f"DAG depth exceeds maximum {MAX_DAG_DEPTH}.")

    total_budget = max(budget.values())
    limit = TURN_BUDGET_LIMITS_MS[end_of_turn_mode]
    if total_budget > limit:
        raise DAGValidationError(
            f"DAG budget {total_budget}ms exceeds {limit}ms limit."
        )

    return order, total_budget


class Sub300msRepository:
    """Thread-safe SQLite WAL persistence with optimistic locking and immutable usage ledger."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        ddl = (
            Path(__file__).resolve().parent
            / "migrations"
            / "001_live_call_core_f01_state_f01.sql"
        ).read_text(encoding="utf-8")
        self._conn.executescript(ddl)
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def get_room_e2ee(self, tenant_id: str, room_id: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT e2ee_enabled FROM live_call_core_f01_room_e2ee "
                "WHERE tenant_id = ? AND room_id = ?",
                (tenant_id, room_id),
            ).fetchone()
            return bool(row["e2ee_enabled"]) if row else False

    def set_room_e2ee(self, tenant_id: str, room_id: str, now_iso: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO live_call_core_f01_room_e2ee (tenant_id, room_id, e2ee_enabled, updated_at) "
                "VALUES (?, ?, 1, ?) "
                "ON CONFLICT(tenant_id, room_id) DO UPDATE SET e2ee_enabled=1, updated_at=excluded.updated_at",
                (tenant_id, room_id, now_iso),
            )
            self._conn.commit()

    def save_idempotent(
        self,
        *,
        exec_id: str,
        tenant_id: str,
        idempotency_key: str,
        room_id: str,
        status: str,
        payload_json: str,
        payload_hash: str,
        audit_checksum: str,
        hmac_seal: str,
        response_dict: dict[str, Any],
        events: list[dict[str, Any]],
        checkpoints: list[dict[str, Any]],
        degraded: bool,
        server_latency_ms: float,
        correlation_id: str,
        now_iso: str,
    ) -> tuple[dict[str, Any], bool]:
        with self._lock:
            existing = self._conn.execute(
                "SELECT payload_hash, response_json FROM live_call_core_f01_state_f01 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise IdempotencyConflictError(
                        "Conflicting payload for idempotency key."
                    )
                cached = dict(json.loads(existing["response_json"]))
                cached["replayed"] = True
                return cached, True

            self._conn.execute(
                """
                INSERT INTO live_call_core_f01_state_f01 (
                    id, tenant_id, idempotency_key, room_id, status, payload_json, payload_hash,
                    audit_checksum, hmac_seal, response_json, events_json, degraded_fallback_used,
                    server_latency_ms, correlation_id, version, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    exec_id,
                    tenant_id,
                    idempotency_key,
                    room_id,
                    status,
                    payload_json,
                    payload_hash,
                    audit_checksum,
                    hmac_seal,
                    canonical_json(response_dict),
                    canonical_json(events),
                    1 if degraded else 0,
                    server_latency_ms,
                    correlation_id,
                    now_iso,
                    now_iso,
                ),
            )
            for cp in checkpoints:
                self._conn.execute(
                    """
                    INSERT INTO live_call_core_f01_checkpoints (
                        execution_id, tenant_id, step_index, node_id, state, audit_checksum, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        exec_id,
                        tenant_id,
                        cp["step_index"],
                        cp["node_id"],
                        cp["state"],
                        cp["audit_checksum"],
                        now_iso,
                    ),
                )
            # Immutable usage ledger (never decremented on DELETE)
            self._conn.execute(
                "INSERT INTO live_call_core_f01_usage_ledger (id, tenant_id, execution_id, units_consumed, recorded_at) "
                "VALUES (?, ?, ?, 1, ?)",
                (f"usg_{uuid.uuid4().hex[:16]}", tenant_id, exec_id, now_iso),
            )
            self._conn.commit()
            return response_dict, False

    def get_by_id(self, tenant_id: str, exec_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT response_json, version FROM live_call_core_f01_state_f01 "
                "WHERE tenant_id = ? AND id = ?",
                (tenant_id, exec_id),
            ).fetchone()
            if row is None:
                return None
            out = dict(json.loads(row["response_json"]))
            out["version"] = int(row["version"])
            return out

    def get_events(self, tenant_id: str, exec_id: str) -> list[dict[str, Any]] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT events_json FROM live_call_core_f01_state_f01 "
                "WHERE tenant_id = ? AND id = ?",
                (tenant_id, exec_id),
            ).fetchone()
            if row is None:
                return None
            return list(json.loads(row["events_json"]))

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT response_json, version FROM live_call_core_f01_state_f01 "
                "WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
            items: list[dict[str, Any]] = []
            for row in rows:
                d = dict(json.loads(row["response_json"]))
                d["version"] = int(row["version"])
                items.append(d)
            return items

    def update_with_version(
        self,
        *,
        tenant_id: str,
        exec_id: str,
        expected_version: int,
        end_of_turn_mode: str,
        target_latency_ms: int,
        now_iso: str,
    ) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT response_json, version FROM live_call_core_f01_state_f01 "
                "WHERE tenant_id = ? AND id = ?",
                (tenant_id, exec_id),
            ).fetchone()
            if row is None:
                return None
            current_version = int(row["version"])
            if current_version != expected_version:
                raise VersionConflictError(
                    f"Version conflict: expected {expected_version}, current {current_version}."
                )
            new_version = current_version + 1
            updated = dict(json.loads(row["response_json"]))
            updated["end_of_turn_mode"] = end_of_turn_mode
            updated["target_latency_ms"] = target_latency_ms
            updated["version"] = new_version
            updated["updated_at"] = now_iso
            self._conn.execute(
                "UPDATE live_call_core_f01_state_f01 SET response_json = ?, version = ?, updated_at = ? "
                "WHERE tenant_id = ? AND id = ? AND version = ?",
                (
                    canonical_json(updated),
                    new_version,
                    now_iso,
                    tenant_id,
                    exec_id,
                    current_version,
                ),
            )
            self._conn.commit()
            return updated

    def delete_cascading(self, tenant_id: str, exec_id: str) -> bool:
        """Cascading delete of execution & checkpoints without decrementing usage ledger."""
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM live_call_core_f01_state_f01 WHERE tenant_id = ? AND id = ?",
                (tenant_id, exec_id),
            )
            self._conn.execute(
                "DELETE FROM live_call_core_f01_checkpoints WHERE tenant_id = ? AND execution_id = ?",
                (tenant_id, exec_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def get_usage_total(self, tenant_id: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(SUM(units_consumed), 0) AS total "
                "FROM live_call_core_f01_usage_ledger WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            return int(row["total"]) if row else 0


class Sub300msProductionService:
    """Production service with per-tenant degraded-mode isolation and HMAC-SHA256 sealing."""

    def __init__(
        self,
        *,
        repository: Sub300msRepository,
        signing_secret: str | bytes | None = None,
    ) -> None:
        self.repository = repository
        self._secret = require_secret(
            "LIVE_CALL_SEAL_SECRET", explicit_value=signing_secret
        )
        self._seal_key = self._secret
        self._degraded_lock = threading.Lock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(repository.db_path),
            feature_id="R27-F01",
            seal_secret=self._secret,
        )

    def set_tenant_degraded(self, tenant_id: str, degraded: bool) -> None:
        with self._degraded_lock:
            if degraded:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)

    def is_tenant_degraded(self, tenant_id: str) -> bool:
        with self._degraded_lock:
            return tenant_id in self._degraded_tenants

    def compute_hmac_seal(
        self, tenant_id: str, exec_id: str, audit_checksum: str
    ) -> str:
        msg = f"{tenant_id}:{exec_id}:{audit_checksum}".encode()
        return hmac.new(self._seal_key, msg, hashlib.sha256).hexdigest()

    def verify_hmac_seal(
        self, tenant_id: str, exec_id: str, audit_checksum: str, provided_seal: str
    ) -> bool:
        expected = self.compute_hmac_seal(tenant_id, exec_id, audit_checksum)
        return hmac.compare_digest(expected, provided_seal)

    def execute(
        self,
        *,
        principal: AuthenticatedPrincipal,
        req: TurnTakingRequest,
        idempotency_key: str,
        correlation_id: str,
    ) -> tuple[dict[str, Any], bool]:
        started = time.perf_counter()
        now_iso = datetime.now(UTC).isoformat()

        # E2EE no-downgrade guard
        if (
            self.repository.get_room_e2ee(principal.tenant_id, req.room_id)
            and not req.e2ee.enabled
        ):
            raise E2EEDowngradeError("E2EE room cannot be downgraded to plaintext.")

        dag = req.dag or default_sub_300ms_dag()
        compiled_order, est_budget_ms = compile_dag(dag, req.end_of_turn_mode)

        payload_dict = req.model_dump(mode="json", exclude={"observed_latency_ms"})
        payload_json = canonical_json(payload_dict)
        payload_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        degraded = req.simulate_pool_degradation or self.is_tenant_degraded(
            principal.tenant_id
        )
        if req.simulate_pool_degradation:
            self.set_tenant_degraded(principal.tenant_id, True)

        exec_id = f"exec_{uuid.uuid4().hex[:24]}"
        checkpoints: list[dict[str, Any]] = []
        prev = GENESIS_CHECKSUM
        for idx, node_id in enumerate(compiled_order):
            state = (
                "FALLBACK_LOCAL"
                if degraded and idx == len(compiled_order) - 1
                else "EXECUTED"
            )
            digest = hashlib.sha256(
                canonical_json(
                    {
                        "prev": prev,
                        "tenant_id": principal.tenant_id,
                        "idempotency_key": idempotency_key,
                        "step": idx,
                        "node_id": node_id,
                        "state": state,
                        "payload_hash": payload_hash,
                    }
                ).encode("utf-8")
            ).hexdigest()
            checkpoints.append(
                {
                    "step_index": idx,
                    "node_id": node_id,
                    "state": state,
                    "prev_checksum": prev,
                    "audit_checksum": digest,
                }
            )
            prev = digest

        server_latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        hmac_seal = self.compute_hmac_seal(principal.tenant_id, exec_id, prev)
        status = "DEGRADED_COMPLETED" if degraded else "COMPLETED"
        error_obj = (
            {
                "code": "OWN10_PROVIDER_UNAVAILABLE",
                "message": "Deterministic <500ms fallback activated for tenant.",
                "retryable": True,
                "degraded_fallback_used": True,
                "correlation_id": correlation_id,
            }
            if degraded
            else None
        )

        events: list[dict[str, Any]] = [
            {
                "specversion": "1.0",
                "type": EVENT_SCHEMA_TYPE,
                "id": f"evt_{uuid.uuid4().hex[:16]}",
                "time": now_iso,
                "tenant_id": principal.tenant_id,
                "execution_id": exec_id,
                "correlation_id": correlation_id,
                "event_kind": "completed",
                "status": status,
                "progress_pct": 100,
                "audit_checksum": prev,
                "degraded_fallback_used": degraded,
            }
        ]

        response_dict: dict[str, Any] = {
            "id": exec_id,
            "tenant_id": principal.tenant_id,
            "idempotency_key": idempotency_key,
            "room_id": req.room_id,
            "feature_id": FEATURE_ID,
            "ownership_group": OWNERSHIP_GROUP,
            "status": status,
            "end_of_turn_mode": req.end_of_turn_mode,
            "target_latency_ms": req.target_latency_ms,
            "compiled_order": compiled_order,
            "estimated_latency_ms": est_budget_ms,
            "server_latency_ms": server_latency_ms,
            "e2ee_enforced": req.e2ee.enabled,
            "degraded_fallback_used": degraded,
            "replayed": False,
            "audit_checksum": prev,
            "hmac_seal": hmac_seal,
            "version": 1,
            "correlation_id": correlation_id,
            "checkpoints": checkpoints,
            "error": error_obj,
            "created_at": now_iso,
            "updated_at": now_iso,
        }

        saved, replayed = self.repository.save_idempotent(
            exec_id=exec_id,
            tenant_id=principal.tenant_id,
            idempotency_key=idempotency_key,
            room_id=req.room_id,
            status=status,
            payload_json=payload_json,
            payload_hash=payload_hash,
            audit_checksum=prev,
            hmac_seal=hmac_seal,
            response_dict=response_dict,
            events=events,
            checkpoints=checkpoints,
            degraded=degraded,
            server_latency_ms=server_latency_ms,
            correlation_id=correlation_id,
            now_iso=now_iso,
        )
        if req.e2ee.enabled:
            self.repository.set_room_e2ee(principal.tenant_id, req.room_id, now_iso)
        return saved, replayed


def create_app(
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard | None = None,
    signing_secret: str | bytes | None = None,
) -> FastAPI:
    """Create fail-closed FastAPI v2 app for R27-F01."""
    guard = auth_guard or LiveCallAuthGuard()
    repo = Sub300msRepository(db_path)
    svc = Sub300msProductionService(repository=repo, signing_secret=signing_secret)
    app = FastAPI(
        title="R27-F01 Sub-300ms Full-Duplex Voice Turn-Taking", version="2.0.0"
    )
    app.state.service = svc
    app.state.auth_guard = guard

    @app.get(f"{API_BASE_PATH}/health")
    def health(
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = guard.authenticate_and_authorize(
                request.headers, required_tier=RoleTier.VIEWER, cookies=request.cookies
            )
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        degraded = principal.tenant_id in svc._degraded_tenants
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

    @app.get(f"{API_BASE_PATH}/stream", response_model=None)
    def stream_events(
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> StreamingResponse | JSONResponse:
        try:
            principal = guard.authenticate_and_authorize(
                request.headers, required_tier=RoleTier.VIEWER, cookies=request.cookies
            )
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)

        def _gen() -> Iterator[str]:
            evt = build_cloudevent(
                event_type=EVENT_SCHEMA_TYPE,
                source=API_BASE_PATH,
                subject=principal.tenant_id,
                tenant_id=principal.tenant_id,
                data={"feature_id": FEATURE_ID, "status": "connected"},
            )
            yield f"event: {EVENT_SCHEMA_TYPE}\ndata: {json.dumps(evt)}\n\n"

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/ui/r27-f01", response_class=HTMLResponse)
    def ui_console(state: str = Query(default="active")) -> HTMLResponse:
        return HTMLResponse(
            content=render_r27_f01_console(state=state, tenant_id="default", records=[])
        )

    @app.post(API_BASE_PATH)
    def create_execution(
        req: TurnTakingRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
        correlation_id: str | None = Header(default=None, alias="X-Correlation-Id"),
    ) -> JSONResponse:
        corr = correlation_id or f"corr_{uuid.uuid4().hex[:12]}"
        try:
            principal = guard.authenticate_and_authorize(
                dict(request.headers),
                required_tier=RoleTier.EDITOR,
                cookies=dict(request.cookies),
            )
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=corr)

        resolved_key = (idempotency_key or req.idempotency_key or "").strip()
        if not resolved_key:
            return JSONResponse(
                status_code=400,
                content={
                    "code": "MISSING_IDEMPOTENCY_KEY",
                    "message": "Idempotency-Key required.",
                },
            )

        try:
            result, replayed = svc.execute(
                principal=principal,
                req=req,
                idempotency_key=resolved_key,
                correlation_id=corr,
            )
        except IdempotencyConflictError as exc:
            return JSONResponse(
                status_code=409,
                content={"code": "IDEMPOTENCY_CONFLICT", "message": str(exc)},
            )
        except E2EEDowngradeError as exc:
            return JSONResponse(
                status_code=409,
                content={"code": "E2EE_DOWNGRADE_FORBIDDEN", "message": str(exc)},
            )
        except DAGValidationError as exc:
            return JSONResponse(
                status_code=400,
                content={"code": "DAG_VALIDATION_ERROR", "message": str(exc)},
            )

        return JSONResponse(status_code=200 if replayed else 201, content=result)

    @app.get(API_BASE_PATH)
    def list_executions(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        try:
            principal = guard.authenticate_and_authorize(
                dict(request.headers),
                required_tier=RoleTier.VIEWER,
                cookies=dict(request.cookies),
            )
        except AuthError as exc:
            return auth_error_response(exc)
        all_items = repo.list_by_tenant(
            principal.tenant_id, limit=max(limit + offset, 200)
        )
        page = paginate_items(all_items, limit=limit, offset=offset)
        return JSONResponse(
            status_code=200,
            content={
                "tenant_id": principal.tenant_id,
                "count": len(page["items"]),
                "usage_total": repo.get_usage_total(principal.tenant_id),
                **page,
            },
        )

    @app.get(f"{API_BASE_PATH}/{{exec_id}}")
    def get_execution(exec_id: str, request: Request) -> JSONResponse:
        try:
            principal = guard.authenticate_and_authorize(
                dict(request.headers),
                required_tier=RoleTier.VIEWER,
                cookies=dict(request.cookies),
            )
        except AuthError as exc:
            return auth_error_response(exc)
        item = repo.get_by_id(principal.tenant_id, exec_id)
        if item is None:
            return JSONResponse(
                status_code=404,
                content={"code": "NOT_FOUND", "message": "Execution not found."},
            )
        return JSONResponse(status_code=200, content=item)

    @app.get(f"{API_BASE_PATH}/{{exec_id}}/events")
    def stream_execution_events(exec_id: str, request: Request) -> Any:
        try:
            principal = guard.authenticate_and_authorize(
                dict(request.headers),
                required_tier=RoleTier.VIEWER,
                cookies=dict(request.cookies),
            )
        except AuthError as exc:
            return auth_error_response(exc)
        events = repo.get_events(principal.tenant_id, exec_id)
        if events is None:
            return JSONResponse(
                status_code=404,
                content={"code": "NOT_FOUND", "message": "Execution not found."},
            )

        def _gen() -> Iterator[str]:
            for ev in events:
                yield f"id: {ev['id']}\nevent: {EVENT_SCHEMA_TYPE}\ndata: {canonical_json(ev)}\n\n"

        return StreamingResponse(_gen(), media_type="text/event-stream")

    @app.put(f"{API_BASE_PATH}/{{exec_id}}")
    def update_execution(
        exec_id: str,
        body: TurnTakingUpdateRequest,
        request: Request,
    ) -> JSONResponse:
        try:
            principal = guard.authenticate_and_authorize(
                dict(request.headers),
                required_tier=RoleTier.EDITOR,
                cookies=dict(request.cookies),
            )
        except AuthError as exc:
            return auth_error_response(exc)
        try:
            updated = repo.update_with_version(
                tenant_id=principal.tenant_id,
                exec_id=exec_id,
                expected_version=body.expected_version,
                end_of_turn_mode=body.end_of_turn_mode,
                target_latency_ms=body.target_latency_ms,
                now_iso=datetime.now(UTC).isoformat(),
            )
        except VersionConflictError as exc:
            return JSONResponse(
                status_code=409,
                content={"code": "VERSION_CONFLICT", "message": str(exc)},
            )
        if updated is None:
            return JSONResponse(
                status_code=404,
                content={"code": "NOT_FOUND", "message": "Execution not found."},
            )
        return JSONResponse(status_code=200, content=updated)

    @app.delete(f"{API_BASE_PATH}/{{exec_id}}")
    def delete_execution(exec_id: str, request: Request) -> JSONResponse:
        try:
            principal = guard.authenticate_and_authorize(
                dict(request.headers),
                required_tier=RoleTier.ADMIN,
                cookies=dict(request.cookies),
            )
        except AuthError as exc:
            return auth_error_response(exc)
        deleted = repo.delete_cascading(principal.tenant_id, exec_id)
        if not deleted:
            return JSONResponse(
                status_code=404,
                content={"code": "NOT_FOUND", "message": "Execution not found."},
            )
        return JSONResponse(status_code=200, content={"deleted": True, "id": exec_id})

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F01",
        api_base="/api/v2/live_call/sub-300ms-full-duplex-voice-turn-taking",
        db_path=Path(db_path),
        auth_guard=guard,
        seal_secret=svc._secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
