"""R27-F80: Autonomous Natural-Language AI Execution (livekit-mcp & Durable Guardrails)."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import uuid
from collections import deque
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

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
from core.runtime.hardening import attach_feature_hardening_routes, paginate_items
from core.runtime.resilience import SQLiteDegradedStateStore

FEATURE_ID = "R27-F80"
API_BASE_PATH = "/api/v2/live_call/autonomous-natural-language-ai-execution"
UI_BASE_PATH = "/ui/r27-f80"
CLOUDEVENT_TYPE = "com.livecall.r27_f80.nl_execution.updated"
NORMAL_EFFECTIVE_MODE = "autonomous_mcp_guarded"
DEGRADED_EFFECTIVE_MODE = "deterministic_human_transfer_only"

MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f80_nl_execution.sql"
)

APPROVED_LIVEKIT_MCP_TOOLS: frozenset[str] = frozenset(
    {
        "provision_sip_trunk",
        "deploy_voice_agent_worker",
        "bind_turn_taking_pipeline",
        "stream_voice_avatar",
        "audit_call_qos_and_transcript",
    }
)


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _sha256_hex(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _kahn_toposort(nodes: list[str], edges: list[tuple[str, str]]) -> list[str] | None:
    """Validate DAG acyclicity with Kahn's algorithm; returns None if a cycle exists."""
    all_nodes: list[str] = list(dict.fromkeys(nodes))
    for src, dst in edges:
        if src not in all_nodes:
            all_nodes.append(src)
        if dst not in all_nodes:
            all_nodes.append(dst)

    indegree: dict[str, int] = {n: 0 for n in all_nodes}
    adj: dict[str, list[str]] = {n: [] for n in all_nodes}
    for src, dst in edges:
        adj[src].append(dst)
        indegree[dst] += 1

    queue: deque[str] = deque(n for n in all_nodes if indegree[n] == 0)
    order: list[str] = []
    while queue:
        curr = queue.popleft()
        order.append(curr)
        for nxt in adj[curr]:
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                queue.append(nxt)

    if len(order) != len(all_nodes):
        return None
    return order


class NLExecutionCreateRequest(BaseModel):
    """Pydantic request payload for creating a guarded autonomous NL execution."""

    name: str = Field(min_length=1, max_length=160)
    nl_prompt: str = Field(
        default="Deploy 24/7 bilingual inbound PSTN booking agent with warm transfer",
        min_length=3,
        max_length=1000,
    )
    mcp_tools: list[str] = Field(
        default_factory=lambda: [
            "provision_sip_trunk",
            "deploy_voice_agent_worker",
            "bind_turn_taking_pipeline",
        ]
    )
    dag_edges: list[tuple[str, str]] = Field(
        default_factory=lambda: [
            ("provision_sip_trunk", "deploy_voice_agent_worker"),
            ("deploy_voice_agent_worker", "bind_turn_taking_pipeline"),
        ]
    )
    max_call_duration_min: int = Field(default=30, ge=1, le=120)
    barge_in_vad: bool = True
    pii_audio_redaction: bool = True
    hard_transfer_to_human_keyword: bool = True
    worker_version: str = Field(default="v1.0.0", min_length=2, max_length=40)


class NLExecutionPatchRequest(BaseModel):
    """Optimistic-locked update / rollback request for an autonomous execution."""

    version: int = Field(ge=1)
    name: str | None = Field(default=None, min_length=1, max_length=160)
    worker_version: str | None = Field(default=None, min_length=2, max_length=40)
    hitl_approval_status: str | None = Field(
        default=None, pattern=r"^(pending|approved|rolled_back|halted)$"
    )


class DegradedModeRequest(BaseModel):
    """Tenant-scoped degraded-mode toggle payload."""

    enabled: bool


class AutonomousNLExecutionRepository:
    """SQLite WAL repository for R27-F80 NL executions and HMAC-sealed ledger."""

    def __init__(self, db_path: Path | str, seal_secret: bytes) -> None:
        self.db_path = Path(db_path)
        self.seal_secret = seal_secret
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.degraded_store = SQLiteDegradedStateStore(
            db_path=self.db_path, feature_id=FEATURE_ID, seal_secret=self.seal_secret
        )
        self._apply_migrations()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _apply_migrations(self) -> None:
        sql = MIGRATION_PATH.read_text(encoding="utf-8")
        with self._connect() as conn:
            conn.executescript(sql)

    def _append_ledger(
        self,
        conn: sqlite3.Connection,
        *,
        tenant_id: str,
        execution_id: str,
        action: str,
        actor_id: str,
        details: dict[str, Any],
    ) -> None:
        entry_id = f"f80-led-{uuid.uuid4().hex[:12]}"
        created_at = _utc_now()
        details_json = json.dumps(details, sort_keys=True, separators=(",", ":"))
        entry_hash = _sha256_hex(
            f"{entry_id}|{tenant_id}|{execution_id}|{action}|{details_json}|{created_at}"
        )
        seal_payload = json.dumps(
            {
                "id": entry_id,
                "tenant_id": tenant_id,
                "execution_id": execution_id,
                "action": action,
                "actor_id": actor_id,
                "details_json": details_json,
                "entry_hash": entry_hash,
                "created_at": created_at,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        hmac_seal = hmac.new(self.seal_secret, seal_payload, hashlib.sha256).hexdigest()
        conn.execute(
            """
            INSERT INTO live_call_f80_usage_ledger
                (id, tenant_id, execution_id, action, actor_id, details_json, entry_hash, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                tenant_id,
                execution_id,
                action,
                actor_id,
                details_json,
                entry_hash,
                hmac_seal,
                created_at,
            ),
        )

    def is_degraded(self, tenant_id: str) -> bool:
        return self.degraded_store.is_degraded(tenant_id)

    def set_degraded(self, tenant_id: str, enabled: bool) -> bool:
        return self.degraded_store.set_degraded(tenant_id, enabled)

    def _row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "name": str(row["name"]),
            "nl_prompt": str(row["nl_prompt"]),
            "mcp_tools": json.loads(str(row["mcp_tools_json"])),
            "dag_edges": json.loads(str(row["dag_edges_json"])),
            "topo_order": json.loads(str(row["topo_order_json"])),
            "max_call_duration_min": int(row["max_call_duration_min"]),
            "barge_in_vad": bool(row["barge_in_vad"]),
            "pii_audio_redaction": bool(row["pii_audio_redaction"]),
            "hard_transfer_to_human_keyword": bool(
                row["hard_transfer_to_human_keyword"]
            ),
            "hitl_approval_status": str(row["hitl_approval_status"]),
            "worker_version": str(row["worker_version"]),
            "rollback_version": str(row["rollback_version"]),
            "execution_mode": str(row["execution_mode"]),
            "audit_digest_sha256": str(row["audit_digest_sha256"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def create_execution(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        payload: NLExecutionCreateRequest,
        topo_order: list[str],
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        req_hash = _sha256_hex(payload.model_dump_json())
        degraded = self.is_degraded(tenant_id)
        exec_mode = DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE
        audit_digest = _sha256_hex(
            f"{tenant_id}|{payload.name}|{payload.worker_version}|{','.join(topo_order)}"
        )

        with self._connect() as conn:
            if idempotency_key:
                existing = conn.execute(
                    "SELECT resource_id FROM live_call_f80_idempotency WHERE tenant_id = ? AND idempotency_key = ?",
                    (tenant_id, idempotency_key),
                ).fetchone()
                if existing is not None:
                    row = conn.execute(
                        "SELECT * FROM live_call_f80_nl_executions WHERE id = ? AND tenant_id = ?",
                        (str(existing["resource_id"]), tenant_id),
                    ).fetchone()
                    if row is not None:
                        return self._row_to_dict(row)

            exec_id = f"f80-exe-{uuid.uuid4().hex[:12]}"
            now = _utc_now()
            conn.execute(
                """
                INSERT INTO live_call_f80_nl_executions (
                    id, tenant_id, name, nl_prompt, mcp_tools_json, dag_edges_json,
                    topo_order_json, max_call_duration_min, barge_in_vad,
                    pii_audio_redaction, hard_transfer_to_human_keyword,
                    hitl_approval_status, worker_version, rollback_version,
                    execution_mode, audit_digest_sha256, version, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'approved', ?, 'v0.9.0', ?, ?, 1, ?, ?)
                """,
                (
                    exec_id,
                    tenant_id,
                    payload.name,
                    payload.nl_prompt,
                    json.dumps(payload.mcp_tools),
                    json.dumps([list(e) for e in payload.dag_edges]),
                    json.dumps(topo_order),
                    payload.max_call_duration_min,
                    int(payload.barge_in_vad),
                    int(payload.pii_audio_redaction),
                    int(payload.hard_transfer_to_human_keyword),
                    payload.worker_version,
                    exec_mode,
                    audit_digest,
                    now,
                    now,
                ),
            )
            if idempotency_key:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO live_call_f80_idempotency
                        (tenant_id, idempotency_key, request_hash, resource_id, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, req_hash, exec_id, now),
                )
            self._append_ledger(
                conn,
                tenant_id=tenant_id,
                execution_id=exec_id,
                action="create",
                actor_id=actor_id,
                details={"worker_version": payload.worker_version, "mode": exec_mode},
            )
            row = conn.execute(
                "SELECT * FROM live_call_f80_nl_executions WHERE id = ? AND tenant_id = ?",
                (exec_id, tenant_id),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row)

    def list_executions(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM live_call_f80_nl_executions WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
            return [self._row_to_dict(r) for r in rows]

    def get_execution(self, tenant_id: str, execution_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f80_nl_executions WHERE id = ? AND tenant_id = ?",
                (execution_id, tenant_id),
            ).fetchone()
            return self._row_to_dict(row) if row is not None else None

    def patch_execution(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        execution_id: str,
        payload: NLExecutionPatchRequest,
    ) -> tuple[dict[str, Any] | None, bool]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f80_nl_executions WHERE id = ? AND tenant_id = ?",
                (execution_id, tenant_id),
            ).fetchone()
            if row is None:
                return None, False
            current_ver = int(row["version"])
            if payload.version != current_ver:
                return None, True

            new_name = payload.name if payload.name is not None else str(row["name"])
            prev_worker = str(row["worker_version"])
            new_worker = (
                payload.worker_version
                if payload.worker_version is not None
                else prev_worker
            )
            new_rollback = (
                prev_worker
                if payload.worker_version is not None
                and payload.worker_version != prev_worker
                else str(row["rollback_version"])
            )
            new_status = (
                payload.hitl_approval_status
                if payload.hitl_approval_status is not None
                else str(row["hitl_approval_status"])
            )
            now = _utc_now()

            conn.execute(
                """
                UPDATE live_call_f80_nl_executions
                SET name = ?, worker_version = ?, rollback_version = ?,
                    hitl_approval_status = ?, version = version + 1, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    new_name,
                    new_worker,
                    new_rollback,
                    new_status,
                    now,
                    execution_id,
                    tenant_id,
                    current_ver,
                ),
            )
            self._append_ledger(
                conn,
                tenant_id=tenant_id,
                execution_id=execution_id,
                action="patch",
                actor_id=actor_id,
                details={
                    "version": current_ver + 1,
                    "worker_version": new_worker,
                    "hitl_approval_status": new_status,
                },
            )
            updated = conn.execute(
                "SELECT * FROM live_call_f80_nl_executions WHERE id = ? AND tenant_id = ?",
                (execution_id, tenant_id),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated), False

    def delete_execution(
        self, *, tenant_id: str, actor_id: str, execution_id: str
    ) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_f80_nl_executions WHERE id = ? AND tenant_id = ?",
                (execution_id, tenant_id),
            )
            if cur.rowcount == 0:
                return False
            self._append_ledger(
                conn,
                tenant_id=tenant_id,
                execution_id=execution_id,
                action="delete",
                actor_id=actor_id,
                details={"deleted": True},
            )
            return True

    def list_ledger(self, tenant_id: str, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, execution_id, action, actor_id, details_json, entry_hash, hmac_seal, created_at
                FROM live_call_f80_usage_ledger
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
            return [
                {
                    "id": str(r["id"]),
                    "tenant_id": str(r["tenant_id"]),
                    "execution_id": str(r["execution_id"]),
                    "action": str(r["action"]),
                    "actor_id": str(r["actor_id"]),
                    "details": json.loads(str(r["details_json"])),
                    "entry_hash": str(r["entry_hash"]),
                    "hmac_seal": str(r["hmac_seal"]),
                    "created_at": str(r["created_at"]),
                }
                for r in rows
            ]


def create_autonomous_nl_execution_app(
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard | None = None,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the R27-F80 Autonomous Natural-Language AI Execution FastAPI sub-app."""
    resolved_db = Path(db_path)
    if seal_secret is None:
        resolved_secret = require_secret("LIVE_CALL_SEAL_SECRET")
    elif isinstance(seal_secret, bytes):
        resolved_secret = seal_secret
    else:
        resolved_secret = seal_secret.encode("utf-8")

    guard = (
        auth_guard
        if auth_guard is not None
        else LiveCallAuthGuard(signing_secret=require_secret("LIVE_CALL_AUTH_SECRET"))
    )
    repo = AutonomousNLExecutionRepository(
        db_path=resolved_db, seal_secret=resolved_secret
    )
    app = FastAPI(
        title="R27-F80 Autonomous Natural-Language AI Execution", version="2.0.0"
    )

    def _auth(request: Request, tier: RoleTier) -> AuthenticatedPrincipal:
        return guard.authenticate_and_authorize(
            request.headers, required_tier=tier, cookies=request.cookies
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
                    DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE
                ),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(UI_BASE_PATH, response_class=HTMLResponse, response_model=None)
    def ui_console(
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> HTMLResponse | JSONResponse:
        from .ui import render_f80_ui

        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        html_doc = render_f80_ui(
            tenant_id=principal.tenant_id,
            api_base=API_BASE_PATH,
            degraded=repo.is_degraded(principal.tenant_id),
        )
        return HTMLResponse(
            content=html_doc, status_code=200, headers={"Cache-Control": "no-store"}
        )

    @app.post(f"{API_BASE_PATH}/executions")
    def create_execution(
        payload: NLExecutionCreateRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)

        # livekit-mcp tool allowlist gate
        for tool in payload.mcp_tools:
            if tool not in APPROVED_LIVEKIT_MCP_TOOLS:
                return JSONResponse(
                    status_code=403,
                    content={
                        "code": "UNAPPROVED_MCP_TOOL",
                        "message": f"Tool '{tool}' is not in the livekit-mcp allowlist.",
                    },
                    headers={"Cache-Control": "no-store"},
                )

        # Durable guardrail enforcement
        if (
            payload.max_call_duration_min > 30
            or not payload.hard_transfer_to_human_keyword
            or not payload.pii_audio_redaction
        ):
            return JSONResponse(
                status_code=422,
                content={
                    "code": "GUARDRAIL_VIOLATION",
                    "message": "Durable guardrails require max_call_duration_min <= 30, pii_audio_redaction=true, and hard_transfer_to_human_keyword=true.",
                },
                headers={"Cache-Control": "no-store"},
            )

        # Kahn DAG cycle check
        topo_order = _kahn_toposort(payload.mcp_tools, payload.dag_edges)
        if topo_order is None:
            return JSONResponse(
                status_code=400,
                content={
                    "code": "WORKFLOW_CYCLE_DETECTED",
                    "message": "Cyclic tool execution graph rejected by Kahn DAG validator.",
                },
                headers={"Cache-Control": "no-store"},
            )

        item = repo.create_execution(
            tenant_id=principal.tenant_id,
            actor_id=principal.actor_id,
            payload=payload,
            topo_order=topo_order,
            idempotency_key=idempotency_key,
        )
        evt = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            tenant_id=principal.tenant_id,
            subject=item["id"],
            data=item,
        )
        return JSONResponse(
            status_code=201,
            content={**item, "cloudevent": evt},
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/executions")
    def list_executions(
        request: Request,
        limit: int = Query(default=25, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        items = repo.list_executions(principal.tenant_id)
        page = paginate_items(items, limit=limit, offset=offset)
        return JSONResponse(
            status_code=200,
            content=page,
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/executions/{{execution_id}}")
    def get_execution(
        execution_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        item = repo.get_execution(principal.tenant_id, execution_id)
        if item is None:
            return JSONResponse(
                status_code=404,
                content={"code": "NOT_FOUND", "message": "Execution not found"},
                headers={"Cache-Control": "no-store"},
            )
        return JSONResponse(
            status_code=200, content=item, headers={"Cache-Control": "no-store"}
        )

    @app.patch(f"{API_BASE_PATH}/executions/{{execution_id}}")
    def patch_execution(
        execution_id: str,
        payload: NLExecutionPatchRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        updated, conflict = repo.patch_execution(
            tenant_id=principal.tenant_id,
            actor_id=principal.actor_id,
            execution_id=execution_id,
            payload=payload,
        )
        if conflict:
            return JSONResponse(
                status_code=409,
                content={"code": "VERSION_CONFLICT", "message": "Stale version"},
                headers={"Cache-Control": "no-store"},
            )
        if updated is None:
            return JSONResponse(
                status_code=404,
                content={"code": "NOT_FOUND", "message": "Execution not found"},
                headers={"Cache-Control": "no-store"},
            )
        return JSONResponse(
            status_code=200, content=updated, headers={"Cache-Control": "no-store"}
        )

    @app.delete(f"{API_BASE_PATH}/executions/{{execution_id}}")
    def delete_execution(
        execution_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        deleted = repo.delete_execution(
            tenant_id=principal.tenant_id,
            actor_id=principal.actor_id,
            execution_id=execution_id,
        )
        if not deleted:
            return JSONResponse(
                status_code=404,
                content={"code": "NOT_FOUND", "message": "Execution not found"},
                headers={"Cache-Control": "no-store"},
            )
        return JSONResponse(
            status_code=200,
            content={"deleted": True, "id": execution_id},
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def set_degraded_mode(
        payload: DegradedModeRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _auth(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        enabled = repo.set_degraded(principal.tenant_id, payload.enabled)
        return JSONResponse(
            status_code=200,
            content={
                "tenant_id": principal.tenant_id,
                "degraded_mode": enabled,
                "effective_mode": (
                    DEGRADED_EFFECTIVE_MODE if enabled else NORMAL_EFFECTIVE_MODE
                ),
            },
            headers={"Cache-Control": "no-store"},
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
                    subject=str(entry.get("execution_id") or principal.tenant_id),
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
        db_path=resolved_db,
        auth_guard=guard,
        seal_secret=resolved_secret,
        ledger_table="live_call_f80_usage_ledger",
    )

    return app
