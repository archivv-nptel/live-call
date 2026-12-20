"""R27-F10: 100% 4-layer production R38 Unified AI Router & DLP Guardrails service."""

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

from .ui import render_ai_router_console

FEATURE_ID = "R27-F10"
API_BASE_PATH = "/api/v2/live_call/r38-unified-ai-router-dlp-guardrails"
UI_BASE_PATH = "/ui/r27-f10"
CLOUDEVENT_TYPE = "com.sonora.r27.r38_unified_ai_router_dlp_guardrails.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f10_ai_router.sql"
)

OptimizationMode = Literal["min_latency", "balanced", "min_cost", "max_quality"]
DLPAction = Literal["block", "redact"]
PolicyStatus = Literal["active", "degraded", "archived"]

_PAN_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_SECRET_KEY_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
)
_INJECTION_RE = re.compile(
    r"(?:ignore\s+previous\s+instructions|reveal\s+system\s+prompt|exfiltrate\s+secrets)",
    re.IGNORECASE,
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(digits[::-1]):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


class ModelCandidate(BaseModel):
    model_id: str = Field(min_length=2, max_length=128)
    provider: str = Field(min_length=2, max_length=64)
    p95_latency_ms: int = Field(ge=1, le=30000)
    cost_per_1k_usd: float = Field(ge=0.0, le=10.0)
    quality_score: float = Field(ge=0.0, le=1.0)
    local_capable: bool = False


class RouterPolicyCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    optimization_mode: OptimizationMode = "balanced"
    dlp_action: DLPAction = "redact"
    max_latency_ms: int = Field(default=350, ge=10, le=30000)
    max_cost_per_1k_usd: float = Field(default=0.02, ge=0.0, le=10.0)
    candidates: list[ModelCandidate] = Field(min_length=1, max_length=32)


class RouterPolicyUpdateRequest(BaseModel):
    expected_version: int = Field(ge=1)
    name: str | None = Field(default=None, min_length=2, max_length=160)
    optimization_mode: OptimizationMode | None = None
    dlp_action: DLPAction | None = None
    max_latency_ms: int | None = Field(default=None, ge=10, le=30000)
    max_cost_per_1k_usd: float | None = Field(default=None, ge=0.0, le=10.0)
    candidates: list[ModelCandidate] | None = Field(
        default=None, min_length=1, max_length=32
    )
    status: PolicyStatus | None = None


class RouteDispatchRequest(BaseModel):
    policy_id: str = Field(min_length=3, max_length=128)
    prompt_text: str = Field(min_length=1, max_length=32000)


def scan_dlp(prompt_text: str) -> tuple[str, list[str]]:
    """Scan prompt text for PCI-DSS PANs, SSNs, cloud/API secrets, and prompt injections."""
    findings: list[str] = []
    scrubbed = prompt_text

    def _replace_pan(match: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", match.group(0))
        if not _luhn_valid(digits):
            return match.group(0)
        findings.append("PCI_PAN")
        return "[DLP_REDACTED_PAN]"

    scrubbed = _PAN_RE.sub(_replace_pan, scrubbed)

    for pattern, label, token in (
        (_SSN_RE, "PII_SSN", "[DLP_REDACTED_SSN]"),
        (_SECRET_KEY_RE, "CREDENTIAL_LEAK", "[DLP_REDACTED_SECRET]"),
        (_INJECTION_RE, "PROMPT_INJECTION", "[DLP_BLOCKED_INJECTION]"),
    ):
        if pattern.search(scrubbed):
            findings.append(label)
            scrubbed = pattern.sub(token, scrubbed)

    return scrubbed, sorted(set(findings))


def select_pareto_model(
    *,
    candidates: list[dict[str, Any]],
    mode: OptimizationMode,
    max_latency_ms: int,
    max_cost_per_1k_usd: float,
    degraded: bool,
) -> tuple[dict[str, Any], bool]:
    """Deterministically rank models along the Pareto cost-latency-quality frontier."""
    if degraded:
        local_pool = [c for c in candidates if bool(c.get("local_capable"))]
        if local_pool:
            chosen = min(
                local_pool, key=lambda c: (int(c["p95_latency_ms"]), str(c["model_id"]))
            )
            return chosen, True
        return (
            {
                "model_id": "local-edge-fallback-v1",
                "provider": "local",
                "p95_latency_ms": 45,
                "cost_per_1k_usd": 0.0,
                "quality_score": 0.82,
                "local_capable": True,
            },
            True,
        )

    feasible = [
        c
        for c in candidates
        if int(c["p95_latency_ms"]) <= max_latency_ms
        and float(c["cost_per_1k_usd"]) <= max_cost_per_1k_usd
    ]
    pool = feasible if feasible else candidates

    def _score(c: dict[str, Any]) -> tuple[float, str]:
        lat = float(c["p95_latency_ms"]) / max(1.0, float(max_latency_ms))
        cost = float(c["cost_per_1k_usd"]) / max(0.0001, float(max_cost_per_1k_usd))
        qual_penalty = 1.0 - float(c["quality_score"])
        if mode == "min_latency":
            val = 0.70 * lat + 0.15 * cost + 0.15 * qual_penalty
        elif mode == "min_cost":
            val = 0.15 * lat + 0.70 * cost + 0.15 * qual_penalty
        elif mode == "max_quality":
            val = 0.15 * lat + 0.15 * cost + 0.70 * qual_penalty
        else:
            val = 0.35 * lat + 0.30 * cost + 0.35 * qual_penalty
        return (round(val, 6), str(c["model_id"]))

    best = min(pool, key=_score)
    return best, False


class AIRouterRepository:
    """SQLite WAL-backed durable repository for R27-F10."""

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
        self, *, record: dict[str, Any], ledger_entry: dict[str, Any]
    ) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_core_f10_route_policies (
                    id, tenant_id, name, optimization_mode, dlp_action,
                    max_latency_ms, max_cost_per_1k_usd, candidates_json,
                    status, version, policy_seal_sha256, degraded_fallback_used,
                    server_latency_ms, created_by, updated_by, created_at, updated_at
                ) VALUES (
                    :id, :tenant_id, :name, :optimization_mode, :dlp_action,
                    :max_latency_ms, :max_cost_per_1k_usd, :candidates_json,
                    :status, :version, :policy_seal_sha256, :degraded_fallback_used,
                    :server_latency_ms, :created_by, :updated_by, :created_at, :updated_at
                )
                """,
                record,
            )
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
        return self._hydrate(record)

    def get_policy(self, tenant_id: str, policy_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_core_f10_route_policies
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, policy_id),
            ).fetchone()
        return self._hydrate(dict(row)) if row is not None else None

    def list_policies(
        self, tenant_id: str, *, limit: int = 50, offset: int = 0
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_core_f10_route_policies
                WHERE tenant_id = ?
                ORDER BY updated_at DESC, id ASC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, limit, offset),
            ).fetchall()
        return [self._hydrate(dict(r)) for r in rows]

    def update_policy(
        self,
        *,
        tenant_id: str,
        policy_id: str,
        expected_version: int,
        updated_fields: dict[str, Any],
        ledger_entry: dict[str, Any],
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE live_call_core_f10_route_policies
                SET name = :name,
                    optimization_mode = :optimization_mode,
                    dlp_action = :dlp_action,
                    max_latency_ms = :max_latency_ms,
                    max_cost_per_1k_usd = :max_cost_per_1k_usd,
                    candidates_json = :candidates_json,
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
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
        return self.get_policy(tenant_id, policy_id)

    def record_trace(
        self, *, trace: dict[str, Any], ledger_entry: dict[str, Any]
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_core_f10_dlp_traces (
                    trace_id, tenant_id, policy_id, selected_model,
                    dlp_triggered, dlp_findings_json, trace_seal_sha256,
                    server_latency_ms, created_at
                ) VALUES (
                    :trace_id, :tenant_id, :policy_id, :selected_model,
                    :dlp_triggered, :dlp_findings_json, :trace_seal_sha256,
                    :server_latency_ms, :created_at
                )
                """,
                trace,
            )
            self._insert_ledger(conn, ledger_entry)
            conn.commit()

    def delete_policy(
        self, *, tenant_id: str, policy_id: str, ledger_entry: dict[str, Any]
    ) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                DELETE FROM live_call_core_f10_route_policies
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

    def count_traces(self, tenant_id: str, policy_id: str) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM live_call_core_f10_dlp_traces
                WHERE tenant_id = ? AND policy_id = ?
                """,
                (tenant_id, policy_id),
            ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def list_ledger(self, tenant_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_core_f10_usage_ledger
                WHERE tenant_id = ?
                ORDER BY recorded_at DESC, ledger_id DESC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def _insert_ledger(self, conn: sqlite3.Connection, entry: dict[str, Any]) -> None:
        conn.execute(
            """
            INSERT INTO live_call_core_f10_usage_ledger (
                ledger_id, tenant_id, policy_id, actor_id, action,
                selected_model, dlp_blocked, server_latency_ms, seal_sha256, recorded_at
            ) VALUES (
                :ledger_id, :tenant_id, :policy_id, :actor_id, :action,
                :selected_model, :dlp_blocked, :server_latency_ms, :seal_sha256, :recorded_at
            )
            """,
            entry,
        )

    @staticmethod
    def _hydrate(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "name": row["name"],
            "optimization_mode": row["optimization_mode"],
            "dlp_action": row["dlp_action"],
            "max_latency_ms": int(row["max_latency_ms"]),
            "max_cost_per_1k_usd": float(row["max_cost_per_1k_usd"]),
            "candidates": json.loads(str(row["candidates_json"])),
            "status": row["status"],
            "version": int(row["version"]),
            "policy_seal_sha256": row["policy_seal_sha256"],
            "degraded_fallback_used": bool(row["degraded_fallback_used"]),
            "server_latency_ms": float(row["server_latency_ms"]),
            "created_by": row["created_by"],
            "updated_by": row["updated_by"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }


class AIRouterDLPService:
    """Domain orchestrator for R27-F10 with Pareto routing, DLP scanning, and HMAC sealing."""

    def __init__(
        self,
        *,
        db_path: str | Path,
        seal_secret: str | bytes | None = None,
    ) -> None:
        self.repo = AIRouterRepository(db_path)
        self._seal_secret: bytes = require_secret(
            "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
        )
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(db_path),
            feature_id="R27-F10",
            seal_secret=self._seal_secret,
        )
        self._state_lock = threading.Lock()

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
                "optimization_mode": policy["optimization_mode"],
                "dlp_action": policy["dlp_action"],
                "version": policy["version"],
                "candidates": policy["candidates"],
            },
        )
        return hmac.compare_digest(expected, str(policy["policy_seal_sha256"]))

    def create(
        self, principal: AuthenticatedPrincipal, req: RouterPolicyCreateRequest
    ) -> dict[str, Any]:
        started = time.perf_counter()
        pid = f"air-{uuid.uuid4().hex[:12]}"
        degraded = self.is_tenant_degraded(principal.tenant_id)
        candidates = [c.model_dump() for c in req.candidates]
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "id": pid,
                "tenant_id": principal.tenant_id,
                "name": req.name,
                "optimization_mode": req.optimization_mode,
                "dlp_action": req.dlp_action,
                "version": 1,
                "candidates": candidates,
            },
        )
        now = _utc_now_iso()
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        record = {
            "id": pid,
            "tenant_id": principal.tenant_id,
            "name": req.name,
            "optimization_mode": req.optimization_mode,
            "dlp_action": req.dlp_action,
            "max_latency_ms": req.max_latency_ms,
            "max_cost_per_1k_usd": req.max_cost_per_1k_usd,
            "candidates_json": json.dumps(
                candidates, sort_keys=True, separators=(",", ":")
            ),
            "status": "degraded" if degraded else "active",
            "version": 1,
            "policy_seal_sha256": seal,
            "degraded_fallback_used": int(degraded),
            "server_latency_ms": latency_ms,
            "created_by": principal.actor_id,
            "updated_by": principal.actor_id,
            "created_at": now,
            "updated_at": now,
        }
        ledger = {
            "ledger_id": f"led-{uuid.uuid4().hex[:12]}",
            "tenant_id": principal.tenant_id,
            "policy_id": pid,
            "actor_id": principal.actor_id,
            "action": "CREATE_ROUTER_POLICY",
            "selected_model": candidates[0]["model_id"],
            "dlp_blocked": 0,
            "server_latency_ms": latency_ms,
            "seal_sha256": seal,
            "recorded_at": now,
        }
        return self.repo.create_policy(record=record, ledger_entry=ledger)

    def update(
        self,
        principal: AuthenticatedPrincipal,
        policy_id: str,
        req: RouterPolicyUpdateRequest,
    ) -> tuple[dict[str, Any] | None, str | None]:
        started = time.perf_counter()
        existing = self.repo.get_policy(principal.tenant_id, policy_id)
        if existing is None:
            return None, "NOT_FOUND"
        if int(existing["version"]) != req.expected_version:
            return None, "VERSION_CONFLICT"

        degraded = self.is_tenant_degraded(principal.tenant_id)
        next_version = int(existing["version"]) + 1
        name = req.name if req.name is not None else str(existing["name"])
        mode = (
            req.optimization_mode
            if req.optimization_mode is not None
            else str(existing["optimization_mode"])
        )
        dlp_action = (
            req.dlp_action
            if req.dlp_action is not None
            else str(existing["dlp_action"])
        )
        max_lat = (
            req.max_latency_ms
            if req.max_latency_ms is not None
            else int(existing["max_latency_ms"])
        )
        max_cost = (
            req.max_cost_per_1k_usd
            if req.max_cost_per_1k_usd is not None
            else float(existing["max_cost_per_1k_usd"])
        )
        candidates = (
            [c.model_dump() for c in req.candidates]
            if req.candidates is not None
            else list(existing["candidates"])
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
                "optimization_mode": mode,
                "dlp_action": dlp_action,
                "version": next_version,
                "candidates": candidates,
            },
        )
        now = _utc_now_iso()
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        updated = self.repo.update_policy(
            tenant_id=principal.tenant_id,
            policy_id=policy_id,
            expected_version=req.expected_version,
            updated_fields={
                "name": name,
                "optimization_mode": mode,
                "dlp_action": dlp_action,
                "max_latency_ms": max_lat,
                "max_cost_per_1k_usd": max_cost,
                "candidates_json": json.dumps(
                    candidates, sort_keys=True, separators=(",", ":")
                ),
                "status": status,
                "version": next_version,
                "policy_seal_sha256": seal,
                "degraded_fallback_used": int(degraded),
                "server_latency_ms": latency_ms,
                "updated_by": principal.actor_id,
                "updated_at": now,
            },
            ledger_entry={
                "ledger_id": f"led-{uuid.uuid4().hex[:12]}",
                "tenant_id": principal.tenant_id,
                "policy_id": policy_id,
                "actor_id": principal.actor_id,
                "action": "UPDATE_ROUTER_POLICY",
                "selected_model": candidates[0]["model_id"],
                "dlp_blocked": 0,
                "server_latency_ms": latency_ms,
                "seal_sha256": seal,
                "recorded_at": now,
            },
        )
        if updated is None:
            return None, "VERSION_CONFLICT"
        return updated, None

    def dispatch(
        self, principal: AuthenticatedPrincipal, req: RouteDispatchRequest
    ) -> tuple[dict[str, Any] | None, str | None]:
        started = time.perf_counter()
        policy = self.repo.get_policy(principal.tenant_id, req.policy_id)
        if policy is None:
            return None, "NOT_FOUND"

        scrubbed_prompt, findings = scan_dlp(req.prompt_text)
        dlp_triggered = len(findings) > 0
        dlp_blocked = dlp_triggered and policy["dlp_action"] == "block"
        degraded = self.is_tenant_degraded(principal.tenant_id)
        mode: OptimizationMode = policy["optimization_mode"]
        selected, used_fallback = select_pareto_model(
            candidates=policy["candidates"],
            mode=mode,
            max_latency_ms=int(policy["max_latency_ms"]),
            max_cost_per_1k_usd=float(policy["max_cost_per_1k_usd"]),
            degraded=degraded,
        )
        trace_id = f"trc-{uuid.uuid4().hex[:12]}"
        now = _utc_now_iso()
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        trace_seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "trace_id": trace_id,
                "tenant_id": principal.tenant_id,
                "policy_id": policy["id"],
                "selected_model": selected["model_id"],
                "dlp_triggered": dlp_triggered,
                "findings": findings,
                "dlp_blocked": dlp_blocked,
            },
        )
        self.repo.record_trace(
            trace={
                "trace_id": trace_id,
                "tenant_id": principal.tenant_id,
                "policy_id": policy["id"],
                "selected_model": selected["model_id"],
                "dlp_triggered": int(dlp_triggered),
                "dlp_findings_json": json.dumps(findings, separators=(",", ":")),
                "trace_seal_sha256": trace_seal,
                "server_latency_ms": latency_ms,
                "created_at": now,
            },
            ledger_entry={
                "ledger_id": f"led-{uuid.uuid4().hex[:12]}",
                "tenant_id": principal.tenant_id,
                "policy_id": policy["id"],
                "actor_id": principal.actor_id,
                "action": "DISPATCH_DLP_BLOCKED" if dlp_blocked else "DISPATCH_ROUTED",
                "selected_model": selected["model_id"],
                "dlp_blocked": int(dlp_blocked),
                "server_latency_ms": latency_ms,
                "seal_sha256": trace_seal,
                "recorded_at": now,
            },
        )
        if dlp_blocked:
            return (
                {
                    "trace_id": trace_id,
                    "dlp_blocked": True,
                    "dlp_findings": findings,
                    "trace_seal_sha256": trace_seal,
                    "server_latency_ms": latency_ms,
                },
                "DLP_BLOCKED",
            )
        return (
            {
                "trace_id": trace_id,
                "policy_id": policy["id"],
                "tenant_id": principal.tenant_id,
                "selected_model": selected["model_id"],
                "provider": selected["provider"],
                "sanitized_prompt": scrubbed_prompt,
                "dlp_triggered": dlp_triggered,
                "dlp_findings": findings,
                "degraded_fallback_used": used_fallback,
                "trace_seal_sha256": trace_seal,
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
                "action": "DELETE_ROUTER_POLICY",
                "selected_model": "none",
                "dlp_blocked": 0,
                "server_latency_ms": latency_ms,
                "seal_sha256": str(existing["policy_seal_sha256"]),
                "recorded_at": now,
            },
        )


def create_ai_router_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Build the FastAPI v2 application for R27-F10 wired through LiveCallAuthGuard."""
    service = AIRouterDLPService(db_path=db_path, seal_secret=seal_secret)
    app = FastAPI(
        title="Live Call R27-F10 R38 Unified AI Router & DLP Guardrails",
        version="2.0.0",
    )
    app.state.service = service
    app.state.auth_guard = auth_guard

    def _authenticate(request: Request, tier: RoleTier) -> AuthenticatedPrincipal:
        return auth_guard.authenticate_and_authorize(
            request.headers, required_tier=tier, cookies=request.cookies
        )

    def _err(
        status_code: int,
        code: str,
        message: str,
        correlation_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status_code,
            content={
                "code": code,
                "message": message,
                "retryable": False,
                "degraded_fallback_used": False,
                "correlation_id": correlation_id,
                "details": details or {},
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
        payload: RouterPolicyCreateRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        created = service.create(principal, payload)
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
                404, "POLICY_NOT_FOUND", "AI router policy not found", x_correlation_id
            )
        return JSONResponse(
            status_code=200,
            content={**item, "seal_verified": service.verify_seal(item)},
            headers={"Cache-Control": "no-store"},
        )

    @app.patch(f"{API_BASE_PATH}/policies/{{policy_id}}")
    def update_policy(
        policy_id: str,
        payload: RouterPolicyUpdateRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        updated, err_code = service.update(principal, policy_id, payload)
        if err_code == "NOT_FOUND":
            return _err(
                404, "POLICY_NOT_FOUND", "AI router policy not found", x_correlation_id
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
        if not service.delete(principal, policy_id):
            return _err(
                404, "POLICY_NOT_FOUND", "AI router policy not found", x_correlation_id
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

    @app.post(f"{API_BASE_PATH}/dispatch")
    def dispatch(
        payload: RouteDispatchRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        result, err_code = service.dispatch(principal, payload)
        if err_code == "NOT_FOUND":
            return _err(
                404, "POLICY_NOT_FOUND", "AI router policy not found", x_correlation_id
            )
        if err_code == "DLP_BLOCKED" and result is not None:
            return _err(
                422,
                "DLP_GUARDRAIL_BLOCKED",
                "Prompt blocked by tenant DLP guardrail policy.",
                x_correlation_id,
                details=result,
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
    def stream_ai_router_events(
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
        html_doc = render_ai_router_console(
            tenant_id=principal.tenant_id,
            state=ui_state,
            policies=items,
            error_message="Simulated R38 router outage" if ui_state == "error" else "",
        )
        return HTMLResponse(
            content=html_doc, status_code=200, headers={"Cache-Control": "no-store"}
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F10",
        api_base="/api/v2/live_call/r38-unified-ai-router-dlp-guardrails",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=service._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
