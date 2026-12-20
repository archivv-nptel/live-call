"""R27-F07: 100% 4-layer production Multi-Region Edge TURN/SFU Routing service."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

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

from .ui import render_edge_routing_console

FEATURE_ID = "R27-F07"
API_BASE_PATH = "/api/v2/live_call/multi-region-edge-turn-sfu-routing"
UI_BASE_PATH = "/ui/r27-f07"
CLOUDEVENT_TYPE = "com.sonora.r27.multi_region_edge_turn_sfu_routing.v1"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f07_edge_nodes.sql"
)

EdgeNodeStatus = Literal["active", "cooldown", "draining", "degraded"]

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)
_BLOCKED_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_METADATA_IPV4 = ipaddress.ip_address("169.254.169.254")


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _compute_sha256(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _is_public_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_public_ip(ip.ipv4_mapped)
    if ip == _METADATA_IPV4:
        return False
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return False
    return bool(
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def validate_edge_uri(
    uri: str,
    *,
    allowed_schemes: frozenset[str] = frozenset({"turn", "turns", "wss"}),
    field_name: str = "uri",
) -> str:
    """Validate TURN/SFU URI with strict SSRF protection against private/loopback/metadata hosts."""
    cleaned = uri.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError(f"SSRF_URI_REJECTED: {field_name} must not contain whitespace")

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in allowed_schemes:
        allowed_list = ", ".join(sorted(allowed_schemes))
        raise ValueError(
            f"SSRF_URI_REJECTED: {field_name} scheme '{scheme}' not in allowed schemes ({allowed_list})"
        )

    # Support RFC 7065 TURN URIs (turn:host:port) as well as authority URIs (turn://host:port)
    if scheme in {"turn", "turns"} and not parsed.netloc and parsed.path:
        authority_candidate = parsed.path.split("/", 1)[0]
        reparsed = urlsplit(f"{scheme}://{authority_candidate}")
        host = reparsed.hostname
        if reparsed.username is not None or reparsed.password is not None:
            raise ValueError(
                f"SSRF_URI_REJECTED: {field_name} must not embed credentials"
            )
        try:
            _ = reparsed.port
        except ValueError as exc:
            raise ValueError(
                f"SSRF_URI_REJECTED: {field_name} has invalid port"
            ) from exc
    else:
        if not parsed.netloc:
            raise ValueError(f"SSRF_URI_REJECTED: {field_name} missing host")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError(
                f"SSRF_URI_REJECTED: {field_name} must not embed credentials"
            )
        host = parsed.hostname
        try:
            _ = parsed.port
        except ValueError as exc:
            raise ValueError(
                f"SSRF_URI_REJECTED: {field_name} has invalid port"
            ) from exc

    if not host:
        raise ValueError(f"SSRF_URI_REJECTED: {field_name} missing hostname")

    normalized_host = host.rstrip(".").lower()
    if not normalized_host:
        raise ValueError(f"SSRF_URI_REJECTED: {field_name} empty hostname")

    if normalized_host in _BLOCKED_HOSTNAMES or normalized_host.endswith(
        _BLOCKED_SUFFIXES
    ):
        raise ValueError(
            f"SSRF_URI_REJECTED: {field_name} targets blocked internal or metadata host"
        )

    try:
        ip_obj = ipaddress.ip_address(normalized_host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if not _is_public_ip(ip_obj):
            raise ValueError(
                f"SSRF_URI_REJECTED: {field_name} targets non-public IP address"
            )
        return cleaned

    labels = normalized_host.split(".")
    if len(labels) < 2 or any(not _DNS_LABEL_RE.match(label) for label in labels):
        raise ValueError(
            f"SSRF_URI_REJECTED: {field_name} must reference a valid public FQDN or public IP"
        )
    if labels[-1].isdigit():
        raise ValueError(
            f"SSRF_URI_REJECTED: {field_name} has invalid numeric top-level domain"
        )

    return cleaned


class EdgeNodeCreateRequest(BaseModel):
    region: str = Field(min_length=2, max_length=64)
    turn_uri: str = Field(min_length=6, max_length=512)
    sfu_uri: str = Field(min_length=6, max_length=512)
    capacity_pct: float = Field(default=10.0, ge=0.0, le=100.0)
    rtt_ms: float = Field(default=25.0, ge=0.1, le=10000.0)
    cooldown_until_epoch: float = Field(default=0.0, ge=0.0)
    status: EdgeNodeStatus = "active"


class EdgeNodeUpdateRequest(BaseModel):
    expected_version: int = Field(ge=1)
    region: str | None = Field(default=None, min_length=2, max_length=64)
    turn_uri: str | None = Field(default=None, min_length=6, max_length=512)
    sfu_uri: str | None = Field(default=None, min_length=6, max_length=512)
    capacity_pct: float | None = Field(default=None, ge=0.0, le=100.0)
    rtt_ms: float | None = Field(default=None, ge=0.1, le=10000.0)
    cooldown_until_epoch: float | None = Field(default=None, ge=0.0)
    status: EdgeNodeStatus | None = None


class RouteSelectionRequest(BaseModel):
    call_session_id: str = Field(min_length=3, max_length=128)
    caller_region: str = Field(min_length=2, max_length=64)
    max_capacity_pct: float = Field(default=95.0, ge=1.0, le=100.0)


class EdgeRoutingRepository:
    """SQLite WAL-backed durable persistence layer for R27-F07."""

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

    def get_idempotency_record(
        self, tenant_id: str, endpoint: str, idempotency_key: str
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT request_sha256, status_code, response_json, created_at
                FROM live_call_core_f07_idempotency_keys
                WHERE tenant_id = ? AND endpoint = ? AND idempotency_key = ?
                """,
                (tenant_id, endpoint, idempotency_key),
            ).fetchone()
        return dict(row) if row is not None else None

    def save_idempotency_record(
        self,
        *,
        tenant_id: str,
        endpoint: str,
        idempotency_key: str,
        request_sha256: str,
        status_code: int,
        response_payload: dict[str, Any],
        created_at: str,
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO live_call_core_f07_idempotency_keys (
                    tenant_id, endpoint, idempotency_key, request_sha256,
                    status_code, response_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    endpoint,
                    idempotency_key,
                    request_sha256,
                    status_code,
                    json.dumps(response_payload, sort_keys=True, separators=(",", ":")),
                    created_at,
                ),
            )
            conn.commit()

    def create_node(
        self,
        *,
        record: dict[str, Any],
        ledger_entry: dict[str, Any],
    ) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_core_f07_edge_nodes (
                    id, tenant_id, version, region, turn_uri, sfu_uri,
                    capacity_pct, rtt_ms, cooldown_until_epoch, status,
                    node_seal_sha256, degraded_fallback_used, server_latency_ms,
                    created_by, updated_by, created_at, updated_at
                ) VALUES (
                    :id, :tenant_id, :version, :region, :turn_uri, :sfu_uri,
                    :capacity_pct, :rtt_ms, :cooldown_until_epoch, :status,
                    :node_seal_sha256, :degraded_fallback_used, :server_latency_ms,
                    :created_by, :updated_by, :created_at, :updated_at
                )
                """,
                record,
            )
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
        return self._hydrate_node(record)

    def get_node(self, tenant_id: str, node_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_core_f07_edge_nodes
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, node_id),
            ).fetchone()
        return self._hydrate_node(dict(row)) if row is not None else None

    def list_nodes(
        self, tenant_id: str, *, limit: int = 50, offset: int = 0
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_core_f07_edge_nodes
                WHERE tenant_id = ?
                ORDER BY region ASC, id ASC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, limit, offset),
            ).fetchall()
        return [self._hydrate_node(dict(r)) for r in rows]

    def list_all_nodes(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_core_f07_edge_nodes
                WHERE tenant_id = ?
                ORDER BY id ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._hydrate_node(dict(r)) for r in rows]

    def update_node(
        self,
        *,
        tenant_id: str,
        node_id: str,
        expected_version: int,
        updated_fields: dict[str, Any],
        ledger_entry: dict[str, Any],
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE live_call_core_f07_edge_nodes
                SET version = :version,
                    region = :region,
                    turn_uri = :turn_uri,
                    sfu_uri = :sfu_uri,
                    capacity_pct = :capacity_pct,
                    rtt_ms = :rtt_ms,
                    cooldown_until_epoch = :cooldown_until_epoch,
                    status = :status,
                    node_seal_sha256 = :node_seal_sha256,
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
                    "id": node_id,
                    "expected_version": expected_version,
                },
            )
            if cursor.rowcount == 0:
                conn.rollback()
                return None
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
        return self.get_node(tenant_id, node_id)

    def delete_node(
        self,
        *,
        tenant_id: str,
        node_id: str,
        ledger_entry: dict[str, Any],
    ) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                DELETE FROM live_call_core_f07_edge_nodes
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, node_id),
            )
            if cursor.rowcount == 0:
                conn.rollback()
                return False
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
            return True

    def record_route_decision(
        self,
        *,
        decision: dict[str, Any],
        ledger_entry: dict[str, Any],
    ) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_core_f07_route_decisions (
                    decision_id, tenant_id, node_id, call_session_id,
                    caller_region, selected_region, route_score,
                    route_attestation_sha256, degraded_fallback_used,
                    server_latency_ms, decided_by, decided_at
                ) VALUES (
                    :decision_id, :tenant_id, :node_id, :call_session_id,
                    :caller_region, :selected_region, :route_score,
                    :route_attestation_sha256, :degraded_fallback_used,
                    :server_latency_ms, :decided_by, :decided_at
                )
                """,
                decision,
            )
            self._insert_ledger(conn, ledger_entry)
            conn.commit()
        return decision

    def count_route_decisions(self, tenant_id: str, node_id: str) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM live_call_core_f07_route_decisions
                WHERE tenant_id = ? AND node_id = ?
                """,
                (tenant_id, node_id),
            ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def list_ledger(self, tenant_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_core_f07_usage_ledger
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
            INSERT INTO live_call_core_f07_usage_ledger (
                ledger_id, tenant_id, node_id, actor_id, action,
                region, server_latency_ms, seal_sha256, recorded_at
            ) VALUES (
                :ledger_id, :tenant_id, :node_id, :actor_id, :action,
                :region, :server_latency_ms, :seal_sha256, :recorded_at
            )
            """,
            entry,
        )

    @staticmethod
    def _hydrate_node(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "version": int(row["version"]),
            "region": str(row["region"]),
            "turn_uri": str(row["turn_uri"]),
            "sfu_uri": str(row["sfu_uri"]),
            "capacity_pct": float(row["capacity_pct"]),
            "rtt_ms": float(row["rtt_ms"]),
            "cooldown_until_epoch": float(row["cooldown_until_epoch"]),
            "status": str(row["status"]),
            "node_seal_sha256": str(row["node_seal_sha256"]),
            "degraded_fallback_used": bool(row["degraded_fallback_used"]),
            "server_latency_ms": float(row["server_latency_ms"]),
            "created_by": str(row["created_by"]),
            "updated_by": str(row["updated_by"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }


class EdgeRoutingService:
    """Domain orchestrator for R27-F07 with cooldown circuit breaker, HMAC sealing, and degraded-mode isolation."""

    def __init__(
        self,
        *,
        db_path: str | Path,
        seal_secret: str | bytes | None = None,
        wall_clock: Callable[[], float] | None = None,
    ) -> None:
        self.repo = EdgeRoutingRepository(db_path)
        self._seal_secret: bytes = require_secret(
            "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
        )
        self._wall_clock: Callable[[], float] = wall_clock or time.time
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(db_path),
            feature_id="R27-F07",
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

    def _compute_node_seal(self, payload: dict[str, Any]) -> str:
        return _compute_hmac_seal(
            self._seal_secret,
            {
                "id": payload["id"],
                "tenant_id": payload["tenant_id"],
                "version": int(payload["version"]),
                "region": payload["region"],
                "turn_uri": payload["turn_uri"],
                "sfu_uri": payload["sfu_uri"],
                "capacity_pct": round(float(payload["capacity_pct"]), 4),
                "rtt_ms": round(float(payload["rtt_ms"]), 4),
                "cooldown_until_epoch": round(
                    float(payload["cooldown_until_epoch"]), 3
                ),
                "status": payload["status"],
            },
        )

    def verify_node_seal(self, node: dict[str, Any]) -> bool:
        expected = self._compute_node_seal(node)
        return hmac.compare_digest(expected, str(node["node_seal_sha256"]))

    def _compute_route_attestation(self, payload: dict[str, Any]) -> str:
        return _compute_hmac_seal(
            self._seal_secret,
            {
                "decision_id": payload["decision_id"],
                "tenant_id": payload["tenant_id"],
                "node_id": payload["node_id"],
                "call_session_id": payload["call_session_id"],
                "caller_region": payload["caller_region"],
                "selected_region": payload["selected_region"],
                "turn_uri": payload["turn_uri"],
                "sfu_uri": payload["sfu_uri"],
                "route_score": round(float(payload["route_score"]), 4),
                "degraded_fallback_used": bool(payload["degraded_fallback_used"]),
            },
        )

    def verify_route_attestation(self, route_response: dict[str, Any]) -> bool:
        expected = self._compute_route_attestation(route_response)
        return hmac.compare_digest(
            expected, str(route_response["route_attestation_sha256"])
        )

    def create_node(
        self,
        principal: AuthenticatedPrincipal,
        req: EdgeNodeCreateRequest,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        turn_uri = validate_edge_uri(
            req.turn_uri,
            allowed_schemes=frozenset({"turn", "turns"}),
            field_name="turn_uri",
        )
        sfu_uri = validate_edge_uri(
            req.sfu_uri,
            allowed_schemes=frozenset({"wss"}),
            field_name="sfu_uri",
        )
        degraded = self.is_tenant_degraded(principal.tenant_id)
        node_id = f"edge-{uuid.uuid4().hex[:12]}"
        now = _utc_now_iso()
        status: EdgeNodeStatus = "degraded" if degraded else req.status
        seal_input: dict[str, Any] = {
            "id": node_id,
            "tenant_id": principal.tenant_id,
            "version": 1,
            "region": req.region,
            "turn_uri": turn_uri,
            "sfu_uri": sfu_uri,
            "capacity_pct": req.capacity_pct,
            "rtt_ms": req.rtt_ms,
            "cooldown_until_epoch": req.cooldown_until_epoch,
            "status": status,
        }
        seal = self._compute_node_seal(seal_input)
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        record = {
            **seal_input,
            "node_seal_sha256": seal,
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
            "node_id": node_id,
            "actor_id": principal.actor_id,
            "action": "CREATE_EDGE_NODE",
            "region": req.region,
            "server_latency_ms": latency_ms,
            "seal_sha256": seal,
            "recorded_at": now,
        }
        return self.repo.create_node(record=record, ledger_entry=ledger_entry)

    def update_node(
        self,
        principal: AuthenticatedPrincipal,
        node_id: str,
        req: EdgeNodeUpdateRequest,
    ) -> tuple[dict[str, Any] | None, str | None]:
        started = time.perf_counter()
        existing = self.repo.get_node(principal.tenant_id, node_id)
        if existing is None:
            return None, "NOT_FOUND"
        if int(existing["version"]) != req.expected_version:
            return None, "VERSION_CONFLICT"

        region = req.region if req.region is not None else str(existing["region"])
        turn_uri = (
            validate_edge_uri(
                req.turn_uri,
                allowed_schemes=frozenset({"turn", "turns"}),
                field_name="turn_uri",
            )
            if req.turn_uri is not None
            else str(existing["turn_uri"])
        )
        sfu_uri = (
            validate_edge_uri(
                req.sfu_uri,
                allowed_schemes=frozenset({"wss"}),
                field_name="sfu_uri",
            )
            if req.sfu_uri is not None
            else str(existing["sfu_uri"])
        )
        capacity_pct = (
            req.capacity_pct
            if req.capacity_pct is not None
            else float(existing["capacity_pct"])
        )
        rtt_ms = req.rtt_ms if req.rtt_ms is not None else float(existing["rtt_ms"])
        cooldown_until_epoch = (
            req.cooldown_until_epoch
            if req.cooldown_until_epoch is not None
            else float(existing["cooldown_until_epoch"])
        )
        degraded = self.is_tenant_degraded(principal.tenant_id)
        status = (
            req.status
            if req.status is not None
            else ("degraded" if degraded else str(existing["status"]))
        )
        next_version = int(existing["version"]) + 1

        seal_input: dict[str, Any] = {
            "id": node_id,
            "tenant_id": principal.tenant_id,
            "version": next_version,
            "region": region,
            "turn_uri": turn_uri,
            "sfu_uri": sfu_uri,
            "capacity_pct": capacity_pct,
            "rtt_ms": rtt_ms,
            "cooldown_until_epoch": cooldown_until_epoch,
            "status": status,
        }
        seal = self._compute_node_seal(seal_input)
        now = _utc_now_iso()
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)

        updated = self.repo.update_node(
            tenant_id=principal.tenant_id,
            node_id=node_id,
            expected_version=req.expected_version,
            updated_fields={
                "version": next_version,
                "region": region,
                "turn_uri": turn_uri,
                "sfu_uri": sfu_uri,
                "capacity_pct": capacity_pct,
                "rtt_ms": rtt_ms,
                "cooldown_until_epoch": cooldown_until_epoch,
                "status": status,
                "node_seal_sha256": seal,
                "degraded_fallback_used": int(degraded),
                "server_latency_ms": latency_ms,
                "updated_by": principal.actor_id,
                "updated_at": now,
            },
            ledger_entry={
                "ledger_id": f"led-{uuid.uuid4().hex[:12]}",
                "tenant_id": principal.tenant_id,
                "node_id": node_id,
                "actor_id": principal.actor_id,
                "action": "UPDATE_EDGE_NODE",
                "region": region,
                "server_latency_ms": latency_ms,
                "seal_sha256": seal,
                "recorded_at": now,
            },
        )
        if updated is None:
            return None, "VERSION_CONFLICT"
        return updated, None

    def delete_node(
        self,
        principal: AuthenticatedPrincipal,
        node_id: str,
    ) -> tuple[bool, str | None]:
        started = time.perf_counter()
        existing = self.repo.get_node(principal.tenant_id, node_id)
        if existing is None:
            return False, "NOT_FOUND"
        now = _utc_now_iso()
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        deleted = self.repo.delete_node(
            tenant_id=principal.tenant_id,
            node_id=node_id,
            ledger_entry={
                "ledger_id": f"led-{uuid.uuid4().hex[:12]}",
                "tenant_id": principal.tenant_id,
                "node_id": node_id,
                "actor_id": principal.actor_id,
                "action": "DELETE_EDGE_NODE",
                "region": str(existing["region"]),
                "server_latency_ms": latency_ms,
                "seal_sha256": str(existing["node_seal_sha256"]),
                "recorded_at": now,
            },
        )
        if not deleted:
            return False, "NOT_FOUND"
        return True, None

    def select_route(
        self,
        principal: AuthenticatedPrincipal,
        req: RouteSelectionRequest,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Deterministically pick lowest weighted RTT/capacity node, skipping active cooldown nodes."""
        started = time.perf_counter()
        now_epoch = self._wall_clock()
        all_nodes = self.repo.list_all_nodes(principal.tenant_id)
        degraded = self.is_tenant_degraded(principal.tenant_id)

        eligible: list[tuple[float, str, dict[str, Any]]] = []
        skipped_cooldown_ids: list[str] = []
        for node in all_nodes:
            if (
                float(node["cooldown_until_epoch"]) > now_epoch
                or node["status"] == "cooldown"
            ):
                skipped_cooldown_ids.append(str(node["id"]))
                continue
            if node["status"] == "draining":
                continue
            if float(node["capacity_pct"]) > req.max_capacity_pct:
                continue
            score = round(
                float(node["rtt_ms"]) * 0.7 + float(node["capacity_pct"]) * 0.3, 4
            )
            eligible.append((score, str(node["id"]), node))

        if not eligible:
            return None, "NO_ELIGIBLE_EDGE_NODES"

        eligible.sort(key=lambda item: (item[0], item[1]))
        best_score, _, selected = eligible[0]
        decision_id = f"rte-{uuid.uuid4().hex[:12]}"
        now = _utc_now_iso()

        attestation_payload: dict[str, Any] = {
            "decision_id": decision_id,
            "tenant_id": principal.tenant_id,
            "node_id": selected["id"],
            "call_session_id": req.call_session_id,
            "caller_region": req.caller_region,
            "selected_region": selected["region"],
            "turn_uri": selected["turn_uri"],
            "sfu_uri": selected["sfu_uri"],
            "route_score": best_score,
            "degraded_fallback_used": degraded,
        }
        attestation_sha256 = self._compute_route_attestation(attestation_payload)
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)

        self.repo.record_route_decision(
            decision={
                "decision_id": decision_id,
                "tenant_id": principal.tenant_id,
                "node_id": selected["id"],
                "call_session_id": req.call_session_id,
                "caller_region": req.caller_region,
                "selected_region": selected["region"],
                "route_score": best_score,
                "route_attestation_sha256": attestation_sha256,
                "degraded_fallback_used": int(degraded),
                "server_latency_ms": latency_ms,
                "decided_by": principal.actor_id,
                "decided_at": now,
            },
            ledger_entry={
                "ledger_id": f"led-{uuid.uuid4().hex[:12]}",
                "tenant_id": principal.tenant_id,
                "node_id": selected["id"],
                "actor_id": principal.actor_id,
                "action": "SELECT_EDGE_ROUTE",
                "region": str(selected["region"]),
                "server_latency_ms": latency_ms,
                "seal_sha256": attestation_sha256,
                "recorded_at": now,
            },
        )
        return (
            {
                "decision_id": decision_id,
                "tenant_id": principal.tenant_id,
                "node_id": selected["id"],
                "call_session_id": req.call_session_id,
                "caller_region": req.caller_region,
                "selected_region": selected["region"],
                "turn_uri": selected["turn_uri"],
                "sfu_uri": selected["sfu_uri"],
                "route_score": best_score,
                "skipped_cooldown_node_ids": sorted(skipped_cooldown_ids),
                "route_attestation_sha256": attestation_sha256,
                "degraded_fallback_used": degraded,
                "server_latency_ms": latency_ms,
                "decided_at": now,
            },
            None,
        )


def create_edge_routing_app(
    *,
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard,
    seal_secret: str | bytes | None = None,
    wall_clock: Callable[[], float] | None = None,
) -> FastAPI:
    """Build the FastAPI v2 application for R27-F07 wired through LiveCallAuthGuard."""
    service = EdgeRoutingService(
        db_path=db_path, seal_secret=seal_secret, wall_clock=wall_clock
    )
    app = FastAPI(
        title="Live Call R27-F07 Multi-Region Edge TURN/SFU Routing", version="2.0.0"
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
                "retryable": False,
                "degraded_fallback_used": False,
                "correlation_id": correlation_id,
                "details": {},
            },
            headers={"Cache-Control": "no-store"},
        )

    def _check_idempotency(
        *,
        tenant_id: str,
        endpoint: str,
        idempotency_key: str,
        payload_dict: dict[str, Any],
        correlation_id: str,
    ) -> tuple[str | None, JSONResponse | None]:
        cleaned_key = idempotency_key.strip()
        if not cleaned_key:
            return None, None
        req_hash = _compute_sha256(
            json.dumps(payload_dict, sort_keys=True, separators=(",", ":"))
        )
        existing = service.repo.get_idempotency_record(tenant_id, endpoint, cleaned_key)
        if existing is None:
            return req_hash, None
        if str(existing["request_sha256"]) != req_hash:
            return (
                req_hash,
                _err(
                    409,
                    "IDEMPOTENCY_KEY_CONFLICT",
                    "Idempotency-Key already used with a different request payload.",
                    correlation_id,
                ),
            )
        replayed = json.loads(str(existing["response_json"]))
        return (
            req_hash,
            JSONResponse(
                status_code=int(existing["status_code"]),
                content=replayed,
                headers={
                    "Cache-Control": "no-store",
                    "X-Idempotent-Replay": "true",
                },
            ),
        )

    @app.get(f"{API_BASE_PATH}/health")
    def health(
        request: Request,
        x_correlation_id: str = Header(default=""),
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

    @app.get(f"{API_BASE_PATH}/stream", response_model=None)
    def stream_events(
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> StreamingResponse | JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        degraded = service.is_tenant_degraded(principal.tenant_id)
        nodes = service.repo.list_nodes(principal.tenant_id, limit=50, offset=0)
        event = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=f"tenant/{principal.tenant_id}/topology",
            tenant_id=principal.tenant_id,
            data={
                "feature_id": FEATURE_ID,
                "degraded_mode": degraded,
                "node_count": len(nodes),
                "status": "degraded" if degraded else "healthy",
            },
        )

        def _event_stream() -> Iterator[str]:
            payload_json = json.dumps(event, sort_keys=True, separators=(",", ":"))
            yield f"event: {CLOUDEVENT_TYPE}\ndata: {payload_json}\n\n"

        return StreamingResponse(
            _event_stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/nodes", status_code=201)
    def create_node(
        payload: EdgeNodeCreateRequest,
        request: Request,
        idempotency_key: str = Header(default="", alias="Idempotency-Key"),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)

        req_hash, cached_resp = _check_idempotency(
            tenant_id=principal.tenant_id,
            endpoint="POST:/nodes",
            idempotency_key=idempotency_key,
            payload_dict=payload.model_dump(mode="json"),
            correlation_id=x_correlation_id,
        )
        if cached_resp is not None:
            return cached_resp

        try:
            created = service.create_node(principal, payload)
        except ValueError as exc:
            return _err(422, "VALIDATION_ERROR", str(exc), x_correlation_id)

        response_body: dict[str, Any] = {
            **created,
            "cloudevent": build_cloudevent(
                event_type=CLOUDEVENT_TYPE,
                source=API_BASE_PATH,
                subject=f"edge-node/{created['id']}",
                tenant_id=principal.tenant_id,
                data={
                    "action": "CREATE_EDGE_NODE",
                    "node_id": created["id"],
                    "region": created["region"],
                    "status": created["status"],
                    "version": created["version"],
                    "node_seal_sha256": created["node_seal_sha256"],
                },
            ),
        }

        cleaned_key = idempotency_key.strip()
        if cleaned_key and req_hash is not None:
            service.repo.save_idempotency_record(
                tenant_id=principal.tenant_id,
                endpoint="POST:/nodes",
                idempotency_key=cleaned_key,
                request_sha256=req_hash,
                status_code=201,
                response_payload=response_body,
                created_at=_utc_now_iso(),
            )
        return JSONResponse(
            status_code=201,
            content=response_body,
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/nodes")
    def list_nodes(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        items = service.repo.list_nodes(principal.tenant_id, limit=limit, offset=offset)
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

    @app.get(f"{API_BASE_PATH}/nodes/{{node_id}}")
    def get_node(
        node_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        item = service.repo.get_node(principal.tenant_id, node_id)
        if item is None:
            return _err(
                404, "EDGE_NODE_NOT_FOUND", "Edge node not found", x_correlation_id
            )
        return JSONResponse(
            status_code=200,
            content={
                **item,
                "seal_verified": service.verify_node_seal(item),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.patch(f"{API_BASE_PATH}/nodes/{{node_id}}")
    def update_node(
        node_id: str,
        payload: EdgeNodeUpdateRequest,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        try:
            updated, err_code = service.update_node(principal, node_id, payload)
        except ValueError as exc:
            return _err(422, "VALIDATION_ERROR", str(exc), x_correlation_id)
        if err_code == "NOT_FOUND":
            return _err(
                404, "EDGE_NODE_NOT_FOUND", "Edge node not found", x_correlation_id
            )
        if err_code == "VERSION_CONFLICT" or updated is None:
            return _err(
                409,
                "OPTIMISTIC_LOCK_CONFLICT",
                "Edge node version mismatch; refresh and retry.",
                x_correlation_id,
            )
        response_body: dict[str, Any] = {
            **updated,
            "cloudevent": build_cloudevent(
                event_type=CLOUDEVENT_TYPE,
                source=API_BASE_PATH,
                subject=f"edge-node/{updated['id']}",
                tenant_id=principal.tenant_id,
                data={
                    "action": "UPDATE_EDGE_NODE",
                    "node_id": updated["id"],
                    "region": updated["region"],
                    "status": updated["status"],
                    "version": updated["version"],
                    "node_seal_sha256": updated["node_seal_sha256"],
                },
            ),
        }
        return JSONResponse(
            status_code=200,
            content=response_body,
            headers={"Cache-Control": "no-store"},
        )

    @app.delete(f"{API_BASE_PATH}/nodes/{{node_id}}")
    def delete_node(
        node_id: str,
        request: Request,
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.ADMIN)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)
        deleted, err_code = service.delete_node(principal, node_id)
        if err_code == "NOT_FOUND":
            return _err(
                404, "EDGE_NODE_NOT_FOUND", "Edge node not found", x_correlation_id
            )
        return JSONResponse(
            status_code=200,
            content={
                "deleted": deleted,
                "id": node_id,
                "tenant_id": principal.tenant_id,
                "cloudevent": build_cloudevent(
                    event_type=CLOUDEVENT_TYPE,
                    source=API_BASE_PATH,
                    subject=f"edge-node/{node_id}",
                    tenant_id=principal.tenant_id,
                    data={
                        "action": "DELETE_EDGE_NODE",
                        "node_id": node_id,
                        "deleted": deleted,
                    },
                ),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/route")
    def select_route(
        payload: RouteSelectionRequest,
        request: Request,
        idempotency_key: str = Header(default="", alias="Idempotency-Key"),
        x_correlation_id: str = Header(default=""),
    ) -> JSONResponse:
        try:
            principal = _authenticate(request, RoleTier.EDITOR)
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=x_correlation_id)

        req_hash, cached_resp = _check_idempotency(
            tenant_id=principal.tenant_id,
            endpoint="POST:/route",
            idempotency_key=idempotency_key,
            payload_dict=payload.model_dump(mode="json"),
            correlation_id=x_correlation_id,
        )
        if cached_resp is not None:
            return cached_resp

        decision, err_code = service.select_route(principal, payload)
        if err_code == "NO_ELIGIBLE_EDGE_NODES" or decision is None:
            return _err(
                503,
                "NO_ELIGIBLE_EDGE_NODES",
                "No healthy edge TURN/SFU nodes available outside cooldown.",
                x_correlation_id,
            )

        response_body: dict[str, Any] = {
            **decision,
            "cloudevent": build_cloudevent(
                event_type=CLOUDEVENT_TYPE,
                source=API_BASE_PATH,
                subject=f"route-decision/{decision['decision_id']}",
                tenant_id=principal.tenant_id,
                data={
                    "action": "SELECT_EDGE_ROUTE",
                    "decision_id": decision["decision_id"],
                    "node_id": decision["node_id"],
                    "call_session_id": decision["call_session_id"],
                    "selected_region": decision["selected_region"],
                    "route_score": decision["route_score"],
                    "route_attestation_sha256": decision["route_attestation_sha256"],
                },
            ),
        }

        cleaned_key = idempotency_key.strip()
        if cleaned_key and req_hash is not None:
            service.repo.save_idempotency_record(
                tenant_id=principal.tenant_id,
                endpoint="POST:/route",
                idempotency_key=cleaned_key,
                request_sha256=req_hash,
                status_code=200,
                response_payload=response_body,
                created_at=_utc_now_iso(),
            )
        return JSONResponse(
            status_code=200,
            content=response_body,
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def toggle_degraded_mode(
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
            content={
                "tenant_id": principal.tenant_id,
                "degraded_mode": active,
                "cloudevent": build_cloudevent(
                    event_type=CLOUDEVENT_TYPE,
                    source=API_BASE_PATH,
                    subject=f"tenant/{principal.tenant_id}/degraded-mode",
                    tenant_id=principal.tenant_id,
                    data={
                        "action": "TOGGLE_DEGRADED_MODE",
                        "degraded_mode": active,
                    },
                ),
            },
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
                "count": len(entries),
                "entries": paginate_items(entries, limit=limit, offset=offset)["items"],
                "limit": limit,
                "offset": offset,
                "total": len(entries),
                "has_more": (offset + limit) < len(entries),
            },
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
        items = service.repo.list_nodes(principal.tenant_id, limit=50, offset=0)
        if state_override in {"loading", "empty", "error", "active", "degraded"}:
            ui_state = state_override
        elif service.is_tenant_degraded(principal.tenant_id):
            ui_state = "degraded"
        elif not items:
            ui_state = "empty"
        else:
            ui_state = "active"
        html_doc = render_edge_routing_console(
            tenant_id=principal.tenant_id,
            state=ui_state,
            nodes=items,
            error_message="Simulated edge control-plane fault"
            if ui_state == "error"
            else "",
            api_base_path=API_BASE_PATH,
        )
        return HTMLResponse(
            content=html_doc,
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F07",
        api_base="/api/v2/live_call/multi-region-edge-turn-sfu-routing",
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=service._seal_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
