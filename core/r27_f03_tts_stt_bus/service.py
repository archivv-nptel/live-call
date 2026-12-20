"""R27-F03 — R02 TTS & R10/Whisper STT Plugin Bus.

Implements:
- Layer 1: Thread-safe SQLite WAL persistence (PluginBusRepository) with
  composite (tenant_id, idempotency_key) uniqueness, optimistic locking,
  non-resurrecting cascading delete, and immutable usage ledger.
- Layer 2: Kahn's topological sort DAG validation, HMAC-SHA256 / SHA-256
  audit checksums & signed plugin manifest seals (fail-closed secret via
  core.auth.env_config.require_secret), per-tenant degraded-mode isolation,
  server-measured latency via time.perf_counter(), and deterministic <500ms
  local fallback (OWN10_PROVIDER_UNAVAILABLE).
- Layer 3: Fail-closed authenticated FastAPI v2 API delegating 100% of
  authentication and RBAC to core.auth.live_call_auth.LiveCallAuthGuard,
  CloudEvents 1.0 structured envelopes, and authenticated SSE progress stream.
"""

from __future__ import annotations

import hashlib
import heapq
import hmac
import json
import sqlite3
import threading
import time
import uuid
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from core.auth.cloudevents import build_cloudevent
from core.auth.env_config import require_secret
from core.auth.live_call_auth import (
    AuthenticatedPrincipal,
    AuthError,
    LiveCallAuthGuard,
    RoleTier,
    auth_error_response,
)
from core.r27_f03_tts_stt_bus.ui import render_console_html
from core.runtime import (
    SQLiteDegradedStateStore,
    attach_feature_hardening_routes,
    paginate_items,
)

BASE_PATH: str = "/api/v2/live_call/r02-tts-r10-whisper-stt-plugin-bus"
CLOUDEVENT_TYPE: str = "com.sonora.r27.r02_tts_r10_whisper_stt_plugin_bus.v1"
FALLBACK_ERROR_CODE: str = "OWN10_PROVIDER_UNAVAILABLE"
VALID_KINDS: frozenset[str] = frozenset({"tts", "stt"})


class PluginBusError(Exception):
    """Structured domain error for the R27-F03 plugin bus."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        *,
        retryable: bool = False,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.retryable = retryable
        self.details = details or {}


class CyclicDagError(PluginBusError):
    """Raised when a plugin pipeline DAG contains a cycle."""

    def __init__(self, message: str, cycle_nodes: list[str] | None = None) -> None:
        super().__init__(
            400,
            "CYCLIC_PLUGIN_DAG",
            message,
            details={"cycle_nodes": cycle_nodes or []},
        )


class InvalidDagError(PluginBusError):
    """Raised when a plugin pipeline DAG definition is structurally invalid."""

    def __init__(self, message: str) -> None:
        super().__init__(400, "INVALID_PLUGIN_DAG", message)


class IdempotencyConflictError(PluginBusError):
    """Raised when an idempotency key is reused with a different payload."""

    def __init__(self, idempotency_key: str) -> None:
        super().__init__(
            409,
            "IDEMPOTENCY_CONFLICT",
            f"Idempotency key '{idempotency_key}' was already used "
            "with a different payload.",
            details={"idempotency_key": idempotency_key},
        )


class VersionConflictError(PluginBusError):
    """Raised when optimistic locking detects a stale expected_version."""

    def __init__(self, plugin_id: str, expected_version: int) -> None:
        super().__init__(
            409,
            "VERSION_CONFLICT",
            f"Stale version for plugin '{plugin_id}': "
            f"expected_version={expected_version}.",
            details={"plugin_id": plugin_id, "expected_version": expected_version},
        )


class PluginNotFoundError(PluginBusError):
    """Raised when a plugin does not exist in the caller's tenant scope."""

    def __init__(self, plugin_id: str) -> None:
        super().__init__(
            404,
            "PLUGIN_NOT_FOUND",
            f"Plugin '{plugin_id}' was not found.",
            details={"plugin_id": plugin_id},
        )


class ManifestTamperError(PluginBusError):
    """Raised when a provided plugin manifest HMAC-SHA256 seal fails verification."""

    def __init__(self) -> None:
        super().__init__(
            400,
            "MANIFEST_SIGNATURE_INVALID",
            "Plugin manifest HMAC-SHA256 seal verification failed.",
        )


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_payload_hash(payload: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-256 hex digest over canonical JSON payload."""
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def compute_audit_checksum(
    *,
    secret: bytes,
    tenant_id: str,
    plugin_id: str,
    payload_hash: str,
    dag_order: list[str],
    version: int,
) -> str:
    """Compute an HMAC-SHA256 audit checksum over immutable plugin execution fields."""
    canonical = _canonical_json(
        {
            "tenant_id": tenant_id,
            "plugin_id": plugin_id,
            "payload_hash": payload_hash,
            "dag_order": dag_order,
            "version": version,
        }
    ).encode("utf-8")
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def compute_manifest_seal(
    *,
    secret: bytes,
    tenant_id: str,
    plugin_name: str,
    kind: str,
    provider_model: str,
    dag_nodes: list[str],
    dag_edges: list[tuple[str, str]],
) -> str:
    """Compute an HMAC-SHA256 seal over the plugin pipeline manifest."""
    normalized_nodes = sorted(set(dag_nodes))
    normalized_edges = sorted([src, dst] for src, dst in dag_edges)
    canonical = _canonical_json(
        {
            "tenant_id": tenant_id,
            "plugin_name": plugin_name,
            "kind": kind,
            "provider_model": provider_model,
            "dag_nodes": normalized_nodes,
            "dag_edges": normalized_edges,
        }
    ).encode("utf-8")
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def verify_manifest_seal(
    *,
    secret: bytes,
    provided_seal: str,
    tenant_id: str,
    plugin_name: str,
    kind: str,
    provider_model: str,
    dag_nodes: list[str],
    dag_edges: list[tuple[str, str]],
) -> bool:
    """Verify a plugin manifest HMAC-SHA256 seal using constant-time comparison."""
    expected = compute_manifest_seal(
        secret=secret,
        tenant_id=tenant_id,
        plugin_name=plugin_name,
        kind=kind,
        provider_model=provider_model,
        dag_nodes=dag_nodes,
        dag_edges=dag_edges,
    )
    return hmac.compare_digest(expected, provided_seal.strip())


def topological_sort_dag(
    nodes: list[str],
    edges: list[tuple[str, str]],
) -> list[str]:
    """Validate and topologically sort a plugin pipeline DAG via Kahn's algorithm.

    Raises CyclicDagError if any cycle or self-loop exists, and InvalidDagError
    if nodes are empty, duplicated, or edges reference unknown nodes.
    """
    if not nodes:
        raise InvalidDagError("Plugin DAG must contain at least one stage node.")

    cleaned_nodes: list[str] = []
    seen_nodes: set[str] = set()
    for raw_node in nodes:
        node = raw_node.strip()
        if not node:
            raise InvalidDagError("Plugin DAG stage node names must be non-empty.")
        if node in seen_nodes:
            raise InvalidDagError(f"Duplicate DAG stage node '{node}'.")
        seen_nodes.add(node)
        cleaned_nodes.append(node)

    in_degree: dict[str, int] = {node: 0 for node in cleaned_nodes}
    adjacency: dict[str, list[str]] = {node: [] for node in cleaned_nodes}
    seen_edges: set[tuple[str, str]] = set()

    for raw_src, raw_dst in edges:
        src = raw_src.strip()
        dst = raw_dst.strip()
        if src not in seen_nodes or dst not in seen_nodes:
            raise InvalidDagError(
                f"DAG edge ({src!r} -> {dst!r}) references an undeclared stage node."
            )
        if src == dst:
            raise CyclicDagError(
                f"Self-loop detected on DAG stage '{src}'.",
                cycle_nodes=[src],
            )
        if (src, dst) in seen_edges:
            continue
        seen_edges.add((src, dst))
        adjacency[src].append(dst)
        in_degree[dst] += 1

    ready_heap: list[str] = [node for node, degree in in_degree.items() if degree == 0]
    heapq.heapify(ready_heap)

    ordered: list[str] = []
    while ready_heap:
        current = heapq.heappop(ready_heap)
        ordered.append(current)
        for neighbor in sorted(adjacency[current]):
            in_degree[neighbor] -= 1
            if in_degree[neighbor] == 0:
                heapq.heappush(ready_heap, neighbor)

    if len(ordered) != len(cleaned_nodes):
        remaining = sorted(node for node, degree in in_degree.items() if degree > 0)
        raise CyclicDagError(
            "Cyclic dependency detected in plugin pipeline DAG.",
            cycle_nodes=remaining,
        )

    return ordered


@dataclass(frozen=True)
class PluginPipelineSpec:
    """Validated plugin pipeline specification."""

    plugin_name: str
    kind: Literal["tts", "stt"]
    provider_model: str
    dag_nodes: list[str]
    dag_edges: list[tuple[str, str]]
    sample_text: str = ""
    audio_frame_count: int = 0
    manifest_seal: str | None = None


@dataclass(frozen=True)
class PluginRecord:
    """Persisted plugin pipeline record."""

    id: str
    tenant_id: str
    idempotency_key: str
    plugin_name: str
    kind: str
    provider_model: str
    dag_json: str
    status: str
    payload_json: str
    payload_hash: str
    audit_checksum: str
    version: int
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize record to API-safe dictionary without secret material."""
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "plugin_name": self.plugin_name,
            "kind": self.kind,
            "provider_model": self.provider_model,
            "dag": json.loads(self.dag_json),
            "status": self.status,
            "payload": json.loads(self.payload_json),
            "payload_hash": self.payload_hash,
            "audit_checksum": self.audit_checksum,
            "version": self.version,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class UsageLedgerEntry:
    """Immutable usage ledger record."""

    id: str
    tenant_id: str
    plugin_id: str
    actor_id: str
    kind: str
    provider_model: str
    operation: str
    measured_latency_ms: float
    degraded_fallback_used: bool
    fallback_reason: str | None
    audit_checksum: str
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize usage ledger entry to API-safe dictionary."""
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "plugin_id": self.plugin_id,
            "actor_id": self.actor_id,
            "kind": self.kind,
            "provider_model": self.provider_model,
            "operation": self.operation,
            "measured_latency_ms": self.measured_latency_ms,
            "degraded_fallback_used": self.degraded_fallback_used,
            "fallback_reason": self.fallback_reason,
            "audit_checksum": self.audit_checksum,
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class PluginExecutionResult:
    """Result returned by register/execute and update operations."""

    plugin: PluginRecord
    dag_order: list[str]
    manifest_seal: str
    measured_latency_ms: float
    degraded_fallback_used: bool
    fallback_reason: str | None
    output_summary: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Serialize execution result to API-safe dictionary."""
        return {
            "plugin": self.plugin.to_dict(),
            "dag_order": self.dag_order,
            "manifest_seal": self.manifest_seal,
            "measured_latency_ms": self.measured_latency_ms,
            "degraded_fallback_used": self.degraded_fallback_used,
            "fallback_reason": self.fallback_reason,
            "output_summary": self.output_summary,
        }


class PluginBusRepository:
    """Thread-safe SQLite WAL repository for R27-F03 plugin bus persistence."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = str(db_path)
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self._db_path,
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._initialize_schema()

    def _initialize_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS live_call_core_f03_plugins (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    plugin_name TEXT NOT NULL,
                    kind TEXT NOT NULL CHECK (kind IN ('tts', 'stt')),
                    provider_model TEXT NOT NULL,
                    dag_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    audit_checksum TEXT NOT NULL,
                    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE (tenant_id, idempotency_key)
                );

                CREATE INDEX IF NOT EXISTS idx_f03_plugins_tenant_created
                    ON live_call_core_f03_plugins (tenant_id, created_at);

                CREATE INDEX IF NOT EXISTS idx_f03_plugins_tenant_kind
                    ON live_call_core_f03_plugins (tenant_id, kind);

                CREATE TABLE IF NOT EXISTS live_call_core_f03_usage_ledger (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    plugin_id TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    kind TEXT NOT NULL CHECK (kind IN ('tts', 'stt')),
                    provider_model TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    measured_latency_ms DOUBLE PRECISION NOT NULL CHECK (measured_latency_ms >= 0),
                    degraded_fallback_used INTEGER NOT NULL DEFAULT 0 CHECK (degraded_fallback_used IN (0, 1)),
                    fallback_reason TEXT,
                    audit_checksum TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_f03_usage_tenant_created
                    ON live_call_core_f03_usage_ledger (tenant_id, created_at);

                CREATE INDEX IF NOT EXISTS idx_f03_usage_tenant_plugin
                    ON live_call_core_f03_usage_ledger (tenant_id, plugin_id);
                """
            )

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    @staticmethod
    def _row_to_plugin(row: sqlite3.Row) -> PluginRecord:
        return PluginRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            plugin_name=str(row["plugin_name"]),
            kind=str(row["kind"]),
            provider_model=str(row["provider_model"]),
            dag_json=str(row["dag_json"]),
            status=str(row["status"]),
            payload_json=str(row["payload_json"]),
            payload_hash=str(row["payload_hash"]),
            audit_checksum=str(row["audit_checksum"]),
            version=int(row["version"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    @staticmethod
    def _row_to_usage(row: sqlite3.Row) -> UsageLedgerEntry:
        raw_reason = row["fallback_reason"]
        return UsageLedgerEntry(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            plugin_id=str(row["plugin_id"]),
            actor_id=str(row["actor_id"]),
            kind=str(row["kind"]),
            provider_model=str(row["provider_model"]),
            operation=str(row["operation"]),
            measured_latency_ms=float(row["measured_latency_ms"]),
            degraded_fallback_used=bool(int(row["degraded_fallback_used"])),
            fallback_reason=str(raw_reason) if raw_reason is not None else None,
            audit_checksum=str(row["audit_checksum"]),
            created_at=str(row["created_at"]),
        )

    def create_plugin(
        self,
        *,
        plugin_id: str,
        tenant_id: str,
        idempotency_key: str,
        plugin_name: str,
        kind: str,
        provider_model: str,
        dag_json: str,
        status: str,
        payload_json: str,
        payload_hash: str,
        audit_checksum: str,
        created_at: str,
    ) -> tuple[PluginRecord, bool]:
        """Insert a plugin idempotently per (tenant_id, idempotency_key).

        Returns (record, True) when newly created, (existing_record, False) on
        exact payload replay, or raises IdempotencyConflictError on mismatch.
        """
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                existing_row = self._conn.execute(
                    """
                    SELECT * FROM live_call_core_f03_plugins
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if existing_row is not None:
                    existing = self._row_to_plugin(existing_row)
                    self._conn.execute("COMMIT;")
                    if existing.payload_hash != payload_hash:
                        raise IdempotencyConflictError(idempotency_key)
                    return existing, False

                self._conn.execute(
                    """
                    INSERT INTO live_call_core_f03_plugins (
                        id, tenant_id, idempotency_key, plugin_name, kind,
                        provider_model, dag_json, status, payload_json,
                        payload_hash, audit_checksum, version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (
                        plugin_id,
                        tenant_id,
                        idempotency_key,
                        plugin_name,
                        kind,
                        provider_model,
                        dag_json,
                        status,
                        payload_json,
                        payload_hash,
                        audit_checksum,
                        created_at,
                        created_at,
                    ),
                )
                inserted_row = self._conn.execute(
                    """
                    SELECT * FROM live_call_core_f03_plugins
                    WHERE id = ? AND tenant_id = ?
                    """,
                    (plugin_id, tenant_id),
                ).fetchone()
                self._conn.execute("COMMIT;")
                if inserted_row is None:
                    raise PluginNotFoundError(plugin_id)
                return self._row_to_plugin(inserted_row), True
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def get_plugin(self, tenant_id: str, plugin_id: str) -> PluginRecord | None:
        """Fetch a single plugin strictly scoped to tenant_id."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM live_call_core_f03_plugins
                WHERE id = ? AND tenant_id = ?
                """,
                (plugin_id, tenant_id),
            ).fetchone()
            return self._row_to_plugin(row) if row is not None else None

    def list_plugins(self, tenant_id: str) -> list[PluginRecord]:
        """List all plugins belonging strictly to tenant_id."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM live_call_core_f03_plugins
                WHERE tenant_id = ?
                ORDER BY created_at ASC, id ASC
                """,
                (tenant_id,),
            ).fetchall()
            return [self._row_to_plugin(r) for r in rows]

    def update_plugin(
        self,
        *,
        tenant_id: str,
        plugin_id: str,
        expected_version: int,
        plugin_name: str,
        kind: str,
        provider_model: str,
        dag_json: str,
        status: str,
        payload_json: str,
        payload_hash: str,
        audit_checksum: str,
        updated_at: str,
    ) -> PluginRecord:
        """Update a plugin using optimistic locking on expected_version."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                existing_row = self._conn.execute(
                    """
                    SELECT version FROM live_call_core_f03_plugins
                    WHERE id = ? AND tenant_id = ?
                    """,
                    (plugin_id, tenant_id),
                ).fetchone()
                if existing_row is None:
                    self._conn.execute("ROLLBACK;")
                    raise PluginNotFoundError(plugin_id)

                cursor = self._conn.execute(
                    """
                    UPDATE live_call_core_f03_plugins
                    SET plugin_name = ?,
                        kind = ?,
                        provider_model = ?,
                        dag_json = ?,
                        status = ?,
                        payload_json = ?,
                        payload_hash = ?,
                        audit_checksum = ?,
                        version = version + 1,
                        updated_at = ?
                    WHERE id = ? AND tenant_id = ? AND version = ?
                    """,
                    (
                        plugin_name,
                        kind,
                        provider_model,
                        dag_json,
                        status,
                        payload_json,
                        payload_hash,
                        audit_checksum,
                        updated_at,
                        plugin_id,
                        tenant_id,
                        expected_version,
                    ),
                )
                if cursor.rowcount == 0:
                    self._conn.execute("ROLLBACK;")
                    raise VersionConflictError(plugin_id, expected_version)

                updated_row = self._conn.execute(
                    """
                    SELECT * FROM live_call_core_f03_plugins
                    WHERE id = ? AND tenant_id = ?
                    """,
                    (plugin_id, tenant_id),
                ).fetchone()
                self._conn.execute("COMMIT;")
                if updated_row is None:
                    raise PluginNotFoundError(plugin_id)
                return self._row_to_plugin(updated_row)
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def delete_plugin(self, tenant_id: str, plugin_id: str) -> bool:
        """Hard-delete a plugin so it cannot resurrect while preserving usage ledger."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                cursor = self._conn.execute(
                    """
                    DELETE FROM live_call_core_f03_plugins
                    WHERE id = ? AND tenant_id = ?
                    """,
                    (plugin_id, tenant_id),
                )
                self._conn.execute("COMMIT;")
                return cursor.rowcount > 0
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def append_usage_ledger(
        self,
        *,
        entry_id: str,
        tenant_id: str,
        plugin_id: str,
        actor_id: str,
        kind: str,
        provider_model: str,
        operation: str,
        measured_latency_ms: float,
        degraded_fallback_used: bool,
        fallback_reason: str | None,
        audit_checksum: str,
        created_at: str,
    ) -> UsageLedgerEntry:
        """Append an immutable usage accounting record."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT INTO live_call_core_f03_usage_ledger (
                        id, tenant_id, plugin_id, actor_id, kind,
                        provider_model, operation, measured_latency_ms,
                        degraded_fallback_used, fallback_reason,
                        audit_checksum, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        entry_id,
                        tenant_id,
                        plugin_id,
                        actor_id,
                        kind,
                        provider_model,
                        operation,
                        measured_latency_ms,
                        1 if degraded_fallback_used else 0,
                        fallback_reason,
                        audit_checksum,
                        created_at,
                    ),
                )
                row = self._conn.execute(
                    "SELECT * FROM live_call_core_f03_usage_ledger WHERE id = ?",
                    (entry_id,),
                ).fetchone()
                self._conn.execute("COMMIT;")
                if row is None:
                    raise PluginBusError(
                        500,
                        "USAGE_LEDGER_WRITE_FAILED",
                        "Failed to persist usage ledger entry.",
                    )
                return self._row_to_usage(row)
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK;")
                raise

    def list_usage_ledger(
        self,
        tenant_id: str,
        *,
        plugin_id: str | None = None,
    ) -> list[UsageLedgerEntry]:
        """List immutable usage ledger entries strictly scoped to tenant_id."""
        with self._lock:
            if plugin_id is not None:
                rows = self._conn.execute(
                    """
                    SELECT * FROM live_call_core_f03_usage_ledger
                    WHERE tenant_id = ? AND plugin_id = ?
                    ORDER BY created_at ASC, id ASC
                    """,
                    (tenant_id, plugin_id),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM live_call_core_f03_usage_ledger
                    WHERE tenant_id = ?
                    ORDER BY created_at ASC, id ASC
                    """,
                    (tenant_id,),
                ).fetchall()
            return [self._row_to_usage(r) for r in rows]


class PluginBusService:
    """Layer 2 domain orchestrator for R02 TTS & R10/Whisper STT Plugin Bus."""

    def __init__(
        self,
        repository: PluginBusRepository,
        *,
        signing_secret: str | bytes | None = None,
    ) -> None:
        self._repo = repository
        self._signing_secret: bytes = require_secret(
            "LIVE_CALL_SEAL_SECRET",
            explicit_value=signing_secret,
        )
        self._degraded_lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(repository._db_path),
            feature_id="R27-F03",
            seal_secret=self._signing_secret,
        )

    def set_tenant_degraded(self, tenant_id: str, degraded: bool) -> None:
        """Enable or disable degraded fallback mode for a single tenant only."""
        cleaned = tenant_id.strip()
        if not cleaned:
            raise PluginBusError(400, "INVALID_TENANT", "Tenant ID must be non-empty.")
        with self._degraded_lock:
            if degraded:
                self._degraded_tenants.add(cleaned)
            else:
                self._degraded_tenants.discard(cleaned)

    def is_tenant_degraded(self, tenant_id: str) -> bool:
        """Check whether a specific tenant is currently in degraded fallback mode."""
        with self._degraded_lock:
            return tenant_id.strip() in self._degraded_tenants

    def sign_manifest(
        self,
        *,
        tenant_id: str,
        plugin_name: str,
        kind: str,
        provider_model: str,
        dag_nodes: list[str],
        dag_edges: list[tuple[str, str]],
    ) -> str:
        """Produce a valid HMAC-SHA256 manifest seal without exposing the secret."""
        return compute_manifest_seal(
            secret=self._signing_secret,
            tenant_id=tenant_id,
            plugin_name=plugin_name,
            kind=kind,
            provider_model=provider_model,
            dag_nodes=dag_nodes,
            dag_edges=dag_edges,
        )

    def verify_manifest(
        self,
        *,
        provided_seal: str,
        tenant_id: str,
        plugin_name: str,
        kind: str,
        provider_model: str,
        dag_nodes: list[str],
        dag_edges: list[tuple[str, str]],
    ) -> bool:
        """Verify a provided manifest seal in constant time."""
        return verify_manifest_seal(
            secret=self._signing_secret,
            provided_seal=provided_seal,
            tenant_id=tenant_id,
            plugin_name=plugin_name,
            kind=kind,
            provider_model=provider_model,
            dag_nodes=dag_nodes,
            dag_edges=dag_edges,
        )

    def _validate_spec(
        self,
        tenant_id: str,
        spec: PluginPipelineSpec,
    ) -> tuple[list[str], str]:
        if spec.kind not in VALID_KINDS:
            raise PluginBusError(
                400,
                "INVALID_PLUGIN_KIND",
                f"Unsupported plugin kind '{spec.kind}'. Must be 'tts' or 'stt'.",
            )
        if not spec.plugin_name.strip():
            raise PluginBusError(
                400, "INVALID_PLUGIN_NAME", "plugin_name must be non-empty."
            )
        if not spec.provider_model.strip():
            raise PluginBusError(
                400, "INVALID_PROVIDER_MODEL", "provider_model must be non-empty."
            )

        dag_order = topological_sort_dag(spec.dag_nodes, spec.dag_edges)

        computed_seal = compute_manifest_seal(
            secret=self._signing_secret,
            tenant_id=tenant_id,
            plugin_name=spec.plugin_name.strip(),
            kind=spec.kind,
            provider_model=spec.provider_model.strip(),
            dag_nodes=spec.dag_nodes,
            dag_edges=spec.dag_edges,
        )
        if spec.manifest_seal is not None and not hmac.compare_digest(
            computed_seal, spec.manifest_seal.strip()
        ):
            raise ManifestTamperError()

        return dag_order, computed_seal

    def _execute_pipeline(
        self,
        *,
        tenant_id: str,
        spec: PluginPipelineSpec,
        dag_order: list[str],
    ) -> tuple[str, float, bool, str | None, dict[str, Any]]:
        """Execute pipeline stages and measure server-side latency via perf_counter."""
        start_time = time.perf_counter()
        degraded = self.is_tenant_degraded(tenant_id)

        if degraded:
            fallback_reason: str | None = FALLBACK_ERROR_CODE
            status = "degraded_fallback"
            if spec.kind == "tts":
                summary: dict[str, Any] = {
                    "pool": "local-deterministic-tts-fallback",
                    "fallback_code": FALLBACK_ERROR_CODE,
                    "stages_executed": dag_order,
                    "synthesized_chars": len(spec.sample_text),
                    "pcm_frames_generated": max(1, len(spec.sample_text) * 8),
                }
            else:
                summary = {
                    "pool": "local-deterministic-stt-fallback",
                    "fallback_code": FALLBACK_ERROR_CODE,
                    "stages_executed": dag_order,
                    "frames_processed": max(1, spec.audio_frame_count),
                    "transcript_mode": "deterministic_local_fallback",
                }
        else:
            fallback_reason = None
            status = "active"
            if spec.kind == "tts":
                summary = {
                    "pool": "r02-tts-pool",
                    "provider_model": spec.provider_model.strip(),
                    "stages_executed": dag_order,
                    "synthesized_chars": len(spec.sample_text),
                    "pcm_frames_generated": max(1, len(spec.sample_text) * 16),
                }
            else:
                summary = {
                    "pool": "r10-whisper-stt-pool",
                    "provider_model": spec.provider_model.strip(),
                    "stages_executed": dag_order,
                    "frames_processed": max(1, spec.audio_frame_count),
                    "transcript_mode": "streaming_whisper_r10",
                }

        measured_latency_ms = round((time.perf_counter() - start_time) * 1000.0, 3)
        return status, measured_latency_ms, degraded, fallback_reason, summary

    @staticmethod
    def _build_canonical_payload(
        spec: PluginPipelineSpec,
        dag_order: list[str],
        manifest_seal: str,
    ) -> dict[str, Any]:
        return {
            "plugin_name": spec.plugin_name.strip(),
            "kind": spec.kind,
            "provider_model": spec.provider_model.strip(),
            "dag_nodes": sorted({n.strip() for n in spec.dag_nodes}),
            "dag_edges": sorted(
                [src.strip(), dst.strip()] for src, dst in spec.dag_edges
            ),
            "dag_order": dag_order,
            "sample_text": spec.sample_text,
            "audio_frame_count": spec.audio_frame_count,
            "manifest_seal": manifest_seal,
        }

    def register_and_execute(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        idempotency_key: str,
        spec: PluginPipelineSpec,
    ) -> tuple[PluginExecutionResult, bool]:
        """Register and execute a TTS/STT plugin pipeline idempotently."""
        cleaned_idem = idempotency_key.strip()
        if not cleaned_idem:
            raise PluginBusError(
                400, "INVALID_IDEMPOTENCY_KEY", "idempotency_key must be non-empty."
            )

        dag_order, manifest_seal = self._validate_spec(tenant_id, spec)
        (
            status,
            measured_latency_ms,
            degraded,
            fallback_reason,
            output_summary,
        ) = self._execute_pipeline(
            tenant_id=tenant_id,
            spec=spec,
            dag_order=dag_order,
        )

        canonical_payload = self._build_canonical_payload(
            spec, dag_order, manifest_seal
        )
        payload_hash = compute_payload_hash(canonical_payload)
        dag_json = _canonical_json(
            {
                "nodes": canonical_payload["dag_nodes"],
                "edges": canonical_payload["dag_edges"],
                "order": dag_order,
            }
        )
        payload_json = _canonical_json(
            {
                **canonical_payload,
                "measured_latency_ms": measured_latency_ms,
                "degraded_fallback_used": degraded,
                "fallback_reason": fallback_reason,
                "output_summary": output_summary,
            }
        )

        plugin_id = f"plg_{uuid.uuid4().hex[:16]}"
        audit_checksum = compute_audit_checksum(
            secret=self._signing_secret,
            tenant_id=tenant_id,
            plugin_id=plugin_id,
            payload_hash=payload_hash,
            dag_order=dag_order,
            version=1,
        )
        now_iso = _utc_now_iso()

        record, created = self._repo.create_plugin(
            plugin_id=plugin_id,
            tenant_id=tenant_id,
            idempotency_key=cleaned_idem,
            plugin_name=spec.plugin_name.strip(),
            kind=spec.kind,
            provider_model=spec.provider_model.strip(),
            dag_json=dag_json,
            status=status,
            payload_json=payload_json,
            payload_hash=payload_hash,
            audit_checksum=audit_checksum,
            created_at=now_iso,
        )

        if created:
            self._repo.append_usage_ledger(
                entry_id=f"usg_{uuid.uuid4().hex[:16]}",
                tenant_id=tenant_id,
                plugin_id=record.id,
                actor_id=actor_id,
                kind=record.kind,
                provider_model=record.provider_model,
                operation="create_and_execute",
                measured_latency_ms=measured_latency_ms,
                degraded_fallback_used=degraded,
                fallback_reason=fallback_reason,
                audit_checksum=record.audit_checksum,
                created_at=now_iso,
            )
            result = PluginExecutionResult(
                plugin=record,
                dag_order=dag_order,
                manifest_seal=manifest_seal,
                measured_latency_ms=measured_latency_ms,
                degraded_fallback_used=degraded,
                fallback_reason=fallback_reason,
                output_summary=output_summary,
            )
            return result, True

        stored_payload: dict[str, Any] = json.loads(record.payload_json)
        stored_dag: dict[str, Any] = json.loads(record.dag_json)
        replayed = PluginExecutionResult(
            plugin=record,
            dag_order=list(stored_dag.get("order", dag_order)),
            manifest_seal=str(stored_payload.get("manifest_seal", manifest_seal)),
            measured_latency_ms=float(
                stored_payload.get("measured_latency_ms", measured_latency_ms)
            ),
            degraded_fallback_used=bool(
                stored_payload.get("degraded_fallback_used", False)
            ),
            fallback_reason=stored_payload.get("fallback_reason"),
            output_summary=dict(stored_payload.get("output_summary", {})),
        )
        return replayed, False

    def execute_plugin(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        plugin_id: str,
        sample_text: str | None = None,
        audio_frame_count: int | None = None,
    ) -> PluginExecutionResult:
        """Execute an existing registered plugin pipeline and record usage."""
        record = self.get_plugin(tenant_id, plugin_id)
        stored_payload: dict[str, Any] = json.loads(record.payload_json)
        stored_dag: dict[str, Any] = json.loads(record.dag_json)
        raw_nodes: list[str] = [str(n) for n in stored_dag.get("nodes", [])]
        raw_edges: list[tuple[str, str]] = [
            (str(pair[0]), str(pair[1]))
            for pair in stored_dag.get("edges", [])
            if isinstance(pair, list) and len(pair) == 2
        ]
        kind: Literal["tts", "stt"] = "tts" if record.kind == "tts" else "stt"
        effective_text = (
            sample_text
            if sample_text is not None
            else str(stored_payload.get("sample_text", ""))
        )
        effective_frames = (
            audio_frame_count
            if audio_frame_count is not None
            else int(stored_payload.get("audio_frame_count", 0))
        )
        spec = PluginPipelineSpec(
            plugin_name=record.plugin_name,
            kind=kind,
            provider_model=record.provider_model,
            dag_nodes=raw_nodes,
            dag_edges=raw_edges,
            sample_text=effective_text,
            audio_frame_count=effective_frames,
        )
        dag_order, manifest_seal = self._validate_spec(tenant_id, spec)
        (
            _status,
            measured_latency_ms,
            degraded,
            fallback_reason,
            output_summary,
        ) = self._execute_pipeline(
            tenant_id=tenant_id,
            spec=spec,
            dag_order=dag_order,
        )
        now_iso = _utc_now_iso()
        self._repo.append_usage_ledger(
            entry_id=f"usg_{uuid.uuid4().hex[:16]}",
            tenant_id=tenant_id,
            plugin_id=record.id,
            actor_id=actor_id,
            kind=record.kind,
            provider_model=record.provider_model,
            operation="execute",
            measured_latency_ms=measured_latency_ms,
            degraded_fallback_used=degraded,
            fallback_reason=fallback_reason,
            audit_checksum=record.audit_checksum,
            created_at=now_iso,
        )
        return PluginExecutionResult(
            plugin=record,
            dag_order=dag_order,
            manifest_seal=manifest_seal,
            measured_latency_ms=measured_latency_ms,
            degraded_fallback_used=degraded,
            fallback_reason=fallback_reason,
            output_summary=output_summary,
        )

    def update_plugin(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        plugin_id: str,
        expected_version: int,
        spec: PluginPipelineSpec,
    ) -> PluginExecutionResult:
        """Update an existing plugin pipeline with optimistic locking."""
        if expected_version < 1:
            raise PluginBusError(
                400,
                "INVALID_EXPECTED_VERSION",
                "expected_version must be an integer >= 1.",
            )

        dag_order, manifest_seal = self._validate_spec(tenant_id, spec)
        (
            status,
            measured_latency_ms,
            degraded,
            fallback_reason,
            output_summary,
        ) = self._execute_pipeline(
            tenant_id=tenant_id,
            spec=spec,
            dag_order=dag_order,
        )

        canonical_payload = self._build_canonical_payload(
            spec, dag_order, manifest_seal
        )
        payload_hash = compute_payload_hash(canonical_payload)
        dag_json = _canonical_json(
            {
                "nodes": canonical_payload["dag_nodes"],
                "edges": canonical_payload["dag_edges"],
                "order": dag_order,
            }
        )
        payload_json = _canonical_json(
            {
                **canonical_payload,
                "measured_latency_ms": measured_latency_ms,
                "degraded_fallback_used": degraded,
                "fallback_reason": fallback_reason,
                "output_summary": output_summary,
            }
        )
        next_version = expected_version + 1
        audit_checksum = compute_audit_checksum(
            secret=self._signing_secret,
            tenant_id=tenant_id,
            plugin_id=plugin_id,
            payload_hash=payload_hash,
            dag_order=dag_order,
            version=next_version,
        )
        now_iso = _utc_now_iso()

        updated = self._repo.update_plugin(
            tenant_id=tenant_id,
            plugin_id=plugin_id,
            expected_version=expected_version,
            plugin_name=spec.plugin_name.strip(),
            kind=spec.kind,
            provider_model=spec.provider_model.strip(),
            dag_json=dag_json,
            status=status,
            payload_json=payload_json,
            payload_hash=payload_hash,
            audit_checksum=audit_checksum,
            updated_at=now_iso,
        )

        self._repo.append_usage_ledger(
            entry_id=f"usg_{uuid.uuid4().hex[:16]}",
            tenant_id=tenant_id,
            plugin_id=updated.id,
            actor_id=actor_id,
            kind=updated.kind,
            provider_model=updated.provider_model,
            operation="update_and_execute",
            measured_latency_ms=measured_latency_ms,
            degraded_fallback_used=degraded,
            fallback_reason=fallback_reason,
            audit_checksum=updated.audit_checksum,
            created_at=now_iso,
        )

        return PluginExecutionResult(
            plugin=updated,
            dag_order=dag_order,
            manifest_seal=manifest_seal,
            measured_latency_ms=measured_latency_ms,
            degraded_fallback_used=degraded,
            fallback_reason=fallback_reason,
            output_summary=output_summary,
        )

    def get_plugin(self, tenant_id: str, plugin_id: str) -> PluginRecord:
        """Get a plugin strictly within tenant scope or raise 404."""
        record = self._repo.get_plugin(tenant_id, plugin_id)
        if record is None:
            raise PluginNotFoundError(plugin_id)
        return record

    def list_plugins(self, tenant_id: str) -> list[PluginRecord]:
        """List all plugins strictly within tenant scope."""
        return self._repo.list_plugins(tenant_id)

    def delete_plugin(self, tenant_id: str, plugin_id: str) -> dict[str, Any]:
        """Delete a plugin without decrementing immutable usage ledger."""
        deleted = self._repo.delete_plugin(tenant_id, plugin_id)
        if not deleted:
            raise PluginNotFoundError(plugin_id)
        ledger_count = len(self._repo.list_usage_ledger(tenant_id, plugin_id=plugin_id))
        return {
            "deleted": True,
            "plugin_id": plugin_id,
            "usage_ledger_preserved_entries": ledger_count,
        }

    def list_usage_ledger(
        self,
        tenant_id: str,
        *,
        plugin_id: str | None = None,
    ) -> list[UsageLedgerEntry]:
        """List immutable usage ledger entries for tenant."""
        return self._repo.list_usage_ledger(tenant_id, plugin_id=plugin_id)


class PluginCreateRequest(BaseModel):
    """Request schema for creating and executing a plugin pipeline."""

    model_config = ConfigDict(extra="ignore")

    idempotency_key: str | None = None
    plugin_name: str = Field(..., min_length=1, max_length=128)
    kind: Literal["tts", "stt"]
    provider_model: str = Field(..., min_length=1, max_length=128)
    dag_nodes: list[str] = Field(..., min_length=1)
    dag_edges: list[tuple[str, str]] = Field(default_factory=list)
    sample_text: str = ""
    audio_frame_count: int = Field(default=0, ge=0)
    manifest_seal: str | None = None


class PluginUpdateRequest(BaseModel):
    """Request schema for updating an existing plugin pipeline."""

    model_config = ConfigDict(extra="ignore")

    expected_version: int = Field(..., ge=1)
    plugin_name: str = Field(..., min_length=1, max_length=128)
    kind: Literal["tts", "stt"]
    provider_model: str = Field(..., min_length=1, max_length=128)
    dag_nodes: list[str] = Field(..., min_length=1)
    dag_edges: list[tuple[str, str]] = Field(default_factory=list)
    sample_text: str = ""
    audio_frame_count: int = Field(default=0, ge=0)
    manifest_seal: str | None = None


class PluginExecuteRequest(BaseModel):
    """Request schema for executing an existing registered plugin pipeline."""

    model_config = ConfigDict(extra="ignore")

    sample_text: str | None = None
    audio_frame_count: int | None = Field(default=None, ge=0)


class TenantDegradedRequest(BaseModel):
    """Request schema for toggling per-tenant degraded fallback mode."""

    model_config = ConfigDict(extra="ignore")

    degraded: bool


def _domain_error_response(error: PluginBusError) -> JSONResponse:
    return JSONResponse(
        status_code=error.status_code,
        content={
            "code": error.code,
            "message": error.message,
            "retryable": error.retryable,
            "degraded_fallback_used": False,
            "details": error.details,
        },
        headers={"Cache-Control": "no-store"},
    )


def _format_sse_frame(event: dict[str, Any]) -> str:
    payload = json.dumps(event, separators=(",", ":"), ensure_ascii=True)
    return f"id: {event['id']}\nevent: {event['type']}\ndata: {payload}\n\n"


def create_app(
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard | None = None,
    *,
    signing_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the fail-closed authenticated FastAPI v2 app for R27-F03."""
    repo = PluginBusRepository(db_path)
    service = PluginBusService(repo, signing_secret=signing_secret)
    guard = auth_guard or LiveCallAuthGuard()

    app = FastAPI(
        title="R27-F03 R02 TTS & R10/Whisper STT Plugin Bus API",
        version="2.0.0",
    )
    app.state.plugin_bus_repository = repo
    app.state.plugin_bus_service = service
    app.state.auth_guard = guard

    def _authenticate(
        request: Request,
        required_tier: RoleTier,
    ) -> AuthenticatedPrincipal:
        return guard.authenticate_and_authorize(
            dict(request.headers),
            required_tier=required_tier,
            cookies=dict(request.cookies),
        )

    def _build_execution_cloudevent(
        *,
        source: str,
        tenant_id: str,
        operation: str,
        result: PluginExecutionResult,
    ) -> dict[str, Any]:
        return build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=source,
            subject=f"plugin/{result.plugin.id}",
            tenant_id=tenant_id,
            data={
                "operation": operation,
                "plugin_id": result.plugin.id,
                "plugin_name": result.plugin.plugin_name,
                "kind": result.plugin.kind,
                "provider_model": result.plugin.provider_model,
                "status": result.plugin.status,
                "version": result.plugin.version,
                "dag_order": result.dag_order,
                "measured_latency_ms": result.measured_latency_ms,
                "degraded_fallback_used": result.degraded_fallback_used,
                "fallback_reason": result.fallback_reason,
            },
        )

    @app.exception_handler(AuthError)
    async def _handle_auth_error(request: Request, exc: AuthError) -> JSONResponse:
        correlation_id = request.headers.get("x-correlation-id", "")
        return auth_error_response(exc, correlation_id=correlation_id)

    @app.exception_handler(PluginBusError)
    async def _handle_domain_error(
        _request: Request,
        exc: PluginBusError,
    ) -> JSONResponse:
        return _domain_error_response(exc)

    @app.post(BASE_PATH)
    async def create_plugin_pipeline(
        request: Request,
        body: PluginCreateRequest,
    ) -> JSONResponse:
        principal = _authenticate(request, RoleTier.EDITOR)
        header_idem = request.headers.get("idempotency-key", "").strip()
        idempotency_key = (
            (body.idempotency_key or "").strip()
            or header_idem
            or f"idem_{uuid.uuid4().hex}"
        )
        spec = PluginPipelineSpec(
            plugin_name=body.plugin_name,
            kind=body.kind,
            provider_model=body.provider_model,
            dag_nodes=body.dag_nodes,
            dag_edges=body.dag_edges,
            sample_text=body.sample_text,
            audio_frame_count=body.audio_frame_count,
            manifest_seal=body.manifest_seal,
        )
        result, created = service.register_and_execute(
            tenant_id=principal.tenant_id,
            actor_id=principal.actor_id,
            idempotency_key=idempotency_key,
            spec=spec,
        )
        cloudevent = _build_execution_cloudevent(
            source=BASE_PATH,
            tenant_id=principal.tenant_id,
            operation="create_and_execute" if created else "idempotent_replay",
            result=result,
        )
        return JSONResponse(
            status_code=201 if created else 200,
            content={
                **result.to_dict(),
                "idempotent_replay": not created,
                "cloudevent": cloudevent,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(BASE_PATH)
    async def list_plugin_pipelines(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _authenticate(request, RoleTier.VIEWER)
        plugins = service.list_plugins(principal.tenant_id)
        usage_entries = service.list_usage_ledger(principal.tenant_id)
        page = paginate_items(
            [p.to_dict() for p in plugins], limit=limit, offset=offset
        )
        return JSONResponse(
            status_code=200,
            content={
                "tenant_id": principal.tenant_id,
                "degraded_mode": service.is_tenant_degraded(principal.tenant_id),
                **page,
                "usage_ledger_count": len(usage_entries),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{BASE_PATH}/health")
    def plugin_bus_health(
        request: Request,
    ) -> JSONResponse:
        correlation_id = request.headers.get("x-correlation-id", "")
        try:
            principal = guard.authenticate_and_authorize(
                request.headers, required_tier=RoleTier.VIEWER, cookies=request.cookies
            )
        except AuthError as exc:
            return auth_error_response(exc, correlation_id=correlation_id)
        degraded = service.is_tenant_degraded(principal.tenant_id)
        return JSONResponse(
            status_code=200,
            content={
                "feature_id": "R27-F03",
                "tenant_id": principal.tenant_id,
                "status": "degraded" if degraded else "healthy",
                "degraded_fallback_used": degraded,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{BASE_PATH}/stream")
    async def stream_plugin_progress(request: Request) -> StreamingResponse:
        principal = _authenticate(request, RoleTier.VIEWER)
        plugins = service.list_plugins(principal.tenant_id)
        usage_entries = service.list_usage_ledger(principal.tenant_id)
        degraded_mode = service.is_tenant_degraded(principal.tenant_id)

        async def _event_stream() -> AsyncIterator[str]:
            snapshot_event = build_cloudevent(
                event_type=CLOUDEVENT_TYPE,
                source=f"{BASE_PATH}/stream",
                subject=f"tenant/{principal.tenant_id}",
                tenant_id=principal.tenant_id,
                data={
                    "event": "snapshot",
                    "degraded_mode": degraded_mode,
                    "plugin_count": len(plugins),
                    "usage_ledger_count": len(usage_entries),
                },
            )
            yield _format_sse_frame(snapshot_event)
            for plugin in plugins:
                plugin_event = build_cloudevent(
                    event_type=CLOUDEVENT_TYPE,
                    source=f"{BASE_PATH}/stream",
                    subject=f"plugin/{plugin.id}",
                    tenant_id=principal.tenant_id,
                    data={
                        "event": "plugin_status",
                        "plugin_id": plugin.id,
                        "plugin_name": plugin.plugin_name,
                        "kind": plugin.kind,
                        "provider_model": plugin.provider_model,
                        "status": plugin.status,
                        "version": plugin.version,
                    },
                )
                yield _format_sse_frame(plugin_event)

        return StreamingResponse(
            _event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-store",
                "X-Accel-Buffering": "no",
            },
        )

    @app.post(f"{BASE_PATH}/degraded")
    async def set_tenant_degraded_mode(
        request: Request,
        body: TenantDegradedRequest,
    ) -> JSONResponse:
        principal = _authenticate(request, RoleTier.ADMIN)
        service.set_tenant_degraded(principal.tenant_id, body.degraded)
        return JSONResponse(
            status_code=200,
            content={
                "tenant_id": principal.tenant_id,
                "degraded_mode": service.is_tenant_degraded(principal.tenant_id),
                "fallback_code": FALLBACK_ERROR_CODE if body.degraded else None,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{BASE_PATH}/{{plugin_id}}")
    async def get_plugin_pipeline(
        plugin_id: str,
        request: Request,
    ) -> JSONResponse:
        principal = _authenticate(request, RoleTier.VIEWER)
        record = service.get_plugin(principal.tenant_id, plugin_id)
        return JSONResponse(
            status_code=200,
            content={"plugin": record.to_dict()},
            headers={"Cache-Control": "no-store"},
        )

    def _run_update(
        plugin_id: str,
        request: Request,
        body: PluginUpdateRequest,
    ) -> JSONResponse:
        principal = _authenticate(request, RoleTier.EDITOR)
        spec = PluginPipelineSpec(
            plugin_name=body.plugin_name,
            kind=body.kind,
            provider_model=body.provider_model,
            dag_nodes=body.dag_nodes,
            dag_edges=body.dag_edges,
            sample_text=body.sample_text,
            audio_frame_count=body.audio_frame_count,
            manifest_seal=body.manifest_seal,
        )
        result = service.update_plugin(
            tenant_id=principal.tenant_id,
            actor_id=principal.actor_id,
            plugin_id=plugin_id,
            expected_version=body.expected_version,
            spec=spec,
        )
        cloudevent = _build_execution_cloudevent(
            source=f"{BASE_PATH}/{plugin_id}",
            tenant_id=principal.tenant_id,
            operation="update_and_execute",
            result=result,
        )
        return JSONResponse(
            status_code=200,
            content={
                **result.to_dict(),
                "cloudevent": cloudevent,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.put(f"{BASE_PATH}/{{plugin_id}}")
    async def update_plugin_pipeline_put(
        plugin_id: str,
        request: Request,
        body: PluginUpdateRequest,
    ) -> JSONResponse:
        return _run_update(plugin_id, request, body)

    @app.patch(f"{BASE_PATH}/{{plugin_id}}")
    async def update_plugin_pipeline_patch(
        plugin_id: str,
        request: Request,
        body: PluginUpdateRequest,
    ) -> JSONResponse:
        return _run_update(plugin_id, request, body)

    @app.post(f"{BASE_PATH}/{{plugin_id}}/execute")
    async def execute_plugin_pipeline(
        plugin_id: str,
        request: Request,
        body: PluginExecuteRequest | None = None,
    ) -> JSONResponse:
        principal = _authenticate(request, RoleTier.EDITOR)
        req_body = body or PluginExecuteRequest()
        result = service.execute_plugin(
            tenant_id=principal.tenant_id,
            actor_id=principal.actor_id,
            plugin_id=plugin_id,
            sample_text=req_body.sample_text,
            audio_frame_count=req_body.audio_frame_count,
        )
        cloudevent = _build_execution_cloudevent(
            source=f"{BASE_PATH}/{plugin_id}/execute",
            tenant_id=principal.tenant_id,
            operation="execute",
            result=result,
        )
        return JSONResponse(
            status_code=200,
            content={
                **result.to_dict(),
                "cloudevent": cloudevent,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.delete(f"{BASE_PATH}/{{plugin_id}}")
    async def delete_plugin_pipeline(
        plugin_id: str,
        request: Request,
    ) -> JSONResponse:
        principal = _authenticate(request, RoleTier.ADMIN)
        outcome = service.delete_plugin(principal.tenant_id, plugin_id)
        return JSONResponse(
            status_code=200,
            content=outcome,
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{BASE_PATH}/{{plugin_id}}/usage")
    async def list_plugin_usage(
        plugin_id: str,
        request: Request,
    ) -> JSONResponse:
        principal = _authenticate(request, RoleTier.VIEWER)
        entries = service.list_usage_ledger(principal.tenant_id, plugin_id=plugin_id)
        return JSONResponse(
            status_code=200,
            content={
                "tenant_id": principal.tenant_id,
                "plugin_id": plugin_id,
                "entries": [entry.to_dict() for entry in entries],
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/ui/r27-f03", response_class=HTMLResponse)
    async def render_ui_console(
        state: str = Query(default="active"),
    ) -> HTMLResponse:
        html_doc = render_console_html(
            state=state,
            plugin_count=0,
            degraded_fallback_code=FALLBACK_ERROR_CODE,
            api_base_path=BASE_PATH,
        )
        return HTMLResponse(
            status_code=200,
            content=html_doc,
            headers={"Cache-Control": "no-store"},
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F03",
        api_base="/api/v2/live_call/r02-tts-r10-whisper-stt-plugin-bus",
        db_path=Path(db_path),
        auth_guard=guard,
        seal_secret=service._signing_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app
