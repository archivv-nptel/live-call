"""R27-F02 — Multi-Carrier PSTN SIP Trunk Mesh (Layers 1–4).

Layer 1: Thread-safe SQLite WAL persistence with composite idempotency,
         optimistic locking, and immutable usage ledger accounting.
Layer 2: Real HMAC-SHA256 / SHA-256 audit & routing proofs, fail-closed secret
         validation via ``require_secret``, per-tenant degraded isolation,
         cooldown-enforced failover, server-measured latency, and SSRF-safe
         SIP/webhook URI validation.
Layer 3: Fail-closed FastAPI v2 API delegating 100% of auth & RBAC to
         ``core.auth.live_call_auth.LiveCallAuthGuard`` with CloudEvents 1.0
         envelopes and authenticated SSE progress streaming.
Layer 4: Interactive ARIA CRUD console mounted at ``/ui/r27-f02``.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import sqlite3
import threading
import time
import uuid
from collections.abc import AsyncIterator, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from core.auth.cloudevents import build_cloudevent
from core.auth.env_config import ConfigValidationError, require_secret
from core.auth.live_call_auth import (
    AuthenticatedPrincipal,
    AuthError,
    LiveCallAuthGuard,
    RoleTier,
    auth_error_response,
)
from core.r27_f02_multi_carrier.ui import render_console_html
from core.runtime import (
    SQLiteDegradedStateStore,
    attach_feature_hardening_routes,
    paginate_items,
)

BASE_PATH: str = "/api/v2/live_call/multi-carrier-pstn-sip-trunk-mesh"
API_BASE_PATH: str = BASE_PATH
CLOUDEVENT_TYPE: str = "com.sonora.r27.multi_carrier_pstn_sip_trunk_mesh.v1"
DEFAULT_SIGNING_SECRET_ENV: str = "LIVE_CALL_SEAL_SECRET"
ALLOWED_TRUNK_STATUSES: frozenset[str] = frozenset({"active", "draining", "disabled"})
_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
    }
)
_BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (".local", ".internal", ".localhost")


class MultiCarrierError(Exception):
    """Structured domain error serialized cleanly by FastAPI."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        *,
        retryable: bool = False,
        degraded_fallback_used: bool = False,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.retryable = retryable
        self.degraded_fallback_used = degraded_fallback_used
        self.details: dict[str, Any] = details or {}


class IdempotencyConflictError(MultiCarrierError):
    """Raised when an idempotency key is reused with a different payload."""

    def __init__(self, message: str = "Idempotency key payload mismatch.") -> None:
        super().__init__(409, "IDEMPOTENCY_CONFLICT", message)


class VersionConflictError(MultiCarrierError):
    """Raised when optimistic locking expected_version does not match current row."""

    def __init__(self, expected_version: int, actual_version: int) -> None:
        super().__init__(
            409,
            "VERSION_CONFLICT",
            (
                f"Version conflict: expected {expected_version}, "
                f"current version is {actual_version}."
            ),
            details={
                "expected_version": expected_version,
                "actual_version": actual_version,
            },
        )


class TrunkNotFoundError(MultiCarrierError):
    """Raised when a trunk does not exist in the authenticated tenant."""

    def __init__(self, trunk_id: str) -> None:
        super().__init__(
            404,
            "TRUNK_NOT_FOUND",
            f"SIP trunk '{trunk_id}' was not found.",
            details={"trunk_id": trunk_id},
        )


class SsrfValidationError(MultiCarrierError):
    """Raised when a SIP or webhook URI targets a disallowed or private host."""

    def __init__(self, message: str) -> None:
        super().__init__(422, "SSRF_BLOCKED_URI", message)


class ProviderUnavailableError(MultiCarrierError):
    """Raised when no eligible non-cooled-down carrier is available."""

    def __init__(
        self,
        message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            503,
            "OWN10_PROVIDER_UNAVAILABLE",
            message,
            retryable=True,
            degraded_fallback_used=True,
            details=details,
        )


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    """Serialize a mapping deterministically for hashing and HMAC signing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_payload_hash(payload: Mapping[str, Any]) -> str:
    """Compute SHA-256 hex digest of a canonical payload."""
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def compute_hmac_sha256(secret: bytes, payload: Mapping[str, Any]) -> str:
    """Compute real HMAC-SHA256 hex digest over canonical JSON payload."""
    return hmac.new(secret, canonical_json_bytes(payload), hashlib.sha256).hexdigest()


def verify_hmac_sha256(
    secret: bytes,
    payload: Mapping[str, Any],
    signature: str,
) -> bool:
    """Verify HMAC-SHA256 signature in constant time."""
    expected = compute_hmac_sha256(secret, payload)
    return hmac.compare_digest(expected, signature)


def _extract_uri_host(uri: str) -> tuple[str, str]:
    cleaned = uri.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise SsrfValidationError("URI must be non-empty and free of whitespace.")

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"sip", "sips", "https"}:
        raise SsrfValidationError(
            f"Unsupported URI scheme '{scheme or 'none'}'; allowed: sip, sips, https."
        )

    if scheme in {"sip", "sips"} and not parsed.netloc:
        raw_body = parsed.path.split(";", 1)[0].split("?", 1)[0]
        host_port = raw_body.rsplit("@", 1)[-1]
        if host_port.startswith("["):
            end_idx = host_port.find("]")
            if end_idx == -1:
                raise SsrfValidationError("Malformed IPv6 host in SIP URI.")
            host = host_port[1:end_idx]
        else:
            host = host_port.split(":", 1)[0]
    else:
        host = parsed.hostname or ""

    normalized_host = host.strip().lower().rstrip(".")
    if not normalized_host:
        raise SsrfValidationError("URI must include a valid hostname or IP.")
    return cleaned, normalized_host


def validate_sip_or_webhook_uri(uri: str) -> str:
    """Validate SIP or webhook URI against SSRF (loopback, RFC1918, metadata)."""
    cleaned, host = _extract_uri_host(uri)
    if host in _BLOCKED_HOSTNAMES or host.endswith(_BLOCKED_HOST_SUFFIXES):
        raise SsrfValidationError(f"Blocked internal or loopback hostname '{host}'.")

    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return cleaned

    if (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        raise SsrfValidationError(
            f"Blocked non-public IP address '{host}' in SIP/webhook URI."
        )
    return cleaned


@dataclass(frozen=True)
class TrunkRecord:
    """Immutable view of a persisted multi-carrier SIP trunk record."""

    id: str
    tenant_id: str
    idempotency_key: str
    trunk_name: str
    carrier: str
    sip_uri: str
    priority: int
    cooldown_until: float
    status: str
    payload_json: str
    payload_hash: str
    audit_checksum: str
    version: int
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize trunk record for API responses without secrets."""
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "trunk_name": self.trunk_name,
            "carrier": self.carrier,
            "sip_uri": self.sip_uri,
            "priority": self.priority,
            "cooldown_until": self.cooldown_until,
            "status": self.status,
            "payload": json.loads(self.payload_json),
            "payload_hash": self.payload_hash,
            "audit_checksum": self.audit_checksum,
            "version": self.version,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class RoutingDecision:
    """Cryptographically signed carrier routing decision."""

    decision_id: str
    tenant_id: str
    call_id: str
    destination: str
    selected_trunk_id: str
    selected_carrier: str
    sip_uri: str
    priority: int
    degraded_mode: bool
    skipped_cooldown_trunk_ids: tuple[str, ...]
    latency_ms: float
    routed_at: str
    signed_payload: dict[str, Any]
    signature: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize routing decision and HMAC-SHA256 proof."""
        return {
            "decision_id": self.decision_id,
            "tenant_id": self.tenant_id,
            "call_id": self.call_id,
            "destination": self.destination,
            "selected_trunk_id": self.selected_trunk_id,
            "selected_carrier": self.selected_carrier,
            "sip_uri": self.sip_uri,
            "priority": self.priority,
            "degraded_mode": self.degraded_mode,
            "skipped_cooldown_trunk_ids": list(self.skipped_cooldown_trunk_ids),
            "latency_ms": self.latency_ms,
            "routed_at": self.routed_at,
            "routing_proof": {
                "algorithm": "HMAC-SHA256",
                "signature": self.signature,
                "signed_payload": dict(self.signed_payload),
            },
        }


class MultiCarrierTrunkRepository:
    """Layer 1: Thread-safe SQLite WAL persistence for R27-F02 trunks and usage."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS live_call_core_f02_trunks (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    trunk_name TEXT NOT NULL,
                    carrier TEXT NOT NULL,
                    sip_uri TEXT NOT NULL,
                    priority INTEGER NOT NULL CHECK (priority >= 1),
                    cooldown_until REAL NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'active',
                    payload_json TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    audit_checksum TEXT NOT NULL,
                    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE (tenant_id, idempotency_key)
                );

                CREATE INDEX IF NOT EXISTS idx_f02_trunks_tenant_priority
                    ON live_call_core_f02_trunks (tenant_id, status, priority, id);

                CREATE INDEX IF NOT EXISTS idx_f02_trunks_tenant_cooldown
                    ON live_call_core_f02_trunks (tenant_id, cooldown_until);

                CREATE TABLE IF NOT EXISTS live_call_core_f02_usage_ledger (
                    entry_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    trunk_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    carrier TEXT NOT NULL,
                    units INTEGER NOT NULL DEFAULT 1 CHECK (units >= 0),
                    audit_checksum TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_f02_usage_tenant_recorded
                    ON live_call_core_f02_usage_ledger (tenant_id, recorded_at);
                """
            )

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> TrunkRecord:
        return TrunkRecord(
            id=str(row["id"]),
            tenant_id=str(row["tenant_id"]),
            idempotency_key=str(row["idempotency_key"]),
            trunk_name=str(row["trunk_name"]),
            carrier=str(row["carrier"]),
            sip_uri=str(row["sip_uri"]),
            priority=int(row["priority"]),
            cooldown_until=float(row["cooldown_until"]),
            status=str(row["status"]),
            payload_json=str(row["payload_json"]),
            payload_hash=str(row["payload_hash"]),
            audit_checksum=str(row["audit_checksum"]),
            version=int(row["version"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def create_or_replay_trunk(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        trunk_name: str,
        carrier: str,
        sip_uri: str,
        priority: int,
        cooldown_until: float,
        status: str,
        payload_json: str,
        payload_hash: str,
        audit_checksum: str,
        usage_checksum: str,
    ) -> tuple[TrunkRecord, bool]:
        """Create a trunk or idempotently replay; raises 409 on payload conflict."""
        with self._lock, self._connect() as conn:
            existing_row = conn.execute(
                """
                SELECT * FROM live_call_core_f02_trunks
                WHERE tenant_id = ? AND idempotency_key = ?
                """,
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing_row is not None:
                existing = self._row_to_record(existing_row)
                if existing.payload_hash != payload_hash:
                    raise IdempotencyConflictError(
                        "Idempotency key already used with a different trunk payload."
                    )
                return existing, False

            trunk_id = f"trk_{uuid.uuid4().hex[:16]}"
            now_iso = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO live_call_core_f02_trunks (
                    id, tenant_id, idempotency_key, trunk_name, carrier, sip_uri,
                    priority, cooldown_until, status, payload_json, payload_hash,
                    audit_checksum, version, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    trunk_id,
                    tenant_id,
                    idempotency_key,
                    trunk_name,
                    carrier,
                    sip_uri,
                    priority,
                    cooldown_until,
                    status,
                    payload_json,
                    payload_hash,
                    audit_checksum,
                    now_iso,
                    now_iso,
                ),
            )
            conn.execute(
                """
                INSERT INTO live_call_core_f02_usage_ledger (
                    entry_id, tenant_id, trunk_id, event_type, carrier,
                    units, audit_checksum, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"usg_{uuid.uuid4().hex[:16]}",
                    tenant_id,
                    trunk_id,
                    "trunk_created",
                    carrier,
                    1,
                    usage_checksum,
                    now_iso,
                ),
            )
            created_row = conn.execute(
                "SELECT * FROM live_call_core_f02_trunks WHERE id = ?",
                (trunk_id,),
            ).fetchone()
            assert created_row is not None
            return self._row_to_record(created_row), True

    def get_trunk(self, tenant_id: str, trunk_id: str) -> TrunkRecord | None:
        """Fetch a single trunk strictly scoped to tenant_id."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM live_call_core_f02_trunks
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, trunk_id),
            ).fetchone()
            return self._row_to_record(row) if row is not None else None

    def list_trunks(self, tenant_id: str) -> list[TrunkRecord]:
        """List all trunks for a tenant ordered deterministically by priority."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM live_call_core_f02_trunks
                WHERE tenant_id = ?
                ORDER BY priority ASC, created_at ASC, id ASC
                """,
                (tenant_id,),
            ).fetchall()
            return [self._row_to_record(row) for row in rows]

    def update_trunk(
        self,
        *,
        tenant_id: str,
        trunk_id: str,
        expected_version: int,
        trunk_name: str,
        carrier: str,
        sip_uri: str,
        priority: int,
        cooldown_until: float,
        status: str,
        payload_json: str,
        payload_hash: str,
        audit_checksum: str,
        usage_checksum: str,
    ) -> TrunkRecord:
        """Update a trunk with optimistic locking (expected_version -> 409)."""
        with self._lock, self._connect() as conn:
            existing_row = conn.execute(
                """
                SELECT version FROM live_call_core_f02_trunks
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, trunk_id),
            ).fetchone()
            if existing_row is None:
                raise TrunkNotFoundError(trunk_id)

            current_version = int(existing_row["version"])
            if current_version != expected_version:
                raise VersionConflictError(expected_version, current_version)

            now_iso = _utc_now_iso()
            cursor = conn.execute(
                """
                UPDATE live_call_core_f02_trunks
                SET trunk_name = ?,
                    carrier = ?,
                    sip_uri = ?,
                    priority = ?,
                    cooldown_until = ?,
                    status = ?,
                    payload_json = ?,
                    payload_hash = ?,
                    audit_checksum = ?,
                    version = version + 1,
                    updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    trunk_name,
                    carrier,
                    sip_uri,
                    priority,
                    cooldown_until,
                    status,
                    payload_json,
                    payload_hash,
                    audit_checksum,
                    now_iso,
                    tenant_id,
                    trunk_id,
                    expected_version,
                ),
            )
            if cursor.rowcount == 0:
                refreshed = conn.execute(
                    """
                    SELECT version FROM live_call_core_f02_trunks
                    WHERE tenant_id = ? AND id = ?
                    """,
                    (tenant_id, trunk_id),
                ).fetchone()
                actual = int(refreshed["version"]) if refreshed is not None else -1
                raise VersionConflictError(expected_version, actual)

            conn.execute(
                """
                INSERT INTO live_call_core_f02_usage_ledger (
                    entry_id, tenant_id, trunk_id, event_type, carrier,
                    units, audit_checksum, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"usg_{uuid.uuid4().hex[:16]}",
                    tenant_id,
                    trunk_id,
                    "trunk_updated",
                    carrier,
                    1,
                    usage_checksum,
                    now_iso,
                ),
            )
            updated_row = conn.execute(
                """
                SELECT * FROM live_call_core_f02_trunks
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, trunk_id),
            ).fetchone()
            assert updated_row is not None
            return self._row_to_record(updated_row)

    def delete_trunk(self, tenant_id: str, trunk_id: str) -> bool:
        """Purge a trunk so it never resurrects while keeping usage_ledger immutable."""
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                DELETE FROM live_call_core_f02_trunks
                WHERE tenant_id = ? AND id = ?
                """,
                (tenant_id, trunk_id),
            )
            return cursor.rowcount > 0

    def record_usage(
        self,
        *,
        tenant_id: str,
        trunk_id: str,
        event_type: str,
        carrier: str,
        units: int,
        audit_checksum: str,
    ) -> str:
        """Append an immutable usage accounting record."""
        entry_id = f"usg_{uuid.uuid4().hex[:16]}"
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO live_call_core_f02_usage_ledger (
                    entry_id, tenant_id, trunk_id, event_type, carrier,
                    units, audit_checksum, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry_id,
                    tenant_id,
                    trunk_id,
                    event_type,
                    carrier,
                    units,
                    audit_checksum,
                    _utc_now_iso(),
                ),
            )
        return entry_id

    def get_usage_total(self, tenant_id: str) -> int:
        """Return cumulative immutable usage units for a tenant."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT COALESCE(SUM(units), 0) AS total_units
                FROM live_call_core_f02_usage_ledger
                WHERE tenant_id = ?
                """,
                (tenant_id,),
            ).fetchone()
            return int(row["total_units"]) if row is not None else 0

    def list_usage_entries(self, tenant_id: str) -> list[dict[str, Any]]:
        """List immutable usage ledger rows for a tenant."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT entry_id, tenant_id, trunk_id, event_type, carrier,
                       units, audit_checksum, recorded_at
                FROM live_call_core_f02_usage_ledger
                WHERE tenant_id = ?
                ORDER BY recorded_at ASC, entry_id ASC
                """,
                (tenant_id,),
            ).fetchall()
            return [
                {
                    "entry_id": str(row["entry_id"]),
                    "tenant_id": str(row["tenant_id"]),
                    "trunk_id": str(row["trunk_id"]),
                    "event_type": str(row["event_type"]),
                    "carrier": str(row["carrier"]),
                    "units": int(row["units"]),
                    "audit_checksum": str(row["audit_checksum"]),
                    "recorded_at": str(row["recorded_at"]),
                }
                for row in rows
            ]


class MultiCarrierService:
    """Layer 2: Domain logic, real HMAC-SHA256 crypto, and per-tenant failover."""

    def __init__(
        self,
        repository: MultiCarrierTrunkRepository,
        *,
        signing_secret: str | bytes | None = None,
        seal_secret: str | bytes | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._repo = repository
        explicit_secret = seal_secret if seal_secret is not None else signing_secret
        self._signing_secret: bytes = require_secret(
            DEFAULT_SIGNING_SECRET_ENV,
            explicit_value=explicit_secret,
        )
        self._clock: Callable[[], float] = clock or time.time
        self._state_lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=Path(repository._db_path),
            feature_id="R27-F02",
            seal_secret=self._signing_secret,
        )

    def set_tenant_degraded(self, tenant_id: str, degraded: bool) -> None:
        """Toggle degraded mode strictly for a single tenant (never global)."""
        with self._state_lock:
            if degraded:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)

    def is_tenant_degraded(self, tenant_id: str) -> bool:
        """Return whether the specified tenant is currently in degraded mode."""
        with self._state_lock:
            return tenant_id in self._degraded_tenants

    def verify_routing_signature(
        self,
        signed_payload: Mapping[str, Any],
        signature: str,
    ) -> bool:
        """Verify an HMAC-SHA256 routing proof in constant time."""
        return verify_hmac_sha256(self._signing_secret, signed_payload, signature)

    def _build_canonical_trunk_payload(
        self,
        *,
        trunk_name: str,
        carrier: str,
        sip_uri: str,
        priority: int,
        cooldown_until: float,
        status: str,
        webhook_url: str | None,
        metadata: Mapping[str, Any],
    ) -> dict[str, Any]:
        validated_sip = validate_sip_or_webhook_uri(sip_uri)
        validated_webhook = (
            validate_sip_or_webhook_uri(webhook_url)
            if webhook_url is not None
            else None
        )
        cleaned_status = status.strip().lower()
        if cleaned_status not in ALLOWED_TRUNK_STATUSES:
            raise MultiCarrierError(
                422,
                "INVALID_TRUNK_STATUS",
                f"Unsupported trunk status '{status}'.",
            )
        return {
            "trunk_name": trunk_name.strip(),
            "carrier": carrier.strip(),
            "sip_uri": validated_sip,
            "priority": priority,
            "cooldown_until": float(cooldown_until),
            "status": cleaned_status,
            "webhook_url": validated_webhook,
            "metadata": dict(metadata),
        }

    def create_trunk(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        trunk_name: str,
        carrier: str,
        sip_uri: str,
        priority: int = 100,
        cooldown_until: float = 0.0,
        status: str = "active",
        webhook_url: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> tuple[TrunkRecord, bool]:
        """Create or idempotently replay a SIP trunk with real audit checksums."""
        canonical = self._build_canonical_trunk_payload(
            trunk_name=trunk_name,
            carrier=carrier,
            sip_uri=sip_uri,
            priority=priority,
            cooldown_until=cooldown_until,
            status=status,
            webhook_url=webhook_url,
            metadata=metadata or {},
        )
        payload_json = canonical_json_bytes(canonical).decode("utf-8")
        payload_hash = compute_payload_hash(canonical)
        audit_checksum = compute_hmac_sha256(
            self._signing_secret,
            {
                "tenant_id": tenant_id,
                "idempotency_key": idempotency_key,
                "payload_hash": payload_hash,
            },
        )
        usage_checksum = compute_hmac_sha256(
            self._signing_secret,
            {
                "tenant_id": tenant_id,
                "event_type": "trunk_created",
                "payload_hash": payload_hash,
            },
        )
        return self._repo.create_or_replay_trunk(
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            trunk_name=str(canonical["trunk_name"]),
            carrier=str(canonical["carrier"]),
            sip_uri=str(canonical["sip_uri"]),
            priority=int(canonical["priority"]),
            cooldown_until=float(canonical["cooldown_until"]),
            status=str(canonical["status"]),
            payload_json=payload_json,
            payload_hash=payload_hash,
            audit_checksum=audit_checksum,
            usage_checksum=usage_checksum,
        )

    def get_trunk(self, tenant_id: str, trunk_id: str) -> TrunkRecord:
        """Retrieve a trunk for tenant_id or raise 404."""
        record = self._repo.get_trunk(tenant_id, trunk_id)
        if record is None:
            raise TrunkNotFoundError(trunk_id)
        return record

    def list_trunks(self, tenant_id: str) -> list[TrunkRecord]:
        """List all trunks belonging to tenant_id."""
        return self._repo.list_trunks(tenant_id)

    def update_trunk(
        self,
        *,
        tenant_id: str,
        trunk_id: str,
        expected_version: int,
        trunk_name: str | None = None,
        carrier: str | None = None,
        sip_uri: str | None = None,
        priority: int | None = None,
        cooldown_until: float | None = None,
        status: str | None = None,
        webhook_url: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> TrunkRecord:
        """Update trunk fields under optimistic locking."""
        existing = self._repo.get_trunk(tenant_id, trunk_id)
        if existing is None:
            raise TrunkNotFoundError(trunk_id)

        existing_payload: dict[str, Any] = json.loads(existing.payload_json)
        merged_webhook: str | None = (
            webhook_url
            if webhook_url is not None
            else existing_payload.get("webhook_url")
        )
        merged_metadata: Mapping[str, Any] = (
            metadata if metadata is not None else existing_payload.get("metadata", {})
        )
        canonical = self._build_canonical_trunk_payload(
            trunk_name=trunk_name if trunk_name is not None else existing.trunk_name,
            carrier=carrier if carrier is not None else existing.carrier,
            sip_uri=sip_uri if sip_uri is not None else existing.sip_uri,
            priority=priority if priority is not None else existing.priority,
            cooldown_until=(
                cooldown_until
                if cooldown_until is not None
                else existing.cooldown_until
            ),
            status=status if status is not None else existing.status,
            webhook_url=merged_webhook,
            metadata=merged_metadata,
        )
        payload_json = canonical_json_bytes(canonical).decode("utf-8")
        payload_hash = compute_payload_hash(canonical)
        audit_checksum = compute_hmac_sha256(
            self._signing_secret,
            {
                "tenant_id": tenant_id,
                "trunk_id": trunk_id,
                "expected_version": expected_version,
                "payload_hash": payload_hash,
            },
        )
        usage_checksum = compute_hmac_sha256(
            self._signing_secret,
            {
                "tenant_id": tenant_id,
                "trunk_id": trunk_id,
                "event_type": "trunk_updated",
                "payload_hash": payload_hash,
            },
        )
        return self._repo.update_trunk(
            tenant_id=tenant_id,
            trunk_id=trunk_id,
            expected_version=expected_version,
            trunk_name=str(canonical["trunk_name"]),
            carrier=str(canonical["carrier"]),
            sip_uri=str(canonical["sip_uri"]),
            priority=int(canonical["priority"]),
            cooldown_until=float(canonical["cooldown_until"]),
            status=str(canonical["status"]),
            payload_json=payload_json,
            payload_hash=payload_hash,
            audit_checksum=audit_checksum,
            usage_checksum=usage_checksum,
        )

    def delete_trunk(self, tenant_id: str, trunk_id: str) -> int:
        """Delete a trunk without decrementing immutable usage accounting."""
        deleted = self._repo.delete_trunk(tenant_id, trunk_id)
        if not deleted:
            raise TrunkNotFoundError(trunk_id)
        return self._repo.get_usage_total(tenant_id)

    def get_usage_total(self, tenant_id: str) -> int:
        """Return total immutable usage units for a tenant."""
        return self._repo.get_usage_total(tenant_id)

    def route_call(
        self,
        *,
        tenant_id: str,
        destination: str,
        call_id: str | None = None,
        preferred_carrier: str | None = None,
    ) -> RoutingDecision:
        """Select the highest-priority eligible carrier with signed routing proof.

        Cooldowns are strictly enforced even when the tenant is in degraded mode,
        and iteration never short-circuits on a cooled-down carrier when another
        eligible carrier exists.
        """
        started = time.perf_counter()
        now = self._clock()
        degraded_mode = self.is_tenant_degraded(tenant_id)
        trunks = self._repo.list_trunks(tenant_id)

        active_trunks = [t for t in trunks if t.status == "active"]
        if preferred_carrier:
            pref_lower = preferred_carrier.strip().lower()
            ordered_trunks = sorted(
                active_trunks,
                key=lambda t: (
                    0 if t.carrier.lower() == pref_lower else 1,
                    t.priority,
                    t.id,
                ),
            )
        else:
            ordered_trunks = sorted(
                active_trunks,
                key=lambda t: (t.priority, t.id),
            )

        selected: TrunkRecord | None = None
        skipped_cooldown: list[str] = []

        for candidate in ordered_trunks:
            if candidate.cooldown_until > now:
                skipped_cooldown.append(candidate.id)
                continue
            selected = candidate
            break

        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)

        if selected is None:
            self.set_tenant_degraded(tenant_id, True)
            raise ProviderUnavailableError(
                "No eligible SIP carrier trunk available; all active trunks are "
                "absent or in cooldown.",
                details={
                    "tenant_id": tenant_id,
                    "degraded_mode": True,
                    "fallback_mode": "deterministic_failover_exhausted",
                    "latency_ms": latency_ms,
                    "skipped_cooldown_trunk_ids": skipped_cooldown,
                },
            )

        decision_id = f"rte_{uuid.uuid4().hex[:16]}"
        resolved_call_id = (call_id or "").strip() or f"call_{uuid.uuid4().hex[:12]}"
        routed_at = _utc_now_iso()

        signed_payload: dict[str, Any] = {
            "decision_id": decision_id,
            "tenant_id": tenant_id,
            "call_id": resolved_call_id,
            "destination": destination.strip(),
            "selected_trunk_id": selected.id,
            "selected_carrier": selected.carrier,
            "sip_uri": selected.sip_uri,
            "priority": selected.priority,
            "degraded_mode": degraded_mode,
            "skipped_cooldown_trunk_ids": skipped_cooldown,
            "routed_at": routed_at,
        }
        signature = compute_hmac_sha256(self._signing_secret, signed_payload)

        self._repo.record_usage(
            tenant_id=tenant_id,
            trunk_id=selected.id,
            event_type="route_selected",
            carrier=selected.carrier,
            units=1,
            audit_checksum=signature,
        )

        return RoutingDecision(
            decision_id=decision_id,
            tenant_id=tenant_id,
            call_id=resolved_call_id,
            destination=destination.strip(),
            selected_trunk_id=selected.id,
            selected_carrier=selected.carrier,
            sip_uri=selected.sip_uri,
            priority=selected.priority,
            degraded_mode=degraded_mode,
            skipped_cooldown_trunk_ids=tuple(skipped_cooldown),
            latency_ms=latency_ms,
            routed_at=routed_at,
            signed_payload=signed_payload,
            signature=signature,
        )


class CreateTrunkRequest(BaseModel):
    """Request payload for creating or replaying a SIP trunk."""

    model_config = ConfigDict(extra="forbid")

    idempotency_key: str = Field(..., min_length=1, max_length=128)
    trunk_name: str = Field(..., min_length=1, max_length=128)
    carrier: str = Field(..., min_length=1, max_length=128)
    sip_uri: str = Field(..., min_length=5, max_length=512)
    priority: int = Field(default=100, ge=1, le=10000)
    cooldown_until: float = Field(default=0.0, ge=0.0)
    status: str = Field(default="active", min_length=1, max_length=32)
    webhook_url: str | None = Field(default=None, max_length=512)
    metadata: dict[str, Any] = Field(default_factory=dict)


class UpdateTrunkRequest(BaseModel):
    """Request payload for optimistic-locked SIP trunk updates."""

    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(..., ge=1)
    trunk_name: str | None = Field(default=None, min_length=1, max_length=128)
    carrier: str | None = Field(default=None, min_length=1, max_length=128)
    sip_uri: str | None = Field(default=None, min_length=5, max_length=512)
    priority: int | None = Field(default=None, ge=1, le=10000)
    weight: int | None = Field(default=None, ge=1, le=10000)
    cooldown_until: float | None = Field(default=None, ge=0.0)
    status: str | None = Field(default=None, min_length=1, max_length=32)
    webhook_url: str | None = Field(default=None, max_length=512)
    metadata: dict[str, Any] | None = None


class RouteCallRequest(BaseModel):
    """Request payload for carrier failover routing.

    Extra client fields (such as spoofed client-side latency) are ignored.
    """

    model_config = ConfigDict(extra="ignore")

    destination: str = Field(..., min_length=3, max_length=64)
    call_id: str | None = Field(default=None, max_length=128)
    preferred_carrier: str | None = Field(default=None, max_length=128)


class DegradedModeRequest(BaseModel):
    """Request payload for toggling per-tenant degraded mode."""

    model_config = ConfigDict(extra="forbid")

    degraded: bool


def _format_sse_frame(event_name: str, payload: Mapping[str, Any]) -> str:
    """Format a CloudEvents 1.0 payload as a single Server-Sent Events frame."""
    event_id = str(payload.get("id", ""))
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return f"id: {event_id}\nevent: {event_name}\ndata: {serialized}\n\n"


def create_app(
    db_path: str | Path,
    auth_guard: LiveCallAuthGuard | None = None,
    *,
    signing_secret: str | bytes | None = None,
    seal_secret: str | bytes | None = None,
    clock: Callable[[], float] | None = None,
) -> FastAPI:
    """Layer 3: Create fail-closed authenticated FastAPI v2 application."""
    guard = auth_guard or LiveCallAuthGuard()
    repository = MultiCarrierTrunkRepository(db_path)
    service = MultiCarrierService(
        repository,
        signing_secret=signing_secret,
        seal_secret=seal_secret,
        clock=clock,
    )

    app = FastAPI(
        title="R27-F02 Multi-Carrier PSTN SIP Trunk Mesh",
        version="2.0.0",
    )
    app.state.auth_guard = guard
    app.state.repository = repository
    app.state.service = service

    def _authorize(request: Request, tier: RoleTier) -> AuthenticatedPrincipal:
        return guard.authenticate_and_authorize(
            dict(request.headers),
            required_tier=tier,
            cookies=dict(request.cookies),
        )

    @app.exception_handler(AuthError)
    async def _handle_auth_error(request: Request, exc: Exception) -> JSONResponse:
        if isinstance(exc, AuthError):
            correlation_id = request.headers.get("x-correlation-id", "")
            return auth_error_response(exc, correlation_id=correlation_id)
        return JSONResponse(status_code=500, content={"code": "INTERNAL_ERROR"})

    @app.exception_handler(MultiCarrierError)
    async def _handle_domain_error(request: Request, exc: Exception) -> JSONResponse:
        if isinstance(exc, MultiCarrierError):
            correlation_id = request.headers.get("x-correlation-id", "")
            return JSONResponse(
                status_code=exc.status_code,
                content={
                    "code": exc.code,
                    "message": exc.message,
                    "retryable": exc.retryable,
                    "degraded_fallback_used": exc.degraded_fallback_used,
                    "correlation_id": correlation_id,
                    "details": exc.details,
                },
                headers={"Cache-Control": "no-store"},
            )
        return JSONResponse(status_code=500, content={"code": "INTERNAL_ERROR"})

    @app.post(API_BASE_PATH)
    async def create_trunk_endpoint(
        request: Request,
        body: CreateTrunkRequest,
    ) -> JSONResponse:
        principal = _authorize(request, RoleTier.EDITOR)
        record, created = service.create_trunk(
            tenant_id=principal.tenant_id,
            idempotency_key=body.idempotency_key,
            trunk_name=body.trunk_name,
            carrier=body.carrier,
            sip_uri=body.sip_uri,
            priority=body.priority,
            cooldown_until=body.cooldown_until,
            status=body.status,
            webhook_url=body.webhook_url,
            metadata=body.metadata,
        )
        cloudevent = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=record.id,
            tenant_id=principal.tenant_id,
            data={
                "action": "trunk_created" if created else "trunk_replayed",
                "trunk_id": record.id,
                "trunk_name": record.trunk_name,
                "carrier": record.carrier,
                "priority": record.priority,
                "status": record.status,
                "version": record.version,
            },
        )
        return JSONResponse(
            status_code=201 if created else 200,
            content={
                "replayed": not created,
                "trunk": record.to_dict(),
                "cloudevent": cloudevent,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(API_BASE_PATH)
    async def list_trunks_endpoint(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _authorize(request, RoleTier.VIEWER)
        trunks = [item.to_dict() for item in service.list_trunks(principal.tenant_id)]
        page = paginate_items(trunks, limit=limit, offset=offset)
        return JSONResponse(
            status_code=200,
            content={
                "tenant_id": principal.tenant_id,
                "degraded_mode": service.is_tenant_degraded(principal.tenant_id),
                "usage_total": service.get_usage_total(principal.tenant_id),
                "trunks": page["items"],
                "total": page["total"],
                "limit": page["limit"],
                "offset": page["offset"],
                "has_more": page["has_more"],
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/health")
    def carrier_health(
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
                "feature_id": "R27-F02",
                "tenant_id": principal.tenant_id,
                "status": "degraded" if degraded else "healthy",
                "degraded_fallback_used": degraded,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/stream")
    async def stream_trunks_endpoint(request: Request) -> StreamingResponse:
        principal = _authorize(request, RoleTier.VIEWER)
        trunks = service.list_trunks(principal.tenant_id)
        degraded_mode = service.is_tenant_degraded(principal.tenant_id)
        usage_total = service.get_usage_total(principal.tenant_id)

        async def _event_stream() -> AsyncIterator[str]:
            snapshot_event = build_cloudevent(
                event_type=CLOUDEVENT_TYPE,
                source=API_BASE_PATH,
                subject=f"tenant/{principal.tenant_id}",
                tenant_id=principal.tenant_id,
                data={
                    "action": "mesh_snapshot",
                    "tenant_id": principal.tenant_id,
                    "degraded_mode": degraded_mode,
                    "usage_total": usage_total,
                    "trunk_count": len(trunks),
                },
            )
            yield _format_sse_frame("cloudevent", snapshot_event)
            for item in trunks:
                trunk_event = build_cloudevent(
                    event_type=CLOUDEVENT_TYPE,
                    source=API_BASE_PATH,
                    subject=item.id,
                    tenant_id=principal.tenant_id,
                    data={
                        "action": "trunk_state",
                        "trunk_id": item.id,
                        "trunk_name": item.trunk_name,
                        "carrier": item.carrier,
                        "priority": item.priority,
                        "status": item.status,
                        "version": item.version,
                    },
                )
                yield _format_sse_frame("cloudevent", trunk_event)

        return StreamingResponse(
            _event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-store",
                "X-Accel-Buffering": "no",
            },
        )

    @app.post(f"{API_BASE_PATH}/route")
    async def route_call_endpoint(
        request: Request,
        body: RouteCallRequest,
    ) -> JSONResponse:
        principal = _authorize(request, RoleTier.VIEWER)
        decision = service.route_call(
            tenant_id=principal.tenant_id,
            destination=body.destination,
            call_id=body.call_id,
            preferred_carrier=body.preferred_carrier,
        )
        response_payload = decision.to_dict()
        response_payload["cloudevent"] = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=decision.decision_id,
            tenant_id=principal.tenant_id,
            data={
                "action": "call_routed",
                "decision_id": decision.decision_id,
                "call_id": decision.call_id,
                "destination": decision.destination,
                "selected_trunk_id": decision.selected_trunk_id,
                "selected_carrier": decision.selected_carrier,
                "degraded_mode": decision.degraded_mode,
                "latency_ms": decision.latency_ms,
            },
        )
        return JSONResponse(
            status_code=200,
            content=response_payload,
            headers={"Cache-Control": "no-store"},
        )

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    async def toggle_degraded_mode_endpoint(
        request: Request,
        body: DegradedModeRequest,
    ) -> JSONResponse:
        principal = _authorize(request, RoleTier.EDITOR)
        service.set_tenant_degraded(principal.tenant_id, body.degraded)
        is_degraded = service.is_tenant_degraded(principal.tenant_id)
        cloudevent = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=f"tenant/{principal.tenant_id}/degraded-mode",
            tenant_id=principal.tenant_id,
            data={
                "action": "degraded_mode_updated",
                "tenant_id": principal.tenant_id,
                "degraded_mode": is_degraded,
            },
        )
        return JSONResponse(
            status_code=200,
            content={
                "tenant_id": principal.tenant_id,
                "degraded_mode": is_degraded,
                "cloudevent": cloudevent,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get(f"{API_BASE_PATH}/{{trunk_id}}")
    async def get_trunk_endpoint(
        request: Request,
        trunk_id: str,
    ) -> JSONResponse:
        principal = _authorize(request, RoleTier.VIEWER)
        record = service.get_trunk(principal.tenant_id, trunk_id)
        return JSONResponse(
            status_code=200,
            content={"trunk": record.to_dict()},
            headers={"Cache-Control": "no-store"},
        )

    @app.put(f"{API_BASE_PATH}/{{trunk_id}}")
    async def update_trunk_endpoint(
        request: Request,
        trunk_id: str,
        body: UpdateTrunkRequest,
    ) -> JSONResponse:
        principal = _authorize(request, RoleTier.EDITOR)
        effective_priority = body.priority if body.priority is not None else body.weight
        updated = service.update_trunk(
            tenant_id=principal.tenant_id,
            trunk_id=trunk_id,
            expected_version=body.expected_version,
            trunk_name=body.trunk_name,
            carrier=body.carrier,
            sip_uri=body.sip_uri,
            priority=effective_priority,
            cooldown_until=body.cooldown_until,
            status=body.status,
            webhook_url=body.webhook_url,
            metadata=body.metadata,
        )
        return JSONResponse(
            status_code=200,
            content={"trunk": updated.to_dict()},
            headers={"Cache-Control": "no-store"},
        )

    @app.patch(f"{API_BASE_PATH}/{{trunk_id}}")
    async def patch_trunk_endpoint(
        request: Request,
        trunk_id: str,
        body: UpdateTrunkRequest,
    ) -> JSONResponse:
        principal = _authorize(request, RoleTier.EDITOR)
        effective_priority = body.priority if body.priority is not None else body.weight
        updated = service.update_trunk(
            tenant_id=principal.tenant_id,
            trunk_id=trunk_id,
            expected_version=body.expected_version,
            trunk_name=body.trunk_name,
            carrier=body.carrier,
            sip_uri=body.sip_uri,
            priority=effective_priority,
            cooldown_until=body.cooldown_until,
            status=body.status,
            webhook_url=body.webhook_url,
            metadata=body.metadata,
        )
        cloudevent = build_cloudevent(
            event_type=CLOUDEVENT_TYPE,
            source=API_BASE_PATH,
            subject=updated.id,
            tenant_id=principal.tenant_id,
            data={
                "action": "trunk_updated",
                "trunk_id": updated.id,
                "priority": updated.priority,
                "status": updated.status,
                "version": updated.version,
            },
        )
        return JSONResponse(
            status_code=200,
            content={"trunk": updated.to_dict(), "cloudevent": cloudevent},
            headers={"Cache-Control": "no-store"},
        )

    @app.delete(f"{API_BASE_PATH}/{{trunk_id}}")
    async def delete_trunk_endpoint(
        request: Request,
        trunk_id: str,
    ) -> JSONResponse:
        principal = _authorize(request, RoleTier.ADMIN)
        usage_total = service.delete_trunk(principal.tenant_id, trunk_id)
        return JSONResponse(
            status_code=200,
            content={
                "deleted": True,
                "trunk_id": trunk_id,
                "usage_total": usage_total,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/ui/r27-f02")
    async def ui_console_endpoint() -> HTMLResponse:
        return HTMLResponse(
            content=render_console_html(base_path=API_BASE_PATH),
            status_code=200,
        )

    _hardening_started = time.perf_counter()
    attach_feature_hardening_routes(
        app,
        feature_id="R27-F02",
        api_base="/api/v2/live_call/multi-carrier-pstn-sip-trunk-mesh",
        db_path=Path(db_path),
        auth_guard=guard,
        seal_secret=service._signing_secret,
    )
    app.state.hardening_init_ms = round(
        (time.perf_counter() - _hardening_started) * 1000.0, 3
    )

    return app


create_r27_f02_app = create_app

__all__ = [
    "API_BASE_PATH",
    "BASE_PATH",
    "CLOUDEVENT_TYPE",
    "ConfigValidationError",
    "CreateTrunkRequest",
    "DegradedModeRequest",
    "IdempotencyConflictError",
    "MultiCarrierError",
    "MultiCarrierService",
    "MultiCarrierTrunkRepository",
    "ProviderUnavailableError",
    "RouteCallRequest",
    "RoutingDecision",
    "SsrfValidationError",
    "TrunkNotFoundError",
    "TrunkRecord",
    "UpdateTrunkRequest",
    "VersionConflictError",
    "create_app",
    "create_r27_f02_app",
    "validate_sip_or_webhook_uri",
]
