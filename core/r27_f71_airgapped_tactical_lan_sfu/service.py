"""R27-F71: 100% 4-layer hardened Offline Air-Gapped Tactical LAN SFU Mode."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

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

from .ui import render_tactical_lan_sfu_console

FEATURE_ID = "R27-F71"
FEATURE_SLUG = "offline-air-gapped-tactical-lan-sfu-mode"
API_BASE_PATH = f"/api/v2/live_call/{FEATURE_SLUG}"
UI_BASE_PATH = "/ui/r27-f71"
CLOUDEVENT_TYPE = "com.sonora.r27.offline_air_gapped_tactical_lan_sfu_mode.v1"
LEDGER_TABLE = "f71_usage_ledger"
MIGRATION_PATH = (
    Path(__file__).resolve().parent
    / "migrations"
    / "001_live_call_core_f71_tactical_lan_sfu.sql"
)

ClockSyncMode = Literal["local_monotonic_clock_sync", "lan_ntp_sync"]
RoomStatus = Literal["active", "standby", "archived"]

DEGRADED_EFFECTIVE_MODE = "lan_monotonic_clock_hold"
NORMAL_EFFECTIVE_MODE = "normal"

DEFAULT_LAN_SUBNET_CIDR = "10.42.0.0/24"
DEFAULT_MDNS_SERVICE_NAME = "_livecall-sfu._udp.local"
DEFAULT_LOCAL_STT_ENDPOINT = "http://10.42.0.10:8081"
DEFAULT_LOCAL_TTS_ENDPOINT = "http://10.42.0.11:8082"

_ALLOWED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
)
_ALLOWED_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("fc00::/7"),
)
_ALLOWED_ENDPOINT_SCHEMES: frozenset[str] = frozenset({"http", "https", "ws", "wss"})


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _is_allowed_private_network(
    net: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> bool:
    if isinstance(net, ipaddress.IPv4Network):
        return any(net.subnet_of(allowed) for allowed in _ALLOWED_IPV4_NETWORKS)
    return any(net.subnet_of(allowed) for allowed in _ALLOWED_IPV6_NETWORKS)


def _is_allowed_private_address(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    if isinstance(addr, ipaddress.IPv4Address):
        return any(addr in allowed for allowed in _ALLOWED_IPV4_NETWORKS)
    return any(addr in allowed for allowed in _ALLOWED_IPV6_NETWORKS)


def _validate_lan_subnet_cidr(cidr: str) -> str | None:
    """Return error message if CIDR violates the zero-WAN invariant, else None."""
    stripped = cidr.strip()
    if not stripped:
        return "lan_subnet_cidr must not be empty"
    try:
        net = ipaddress.ip_network(stripped, strict=False)
    except ValueError:
        return f"Invalid LAN subnet CIDR: {stripped}"
    if not _is_allowed_private_network(net):
        return f"WAN/public subnet CIDR rejected by zero-WAN policy: {stripped}"
    return None


def _validate_local_endpoint(field_name: str, endpoint: str) -> str | None:
    """Return error message if endpoint violates the zero-WAN invariant, else None."""
    stripped = endpoint.strip()
    parsed = urlparse(stripped)
    if parsed.scheme.lower() not in _ALLOWED_ENDPOINT_SCHEMES:
        return f"{field_name} must use http/https/ws/wss scheme on a local host"
    host = parsed.hostname
    if not host:
        return f"{field_name} is missing a valid local hostname or IP"
    host_lower = host.lower().rstrip(".")
    try:
        addr = ipaddress.ip_address(host_lower)
    except ValueError:
        if host_lower == "localhost" or (
            host_lower.endswith(".local") and len(host_lower) > len(".local")
        ):
            return None
        return f"External hostname '{host}' in {field_name} rejected by zero-WAN policy"
    if not _is_allowed_private_address(addr):
        return f"Public WAN IP '{host}' in {field_name} rejected by zero-WAN policy"
    return None


def _validate_peer_ip(peer_ip: str) -> str | None:
    """Return error message if peer IP violates the zero-WAN invariant, else None."""
    stripped = peer_ip.strip()
    try:
        addr = ipaddress.ip_address(stripped)
    except ValueError:
        return f"Invalid peer LAN IP address: {stripped}"
    if not _is_allowed_private_address(addr):
        return f"Public WAN peer IP '{stripped}' rejected by zero-WAN policy"
    return None


def _resolve_clock_sync_mode(
    ntp_available: bool, requested_mode: ClockSyncMode | None
) -> tuple[ClockSyncMode | None, str | None]:
    """Select clock_sync_mode from NTP availability or reject impossible request."""
    if not ntp_available:
        if requested_mode == "lan_ntp_sync":
            return (
                None,
                "lan_ntp_sync requires ntp_available=True; fallback is local_monotonic_clock_sync",
            )
        return "local_monotonic_clock_sync", None
    return requested_mode if requested_mode is not None else "lan_ntp_sync", None


def _effective_mode(degraded: bool) -> str:
    return DEGRADED_EFFECTIVE_MODE if degraded else NORMAL_EFFECTIVE_MODE


class TokenBucketLimiter:
    """Thread-safe per-tenant adaptive token-bucket rate limiter."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._buckets: dict[str, tuple[float, float]] = {}

    def allow(self, tenant_id: str, *, rate_rps: int = 40, burst: int = 80) -> bool:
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


class CreateLanRoomRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    lan_subnet_cidr: str = Field(
        default=DEFAULT_LAN_SUBNET_CIDR, min_length=1, max_length=64
    )
    mdns_service_name: str = Field(
        default=DEFAULT_MDNS_SERVICE_NAME, min_length=1, max_length=128
    )
    local_stt_endpoint: str = Field(
        default=DEFAULT_LOCAL_STT_ENDPOINT, min_length=1, max_length=256
    )
    local_tts_endpoint: str = Field(
        default=DEFAULT_LOCAL_TTS_ENDPOINT, min_length=1, max_length=256
    )
    ntp_available: bool = False
    clock_sync_mode: ClockSyncMode | None = None
    max_lan_peers: int = Field(default=32, ge=1, le=512)
    external_egress_blocked: bool = True


class UpdateLanRoomRequest(BaseModel):
    expected_version: int = Field(ge=1)
    name: str | None = Field(default=None, min_length=1, max_length=128)
    lan_subnet_cidr: str | None = Field(default=None, min_length=1, max_length=64)
    mdns_service_name: str | None = Field(default=None, min_length=1, max_length=128)
    local_stt_endpoint: str | None = Field(default=None, min_length=1, max_length=256)
    local_tts_endpoint: str | None = Field(default=None, min_length=1, max_length=256)
    ntp_available: bool | None = None
    clock_sync_mode: ClockSyncMode | None = None
    max_lan_peers: int | None = Field(default=None, ge=1, le=512)
    external_egress_blocked: bool | None = None
    status: RoomStatus | None = None


class RegisterLanPeerRequest(BaseModel):
    callsign: str = Field(min_length=1, max_length=64)
    peer_ip: str = Field(min_length=1, max_length=64)


class DegradedModeRequest(BaseModel):
    enabled: bool


class AirGappedLanSfuRepository:
    """SQLite WAL-backed repository for R27-F71 Offline Air-Gapped Tactical LAN SFU Mode."""

    def __init__(self, db_path: Path, seal_secret: bytes) -> None:
        self._db_path = db_path
        self._seal_secret = seal_secret
        self._lock = threading.RLock()
        self._degraded_tenants = SQLiteDegradedStateStore(
            db_path=self._db_path,
            feature_id=FEATURE_ID,
            seal_secret=self._seal_secret,
        )
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        sql = MIGRATION_PATH.read_text(encoding="utf-8")
        with self._lock, self._connect() as conn:
            conn.executescript(sql)
            conn.commit()

    def _append_ledger_locked(
        self,
        conn: sqlite3.Connection,
        tenant_id: str,
        room_id: str | None,
        event_type: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        prev_row = conn.execute(
            f"""
            SELECT entry_hash FROM {LEDGER_TABLE}
            WHERE tenant_id = ?
            ORDER BY rowid DESC LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        prev_hash = str(prev_row["entry_hash"]) if prev_row else "0" * 64
        entry_id = f"led_f71_{uuid.uuid4().hex[:16]}"
        created_at = _utc_now_iso()
        canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        digest_input = (
            f"{prev_hash}|{entry_id}|{tenant_id}|{event_type}|"
            f"{canonical_payload}|{created_at}"
        )
        entry_hash = hashlib.sha256(digest_input.encode()).hexdigest()
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "entry_id": entry_id,
                "tenant_id": tenant_id,
                "room_id": room_id,
                "event_type": event_type,
                "payload_json": canonical_payload,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "created_at": created_at,
            },
        )
        conn.execute(
            f"""
            INSERT INTO {LEDGER_TABLE}
                (entry_id, tenant_id, room_id, event_type, payload_json, prev_hash, entry_hash, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                tenant_id,
                room_id,
                event_type,
                canonical_payload,
                prev_hash,
                entry_hash,
                seal,
                created_at,
            ),
        )
        return {
            "entry_id": entry_id,
            "tenant_id": tenant_id,
            "room_id": room_id,
            "event_type": event_type,
            "entry_hash": entry_hash,
            "hmac_seal": seal,
            "created_at": created_at,
        }

    def _row_to_room(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "name": str(row["name"]),
            "lan_subnet_cidr": str(row["lan_subnet_cidr"]),
            "mdns_service_name": str(row["mdns_service_name"]),
            "local_stt_endpoint": str(row["local_stt_endpoint"]),
            "local_tts_endpoint": str(row["local_tts_endpoint"]),
            "ntp_available": bool(row["ntp_available"]),
            "clock_sync_mode": str(row["clock_sync_mode"]),
            "max_lan_peers": int(row["max_lan_peers"]),
            "external_egress_blocked": bool(row["external_egress_blocked"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def set_degraded(self, tenant_id: str, enabled: bool) -> bool:
        self._degraded_tenants.set_degraded(tenant_id, enabled)
        with self._lock, self._connect() as conn:
            self._append_ledger_locked(
                conn,
                tenant_id,
                None,
                "degraded_mode.updated",
                {
                    "enabled": enabled,
                    "effective_mode": _effective_mode(enabled),
                },
            )
            conn.commit()
        return enabled

    def is_degraded(self, tenant_id: str) -> bool:
        return self._degraded_tenants.is_degraded(tenant_id)

    def create_room(
        self,
        tenant_id: str,
        req: CreateLanRoomRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if not req.external_egress_blocked:
            return 403, {
                "code": "ZERO_WAN_EGRESS_VIOLATION",
                "message": "external_egress_blocked must remain true in air-gapped tactical LAN mode",
            }
        cidr_err = _validate_lan_subnet_cidr(req.lan_subnet_cidr)
        if cidr_err is not None:
            return 403, {"code": "ZERO_WAN_EGRESS_VIOLATION", "message": cidr_err}
        stt_err = _validate_local_endpoint("local_stt_endpoint", req.local_stt_endpoint)
        if stt_err is not None:
            return 403, {"code": "ZERO_WAN_EGRESS_VIOLATION", "message": stt_err}
        tts_err = _validate_local_endpoint("local_tts_endpoint", req.local_tts_endpoint)
        if tts_err is not None:
            return 403, {"code": "ZERO_WAN_EGRESS_VIOLATION", "message": tts_err}

        clock_mode, clock_err = _resolve_clock_sync_mode(
            req.ntp_available, req.clock_sync_mode
        )
        if clock_err is not None or clock_mode is None:
            return 400, {
                "code": "INVALID_CLOCK_SYNC_MODE",
                "message": clock_err or "Invalid clock_sync_mode",
            }

        with self._lock, self._connect() as conn:
            if idempotency_key:
                cached = conn.execute(
                    """
                    SELECT response_status, response_json
                    FROM f71_idempotency
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if cached is not None:
                    return int(cached["response_status"]), json.loads(
                        str(cached["response_json"])
                    )

            room_id = f"lan71_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()
            normalized_cidr = str(
                ipaddress.ip_network(req.lan_subnet_cidr.strip(), strict=False)
            )
            conn.execute(
                """
                INSERT INTO f71_lan_sfu_rooms
                    (id, tenant_id, name, lan_subnet_cidr, mdns_service_name,
                     local_stt_endpoint, local_tts_endpoint, ntp_available,
                     clock_sync_mode, max_lan_peers, external_egress_blocked,
                     status, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'active', 1, ?, ?)
                """,
                (
                    room_id,
                    tenant_id,
                    req.name.strip(),
                    normalized_cidr,
                    req.mdns_service_name.strip(),
                    req.local_stt_endpoint.strip(),
                    req.local_tts_endpoint.strip(),
                    1 if req.ntp_available else 0,
                    clock_mode,
                    req.max_lan_peers,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM f71_lan_sfu_rooms WHERE tenant_id = ? AND id = ?",
                (tenant_id, room_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_room(row)
            self._append_ledger_locked(
                conn,
                tenant_id,
                room_id,
                "room.created",
                {
                    "name": item["name"],
                    "lan_subnet_cidr": item["lan_subnet_cidr"],
                    "clock_sync_mode": item["clock_sync_mode"],
                    "external_egress_blocked": True,
                },
            )
            degraded = self.is_degraded(tenant_id)
            body: dict[str, Any] = {
                "item": item,
                "degraded_mode": degraded,
                "effective_mode": _effective_mode(degraded),
            }
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO f71_idempotency
                        (tenant_id, idempotency_key, response_status, response_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
            return 201, body

    def list_rooms(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM f71_lan_sfu_rooms WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
            return [self._row_to_room(r) for r in rows]

    def get_room(self, tenant_id: str, room_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM f71_lan_sfu_rooms WHERE tenant_id = ? AND id = ?",
                (tenant_id, room_id),
            ).fetchone()
            return self._row_to_room(row) if row is not None else None

    def update_room(
        self, tenant_id: str, room_id: str, req: UpdateLanRoomRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM f71_lan_sfu_rooms WHERE tenant_id = ? AND id = ?",
                (tenant_id, room_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "ROOM_NOT_FOUND",
                    "message": "Air-gapped LAN SFU room not found",
                }
            current_version = int(row["version"])
            if req.expected_version != current_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, got {current_version}",
                }

            new_egress_blocked = (
                req.external_egress_blocked
                if req.external_egress_blocked is not None
                else bool(row["external_egress_blocked"])
            )
            if not new_egress_blocked:
                return 403, {
                    "code": "ZERO_WAN_EGRESS_VIOLATION",
                    "message": "external_egress_blocked cannot be disabled in air-gapped tactical LAN mode",
                }

            raw_cidr = (
                req.lan_subnet_cidr
                if req.lan_subnet_cidr is not None
                else str(row["lan_subnet_cidr"])
            )
            cidr_err = _validate_lan_subnet_cidr(raw_cidr)
            if cidr_err is not None:
                return 403, {"code": "ZERO_WAN_EGRESS_VIOLATION", "message": cidr_err}
            new_cidr = str(ipaddress.ip_network(raw_cidr.strip(), strict=False))

            new_stt = (
                req.local_stt_endpoint.strip()
                if req.local_stt_endpoint is not None
                else str(row["local_stt_endpoint"])
            )
            stt_err = _validate_local_endpoint("local_stt_endpoint", new_stt)
            if stt_err is not None:
                return 403, {"code": "ZERO_WAN_EGRESS_VIOLATION", "message": stt_err}

            new_tts = (
                req.local_tts_endpoint.strip()
                if req.local_tts_endpoint is not None
                else str(row["local_tts_endpoint"])
            )
            tts_err = _validate_local_endpoint("local_tts_endpoint", new_tts)
            if tts_err is not None:
                return 403, {"code": "ZERO_WAN_EGRESS_VIOLATION", "message": tts_err}

            new_ntp = (
                req.ntp_available
                if req.ntp_available is not None
                else bool(row["ntp_available"])
            )
            clock_mode, clock_err = _resolve_clock_sync_mode(
                new_ntp, req.clock_sync_mode
            )
            if clock_err is not None or clock_mode is None:
                return 400, {
                    "code": "INVALID_CLOCK_SYNC_MODE",
                    "message": clock_err or "Invalid clock_sync_mode",
                }

            new_name = req.name.strip() if req.name is not None else str(row["name"])
            new_mdns = (
                req.mdns_service_name.strip()
                if req.mdns_service_name is not None
                else str(row["mdns_service_name"])
            )
            new_max_peers = (
                req.max_lan_peers
                if req.max_lan_peers is not None
                else int(row["max_lan_peers"])
            )
            new_status = req.status if req.status is not None else str(row["status"])
            now = _utc_now_iso()

            conn.execute(
                """
                UPDATE f71_lan_sfu_rooms
                SET name = ?, lan_subnet_cidr = ?, mdns_service_name = ?,
                    local_stt_endpoint = ?, local_tts_endpoint = ?,
                    ntp_available = ?, clock_sync_mode = ?, max_lan_peers = ?,
                    external_egress_blocked = 1, status = ?,
                    version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    new_name,
                    new_cidr,
                    new_mdns,
                    new_stt,
                    new_tts,
                    1 if new_ntp else 0,
                    clock_mode,
                    new_max_peers,
                    new_status,
                    now,
                    tenant_id,
                    room_id,
                    current_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM f71_lan_sfu_rooms WHERE tenant_id = ? AND id = ?",
                (tenant_id, room_id),
            ).fetchone()
            assert updated is not None
            self._append_ledger_locked(
                conn,
                tenant_id,
                room_id,
                "room.updated",
                {
                    "version": current_version + 1,
                    "lan_subnet_cidr": new_cidr,
                    "ntp_available": new_ntp,
                    "clock_sync_mode": clock_mode,
                    "status": new_status,
                },
            )
            conn.commit()
            degraded = self.is_degraded(tenant_id)
            return 200, {
                "item": self._row_to_room(updated),
                "degraded_mode": degraded,
                "effective_mode": _effective_mode(degraded),
            }

    def delete_room(self, tenant_id: str, room_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM f71_lan_sfu_rooms WHERE tenant_id = ? AND id = ?",
                (tenant_id, room_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "ROOM_NOT_FOUND",
                    "message": "Air-gapped LAN SFU room not found",
                }
            self._append_ledger_locked(
                conn,
                tenant_id,
                None,
                "room.deleted",
                {"deleted_room_id": room_id},
            )
            conn.commit()
            return 200, {"deleted": True, "id": room_id}

    def register_peer(
        self, tenant_id: str, room_id: str, req: RegisterLanPeerRequest
    ) -> tuple[int, dict[str, Any]]:
        ip_err = _validate_peer_ip(req.peer_ip)
        if ip_err is not None:
            return 403, {"code": "ZERO_WAN_EGRESS_VIOLATION", "message": ip_err}

        degraded = self.is_degraded(tenant_id)
        eff_mode = _effective_mode(degraded)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM f71_lan_sfu_rooms WHERE tenant_id = ? AND id = ?",
                (tenant_id, room_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "ROOM_NOT_FOUND",
                    "message": "Air-gapped LAN SFU room not found",
                }
            count_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM f71_lan_peers WHERE tenant_id = ? AND room_id = ?",
                (tenant_id, room_id),
            ).fetchone()
            current_peers = int(count_row["cnt"]) if count_row is not None else 0
            max_peers = int(row["max_lan_peers"])
            if current_peers >= max_peers:
                return 409, {
                    "code": "LAN_PEER_CAPACITY_EXCEEDED",
                    "message": f"Room reached max_lan_peers={max_peers}",
                }

            peer_id = f"peer71_{uuid.uuid4().hex[:16]}"
            clock_mode = str(row["clock_sync_mode"])
            normalized_ip = str(ipaddress.ip_address(req.peer_ip.strip()))
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO f71_lan_peers
                    (peer_id, tenant_id, room_id, callsign, peer_ip,
                     clock_sync_mode, degraded_mode, effective_mode, joined_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    peer_id,
                    tenant_id,
                    room_id,
                    req.callsign.strip(),
                    normalized_ip,
                    clock_mode,
                    1 if degraded else 0,
                    eff_mode,
                    now,
                ),
            )
            self._append_ledger_locked(
                conn,
                tenant_id,
                room_id,
                "peer.registered",
                {
                    "peer_id": peer_id,
                    "callsign": req.callsign.strip(),
                    "peer_ip": normalized_ip,
                    "clock_sync_mode": clock_mode,
                    "degraded_mode": degraded,
                    "effective_mode": eff_mode,
                },
            )
            conn.commit()
            return 201, {
                "peer_id": peer_id,
                "room_id": room_id,
                "callsign": req.callsign.strip(),
                "peer_ip": normalized_ip,
                "clock_sync_mode": clock_mode,
                "degraded_mode": degraded,
                "effective_mode": eff_mode,
                "joined_at": now,
            }

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT entry_id, tenant_id, room_id, event_type, payload_json, prev_hash, entry_hash, hmac_seal, created_at
                FROM {LEDGER_TABLE}
                WHERE tenant_id = ?
                ORDER BY rowid DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
            return [
                {
                    "entry_id": str(r["entry_id"]),
                    "tenant_id": str(r["tenant_id"]),
                    "room_id": (
                        str(r["room_id"]) if r["room_id"] is not None else None
                    ),
                    "event_type": str(r["event_type"]),
                    "payload": json.loads(str(r["payload_json"])),
                    "prev_hash": str(r["prev_hash"]),
                    "entry_hash": str(r["entry_hash"]),
                    "hmac_seal": str(r["hmac_seal"]),
                    "created_at": str(r["created_at"]),
                }
                for r in rows
            ]


def create_f71_app(
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard | None = None,
    seal_secret: str | bytes | None = None,
) -> FastAPI:
    """Create the R27-F71 Offline Air-Gapped Tactical LAN SFU Mode FastAPI sub-app."""
    resolved_secret = require_secret(
        "LIVE_CALL_SEAL_SECRET", explicit_value=seal_secret
    )
    resolved_guard = auth_guard if auth_guard is not None else LiveCallAuthGuard()
    repo = AirGappedLanSfuRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F71 Offline Air-Gapped Tactical LAN SFU Mode")
    app.state.repo = repo

    def _json(status_code: int, payload: dict[str, Any]) -> JSONResponse:
        return JSONResponse(
            status_code=status_code,
            content=payload,
            headers={"Cache-Control": "no-store"},
        )

    def _auth(request: Request, required_tier: RoleTier) -> AuthenticatedPrincipal:
        return resolved_guard.authenticate_and_authorize(
            request.headers, required_tier=required_tier, cookies=request.cookies
        )

    @app.exception_handler(AuthError)
    async def _handle_auth_error(request: Request, exc: Exception) -> JSONResponse:
        if isinstance(exc, AuthError):
            return auth_error_response(
                exc, correlation_id=request.headers.get("x-correlation-id", "")
            )
        return _json(500, {"code": "INTERNAL_ERROR"})

    @app.post(f"{API_BASE_PATH}/rooms")
    def create_room(
        req: CreateLanRoomRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_room(
            principal.tenant_id, req, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/rooms")
    def list_rooms(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_rooms(principal.tenant_id), limit=limit, offset=offset
        )
        degraded = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                **page,
                "degraded_mode": degraded,
                "effective_mode": _effective_mode(degraded),
            },
        )

    @app.get(f"{API_BASE_PATH}/rooms/{{room_id}}")
    def get_room(room_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_room(principal.tenant_id, room_id)
        if item is None:
            return _json(
                404,
                {
                    "code": "ROOM_NOT_FOUND",
                    "message": "Air-gapped LAN SFU room not found",
                },
            )
        degraded = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                "item": item,
                "degraded_mode": degraded,
                "effective_mode": _effective_mode(degraded),
            },
        )

    @app.patch(f"{API_BASE_PATH}/rooms/{{room_id}}")
    def update_room(
        room_id: str, req: UpdateLanRoomRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_room(principal.tenant_id, room_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/rooms/{{room_id}}")
    def delete_room(room_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_room(principal.tenant_id, room_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/rooms/{{room_id}}/peers")
    def register_peer(
        room_id: str, req: RegisterLanPeerRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.register_peer(principal.tenant_id, room_id, req)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def toggle_degraded(req: DegradedModeRequest, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        enabled = repo.set_degraded(principal.tenant_id, req.enabled)
        return _json(
            200,
            {
                "tenant_id": principal.tenant_id,
                "degraded_mode": enabled,
                "effective_mode": _effective_mode(enabled),
            },
        )

    @app.get(f"{API_BASE_PATH}/degraded-mode")
    def get_degraded(request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        enabled = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                "tenant_id": principal.tenant_id,
                "degraded_mode": enabled,
                "effective_mode": _effective_mode(enabled),
            },
        )

    @app.get(f"{API_BASE_PATH}/health")
    def health(request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        degraded = repo.is_degraded(principal.tenant_id)
        return _json(
            200,
            {
                "status": "ok",
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "degraded_mode": degraded,
                "effective_mode": _effective_mode(degraded),
            },
        )

    @app.get(f"{API_BASE_PATH}/ledger")
    def get_ledger(
        request: Request, limit: int = Query(default=50, ge=1, le=200)
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        return _json(
            200, {"entries": repo.list_ledger(principal.tenant_id, limit=limit)}
        )

    @app.get(f"{API_BASE_PATH}/events/stream")
    def stream_events(request: Request) -> StreamingResponse:
        principal = _auth(request, RoleTier.VIEWER)
        entries = repo.list_ledger(principal.tenant_id, limit=10)

        def _gen() -> Iterator[str]:
            ready_evt = build_cloudevent(
                event_type=CLOUDEVENT_TYPE,
                source=API_BASE_PATH,
                subject=principal.tenant_id,
                tenant_id=principal.tenant_id,
                data={"feature": FEATURE_ID, "status": "ready"},
            )
            yield f"event: ready\ndata: {json.dumps(ready_evt)}\n\n"
            for entry in entries:
                yield f"event: {entry['event_type']}\ndata: {json.dumps(entry)}\n\n"

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    @app.get(UI_BASE_PATH, response_class=HTMLResponse, response_model=None)
    def ui_console(request: Request) -> HTMLResponse | JSONResponse:
        try:
            principal = _auth(request, RoleTier.VIEWER)
        except AuthError as exc:
            return auth_error_response(
                exc, correlation_id=request.headers.get("x-correlation-id", "")
            )
        return HTMLResponse(
            content=render_tactical_lan_sfu_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    attach_feature_hardening_routes(
        app,
        feature_id=FEATURE_ID,
        api_base=API_BASE_PATH,
        db_path=Path(db_path),
        auth_guard=resolved_guard,
        seal_secret=resolved_secret,
        ledger_table=LEDGER_TABLE,
    )
    return app
