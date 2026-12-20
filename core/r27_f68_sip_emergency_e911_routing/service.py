"""R27-F68: 100% 4-layer hardened Dynamic SIP Emergency (E911/112) Routing."""

from __future__ import annotations

import hashlib
import hmac
import html
import json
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

from .ui import render_e911_routing_console

FEATURE_ID = "R27-F68"
API_BASE_PATH = "/api/v2/live_call/dynamic-sip-emergency-e911-112-routing"
UI_BASE_PATH = "/ui/r27-f68"
CLOUDEVENT_TYPE = "com.sonora.r27.dynamic_sip_emergency_e911_112_routing.v1"
DEGRADED_PSAP_TRUNK = "national_emergency_relay_fallback"
DISPATCH_SLA_MS = 2000.0
EMERGENCY_CODES: frozenset[str] = frozenset({"911", "112", "999"})
MIGRATION_PATH = (
    Path(__file__).resolve().parent / "migrations" / "001_live_call_core_f68_e911.sql"
)

EmergencyCode = Literal["911", "112", "999"]
EndpointStatus = Literal["pending", "active", "degraded", "archived"]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _compute_hmac_seal(secret: bytes, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def build_pidf_lo_xml(
    *,
    entity_uri: str,
    tuple_id: str,
    country_code: str,
    civic_address: str,
    latitude: float,
    longitude: float,
    floor_label: str,
    room_label: str,
    timestamp: str,
) -> str:
    """Build an RFC 4119 PIDF-LO XML payload with strict XML escaping."""
    safe_entity = html.escape(entity_uri, quote=True)
    safe_tuple = html.escape(tuple_id, quote=True)
    safe_country = html.escape(country_code, quote=True)
    safe_address = html.escape(civic_address, quote=True)
    safe_floor = html.escape(floor_label, quote=True)
    safe_room = html.escape(room_label, quote=True)
    safe_ts = html.escape(timestamp, quote=True)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<presence xmlns="urn:ietf:params:xml:ns:pidf" '
        f'xmlns:gp="urn:ietf:params:xml:ns:pidf:geopriv10" '
        f'xmlns:cl="urn:ietf:params:xml:ns:pidf:geopriv10:civicAddr" '
        f'xmlns:gml="http://www.opengis.net/gml" '
        f'entity="{safe_entity}">'
        f'<tuple id="{safe_tuple}">'
        "<status><gp:geopriv><gp:location-info>"
        f"<cl:civicAddress><cl:country>{safe_country}</cl:country>"
        f"<cl:A6>{safe_address}</cl:A6>"
        f"<cl:FLR>{safe_floor}</cl:FLR>"
        f"<cl:ROOM>{safe_room}</cl:ROOM>"
        "</cl:civicAddress>"
        '<gml:Point srsName="urn:ogc:def:crs:EPSG::4326">'
        f"<gml:pos>{latitude:.6f} {longitude:.6f}</gml:pos>"
        "</gml:Point>"
        "</gp:location-info>"
        "<gp:usage-rules><gp:retransmission-allowed>no</gp:retransmission-allowed></gp:usage-rules>"
        "</gp:geopriv></status>"
        f"<timestamp>{safe_ts}</timestamp>"
        "</tuple></presence>"
    )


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


class CreateEndpointRequest(BaseModel):
    did_number: str = Field(min_length=3, max_length=32)
    emergency_code: EmergencyCode = "911"
    psap_trunk: str = Field(min_length=1, max_length=128)
    civic_address: str = Field(min_length=1, max_length=256)
    country_code: str = Field(default="US", min_length=2, max_length=8)
    latitude: float = Field(default=37.7749, ge=-90.0, le=90.0)
    longitude: float = Field(default=-122.4194, ge=-180.0, le=180.0)
    floor_label: str = Field(default="", max_length=64)
    room_label: str = Field(default="", max_length=64)
    address_verified: bool = False
    direct_dial_enabled: bool = True
    status: EndpointStatus = "pending"


class UpdateEndpointRequest(BaseModel):
    expected_version: int = Field(ge=1)
    psap_trunk: str | None = Field(default=None, min_length=1, max_length=128)
    civic_address: str | None = Field(default=None, min_length=1, max_length=256)
    country_code: str | None = Field(default=None, min_length=2, max_length=8)
    latitude: float | None = Field(default=None, ge=-90.0, le=90.0)
    longitude: float | None = Field(default=None, ge=-180.0, le=180.0)
    floor_label: str | None = Field(default=None, max_length=64)
    room_label: str | None = Field(default=None, max_length=64)
    address_verified: bool | None = None
    direct_dial_enabled: bool | None = None
    status: EndpointStatus | None = None


class DispatchEmergencyRequest(BaseModel):
    call_id: str = Field(min_length=1, max_length=128)
    emergency_code: EmergencyCode | None = None
    caller_uri: str = Field(
        default="sip:caller@sonora.local", min_length=1, max_length=256
    )
    dial_prefix: str = Field(default="", max_length=16)


class DegradedModeRequest(BaseModel):
    enabled: bool


class EmergencyRoutingRepository:
    """SQLite WAL-backed repository for R27-F68 Dynamic SIP Emergency (E911/112) Routing."""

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
        endpoint_id: str | None,
        event_type: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        prev_row = conn.execute(
            """
            SELECT entry_hash FROM live_call_f68_ledger
            WHERE tenant_id = ?
            ORDER BY rowid DESC LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        prev_hash = str(prev_row["entry_hash"]) if prev_row else "0" * 64
        entry_id = f"led_f68_{uuid.uuid4().hex[:16]}"
        created_at = _utc_now_iso()
        canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        digest_input = f"{prev_hash}|{entry_id}|{tenant_id}|{event_type}|{canonical_payload}|{created_at}"
        entry_hash = hashlib.sha256(digest_input.encode()).hexdigest()
        seal = _compute_hmac_seal(
            self._seal_secret,
            {
                "entry_id": entry_id,
                "tenant_id": tenant_id,
                "endpoint_id": endpoint_id,
                "event_type": event_type,
                "payload_json": canonical_payload,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "created_at": created_at,
            },
        )
        conn.execute(
            """
            INSERT INTO live_call_f68_ledger
                (entry_id, tenant_id, endpoint_id, event_type, payload_json, prev_hash, entry_hash, hmac_seal, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                tenant_id,
                endpoint_id,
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
            "endpoint_id": endpoint_id,
            "event_type": event_type,
            "entry_hash": entry_hash,
            "hmac_seal": seal,
            "created_at": created_at,
        }

    def _row_to_endpoint(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "did_number": str(row["did_number"]),
            "emergency_code": str(row["emergency_code"]),
            "psap_trunk": str(row["psap_trunk"]),
            "civic_address": str(row["civic_address"]),
            "country_code": str(row["country_code"]),
            "latitude": float(row["latitude"]),
            "longitude": float(row["longitude"]),
            "floor_label": str(row["floor_label"]),
            "room_label": str(row["room_label"]),
            "address_verified": bool(row["address_verified"]),
            "direct_dial_enabled": bool(row["direct_dial_enabled"]),
            "status": str(row["status"]),
            "version": int(row["version"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def _row_to_dispatch(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "dispatch_id": str(row["dispatch_id"]),
            "tenant_id": str(row["tenant_id"]),
            "endpoint_id": str(row["endpoint_id"]),
            "call_id": str(row["call_id"]),
            "emergency_code": str(row["emergency_code"]),
            "selected_psap_trunk": str(row["selected_psap_trunk"]),
            "pidf_lo_xml": str(row["pidf_lo_xml"]),
            "dispatch_latency_ms": float(row["dispatch_latency_ms"]),
            "sla_met": bool(row["sla_met"]),
            "degraded_mode": bool(row["degraded_mode"]),
            "created_at": str(row["created_at"]),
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
                    "fallback_trunk": DEGRADED_PSAP_TRUNK if enabled else None,
                },
            )
            conn.commit()
        return enabled

    def is_degraded(self, tenant_id: str) -> bool:
        return self._degraded_tenants.is_degraded(tenant_id)

    def create_endpoint(
        self,
        tenant_id: str,
        req: CreateEndpointRequest,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if req.status == "active" and not req.address_verified:
            return 403, {
                "code": "E911_ADDRESS_UNVERIFIED",
                "message": "Cannot activate DID without a verified civic address",
            }
        if not req.direct_dial_enabled and req.status == "active":
            return 403, {
                "code": "DIRECT_DIAL_REQUIRED",
                "message": "Kari's Law requires direct dial without prefix for active emergency endpoints",
            }

        with self._lock, self._connect() as conn:
            if idempotency_key:
                cached = conn.execute(
                    """
                    SELECT response_status, response_json
                    FROM live_call_f68_idempotency
                    WHERE tenant_id = ? AND idempotency_key = ?
                    """,
                    (tenant_id, idempotency_key),
                ).fetchone()
                if cached is not None:
                    return int(cached["response_status"]), json.loads(
                        str(cached["response_json"])
                    )

            endpoint_id = f"e911_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO live_call_f68_e911_endpoints
                    (id, tenant_id, did_number, emergency_code, psap_trunk, civic_address,
                     country_code, latitude, longitude, floor_label, room_label,
                     address_verified, direct_dial_enabled, status, version, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    endpoint_id,
                    tenant_id,
                    req.did_number,
                    req.emergency_code,
                    req.psap_trunk,
                    req.civic_address,
                    req.country_code,
                    req.latitude,
                    req.longitude,
                    req.floor_label,
                    req.room_label,
                    1 if req.address_verified else 0,
                    1 if req.direct_dial_enabled else 0,
                    req.status,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM live_call_f68_e911_endpoints WHERE tenant_id = ? AND id = ?",
                (tenant_id, endpoint_id),
            ).fetchone()
            assert row is not None
            item = self._row_to_endpoint(row)
            self._append_ledger_locked(
                conn,
                tenant_id,
                endpoint_id,
                "endpoint.created",
                {
                    "did_number": req.did_number,
                    "emergency_code": req.emergency_code,
                    "psap_trunk": req.psap_trunk,
                    "address_verified": req.address_verified,
                    "status": req.status,
                },
            )
            body: dict[str, Any] = {"item": item}
            if idempotency_key:
                conn.execute(
                    """
                    INSERT INTO live_call_f68_idempotency
                        (tenant_id, idempotency_key, response_status, response_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, idempotency_key, 201, json.dumps(body), now),
                )
            conn.commit()
            return 201, body

    def list_endpoints(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM live_call_f68_e911_endpoints WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
            return [self._row_to_endpoint(r) for r in rows]

    def get_endpoint(self, tenant_id: str, endpoint_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f68_e911_endpoints WHERE tenant_id = ? AND id = ?",
                (tenant_id, endpoint_id),
            ).fetchone()
            return self._row_to_endpoint(row) if row is not None else None

    def update_endpoint(
        self, tenant_id: str, endpoint_id: str, req: UpdateEndpointRequest
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f68_e911_endpoints WHERE tenant_id = ? AND id = ?",
                (tenant_id, endpoint_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "ENDPOINT_NOT_FOUND",
                    "message": "E911 endpoint not found",
                }
            current_version = int(row["version"])
            if req.expected_version != current_version:
                return 409, {
                    "code": "VERSION_CONFLICT",
                    "message": f"Expected version {req.expected_version}, got {current_version}",
                }

            new_verified = (
                req.address_verified
                if req.address_verified is not None
                else bool(row["address_verified"])
            )
            new_direct_dial = (
                req.direct_dial_enabled
                if req.direct_dial_enabled is not None
                else bool(row["direct_dial_enabled"])
            )
            new_status = req.status if req.status is not None else str(row["status"])

            if new_status == "active" and not new_verified:
                return 403, {
                    "code": "E911_ADDRESS_UNVERIFIED",
                    "message": "Cannot activate DID without a verified civic address",
                }
            if new_status == "active" and not new_direct_dial:
                return 403, {
                    "code": "DIRECT_DIAL_REQUIRED",
                    "message": "Kari's Law requires direct dial without prefix for active emergency endpoints",
                }

            new_psap = (
                req.psap_trunk if req.psap_trunk is not None else str(row["psap_trunk"])
            )
            new_civic = (
                req.civic_address
                if req.civic_address is not None
                else str(row["civic_address"])
            )
            new_country = (
                req.country_code
                if req.country_code is not None
                else str(row["country_code"])
            )
            new_lat = (
                req.latitude if req.latitude is not None else float(row["latitude"])
            )
            new_lon = (
                req.longitude if req.longitude is not None else float(row["longitude"])
            )
            new_floor = (
                req.floor_label
                if req.floor_label is not None
                else str(row["floor_label"])
            )
            new_room = (
                req.room_label if req.room_label is not None else str(row["room_label"])
            )
            now = _utc_now_iso()

            conn.execute(
                """
                UPDATE live_call_f68_e911_endpoints
                SET psap_trunk = ?, civic_address = ?, country_code = ?,
                    latitude = ?, longitude = ?, floor_label = ?, room_label = ?,
                    address_verified = ?, direct_dial_enabled = ?, status = ?,
                    version = version + 1, updated_at = ?
                WHERE tenant_id = ? AND id = ? AND version = ?
                """,
                (
                    new_psap,
                    new_civic,
                    new_country,
                    new_lat,
                    new_lon,
                    new_floor,
                    new_room,
                    1 if new_verified else 0,
                    1 if new_direct_dial else 0,
                    new_status,
                    now,
                    tenant_id,
                    endpoint_id,
                    current_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM live_call_f68_e911_endpoints WHERE tenant_id = ? AND id = ?",
                (tenant_id, endpoint_id),
            ).fetchone()
            assert updated is not None
            self._append_ledger_locked(
                conn,
                tenant_id,
                endpoint_id,
                "endpoint.updated",
                {
                    "version": current_version + 1,
                    "psap_trunk": new_psap,
                    "address_verified": new_verified,
                    "status": new_status,
                },
            )
            conn.commit()
            return 200, {"item": self._row_to_endpoint(updated)}

    def delete_endpoint(
        self, tenant_id: str, endpoint_id: str
    ) -> tuple[int, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM live_call_f68_e911_endpoints WHERE tenant_id = ? AND id = ?",
                (tenant_id, endpoint_id),
            )
            if cur.rowcount == 0:
                return 404, {
                    "code": "ENDPOINT_NOT_FOUND",
                    "message": "E911 endpoint not found",
                }
            self._append_ledger_locked(
                conn,
                tenant_id,
                None,
                "endpoint.deleted",
                {"deleted_endpoint_id": endpoint_id},
            )
            conn.commit()
            return 200, {"deleted": True, "id": endpoint_id}

    def dispatch_emergency(
        self,
        tenant_id: str,
        endpoint_id: str,
        req: DispatchEmergencyRequest,
    ) -> tuple[int, dict[str, Any]]:
        started = time.perf_counter()
        degraded = self.is_degraded(tenant_id)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM live_call_f68_e911_endpoints WHERE tenant_id = ? AND id = ?",
                (tenant_id, endpoint_id),
            ).fetchone()
            if row is None:
                return 404, {
                    "code": "ENDPOINT_NOT_FOUND",
                    "message": "E911 endpoint not found",
                }

            if not bool(row["address_verified"]):
                self._append_ledger_locked(
                    conn,
                    tenant_id,
                    endpoint_id,
                    "dispatch.blocked_unverified",
                    {"call_id": req.call_id},
                )
                conn.commit()
                return 403, {
                    "code": "E911_ADDRESS_UNVERIFIED",
                    "message": "Emergency dispatch blocked because civic address is unverified",
                }

            if not bool(row["direct_dial_enabled"]) or req.dial_prefix != "":
                self._append_ledger_locked(
                    conn,
                    tenant_id,
                    endpoint_id,
                    "dispatch.blocked_prefix",
                    {"call_id": req.call_id, "dial_prefix": req.dial_prefix},
                )
                conn.commit()
                return 403, {
                    "code": "DIRECT_DIAL_REQUIRED",
                    "message": "Kari's Law requires direct dial to emergency services without a prefix",
                }

            emergency_code = (
                req.emergency_code
                if req.emergency_code is not None
                else str(row["emergency_code"])
            )
            selected_trunk = DEGRADED_PSAP_TRUNK if degraded else str(row["psap_trunk"])
            dispatch_id = f"dsp_f68_{uuid.uuid4().hex[:16]}"
            now = _utc_now_iso()
            pidf_lo_xml = build_pidf_lo_xml(
                entity_uri=req.caller_uri,
                tuple_id=dispatch_id,
                country_code=str(row["country_code"]),
                civic_address=str(row["civic_address"]),
                latitude=float(row["latitude"]),
                longitude=float(row["longitude"]),
                floor_label=str(row["floor_label"]),
                room_label=str(row["room_label"]),
                timestamp=now,
            )
            latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
            sla_met = latency_ms < DISPATCH_SLA_MS

            conn.execute(
                """
                INSERT INTO live_call_f68_psap_dispatches
                    (dispatch_id, tenant_id, endpoint_id, call_id, emergency_code,
                     selected_psap_trunk, pidf_lo_xml, dispatch_latency_ms,
                     sla_met, degraded_mode, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    dispatch_id,
                    tenant_id,
                    endpoint_id,
                    req.call_id,
                    emergency_code,
                    selected_trunk,
                    pidf_lo_xml,
                    latency_ms,
                    1 if sla_met else 0,
                    1 if degraded else 0,
                    now,
                ),
            )
            self._append_ledger_locked(
                conn,
                tenant_id,
                endpoint_id,
                "emergency.dispatched",
                {
                    "dispatch_id": dispatch_id,
                    "call_id": req.call_id,
                    "emergency_code": emergency_code,
                    "selected_psap_trunk": selected_trunk,
                    "degraded_mode": degraded,
                    "sla_met": sla_met,
                },
            )
            conn.commit()
            return 201, {
                "dispatch_id": dispatch_id,
                "endpoint_id": endpoint_id,
                "call_id": req.call_id,
                "emergency_code": emergency_code,
                "selected_psap_trunk": selected_trunk,
                "direct_dial_enabled": True,
                "pidf_lo_xml": pidf_lo_xml,
                "dispatch_latency_ms": latency_ms,
                "sla_limit_ms": DISPATCH_SLA_MS,
                "sla_met": sla_met,
                "degraded_mode": degraded,
                "created_at": now,
            }

    def list_dispatches(
        self, tenant_id: str, endpoint_id: str | None = None
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if endpoint_id is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM live_call_f68_psap_dispatches
                    WHERE tenant_id = ? AND endpoint_id = ?
                    ORDER BY created_at DESC
                    """,
                    (tenant_id, endpoint_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM live_call_f68_psap_dispatches
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC
                    """,
                    (tenant_id,),
                ).fetchall()
            return [self._row_to_dispatch(r) for r in rows]

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT entry_id, tenant_id, endpoint_id, event_type, payload_json, prev_hash, entry_hash, hmac_seal, created_at
                FROM live_call_f68_ledger
                WHERE tenant_id = ?
                ORDER BY rowid DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
            return [
                {
                    "entry_id": str(r["entry_id"]),
                    "tenant_id": str(r["tenant_id"]),
                    "endpoint_id": str(r["endpoint_id"])
                    if r["endpoint_id"] is not None
                    else None,
                    "event_type": str(r["event_type"]),
                    "payload": json.loads(str(r["payload_json"])),
                    "prev_hash": str(r["prev_hash"]),
                    "entry_hash": str(r["entry_hash"]),
                    "hmac_seal": str(r["hmac_seal"]),
                    "created_at": str(r["created_at"]),
                }
                for r in rows
            ]


def create_f68_app(
    db_path: Path | str,
    auth_guard: LiveCallAuthGuard,
    seal_secret: bytes | None = None,
) -> FastAPI:
    """Create the R27-F68 Dynamic SIP Emergency (E911/112) Routing FastAPI sub-app."""
    resolved_secret = (
        seal_secret
        if seal_secret is not None
        else require_secret("LIVE_CALL_SEAL_SECRET")
    )
    repo = EmergencyRoutingRepository(Path(db_path), resolved_secret)
    limiter = TokenBucketLimiter()
    app = FastAPI(title="R27-F68 Dynamic SIP Emergency (E911/112) Routing")
    app.state.repo = repo

    def _json(status_code: int, payload: dict[str, Any]) -> JSONResponse:
        return JSONResponse(
            status_code=status_code,
            content=payload,
            headers={"Cache-Control": "no-store"},
        )

    def _auth(request: Request, required_tier: RoleTier) -> AuthenticatedPrincipal:
        return auth_guard.authenticate_and_authorize(
            request.headers, required_tier=required_tier, cookies=request.cookies
        )

    @app.exception_handler(AuthError)
    async def _handle_auth_error(request: Request, exc: Exception) -> JSONResponse:
        if isinstance(exc, AuthError):
            return auth_error_response(
                exc, correlation_id=request.headers.get("x-correlation-id", "")
            )
        return _json(500, {"code": "INTERNAL_ERROR"})

    @app.post(f"{API_BASE_PATH}/endpoints")
    def create_endpoint(
        req: CreateEndpointRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.create_endpoint(
            principal.tenant_id, req, idempotency_key=idempotency_key
        )
        return _json(status, body)

    @app.get(f"{API_BASE_PATH}/endpoints")
    def list_endpoints(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        page = paginate_items(
            repo.list_endpoints(principal.tenant_id), limit=limit, offset=offset
        )
        return _json(
            200, {**page, "degraded_mode": repo.is_degraded(principal.tenant_id)}
        )

    @app.get(f"{API_BASE_PATH}/endpoints/{{endpoint_id}}")
    def get_endpoint(endpoint_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        item = repo.get_endpoint(principal.tenant_id, endpoint_id)
        if item is None:
            return _json(
                404,
                {"code": "ENDPOINT_NOT_FOUND", "message": "E911 endpoint not found"},
            )
        return _json(200, {"item": item})

    @app.patch(f"{API_BASE_PATH}/endpoints/{{endpoint_id}}")
    def update_endpoint(
        endpoint_id: str, req: UpdateEndpointRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        status, body = repo.update_endpoint(principal.tenant_id, endpoint_id, req)
        return _json(status, body)

    @app.delete(f"{API_BASE_PATH}/endpoints/{{endpoint_id}}")
    def delete_endpoint(endpoint_id: str, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        status, body = repo.delete_endpoint(principal.tenant_id, endpoint_id)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/endpoints/{{endpoint_id}}/dispatch")
    def dispatch_emergency(
        endpoint_id: str, req: DispatchEmergencyRequest, request: Request
    ) -> JSONResponse:
        principal = _auth(request, RoleTier.EDITOR)
        if not limiter.allow(principal.tenant_id):
            return _json(
                429, {"code": "RATE_LIMITED", "message": "Rate limit exceeded"}
            )
        status, body = repo.dispatch_emergency(principal.tenant_id, endpoint_id, req)
        return _json(status, body)

    @app.post(f"{API_BASE_PATH}/degraded-mode")
    def toggle_degraded(req: DegradedModeRequest, request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.ADMIN)
        enabled = repo.set_degraded(principal.tenant_id, req.enabled)
        return _json(200, {"tenant_id": principal.tenant_id, "degraded_mode": enabled})

    @app.get(f"{API_BASE_PATH}/degraded-mode")
    def get_degraded(request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        return _json(
            200,
            {
                "tenant_id": principal.tenant_id,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
            },
        )

    @app.get(f"{API_BASE_PATH}/health")
    def health(request: Request) -> JSONResponse:
        principal = _auth(request, RoleTier.VIEWER)
        return _json(
            200,
            {
                "status": "ok",
                "feature_id": FEATURE_ID,
                "tenant_id": principal.tenant_id,
                "degraded_mode": repo.is_degraded(principal.tenant_id),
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
            content=render_e911_routing_console(principal.tenant_id, API_BASE_PATH),
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    attach_feature_hardening_routes(
        app,
        feature_id=FEATURE_ID,
        api_base=API_BASE_PATH,
        db_path=Path(db_path),
        auth_guard=auth_guard,
        seal_secret=resolved_secret,
    )
    return app
