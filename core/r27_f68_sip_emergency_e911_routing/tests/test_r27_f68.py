"""Regression tests for R27-F68 Dynamic SIP Emergency (E911/112) Routing."""

from __future__ import annotations

import secrets
import xml.etree.ElementTree as ET
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier
from core.r27_f68_sip_emergency_e911_routing import (
    API_BASE_PATH,
    UI_BASE_PATH,
    EmergencyRoutingRepository,
    create_f68_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, SQLiteAuthRepository, bytes, Path]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    auth_secret = secrets.token_hex(32).encode()
    seal_secret = secrets.token_hex(32).encode()
    guard = LiveCallAuthGuard(signing_secret=auth_secret, auth_repo=auth_repo)
    db_path = tmp_path / "r27_f68.sqlite3"
    app = create_f68_app(db_path=db_path, auth_guard=guard, seal_secret=seal_secret)
    return TestClient(app), auth_repo, seal_secret, db_path


def _headers(
    auth_repo: SQLiteAuthRepository, tenant: str, tier: RoleTier
) -> dict[str, str]:
    raw_key = f"lc_f68_{tenant}_{tier.value}_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=raw_key,
        tenant_id=tenant,
        actor_id=f"user-{tenant}",
        roles=[tier.value],
    )
    return {"X-API-Key": raw_key}


def test_f68_unverified_guard_dispatch_pidflo_degraded_and_isolation(
    tmp_path: Path,
) -> None:
    client, auth_repo, seal_secret, db_path = _setup(tmp_path)
    admin_a = _headers(auth_repo, "tenant-a", RoleTier.ADMIN)
    admin_b = _headers(auth_repo, "tenant-b", RoleTier.ADMIN)

    # Unauthenticated request rejected
    assert client.get(f"{API_BASE_PATH}/endpoints").status_code == 401

    # Cannot activate DID with unverified address
    blocked_create = client.post(
        f"{API_BASE_PATH}/endpoints",
        json={
            "did_number": "+14155550101",
            "emergency_code": "911",
            "psap_trunk": "psap-us-west-1",
            "civic_address": "100 Main St <Suite & 1>",
            "address_verified": False,
            "status": "active",
        },
        headers=admin_a,
    )
    assert blocked_create.status_code == 403
    assert blocked_create.json()["code"] == "E911_ADDRESS_UNVERIFIED"
    assert blocked_create.headers.get("cache-control") == "no-store"

    # Create pending unverified endpoint with idempotency
    created = client.post(
        f"{API_BASE_PATH}/endpoints",
        json={
            "did_number": "+14155550199",
            "emergency_code": "911",
            "psap_trunk": "psap-us-west-1",
            "civic_address": "100 Main St <Suite & 1>",
            "country_code": "US",
            "latitude": 37.7749,
            "longitude": -122.4194,
            "floor_label": "4",
            "room_label": "402B",
            "address_verified": False,
            "direct_dial_enabled": True,
            "status": "pending",
        },
        headers={**admin_a, "Idempotency-Key": "idem-f68-1"},
    )
    assert created.status_code == 201
    assert created.headers.get("cache-control") == "no-store"
    endpoint_id = created.json()["item"]["id"]

    replay = client.post(
        f"{API_BASE_PATH}/endpoints",
        json={
            "did_number": "+14155550199",
            "emergency_code": "911",
            "psap_trunk": "psap-us-west-1",
            "civic_address": "100 Main St <Suite & 1>",
        },
        headers={**admin_a, "Idempotency-Key": "idem-f68-1"},
    )
    assert replay.status_code == 201
    assert replay.json()["item"]["id"] == endpoint_id

    # Cross-tenant isolation
    assert (
        client.get(
            f"{API_BASE_PATH}/endpoints/{endpoint_id}", headers=admin_b
        ).status_code
        == 404
    )

    # Dispatch blocked when address is unverified
    unverified_dispatch = client.post(
        f"{API_BASE_PATH}/endpoints/{endpoint_id}/dispatch",
        json={"call_id": "emg-unverified-1"},
        headers=admin_a,
    )
    assert unverified_dispatch.status_code == 403
    assert unverified_dispatch.json()["code"] == "E911_ADDRESS_UNVERIFIED"

    # PATCH to active while still unverified must also be rejected
    blocked_patch = client.patch(
        f"{API_BASE_PATH}/endpoints/{endpoint_id}",
        json={"expected_version": 1, "status": "active"},
        headers=admin_a,
    )
    assert blocked_patch.status_code == 403
    assert blocked_patch.json()["code"] == "E911_ADDRESS_UNVERIFIED"

    # Verify address and activate via optimistic-locked PATCH
    patched = client.patch(
        f"{API_BASE_PATH}/endpoints/{endpoint_id}",
        json={
            "expected_version": 1,
            "address_verified": True,
            "status": "active",
        },
        headers=admin_a,
    )
    assert patched.status_code == 200
    assert patched.json()["item"]["version"] == 2
    assert patched.json()["item"]["status"] == "active"

    # Stale expected_version returns 409
    stale = client.patch(
        f"{API_BASE_PATH}/endpoints/{endpoint_id}",
        json={"expected_version": 1, "psap_trunk": "psap-stale"},
        headers=admin_a,
    )
    assert stale.status_code == 409

    # Dispatch succeeds, builds valid XML-escaped PIDF-LO, meets <2000ms SLA
    dispatch = client.post(
        f"{API_BASE_PATH}/endpoints/{endpoint_id}/dispatch",
        json={
            "call_id": "emg-call-1",
            "emergency_code": "112",
            "caller_uri": 'sip:"evil"<x>@example.com',
        },
        headers=admin_a,
    )
    assert dispatch.status_code == 201
    body = dispatch.json()
    assert body["selected_psap_trunk"] == "psap-us-west-1"
    assert body["direct_dial_enabled"] is True
    assert body["sla_met"] is True
    assert body["dispatch_latency_ms"] < 2000.0
    assert body["degraded_mode"] is False
    # Parse PIDF-LO XML to prove zero XML injection and proper escaping
    root = ET.fromstring(body["pidf_lo_xml"])
    assert "presence" in root.tag
    assert "&lt;Suite &amp; 1&gt;" in body["pidf_lo_xml"]

    # Dial prefix rejected under Kari's Law
    prefix_blocked = client.post(
        f"{API_BASE_PATH}/endpoints/{endpoint_id}/dispatch",
        json={"call_id": "emg-prefix-1", "dial_prefix": "9"},
        headers=admin_a,
    )
    assert prefix_blocked.status_code == 403
    assert prefix_blocked.json()["code"] == "DIRECT_DIAL_REQUIRED"

    # Enable degraded mode and confirm persistence across restart
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode",
            json={"enabled": True},
            headers=admin_a,
        ).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/degraded-mode", headers=admin_a).json()[
            "degraded_mode"
        ]
        is True
    )
    restarted = EmergencyRoutingRepository(db_path, seal_secret)
    assert restarted.is_degraded("tenant-a") is True
    assert restarted.is_degraded("tenant-b") is False

    # Dispatch in degraded mode routes to national_emergency_relay_fallback with PIDF-LO intact
    degraded_dispatch = client.post(
        f"{API_BASE_PATH}/endpoints/{endpoint_id}/dispatch",
        json={"call_id": "emg-degraded-1"},
        headers=admin_a,
    )
    assert degraded_dispatch.status_code == 201
    deg_body = degraded_dispatch.json()
    assert deg_body["degraded_mode"] is True
    assert deg_body["selected_psap_trunk"] == "national_emergency_relay_fallback"
    assert ET.fromstring(deg_body["pidf_lo_xml"]) is not None

    # Pagination on list
    page = client.get(f"{API_BASE_PATH}/endpoints?limit=10&offset=0", headers=admin_a)
    assert page.status_code == 200
    assert page.json()["total"] == 1
    assert page.json()["has_more"] is False

    # Health, UI, SSE, ledger, and HMAC ledger verify
    assert client.get(f"{API_BASE_PATH}/health", headers=admin_a).status_code == 200
    assert (
        len(client.get(f"{API_BASE_PATH}/ledger", headers=admin_a).json()["entries"])
        >= 4
    )

    ui = client.get(UI_BASE_PATH, headers=admin_a)
    assert ui.status_code == 200
    assert "PATCH" in ui.text and "DELETE" in ui.text and "Dispatch" in ui.text

    sse = client.get(f"{API_BASE_PATH}/events/stream", headers=admin_a)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers.get("content-type", "")

    verify = client.get(f"{API_BASE_PATH}/ledger/verify", headers=admin_a)
    assert verify.status_code == 200
    assert verify.json()["verified"] is True

    # Delete cascades dispatches and prevents resurrection
    assert (
        client.delete(
            f"{API_BASE_PATH}/endpoints/{endpoint_id}", headers=admin_a
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"{API_BASE_PATH}/endpoints/{endpoint_id}", headers=admin_a
        ).status_code
        == 404
    )
    assert restarted.list_dispatches("tenant-a", endpoint_id=endpoint_id) == []
