"""Regression tests for R27-F78 P4 Pulse + Multi-Platform RTC Fabric."""

from __future__ import annotations

import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier
from core.r27_f78_p4_pulse_rtc_fabric import (
    API_BASE_PATH,
    UI_BASE_PATH,
    P4PulseRtcFabricRepository,
    create_f78_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, SQLiteAuthRepository, bytes, Path]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    auth_secret = secrets.token_hex(32).encode()
    seal_secret = secrets.token_hex(32)
    guard = LiveCallAuthGuard(signing_secret=auth_secret, auth_repo=auth_repo)
    db_path = tmp_path / "r27_f78.sqlite3"
    app = create_f78_app(db_path=db_path, auth_guard=guard, seal_secret=seal_secret)
    return TestClient(app), auth_repo, seal_secret.encode("utf-8"), db_path


def _headers(
    auth_repo: SQLiteAuthRepository, tenant: str, tier: RoleTier
) -> dict[str, str]:
    raw_key = f"lc_f78_{tenant}_{tier.value}_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=raw_key,
        tenant_id=tenant,
        actor_id=f"user-{tenant}",
        roles=[tier.value],
    )
    return {"X-API-Key": raw_key}


def test_f78_crud_compliance_gates_degraded_and_isolation(tmp_path: Path) -> None:
    client, auth_repo, seal_secret, db_path = _setup(tmp_path)
    admin_a = _headers(auth_repo, "tenant-a", RoleTier.ADMIN)
    admin_b = _headers(auth_repo, "tenant-b", RoleTier.ADMIN)

    # Unauthenticated rejected
    assert client.get(f"{API_BASE_PATH}/fabrics").status_code == 401

    # HIPAA/E2EE compliance gate: hipaa_e2ee_enforced=False -> 403
    no_e2ee = client.post(
        f"{API_BASE_PATH}/fabrics",
        json={"name": "Insecure Fabric", "hipaa_e2ee_enforced": False},
        headers=admin_a,
    )
    assert no_e2ee.status_code == 403
    assert no_e2ee.json()["code"] == "HIPAA_E2EE_REQUIRED"
    assert no_e2ee.headers.get("cache-control") == "no-store"

    # Platform target validation: unsupported target -> 422
    bad_target = client.post(
        f"{API_BASE_PATH}/fabrics",
        json={"name": "Bad Target", "platform_targets": ["P1", "P9"]},
        headers=admin_a,
    )
    assert bad_target.status_code == 422
    assert bad_target.json()["code"] == "UNSUPPORTED_PLATFORM_TARGET"

    # Platform target validation: empty list -> 422
    empty_targets = client.post(
        f"{API_BASE_PATH}/fabrics",
        json={"name": "Empty Targets", "platform_targets": []},
        headers=admin_a,
    )
    assert empty_targets.status_code == 422
    assert empty_targets.json()["code"] == "UNSUPPORTED_PLATFORM_TARGET"

    # Minimal {"name": "..."} payload succeeds with defaults
    minimal = client.post(
        f"{API_BASE_PATH}/fabrics",
        json={"name": "Default P4 Pulse Spine"},
        headers=admin_a,
    )
    assert minimal.status_code == 201
    minimal_item = minimal.json()["item"]
    assert minimal_item["platform_targets"] == ["P1", "P3", "P4", "P7", "P8"]
    assert minimal_item["sso_provider"] == "r22_authzed"
    assert minimal_item["bound_services"] == ["R02", "R10", "R21"]
    assert minimal_item["hipaa_e2ee_enforced"] is True
    assert minimal_item["ai_online"] is True
    assert minimal_item["bridge_mode"] == "p4_pulse_unified_spine"
    assert minimal.json()["effective_mode"] == "p4_pulse_unified_spine"

    # Idempotency-Key + ai_online=False triggers direct_pstn_human_bridge
    created = client.post(
        f"{API_BASE_PATH}/fabrics",
        json={
            "name": "Offline AI Bridge Fabric",
            "platform_targets": ["P1", "P4", "P8"],
            "sso_provider": "r22_authzed_enterprise",
            "bound_services": ["R02", "R21"],
            "hipaa_e2ee_enforced": True,
            "ai_online": False,
        },
        headers={**admin_a, "Idempotency-Key": "idem-f78-1"},
    )
    assert created.status_code == 201
    assert created.headers.get("cache-control") == "no-store"
    item = created.json()["item"]
    fabric_id = item["id"]
    assert item["bridge_mode"] == "direct_pstn_human_bridge"
    assert item["ai_online"] is False
    assert item["platform_targets"] == ["P1", "P4", "P8"]

    # Idempotent replay returns same fabric
    replay = client.post(
        f"{API_BASE_PATH}/fabrics",
        json={"name": "Offline AI Bridge Fabric", "ai_online": False},
        headers={**admin_a, "Idempotency-Key": "idem-f78-1"},
    )
    assert replay.status_code == 201
    assert replay.json()["item"]["id"] == fabric_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/fabrics/{fabric_id}", headers=admin_b).status_code
        == 404
    )

    # Enable degraded mode -> persists across restart & forces direct_pstn_human_bridge
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", json={"enabled": True}, headers=admin_a
        ).status_code
        == 200
    )
    restarted = P4PulseRtcFabricRepository(db_path, seal_secret)
    assert restarted.is_degraded("tenant-a") is True
    assert restarted.is_degraded("tenant-b") is False

    degraded_create = client.post(
        f"{API_BASE_PATH}/fabrics",
        json={"name": "Degraded Spine", "ai_online": True},
        headers=admin_a,
    )
    assert degraded_create.status_code == 201
    assert degraded_create.json()["degraded_mode"] is True
    assert degraded_create.json()["effective_mode"] == "direct_pstn_human_bridge"
    assert degraded_create.json()["item"]["bridge_mode"] == "direct_pstn_human_bridge"

    # Optimistic locking PATCH & stale 409
    current = client.get(
        f"{API_BASE_PATH}/fabrics/{fabric_id}", headers=admin_a
    ).json()["item"]
    patched = client.patch(
        f"{API_BASE_PATH}/fabrics/{fabric_id}",
        json={
            "expected_version": current["version"],
            "name": "Updated Bridge Fabric",
            "status": "paused",
            "ai_online": True,
        },
        headers=admin_a,
    )
    assert patched.status_code == 200
    assert patched.json()["item"]["name"] == "Updated Bridge Fabric"
    assert patched.json()["item"]["status"] == "paused"
    # Tenant is still degraded, so bridge_mode remains direct_pstn_human_bridge
    assert patched.json()["item"]["bridge_mode"] == "direct_pstn_human_bridge"

    stale = client.patch(
        f"{API_BASE_PATH}/fabrics/{fabric_id}",
        json={"expected_version": current["version"], "name": "Stale Write"},
        headers=admin_a,
    )
    assert stale.status_code == 409

    # PATCH compliance gates
    patch_no_e2ee = client.patch(
        f"{API_BASE_PATH}/fabrics/{fabric_id}",
        json={
            "expected_version": patched.json()["item"]["version"],
            "hipaa_e2ee_enforced": False,
        },
        headers=admin_a,
    )
    assert patch_no_e2ee.status_code == 403
    assert patch_no_e2ee.json()["code"] == "HIPAA_E2EE_REQUIRED"

    patch_bad_target = client.patch(
        f"{API_BASE_PATH}/fabrics/{fabric_id}",
        json={
            "expected_version": patched.json()["item"]["version"],
            "platform_targets": ["P2"],
        },
        headers=admin_a,
    )
    assert patch_bad_target.status_code == 422
    assert patch_bad_target.json()["code"] == "UNSUPPORTED_PLATFORM_TARGET"

    # Pagination, health, degraded GET, UI, SSE, ledger & ledger/verify
    listing = client.get(f"{API_BASE_PATH}/fabrics?limit=1&offset=0", headers=admin_a)
    assert listing.status_code == 200
    assert listing.headers.get("cache-control") == "no-store"
    assert len(listing.json()["items"]) == 1
    assert listing.json()["degraded_mode"] is True
    assert listing.json()["effective_mode"] == "direct_pstn_human_bridge"

    health = client.get(f"{API_BASE_PATH}/health", headers=admin_a)
    assert health.status_code == 200
    assert health.json()["degraded_mode"] is True
    assert health.json()["effective_mode"] == "direct_pstn_human_bridge"

    degraded_get = client.get(f"{API_BASE_PATH}/degraded-mode", headers=admin_a)
    assert degraded_get.status_code == 200
    assert degraded_get.json()["degraded_mode"] is True

    ui = client.get(UI_BASE_PATH, headers=admin_a)
    assert ui.status_code == 200
    assert "PATCH" in ui.text and "DELETE" in ui.text

    sse = client.get(f"{API_BASE_PATH}/events/stream", headers=admin_a)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers.get("content-type", "")

    ledger_before = client.get(f"{API_BASE_PATH}/ledger", headers=admin_a)
    assert ledger_before.status_code == 200
    count_before = len(ledger_before.json()["entries"])
    assert count_before >= 4

    verify = client.get(f"{API_BASE_PATH}/ledger/verify", headers=admin_a)
    assert verify.status_code == 200
    assert verify.json()["verified"] is True

    # Delete preserves ledger
    assert (
        client.delete(
            f"{API_BASE_PATH}/fabrics/{fabric_id}", headers=admin_a
        ).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/fabrics/{fabric_id}", headers=admin_a).status_code
        == 404
    )

    ledger_after = client.get(f"{API_BASE_PATH}/ledger", headers=admin_a)
    assert ledger_after.status_code == 200
    assert len(ledger_after.json()["entries"]) == count_before + 1


def test_f78_role_enforcement_and_normal_mode(tmp_path: Path) -> None:
    client, auth_repo, _seal_secret, _db_path = _setup(tmp_path)
    viewer = _headers(auth_repo, "tenant-role", RoleTier.VIEWER)
    editor = _headers(auth_repo, "tenant-role", RoleTier.EDITOR)

    assert (
        client.post(
            f"{API_BASE_PATH}/fabrics",
            json={"name": "Viewer Attempt"},
            headers=viewer,
        ).status_code
        == 403
    )

    created = client.post(
        f"{API_BASE_PATH}/fabrics",
        json={
            "name": "Regional Pulse Fabric",
            "platform_targets": ["P3", "P7"],
            "ai_online": True,
        },
        headers=editor,
    )
    assert created.status_code == 201
    item = created.json()["item"]
    assert item["platform_targets"] == ["P3", "P7"]
    assert item["bridge_mode"] == "p4_pulse_unified_spine"
    assert item["hipaa_e2ee_enforced"] is True

    # Editor cannot toggle degraded mode or delete (both require ADMIN)
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode",
            json={"enabled": True},
            headers=editor,
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"{API_BASE_PATH}/fabrics/{item['id']}", headers=editor
        ).status_code
        == 403
    )
