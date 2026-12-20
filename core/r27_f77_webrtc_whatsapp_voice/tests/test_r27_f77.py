"""Regression tests for R27-F77 Native Carrier WebRTC-to-WhatsApp Voice."""

from __future__ import annotations

import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier
from core.r27_f77_webrtc_whatsapp_voice import (
    API_BASE_PATH,
    FEATURE_ID,
    UI_BASE_PATH,
    WhatsAppVoiceBridgeRepository,
    create_f77_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, SQLiteAuthRepository, bytes, Path]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    auth_secret = secrets.token_hex(32).encode()
    seal_secret = secrets.token_hex(32)
    guard = LiveCallAuthGuard(signing_secret=auth_secret, auth_repo=auth_repo)
    db_path = tmp_path / "r27_f77.sqlite3"
    app = create_f77_app(db_path=db_path, auth_guard=guard, seal_secret=seal_secret)
    return TestClient(app), auth_repo, seal_secret.encode("utf-8"), db_path


def _headers(
    auth_repo: SQLiteAuthRepository, tenant: str, tier: RoleTier
) -> dict[str, str]:
    raw_key = f"lc_f77_{tenant}_{tier.value}_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=raw_key,
        tenant_id=tenant,
        actor_id=f"user-{tenant}",
        roles=[tier.value],
    )
    return {"X-API-Key": raw_key}


def test_f77_crud_policy_gate_sla_fallback_degraded_and_isolation(
    tmp_path: Path,
) -> None:
    client, auth_repo, seal_secret, db_path = _setup(tmp_path)
    admin_a = _headers(auth_repo, "tenant-a", RoleTier.ADMIN)
    admin_b = _headers(auth_repo, "tenant-b", RoleTier.ADMIN)

    # Unauthenticated rejected
    assert client.get(f"{API_BASE_PATH}/bridges").status_code == 401

    # Meta policy compliance gate: meta_policy_verified=False -> 403
    policy_rejected = client.post(
        f"{API_BASE_PATH}/bridges",
        json={"name": "Unverified WA Bridge", "meta_policy_verified": False},
        headers=admin_a,
    )
    assert policy_rejected.status_code == 403
    assert policy_rejected.json()["code"] == "META_POLICY_COMPLIANCE_REQUIRED"
    assert policy_rejected.headers.get("cache-control") == "no-store"

    # Minimal {"name": "..."} payload succeeds with defaults
    minimal = client.post(
        f"{API_BASE_PATH}/bridges",
        json={"name": "Default WA Bridge"},
        headers=admin_a,
    )
    assert minimal.status_code == 201
    assert minimal.headers.get("cache-control") == "no-store"
    minimal_item = minimal.json()["item"]
    assert minimal_item["wa_phone_number_id"] == "wa-num-001"
    assert minimal_item["region"] == "IN"
    assert minimal_item["meta_policy_verified"] is True
    assert minimal_item["wa_to_agent_latency_ms"] == 145.0
    assert minimal_item["api_quota_exceeded"] is False
    assert minimal_item["fallback_pstn_did"] == "+14155550199"
    assert minimal_item["transport_mode"] == "whatsapp_webrtc_native"
    assert minimal_item["sla_breached"] is False

    # Idempotency-Key + SLA breach (>= 250.0ms) + quota auto-fallback
    created = client.post(
        f"{API_BASE_PATH}/bridges",
        json={
            "name": "High Latency Quota Bridge",
            "wa_phone_number_id": "wa-num-902",
            "region": "US",
            "wa_to_agent_latency_ms": 250.0,
            "api_quota_exceeded": True,
            "fallback_pstn_did": "+14155550100",
        },
        headers={**admin_a, "Idempotency-Key": "idem-f77-1"},
    )
    assert created.status_code == 201
    item = created.json()["item"]
    bridge_id = item["id"]
    assert item["transport_mode"] == "pstn_auto_fallback"
    assert item["sla_breached"] is True

    # Idempotent replay returns same bridge
    replay = client.post(
        f"{API_BASE_PATH}/bridges",
        json={"name": "High Latency Quota Bridge"},
        headers={**admin_a, "Idempotency-Key": "idem-f77-1"},
    )
    assert replay.status_code == 201
    assert replay.json()["item"]["id"] == bridge_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/bridges/{bridge_id}", headers=admin_b).status_code
        == 404
    )

    # Enable degraded mode -> persists across restart & forces pstn_auto_fallback
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", json={"enabled": True}, headers=admin_a
        ).status_code
        == 200
    )
    restarted = WhatsAppVoiceBridgeRepository(db_path, seal_secret)
    assert restarted.is_degraded("tenant-a") is True
    assert restarted.is_degraded("tenant-b") is False

    degraded_create = client.post(
        f"{API_BASE_PATH}/bridges",
        json={"name": "Degraded Fallback Bridge", "api_quota_exceeded": False},
        headers=admin_a,
    )
    assert degraded_create.status_code == 201
    assert degraded_create.json()["degraded_mode"] is True
    assert degraded_create.json()["effective_mode"] == "pstn_auto_fallback"
    assert degraded_create.json()["item"]["transport_mode"] == "pstn_auto_fallback"

    # Optimistic locking PATCH & stale 409
    current = client.get(
        f"{API_BASE_PATH}/bridges/{bridge_id}", headers=admin_a
    ).json()["item"]
    patched = client.patch(
        f"{API_BASE_PATH}/bridges/{bridge_id}",
        json={
            "expected_version": current["version"],
            "name": "Updated WA Bridge",
            "wa_to_agent_latency_ms": 120.5,
            "api_quota_exceeded": False,
            "status": "paused",
        },
        headers=admin_a,
    )
    assert patched.status_code == 200
    patched_item = patched.json()["item"]
    assert patched_item["name"] == "Updated WA Bridge"
    assert patched_item["sla_breached"] is False
    # Still degraded for tenant-a, so transport_mode remains pstn_auto_fallback
    assert patched_item["transport_mode"] == "pstn_auto_fallback"

    stale = client.patch(
        f"{API_BASE_PATH}/bridges/{bridge_id}",
        json={"expected_version": current["version"], "name": "Stale Write"},
        headers=admin_a,
    )
    assert stale.status_code == 409

    # PATCH meta_policy_verified=False rejected (403)
    patch_bad = client.patch(
        f"{API_BASE_PATH}/bridges/{bridge_id}",
        json={
            "expected_version": patched_item["version"],
            "meta_policy_verified": False,
        },
        headers=admin_a,
    )
    assert patch_bad.status_code == 403
    assert patch_bad.json()["code"] == "META_POLICY_COMPLIANCE_REQUIRED"

    # Pagination, health, degraded GET, UI, SSE, ledger & ledger/verify
    listing = client.get(f"{API_BASE_PATH}/bridges?limit=1&offset=0", headers=admin_a)
    assert listing.status_code == 200
    assert listing.headers.get("cache-control") == "no-store"
    assert len(listing.json()["items"]) == 1
    assert listing.json()["degraded_mode"] is True
    assert listing.json()["effective_mode"] == "pstn_auto_fallback"

    health = client.get(f"{API_BASE_PATH}/health", headers=admin_a)
    assert health.status_code == 200
    assert health.json()["feature_id"] == FEATURE_ID
    assert health.json()["degraded_mode"] is True
    assert health.json()["effective_mode"] == "pstn_auto_fallback"
    assert health.json()["sla_target_ms"] == 250.0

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

    # Delete removes bridge while preserving immutable ledger
    assert (
        client.delete(
            f"{API_BASE_PATH}/bridges/{bridge_id}", headers=admin_a
        ).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/bridges/{bridge_id}", headers=admin_a).status_code
        == 404
    )
    ledger_after = client.get(f"{API_BASE_PATH}/ledger", headers=admin_a)
    assert ledger_after.status_code == 200
    assert len(ledger_after.json()["entries"]) == count_before + 1


def test_f77_role_enforcement_and_not_found(tmp_path: Path) -> None:
    client, auth_repo, _seal_secret, _db_path = _setup(tmp_path)
    viewer = _headers(auth_repo, "tenant-role", RoleTier.VIEWER)
    editor = _headers(auth_repo, "tenant-role", RoleTier.EDITOR)

    assert (
        client.post(
            f"{API_BASE_PATH}/bridges",
            json={"name": "Viewer Attempt"},
            headers=viewer,
        ).status_code
        == 403
    )

    created = client.post(
        f"{API_BASE_PATH}/bridges",
        json={
            "name": "Normal Carrier Bridge",
            "wa_phone_number_id": "wa-num-777",
            "region": "EU",
            "wa_to_agent_latency_ms": 249.9,
        },
        headers=editor,
    )
    assert created.status_code == 201
    item = created.json()["item"]
    assert item["transport_mode"] == "whatsapp_webrtc_native"
    assert item["sla_breached"] is False

    # Editor cannot delete (requires ADMIN)
    assert (
        client.delete(
            f"{API_BASE_PATH}/bridges/{item['id']}", headers=editor
        ).status_code
        == 403
    )

    # Missing bridge returns 404
    assert (
        client.get(
            f"{API_BASE_PATH}/bridges/wa77_nonexistent", headers=viewer
        ).status_code
        == 404
    )
