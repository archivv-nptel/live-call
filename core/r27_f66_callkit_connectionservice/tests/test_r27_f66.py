"""Regression tests for R27-F66 Cross-Platform CallKit & ConnectionService."""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier
from core.r27_f66_callkit_connectionservice import (
    API_BASE_PATH,
    UI_BASE_PATH,
    CallKitRepository,
    create_f66_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, SQLiteAuthRepository, bytes, Path]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    auth_secret = secrets.token_hex(32).encode()
    seal_secret = secrets.token_hex(32).encode()
    guard = LiveCallAuthGuard(signing_secret=auth_secret, auth_repo=auth_repo)
    db_path = tmp_path / "r27_f66.sqlite3"
    app = create_f66_app(db_path=db_path, auth_guard=guard, seal_secret=seal_secret)
    return TestClient(app), auth_repo, seal_secret, db_path


def _headers(
    auth_repo: SQLiteAuthRepository, tenant: str, tier: RoleTier
) -> dict[str, str]:
    raw_key = f"lc_f66_{tenant}_{tier.value}_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=raw_key,
        tenant_id=tenant,
        actor_id=f"user-{tenant}",
        roles=[tier.value],
    )
    return {"X-API-Key": raw_key}


def test_f66_crud_privacy_wake_degraded_and_isolation(tmp_path: Path) -> None:
    client, auth_repo, seal_secret, db_path = _setup(tmp_path)
    admin_a = _headers(auth_repo, "tenant-a", RoleTier.ADMIN)
    admin_b = _headers(auth_repo, "tenant-b", RoleTier.ADMIN)

    # Unauthenticated rejected
    assert client.get(f"{API_BASE_PATH}/bindings").status_code == 401

    # Short / empty push token rejected (422)
    assert (
        client.post(
            f"{API_BASE_PATH}/bindings",
            json={
                "user_id": "u-1",
                "platform": "ios_callkit",
                "push_transport": "voip_apns_high_prio",
                "push_token": "short",
            },
            headers=admin_a,
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"{API_BASE_PATH}/bindings",
            json={
                "user_id": "u-1",
                "platform": "ios_callkit",
                "push_transport": "voip_apns_high_prio",
                "push_token": "                    ",
            },
            headers=admin_a,
        ).status_code
        == 422
    )

    # Platform / transport mismatch rejected (400 PLATFORM_TRANSPORT_MISMATCH)
    raw_ios_token = "apns_voip_secret_token_0123456789abcdef"
    mismatch = client.post(
        f"{API_BASE_PATH}/bindings",
        json={
            "user_id": "u-1",
            "platform": "ios_callkit",
            "push_transport": "fcm_high_prio",
            "push_token": raw_ios_token,
        },
        headers=admin_a,
    )
    assert mismatch.status_code == 400
    assert mismatch.json()["code"] == "PLATFORM_TRANSPORT_MISMATCH"
    assert mismatch.headers.get("cache-control") == "no-store"

    # Valid iOS CallKit binding with Idempotency-Key
    created = client.post(
        f"{API_BASE_PATH}/bindings",
        json={
            "user_id": "u-1",
            "platform": "ios_callkit",
            "push_transport": "voip_apns_high_prio",
            "push_token": raw_ios_token,
            "device_label": "iPhone 15 Pro",
        },
        headers={**admin_a, "Idempotency-Key": "idem-f66-1"},
    )
    assert created.status_code == 201
    assert created.headers.get("cache-control") == "no-store"
    item = created.json()["item"]
    binding_id = item["id"]

    # Privacy invariant: raw token NEVER returned or stored plaintext
    expected_sha = hashlib.sha256(raw_ios_token.encode("utf-8")).hexdigest()
    assert item["token_sha256"] == expected_sha
    assert "push_token" not in item
    assert raw_ios_token not in created.text

    with sqlite3.connect(db_path) as conn:
        raw_dump = "\n".join(str(r) for r in conn.iterdump())
    assert raw_ios_token not in raw_dump

    # Idempotent replay returns same binding
    replay = client.post(
        f"{API_BASE_PATH}/bindings",
        json={
            "user_id": "u-1",
            "platform": "ios_callkit",
            "push_transport": "voip_apns_high_prio",
            "push_token": raw_ios_token,
            "device_label": "iPhone 15 Pro",
        },
        headers={**admin_a, "Idempotency-Key": "idem-f66-1"},
    )
    assert replay.status_code == 201
    assert replay.json()["item"]["id"] == binding_id

    # Cross-tenant isolation
    assert (
        client.get(
            f"{API_BASE_PATH}/bindings/{binding_id}", headers=admin_b
        ).status_code
        == 404
    )

    # Normal wake dispatch checks SLA <= 2000ms
    wake_ok = client.post(
        f"{API_BASE_PATH}/bindings/{binding_id}/wake",
        json={
            "call_id": "call-1",
            "caller_display": "Alice",
            "reported_latency_ms": 420,
        },
        headers=admin_a,
    )
    assert wake_ok.status_code == 201
    assert wake_ok.json()["transport_used"] == "voip_apns_high_prio"
    assert wake_ok.json()["sla_met"] is True
    assert wake_ok.json()["degraded_mode"] is False
    assert wake_ok.json()["lock_screen_metadata"]["caller_display"] == "Alice"
    assert (
        wake_ok.json()["lock_screen_metadata"]["native_ui"] == "callkit_incoming_call"
    )

    # Slow wake breaches SLA (> 2000ms)
    wake_slow = client.post(
        f"{API_BASE_PATH}/bindings/{binding_id}/wake",
        json={"call_id": "call-2", "reported_latency_ms": 2500},
        headers=admin_a,
    )
    assert wake_slow.status_code == 201
    assert wake_slow.json()["sla_met"] is False

    # Enable degraded mode -> persists across restart & switches transport to sms_push_fallback
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", json={"enabled": True}, headers=admin_a
        ).status_code
        == 200
    )
    restarted = CallKitRepository(db_path, seal_secret)
    assert restarted.is_degraded("tenant-a") is True
    assert restarted.is_degraded("tenant-b") is False

    wake_degraded = client.post(
        f"{API_BASE_PATH}/bindings/{binding_id}/wake",
        json={"call_id": "call-3", "caller_display": "Bob"},
        headers=admin_a,
    )
    assert wake_degraded.status_code == 201
    assert wake_degraded.json()["transport_used"] == "sms_push_fallback"
    assert wake_degraded.json()["degraded_mode"] is True
    assert wake_degraded.json()["lock_screen_metadata"]["fallback_active"] is True
    assert wake_degraded.json()["lock_screen_metadata"]["caller_display"] == "Bob"

    # Optimistic locking PATCH & stale 409
    current = client.get(
        f"{API_BASE_PATH}/bindings/{binding_id}", headers=admin_a
    ).json()["item"]
    patched = client.patch(
        f"{API_BASE_PATH}/bindings/{binding_id}",
        json={
            "expected_version": current["version"],
            "device_label": "iPhone 16 Pro",
            "status": "suspended",
        },
        headers=admin_a,
    )
    assert patched.status_code == 200
    assert patched.json()["item"]["device_label"] == "iPhone 16 Pro"
    stale = client.patch(
        f"{API_BASE_PATH}/bindings/{binding_id}",
        json={"expected_version": current["version"], "device_label": "Stale"},
        headers=admin_a,
    )
    assert stale.status_code == 409

    # PATCH platform/transport mismatch -> 400
    patch_mismatch = client.patch(
        f"{API_BASE_PATH}/bindings/{binding_id}",
        json={
            "expected_version": patched.json()["item"]["version"],
            "platform": "android_connectionservice",
        },
        headers=admin_a,
    )
    assert patch_mismatch.status_code == 400
    assert patch_mismatch.json()["code"] == "PLATFORM_TRANSPORT_MISMATCH"

    # List pagination, health, degraded GET, UI, SSE, ledger & ledger/verify
    listing = client.get(f"{API_BASE_PATH}/bindings?limit=1&offset=0", headers=admin_a)
    assert listing.status_code == 200
    assert listing.headers.get("cache-control") == "no-store"
    assert len(listing.json()["items"]) == 1

    health = client.get(f"{API_BASE_PATH}/health", headers=admin_a)
    assert health.status_code == 200
    assert health.json()["degraded_mode"] is True

    degraded_get = client.get(f"{API_BASE_PATH}/degraded-mode", headers=admin_a)
    assert degraded_get.status_code == 200
    assert degraded_get.json()["degraded_mode"] is True

    ui = client.get(UI_BASE_PATH, headers=admin_a)
    assert ui.status_code == 200
    assert "PATCH" in ui.text and "DELETE" in ui.text

    sse = client.get(f"{API_BASE_PATH}/events/stream", headers=admin_a)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers.get("content-type", "")

    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=admin_a)
    assert ledger.status_code == 200
    assert len(ledger.json()["entries"]) >= 4

    verify = client.get(f"{API_BASE_PATH}/ledger/verify", headers=admin_a)
    assert verify.status_code == 200

    # Delete cascades wake_events and prevents resurrection
    assert (
        client.delete(
            f"{API_BASE_PATH}/bindings/{binding_id}", headers=admin_a
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"{API_BASE_PATH}/bindings/{binding_id}", headers=admin_a
        ).status_code
        == 404
    )
    with sqlite3.connect(db_path) as conn:
        remaining_wakes = conn.execute(
            "SELECT COUNT(*) FROM live_call_f66_wake_events WHERE binding_id = ?",
            (binding_id,),
        ).fetchone()[0]
    assert remaining_wakes == 0


def test_f66_android_connectionservice_happy_path(tmp_path: Path) -> None:
    client, auth_repo, _seal_secret, _db_path = _setup(tmp_path)
    editor = _headers(auth_repo, "tenant-android", RoleTier.EDITOR)

    raw_fcm = "fcm_high_prio_secret_token_9876543210fedcba"
    created = client.post(
        f"{API_BASE_PATH}/bindings",
        json={
            "user_id": "u-android",
            "platform": "android_connectionservice",
            "push_transport": "fcm_high_prio",
            "push_token": raw_fcm,
            "device_label": "Pixel 9",
        },
        headers=editor,
    )
    assert created.status_code == 201
    binding_id = created.json()["item"]["id"]
    assert raw_fcm not in created.text

    wake = client.post(
        f"{API_BASE_PATH}/bindings/{binding_id}/wake",
        json={"call_id": "call-android-1"},
        headers=editor,
    )
    assert wake.status_code == 201
    assert wake.json()["transport_used"] == "fcm_high_prio"
    assert (
        wake.json()["lock_screen_metadata"]["native_ui"]
        == "connectionservice_incoming_call"
    )
