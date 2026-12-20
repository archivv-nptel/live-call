"""Regression tests for R27-F73 Instant Web-Widget Click-to-Call Embed."""

from __future__ import annotations

import secrets
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier
from core.r27_f73_web_widget_click_to_call import (
    API_BASE_PATH,
    UI_BASE_PATH,
    WebWidgetEmbedRepository,
    create_f73_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, SQLiteAuthRepository, str, Path]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    auth_secret = secrets.token_hex(32).encode()
    seal_secret = secrets.token_hex(32)
    guard = LiveCallAuthGuard(signing_secret=auth_secret, auth_repo=auth_repo)
    db_path = tmp_path / "r27_f73.sqlite3"
    app = create_f73_app(db_path=db_path, auth_guard=guard, seal_secret=seal_secret)
    return TestClient(app), auth_repo, seal_secret, db_path


def _headers(
    auth_repo: SQLiteAuthRepository, tenant: str, tier: RoleTier
) -> dict[str, str]:
    raw_key = f"lc_f73_{tenant}_{tier.value}_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=raw_key,
        tenant_id=tenant,
        actor_id=f"user-{tenant}",
        roles=[tier.value],
    )
    return {"X-API-Key": raw_key}


def test_f73_crud_security_sla_degraded_and_isolation(tmp_path: Path) -> None:
    client, auth_repo, seal_secret, db_path = _setup(tmp_path)
    admin_a = _headers(auth_repo, "tenant-a", RoleTier.ADMIN)
    admin_b = _headers(auth_repo, "tenant-b", RoleTier.ADMIN)

    # Unauthenticated rejected
    assert client.get(f"{API_BASE_PATH}/widgets").status_code == 401

    # Wildcard and invalid origins rejected (400 WILDCARD_ORIGIN_FORBIDDEN)
    for bad_origin in ("*", "https://*.example.com", "http://insecure.example.com"):
        resp = client.post(
            f"{API_BASE_PATH}/widgets",
            json={"name": "Bad Origin Widget", "allowed_origin": bad_origin},
            headers=admin_a,
        )
        assert resp.status_code == 400
        assert resp.json()["code"] == "WILDCARD_ORIGIN_FORBIDDEN"
        assert resp.headers.get("cache-control") == "no-store"

    # Bundle size > 15.0 KB rejected (422 WIDGET_BUNDLE_TOO_LARGE)
    too_large = client.post(
        f"{API_BASE_PATH}/widgets",
        json={"name": "Heavy Widget", "bundle_size_kb": 15.1},
        headers=admin_a,
    )
    assert too_large.status_code == 422
    assert too_large.json()["code"] == "WIDGET_BUNDLE_TOO_LARGE"
    assert too_large.headers.get("cache-control") == "no-store"

    # Minimal payload succeeds with defaults and Idempotency-Key dedup
    created = client.post(
        f"{API_BASE_PATH}/widgets",
        json={"name": "Default Pricing Widget"},
        headers={**admin_a, "Idempotency-Key": "idem-f73-1"},
    )
    assert created.status_code == 201
    assert created.headers.get("cache-control") == "no-store"
    item = created.json()["item"]
    widget_id = item["id"]
    signature = item["origin_token_signature"]
    assert item["allowed_origin"] == "https://app.example.com"
    assert item["target_room_uri"] == "sip:ai-concierge@livecall.local"
    assert item["bundle_size_kb"] == 11.4
    assert item["click_to_talk_ms"] == 280.0
    assert item["mic_permission_granted"] is True
    assert item["fallback_mode"] == "webrtc_direct_audio"
    assert item["sla_breached"] is False
    assert item["degraded_mode"] is False

    # Idempotent replay returns same widget
    replay = client.post(
        f"{API_BASE_PATH}/widgets",
        json={"name": "Default Pricing Widget"},
        headers={**admin_a, "Idempotency-Key": "idem-f73-1"},
    )
    assert replay.status_code == 201
    assert replay.json()["item"]["id"] == widget_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/widgets/{widget_id}", headers=admin_b).status_code
        == 404
    )

    # Origin mismatch and invalid signature rejected (403)
    bad_sig = client.post(
        f"{API_BASE_PATH}/widgets/{widget_id}/sessions",
        json={
            "request_origin": "https://app.example.com",
            "origin_token_signature": "0" * 64,
        },
        headers=admin_a,
    )
    assert bad_sig.status_code == 403
    assert bad_sig.json()["code"] == "INVALID_ORIGIN_TOKEN"

    origin_mismatch = client.post(
        f"{API_BASE_PATH}/widgets/{widget_id}/sessions",
        json={
            "request_origin": "https://evil.example.com",
            "origin_token_signature": signature,
        },
        headers=admin_a,
    )
    assert origin_mismatch.status_code == 403
    assert origin_mismatch.json()["code"] == "ORIGIN_MISMATCH"

    # Valid session mint succeeds
    session_ok = client.post(
        f"{API_BASE_PATH}/widgets/{widget_id}/sessions",
        json={
            "request_origin": "https://app.example.com",
            "origin_token_signature": signature,
        },
        headers=admin_a,
    )
    assert session_ok.status_code == 201
    assert session_ok.json()["origin_verified"] is True
    assert session_ok.json()["effective_mode"] == "webrtc_direct_audio"
    assert session_ok.json()["sla_breached"] is False

    # Slow click-to-talk >= 500ms flags sla_breached=True
    session_slow = client.post(
        f"{API_BASE_PATH}/widgets/{widget_id}/sessions",
        json={
            "request_origin": "https://app.example.com",
            "origin_token_signature": signature,
            "observed_click_to_talk_ms": 500.0,
        },
        headers=admin_a,
    )
    assert session_slow.status_code == 201
    assert session_slow.json()["sla_breached"] is True

    # Enable degraded mode -> persists across restart & sets callback_form_only
    degraded_post = client.post(
        f"{API_BASE_PATH}/degraded-mode", json={"enabled": True}, headers=admin_a
    )
    assert degraded_post.status_code == 200
    assert degraded_post.json()["degraded_mode"] is True
    assert degraded_post.json()["effective_mode"] == "callback_form_only"

    restarted = WebWidgetEmbedRepository(db_path, seal_secret.encode("utf-8"))
    assert restarted.is_degraded("tenant-a") is True
    assert restarted.is_degraded("tenant-b") is False

    session_degraded = client.post(
        f"{API_BASE_PATH}/widgets/{widget_id}/sessions",
        json={
            "request_origin": "https://app.example.com",
            "origin_token_signature": signature,
        },
        headers=admin_a,
    )
    assert session_degraded.status_code == 201
    assert session_degraded.json()["degraded_mode"] is True
    assert session_degraded.json()["effective_mode"] == "callback_form_only"

    # Optimistic locking PATCH & stale 409
    current = client.get(
        f"{API_BASE_PATH}/widgets/{widget_id}", headers=admin_a
    ).json()["item"]
    patched = client.patch(
        f"{API_BASE_PATH}/widgets/{widget_id}",
        json={
            "expected_version": current["version"],
            "name": "Updated Pricing Widget",
            "status": "suspended",
        },
        headers=admin_a,
    )
    assert patched.status_code == 200
    assert patched.json()["item"]["name"] == "Updated Pricing Widget"
    stale = client.patch(
        f"{API_BASE_PATH}/widgets/{widget_id}",
        json={"expected_version": current["version"], "name": "Stale"},
        headers=admin_a,
    )
    assert stale.status_code == 409

    # List pagination, health, degraded GET, UI, SSE, ledger & ledger/verify
    listing = client.get(f"{API_BASE_PATH}/widgets?limit=1&offset=0", headers=admin_a)
    assert listing.status_code == 200
    assert listing.headers.get("cache-control") == "no-store"
    assert len(listing.json()["items"]) == 1
    assert listing.json()["degraded_mode"] is True
    assert listing.json()["effective_mode"] == "callback_form_only"

    health = client.get(f"{API_BASE_PATH}/health", headers=admin_a)
    assert health.status_code == 200
    assert health.json()["degraded_mode"] is True
    assert health.json()["effective_mode"] == "callback_form_only"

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
    assert verify.json()["verified"] is True

    # Delete cascades sessions and preserves f73_usage_ledger
    assert (
        client.delete(
            f"{API_BASE_PATH}/widgets/{widget_id}", headers=admin_a
        ).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/widgets/{widget_id}", headers=admin_a).status_code
        == 404
    )
    with sqlite3.connect(db_path) as conn:
        remaining_sessions = conn.execute(
            "SELECT COUNT(*) FROM f73_widget_sessions WHERE widget_id = ?",
            (widget_id,),
        ).fetchone()[0]
        ledger_count = conn.execute(
            "SELECT COUNT(*) FROM f73_usage_ledger WHERE tenant_id = ?",
            ("tenant-a",),
        ).fetchone()[0]
    assert remaining_sessions == 0
    assert ledger_count >= 5


def test_f73_mic_fallback_localhost_and_sla_breach(tmp_path: Path) -> None:
    client, auth_repo, _seal_secret, _db_path = _setup(tmp_path)
    editor = _headers(auth_repo, "tenant-local", RoleTier.EDITOR)

    created = client.post(
        f"{API_BASE_PATH}/widgets",
        json={
            "name": "Local Dev Fallback Widget",
            "allowed_origin": "http://localhost:3000",
            "bundle_size_kb": 15.0,
            "click_to_talk_ms": 525.0,
            "mic_permission_granted": False,
        },
        headers=editor,
    )
    assert created.status_code == 201
    item = created.json()["item"]
    assert item["fallback_mode"] == "instant_callback_form"
    assert item["effective_mode"] == "instant_callback_form"
    assert item["sla_breached"] is True
    assert item["bundle_size_kb"] == 15.0

    # 127.0.0.1 origin is also allowed
    loopback = client.post(
        f"{API_BASE_PATH}/widgets",
        json={
            "name": "Loopback Widget",
            "allowed_origin": "http://127.0.0.1:8080",
        },
        headers=editor,
    )
    assert loopback.status_code == 201
