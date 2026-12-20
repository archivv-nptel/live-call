"""Regression tests for R27-F76 Predictive Call-Queue Wait-Time & Callback."""

from __future__ import annotations

import secrets
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier
from core.r27_f76_predictive_queue_callback import (
    API_BASE_PATH,
    UI_BASE_PATH,
    PredictiveQueueCallbackRepository,
    create_f76_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, SQLiteAuthRepository, bytes, Path]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    auth_secret = secrets.token_hex(32).encode()
    seal_secret = secrets.token_hex(32)
    guard = LiveCallAuthGuard(signing_secret=auth_secret, auth_repo=auth_repo)
    db_path = tmp_path / "r27_f76.sqlite3"
    app = create_f76_app(db_path=db_path, auth_guard=guard, seal_secret=seal_secret)
    return TestClient(app), auth_repo, seal_secret.encode("utf-8"), db_path


def _headers(
    auth_repo: SQLiteAuthRepository, tenant: str, tier: RoleTier
) -> dict[str, str]:
    raw_key = f"lc_f76_{tenant}_{tier.value}_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=raw_key,
        tenant_id=tenant,
        actor_id=f"user-{tenant}",
        roles=[tier.value],
    )
    return {"X-API-Key": raw_key}


def test_f76_crud_opt_in_eta_spike_degraded_and_isolation(tmp_path: Path) -> None:
    client, auth_repo, seal_secret, db_path = _setup(tmp_path)
    admin_a = _headers(auth_repo, "tenant-a", RoleTier.ADMIN)
    admin_b = _headers(auth_repo, "tenant-b", RoleTier.ADMIN)

    # Unauthenticated rejected
    assert client.get(f"{API_BASE_PATH}/queues").status_code == 401

    # Opt-in callback gate: schedule_callback=True & callback_opt_in=False -> 403
    rejected = client.post(
        f"{API_BASE_PATH}/queues",
        json={
            "name": "No Consent Queue",
            "callback_opt_in": False,
            "schedule_callback": True,
        },
        headers=admin_a,
    )
    assert rejected.status_code == 403
    assert rejected.json()["code"] == "OPT_IN_CONSENT_REQUIRED"
    assert rejected.headers.get("cache-control") == "no-store"

    # Minimal {"name": "..."} payload succeeds with defaults
    minimal = client.post(
        f"{API_BASE_PATH}/queues",
        json={"name": "Default Support Queue"},
        headers=admin_a,
    )
    assert minimal.status_code == 201
    minimal_item = minimal.json()["item"]
    assert minimal_item["queue_depth"] == 12
    assert minimal_item["agents_active"] == 4
    assert minimal_item["avg_handle_sec"] == 180.0
    assert minimal_item["estimated_wait_sec"] == 90.0
    assert minimal_item["actual_wait_sec"] is None
    assert minimal_item["eta_error_pct"] is None
    assert minimal_item["eta_sla_breached"] is False
    assert minimal_item["callback_opt_in"] is True
    assert minimal_item["schedule_callback"] is False
    assert minimal_item["spike_threshold"] == 25
    assert minimal_item["ai_resolution_offered"] is False
    assert minimal_item["effective_mode"] == "predictive_callback_routing"

    # Spike threshold & ETA SLA breach + Idempotency-Key
    created = client.post(
        f"{API_BASE_PATH}/queues",
        json={
            "name": "Billing Spike Queue",
            "queue_depth": 30,
            "agents_active": 5,
            "avg_handle_sec": 180.0,
            "actual_wait_sec": 120.0,
            "spike_threshold": 25,
            "callback_opt_in": True,
            "schedule_callback": True,
        },
        headers={**admin_a, "Idempotency-Key": "idem-f76-1"},
    )
    assert created.status_code == 201
    assert created.headers.get("cache-control") == "no-store"
    item = created.json()["item"]
    queue_id = item["id"]
    # (30 / 5) * (180 / 6) = 6 * 30 = 180.0; error = |180 - 120| / 120 * 100 = 50.0%
    assert item["estimated_wait_sec"] == 180.0
    assert item["eta_error_pct"] == 50.0
    assert item["eta_sla_breached"] is True
    assert item["ai_resolution_offered"] is True
    assert item["effective_mode"] == "ai_resolution_first_fallback"

    # Idempotent replay returns same queue
    replay = client.post(
        f"{API_BASE_PATH}/queues",
        json={"name": "Billing Spike Queue"},
        headers={**admin_a, "Idempotency-Key": "idem-f76-1"},
    )
    assert replay.status_code == 201
    assert replay.json()["item"]["id"] == queue_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/queues/{queue_id}", headers=admin_b).status_code
        == 404
    )

    # Callback event within <15% SLA
    cb_ok = client.post(
        f"{API_BASE_PATH}/queues/{queue_id}/callbacks",
        json={
            "queue_depth": 10,
            "agents_active": 5,
            "avg_handle_sec": 180.0,
            "actual_wait_sec": 62.0,
            "callback_opt_in": True,
            "schedule_callback": True,
        },
        headers=admin_a,
    )
    assert cb_ok.status_code == 201
    # (10 / 5) * (180 / 6) = 60.0; error = 2 / 62 * 100 = 3.23%
    assert cb_ok.json()["estimated_wait_sec"] == 60.0
    assert cb_ok.json()["eta_error_pct"] == 3.23
    assert cb_ok.json()["eta_sla_breached"] is False
    assert cb_ok.json()["ai_resolution_offered"] is False
    assert cb_ok.json()["effective_mode"] == "predictive_callback_routing"

    # Callback event without opt-in rejected (403)
    cb_bad = client.post(
        f"{API_BASE_PATH}/queues/{queue_id}/callbacks",
        json={"callback_opt_in": False, "schedule_callback": True},
        headers=admin_a,
    )
    assert cb_bad.status_code == 403
    assert cb_bad.json()["code"] == "OPT_IN_CONSENT_REQUIRED"

    # Enable degraded mode -> persists across restart & switches to ai_resolution_first_fallback
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", json={"enabled": True}, headers=admin_a
        ).status_code
        == 200
    )
    restarted = PredictiveQueueCallbackRepository(db_path, seal_secret)
    assert restarted.is_degraded("tenant-a") is True
    assert restarted.is_degraded("tenant-b") is False

    cb_degraded = client.post(
        f"{API_BASE_PATH}/queues/{queue_id}/callbacks",
        json={"queue_depth": 2, "agents_active": 4},
        headers=admin_a,
    )
    assert cb_degraded.status_code == 201
    assert cb_degraded.json()["degraded_mode"] is True
    assert cb_degraded.json()["ai_resolution_offered"] is True
    assert cb_degraded.json()["effective_mode"] == "ai_resolution_first_fallback"

    # Optimistic locking PATCH & stale 409
    current = client.get(f"{API_BASE_PATH}/queues/{queue_id}", headers=admin_a).json()[
        "item"
    ]
    patched = client.patch(
        f"{API_BASE_PATH}/queues/{queue_id}",
        json={
            "expected_version": current["version"],
            "name": "Updated Billing Queue",
            "status": "paused",
        },
        headers=admin_a,
    )
    assert patched.status_code == 200
    assert patched.json()["item"]["name"] == "Updated Billing Queue"
    stale = client.patch(
        f"{API_BASE_PATH}/queues/{queue_id}",
        json={"expected_version": current["version"], "name": "Stale Write"},
        headers=admin_a,
    )
    assert stale.status_code == 409

    # PATCH revoking opt-in while schedule_callback=True rejected (403)
    patch_bad = client.patch(
        f"{API_BASE_PATH}/queues/{queue_id}",
        json={
            "expected_version": patched.json()["item"]["version"],
            "callback_opt_in": False,
        },
        headers=admin_a,
    )
    assert patch_bad.status_code == 403
    assert patch_bad.json()["code"] == "OPT_IN_CONSENT_REQUIRED"

    # Pagination, health, degraded GET, UI, SSE, ledger & ledger/verify
    listing = client.get(f"{API_BASE_PATH}/queues?limit=1&offset=0", headers=admin_a)
    assert listing.status_code == 200
    assert listing.headers.get("cache-control") == "no-store"
    assert len(listing.json()["items"]) == 1
    assert listing.json()["degraded_mode"] is True
    assert listing.json()["effective_mode"] == "ai_resolution_first_fallback"

    health = client.get(f"{API_BASE_PATH}/health", headers=admin_a)
    assert health.status_code == 200
    assert health.json()["degraded_mode"] is True
    assert health.json()["effective_mode"] == "ai_resolution_first_fallback"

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

    # Delete cascades callback_events while preserving ledger
    assert (
        client.delete(f"{API_BASE_PATH}/queues/{queue_id}", headers=admin_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/queues/{queue_id}", headers=admin_a).status_code
        == 404
    )
    with sqlite3.connect(db_path) as conn:
        remaining_cbs = conn.execute(
            "SELECT COUNT(*) FROM f76_callback_events WHERE queue_id = ?",
            (queue_id,),
        ).fetchone()[0]
    assert remaining_cbs == 0

    ledger_after = client.get(f"{API_BASE_PATH}/ledger", headers=admin_a)
    assert ledger_after.status_code == 200
    assert len(ledger_after.json()["entries"]) == count_before + 1


def test_f76_zero_agents_fallback_and_role_enforcement(tmp_path: Path) -> None:
    client, auth_repo, _seal_secret, _db_path = _setup(tmp_path)
    viewer = _headers(auth_repo, "tenant-role", RoleTier.VIEWER)
    editor = _headers(auth_repo, "tenant-role", RoleTier.EDITOR)

    assert (
        client.post(
            f"{API_BASE_PATH}/queues",
            json={"name": "Viewer Attempt"},
            headers=viewer,
        ).status_code
        == 403
    )

    created = client.post(
        f"{API_BASE_PATH}/queues",
        json={
            "name": "Zero Agent Guard",
            "queue_depth": 4,
            "agents_active": 0,
            "avg_handle_sec": 120.0,
        },
        headers=editor,
    )
    assert created.status_code == 201
    item = created.json()["item"]
    # max(0, 1) prevents ZeroDivisionError: (4 / 1) * (120 / 6) = 80.0
    assert item["estimated_wait_sec"] == 80.0
    assert item["effective_mode"] == "predictive_callback_routing"

    # Editor cannot delete (requires ADMIN)
    assert (
        client.delete(
            f"{API_BASE_PATH}/queues/{item['id']}", headers=editor
        ).status_code
        == 403
    )
