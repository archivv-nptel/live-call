"""Regression tests for R27-F63 Client-Side Background Blur & Virtual Set."""

from __future__ import annotations

import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard
from core.r27_f63_client_bg_blur_virtual_set import (
    API_BASE_PATH,
    UI_BASE_PATH,
    BackgroundBlurRepository,
    create_f63_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, str, str, str, Path, bytes]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    admin_a = f"lc_f63_admin_a_{secrets.token_hex(8)}"
    viewer_a = f"lc_f63_viewer_a_{secrets.token_hex(8)}"
    admin_b = f"lc_f63_admin_b_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=admin_a, tenant_id="tenant-a", actor_id="a-admin", roles=["admin"]
    )
    auth_repo.create_api_key(
        raw_api_key=viewer_a,
        tenant_id="tenant-a",
        actor_id="a-viewer",
        roles=["viewer"],
    )
    auth_repo.create_api_key(
        raw_api_key=admin_b, tenant_id="tenant-b", actor_id="b-admin", roles=["admin"]
    )
    guard = LiveCallAuthGuard(
        signing_secret=secrets.token_hex(32).encode(),
        auth_repo=auth_repo,
    )
    db_path = tmp_path / "f63.sqlite3"
    seal_secret = secrets.token_hex(32).encode()
    app = create_f63_app(
        db_path=db_path,
        auth_guard=guard,
        seal_secret=seal_secret,
    )
    return TestClient(app), admin_a, viewer_a, admin_b, db_path, seal_secret


def test_f63_auth_and_on_device_privacy_invariant(tmp_path: Path) -> None:
    client, admin_a, viewer_a, _, _, _ = _setup(tmp_path)
    assert client.get(f"{API_BASE_PATH}/profiles").status_code == 401
    assert (
        client.post(
            f"{API_BASE_PATH}/profiles",
            headers={"X-API-Key": viewer_a},
            json={"profile_name": "viewer-denied"},
        ).status_code
        == 403
    )

    # Cloud/server processing attempt MUST be rejected with 403 ON_DEVICE_PRIVACY_REQUIRED
    cloud_create = client.post(
        f"{API_BASE_PATH}/profiles",
        headers={"X-API-Key": admin_a},
        json={
            "profile_name": "cloud-attempt",
            "effect": "blur_studio",
            "processing_location": "cloud",
        },
    )
    assert cloud_create.status_code == 403
    assert cloud_create.json()["code"] == "ON_DEVICE_PRIVACY_REQUIRED"
    assert cloud_create.headers.get("cache-control") == "no-store"

    created = client.post(
        f"{API_BASE_PATH}/profiles",
        headers={"X-API-Key": admin_a},
        json={
            "profile_name": "on-device-studio",
            "effect": "virtual_set_office",
            "processing_location": "on_device",
            "target_fps": 30,
        },
    )
    assert created.status_code == 201
    assert created.headers.get("cache-control") == "no-store"
    pid = created.json()["item"]["id"]

    # Cloud upload attempt during evaluation MUST be rejected
    cloud_eval = client.post(
        f"{API_BASE_PATH}/profiles/{pid}/evaluate",
        headers={"X-API-Key": admin_a},
        json={
            "processing_location": "server",
            "gpu_tier": "high_end",
            "cpu_percent": 5.0,
            "target_fps": 30,
        },
    )
    assert cloud_eval.status_code == 403
    assert cloud_eval.json()["code"] == "ON_DEVICE_PRIVACY_REQUIRED"

    # PATCH attempting to switch to cloud processing MUST be rejected
    cloud_patch = client.patch(
        f"{API_BASE_PATH}/profiles/{pid}",
        headers={"X-API-Key": admin_a},
        json={"expected_version": 1, "processing_location": "cloud"},
    )
    assert cloud_patch.status_code == 403
    assert cloud_patch.json()["code"] == "ON_DEVICE_PRIVACY_REQUIRED"


def test_f63_gpu_cpu_graceful_fallback(tmp_path: Path) -> None:
    client, admin_a, _, _, _, _ = _setup(tmp_path)
    hdr_a = {"X-API-Key": admin_a}
    cr = client.post(
        f"{API_BASE_PATH}/profiles",
        headers=hdr_a,
        json={"profile_name": "brand-set", "effect": "virtual_set_brand"},
    )
    assert cr.status_code == 201
    pid = cr.json()["item"]["id"]

    # Normal evaluation keeps requested effect
    normal = client.post(
        f"{API_BASE_PATH}/profiles/{pid}/evaluate",
        headers=hdr_a,
        json={"gpu_tier": "mid_range", "cpu_percent": 7.5, "target_fps": 30},
    )
    assert normal.status_code == 200
    ev = normal.json()["evaluation"]
    assert ev["applied_effect"] == "virtual_set_brand"
    assert ev["fallback_triggered"] is False
    assert ev["fallback_reason"] is None

    # low_end GPU triggers graceful fallback
    low_gpu = client.post(
        f"{API_BASE_PATH}/profiles/{pid}/evaluate",
        headers=hdr_a,
        json={"gpu_tier": "low_end", "cpu_percent": 6.0, "target_fps": 30},
    )
    assert low_gpu.status_code == 200
    assert low_gpu.json()["evaluation"]["applied_effect"] == "none"
    assert low_gpu.json()["evaluation"]["fallback_triggered"] is True
    assert (
        low_gpu.json()["evaluation"]["fallback_reason"] == "low_end_gpu_or_cpu_budget"
    )

    # CPU > 25.0 triggers graceful fallback
    high_cpu = client.post(
        f"{API_BASE_PATH}/profiles/{pid}/evaluate",
        headers=hdr_a,
        json={"gpu_tier": "high_end", "cpu_percent": 31.2, "target_fps": 30},
    )
    assert high_cpu.status_code == 200
    assert high_cpu.json()["evaluation"]["applied_effect"] == "none"
    assert high_cpu.json()["evaluation"]["fallback_triggered"] is True
    assert (
        high_cpu.json()["evaluation"]["fallback_reason"] == "low_end_gpu_or_cpu_budget"
    )

    # target_fps < 15 triggers graceful fallback
    low_fps = client.post(
        f"{API_BASE_PATH}/profiles/{pid}/evaluate",
        headers=hdr_a,
        json={"gpu_tier": "high_end", "cpu_percent": 5.0, "target_fps": 12},
    )
    assert low_fps.status_code == 200
    assert low_fps.json()["evaluation"]["applied_effect"] == "none"
    assert low_fps.json()["evaluation"]["fallback_triggered"] is True
    assert (
        low_fps.json()["evaluation"]["fallback_reason"] == "low_end_gpu_or_cpu_budget"
    )


def test_f63_crud_idempotency_optimistic_lock_cascade_and_isolation(
    tmp_path: Path,
) -> None:
    client, admin_a, viewer_a, admin_b, db_path, seal_secret = _setup(tmp_path)
    hdr_a = {"X-API-Key": admin_a}
    hdr_b = {"X-API-Key": admin_b}

    c1 = client.post(
        f"{API_BASE_PATH}/profiles",
        headers={**hdr_a, "Idempotency-Key": "idem-f63-1"},
        json={"profile_name": "desk-blur", "effect": "blur_light", "target_fps": 30},
    )
    c2 = client.post(
        f"{API_BASE_PATH}/profiles",
        headers={**hdr_a, "Idempotency-Key": "idem-f63-1"},
        json={"profile_name": "desk-blur", "effect": "blur_light", "target_fps": 30},
    )
    assert c1.status_code == 201 and c2.status_code == 201
    pid = c1.json()["item"]["id"]
    assert pid == c2.json()["item"]["id"]

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/profiles/{pid}", headers=hdr_b).status_code == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/profiles/{pid}", headers=hdr_b).status_code
        == 404
    )

    # Create telemetry row linked to profile before cascade delete
    ev = client.post(
        f"{API_BASE_PATH}/profiles/{pid}/evaluate",
        headers=hdr_a,
        json={"gpu_tier": "high_end", "cpu_percent": 5.0, "target_fps": 30},
    )
    assert ev.status_code == 200
    repo = BackgroundBlurRepository(db_path=db_path, seal_secret=seal_secret)
    assert repo.count_telemetry_events("tenant-a", pid) == 1

    # Optimistic locking conflict -> 409
    assert (
        client.patch(
            f"{API_BASE_PATH}/profiles/{pid}",
            headers=hdr_a,
            json={"expected_version": 99, "status": "archived"},
        ).status_code
        == 409
    )

    upd = client.patch(
        f"{API_BASE_PATH}/profiles/{pid}",
        headers=hdr_a,
        json={
            "expected_version": 1,
            "effect": "blur_studio",
            "status": "active",
            "target_fps": 60,
        },
    )
    assert upd.status_code == 200
    assert upd.json()["item"]["version"] == 2
    assert upd.json()["item"]["effect"] == "blur_studio"

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/profiles/{pid}", headers=hdr_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/profiles/{pid}", headers=hdr_a).status_code == 404
    )
    assert repo.count_telemetry_events("tenant-a", pid) == 0

    # Pagination
    listed = client.get(
        f"{API_BASE_PATH}/profiles?limit=10&offset=0",
        headers={"X-API-Key": viewer_a},
    )
    assert listed.status_code == 200
    assert listed.json()["total"] == 0
    assert listed.headers.get("cache-control") == "no-store"


def test_f63_degraded_mode_persistence_ledger_sse_and_ui(tmp_path: Path) -> None:
    client, admin_a, viewer_a, _, db_path, seal_secret = _setup(tmp_path)
    hdr_a = {"X-API-Key": admin_a}
    hdr_v = {"X-API-Key": viewer_a}

    cr = client.post(
        f"{API_BASE_PATH}/profiles",
        headers=hdr_a,
        json={"profile_name": "exec-call", "effect": "virtual_set_office"},
    )
    assert cr.status_code == 201
    pid = cr.json()["item"]["id"]

    # Toggle degraded mode on
    deg_on = client.post(
        f"{API_BASE_PATH}/degraded-mode",
        headers=hdr_a,
        json={"enabled": True, "reason": "fleet thermal cap"},
    )
    assert deg_on.status_code == 200
    assert deg_on.json()["degraded_mode"] is True
    assert deg_on.json()["mode"] == "passthrough_no_segmentation"

    deg_get = client.get(f"{API_BASE_PATH}/degraded-mode", headers=hdr_v)
    assert deg_get.status_code == 200
    assert deg_get.json()["degraded_mode"] is True
    assert deg_get.json()["mode"] == "passthrough_no_segmentation"

    # Restart repository against same SQLite DB and verify persistence
    restarted_repo = BackgroundBlurRepository(db_path=db_path, seal_secret=seal_secret)
    assert restarted_repo.is_degraded("tenant-a") is True

    # While degraded, evaluation forces passthrough_no_segmentation
    ev_deg = client.post(
        f"{API_BASE_PATH}/profiles/{pid}/evaluate",
        headers=hdr_a,
        json={"gpu_tier": "high_end", "cpu_percent": 4.0, "target_fps": 30},
    )
    assert ev_deg.status_code == 200
    assert ev_deg.json()["evaluation"]["applied_effect"] == "none"
    assert ev_deg.json()["evaluation"]["fallback_triggered"] is True
    assert (
        ev_deg.json()["evaluation"]["fallback_reason"] == "passthrough_no_segmentation"
    )

    # Ledger verification, SSE stream, and accessible UI
    ver = client.get(f"{API_BASE_PATH}/ledger/verify", headers=hdr_v)
    assert ver.status_code == 200 and ver.json()["verified"] is True
    assert ver.headers.get("cache-control") == "no-store"

    sse = client.get(f"{API_BASE_PATH}/events/stream", headers=hdr_v)
    assert sse.status_code == 200 and '"specversion": "1.0"' in sse.text
    assert sse.headers.get("cache-control") == "no-store"

    ui = client.get(UI_BASE_PATH, headers=hdr_v)
    assert ui.status_code == 200
    assert ui.headers.get("cache-control") == "no-store"
    assert "PATCH" in ui.text and "DELETE" in ui.text and "fetch(" in ui.text
    assert "passthrough_no_segmentation" in ui.text
