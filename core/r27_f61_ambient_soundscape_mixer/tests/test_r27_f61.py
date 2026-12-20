"""Regression tests for R27-F61 Ambient Background-Soundscape Mixer."""

from __future__ import annotations

import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard
from core.r27_f61_ambient_soundscape_mixer import (
    API_BASE_PATH,
    UI_BASE_PATH,
    SoundscapeMixerRepository,
    create_f61_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, str, str, str, Path, bytes]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    admin_a = f"lc_f61_admin_a_{secrets.token_hex(8)}"
    viewer_a = f"lc_f61_viewer_a_{secrets.token_hex(8)}"
    admin_b = f"lc_f61_admin_b_{secrets.token_hex(8)}"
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
    db_path = tmp_path / "f61.sqlite3"
    seal_secret = secrets.token_hex(32).encode()
    app = create_f61_app(
        db_path=db_path,
        auth_guard=guard,
        seal_secret=seal_secret,
    )
    return TestClient(app), admin_a, viewer_a, admin_b, db_path, seal_secret


def test_f61_auth_validation_and_snr_ducking(tmp_path: Path) -> None:
    client, admin_a, viewer_a, _, _, _ = _setup(tmp_path)
    hdr_a = {"X-API-Key": admin_a}
    hdr_v = {"X-API-Key": viewer_a}

    # Unauthenticated -> 401
    unauth = client.get(f"{API_BASE_PATH}/soundscapes")
    assert unauth.status_code == 401
    # Viewer cannot create -> 403
    assert (
        client.post(
            f"{API_BASE_PATH}/soundscapes",
            headers=hdr_v,
            json={"profile_name": "desk-1", "preset": "office_ambience"},
        ).status_code
        == 403
    )

    # Reject invalid floor_db > -20.0 or < -60.0 with 422
    too_loud = client.post(
        f"{API_BASE_PATH}/soundscapes",
        headers=hdr_a,
        json={
            "profile_name": "too-loud",
            "preset": "soft_cafe",
            "floor_db": -15.0,
        },
    )
    assert too_loud.status_code == 422
    too_quiet = client.post(
        f"{API_BASE_PATH}/soundscapes",
        headers=hdr_a,
        json={
            "profile_name": "too-quiet",
            "preset": "comfort_noise_pink",
            "floor_db": -70.0,
        },
    )
    assert too_quiet.status_code == 422

    # Valid creation defaults to -42.0 dB floor
    cr = client.post(
        f"{API_BASE_PATH}/soundscapes",
        headers=hdr_a,
        json={"profile_name": "support-desk", "preset": "call_center_subtle"},
    )
    assert cr.status_code == 201
    assert cr.headers.get("cache-control") == "no-store"
    item = cr.json()["item"]
    sid = item["id"]
    assert item["floor_db"] == -42.0

    # Normal frame mix without ducking
    mix_ok = client.post(
        f"{API_BASE_PATH}/soundscapes/{sid}/mix",
        headers=hdr_a,
        json={"active_speech_snr_db": 22.0, "floor_db": -40.0},
    )
    assert mix_ok.status_code == 201
    assert mix_ok.json()["mix"]["ducked"] is False
    assert mix_ok.json()["mix"]["applied_floor_db"] == -40.0

    # Dynamic SNR ducking triggered when active_speech_snr_db < min_ducking_snr_db
    mix_snr_duck = client.post(
        f"{API_BASE_PATH}/soundscapes/{sid}/mix",
        headers=hdr_a,
        json={"active_speech_snr_db": 8.0, "floor_db": -36.0},
    )
    assert mix_snr_duck.status_code == 201
    assert mix_snr_duck.json()["mix"]["ducked"] is True
    assert mix_snr_duck.json()["mix"]["applied_floor_db"] <= -42.0

    # Dynamic SNR ducking triggered when effective_floor_db > -30.0
    mix_floor_duck = client.post(
        f"{API_BASE_PATH}/soundscapes/{sid}/mix",
        headers=hdr_a,
        json={"active_speech_snr_db": 30.0, "floor_db": -25.0},
    )
    assert mix_floor_duck.status_code == 201
    assert mix_floor_duck.json()["mix"]["ducked"] is True
    assert mix_floor_duck.json()["mix"]["applied_floor_db"] <= -42.0

    # Invalid floor_db override on mix -> 422
    assert (
        client.post(
            f"{API_BASE_PATH}/soundscapes/{sid}/mix",
            headers=hdr_a,
            json={"active_speech_snr_db": 20.0, "floor_db": -10.0},
        ).status_code
        == 422
    )


def test_f61_crud_idempotency_degraded_persistence_and_ui(tmp_path: Path) -> None:
    client, admin_a, viewer_a, admin_b, db_path, seal_secret = _setup(tmp_path)
    hdr_a = {"X-API-Key": admin_a}
    hdr_v = {"X-API-Key": viewer_a}
    hdr_b = {"X-API-Key": admin_b}

    # Idempotent create
    c1 = client.post(
        f"{API_BASE_PATH}/soundscapes",
        headers={**hdr_a, "Idempotency-Key": "idem-f61-1"},
        json={"profile_name": "cafe-mix", "preset": "soft_cafe", "floor_db": -38.0},
    )
    c2 = client.post(
        f"{API_BASE_PATH}/soundscapes",
        headers={**hdr_a, "Idempotency-Key": "idem-f61-1"},
        json={"profile_name": "cafe-mix", "preset": "soft_cafe", "floor_db": -38.0},
    )
    assert c1.status_code == 201 and c2.status_code == 201
    sid = c1.json()["item"]["id"]
    assert sid == c2.json()["item"]["id"]

    # Cross-tenant isolation -> 404
    assert (
        client.get(f"{API_BASE_PATH}/soundscapes/{sid}", headers=hdr_b).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/soundscapes/{sid}", headers=hdr_b).status_code
        == 404
    )

    # Toggle degraded mode on and verify mode name + persistence across restart
    dm_on = client.post(
        f"{API_BASE_PATH}/degraded-mode", headers=hdr_a, json={"enabled": True}
    )
    assert dm_on.status_code == 200
    assert dm_on.json()["degraded_mode"] is True
    assert dm_on.json()["mode"] == "comfort_noise_only_minus_42db"

    dm_get = client.get(f"{API_BASE_PATH}/degraded-mode", headers=hdr_v)
    assert dm_get.status_code == 200
    assert dm_get.json()["mode"] == "comfort_noise_only_minus_42db"

    # Re-instantiate repository to verify degraded mode survives restart
    restarted_repo = SoundscapeMixerRepository(db_path=db_path, seal_secret=seal_secret)
    assert restarted_repo.is_degraded("tenant-a") is True
    assert restarted_repo.is_degraded("tenant-b") is False

    mix_deg = client.post(
        f"{API_BASE_PATH}/soundscapes/{sid}/mix",
        headers=hdr_a,
        json={"active_speech_snr_db": 25.0, "floor_db": -34.0},
    )
    assert mix_deg.status_code == 201
    assert mix_deg.json()["mix"]["applied_mode"] == "comfort_noise_only_minus_42db"
    assert mix_deg.json()["mix"]["applied_floor_db"] <= -42.0

    # Optimistic locking 409 and valid PATCH
    assert (
        client.patch(
            f"{API_BASE_PATH}/soundscapes/{sid}",
            headers=hdr_a,
            json={"expected_version": 99, "status": "archived"},
        ).status_code
        == 409
    )
    upd = client.patch(
        f"{API_BASE_PATH}/soundscapes/{sid}",
        headers=hdr_a,
        json={
            "expected_version": 1,
            "preset": "comfort_noise_pink",
            "floor_db": -45.0,
            "status": "active",
        },
    )
    assert upd.status_code == 200
    assert upd.json()["item"]["version"] == 2
    assert upd.json()["item"]["preset"] == "comfort_noise_pink"

    # Cascading delete without resurrection -> 404
    assert (
        client.delete(f"{API_BASE_PATH}/soundscapes/{sid}", headers=hdr_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/soundscapes/{sid}", headers=hdr_a).status_code
        == 404
    )

    # Ledger verification, SSE CloudEvents stream, and accessible UI console
    ver = client.get(f"{API_BASE_PATH}/ledger/verify", headers=hdr_v)
    assert ver.status_code == 200 and ver.json()["verified"] is True
    sse = client.get(f"{API_BASE_PATH}/events/stream", headers=hdr_v)
    assert sse.status_code == 200 and '"specversion": "1.0"' in sse.text
    ui = client.get(UI_BASE_PATH, headers=hdr_v)
    assert ui.status_code == 200 and "PATCH" in ui.text and "fetch(" in ui.text
    assert ui.headers.get("cache-control") == "no-store"
