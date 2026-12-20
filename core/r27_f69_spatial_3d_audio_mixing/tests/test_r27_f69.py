"""Regression tests for R27-F69 Spatial 3D Audio Mixing for Virtual Rooms."""

from __future__ import annotations

import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier
from core.r27_f69_spatial_3d_audio_mixing import (
    API_BASE_PATH,
    UI_BASE_PATH,
    SpatialAudioRepository,
    create_spatial_audio_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, SQLiteAuthRepository, bytes, Path]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    auth_secret = secrets.token_hex(32).encode()
    seal_secret = secrets.token_hex(32).encode()
    guard = LiveCallAuthGuard(signing_secret=auth_secret, auth_repo=auth_repo)
    db_path = tmp_path / "r27_f69.sqlite3"
    app = create_spatial_audio_app(
        db_path=db_path, auth_guard=guard, seal_secret=seal_secret
    )
    return TestClient(app), auth_repo, seal_secret, db_path


def _headers(
    auth_repo: SQLiteAuthRepository, tenant: str, tier: RoleTier
) -> dict[str, str]:
    raw_key = f"lc_f69_{tenant}_{tier.value}_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=raw_key,
        tenant_id=tenant,
        actor_id=f"user-{tenant}",
        roles=[tier.value],
    )
    return {"X-API-Key": raw_key}


def test_f69_crud_binaural_stereo_collapse_and_isolation(tmp_path: Path) -> None:
    client, auth_repo, seal_secret, db_path = _setup(tmp_path)
    admin_a = _headers(auth_repo, "tenant-a", RoleTier.ADMIN)
    admin_b = _headers(auth_repo, "tenant-b", RoleTier.ADMIN)

    assert client.get(f"{API_BASE_PATH}/rooms").status_code == 401

    created = client.post(
        f"{API_BASE_PATH}/rooms",
        json={
            "room_name": "spatial-stage",
            "hrtf_profile": "kemar_binaural",
            "max_mix_latency_ms": 10.0,
        },
        headers={**admin_a, "Idempotency-Key": "idem-f69-1"},
    )
    assert created.status_code == 201
    assert created.headers.get("cache-control") == "no-store"
    room_id = created.json()["item"]["id"]

    replay = client.post(
        f"{API_BASE_PATH}/rooms",
        json={
            "room_name": "spatial-stage",
            "hrtf_profile": "kemar_binaural",
            "max_mix_latency_ms": 10.0,
        },
        headers={**admin_a, "Idempotency-Key": "idem-f69-1"},
    )
    assert replay.status_code == 201
    assert replay.json()["item"]["id"] == room_id

    assert (
        client.get(f"{API_BASE_PATH}/rooms/{room_id}", headers=admin_b).status_code
        == 404
    )

    # Headphones connected -> HRTF binaural 3D
    binaural = client.post(
        f"{API_BASE_PATH}/rooms/{room_id}/mix",
        json={
            "speaker_id": "spk-1",
            "azimuth_deg": -45.0,
            "elevation_deg": 0.0,
            "distance_m": 2.0,
            "headphones_connected": True,
            "mix_latency_ms": 4.2,
        },
        headers=admin_a,
    )
    assert binaural.status_code == 200
    assert binaural.json()["output_mode"] == "hrtf_binaural_3d"
    assert binaural.json()["stereo_collapsed"] is False
    assert binaural.json()["sla_ok"] is True

    # Headphones off -> automatic stereo collapse
    collapsed = client.post(
        f"{API_BASE_PATH}/rooms/{room_id}/mix",
        json={
            "speaker_id": "spk-2",
            "azimuth_deg": 60.0,
            "distance_m": 1.5,
            "headphones_connected": False,
            "mix_latency_ms": 3.5,
        },
        headers=admin_a,
    )
    assert collapsed.status_code == 200
    assert collapsed.json()["output_mode"] == "stereo_collapse"
    assert collapsed.json()["stereo_collapsed"] is True

    # Degraded mode persists across restart
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", json={"enabled": True}, headers=admin_a
        ).status_code
        == 200
    )
    restarted = SpatialAudioRepository(db_path, seal_secret)
    assert restarted.is_degraded("tenant-a") is True
    assert restarted.is_degraded("tenant-b") is False

    # Optimistic locking PATCH & stale 409
    patched = client.patch(
        f"{API_BASE_PATH}/rooms/{room_id}",
        json={"expected_version": 1, "hrtf_profile": "cipic_wide"},
        headers=admin_a,
    )
    assert patched.status_code == 200
    stale = client.patch(
        f"{API_BASE_PATH}/rooms/{room_id}",
        json={"expected_version": 1, "hrtf_profile": "studio_nearfield"},
        headers=admin_a,
    )
    assert stale.status_code == 409

    # UI, SSE, ledger verify
    ui = client.get(UI_BASE_PATH, headers=admin_a)
    assert ui.status_code == 200
    assert "PATCH" in ui.text and "DELETE" in ui.text

    sse = client.get(f"{API_BASE_PATH}/events/stream", headers=admin_a)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers.get("content-type", "")

    verify = client.get(f"{API_BASE_PATH}/ledger/verify", headers=admin_a)
    assert verify.status_code == 200
    assert verify.json()["verified"] is True

    assert (
        client.delete(f"{API_BASE_PATH}/rooms/{room_id}", headers=admin_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/rooms/{room_id}", headers=admin_a).status_code
        == 404
    )
