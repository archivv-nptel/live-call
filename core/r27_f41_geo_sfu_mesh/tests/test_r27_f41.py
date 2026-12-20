"""Positive and negative regression tests for R27-F41 Cascaded Geo-SFU Mesh Routing."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f41_geo_sfu_mesh import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_geo_sfu_mesh_app,
)

_AUTH_SECRET = "test-f41-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f41-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_geo_sfu_mesh_app(
        db_path=tmp_path / "r27_f41.sqlite3",
        auth_guard=guard,
        seal_secret=_SEAL_SECRET,
    )
    return TestClient(app)


def _headers(tenant: str, tier: RoleTier) -> dict[str, str]:
    token = mint_hmac_token(
        secret=_AUTH_SECRET,
        actor_id=f"user-{tenant}",
        tenant_id=tenant,
        roles=[tier.value],
    )
    return {"Authorization": f"Bearer {token}"}


def test_f41_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_geo_sfu_mesh_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f41_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/topologies").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f41_crud_geofence_cascade_degraded_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/topologies",
        headers={**ed_a, "Idempotency-Key": "idem-f41-1"},
        json={
            "mesh_name": "global-edge-mesh",
            "origin_region": "us-east-1",
            "cascade_regions": ["eu-central-1", "ap-south-1"],
            "max_rtt_ms": 140,
        },
    )
    assert r1.status_code == 201
    topology_id = r1.json()["item"]["id"]

    # Idempotency dedup returns the same topology
    r1_dup = client.post(
        f"{API_BASE_PATH}/topologies",
        headers={**ed_a, "Idempotency-Key": "idem-f41-1"},
        json={
            "mesh_name": "global-edge-mesh",
            "origin_region": "us-east-1",
            "cascade_regions": ["eu-central-1", "ap-south-1"],
        },
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == topology_id

    # Cross-tenant isolation (404)
    assert (
        client.get(
            f"{API_BASE_PATH}/topologies/{topology_id}", headers=ed_b
        ).status_code
        == 404
    )

    # Geo-fence rejection (403 GEO_FENCE_VIOLATION)
    bad_geo = client.post(
        f"{API_BASE_PATH}/topologies/{topology_id}/cascade",
        headers=ed_a,
        json={"caller_region": "eu-central-1", "callee_region": "sa-east-1"},
    )
    assert bad_geo.status_code == 403
    assert bad_geo.json()["code"] == "GEO_FENCE_VIOLATION"

    # Valid cascade hop stays strictly < 150ms
    hop = client.post(
        f"{API_BASE_PATH}/topologies/{topology_id}/cascade",
        headers=ed_a,
        json={"caller_region": "eu-central-1", "callee_region": "ap-south-1"},
    )
    assert hop.status_code == 201
    hop_data = hop.json()["hop"]
    assert hop_data["route_mode"] == "cascaded_mesh"
    assert hop_data["hop_path"] == ["eu-central-1", "us-east-1", "ap-south-1"]
    assert hop_data["estimated_rtt_ms"] < 150

    # Per-tenant degraded mode switches cascade routing to regional_fallback_room
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    hop_deg = client.post(
        f"{API_BASE_PATH}/topologies/{topology_id}/cascade",
        headers=ed_a,
        json={"caller_region": "eu-central-1", "callee_region": "ap-south-1"},
    )
    assert hop_deg.status_code == 201
    assert hop_deg.json()["hop"]["route_mode"] == "regional_fallback_room"
    assert hop_deg.json()["hop"]["hop_path"] == ["us-east-1"]
    assert hop_deg.json()["hop"]["estimated_rtt_ms"] < 150
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/topologies/{topology_id}",
            headers=ed_a,
            json={"expected_version": 99, "max_rtt_ms": 120},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/topologies/{topology_id}",
        headers=ed_a,
        json={"expected_version": 1, "max_rtt_ms": 120},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2

    # Cascading delete without resurrection (404)
    assert (
        client.delete(
            f"{API_BASE_PATH}/topologies/{topology_id}", headers=ed_a
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"{API_BASE_PATH}/topologies/{topology_id}", headers=ed_a
        ).status_code
        == 404
    )
    assert (
        client.delete(
            f"{API_BASE_PATH}/topologies/{topology_id}", headers=ed_a
        ).status_code
        == 404
    )


def test_f41_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed = _headers("tenant-ui", RoleTier.EDITOR)

    sse = client.get(f"{API_BASE_PATH}/stream?max_events=2", headers=ed)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers["content-type"]
    assert '"specversion": "1.0"' in sse.text

    ui = client.get(UI_BASE_PATH, headers=ed)
    assert ui.status_code == 200
    assert "<form" in ui.text
    assert "fetch(" in ui.text
    assert ui.headers["cache-control"] == "no-store"

    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=ed)
    assert ledger.status_code == 200
    assert "items" in ledger.json()
