"""Positive and negative regression tests for R27-F36 Active-Active Multi-Region Geo-Replication."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f36_multi_region import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_multi_region_app,
)

_AUTH_SECRET = "test-f36-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f36-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_multi_region_app(
        db_path=tmp_path / "r27_f36.sqlite3",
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


def test_f36_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_multi_region_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f36_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/shards").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f36_crud_geo_routing_degraded_pinning_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/shards",
        headers={**ed_a, "Idempotency-Key": "idem-f36-1"},
        json={
            "home_region": "us-east-1",
            "replica_regions": ["eu-west-1", "ap-south-1"],
            "rpo_ms": 250,
        },
    )
    assert r1.status_code == 201
    shard_id = r1.json()["item"]["id"]

    # Idempotency dedup returns identical shard
    r1_dup = client.post(
        f"{API_BASE_PATH}/shards",
        headers={**ed_a, "Idempotency-Key": "idem-f36-1"},
        json={
            "home_region": "us-east-1",
            "replica_regions": ["eu-west-1", "ap-south-1"],
            "rpo_ms": 250,
        },
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == shard_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/shards/{shard_id}", headers=ed_b).status_code
        == 404
    )

    # Active-active Geo-DNS routing to local replica (ttfb_ms == 22 < 80)
    p_replica = client.post(
        f"{API_BASE_PATH}/shards/{shard_id}/route",
        headers=ed_a,
        json={"client_region": "eu-west-1"},
    )
    assert p_replica.status_code == 200
    assert p_replica.json()["probe"]["routed_region"] == "eu-west-1"
    assert p_replica.json()["probe"]["ttfb_ms"] == 22
    assert p_replica.json()["probe"]["ttfb_ms"] < 80
    assert p_replica.json()["probe"]["degraded_pinned"] is False

    # Active-active Geo-DNS routing fallback to home region (ttfb_ms == 65 < 80)
    p_fallback = client.post(
        f"{API_BASE_PATH}/shards/{shard_id}/route",
        headers=ed_a,
        json={"client_region": "sa-east-1"},
    )
    assert p_fallback.status_code == 200
    assert p_fallback.json()["probe"]["routed_region"] == "us-east-1"
    assert p_fallback.json()["probe"]["ttfb_ms"] == 65
    assert p_fallback.json()["probe"]["ttfb_ms"] < 80

    # Per-tenant degraded mode pins traffic strictly to home_region
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    p_deg = client.post(
        f"{API_BASE_PATH}/shards/{shard_id}/route",
        headers=ed_a,
        json={"client_region": "eu-west-1"},
    )
    assert p_deg.status_code == 200
    assert p_deg.json()["probe"]["routed_region"] == "us-east-1"
    assert p_deg.json()["probe"]["degraded_pinned"] is True
    assert p_deg.json()["probe"]["ttfb_ms"] < 80

    # Degraded mode does not leak to other tenants
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/shards/{shard_id}",
            headers=ed_a,
            json={"expected_version": 99, "status": "archived"},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/shards/{shard_id}",
        headers=ed_a,
        json={"expected_version": 1, "rpo_ms": 150},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2
    assert ok_patch.json()["item"]["rpo_ms"] == 150

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/shards/{shard_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/shards/{shard_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/shards/{shard_id}", headers=ed_a).status_code
        == 404
    )


def test_f36_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
