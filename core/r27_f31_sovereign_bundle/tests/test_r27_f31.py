"""Positive and negative regression tests for R27-F31 Air-Gapped Sovereign Docker/Helm Bundle."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f31_sovereign_bundle import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_sovereign_bundle_app,
)

_AUTH_SECRET = "test-f31-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f31-seal-signing-secret-0123456789abcdef"
_PINNED_CORE = (
    "registry.local/sonora/core@sha256:"
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)
_PINNED_WEB = (
    "registry.local/sonora/web@sha256:"
    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_sovereign_bundle_app(
        db_path=tmp_path / "r27_f31.sqlite3",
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


def test_f31_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_sovereign_bundle_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f31_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/releases").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f31_unpinned_image_rejected_and_pinned_lifecycle(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    # Unpinned air-gapped image must fail with 400 UNPINNED_IMAGE_DIGEST
    bad = client.post(
        f"{API_BASE_PATH}/releases",
        headers=ed_a,
        json={
            "release_name": "sonora-airgap",
            "chart_version": "2.7.0",
            "air_gapped": True,
            "images": ["registry.local/sonora/core:latest"],
        },
    )
    assert bad.status_code == 400
    assert bad.json()["code"] == "UNPINNED_IMAGE_DIGEST"

    # Pinned air-gapped release succeeds with idempotency dedup
    r1 = client.post(
        f"{API_BASE_PATH}/releases",
        headers={**ed_a, "Idempotency-Key": "idem-f31-1"},
        json={
            "release_name": "sonora-airgap",
            "chart_version": "2.7.0",
            "air_gapped": True,
            "images": [_PINNED_CORE, _PINNED_WEB],
        },
    )
    assert r1.status_code == 201
    rel_id = r1.json()["item"]["id"]
    manifest_sha = r1.json()["item"]["manifest_sha256"]
    assert len(manifest_sha) == 64

    r1_dup = client.post(
        f"{API_BASE_PATH}/releases",
        headers={**ed_a, "Idempotency-Key": "idem-f31-1"},
        json={
            "release_name": "sonora-airgap",
            "chart_version": "2.7.0",
            "air_gapped": True,
            "images": [_PINNED_CORE, _PINNED_WEB],
        },
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == rel_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/releases/{rel_id}", headers=ed_b).status_code
        == 404
    )

    # GitOps reconciliation converges strictly under 90 seconds
    rec = client.post(
        f"{API_BASE_PATH}/releases/{rel_id}/reconcile",
        headers=ed_a,
        json={"target_cluster": "prod-airgap-eu-1"},
    )
    assert rec.status_code == 201
    assert rec.json()["reconciliation"]["reconcile_status"] == "converged"
    assert rec.json()["reconciliation"]["boot_estimate_s"] < 90

    # Per-tenant degraded mode freezes mutations with 409 DEGRADED_RECONCILE_FROZEN
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    frozen_create = client.post(
        f"{API_BASE_PATH}/releases",
        headers=ed_a,
        json={
            "release_name": "blocked-release",
            "chart_version": "2.7.1",
            "air_gapped": True,
            "images": [_PINNED_CORE],
        },
    )
    assert frozen_create.status_code == 409
    assert frozen_create.json()["code"] == "DEGRADED_RECONCILE_FROZEN"

    frozen_reconcile = client.post(
        f"{API_BASE_PATH}/releases/{rel_id}/reconcile",
        headers=ed_a,
        json={"target_cluster": "prod-airgap-eu-1"},
    )
    assert frozen_reconcile.status_code == 409
    assert frozen_reconcile.json()["code"] == "DEGRADED_RECONCILE_FROZEN"

    # Tenant B remains unaffected
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Disable degraded mode to continue lifecycle checks
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": False}
        ).status_code
        == 200
    )

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/releases/{rel_id}",
            headers=ed_a,
            json={"expected_version": 99, "chart_version": "2.7.1"},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/releases/{rel_id}",
        headers=ed_a,
        json={"expected_version": 1, "chart_version": "2.7.1"},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2
    assert ok_patch.json()["item"]["manifest_sha256"] != manifest_sha

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/releases/{rel_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/releases/{rel_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/releases/{rel_id}", headers=ed_a).status_code
        == 404
    )


def test_f31_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
