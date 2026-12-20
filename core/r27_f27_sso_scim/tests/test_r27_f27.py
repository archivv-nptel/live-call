"""Positive and negative regression tests for R27-F27 SSO, SCIM & Audit Log."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f27_sso_scim import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_sso_scim_app,
)

_AUTH_SECRET = "test-f27-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f27-seal-signing-secret-0123456789abcdef"
_GENESIS_HASH = "0" * 64


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_sso_scim_app(
        db_path=tmp_path / "r27_f27.sqlite3",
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


def test_f27_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_sso_scim_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f27_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/providers").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f27_scim_sync_hash_chain_degraded_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/providers",
        headers={**ed_a, "Idempotency-Key": "idem-f27-1"},
        json={
            "provider_name": "Okta Corp",
            "protocol": "oidc",
            "issuer_url": "https://okta.example.com",
        },
    )
    assert r1.status_code == 201
    assert r1.headers["cache-control"] == "no-store"
    provider_id = r1.json()["item"]["id"]

    # Idempotency deduplication
    r1_dup = client.post(
        f"{API_BASE_PATH}/providers",
        headers={**ed_a, "Idempotency-Key": "idem-f27-1"},
        json={
            "provider_name": "Okta Corp",
            "protocol": "oidc",
            "issuer_url": "https://okta.example.com",
        },
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == provider_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/providers/{provider_id}", headers=ed_b).status_code
        == 404
    )

    # Atomic SCIM group-to-ReBAC tuple sync
    sync_resp = client.post(
        f"{API_BASE_PATH}/providers/{provider_id}/scim-sync",
        headers={**ed_a, "Idempotency-Key": "idem-f27-sync-1"},
        json={
            "scim_group": "eng-admins",
            "rebac_relation": "tenant_admin",
            "member_count": 12,
        },
    )
    assert sync_resp.status_code == 201
    sync_data = sync_resp.json()["sync"]
    assert sync_data["sync_status"] == "synced"
    assert sync_data["rebac_tuple"]["relation"] == "tenant_admin"
    assert sync_data["rebac_tuple"]["member_count"] == 12

    # Optimistic locking (409 on stale version, 200 on matching version)
    assert (
        client.patch(
            f"{API_BASE_PATH}/providers/{provider_id}",
            headers=ed_a,
            json={"expected_version": 99, "provider_name": "Stale Update"},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/providers/{provider_id}",
        headers=ed_a,
        json={"expected_version": 1, "provider_name": "Okta Enterprise"},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2

    # Degraded mode pauses SCIM mutations (409 DEGRADED_SYNC_PAUSED) with tenant isolation
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_a).json()["degraded_mode"]
        is True
    )
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )
    paused = client.post(
        f"{API_BASE_PATH}/providers/{provider_id}/scim-sync",
        headers=ed_a,
        json={
            "scim_group": "support-tier2",
            "rebac_relation": "editor",
            "member_count": 5,
        },
    )
    assert paused.status_code == 409
    assert paused.json()["code"] == "DEGRADED_SYNC_PAUSED"

    # Verify SHA-256 hash-chained immutable audit ledger linkage (genesis -> latest)
    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=ed_a)
    assert ledger.status_code == 200
    entries = list(reversed(ledger.json()["items"]))
    assert len(entries) >= 4
    assert entries[0]["prev_hash"] == _GENESIS_HASH
    for idx in range(1, len(entries)):
        assert entries[idx]["prev_hash"] == entries[idx - 1]["entry_hash"]

    # Cascading delete without resurrection
    assert (
        client.delete(
            f"{API_BASE_PATH}/providers/{provider_id}", headers=ed_a
        ).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/providers/{provider_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(
            f"{API_BASE_PATH}/providers/{provider_id}", headers=ed_a
        ).status_code
        == 404
    )


def test_f27_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
