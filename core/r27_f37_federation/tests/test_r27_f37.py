"""Positive and negative regression tests for R27-F37 Cross-Org Federated Sharing."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f37_federation import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_federation_app,
)

_AUTH_SECRET = "test-f37-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f37-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_federation_app(
        db_path=tmp_path / "r27_f37.sqlite3",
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


def test_f37_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_federation_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f37_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/links").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f37_crud_handshake_degraded_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/links",
        headers={**ed_a, "Idempotency-Key": "idem-f37-1"},
        json={
            "partner_org_id": "partner-acme",
            "offered_scopes": ["calls:read", "transcripts:read"],
        },
    )
    assert r1.status_code == 201
    link_id = r1.json()["item"]["id"]

    # Idempotent replay returns identical resource
    r1_dup = client.post(
        f"{API_BASE_PATH}/links",
        headers={**ed_a, "Idempotency-Key": "idem-f37-1"},
        json={
            "partner_org_id": "partner-acme",
            "offered_scopes": ["calls:read", "transcripts:read"],
        },
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == link_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/links/{link_id}", headers=ed_b).status_code == 404
    )

    # Capability handshake intersection succeeds with latency_ms < 50
    hs_ok = client.post(
        f"{API_BASE_PATH}/links/{link_id}/handshake",
        headers=ed_a,
        json={"requested_scopes": ["calls:read", "billing:write"]},
    )
    assert hs_ok.status_code == 201
    hs_body = hs_ok.json()["handshake"]
    assert hs_body["negotiated_scopes"] == ["calls:read"]
    assert hs_body["latency_ms"] < 50

    # Empty overlap rejected with 403 NO_OVERLAPPING_SCOPES
    hs_empty = client.post(
        f"{API_BASE_PATH}/links/{link_id}/handshake",
        headers=ed_a,
        json={"requested_scopes": ["billing:write"]},
    )
    assert hs_empty.status_code == 403
    assert hs_empty.json()["code"] == "NO_OVERLAPPING_SCOPES"

    # Per-tenant degraded mode blocks new handshakes with 409 FEDERATION_DEGRADED
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    hs_deg = client.post(
        f"{API_BASE_PATH}/links/{link_id}/handshake",
        headers=ed_a,
        json={"requested_scopes": ["calls:read"]},
    )
    assert hs_deg.status_code == 409
    assert hs_deg.json()["code"] == "FEDERATION_DEGRADED"
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/links/{link_id}",
            headers=ed_a,
            json={"expected_version": 99, "status": "archived"},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/links/{link_id}",
        headers=ed_a,
        json={
            "expected_version": 1,
            "offered_scopes": ["calls:read", "analytics:read"],
        },
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/links/{link_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/links/{link_id}", headers=ed_a).status_code == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/links/{link_id}", headers=ed_a).status_code
        == 404
    )


def test_f37_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
