"""Positive and negative regression tests for R27-F34 Offline-First PWA & Push Alerts."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f34_offline_pwa import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_offline_pwa_app,
)

_AUTH_SECRET = "test-f34-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f34-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_offline_pwa_app(
        db_path=tmp_path / "r27_f34.sqlite3",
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


def test_f34_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_offline_pwa_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f34_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/cursors").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f34_crud_monotonic_sync_degraded_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    # Non-HTTPS push endpoint rejected with 400
    bad = client.post(
        f"{API_BASE_PATH}/cursors",
        headers=ed_a,
        json={"device_id": "dev-1", "push_endpoint": "http://insecure.example.com/p"},
    )
    assert bad.status_code == 400

    r1 = client.post(
        f"{API_BASE_PATH}/cursors",
        headers={**ed_a, "Idempotency-Key": "idem-f34-1"},
        json={
            "device_id": "ios-pwa-01",
            "push_endpoint": "https://push.example.com/s1",
        },
    )
    assert r1.status_code == 201
    cursor_id = r1.json()["item"]["id"]

    r1_dup = client.post(
        f"{API_BASE_PATH}/cursors",
        headers={**ed_a, "Idempotency-Key": "idem-f34-1"},
        json={
            "device_id": "ios-pwa-01",
            "push_endpoint": "https://push.example.com/s1",
        },
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == cursor_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/cursors/{cursor_id}", headers=ed_b).status_code
        == 404
    )

    # Monotonic sync mutation advances cursor_seq; stale seq rejected with 409
    s1 = client.post(
        f"{API_BASE_PATH}/cursors/{cursor_id}/sync",
        headers=ed_a,
        json={
            "client_seq": 5,
            "mutation_type": "call.tagged",
            "payload": {"tag": "vip"},
        },
    )
    assert s1.status_code == 201
    assert s1.json()["mutation"]["sync_state"] == "applied"

    s_stale = client.post(
        f"{API_BASE_PATH}/cursors/{cursor_id}/sync",
        headers=ed_a,
        json={"client_seq": 5, "mutation_type": "call.tagged"},
    )
    assert s_stale.status_code == 409

    # Per-tenant degraded mode queues mutations as queued_degraded
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    s_deg = client.post(
        f"{API_BASE_PATH}/cursors/{cursor_id}/sync",
        headers=ed_a,
        json={"client_seq": 6, "mutation_type": "note.saved"},
    )
    assert s_deg.status_code == 201
    assert s_deg.json()["mutation"]["sync_state"] == "queued_degraded"
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/cursors/{cursor_id}",
            headers=ed_a,
            json={"expected_version": 99, "status": "archived"},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/cursors/{cursor_id}",
        headers=ed_a,
        json={"expected_version": 1, "push_endpoint": "https://push.example.com/s2"},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/cursors/{cursor_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/cursors/{cursor_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/cursors/{cursor_id}", headers=ed_a).status_code
        == 404
    )


def test_f34_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
