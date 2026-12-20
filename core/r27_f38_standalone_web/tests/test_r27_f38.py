"""Positive and negative regression tests for R27-F38 Standalone Web Application."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f38_standalone_web import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_standalone_web_app,
)

_AUTH_SECRET = "test-f38-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f38-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_standalone_web_app(
        db_path=tmp_path / "r27_f38.sqlite3",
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


def test_f38_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_standalone_web_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f38_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/workspaces").status_code == 401
    assert client.get(f"{API_BASE_PATH}/command-palette?q=rooms").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f38_crud_routes_palette_degraded_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    # Invalid route rejected with 400
    bad = client.post(
        f"{API_BASE_PATH}/workspaces",
        headers=ed_a,
        json={
            "workspace_name": "Invalid WS",
            "enabled_routes": ["/rooms", "/admin-secret"],
        },
    )
    assert bad.status_code == 400
    assert bad.json()["code"] == "INVALID_ROUTE"

    # Empty route list rejected with 400
    bad_empty = client.post(
        f"{API_BASE_PATH}/workspaces",
        headers=ed_a,
        json={"workspace_name": "Empty Routes", "enabled_routes": []},
    )
    assert bad_empty.status_code == 400

    # Create workspace with Idempotency-Key
    r1 = client.post(
        f"{API_BASE_PATH}/workspaces",
        headers={**ed_a, "Idempotency-Key": "idem-f38-1"},
        json={
            "workspace_name": "Alpha Command",
            "theme_token": "dark-hc",
            "enabled_routes": ["/rooms", "/sip", "/telemetry"],
            "onboarding_completed": False,
        },
    )
    assert r1.status_code == 201
    ws_id = r1.json()["item"]["id"]
    assert r1.json()["item"]["status"] == "active"

    r1_dup = client.post(
        f"{API_BASE_PATH}/workspaces",
        headers={**ed_a, "Idempotency-Key": "idem-f38-1"},
        json={
            "workspace_name": "Alpha Command",
            "theme_token": "dark-hc",
            "enabled_routes": ["/rooms", "/sip", "/telemetry"],
        },
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == ws_id

    # Cross-tenant isolation (404)
    assert (
        client.get(f"{API_BASE_PATH}/workspaces/{ws_id}", headers=ed_b).status_code
        == 404
    )

    # Command palette searches routes and tenant workspaces (isolated from tenant-b)
    pal_route = client.get(
        f"{API_BASE_PATH}/command-palette?q=recordings", headers=ed_a
    )
    assert pal_route.status_code == 200
    assert any(r["target"] == "/recordings" for r in pal_route.json()["results"])

    pal_ws_a = client.get(f"{API_BASE_PATH}/command-palette?q=alpha", headers=ed_a)
    assert pal_ws_a.status_code == 200
    assert any(
        r["kind"] == "workspace" and r["label"] == "Alpha Command"
        for r in pal_ws_a.json()["results"]
    )

    pal_ws_b = client.get(f"{API_BASE_PATH}/command-palette?q=alpha", headers=ed_b)
    assert pal_ws_b.status_code == 200
    assert pal_ws_b.json()["results"] == []

    # Per-tenant degraded mode isolation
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

    r_deg = client.post(
        f"{API_BASE_PATH}/workspaces",
        headers=ed_a,
        json={"workspace_name": "Degraded WS", "enabled_routes": ["/keys"]},
    )
    assert r_deg.status_code == 201
    assert r_deg.json()["item"]["status"] == "degraded"

    # Optimistic lock conflict (409), invalid route patch (400), and valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/workspaces/{ws_id}",
            headers=ed_a,
            json={"expected_version": 99, "workspace_name": "Stale"},
        ).status_code
        == 409
    )
    assert (
        client.patch(
            f"{API_BASE_PATH}/workspaces/{ws_id}",
            headers=ed_a,
            json={"expected_version": 1, "enabled_routes": ["/bad-route"]},
        ).status_code
        == 400
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/workspaces/{ws_id}",
        headers=ed_a,
        json={
            "expected_version": 1,
            "workspace_name": "Alpha Ops v2",
            "onboarding_completed": True,
            "enabled_routes": ["/rooms", "/agents", "/keys"],
        },
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2
    assert ok_patch.json()["item"]["onboarding_completed"] is True

    # Cascading delete without resurrection (404)
    assert (
        client.delete(f"{API_BASE_PATH}/workspaces/{ws_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/workspaces/{ws_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/workspaces/{ws_id}", headers=ed_a).status_code
        == 404
    )


def test_f38_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
    assert "/rooms" in ui.text
    assert "/sip" in ui.text
    assert "/agents" in ui.text
    assert "/recordings" in ui.text
    assert "/telemetry" in ui.text
    assert "/keys" in ui.text
    assert "Cmd/Ctrl+K" in ui.text
    assert "Onboarding Checklist" in ui.text
    assert "f38-degraded-banner" in ui.text
    assert ui.headers["cache-control"] == "no-store"

    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=ed)
    assert ledger.status_code == 200
    assert "items" in ledger.json()
