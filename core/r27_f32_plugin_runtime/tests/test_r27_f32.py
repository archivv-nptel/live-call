"""Positive and negative regression tests for R27-F32 Sandboxed Plugin & Marketplace Hook Runtime."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f32_plugin_runtime import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_plugin_runtime_app,
)

_AUTH_SECRET = "test-f32-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f32-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_plugin_runtime_app(
        db_path=tmp_path / "r27_f32.sqlite3",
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


def test_f32_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_plugin_runtime_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f32_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/extensions").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f32_invalid_capability_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    bad = client.post(
        f"{API_BASE_PATH}/extensions",
        headers=ed_a,
        json={
            "plugin_slug": "evil-plugin",
            "hook_event": "call.ended",
            "capabilities": ["read_transcript", "shell_exec"],
        },
    )
    assert bad.status_code == 400
    assert bad.json()["code"] == "INVALID_CAPABILITY"


def test_f32_crud_sandbox_degraded_lock_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/extensions",
        headers={**ed_a, "Idempotency-Key": "idem-f32-1"},
        json={
            "plugin_slug": "crm-sync",
            "hook_event": "call.ended",
            "capabilities": ["read_transcript", "tag_call"],
        },
    )
    assert r1.status_code == 201
    ext_id = r1.json()["item"]["id"]

    # Idempotency deduplication
    r1_dup = client.post(
        f"{API_BASE_PATH}/extensions",
        headers={**ed_a, "Idempotency-Key": "idem-f32-1"},
        json={
            "plugin_slug": "crm-sync",
            "hook_event": "call.ended",
            "capabilities": ["read_transcript", "tag_call"],
        },
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == ext_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/extensions/{ext_id}", headers=ed_b).status_code
        == 404
    )

    # Allowed capability invocation (200) and cold start < 20ms
    ok_inv = client.post(
        f"{API_BASE_PATH}/extensions/{ext_id}/invoke",
        headers=ed_a,
        json={"requested_capability": "read_transcript", "payload": {"call_id": "c1"}},
    )
    assert ok_inv.status_code == 200
    assert ok_inv.json()["invocation"]["allowed"] is True
    assert ok_inv.json()["invocation"]["cold_start_ms"] < 20.0

    # Undeclared capability blocked by sandbox (403)
    denied_inv = client.post(
        f"{API_BASE_PATH}/extensions/{ext_id}/invoke",
        headers=ed_a,
        json={
            "requested_capability": "emit_webhook",
            "payload": {"url": "https://example.invalid"},
        },
    )
    assert denied_inv.status_code == 403
    assert denied_inv.json()["code"] == "CAPABILITY_DENIED"
    assert denied_inv.json()["invocation"]["allowed"] is False

    # Per-tenant degraded mode blocks third-party hook execution (409)
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    deg_inv = client.post(
        f"{API_BASE_PATH}/extensions/{ext_id}/invoke",
        headers=ed_a,
        json={"requested_capability": "read_transcript", "payload": {}},
    )
    assert deg_inv.status_code == 409
    assert deg_inv.json()["code"] == "SANDBOX_DEGRADED"
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409) and valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/extensions/{ext_id}",
            headers=ed_a,
            json={"expected_version": 99, "hook_event": "call.started"},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/extensions/{ext_id}",
        headers=ed_a,
        json={"expected_version": 1, "hook_event": "call.started"},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2
    assert ok_patch.json()["item"]["hook_event"] == "call.started"

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/extensions/{ext_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/extensions/{ext_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/extensions/{ext_id}", headers=ed_a).status_code
        == 404
    )


def test_f32_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
    assert "aria-live" in ui.text
    assert ui.headers["cache-control"] == "no-store"

    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=ed)
    assert ledger.status_code == 200
    assert "items" in ledger.json()
