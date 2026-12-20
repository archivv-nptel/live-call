"""Positive and negative regression tests for R27-F40 P4 Platform Integration."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f40_platform_integration import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_platform_integration_app,
)

_AUTH_SECRET = "test-f40-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f40-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_platform_integration_app(
        db_path=tmp_path / "r27_f40.sqlite3",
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


def test_f40_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_platform_integration_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f40_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/bindings").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f40_crud_p4_pipeline_standalone_fallback_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    # Unknown stage rejected with 400
    bad = client.post(
        f"{API_BASE_PATH}/bindings",
        headers=ed_a,
        json={"binding_name": "bad", "stages": ["R99_unknown"]},
    )
    assert bad.status_code == 400

    r1 = client.post(
        f"{API_BASE_PATH}/bindings",
        headers={**ed_a, "Idempotency-Key": "idem-f40-1"},
        json={"binding_name": "sonora-wave1", "wave_tag": "wave-1"},
    )
    assert r1.status_code == 201
    binding_id = r1.json()["item"]["id"]

    r1_dup = client.post(
        f"{API_BASE_PATH}/bindings",
        headers={**ed_a, "Idempotency-Key": "idem-f40-1"},
        json={"binding_name": "sonora-wave1"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == binding_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/bindings/{binding_id}", headers=ed_b).status_code
        == 404
    )

    # Normal P4 integrated dispatch executes all 6 canonical stages
    d1 = client.post(
        f"{API_BASE_PATH}/bindings/{binding_id}/dispatch",
        headers=ed_a,
        json={"call_session_id": "call-100"},
    )
    assert d1.status_code == 201
    assert d1.json()["dispatch"]["dispatch_mode"] == "p4_integrated"
    assert len(d1.json()["dispatch"]["executed_stages"]) == 6

    # Per-tenant degraded mode falls back to standalone L1 execution (zero P4 dependency)
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    d2 = client.post(
        f"{API_BASE_PATH}/bindings/{binding_id}/dispatch",
        headers=ed_a,
        json={"call_session_id": "call-101"},
    )
    assert d2.json()["dispatch"]["dispatch_mode"] == "standalone_l1_only"
    assert d2.json()["dispatch"]["executed_stages"] == ["R27_webrtc_sip"]
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/bindings/{binding_id}",
            headers=ed_a,
            json={"expected_version": 99, "wave_tag": "wave-2"},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/bindings/{binding_id}",
        headers=ed_a,
        json={"expected_version": 1, "wave_tag": "wave-2"},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2

    # Cascading delete without resurrection
    assert (
        client.delete(
            f"{API_BASE_PATH}/bindings/{binding_id}", headers=ed_a
        ).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/bindings/{binding_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(
            f"{API_BASE_PATH}/bindings/{binding_id}", headers=ed_a
        ).status_code
        == 404
    )


def test_f40_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
