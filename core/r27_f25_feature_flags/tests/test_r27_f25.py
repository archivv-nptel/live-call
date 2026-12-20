"""Positive and negative regression tests for R27-F25 Feature Flags SDK."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f25_feature_flags import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_feature_flags_app,
)

_AUTH_SECRET = "test-f25-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f25-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_feature_flags_app(
        db_path=tmp_path / "r27_f25.sqlite3",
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


def test_f25_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_feature_flags_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f25_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/flags").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f25_crud_sticky_bucketing_kill_switch_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/flags",
        headers={**ed_a, "Idempotency-Key": "idem-f25-1"},
        json={
            "flag_key": "new-turn-detector",
            "rollout_pct": 100,
            "default_variant": "control",
            "treatment_variant": "v2",
        },
    )
    assert r1.status_code == 201
    flag_id = r1.json()["item"]["id"]

    r1_dup = client.post(
        f"{API_BASE_PATH}/flags",
        headers={**ed_a, "Idempotency-Key": "idem-f25-1"},
        json={"flag_key": "new-turn-detector"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == flag_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/flags/{flag_id}", headers=ed_b).status_code == 404
    )

    # Deterministic sticky bucketing
    e1 = client.post(
        f"{API_BASE_PATH}/flags/{flag_id}/evaluate",
        headers=ed_a,
        json={"subject_key": "caller-42"},
    )
    e2 = client.post(
        f"{API_BASE_PATH}/flags/{flag_id}/evaluate",
        headers=ed_a,
        json={"subject_key": "caller-42"},
    )
    assert e1.status_code == 200
    assert e1.json()["evaluation"]["bucket"] == e2.json()["evaluation"]["bucket"]
    assert e1.json()["evaluation"]["assigned_variant"] == "v2"

    # Kill-switch via optimistic lock (409 on stale version)
    assert (
        client.patch(
            f"{API_BASE_PATH}/flags/{flag_id}",
            headers=ed_a,
            json={"expected_version": 99, "kill_switch": True},
        ).status_code
        == 409
    )
    ok_kill = client.patch(
        f"{API_BASE_PATH}/flags/{flag_id}",
        headers=ed_a,
        json={"expected_version": 1, "kill_switch": True},
    )
    assert ok_kill.status_code == 200
    e_kill = client.post(
        f"{API_BASE_PATH}/flags/{flag_id}/evaluate",
        headers=ed_a,
        json={"subject_key": "caller-42"},
    )
    assert e_kill.json()["evaluation"]["assigned_variant"] == "control"
    assert e_kill.json()["evaluation"]["reason"] == "kill_switch"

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

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/flags/{flag_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/flags/{flag_id}", headers=ed_a).status_code == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/flags/{flag_id}", headers=ed_a).status_code
        == 404
    )


def test_f25_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
