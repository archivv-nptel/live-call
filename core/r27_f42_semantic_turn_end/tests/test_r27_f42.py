"""Positive and negative regression tests for R27-F42 Semantic Turn-End Prediction Model."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f42_semantic_turn_end import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_semantic_turn_end_app,
)

_AUTH_SECRET = "test-f42-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f42-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_semantic_turn_end_app(
        db_path=tmp_path / "r27_f42.sqlite3",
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


def test_f42_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_semantic_turn_end_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f42_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/profiles").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f42_crud_predict_degraded_fallback_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/profiles",
        headers={**ed_a, "Idempotency-Key": "idem-f42-1"},
        json={
            "profile_name": "default-en-eou",
            "locale": "en-US",
            "eou_threshold": 0.65,
            "silence_fallback_ms": 750,
        },
    )
    assert r1.status_code == 201
    profile_id = r1.json()["item"]["id"]

    # Idempotency deduplication
    r1_dup = client.post(
        f"{API_BASE_PATH}/profiles",
        headers={**ed_a, "Idempotency-Key": "idem-f42-1"},
        json={"profile_name": "default-en-eou"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == profile_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/profiles/{profile_id}", headers=ed_b).status_code
        == 404
    )

    # Semantic EOU: completed sentence triggers turn end under 25ms SLA
    p_done = client.post(
        f"{API_BASE_PATH}/profiles/{profile_id}/predict",
        headers=ed_a,
        json={
            "transcript_tail": "Yes, please send the invoice today.",
            "silence_ms": 300,
        },
    )
    assert p_done.status_code == 201
    done_pred = p_done.json()["prediction"]
    assert done_pred["engine_mode"] == "semantic_eou_local"
    assert done_pred["turn_ended"] is True
    assert done_pred["inference_ms"] < 25

    # Semantic EOU: trailing continuation word holds turn open
    p_hold = client.post(
        f"{API_BASE_PATH}/profiles/{profile_id}/predict",
        headers=ed_a,
        json={
            "transcript_tail": "I wanted to ask about the billing cycle and",
            "silence_ms": 200,
        },
    )
    assert p_hold.status_code == 201
    hold_pred = p_hold.json()["prediction"]
    assert hold_pred["engine_mode"] == "semantic_eou_local"
    assert hold_pred["turn_ended"] is False
    assert hold_pred["eou_score"] < done_pred["eou_score"]
    assert hold_pred["inference_ms"] < 25

    # Per-tenant degraded mode switches engine to silence_vad_fallback
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    p_deg_short = client.post(
        f"{API_BASE_PATH}/profiles/{profile_id}/predict",
        headers=ed_a,
        json={"transcript_tail": "Done.", "silence_ms": 400},
    )
    assert p_deg_short.status_code == 201
    assert p_deg_short.json()["prediction"]["engine_mode"] == "silence_vad_fallback"
    assert p_deg_short.json()["prediction"]["turn_ended"] is False

    p_deg_long = client.post(
        f"{API_BASE_PATH}/profiles/{profile_id}/predict",
        headers=ed_a,
        json={"transcript_tail": "and", "silence_ms": 900},
    )
    assert p_deg_long.status_code == 201
    assert p_deg_long.json()["prediction"]["engine_mode"] == "silence_vad_fallback"
    assert p_deg_long.json()["prediction"]["turn_ended"] is True

    # Tenant B remains healthy
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/profiles/{profile_id}",
            headers=ed_a,
            json={"expected_version": 99, "eou_threshold": 0.8},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/profiles/{profile_id}",
        headers=ed_a,
        json={"expected_version": 1, "eou_threshold": 0.72},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2

    # Cascading delete without resurrection
    assert (
        client.delete(
            f"{API_BASE_PATH}/profiles/{profile_id}", headers=ed_a
        ).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/profiles/{profile_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(
            f"{API_BASE_PATH}/profiles/{profile_id}", headers=ed_a
        ).status_code
        == 404
    )


def test_f42_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
