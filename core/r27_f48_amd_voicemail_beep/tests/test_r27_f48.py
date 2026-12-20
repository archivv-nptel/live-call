"""Positive and negative regression tests for R27-F48 Answering-Machine & Voicemail-Beep AMD."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f48_amd_voicemail_beep import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_amd_voicemail_app,
)

_AUTH_SECRET = "test-f48-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f48-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_amd_voicemail_app(
        db_path=tmp_path / "r27_f48.sqlite3",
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


def test_f48_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_amd_voicemail_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f48_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/detectors").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f48_crud_amd_classification_override_sla_and_isolation(
    tmp_path: Path,
) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/detectors",
        headers={**ed_a, "Idempotency-Key": "idem-f48-1"},
        json={
            "detector_name": "outbound-1khz",
            "beep_freq_hz": 1000,
            "max_detect_ms": 1100,
            "tcpa_compliant": True,
        },
    )
    assert r1.status_code == 201
    detector_id = r1.json()["item"]["id"]

    # Idempotency deduplication
    r1_dup = client.post(
        f"{API_BASE_PATH}/detectors",
        headers={**ed_a, "Idempotency-Key": "idem-f48-1"},
        json={"detector_name": "outbound-1khz"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == detector_id

    # Cross-tenant isolation (404)
    assert (
        client.get(f"{API_BASE_PATH}/detectors/{detector_id}", headers=ed_b).status_code
        == 404
    )

    # Voicemail beep detected (< 1200ms SLA)
    v_beep = client.post(
        f"{API_BASE_PATH}/detectors/{detector_id}/classify",
        headers=ed_a,
        json={
            "call_id": "call-beep-1",
            "beep_detected": True,
            "greeting_duration_ms": 1500,
        },
    )
    assert v_beep.status_code == 201
    assert v_beep.json()["verdict"]["verdict"] == "voicemail_beep"
    assert v_beep.json()["verdict"]["detect_ms"] < 1200

    # Long greeting cadence >= 2200ms triggers voicemail_beep
    v_cadence = client.post(
        f"{API_BASE_PATH}/detectors/{detector_id}/classify",
        headers=ed_a,
        json={
            "call_id": "call-cadence-1",
            "beep_detected": False,
            "greeting_duration_ms": 2400,
        },
    )
    assert v_cadence.status_code == 201
    assert v_cadence.json()["verdict"]["verdict"] == "voicemail_beep"
    assert v_cadence.json()["verdict"]["detect_ms"] < 1200

    # Short greeting without beep classified as human
    v_human = client.post(
        f"{API_BASE_PATH}/detectors/{detector_id}/classify",
        headers=ed_a,
        json={
            "call_id": "call-human-1",
            "beep_detected": False,
            "greeting_duration_ms": 800,
        },
    )
    assert v_human.status_code == 201
    assert v_human.json()["verdict"]["verdict"] == "human"
    assert v_human.json()["verdict"]["detect_ms"] < 1200

    # Instant human-speech override takes precedence even if beep_detected=True
    v_override = client.post(
        f"{API_BASE_PATH}/detectors/{detector_id}/classify",
        headers=ed_a,
        json={
            "call_id": "call-override-1",
            "beep_detected": True,
            "greeting_duration_ms": 3000,
            "live_human_speech_override": True,
        },
    )
    assert v_override.status_code == 201
    assert v_override.json()["verdict"]["verdict"] == "human_override"
    assert v_override.json()["verdict"]["human_override_triggered"] is True
    assert v_override.json()["verdict"]["detect_ms"] < 1200

    # Per-tenant degraded mode returns human_passthrough_degraded
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    v_deg = client.post(
        f"{API_BASE_PATH}/detectors/{detector_id}/classify",
        headers=ed_a,
        json={
            "call_id": "call-deg-1",
            "beep_detected": True,
            "greeting_duration_ms": 3000,
        },
    )
    assert v_deg.status_code == 201
    assert v_deg.json()["verdict"]["verdict"] == "human_passthrough_degraded"
    assert v_deg.json()["verdict"]["detect_ms"] < 1200
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/detectors/{detector_id}",
            headers=ed_a,
            json={"expected_version": 99, "beep_freq_hz": 1200},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/detectors/{detector_id}",
        headers=ed_a,
        json={"expected_version": 1, "beep_freq_hz": 1200},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2

    # Cascading delete without resurrection
    assert (
        client.delete(
            f"{API_BASE_PATH}/detectors/{detector_id}", headers=ed_a
        ).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/detectors/{detector_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(
            f"{API_BASE_PATH}/detectors/{detector_id}", headers=ed_a
        ).status_code
        == 404
    )


def test_f48_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
