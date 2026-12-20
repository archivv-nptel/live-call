"""Positive and negative regression tests for R27-F46 Simulcast SVC Transcoder."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f46_simulcast_svc_transcoder import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_simulcast_svc_app,
)

_AUTH_SECRET = "test-f46-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f46-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_simulcast_svc_app(
        db_path=tmp_path / "r27_f46.sqlite3",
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


def test_f46_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_simulcast_svc_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f46_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/bridges").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f46_crud_srtp_transcode_sla_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/bridges",
        headers={**ed_a, "Idempotency-Key": "idem-f46-1"},
        json={
            "bridge_name": "sip-vp9-gateway",
            "target_codec": "vp9_svc",
            "spatial_layers": 3,
        },
    )
    assert r1.status_code == 201
    bridge_id = r1.json()["item"]["id"]

    # Idempotency deduplication
    r1_dup = client.post(
        f"{API_BASE_PATH}/bridges",
        headers={**ed_a, "Idempotency-Key": "idem-f46-1"},
        json={"bridge_name": "sip-vp9-gateway"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == bridge_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/bridges/{bridge_id}", headers=ed_b).status_code
        == 404
    )

    # Unencrypted RTP rejected with 403
    unenc = client.post(
        f"{API_BASE_PATH}/bridges/{bridge_id}/transcode",
        headers=ed_a,
        json={"sip_call_id": "call-unenc", "srtp_encrypted": False},
    )
    assert unenc.status_code == 403
    assert unenc.json()["code"] == "UNENCRYPTED_RTP_REJECTED"

    # Encrypted transcode meets < 30ms SLA on hardware pool
    ok_trn = client.post(
        f"{API_BASE_PATH}/bridges/{bridge_id}/transcode",
        headers=ed_a,
        json={"sip_call_id": "call-1001", "srtp_encrypted": True},
    )
    assert ok_trn.status_code == 201
    trn = ok_trn.json()["transcode"]
    assert trn["transcode_lag_ms"] < 30
    assert trn["acceleration_pool"] == "hw_nvenc_qsv_pool"
    assert trn["active_layers"] == 3

    # Per-tenant degraded mode drops to 1 layer and CPU audio priority fallback
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    deg_trn = client.post(
        f"{API_BASE_PATH}/bridges/{bridge_id}/transcode",
        headers=ed_a,
        json={"sip_call_id": "call-1002", "srtp_encrypted": True},
    )
    assert deg_trn.status_code == 201
    deg_data = deg_trn.json()["transcode"]
    assert deg_data["active_layers"] == 1
    assert deg_data["acceleration_pool"] == "cpu_audio_priority_fallback"
    assert deg_data["transcode_lag_ms"] < 30
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/bridges/{bridge_id}",
            headers=ed_a,
            json={"expected_version": 99, "target_codec": "av1_svc"},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/bridges/{bridge_id}",
        headers=ed_a,
        json={"expected_version": 1, "target_codec": "av1_svc", "spatial_layers": 2},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2
    assert ok_patch.json()["item"]["target_codec"] == "av1_svc"

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/bridges/{bridge_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/bridges/{bridge_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/bridges/{bridge_id}", headers=ed_a).status_code
        == 404
    )


def test_f46_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
