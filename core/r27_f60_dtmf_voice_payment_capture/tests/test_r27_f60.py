"""Regression tests for R27-F60 Interactive DTMF & Voice Payment Capture."""

from __future__ import annotations

import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard
from core.r27_f60_dtmf_voice_payment_capture import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_pci_payment_capture_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, str, str, str]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    admin_a = f"lc_f60_admin_a_{secrets.token_hex(8)}"
    viewer_a = f"lc_f60_viewer_a_{secrets.token_hex(8)}"
    admin_b = f"lc_f60_admin_b_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=admin_a, tenant_id="tenant-a", actor_id="a-admin", roles=["admin"]
    )
    auth_repo.create_api_key(
        raw_api_key=viewer_a,
        tenant_id="tenant-a",
        actor_id="a-viewer",
        roles=["viewer"],
    )
    auth_repo.create_api_key(
        raw_api_key=admin_b, tenant_id="tenant-b", actor_id="b-admin", roles=["admin"]
    )
    guard = LiveCallAuthGuard(
        signing_secret=secrets.token_hex(32).encode(),
        auth_repo=auth_repo,
    )
    app = create_pci_payment_capture_app(
        db_path=tmp_path / "f60.sqlite3",
        auth_guard=guard,
        seal_secret=secrets.token_hex(32).encode(),
    )
    return TestClient(app), admin_a, viewer_a, admin_b


def test_f60_auth_asr_pause_and_zero_pan_in_logs(tmp_path: Path) -> None:
    client, admin_a, viewer_a, _ = _setup(tmp_path)
    assert client.get(f"{API_BASE_PATH}/sessions").status_code == 401
    assert (
        client.post(
            f"{API_BASE_PATH}/sessions",
            headers={"X-API-Key": viewer_a},
            json={"session_name": "pci-1"},
        ).status_code
        == 403
    )

    cr = client.post(
        f"{API_BASE_PATH}/sessions",
        headers={"X-API-Key": admin_a},
        json={"session_name": "pci-checkout", "vault_provider": "stripe_pci_vault"},
    )
    assert cr.status_code == 201
    sid = cr.json()["item"]["id"]

    # Must reject when ASR is NOT paused
    no_pause = client.post(
        f"{API_BASE_PATH}/sessions/{sid}/tokenize",
        headers={"X-API-Key": admin_a},
        json={
            "capture_mode": "dtmf",
            "digit_payload": "4111111111111111",
            "asr_paused": False,
        },
    )
    assert no_pause.status_code == 403
    assert no_pause.json()["code"] == "ASR_PAUSE_REQUIRED_FOR_PCI"

    # Zero PAN digits leaked in response OR ledger
    sample_pan = "4242424242424242"
    tok = client.post(
        f"{API_BASE_PATH}/sessions/{sid}/tokenize",
        headers={"X-API-Key": admin_a},
        json={
            "capture_mode": "voice",
            "digit_payload": sample_pan,
            "asr_paused": True,
            "voice_confidence": 0.60,
        },
    )
    assert tok.status_code == 201
    assert tok.json()["tokenization"]["capture_channel"] == "dtmf_fallback"
    assert tok.json()["tokenization"]["pan_digits_logged"] == 0
    assert sample_pan not in tok.text
    led = client.get(f"{API_BASE_PATH}/ledger", headers={"X-API-Key": viewer_a})
    assert led.status_code == 200 and sample_pan not in led.text


def test_f60_crud_idempotency_degraded_and_ui(tmp_path: Path) -> None:
    client, admin_a, viewer_a, admin_b = _setup(tmp_path)
    hdr_a = {"X-API-Key": admin_a}
    hdr_b = {"X-API-Key": admin_b}

    c1 = client.post(
        f"{API_BASE_PATH}/sessions",
        headers={**hdr_a, "Idempotency-Key": "idem-f60-1"},
        json={"session_name": "ivr-pay", "vault_provider": "r20_vault"},
    )
    c2 = client.post(
        f"{API_BASE_PATH}/sessions",
        headers={**hdr_a, "Idempotency-Key": "idem-f60-1"},
        json={"session_name": "ivr-pay", "vault_provider": "r20_vault"},
    )
    assert c1.status_code == 201 and c2.status_code == 201
    sid = c1.json()["item"]["id"]
    assert sid == c2.json()["item"]["id"]

    assert (
        client.get(f"{API_BASE_PATH}/sessions/{sid}", headers=hdr_b).status_code == 404
    )

    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=hdr_a, json={"enabled": True}
        ).status_code
        == 200
    )
    t_deg = client.post(
        f"{API_BASE_PATH}/sessions/{sid}/tokenize",
        headers=hdr_a,
        json={
            "capture_mode": "voice",
            "digit_payload": "5555555555554444",
            "asr_paused": True,
        },
    )
    assert t_deg.status_code == 201
    assert t_deg.json()["tokenization"]["capture_channel"] == "dtmf_only_pci_capture"

    assert (
        client.patch(
            f"{API_BASE_PATH}/sessions/{sid}",
            headers=hdr_a,
            json={"expected_version": 99, "status": "archived"},
        ).status_code
        == 409
    )
    upd = client.patch(
        f"{API_BASE_PATH}/sessions/{sid}",
        headers=hdr_a,
        json={
            "expected_version": 1,
            "status": "active",
            "vault_provider": "adyen_pci_vault",
        },
    )
    assert upd.status_code == 200 and upd.json()["item"]["version"] == 2
    assert (
        client.delete(f"{API_BASE_PATH}/sessions/{sid}", headers=hdr_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/sessions/{sid}", headers=hdr_a).status_code == 404
    )

    ver = client.get(f"{API_BASE_PATH}/ledger/verify", headers={"X-API-Key": viewer_a})
    assert ver.status_code == 200 and ver.json()["verified"] is True
    sse = client.get(f"{API_BASE_PATH}/events/stream", headers={"X-API-Key": viewer_a})
    assert sse.status_code == 200 and '"specversion": "1.0"' in sse.text
    ui = client.get(UI_BASE_PATH, headers={"X-API-Key": viewer_a})
    assert ui.status_code == 200 and "PATCH" in ui.text and "fetch(" in ui.text
