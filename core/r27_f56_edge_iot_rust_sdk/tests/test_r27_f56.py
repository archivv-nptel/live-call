"""Regression tests for R27-F56 Edge IoT & Embedded Rust-SDK (ESP32/ARM)."""

from __future__ import annotations

import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard
from core.r27_f56_edge_iot_rust_sdk import (
    API_BASE_PATH,
    FEATURE_ID,
    UI_BASE_PATH,
    create_edge_iot_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, str, str, str]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    admin_a = f"lc_f56_admin_a_{secrets.token_hex(8)}"
    viewer_a = f"lc_f56_viewer_a_{secrets.token_hex(8)}"
    admin_b = f"lc_f56_admin_b_{secrets.token_hex(8)}"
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
    app = create_edge_iot_app(
        db_path=tmp_path / "f56.sqlite3",
        auth_guard=guard,
        seal_secret=secrets.token_hex(32).encode(),
    )
    return TestClient(app), admin_a, viewer_a, admin_b


def test_f56_auth_mtls_and_ram_validation(tmp_path: Path) -> None:
    client, admin_a, viewer_a, _ = _setup(tmp_path)
    assert client.get(f"{API_BASE_PATH}/devices").status_code == 401
    assert (
        client.post(
            f"{API_BASE_PATH}/devices",
            headers={"X-API-Key": viewer_a},
            json={
                "device_name": "esp32-node-1",
                "target_arch": "esp32",
                "ram_budget_kb": 1024,
                "mtls_cert_fingerprint": "sha256:abc123",
            },
        ).status_code
        == 403
    )

    # Unverified mTLS certificate rejected with 403 MTLS_CERT_REQUIRED
    no_mtls = client.post(
        f"{API_BASE_PATH}/devices",
        headers={"X-API-Key": admin_a},
        json={
            "device_name": "esp32-unverified",
            "target_arch": "esp32",
            "ram_budget_kb": 1024,
            "mtls_cert_fingerprint": "sha256:unverified",
            "mtls_cert_verified": False,
        },
    )
    assert no_mtls.status_code == 403
    assert no_mtls.json()["code"] == "MTLS_CERT_REQUIRED"

    # RAM budget > 4096 KB rejected with 422
    over_ram = client.post(
        f"{API_BASE_PATH}/devices",
        headers={"X-API-Key": admin_a},
        json={
            "device_name": "esp32-over-ram",
            "target_arch": "esp32",
            "ram_budget_kb": 8192,
            "mtls_cert_fingerprint": "sha256:abc123",
            "mtls_cert_verified": True,
        },
    )
    assert over_ram.status_code == 422


def test_f56_crud_idempotency_degraded_codec_pagination_and_verify(
    tmp_path: Path,
) -> None:
    client, admin_a, viewer_a, admin_b = _setup(tmp_path)
    hdr_a = {"X-API-Key": admin_a}
    hdr_v = {"X-API-Key": viewer_a}
    hdr_b = {"X-API-Key": admin_b}

    # Health check returns feature_id
    hl = client.get(f"{API_BASE_PATH}/health", headers=hdr_v)
    assert hl.status_code == 200 and hl.json()["feature_id"] == FEATURE_ID

    # Idempotent device registration
    payload = {
        "device_name": "arm64-gateway-01",
        "target_arch": "arm64",
        "ram_budget_kb": 2048,
        "mtls_cert_fingerprint": "sha256:deadbeef01",
        "mtls_cert_verified": True,
    }
    c1 = client.post(
        f"{API_BASE_PATH}/devices",
        headers={**hdr_a, "Idempotency-Key": "idem-f56-1"},
        json=payload,
    )
    c2 = client.post(
        f"{API_BASE_PATH}/devices",
        headers={**hdr_a, "Idempotency-Key": "idem-f56-1"},
        json=payload,
    )
    assert c1.status_code == 201 and c2.status_code == 201
    did = c1.json()["item"]["id"]
    assert did == c2.json()["item"]["id"]

    # Second device for pagination check
    c3 = client.post(
        f"{API_BASE_PATH}/devices",
        headers=hdr_a,
        json={
            "device_name": "armv7-sensor-02",
            "target_arch": "armv7",
            "ram_budget_kb": 512,
            "mtls_cert_fingerprint": "sha256:deadbeef02",
            "mtls_cert_verified": True,
        },
    )
    assert c3.status_code == 201

    # Pagination
    p1 = client.get(f"{API_BASE_PATH}/devices?limit=1&offset=0", headers=hdr_v)
    assert p1.status_code == 200
    assert len(p1.json()["items"]) == 1

    # Tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/devices/{did}", headers=hdr_b).status_code == 404
    )

    # Normal connect uses opus_32kbps_nostd
    con1 = client.post(f"{API_BASE_PATH}/devices/{did}/connect", headers=hdr_a)
    assert con1.status_code == 201
    assert con1.json()["session"]["codec_profile"] == "opus_32kbps_nostd"

    # Degraded mode connect uses opus_16kbps_low_bw
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=hdr_a, json={"enabled": True}
        ).status_code
        == 200
    )
    con2 = client.post(f"{API_BASE_PATH}/devices/{did}/connect", headers=hdr_a)
    assert con2.status_code == 201
    assert con2.json()["session"]["codec_profile"] == "opus_16kbps_low_bw"

    # Optimistic lock conflict on wrong version (409), then valid PATCH
    assert (
        client.patch(
            f"{API_BASE_PATH}/devices/{did}",
            headers=hdr_a,
            json={"expected_version": 99, "status": "offline"},
        ).status_code
        == 409
    )
    upd = client.patch(
        f"{API_BASE_PATH}/devices/{did}",
        headers=hdr_a,
        json={"expected_version": 1, "status": "offline", "ram_budget_kb": 3072},
    )
    assert upd.status_code == 200
    assert upd.json()["item"]["version"] == 2
    assert upd.json()["item"]["ram_budget_kb"] == 3072

    # Delete and confirm 404
    assert (
        client.delete(f"{API_BASE_PATH}/devices/{did}", headers=hdr_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/devices/{did}", headers=hdr_a).status_code == 404
    )

    # Ledger verification + SSE CloudEvents 1.0 + UI PATCH console
    led = client.get(f"{API_BASE_PATH}/ledger", headers=hdr_v)
    assert led.status_code == 200 and len(led.json()["entries"]) >= 1
    ver = client.get(f"{API_BASE_PATH}/ledger/verify", headers=hdr_v)
    assert ver.status_code == 200 and ver.json()["verified"] is True
    sse = client.get(f"{API_BASE_PATH}/events/stream", headers=hdr_v)
    assert (
        sse.status_code == 200
        and "event: ready" in sse.text
        and '"specversion": "1.0"' in sse.text
    )
    ui = client.get(UI_BASE_PATH, headers=hdr_v)
    assert ui.status_code == 200 and "PATCH" in ui.text and "fetch(" in ui.text
