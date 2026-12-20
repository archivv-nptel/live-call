"""Regression tests for R27-F58 Real-Time Audio Deepfake & Spoof Guard."""

from __future__ import annotations

import json
import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard
from core.r27_f58_audio_deepfake_spoof_guard import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_deepfake_spoof_guard_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, str, str, str]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    admin_a = f"lc_f58_admin_a_{secrets.token_hex(8)}"
    viewer_a = f"lc_f58_viewer_a_{secrets.token_hex(8)}"
    admin_b = f"lc_f58_admin_b_{secrets.token_hex(8)}"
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
    app = create_deepfake_spoof_guard_app(
        db_path=tmp_path / "f58.sqlite3",
        auth_guard=guard,
        seal_secret=secrets.token_hex(32).encode(),
    )
    return TestClient(app), admin_a, viewer_a, admin_b


def test_f58_auth_and_score_validation(tmp_path: Path) -> None:
    client, admin_a, viewer_a, _ = _setup(tmp_path)
    assert client.get(f"{API_BASE_PATH}/policies").status_code == 401
    assert (
        client.post(
            f"{API_BASE_PATH}/policies",
            headers={"X-API-Key": viewer_a},
            json={"policy_name": "guard-1", "spoof_threshold": 0.75},
        ).status_code
        == 403
    )

    cr = client.post(
        f"{API_BASE_PATH}/policies",
        headers={"X-API-Key": admin_a},
        json={
            "policy_name": "guard-1",
            "spoof_threshold": 0.75,
            "onnx_model_id": "aasist-onnx-int8",
        },
    )
    assert cr.status_code == 201
    pid = cr.json()["item"]["id"]

    # Out-of-range spoof_score rejected with 422
    bad_low = client.post(
        f"{API_BASE_PATH}/policies/{pid}/score",
        headers={"X-API-Key": admin_a},
        json={"call_id": "call-bad-1", "spoof_score": -0.1},
    )
    assert bad_low.status_code == 422

    bad_high = client.post(
        f"{API_BASE_PATH}/policies/{pid}/score",
        headers={"X-API-Key": admin_a},
        json={"call_id": "call-bad-2", "spoof_score": 1.5},
    )
    assert bad_high.status_code == 422

    # Viewer cannot score or toggle degraded mode
    assert (
        client.post(
            f"{API_BASE_PATH}/policies/{pid}/score",
            headers={"X-API-Key": viewer_a},
            json={"call_id": "call-v1", "spoof_score": 0.2},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode",
            headers={"X-API-Key": viewer_a},
            json={"enabled": True},
        ).status_code
        == 403
    )


def test_f58_crud_scoring_degraded_idempotency_pagination_and_hardening(
    tmp_path: Path,
) -> None:
    client, admin_a, viewer_a, admin_b = _setup(tmp_path)
    hdr_a = {"X-API-Key": admin_a}
    hdr_v = {"X-API-Key": viewer_a}
    hdr_b = {"X-API-Key": admin_b}

    # Idempotent policy creation
    c1 = client.post(
        f"{API_BASE_PATH}/policies",
        headers={**hdr_a, "Idempotency-Key": "idem-f58-1"},
        json={
            "policy_name": "voice-primary",
            "spoof_threshold": 0.75,
            "onnx_model_id": "aasist-onnx-int8",
        },
    )
    c2 = client.post(
        f"{API_BASE_PATH}/policies",
        headers={**hdr_a, "Idempotency-Key": "idem-f58-1"},
        json={
            "policy_name": "voice-primary",
            "spoof_threshold": 0.75,
            "onnx_model_id": "aasist-onnx-int8",
        },
    )
    assert c1.status_code == 201 and c2.status_code == 201
    pid = c1.json()["item"]["id"]
    assert pid == c2.json()["item"]["id"]

    # Create a second policy for pagination verification
    c3 = client.post(
        f"{API_BASE_PATH}/policies",
        headers=hdr_a,
        json={"policy_name": "voice-secondary", "spoof_threshold": 0.6},
    )
    assert c3.status_code == 201

    page1 = client.get(f"{API_BASE_PATH}/policies?limit=1&offset=0", headers=hdr_v)
    page2 = client.get(f"{API_BASE_PATH}/policies?limit=1&offset=1", headers=hdr_v)
    assert page1.status_code == 200 and page2.status_code == 200
    assert len(page1.json()["items"]) == 1 and len(page2.json()["items"]) == 1
    assert page1.json()["items"][0]["id"] != page2.json()["items"][0]["id"]

    # Tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/policies/{pid}", headers=hdr_b).status_code == 404
    )

    # Normal scoring: below threshold -> allow; at/above threshold -> step_up_otp_r25
    allow_res = client.post(
        f"{API_BASE_PATH}/policies/{pid}/score",
        headers=hdr_a,
        json={"call_id": "call-clean-1", "spoof_score": 0.42},
    )
    assert allow_res.status_code == 201
    assert allow_res.json()["alert"]["action_taken"] == "allow"

    spoof_res = client.post(
        f"{API_BASE_PATH}/policies/{pid}/score",
        headers=hdr_a,
        json={"call_id": "call-spoof-1", "spoof_score": 0.75},
    )
    assert spoof_res.status_code == 201
    assert spoof_res.json()["alert"]["action_taken"] == "step_up_otp_r25"

    # Degraded mode forces step_up_otp_all even for low spoof_score
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=hdr_a, json={"enabled": True}
        ).status_code
        == 200
    )
    deg_res = client.post(
        f"{API_BASE_PATH}/policies/{pid}/score",
        headers=hdr_a,
        json={"call_id": "call-deg-1", "spoof_score": 0.05},
    )
    assert deg_res.status_code == 201
    assert deg_res.json()["alert"]["action_taken"] == "step_up_otp_all"

    # Optimistic lock conflict on wrong version (409), then valid PATCH
    conflict = client.patch(
        f"{API_BASE_PATH}/policies/{pid}",
        headers=hdr_a,
        json={"expected_version": 99, "spoof_threshold": 0.85},
    )
    assert conflict.status_code == 409
    assert conflict.json()["code"] == "VERSION_CONFLICT"

    upd = client.patch(
        f"{API_BASE_PATH}/policies/{pid}",
        headers=hdr_a,
        json={"expected_version": 1, "spoof_threshold": 0.85, "status": "degraded"},
    )
    assert upd.status_code == 200
    assert upd.json()["item"]["version"] == 2
    assert upd.json()["item"]["spoof_threshold"] == 0.85

    # Delete policy + verify 404
    assert (
        client.delete(f"{API_BASE_PATH}/policies/{pid}", headers=hdr_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/policies/{pid}", headers=hdr_a).status_code == 404
    )

    # Health + ledger verification + SSE CloudEvents 1.0 + UI PATCH console
    health = client.get(f"{API_BASE_PATH}/health", headers=hdr_v)
    assert health.status_code == 200 and health.json()["status"] == "ok"

    ver = client.get(f"{API_BASE_PATH}/ledger/verify", headers=hdr_v)
    assert ver.status_code == 200 and ver.json()["verified"] is True

    sse = client.get(f"{API_BASE_PATH}/events/stream", headers=hdr_v)
    assert sse.status_code == 200 and "event: ready" in sse.text
    ready_line = next(
        line for line in sse.text.splitlines() if line.startswith("data: ")
    )
    ready_evt = json.loads(ready_line.removeprefix("data: "))
    assert ready_evt["specversion"] == "1.0"
    assert ready_evt["type"] == "com.sonora.r27.real_time_audio_deepfake_spoof_guard.v1"

    ui = client.get(UI_BASE_PATH, headers=hdr_v)
    assert ui.status_code == 200 and "PATCH" in ui.text and "fetch(" in ui.text
