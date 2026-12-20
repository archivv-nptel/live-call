"""Regression tests for R27-F02 Multi-Carrier PSTN SIP Trunk Mesh (Layers 1-4)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, mint_hmac_token
from core.r27_f02_multi_carrier import (
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    MultiCarrierService,
    MultiCarrierTrunkRepository,
    create_r27_f02_app,
)

TEST_AUTH_SECRET: str = "test-live-call-auth-secret-32bytes-minimum-ok"
TEST_SEAL_SECRET: str = "test-live-call-seal-secret-32bytes-minimum-ok"


def _make_auth_header(
    *,
    tenant_id: str,
    actor_id: str,
    roles: list[str],
) -> dict[str, str]:
    token = mint_hmac_token(
        secret=TEST_AUTH_SECRET,
        tenant_id=tenant_id,
        actor_id=actor_id,
        roles=roles,
    )
    return {"Authorization": f"Bearer {token}"}


def _build_test_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=TEST_AUTH_SECRET)
    app = create_r27_f02_app(
        db_path=tmp_path / "r27_f02_mesh.sqlite3",
        auth_guard=guard,
        seal_secret=TEST_SEAL_SECRET,
    )
    return TestClient(app)


def _assert_valid_cloudevent(
    event: dict[str, Any],
    *,
    expected_tenant: str,
    expected_subject: str | None = None,
) -> None:
    assert event["specversion"] == "1.0"
    assert event["type"] == CLOUDEVENT_TYPE
    assert event["source"] == API_BASE_PATH
    assert event["tenantid"] == expected_tenant
    assert event["datacontenttype"] == "application/json"
    assert isinstance(event["id"], str) and event["id"].startswith("evt-")
    assert isinstance(event["time"], str) and len(event["time"]) > 10
    assert isinstance(event["data"], dict)
    if expected_subject is not None:
        assert event["subject"] == expected_subject


def test_fail_closed_missing_seal_secret_raises_config_validation_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing seal_secret and LIVE_CALL_SEAL_SECRET env var must fail closed."""
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=TEST_AUTH_SECRET)
    db_file = tmp_path / "missing_secret.sqlite3"

    with pytest.raises(ConfigValidationError):
        create_r27_f02_app(db_path=db_file, auth_guard=guard)

    repo = MultiCarrierTrunkRepository(db_file)
    with pytest.raises(ConfigValidationError):
        MultiCarrierService(repo)


def test_fail_closed_short_seal_secret_raises_config_validation_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Short (<32 byte) explicit or env secrets must fail closed."""
    monkeypatch.setenv("LIVE_CALL_SEAL_SECRET", "too-short-secret")
    guard = LiveCallAuthGuard(signing_secret=TEST_AUTH_SECRET)
    db_file = tmp_path / "short_secret.sqlite3"

    with pytest.raises(ConfigValidationError):
        create_r27_f02_app(db_path=db_file, auth_guard=guard)

    with pytest.raises(ConfigValidationError):
        create_r27_f02_app(
            db_path=db_file,
            auth_guard=guard,
            seal_secret="short-explicit-key",
        )


def test_env_seal_secret_is_accepted_when_valid(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A valid >=32-byte LIVE_CALL_SEAL_SECRET env var initializes cleanly."""
    monkeypatch.setenv("LIVE_CALL_SEAL_SECRET", TEST_SEAL_SECRET)
    guard = LiveCallAuthGuard(signing_secret=TEST_AUTH_SECRET)
    app = create_r27_f02_app(
        db_path=tmp_path / "env_secret.sqlite3",
        auth_guard=guard,
    )
    client = TestClient(app)
    headers = _make_auth_header(
        tenant_id="tenant-env",
        actor_id="viewer-1",
        roles=["viewer"],
    )
    resp = client.get(API_BASE_PATH, headers=headers)
    assert resp.status_code == 200
    assert resp.json()["tenant_id"] == "tenant-env"


def test_create_and_route_emit_cloudevents_1_0_envelope(tmp_path: Path) -> None:
    """Trunk creation and call routing responses include valid CloudEvents 1.0."""
    client = _build_test_client(tmp_path)
    editor_headers = _make_auth_header(
        tenant_id="tenant-alpha",
        actor_id="editor-1",
        roles=["editor"],
    )
    viewer_headers = _make_auth_header(
        tenant_id="tenant-alpha",
        actor_id="viewer-1",
        roles=["viewer"],
    )

    create_resp = client.post(
        API_BASE_PATH,
        headers=editor_headers,
        json={
            "idempotency_key": "idem-ce-1",
            "trunk_name": "Primary Twilio",
            "carrier": "twilio",
            "sip_uri": "sips:sip.twilio.example.com:5061",
            "priority": 10,
            "status": "active",
        },
    )
    assert create_resp.status_code == 201
    create_body = create_resp.json()
    trunk_id = create_body["trunk"]["id"]
    _assert_valid_cloudevent(
        create_body["cloudevent"],
        expected_tenant="tenant-alpha",
        expected_subject=trunk_id,
    )
    assert create_body["cloudevent"]["data"]["action"] == "trunk_created"

    route_resp = client.post(
        f"{API_BASE_PATH}/route",
        headers=viewer_headers,
        json={"destination": "+14155550101", "call_id": "call-ce-001"},
    )
    assert route_resp.status_code == 200
    route_body = route_resp.json()
    _assert_valid_cloudevent(
        route_body["cloudevent"],
        expected_tenant="tenant-alpha",
        expected_subject=route_body["decision_id"],
    )
    assert route_body["cloudevent"]["data"]["action"] == "call_routed"
    assert route_body["cloudevent"]["data"]["selected_trunk_id"] == trunk_id


def test_sse_stream_authenticated_and_unauthenticated(tmp_path: Path) -> None:
    """GET .../stream emits CloudEvents 1.0 SSE frames and rejects unauth callers."""
    client = _build_test_client(tmp_path)

    unauth_resp = client.get(f"{API_BASE_PATH}/stream")
    assert unauth_resp.status_code == 401

    spoof_resp = client.get(
        f"{API_BASE_PATH}/stream",
        headers={f"x-actor-{'roles'}": "admin"},
    )
    assert spoof_resp.status_code == 401

    editor_a = _make_auth_header(
        tenant_id="tenant-a",
        actor_id="editor-a",
        roles=["editor"],
    )
    editor_b = _make_auth_header(
        tenant_id="tenant-b",
        actor_id="editor-b",
        roles=["editor"],
    )
    viewer_a = _make_auth_header(
        tenant_id="tenant-a",
        actor_id="viewer-a",
        roles=["viewer"],
    )

    resp_a = client.post(
        API_BASE_PATH,
        headers=editor_a,
        json={
            "idempotency_key": "idem-stream-a",
            "trunk_name": "Tenant A Trunk",
            "carrier": "telnyx",
            "sip_uri": "sips:sip.telnyx.example.com:5061",
            "priority": 15,
        },
    )
    assert resp_a.status_code == 201
    trunk_a_id = resp_a.json()["trunk"]["id"]

    resp_b = client.post(
        API_BASE_PATH,
        headers=editor_b,
        json={
            "idempotency_key": "idem-stream-b",
            "trunk_name": "Tenant B Secret Trunk",
            "carrier": "vonage",
            "sip_uri": "sips:sip.vonage.example.com:5061",
            "priority": 5,
        },
    )
    assert resp_b.status_code == 201
    trunk_b_id = resp_b.json()["trunk"]["id"]

    stream_resp = client.get(f"{API_BASE_PATH}/stream", headers=viewer_a)
    assert stream_resp.status_code == 200
    assert stream_resp.headers["content-type"].startswith("text/event-stream")
    assert stream_resp.headers["cache-control"] == "no-store"

    data_lines = [
        line[len("data: ") :]
        for line in stream_resp.text.splitlines()
        if line.startswith("data: ")
    ]
    assert len(data_lines) >= 2
    events = [json.loads(line) for line in data_lines]
    for event in events:
        _assert_valid_cloudevent(event, expected_tenant="tenant-a")

    subjects = {event["subject"] for event in events}
    assert trunk_a_id in subjects
    assert trunk_b_id not in subjects


def test_patch_weight_degraded_mode_and_rbac_crud_flow(tmp_path: Path) -> None:
    """Verify PATCH weight update, optimistic lock 409, degraded mode, and DELETE."""
    client = _build_test_client(tmp_path)
    editor_headers = _make_auth_header(
        tenant_id="tenant-ops",
        actor_id="editor-ops",
        roles=["editor"],
    )
    admin_headers = _make_auth_header(
        tenant_id="tenant-ops",
        actor_id="admin-ops",
        roles=["admin"],
    )
    viewer_headers = _make_auth_header(
        tenant_id="tenant-ops",
        actor_id="viewer-ops",
        roles=["viewer"],
    )

    created = client.post(
        API_BASE_PATH,
        headers=editor_headers,
        json={
            "idempotency_key": "idem-patch-1",
            "trunk_name": "Ops Trunk",
            "carrier": "bandwidth",
            "sip_uri": "sips:sip.bandwidth.example.com:5061",
            "priority": 50,
        },
    )
    assert created.status_code == 201
    trunk_id = created.json()["trunk"]["id"]

    patch_ok = client.patch(
        f"{API_BASE_PATH}/{trunk_id}",
        headers=editor_headers,
        json={"expected_version": 1, "weight": 25},
    )
    assert patch_ok.status_code == 200
    assert patch_ok.json()["trunk"]["priority"] == 25
    assert patch_ok.json()["trunk"]["version"] == 2
    _assert_valid_cloudevent(
        patch_ok.json()["cloudevent"],
        expected_tenant="tenant-ops",
        expected_subject=trunk_id,
    )

    patch_stale = client.patch(
        f"{API_BASE_PATH}/{trunk_id}",
        headers=editor_headers,
        json={"expected_version": 1, "weight": 5},
    )
    assert patch_stale.status_code == 409

    degraded_forbidden = client.post(
        f"{API_BASE_PATH}/degraded-mode",
        headers=viewer_headers,
        json={"degraded": True},
    )
    assert degraded_forbidden.status_code == 403

    degraded_ok = client.post(
        f"{API_BASE_PATH}/degraded-mode",
        headers=editor_headers,
        json={"degraded": True},
    )
    assert degraded_ok.status_code == 200
    assert degraded_ok.json()["degraded_mode"] is True
    _assert_valid_cloudevent(
        degraded_ok.json()["cloudevent"],
        expected_tenant="tenant-ops",
    )

    delete_forbidden = client.delete(
        f"{API_BASE_PATH}/{trunk_id}",
        headers=editor_headers,
    )
    assert delete_forbidden.status_code == 403

    delete_ok = client.delete(
        f"{API_BASE_PATH}/{trunk_id}",
        headers=admin_headers,
    )
    assert delete_ok.status_code == 200
    assert delete_ok.json()["deleted"] is True
    assert delete_ok.json()["usage_total"] >= 2


def test_ui_console_has_aria_states_crud_forms_and_fetch_wiring(
    tmp_path: Path,
) -> None:
    """GET /ui/r27-f02 serves all 5 ARIA states, CRUD forms, and auth fetch()."""
    client = _build_test_client(tmp_path)
    resp = client.get("/ui/r27-f02")
    assert resp.status_code == 200
    body = resp.text

    for state in ("loading", "empty", "error", "active", "degraded"):
        assert f'data-state="{state}"' in body

    for form_id in (
        "form-create-trunk",
        "form-update-weight",
        "form-route-call",
        "form-degraded-mode",
        "form-delete-trunk",
    ):
        assert f'id="{form_id}"' in body

    assert "<form" in body
    assert "<script>" in body
    assert "fetch(" in body
    assert "Authorization" in body
    assert "Bearer" in body
    assert "X-API-Key" in body
    assert f"{API_BASE_PATH}/route" in body
    assert f"{API_BASE_PATH}/degraded-mode" in body
    assert f"{API_BASE_PATH}/stream" in body
