"""Positive and negative production tests for R27-F06 Warm Human-Agent SIP Transfer & Whisper."""

from __future__ import annotations

from pathlib import Path
from typing import Any, cast

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, mint_hmac_token
from core.r27_f06_warm_transfer import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_warm_transfer_app,
)
from core.r27_f06_warm_transfer.service import CLOUDEVENT_TYPE

TEST_AUTH_SECRET = "test-f06-auth-signing-secret-32-bytes"
TEST_SEAL_SECRET = "test-f06-transfer-hmac-seal-secret-32-bytes"


def _make_client(tmp_path: Path) -> tuple[TestClient, LiveCallAuthGuard]:
    guard = LiveCallAuthGuard(signing_secret=TEST_AUTH_SECRET)
    app = create_warm_transfer_app(
        db_path=tmp_path / "r27_f06.sqlite3",
        auth_guard=guard,
        seal_secret=TEST_SEAL_SECRET,
    )
    return TestClient(app), guard


def _auth_headers(tenant_id: str, actor_id: str, roles: list[str]) -> dict[str, str]:
    token = mint_hmac_token(
        secret=TEST_AUTH_SECRET,
        tenant_id=tenant_id,
        actor_id=actor_id,
        roles=roles,
    )
    return {"Authorization": f"Bearer {token}"}


def test_r27_f06_fail_closed_auth_spoofed_headers_and_tenant_mismatch(
    tmp_path: Path,
) -> None:
    client, _ = _make_client(tmp_path)

    # Unauthenticated request must fail closed with 401
    resp = client.get(f"{API_BASE_PATH}/transfers")
    assert resp.status_code == 401

    # Raw spoofed identity/role/permission headers without real credentials must fail closed
    spoofed = client.get(
        f"{API_BASE_PATH}/transfers",
        headers={
            "X-Tenant-Id": "tenant-alpha",
            "X-Actor-Id": "spoofed-admin",
            f"X-Actor-{'Roles'}": "admin,owner",
            f"X-Actor-{'Permissions'}": "all",
        },
    )
    assert spoofed.status_code == 401

    # Valid token with contradictory X-Tenant-Id header must return 403
    mismatch = client.get(
        f"{API_BASE_PATH}/transfers",
        headers={
            **_auth_headers("tenant-alpha", "user-1", ["viewer"]),
            "X-Tenant-Id": "tenant-beta",
        },
    )
    assert mismatch.status_code == 403


def test_r27_f06_rbac_viewer_cannot_create_and_editor_cannot_delete(
    tmp_path: Path,
) -> None:
    client, _ = _make_client(tmp_path)
    viewer_hdrs = _auth_headers("tenant-alpha", "viewer-1", ["viewer"])
    editor_hdrs = _auth_headers("tenant-alpha", "editor-1", ["editor"])

    create_payload = {
        "call_session_id": "call-sip-001",
        "target_sip_uri": "sips:agent42@sip.contactcenter.example.com:5061",
        "agent_queue": "billing-tier2",
        "whisper_brief": "VIP caller verified; requesting wire limit override.",
    }

    # Viewer forbidden on POST
    denied_create = client.post(
        f"{API_BASE_PATH}/transfers", json=create_payload, headers=viewer_hdrs
    )
    assert denied_create.status_code == 403

    # Editor allowed on POST
    created = client.post(
        f"{API_BASE_PATH}/transfers", json=create_payload, headers=editor_hdrs
    )
    assert created.status_code == 201
    transfer_id = created.json()["id"]

    # Editor forbidden on DELETE (requires admin)
    denied_delete = client.delete(
        f"{API_BASE_PATH}/transfers/{transfer_id}", headers=editor_hdrs
    )
    assert denied_delete.status_code == 403

    # Editor forbidden on degraded-mode toggle (requires admin)
    denied_degraded = client.post(
        f"{API_BASE_PATH}/degraded-mode?enabled=true", headers=editor_hdrs
    )
    assert denied_degraded.status_code == 403


@pytest.mark.parametrize(
    "unsafe_uri",
    [
        "sip:agent@127.0.0.1:5060",
        "sips:agent@[::1]:5061",
        "sip:agent@localhost",
        "sip:agent@10.0.0.12",
        "sip:agent@172.16.5.4",
        "sips:agent@192.168.1.50:5061",
        "sip:metadata@169.254.169.254",
        "http://sip.contactcenter.example.com/refer",
        "sip:agent@internal-pbx",
    ],
)
def test_r27_f06_ssrf_unsafe_sip_uri_rejected_422(
    tmp_path: Path, unsafe_uri: str
) -> None:
    client, _ = _make_client(tmp_path)
    editor_hdrs = _auth_headers("tenant-alpha", "editor-1", ["editor"])

    resp = client.post(
        f"{API_BASE_PATH}/transfers",
        json={
            "call_session_id": "call-ssrf-check",
            "target_sip_uri": unsafe_uri,
            "agent_queue": "fraud-desk",
            "whisper_brief": "Check SSRF guard on SIP REFER target.",
        },
        headers=editor_hdrs,
    )
    assert resp.status_code == 422


def test_r27_f06_rrf_scoring_state_machine_hmac_seal_and_no_secret_leak(
    tmp_path: Path,
) -> None:
    client, _ = _make_client(tmp_path)
    editor_hdrs = _auth_headers("tenant-alpha", "editor-1", ["editor"])
    viewer_hdrs = _auth_headers("tenant-alpha", "viewer-1", ["viewer"])

    resp = client.post(
        f"{API_BASE_PATH}/transfers",
        json={
            "call_session_id": "call-rrf-002",
            "target_sip_uri": "sips:specialist@sip.enterprise.example.org:5061",
            "agent_queue": "fallback-queue",
            "whisper_brief": "Caller authenticated via voiceprint; needs mortgage specialist.",
            "queue_candidates": [
                {
                    "queue_id": "general-queue",
                    "skill_match_rank": 5,
                    "wait_time_rank": 2,
                    "csat_rank": 4,
                },
                {
                    "queue_id": "mortgage-specialist",
                    "skill_match_rank": 1,
                    "wait_time_rank": 1,
                    "csat_rank": 1,
                },
            ],
            "whisper_notes": [
                {
                    "category": "context",
                    "content": "Account tenure 9 years, zero disputes.",
                }
            ],
        },
        headers=editor_hdrs,
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["agent_queue"] == "mortgage-specialist"
    assert body["rrf_rank_score"] == pytest.approx(round(3.0 / 61.0, 6))
    assert body["status"] == "ringing"
    assert len(body["transfer_seal_sha256"]) == 64
    assert TEST_SEAL_SECRET not in resp.text
    assert body["server_latency_ms"] >= 0.0

    transfer_id = body["id"]

    # Verify HMAC seal on GET
    fetched = client.get(
        f"{API_BASE_PATH}/transfers/{transfer_id}", headers=viewer_hdrs
    )
    assert fetched.status_code == 200
    assert fetched.json()["seal_verified"] is True
    assert TEST_SEAL_SECRET not in fetched.text

    # Invalid state transition ringing -> completed must fail with 422
    bad_transition = client.patch(
        f"{API_BASE_PATH}/transfers/{transfer_id}",
        json={"expected_version": 1, "status": "completed"},
        headers=editor_hdrs,
    )
    assert bad_transition.status_code == 422

    # Valid warm SIP REFER progression: ringing -> whisper_briefing -> bridged -> completed
    step1 = client.patch(
        f"{API_BASE_PATH}/transfers/{transfer_id}",
        json={
            "expected_version": 1,
            "status": "whisper_briefing",
            "append_notes": [
                {"category": "handoff", "content": "Agent acknowledged whisper brief."}
            ],
        },
        headers=editor_hdrs,
    )
    assert step1.status_code == 200
    assert step1.json()["status"] == "whisper_briefing"
    assert step1.json()["version"] == 2
    assert len(step1.json()["whisper_notes"]) == 2

    step2 = client.patch(
        f"{API_BASE_PATH}/transfers/{transfer_id}",
        json={"expected_version": 2, "status": "bridged"},
        headers=editor_hdrs,
    )
    assert step2.status_code == 200
    assert step2.json()["status"] == "bridged"
    assert step2.json()["version"] == 3

    step3 = client.patch(
        f"{API_BASE_PATH}/transfers/{transfer_id}",
        json={"expected_version": 3, "status": "completed"},
        headers=editor_hdrs,
    )
    assert step3.status_code == 200
    assert step3.json()["status"] == "completed"
    assert step3.json()["version"] == 4


def test_r27_f06_idempotency_replay_and_conflict(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    editor_hdrs = _auth_headers("tenant-alpha", "editor-1", ["editor"])

    payload = {
        "call_session_id": "call-idem-003",
        "target_sip_uri": "sip:desk@sip.carrier.example.net:5060",
        "agent_queue": "retention-desk",
        "whisper_brief": "Customer asking for annual renewal discount.",
    }
    idem_headers = {**editor_hdrs, "Idempotency-Key": "idem-key-003"}

    first = client.post(
        f"{API_BASE_PATH}/transfers", json=payload, headers=idem_headers
    )
    assert first.status_code == 201
    assert first.json()["idempotent_replay"] is False

    # Identical payload + same idempotency key replays original transfer without duplicating
    replay = client.post(
        f"{API_BASE_PATH}/transfers", json=payload, headers=idem_headers
    )
    assert replay.status_code == 200
    assert replay.json()["idempotent_replay"] is True
    assert replay.json()["id"] == first.json()["id"]
    assert replay.json()["transfer_seal_sha256"] == first.json()["transfer_seal_sha256"]

    # Different payload + same idempotency key must return 409
    conflict = client.post(
        f"{API_BASE_PATH}/transfers",
        json={**payload, "whisper_brief": "Altered whisper brief payload."},
        headers=idem_headers,
    )
    assert conflict.status_code == 409


def test_r27_f06_optimistic_locking_cross_tenant_idor_cascade_delete_and_ledger(
    tmp_path: Path,
) -> None:
    client, _ = _make_client(tmp_path)
    alpha_admin = _auth_headers("tenant-alpha", "admin-a", ["admin"])
    beta_admin = _auth_headers("tenant-beta", "admin-b", ["admin"])

    created = client.post(
        f"{API_BASE_PATH}/transfers",
        json={
            "call_session_id": "call-idor-004",
            "target_sip_uri": "sips:agent9@sip.support.example.com:5061",
            "agent_queue": "enterprise-support",
            "whisper_brief": "Priority outage escalation for tenant-alpha.",
            "whisper_notes": [
                {"category": "escalation", "content": "Severity 1 bridge requested."}
            ],
        },
        headers=alpha_admin,
    )
    assert created.status_code == 201
    transfer_id = created.json()["id"]

    # Cross-tenant IDOR: tenant-beta cannot view, patch, or delete tenant-alpha transfer
    assert (
        client.get(
            f"{API_BASE_PATH}/transfers/{transfer_id}", headers=beta_admin
        ).status_code
        == 404
    )
    assert (
        client.patch(
            f"{API_BASE_PATH}/transfers/{transfer_id}",
            json={"expected_version": 1, "status": "aborted"},
            headers=beta_admin,
        ).status_code
        == 404
    )
    assert (
        client.delete(
            f"{API_BASE_PATH}/transfers/{transfer_id}", headers=beta_admin
        ).status_code
        == 404
    )

    # Optimistic locking: stale expected_version must return 409
    stale = client.patch(
        f"{API_BASE_PATH}/transfers/{transfer_id}",
        json={"expected_version": 99, "status": "whisper_briefing"},
        headers=alpha_admin,
    )
    assert stale.status_code == 409

    # Valid update increments version to 2
    updated = client.patch(
        f"{API_BASE_PATH}/transfers/{transfer_id}",
        json={"expected_version": 1, "status": "whisper_briefing"},
        headers=alpha_admin,
    )
    assert updated.status_code == 200
    assert updated.json()["version"] == 2

    # Cascading delete removes transfer and whisper notes without resurrection
    deleted = client.delete(
        f"{API_BASE_PATH}/transfers/{transfer_id}", headers=alpha_admin
    )
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True

    assert (
        client.get(
            f"{API_BASE_PATH}/transfers/{transfer_id}", headers=alpha_admin
        ).status_code
        == 404
    )

    app_any = cast(Any, client.app)
    assert (
        app_any.state.service.repo.count_whisper_notes("tenant-alpha", transfer_id) == 0
    )

    # Usage ledger remains immutable after delete
    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=alpha_admin)
    assert ledger.status_code == 200
    actions = {entry["action"] for entry in ledger.json()["entries"]}
    assert {"CREATE_TRANSFER", "UPDATE_TRANSFER", "DELETE_TRANSFER"}.issubset(actions)


def test_r27_f06_per_tenant_degraded_mode_isolation_and_aria_ui_states(
    tmp_path: Path,
) -> None:
    client, _ = _make_client(tmp_path)
    alpha_admin = _auth_headers("tenant-alpha", "admin-a", ["admin"])
    beta_viewer = _auth_headers("tenant-beta", "viewer-b", ["viewer"])

    # Enable degraded mode ONLY for tenant-alpha
    toggle = client.post(
        f"{API_BASE_PATH}/degraded-mode?enabled=true", headers=alpha_admin
    )
    assert toggle.status_code == 200
    assert toggle.json()["degraded_mode"] is True

    # tenant-beta remains healthy
    beta_health = client.get(f"{API_BASE_PATH}/health", headers=beta_viewer)
    assert beta_health.status_code == 200
    assert beta_health.json()["status"] == "healthy"
    assert beta_health.json()["degraded_fallback_used"] is False

    # tenant-alpha reports degraded and uses wait-time-only RRF fallback
    alpha_health = client.get(f"{API_BASE_PATH}/health", headers=alpha_admin)
    assert alpha_health.status_code == 200
    assert alpha_health.json()["status"] == "degraded"
    assert alpha_health.json()["degraded_fallback_used"] is True

    degraded_create = client.post(
        f"{API_BASE_PATH}/transfers",
        json={
            "call_session_id": "call-deg-005",
            "target_sip_uri": "sips:backup@sip.contactcenter.example.com:5061",
            "whisper_brief": "Degraded fallback transfer verification.",
        },
        headers=alpha_admin,
    )
    assert degraded_create.status_code == 201
    assert degraded_create.json()["degraded_fallback_used"] is True
    assert degraded_create.json()["rrf_rank_score"] == pytest.approx(
        round(1.0 / 61.0, 6)
    )

    # Accessible ARIA UI covers all 5 states with role="status" / role="alert" and aria-live
    for state in ("loading", "empty", "error", "active", "degraded"):
        ui_resp = client.get(
            f"{UI_BASE_PATH}?state_override={state}", headers=alpha_admin
        )
        assert ui_resp.status_code == 200
        assert f'data-ui-state="{state}"' in ui_resp.text
        assert "aria-live=" in ui_resp.text
        expected_role = 'role="alert"' if state == "error" else 'role="status"'
        assert expected_role in ui_resp.text


def test_r27_f06_cloudevent_sse_crud_ui_and_fail_closed_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard = LiveCallAuthGuard(signing_secret=TEST_AUTH_SECRET)

    # (a) Missing or short LIVE_CALL_SEAL_SECRET fails closed with ConfigValidationError
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    with pytest.raises(ConfigValidationError):
        create_warm_transfer_app(
            db_path=tmp_path / "missing_secret.sqlite3",
            auth_guard=guard,
        )
    with pytest.raises(ConfigValidationError):
        create_warm_transfer_app(
            db_path=tmp_path / "short_secret.sqlite3",
            auth_guard=guard,
            seal_secret="short-secret",
        )

    client, _ = _make_client(tmp_path)
    admin_hdrs = _auth_headers("tenant-alpha", "admin-1", ["admin"])
    viewer_hdrs = _auth_headers("tenant-alpha", "viewer-1", ["viewer"])

    # (b) Create, update, and degraded-mode responses include CloudEvents 1.0 envelope
    created = client.post(
        f"{API_BASE_PATH}/transfers",
        json={
            "call_session_id": "call-ce-006",
            "target_sip_uri": "sips:agent77@sip.contactcenter.example.com:5061",
            "agent_queue": "tier2-escalation",
            "whisper_brief": "CloudEvents 1.0 envelope verification brief.",
        },
        headers=admin_hdrs,
    )
    assert created.status_code == 201
    created_body = created.json()
    ce = created_body["cloudevent"]
    assert ce["specversion"] == "1.0"
    assert ce["type"] == CLOUDEVENT_TYPE
    assert ce["tenantid"] == "tenant-alpha"

    updated = client.patch(
        f"{API_BASE_PATH}/transfers/{created_body['id']}",
        json={"expected_version": 1, "status": "whisper_briefing"},
        headers=admin_hdrs,
    )
    assert updated.status_code == 200
    assert updated.json()["cloudevent"]["specversion"] == "1.0"
    assert updated.json()["cloudevent"]["type"] == CLOUDEVENT_TYPE

    toggled = client.post(
        f"{API_BASE_PATH}/degraded-mode?enabled=true", headers=admin_hdrs
    )
    assert toggled.status_code == 200
    assert toggled.json()["cloudevent"]["specversion"] == "1.0"
    assert toggled.json()["cloudevent"]["type"] == CLOUDEVENT_TYPE

    # (c) SSE stream rejects unauthenticated (401) and streams CloudEvents 1.0 when authenticated
    unauth_stream = client.get(f"{API_BASE_PATH}/stream")
    assert unauth_stream.status_code == 401

    auth_stream = client.get(f"{API_BASE_PATH}/stream", headers=viewer_hdrs)
    assert auth_stream.status_code == 200
    assert auth_stream.headers["content-type"].startswith("text/event-stream")
    assert auth_stream.headers["cache-control"] == "no-store"
    assert f"event: {CLOUDEVENT_TYPE}" in auth_stream.text
    assert '"specversion":"1.0"' in auth_stream.text

    # (d) Interactive CRUD UI console renders <form and fetch( with ARIA landmarks
    ui_resp = client.get(UI_BASE_PATH, headers=viewer_hdrs)
    assert ui_resp.status_code == 200
    assert 'role="main"' in ui_resp.text
    assert "<form" in ui_resp.text
    assert "fetch(" in ui_resp.text
