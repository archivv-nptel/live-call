"""Positive and negative production tests for R27-F05 Call Recording & Redaction Compliance."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.live_call_auth import LiveCallAuthGuard, mint_hmac_token
from core.r27_f05_call_recording import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_call_recording_app,
)

TEST_AUTH_SECRET = "test-f05-auth-signing-secret-32-bytes"
TEST_SEAL_SECRET = "test-f05-vault-hmac-seal-secret-32-bytes"


def _make_client(tmp_path: Path) -> tuple[TestClient, LiveCallAuthGuard]:
    guard = LiveCallAuthGuard(signing_secret=TEST_AUTH_SECRET)
    app = create_call_recording_app(
        db_path=tmp_path / "r27_f05.sqlite3",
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


def test_r27_f05_fail_closed_auth_and_header_spoofing_rejected(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)

    # Unauthenticated request must fail closed with 401
    resp = client.get(f"{API_BASE_PATH}/recordings")
    assert resp.status_code == 401

    # Raw spoofed identity/role headers without real credentials must fail closed
    spoofed = client.get(
        f"{API_BASE_PATH}/recordings",
        headers={
            "X-Tenant-Id": "tenant-alpha",
            "X-Actor-Id": "spoofed-admin",
            f"X-Actor-{'Roles'}": "admin,owner",
        },
    )
    assert spoofed.status_code == 401

    # Valid token with contradictory X-Tenant-Id header must return 403
    mismatch = client.get(
        f"{API_BASE_PATH}/recordings",
        headers={
            **_auth_headers("tenant-alpha", "user-1", ["viewer"]),
            "X-Tenant-Id": "tenant-beta",
        },
    )
    assert mismatch.status_code == 403


def test_r27_f05_rbac_viewer_cannot_create_and_editor_cannot_delete(
    tmp_path: Path,
) -> None:
    client, _ = _make_client(tmp_path)
    viewer_hdrs = _auth_headers("tenant-alpha", "viewer-1", ["viewer"])
    editor_hdrs = _auth_headers("tenant-alpha", "editor-1", ["editor"])

    create_payload = {
        "call_session_id": "call-001",
        "title": "Billing Intake Call",
        "compliance_profile": "PCI_HIPAA_DUAL",
        "storage_uri": "s3://live-call-vault/tenant-alpha/call-001.opus",
        "retention_days": 365,
        "transcript_sample": "Card 4532 0151 1283 0366 and SSN 123-45-6789 DTMF: 9876",
    }

    # Viewer forbidden on POST
    denied_create = client.post(
        f"{API_BASE_PATH}/recordings", json=create_payload, headers=viewer_hdrs
    )
    assert denied_create.status_code == 403

    # Editor allowed on POST
    created = client.post(
        f"{API_BASE_PATH}/recordings", json=create_payload, headers=editor_hdrs
    )
    assert created.status_code == 201
    rec_id = created.json()["id"]

    # Editor forbidden on DELETE (requires admin)
    denied_delete = client.delete(
        f"{API_BASE_PATH}/recordings/{rec_id}", headers=editor_hdrs
    )
    assert denied_delete.status_code == 403


def test_r27_f05_pii_dtmf_redaction_hmac_seal_and_no_secret_leak(
    tmp_path: Path,
) -> None:
    client, _ = _make_client(tmp_path)
    editor_hdrs = _auth_headers("tenant-alpha", "editor-1", ["editor"])

    resp = client.post(
        f"{API_BASE_PATH}/recordings",
        json={
            "call_session_id": "call-pci-002",
            "title": "Card Payment & Patient Verification",
            "compliance_profile": "PCI_HIPAA_DUAL",
            "storage_uri": "vault://recordings/call-pci-002.wav",
            "retention_days": 730,
            "transcript_sample": (
                "My card is 4532-0151-1283-0366, SSN 123-45-6789, "
                "DTMF: 4481, MRN-AB123456, email alice@example.com."
            ),
            "manual_spans": [
                {
                    "category": "CUSTOM_PII",
                    "start_ms": 1200,
                    "end_ms": 2400,
                    "replacement_token": "[REDACTED_DOB]",
                    "detector_confidence": 0.98,
                }
            ],
        },
        headers=editor_hdrs,
    )
    assert resp.status_code == 201
    body = resp.json()
    preview = body["redacted_preview"]
    assert "4532-0151-1283-0366" not in preview
    assert "123-45-6789" not in preview
    assert "4481" not in preview
    assert "MRN-AB123456" not in preview
    assert "alice@example.com" not in preview
    assert "[REDACTED_PAN]" in preview
    assert "[REDACTED_SSN]" in preview
    assert "[REDACTED_DTMF]" in preview
    assert "[REDACTED_MRN]" in preview
    assert "[REDACTED_EMAIL]" in preview
    assert body["redacted_span_count"] >= 6
    assert len(body["compliance_seal_sha256"]) == 64
    assert TEST_SEAL_SECRET not in resp.text
    assert body["server_latency_ms"] >= 0.0

    # Fetch and verify cryptographic seal
    fetched = client.get(
        f"{API_BASE_PATH}/recordings/{body['id']}",
        headers=_auth_headers("tenant-alpha", "viewer-1", ["viewer"]),
    )
    assert fetched.status_code == 200
    assert fetched.json()["seal_verified"] is True


def test_r27_f05_optimistic_locking_legal_hold_cascade_delete_and_tenant_isolation(
    tmp_path: Path,
) -> None:
    client, _ = _make_client(tmp_path)
    alpha_admin = _auth_headers("tenant-alpha", "admin-a", ["admin"])
    beta_admin = _auth_headers("tenant-beta", "admin-b", ["admin"])

    created = client.post(
        f"{API_BASE_PATH}/recordings",
        json={
            "call_session_id": "call-lock-003",
            "title": "Legal Hold Call",
            "storage_uri": "gs://live-call-vault/call-lock-003.opus",
            "legal_hold": True,
            "transcript_sample": "SSN 987-65-4321",
        },
        headers=alpha_admin,
    )
    assert created.status_code == 201
    rec_id = created.json()["id"]

    # Cross-tenant isolation: tenant-beta cannot see tenant-alpha recording
    cross = client.get(f"{API_BASE_PATH}/recordings/{rec_id}", headers=beta_admin)
    assert cross.status_code == 404

    # Optimistic locking: wrong expected_version must return 409
    stale = client.patch(
        f"{API_BASE_PATH}/recordings/{rec_id}",
        json={"expected_version": 99, "title": "Stale Update"},
        headers=alpha_admin,
    )
    assert stale.status_code == 409

    # Legal hold blocks deletion with 409
    blocked_delete = client.delete(
        f"{API_BASE_PATH}/recordings/{rec_id}", headers=alpha_admin
    )
    assert blocked_delete.status_code == 409

    # Release legal hold with correct version=1 -> version becomes 2
    released = client.patch(
        f"{API_BASE_PATH}/recordings/{rec_id}",
        json={"expected_version": 1, "legal_hold": False, "title": "Released Call"},
        headers=alpha_admin,
    )
    assert released.status_code == 200
    assert released.json()["version"] == 2
    assert released.json()["legal_hold"] is False

    # Delete succeeds and cascades to redaction segments with zero resurrection
    deleted = client.delete(f"{API_BASE_PATH}/recordings/{rec_id}", headers=alpha_admin)
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True

    after_delete = client.get(
        f"{API_BASE_PATH}/recordings/{rec_id}", headers=alpha_admin
    )
    assert after_delete.status_code == 404
    from typing import Any, cast

    app_any = cast(Any, client.app)
    assert (
        app_any.state.service.repo.count_redaction_segments("tenant-alpha", rec_id) == 0
    )

    # Usage ledger retains immutable audit trail
    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=alpha_admin)
    assert ledger.status_code == 200
    actions = [entry["action"] for entry in ledger.json()["entries"]]
    assert {"CREATE_RECORDING", "UPDATE_RECORDING", "DELETE_RECORDING"}.issubset(
        set(actions)
    )


def test_r27_f05_per_tenant_degraded_mode_and_ui_states(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    alpha_admin = _auth_headers("tenant-alpha", "admin-a", ["admin"])
    beta_viewer = _auth_headers("tenant-beta", "viewer-b", ["viewer"])

    # Enable degraded mode ONLY for tenant-alpha
    toggle = client.post(
        f"{API_BASE_PATH}/degraded-mode?enabled=true", headers=alpha_admin
    )
    assert toggle.status_code == 200
    assert toggle.json()["degraded_mode"] is True

    # tenant-beta remains unaffected
    beta_health = client.get(f"{API_BASE_PATH}/health", headers=beta_viewer)
    assert beta_health.status_code == 200
    assert beta_health.json()["status"] == "healthy"
    assert beta_health.json()["degraded_fallback_used"] is False

    # tenant-alpha reports degraded
    alpha_health = client.get(f"{API_BASE_PATH}/health", headers=alpha_admin)
    assert alpha_health.status_code == 200
    assert alpha_health.json()["status"] == "degraded"
    assert alpha_health.json()["degraded_fallback_used"] is True

    # Accessible ARIA UI covers all 5 states
    for state in ("loading", "empty", "error", "active", "degraded"):
        ui_resp = client.get(
            f"{UI_BASE_PATH}?state_override={state}", headers=alpha_admin
        )
        assert ui_resp.status_code == 200
        assert f'data-ui-state="{state}"' in ui_resp.text
        assert "aria-live=" in ui_resp.text


@pytest.mark.parametrize("bad_uri", ["http://insecure/a.wav", "file:///etc/passwd"])
def test_r27_f05_rejects_invalid_storage_uri(tmp_path: Path, bad_uri: str) -> None:
    client, _ = _make_client(tmp_path)
    editor_hdrs = _auth_headers("tenant-alpha", "editor-1", ["editor"])
    resp = client.post(
        f"{API_BASE_PATH}/recordings",
        json={
            "call_session_id": "call-bad-uri",
            "title": "Bad Storage URI",
            "storage_uri": bad_uri,
        },
        headers=editor_hdrs,
    )
    assert resp.status_code == 422


def test_r27_f05_cloudevent_sse_crud_ui_and_fail_closed_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from core.auth.env_config import ConfigValidationError

    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=TEST_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_call_recording_app(db_path=tmp_path / "fail.sqlite3", auth_guard=guard)

    client, _ = _make_client(tmp_path)
    editor_hdrs = _auth_headers("tenant-alpha", "editor-1", ["editor"])
    created = client.post(
        f"{API_BASE_PATH}/recordings",
        json={
            "call_session_id": "call-ce-005",
            "title": "CloudEvent Seal Test",
            "storage_uri": "vault://recordings/ce-005.opus",
        },
        headers=editor_hdrs,
    )
    assert created.status_code == 201
    ce = created.json()["cloudevent"]
    assert ce["specversion"] == "1.0"
    assert ce["type"] == "com.sonora.r27.call_recording_redaction_compliance.v1"

    # SSE stream requires auth and emits text/event-stream
    assert client.get(f"{API_BASE_PATH}/stream").status_code == 401
    sse = client.get(f"{API_BASE_PATH}/stream", headers=editor_hdrs)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers["content-type"]
    assert "com.sonora.r27.call_recording_redaction_compliance.v1" in sse.text

    # Interactive CRUD UI includes form controls and authenticated fetch()
    ui = client.get(UI_BASE_PATH, headers=editor_hdrs)
    assert ui.status_code == 200
    assert 'id="f05-create-form"' in ui.text
    assert 'id="f05-update-form"' in ui.text
    assert "fetch(" in ui.text
