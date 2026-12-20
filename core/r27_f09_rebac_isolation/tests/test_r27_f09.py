"""Positive and negative production tests for R27-F09 R22 Authzed ReBAC & Tenant Isolation."""

from __future__ import annotations

from pathlib import Path
from typing import Any, cast

import pytest
from fastapi.testclient import TestClient

from core.auth.live_call_auth import LiveCallAuthGuard, mint_hmac_token
from core.r27_f09_rebac_isolation import API_BASE_PATH, UI_BASE_PATH, create_rebac_app

TEST_SECRET = "test-f09-auth-signing-secret-32-bytes"
TEST_SEAL_SECRET = "test-f09-rebac-hmac-seal-secret-32-bytes"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=TEST_SECRET)
    app = create_rebac_app(
        db_path=tmp_path / "r27_f09.sqlite3",
        auth_guard=guard,
        seal_secret=TEST_SEAL_SECRET,
    )
    return TestClient(app)


def _auth_headers(tenant_id: str, actor_id: str, roles: list[str]) -> dict[str, str]:
    token = mint_hmac_token(
        secret=TEST_SECRET,
        tenant_id=tenant_id,
        actor_id=actor_id,
        roles=roles,
    )
    return {"Authorization": f"Bearer {token}"}


def test_r27_f09_fail_closed_auth_and_spoofed_headers_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/policies").status_code == 401
    spoofed = client.get(
        f"{API_BASE_PATH}/policies",
        headers={
            "X-Tenant-Id": "tenant-a",
            "X-Actor-Id": "spoof",
            f"X-Actor-{'Roles'}": "admin,owner",
            f"X-Actor-{'Permissions'}": "*",
        },
    )
    assert spoofed.status_code == 401

    mismatch = client.get(
        f"{API_BASE_PATH}/policies",
        headers={
            **_auth_headers("tenant-a", "user-1", ["viewer"]),
            "X-Tenant-Id": "tenant-b",
        },
    )
    assert mismatch.status_code == 403


def test_r27_f09_kahn_dag_cycle_rejection_and_transitive_check(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    editor_hdrs = _auth_headers("tenant-a", "editor-1", ["editor"])
    viewer_hdrs = _auth_headers("tenant-a", "viewer-1", ["viewer"])

    # Viewer cannot create policy (403)
    denied = client.post(
        f"{API_BASE_PATH}/policies",
        json={"name": "Denied", "dag_nodes": ["viewer"]},
        headers=viewer_hdrs,
    )
    assert denied.status_code == 403

    # Cyclic DAG must be rejected with 400
    cyclic = client.post(
        f"{API_BASE_PATH}/policies",
        json={
            "name": "Cyclic Policy",
            "dag_nodes": ["owner", "editor", "viewer"],
            "dag_edges": [
                ["owner", "editor"],
                ["editor", "viewer"],
                ["viewer", "owner"],
            ],
        },
        headers=editor_hdrs,
    )
    assert cyclic.status_code == 400
    assert "REBAC_DAG_CYCLE" in cyclic.text

    # Valid DAG: owner -> editor -> viewer
    created = client.post(
        f"{API_BASE_PATH}/policies",
        json={
            "name": "Call Room Isolation",
            "dag_nodes": ["owner", "editor", "viewer"],
            "dag_edges": [["owner", "editor"], ["editor", "viewer"]],
            "tuples": [
                {
                    "resource_type": "call_room",
                    "resource_id": "room-42",
                    "relation": "owner",
                    "subject_id": "user-alice",
                }
            ],
        },
        headers=editor_hdrs,
    )
    assert created.status_code == 201
    body = created.json()
    assert len(body["policy_seal_sha256"]) == 64
    assert TEST_SEAL_SECRET not in created.text
    policy_id = body["id"]

    # Transitive ReBAC check: user-alice (owner) implies viewer on room-42
    allow_resp = client.post(
        f"{API_BASE_PATH}/check",
        json={
            "policy_id": policy_id,
            "resource_type": "call_room",
            "resource_id": "room-42",
            "relation": "viewer",
            "subject_id": "user-alice",
        },
        headers=viewer_hdrs,
    )
    assert allow_resp.status_code == 200
    assert allow_resp.json()["allowed"] is True

    # Unrelated user-bob is denied
    deny_resp = client.post(
        f"{API_BASE_PATH}/check",
        json={
            "policy_id": policy_id,
            "resource_type": "call_room",
            "resource_id": "room-42",
            "relation": "viewer",
            "subject_id": "user-bob",
        },
        headers=viewer_hdrs,
    )
    assert deny_resp.status_code == 200
    assert deny_resp.json()["allowed"] is False


def test_r27_f09_optimistic_lock_idor_cascade_delete_degraded_and_ui(
    tmp_path: Path,
) -> None:
    client = _make_client(tmp_path)
    alpha_admin = _auth_headers("tenant-alpha", "admin-a", ["admin"])
    beta_admin = _auth_headers("tenant-beta", "admin-b", ["admin"])

    created = client.post(
        f"{API_BASE_PATH}/policies",
        json={
            "name": "Alpha Isolation",
            "dag_nodes": ["admin", "viewer"],
            "dag_edges": [["admin", "viewer"]],
            "tuples": [
                {
                    "resource_type": "trunk",
                    "resource_id": "trk-1",
                    "relation": "admin",
                    "subject_id": "admin-a",
                }
            ],
        },
        headers=alpha_admin,
    )
    assert created.status_code == 201
    pid = created.json()["id"]

    # Cross-tenant IDOR returns 404
    assert (
        client.get(f"{API_BASE_PATH}/policies/{pid}", headers=beta_admin).status_code
        == 404
    )

    # Fetch verifies HMAC seal
    fetched = client.get(f"{API_BASE_PATH}/policies/{pid}", headers=alpha_admin)
    assert fetched.status_code == 200
    assert fetched.json()["seal_verified"] is True

    # Stale expected_version returns 409
    stale = client.patch(
        f"{API_BASE_PATH}/policies/{pid}",
        json={"expected_version": 9, "name": "Stale"},
        headers=alpha_admin,
    )
    assert stale.status_code == 409

    # Valid update increments version and advances ZedToken
    updated = client.patch(
        f"{API_BASE_PATH}/policies/{pid}",
        json={"expected_version": 1, "name": "Alpha Isolation v2"},
        headers=alpha_admin,
    )
    assert updated.status_code == 200
    assert updated.json()["version"] == 2
    assert updated.json()["zed_token"] != created.json()["zed_token"]

    # Per-tenant degraded mode isolation
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode?enabled=true", headers=alpha_admin
        ).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=alpha_admin).json()["status"]
        == "degraded"
    )
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=beta_admin).json()["status"]
        == "healthy"
    )

    # All 5 ARIA UI states render
    for state in ("loading", "empty", "error", "active", "degraded"):
        ui_resp = client.get(
            f"{UI_BASE_PATH}?state_override={state}", headers=alpha_admin
        )
        assert ui_resp.status_code == 200
        assert f'data-ui-state="{state}"' in ui_resp.text
        assert "aria-live=" in ui_resp.text

    # Delete cascades tuples with zero resurrection while ledger stays immutable
    assert (
        client.delete(
            f"{API_BASE_PATH}/policies/{pid}", headers=alpha_admin
        ).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/policies/{pid}", headers=alpha_admin).status_code
        == 404
    )
    app_any = cast(Any, client.app)
    assert app_any.state.service.repo.count_tuples("tenant-alpha", pid) == 0
    ledger_actions = {
        e["action"]
        for e in client.get(f"{API_BASE_PATH}/ledger", headers=alpha_admin).json()[
            "entries"
        ]
    }
    assert {
        "CREATE_REBAC_POLICY",
        "UPDATE_REBAC_POLICY",
        "DELETE_REBAC_POLICY",
    }.issubset(ledger_actions)


def test_r27_f09_cloudevent_sse_crud_ui_and_fail_closed_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from core.auth.env_config import ConfigValidationError

    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret="test-signing-secret-minimum-32-bytes!")
    with pytest.raises(ConfigValidationError):
        create_rebac_app(db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard)

    app = create_rebac_app(
        db_path=tmp_path / "sse_ui.sqlite3",
        auth_guard=guard,
        seal_secret="test-seal-secret-minimum-32-bytes!!",
    )
    client = TestClient(app)
    tok = mint_hmac_token(
        secret="test-signing-secret-minimum-32-bytes!",
        tenant_id="tenant-a",
        actor_id="editor-1",
        roles=["editor", "viewer"],
    )
    headers = {"Authorization": f"Bearer {tok}"}
    # Unauthenticated SSE rejected
    assert (
        client.get(
            "/api/v2/live_call/r22-authzed-rebac-tenant-isolation/stream"
        ).status_code
        == 401
    )
    # Authenticated SSE streams CloudEvent 1.0
    stream = client.get(
        "/api/v2/live_call/r22-authzed-rebac-tenant-isolation/stream", headers=headers
    )
    assert stream.status_code == 200
    assert "text/event-stream" in stream.headers.get("content-type", "")
    assert "specversion" in stream.text and "1.0" in stream.text
    # Interactive CRUD UI controls
    ui = client.get("/ui/r27-f09", headers=headers)
    assert ui.status_code == 200
    assert "<form" in ui.text and "fetch(" in ui.text
