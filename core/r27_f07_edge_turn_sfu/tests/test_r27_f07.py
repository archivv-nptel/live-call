"""Positive and negative production tests for R27-F07 Multi-Region Edge TURN/SFU Routing."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, cast

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, mint_hmac_token
from core.r27_f07_edge_turn_sfu import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_edge_routing_app,
)
from core.r27_f07_edge_turn_sfu.service import CLOUDEVENT_TYPE

TEST_AUTH_SECRET = "test-f07-auth-signing-secret-32-bytes"
TEST_SEAL_SECRET = "test-f07-edge-routing-seal-secret-32-bytes"


def _make_client(tmp_path: Path) -> tuple[TestClient, LiveCallAuthGuard]:
    guard = LiveCallAuthGuard(signing_secret=TEST_AUTH_SECRET)
    app = create_edge_routing_app(
        db_path=tmp_path / "r27_f07.sqlite3",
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


def test_r27_f07_fail_closed_auth_and_header_spoofing_rejected(
    tmp_path: Path,
) -> None:
    client, _ = _make_client(tmp_path)

    # Unauthenticated request must fail closed with 401
    resp = client.get(f"{API_BASE_PATH}/nodes")
    assert resp.status_code == 401

    # Raw spoofed identity/role/permission headers without real credentials must fail closed
    spoofed = client.get(
        f"{API_BASE_PATH}/nodes",
        headers={
            "X-Tenant-Id": "tenant-alpha",
            "X-Actor-Id": "spoofed-admin",
            f"X-Actor-{'Roles'}": "admin,owner",
            f"X-Actor-{'Permissions'}": "edge:write,edge:delete",
        },
    )
    assert spoofed.status_code == 401

    # Valid token with contradictory X-Tenant-Id header must return 403
    mismatch = client.get(
        f"{API_BASE_PATH}/nodes",
        headers={
            **_auth_headers("tenant-alpha", "user-1", ["viewer"]),
            "X-Tenant-Id": "tenant-beta",
        },
    )
    assert mismatch.status_code == 403


def test_r27_f07_rbac_viewer_editor_admin_enforcement(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    viewer_hdrs = _auth_headers("tenant-alpha", "viewer-1", ["viewer"])
    editor_hdrs = _auth_headers("tenant-alpha", "editor-1", ["editor"])

    node_payload = {
        "region": "us-east-1",
        "turn_uri": "turns:turn-us-east.edge.example.com:5349?transport=tcp",
        "sfu_uri": "wss://sfu-us-east.edge.example.com:443/rtc",
        "capacity_pct": 20.0,
        "rtt_ms": 18.5,
    }

    # Viewer forbidden on POST /nodes and POST /route
    assert (
        client.post(
            f"{API_BASE_PATH}/nodes", json=node_payload, headers=viewer_hdrs
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"{API_BASE_PATH}/route",
            json={"call_session_id": "call-rbac-1", "caller_region": "us-east-1"},
            headers=viewer_hdrs,
        ).status_code
        == 403
    )

    # Editor allowed on POST /nodes
    created = client.post(
        f"{API_BASE_PATH}/nodes", json=node_payload, headers=editor_hdrs
    )
    assert created.status_code == 201
    node_id = created.json()["id"]

    # Editor forbidden on DELETE /nodes/{id} and POST /degraded-mode (ADMIN only)
    assert (
        client.delete(
            f"{API_BASE_PATH}/nodes/{node_id}", headers=editor_hdrs
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode?enabled=true", headers=editor_hdrs
        ).status_code
        == 403
    )


@pytest.mark.parametrize(
    ("bad_turn_uri", "bad_sfu_uri"),
    [
        ("turn:127.0.0.1:3478", "wss://sfu.edge.example.com/rtc"),
        ("turns:[::1]:5349", "wss://sfu.edge.example.com/rtc"),
        ("turn:localhost:3478", "wss://sfu.edge.example.com/rtc"),
        ("turn:10.0.0.5:3478", "wss://sfu.edge.example.com/rtc"),
        ("turn:192.168.1.10:3478", "wss://sfu.edge.example.com/rtc"),
        ("turn:172.16.0.4:3478", "wss://sfu.edge.example.com/rtc"),
        ("turn:169.254.169.254:3478", "wss://sfu.edge.example.com/rtc"),
        ("turn:turn.edge.example.com:3478", "wss://169.254.169.254/latest/meta-data"),
        ("turn:turn.edge.example.com:3478", "wss://metadata.google.internal/compute"),
        ("http://turn.edge.example.com:3478", "wss://sfu.edge.example.com/rtc"),
        ("turn:turn.edge.example.com:3478", "ws://sfu.edge.example.com/rtc"),
    ],
)
def test_r27_f07_ssrf_uri_rejection(
    tmp_path: Path, bad_turn_uri: str, bad_sfu_uri: str
) -> None:
    client, _ = _make_client(tmp_path)
    editor_hdrs = _auth_headers("tenant-alpha", "editor-1", ["editor"])
    resp = client.post(
        f"{API_BASE_PATH}/nodes",
        json={
            "region": "eu-west-1",
            "turn_uri": bad_turn_uri,
            "sfu_uri": bad_sfu_uri,
            "capacity_pct": 15.0,
            "rtt_ms": 22.0,
        },
        headers=editor_hdrs,
    )
    assert resp.status_code == 422
    assert "SSRF_URI_REJECTED" in resp.json()["message"]


def test_r27_f07_cooldown_skip_routing_hmac_seal_and_no_secret_leak(
    tmp_path: Path,
) -> None:
    client, _ = _make_client(tmp_path)
    editor_hdrs = _auth_headers("tenant-alpha", "editor-1", ["editor"])
    viewer_hdrs = _auth_headers("tenant-alpha", "viewer-1", ["viewer"])

    # Node A has lowest RTT/capacity, but is in active circuit-breaker cooldown
    cooldown_node = client.post(
        f"{API_BASE_PATH}/nodes",
        json={
            "region": "us-east-1",
            "turn_uri": "turns:turn-a.edge.example.com:5349",
            "sfu_uri": "wss://sfu-a.edge.example.com/rtc",
            "capacity_pct": 5.0,
            "rtt_ms": 8.0,
            "cooldown_until_epoch": time.time() + 600.0,
        },
        headers=editor_hdrs,
    )
    assert cooldown_node.status_code == 201
    cooldown_id = cooldown_node.json()["id"]

    # Node B is healthy with lower weighted score (20*0.7 + 30*0.3 = 23.0)
    best_node = client.post(
        f"{API_BASE_PATH}/nodes",
        json={
            "region": "us-west-2",
            "turn_uri": "turns:turn-b.edge.example.com:5349",
            "sfu_uri": "wss://sfu-b.edge.example.com/rtc",
            "capacity_pct": 30.0,
            "rtt_ms": 20.0,
            "cooldown_until_epoch": 0.0,
        },
        headers=editor_hdrs,
    )
    assert best_node.status_code == 201
    best_id = best_node.json()["id"]

    # Node C is healthy with higher weighted score (50*0.7 + 60*0.3 = 53.0)
    slower_node = client.post(
        f"{API_BASE_PATH}/nodes",
        json={
            "region": "ap-south-1",
            "turn_uri": "turns:turn-c.edge.example.com:5349",
            "sfu_uri": "wss://sfu-c.edge.example.com/rtc",
            "capacity_pct": 60.0,
            "rtt_ms": 50.0,
            "cooldown_until_epoch": 0.0,
        },
        headers=editor_hdrs,
    )
    assert slower_node.status_code == 201

    # Verify GET /nodes/{id} checks cryptographic node seal
    fetched = client.get(f"{API_BASE_PATH}/nodes/{best_id}", headers=viewer_hdrs)
    assert fetched.status_code == 200
    assert fetched.json()["seal_verified"] is True
    assert TEST_SEAL_SECRET not in fetched.text

    # Select route: must skip Node A in cooldown and deterministically pick Node B
    route_resp = client.post(
        f"{API_BASE_PATH}/route",
        json={
            "call_session_id": "call-route-001",
            "caller_region": "us-east-1",
        },
        headers=editor_hdrs,
    )
    assert route_resp.status_code == 200
    decision = route_resp.json()
    assert decision["node_id"] == best_id
    assert cooldown_id in decision["skipped_cooldown_node_ids"]
    assert decision["route_score"] == pytest.approx(23.0)
    assert len(decision["route_attestation_sha256"]) == 64
    assert decision["server_latency_ms"] >= 0.0
    assert TEST_SEAL_SECRET not in route_resp.text

    app_any = cast(Any, client.app)
    assert app_any.state.service.verify_route_attestation(decision) is True


def test_r27_f07_idempotency_replay_and_conflict(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    editor_hdrs = _auth_headers("tenant-alpha", "editor-1", ["editor"])

    payload = {
        "region": "eu-central-1",
        "turn_uri": "turns:turn-eu.edge.example.com:5349",
        "sfu_uri": "wss://sfu-eu.edge.example.com/rtc",
        "capacity_pct": 25.0,
        "rtt_ms": 15.0,
    }
    first = client.post(
        f"{API_BASE_PATH}/nodes",
        json=payload,
        headers={**editor_hdrs, "Idempotency-Key": "idem-node-001"},
    )
    assert first.status_code == 201

    # Exact replay returns original node with X-Idempotent-Replay header
    replay = client.post(
        f"{API_BASE_PATH}/nodes",
        json=payload,
        headers={**editor_hdrs, "Idempotency-Key": "idem-node-001"},
    )
    assert replay.status_code == 201
    assert replay.headers.get("X-Idempotent-Replay") == "true"
    assert replay.json()["id"] == first.json()["id"]

    # Same key with modified payload must return 409 conflict
    conflict = client.post(
        f"{API_BASE_PATH}/nodes",
        json={**payload, "rtt_ms": 99.0},
        headers={**editor_hdrs, "Idempotency-Key": "idem-node-001"},
    )
    assert conflict.status_code == 409
    assert conflict.json()["code"] == "IDEMPOTENCY_KEY_CONFLICT"


def test_r27_f07_optimistic_locking_idor_cascade_delete_and_immutable_ledger(
    tmp_path: Path,
) -> None:
    client, _ = _make_client(tmp_path)
    alpha_admin = _auth_headers("tenant-alpha", "admin-a", ["admin"])
    beta_admin = _auth_headers("tenant-beta", "admin-b", ["admin"])

    created = client.post(
        f"{API_BASE_PATH}/nodes",
        json={
            "region": "us-east-1",
            "turn_uri": "turn:turn-lock.edge.example.com:3478",
            "sfu_uri": "wss://sfu-lock.edge.example.com/rtc",
            "capacity_pct": 12.0,
            "rtt_ms": 14.0,
        },
        headers=alpha_admin,
    )
    assert created.status_code == 201
    node_id = created.json()["id"]

    # Cross-tenant IDOR protection: tenant-beta cannot access tenant-alpha node
    assert (
        client.get(f"{API_BASE_PATH}/nodes/{node_id}", headers=beta_admin).status_code
        == 404
    )
    assert (
        client.delete(
            f"{API_BASE_PATH}/nodes/{node_id}", headers=beta_admin
        ).status_code
        == 404
    )

    # Create a route decision referencing this node to verify ON DELETE CASCADE
    routed = client.post(
        f"{API_BASE_PATH}/route",
        json={"call_session_id": "call-cascade-001", "caller_region": "us-east-1"},
        headers=alpha_admin,
    )
    assert routed.status_code == 200
    assert routed.json()["node_id"] == node_id

    app_any = cast(Any, client.app)
    assert (
        app_any.state.service.repo.count_route_decisions("tenant-alpha", node_id) == 1
    )

    # Optimistic locking: stale expected_version must fail with 409
    stale = client.patch(
        f"{API_BASE_PATH}/nodes/{node_id}",
        json={"expected_version": 99, "rtt_ms": 11.0},
        headers=alpha_admin,
    )
    assert stale.status_code == 409
    assert stale.json()["code"] == "OPTIMISTIC_LOCK_CONFLICT"

    # Valid PATCH with expected_version=1 increments to version=2
    updated = client.patch(
        f"{API_BASE_PATH}/nodes/{node_id}",
        json={"expected_version": 1, "rtt_ms": 11.0, "capacity_pct": 18.0},
        headers=alpha_admin,
    )
    assert updated.status_code == 200
    assert updated.json()["version"] == 2
    assert updated.json()["rtt_ms"] == pytest.approx(11.0)

    # Delete cascades to route decisions with zero resurrection
    deleted = client.delete(f"{API_BASE_PATH}/nodes/{node_id}", headers=alpha_admin)
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True

    assert (
        client.get(f"{API_BASE_PATH}/nodes/{node_id}", headers=alpha_admin).status_code
        == 404
    )
    assert (
        app_any.state.service.repo.count_route_decisions("tenant-alpha", node_id) == 0
    )

    # Immutable usage ledger retains full lifecycle audit trail
    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=alpha_admin)
    assert ledger.status_code == 200
    actions = {entry["action"] for entry in ledger.json()["entries"]}
    assert {
        "CREATE_EDGE_NODE",
        "SELECT_EDGE_ROUTE",
        "UPDATE_EDGE_NODE",
        "DELETE_EDGE_NODE",
    }.issubset(actions)


def test_r27_f07_per_tenant_degraded_mode_and_all_five_aria_ui_states(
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

    # tenant-beta remains completely healthy
    beta_health = client.get(f"{API_BASE_PATH}/health", headers=beta_viewer)
    assert beta_health.status_code == 200
    assert beta_health.json()["status"] == "healthy"
    assert beta_health.json()["degraded_fallback_used"] is False

    # tenant-alpha reports degraded
    alpha_health = client.get(f"{API_BASE_PATH}/health", headers=alpha_admin)
    assert alpha_health.status_code == 200
    assert alpha_health.json()["status"] == "degraded"
    assert alpha_health.json()["degraded_fallback_used"] is True

    # Accessible ARIA UI covers all 5 states with proper roles and aria-live
    for state in ("loading", "empty", "error", "active", "degraded"):
        ui_resp = client.get(
            f"{UI_BASE_PATH}?state_override={state}", headers=alpha_admin
        )
        assert ui_resp.status_code == 200
        assert f'data-ui-state="{state}"' in ui_resp.text
        assert "aria-live=" in ui_resp.text
        if state == "error":
            assert 'role="alert"' in ui_resp.text
        else:
            assert 'role="status"' in ui_resp.text


def test_r27_f07_cloudevent_sse_crud_ui_and_fail_closed_secret(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Fail-closed secret validation when env var is missing or secret is too short
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=TEST_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_edge_routing_app(
            db_path=tmp_path / "fail_closed_missing.sqlite3",
            auth_guard=guard,
        )
    with pytest.raises(ConfigValidationError):
        create_edge_routing_app(
            db_path=tmp_path / "fail_closed_short.sqlite3",
            auth_guard=guard,
            seal_secret="too-short-secret",
        )

    client, _ = _make_client(tmp_path)
    admin_hdrs = _auth_headers("tenant-alpha", "admin-ce", ["admin"])
    viewer_hdrs = _auth_headers("tenant-alpha", "viewer-ce", ["viewer"])

    # 2. CloudEvents 1.0 envelopes on create, route, update, and degraded-mode responses
    created = client.post(
        f"{API_BASE_PATH}/nodes",
        json={
            "region": "us-east-1",
            "turn_uri": "turns:turn-ce.edge.example.com:5349",
            "sfu_uri": "wss://sfu-ce.edge.example.com/rtc",
            "capacity_pct": 15.0,
            "rtt_ms": 12.0,
        },
        headers=admin_hdrs,
    )
    assert created.status_code == 201
    created_body = created.json()
    node_id = created_body["id"]
    for envelope in (created_body["cloudevent"],):
        assert envelope["specversion"] == "1.0"
        assert envelope["type"] == CLOUDEVENT_TYPE
        assert envelope["source"] == API_BASE_PATH
        assert envelope["tenantid"] == "tenant-alpha"
        assert envelope["datacontenttype"] == "application/json"

    routed = client.post(
        f"{API_BASE_PATH}/route",
        json={"call_session_id": "call-ce-001", "caller_region": "us-east-1"},
        headers=admin_hdrs,
    )
    assert routed.status_code == 200
    route_ce = routed.json()["cloudevent"]
    assert route_ce["specversion"] == "1.0"
    assert route_ce["type"] == CLOUDEVENT_TYPE
    assert route_ce["tenantid"] == "tenant-alpha"

    updated = client.patch(
        f"{API_BASE_PATH}/nodes/{node_id}",
        json={"expected_version": 1, "rtt_ms": 10.5},
        headers=admin_hdrs,
    )
    assert updated.status_code == 200
    update_ce = updated.json()["cloudevent"]
    assert update_ce["specversion"] == "1.0"
    assert update_ce["type"] == CLOUDEVENT_TYPE
    assert update_ce["tenantid"] == "tenant-alpha"

    degraded = client.post(
        f"{API_BASE_PATH}/degraded-mode?enabled=true",
        headers=admin_hdrs,
    )
    assert degraded.status_code == 200
    degraded_ce = degraded.json()["cloudevent"]
    assert degraded_ce["specversion"] == "1.0"
    assert degraded_ce["type"] == CLOUDEVENT_TYPE
    assert degraded_ce["tenantid"] == "tenant-alpha"

    # 3. Authenticated SSE /stream endpoint (401 unauth, 200 text/event-stream auth)
    unauth_stream = client.get(f"{API_BASE_PATH}/stream")
    assert unauth_stream.status_code == 401

    auth_stream = client.get(f"{API_BASE_PATH}/stream", headers=viewer_hdrs)
    assert auth_stream.status_code == 200
    assert auth_stream.headers["content-type"].startswith("text/event-stream")
    assert auth_stream.headers.get("cache-control") == "no-store"
    data_lines = [
        line[len("data: ") :]
        for line in auth_stream.text.splitlines()
        if line.startswith("data: ")
    ]
    assert data_lines
    stream_ce = json.loads(data_lines[0])
    assert stream_ce["specversion"] == "1.0"
    assert stream_ce["type"] == CLOUDEVENT_TYPE
    assert stream_ce["tenantid"] == "tenant-alpha"

    # 4. Interactive CRUD UI forms and authenticated fetch() wiring in /ui/r27-f07
    ui_resp = client.get(UI_BASE_PATH, headers=viewer_hdrs)
    assert ui_resp.status_code == 200
    assert "<form" in ui_resp.text
    assert "fetch(" in ui_resp.text
    assert API_BASE_PATH in ui_resp.text
    assert "r27-f07-create-node-form" in ui_resp.text
    assert "r27-f07-route-form" in ui_resp.text
    assert "r27-f07-update-node-form" in ui_resp.text
    assert "r27-f07-delete-node-form" in ui_resp.text
    assert "r27-f07-degraded-form" in ui_resp.text
