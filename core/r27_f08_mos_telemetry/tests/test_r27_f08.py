"""Positive and negative production tests for R27-F08 Real-Time MOS/Jitter Telemetry R07."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, mint_hmac_token
from core.r27_f08_mos_telemetry import (
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    UI_BASE_PATH,
    MosTelemetryService,
    compute_e_model_mos,
    create_mos_telemetry_app,
)

TEST_AUTH_SECRET = "test-f08-auth-signing-secret-32-bytes"
TEST_SEAL_SECRET = "test-f08-telemetry-hmac-seal-secret-32b"


def _make_client(tmp_path: Path) -> tuple[TestClient, LiveCallAuthGuard]:
    guard = LiveCallAuthGuard(signing_secret=TEST_AUTH_SECRET)
    app = create_mos_telemetry_app(
        db_path=tmp_path / "r27_f08.sqlite3",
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


def test_r27_f08_fail_closed_auth_and_header_spoofing_rejected(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)

    # Unauthenticated request must fail closed with 401
    resp = client.get(f"{API_BASE_PATH}/sessions")
    assert resp.status_code == 401

    # Raw spoofed identity/role/permission headers without real credentials must fail closed
    spoofed = client.get(
        f"{API_BASE_PATH}/sessions",
        headers={
            "X-Tenant-Id": "tenant-alpha",
            "X-Actor-Id": "spoofed-admin",
            f"X-Actor-{'Roles'}": "admin,owner",
            f"X-Actor-{'Permissions'}": "telemetry:admin,telemetry:write",
        },
    )
    assert spoofed.status_code == 401

    # Valid token with contradictory X-Tenant-Id header must return 403
    mismatch = client.get(
        f"{API_BASE_PATH}/sessions",
        headers={
            **_auth_headers("tenant-alpha", "user-1", ["viewer"]),
            "X-Tenant-Id": "tenant-beta",
        },
    )
    assert mismatch.status_code == 403


def test_r27_f08_rbac_viewer_cannot_mutate_and_editor_cannot_delete(
    tmp_path: Path,
) -> None:
    client, _ = _make_client(tmp_path)
    viewer_hdrs = _auth_headers("tenant-alpha", "viewer-1", ["viewer"])
    editor_hdrs = _auth_headers("tenant-alpha", "editor-1", ["editor"])

    create_payload = {
        "call_session_id": "call-mos-001",
        "codec": "opus",
        "rtt_ms": 30.0,
        "jitter_ms": 5.0,
        "packet_loss_pct": 0.0,
    }

    # Viewer forbidden on POST /sessions
    denied_create = client.post(
        f"{API_BASE_PATH}/sessions", json=create_payload, headers=viewer_hdrs
    )
    assert denied_create.status_code == 403

    # Editor allowed on POST /sessions
    created = client.post(
        f"{API_BASE_PATH}/sessions", json=create_payload, headers=editor_hdrs
    )
    assert created.status_code == 201
    session_id = created.json()["id"]

    # Viewer forbidden on PATCH /sessions/{id}
    denied_patch = client.patch(
        f"{API_BASE_PATH}/sessions/{session_id}",
        json={
            "expected_version": 1,
            "rtt_ms": 40.0,
            "jitter_ms": 6.0,
            "packet_loss_pct": 0.2,
        },
        headers=viewer_hdrs,
    )
    assert denied_patch.status_code == 403

    # Editor forbidden on DELETE /sessions/{id} and POST /degraded-mode (require admin)
    denied_delete = client.delete(
        f"{API_BASE_PATH}/sessions/{session_id}", headers=editor_hdrs
    )
    assert denied_delete.status_code == 403

    denied_degraded = client.post(
        f"{API_BASE_PATH}/degraded-mode?enabled=true", headers=editor_hdrs
    )
    assert denied_degraded.status_code == 403


def test_r27_f08_deterministic_e_model_mos_and_critical_anomaly_detection(
    tmp_path: Path,
) -> None:
    # Deterministic pure-function verification across healthy, warning, critical, and bounds
    r_good, mos_good, state_good = compute_e_model_mos(30.0, 5.0, 0.0)
    assert compute_e_model_mos(30.0, 5.0, 0.0) == (r_good, mos_good, state_good)
    assert 85.0 <= r_good <= 100.0
    assert 4.2 <= mos_good <= 4.5
    assert state_good == "healthy"

    r_warn, mos_warn, state_warn = compute_e_model_mos(260.0, 35.0, 2.0)
    assert 1.0 <= mos_warn <= 4.5
    assert r_warn < r_good
    assert state_warn == "warning"

    r_crit, mos_crit, state_crit = compute_e_model_mos(480.0, 85.0, 9.5)
    assert 1.0 <= mos_crit < 3.0
    assert r_crit < r_warn
    assert state_crit == "critical"

    r_floor, mos_floor, state_floor = compute_e_model_mos(5000.0, 1000.0, 100.0)
    assert r_floor == 0.0
    assert mos_floor == 1.0
    assert state_floor == "critical"

    # End-to-end API verification: healthy creation -> critical anomaly ingestion + HMAC seal
    client, _ = _make_client(tmp_path)
    editor_hdrs = _auth_headers("tenant-alpha", "editor-1", ["editor"])
    viewer_hdrs = _auth_headers("tenant-alpha", "viewer-1", ["viewer"])

    created = client.post(
        f"{API_BASE_PATH}/sessions",
        json={
            "call_session_id": "call-mos-002",
            "codec": "opus",
            "rtt_ms": 28.0,
            "jitter_ms": 4.0,
            "packet_loss_pct": 0.0,
        },
        headers=editor_hdrs,
    )
    assert created.status_code == 201
    body = created.json()
    assert body["anomaly_state"] == "healthy"
    assert 1.0 <= body["latest_mos"] <= 4.5
    assert len(body["telemetry_seal_sha256"]) == 64
    assert TEST_SEAL_SECRET not in created.text
    assert body["server_latency_ms"] >= 0.0

    # Ingest severe network impairment sample -> critical anomaly
    degraded_sample = client.patch(
        f"{API_BASE_PATH}/sessions/{body['id']}",
        json={
            "expected_version": 1,
            "rtt_ms": 520.0,
            "jitter_ms": 95.0,
            "packet_loss_pct": 12.0,
        },
        headers=editor_hdrs,
    )
    assert degraded_sample.status_code == 200
    updated = degraded_sample.json()
    assert updated["version"] == 2
    assert updated["sample_count"] == 2
    assert updated["anomaly_state"] == "critical"
    assert updated["latest_mos"] < 3.0
    assert updated["telemetry_seal_sha256"] != body["telemetry_seal_sha256"]
    assert TEST_SEAL_SECRET not in degraded_sample.text

    # Fetch and verify cryptographic HMAC-SHA256 seal
    fetched = client.get(
        f"{API_BASE_PATH}/sessions/{body['id']}",
        headers=viewer_hdrs,
    )
    assert fetched.status_code == 200
    assert fetched.json()["seal_verified"] is True
    assert len(fetched.json()["samples"]) == 2


def test_r27_f08_optimistic_locking_cascade_delete_idor_and_immutable_ledger(
    tmp_path: Path,
) -> None:
    client, _ = _make_client(tmp_path)
    alpha_admin = _auth_headers("tenant-alpha", "admin-a", ["admin"])
    beta_admin = _auth_headers("tenant-beta", "admin-b", ["admin"])

    created = client.post(
        f"{API_BASE_PATH}/sessions",
        json={
            "call_session_id": "call-lock-003",
            "codec": "g722",
            "rtt_ms": 40.0,
            "jitter_ms": 8.0,
            "packet_loss_pct": 0.5,
        },
        headers=alpha_admin,
    )
    assert created.status_code == 201
    session_id = created.json()["id"]

    # Cross-tenant IDOR isolation: tenant-beta receives 404 on GET/PATCH/DELETE
    assert (
        client.get(
            f"{API_BASE_PATH}/sessions/{session_id}", headers=beta_admin
        ).status_code
        == 404
    )
    assert (
        client.patch(
            f"{API_BASE_PATH}/sessions/{session_id}",
            json={
                "expected_version": 1,
                "rtt_ms": 50.0,
                "jitter_ms": 10.0,
                "packet_loss_pct": 1.0,
            },
            headers=beta_admin,
        ).status_code
        == 404
    )
    assert (
        client.delete(
            f"{API_BASE_PATH}/sessions/{session_id}", headers=beta_admin
        ).status_code
        == 404
    )

    # Optimistic locking: wrong expected_version must return 409
    stale = client.patch(
        f"{API_BASE_PATH}/sessions/{session_id}",
        json={
            "expected_version": 99,
            "rtt_ms": 55.0,
            "jitter_ms": 12.0,
            "packet_loss_pct": 1.0,
        },
        headers=alpha_admin,
    )
    assert stale.status_code == 409

    # Valid version=1 succeeds -> version becomes 2
    ingested = client.patch(
        f"{API_BASE_PATH}/sessions/{session_id}",
        json={
            "expected_version": 1,
            "rtt_ms": 60.0,
            "jitter_ms": 10.0,
            "packet_loss_pct": 0.5,
        },
        headers=alpha_admin,
    )
    assert ingested.status_code == 200
    assert ingested.json()["version"] == 2

    # Delete succeeds, cascades to samples, and never resurrects
    deleted = client.delete(
        f"{API_BASE_PATH}/sessions/{session_id}", headers=alpha_admin
    )
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True

    after_delete = client.get(
        f"{API_BASE_PATH}/sessions/{session_id}", headers=alpha_admin
    )
    assert after_delete.status_code == 404

    app_any = cast(Any, client.app)
    assert app_any.state.service.repo.count_samples("tenant-alpha", session_id) == 0

    # Usage ledger retains immutable audit trail
    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=alpha_admin)
    assert ledger.status_code == 200
    actions = {entry["action"] for entry in ledger.json()["entries"]}
    assert {"CREATE_SESSION", "INGEST_SAMPLE", "DELETE_SESSION"}.issubset(actions)


def test_r27_f08_per_tenant_degraded_mode_and_all_ui_states(tmp_path: Path) -> None:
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
        if state == "error":
            assert 'role="alert"' in ui_resp.text
        else:
            assert 'role="status"' in ui_resp.text


@pytest.mark.parametrize(
    "bad_metrics",
    [
        {"rtt_ms": 20.0, "jitter_ms": -1.5, "packet_loss_pct": 0.0},
        {"rtt_ms": -5.0, "jitter_ms": 2.0, "packet_loss_pct": 0.0},
        {"rtt_ms": 20.0, "jitter_ms": 2.0, "packet_loss_pct": 100.1},
        {"rtt_ms": 20.0, "jitter_ms": 2.0, "packet_loss_pct": -0.5},
    ],
)
def test_r27_f08_rejects_invalid_telemetry_metrics_422(
    tmp_path: Path, bad_metrics: dict[str, float]
) -> None:
    client, _ = _make_client(tmp_path)
    editor_hdrs = _auth_headers("tenant-alpha", "editor-1", ["editor"])

    # Invalid metrics on session creation -> 422
    resp_create = client.post(
        f"{API_BASE_PATH}/sessions",
        json={
            "call_session_id": "call-invalid-metrics",
            "codec": "opus",
            **bad_metrics,
        },
        headers=editor_hdrs,
    )
    assert resp_create.status_code == 422

    # Create valid session, then reject invalid metrics on PATCH ingest -> 422
    valid = client.post(
        f"{API_BASE_PATH}/sessions",
        json={"call_session_id": "call-valid-for-patch", "codec": "opus"},
        headers=editor_hdrs,
    )
    assert valid.status_code == 201
    session_id = valid.json()["id"]

    resp_patch = client.patch(
        f"{API_BASE_PATH}/sessions/{session_id}",
        json={"expected_version": 1, **bad_metrics},
        headers=editor_hdrs,
    )
    assert resp_patch.status_code == 422


def test_r27_f08_cloudevent_sse_crud_ui_and_fail_closed_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Fail-closed when LIVE_CALL_SEAL_SECRET is missing or too short
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    with pytest.raises(ConfigValidationError):
        MosTelemetryService(db_path=tmp_path / "missing_secret.sqlite3")

    with pytest.raises(ConfigValidationError):
        create_mos_telemetry_app(
            db_path=tmp_path / "short_secret.sqlite3",
            auth_guard=LiveCallAuthGuard(signing_secret=TEST_AUTH_SECRET),
            seal_secret="too-short-secret",
        )

    client, _ = _make_client(tmp_path)
    viewer_hdrs = _auth_headers("tenant-alpha", "viewer-1", ["viewer"])
    admin_hdrs = _auth_headers("tenant-alpha", "admin-1", ["admin"])

    # CloudEvents 1.0 envelope on create
    created = client.post(
        f"{API_BASE_PATH}/sessions",
        json={
            "call_session_id": "call-ce-001",
            "codec": "opus",
            "rtt_ms": 22.0,
            "jitter_ms": 3.0,
            "packet_loss_pct": 0.0,
        },
        headers=admin_hdrs,
    )
    assert created.status_code == 201
    created_body = created.json()
    session_id = created_body["id"]
    create_ce = created_body["cloudevent"]
    assert create_ce["specversion"] == "1.0"
    assert create_ce["type"] == CLOUDEVENT_TYPE
    assert create_ce["source"] == API_BASE_PATH
    assert create_ce["subject"] == session_id
    assert create_ce["tenantid"] == "tenant-alpha"
    assert create_ce["datacontenttype"] == "application/json"
    assert create_ce["data"]["action"] == "CREATE_SESSION"

    # CloudEvents 1.0 envelope on update
    updated = client.patch(
        f"{API_BASE_PATH}/sessions/{session_id}",
        json={
            "expected_version": 1,
            "rtt_ms": 35.0,
            "jitter_ms": 6.0,
            "packet_loss_pct": 0.4,
        },
        headers=admin_hdrs,
    )
    assert updated.status_code == 200
    update_ce = updated.json()["cloudevent"]
    assert update_ce["specversion"] == "1.0"
    assert update_ce["type"] == CLOUDEVENT_TYPE
    assert update_ce["subject"] == session_id
    assert update_ce["tenantid"] == "tenant-alpha"
    assert update_ce["data"]["action"] == "INGEST_SAMPLE"

    # CloudEvents 1.0 envelope on degraded-mode toggle
    degraded = client.post(
        f"{API_BASE_PATH}/degraded-mode?enabled=true", headers=admin_hdrs
    )
    assert degraded.status_code == 200
    degraded_ce = degraded.json()["cloudevent"]
    assert degraded_ce["specversion"] == "1.0"
    assert degraded_ce["type"] == CLOUDEVENT_TYPE
    assert degraded_ce["tenantid"] == "tenant-alpha"
    assert degraded_ce["data"]["action"] == "TOGGLE_DEGRADED_MODE"
    assert degraded_ce["data"]["degraded_mode"] is True

    # Authenticated SSE /stream endpoint: 401 unauthenticated, 200 text/event-stream authenticated
    unauth_sse = client.get(f"{API_BASE_PATH}/stream")
    assert unauth_sse.status_code == 401

    auth_sse = client.get(f"{API_BASE_PATH}/stream", headers=viewer_hdrs)
    assert auth_sse.status_code == 200
    assert auth_sse.headers["content-type"].startswith("text/event-stream")
    assert auth_sse.headers.get("cache-control") == "no-store"
    data_lines = [
        line.removeprefix("data: ").strip()
        for line in auth_sse.text.splitlines()
        if line.startswith("data: ")
    ]
    assert len(data_lines) == 1
    sse_event = json.loads(data_lines[0])
    assert sse_event["specversion"] == "1.0"
    assert sse_event["type"] == CLOUDEVENT_TYPE
    assert sse_event["tenantid"] == "tenant-alpha"
    assert sse_event["data"]["session_count"] == 1

    # Interactive CRUD forms + authenticated fetch() in /ui/r27-f08
    ui_resp = client.get(UI_BASE_PATH, headers=viewer_hdrs)
    assert ui_resp.status_code == 200
    assert "<form" in ui_resp.text
    assert "fetch(" in ui_resp.text
    assert API_BASE_PATH in ui_resp.text
    assert 'id="f08-create-form"' in ui_resp.text
    assert 'id="f08-update-form"' in ui_resp.text
    assert 'id="f08-delete-form"' in ui_resp.text
    assert 'id="f08-degraded-form"' in ui_resp.text
