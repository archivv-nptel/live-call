"""Positive and negative production tests for R27-F11 R07 Telemetry, Error & Usage Metering Hook."""

from __future__ import annotations

from pathlib import Path
from typing import Any, cast

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, mint_hmac_token
from core.r27_f11_telemetry_metering import (
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    UI_BASE_PATH,
    create_telemetry_metering_app,
)

TEST_AUTH_SECRET = "test-f11-auth-signing-secret-32-bytes!"
TEST_SEAL_SECRET = "test-f11-telemetry-seal-secret-32-bytes"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=TEST_AUTH_SECRET)
    app = create_telemetry_metering_app(
        db_path=tmp_path / "r27_f11.sqlite3",
        auth_guard=guard,
        seal_secret=TEST_SEAL_SECRET,
    )
    return TestClient(app)


def _auth_headers(tenant_id: str, actor_id: str, roles: list[str]) -> dict[str, str]:
    token = mint_hmac_token(
        secret=TEST_AUTH_SECRET,
        tenant_id=tenant_id,
        actor_id=actor_id,
        roles=roles,
    )
    return {"Authorization": f"Bearer {token}"}


def test_r27_f11_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=TEST_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_telemetry_metering_app(
            db_path=tmp_path / "missing_secret.sqlite3",
            auth_guard=guard,
        )


def test_r27_f11_unauthenticated_and_spoofed_headers_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)

    for path in (
        f"{API_BASE_PATH}/health",
        f"{API_BASE_PATH}/stream",
        f"{API_BASE_PATH}/windows",
        f"{API_BASE_PATH}/windows/slo-unknown",
        f"{API_BASE_PATH}/ledger",
        UI_BASE_PATH,
    ):
        resp = client.get(path)
        assert resp.status_code == 401
        assert resp.headers.get("cache-control") == "no-store"

    assert (
        client.post(f"{API_BASE_PATH}/windows", json={"name": "unauth"}).status_code
        == 401
    )

    spoofed = client.get(
        f"{API_BASE_PATH}/windows",
        headers={
            "X-Tenant-Id": "tenant-a",
            "X-Actor-Id": "spoof",
            f"X-Actor-{'Roles'}": "admin,owner",
            f"X-Actor-{'Permissions'}": "*",
        },
    )
    assert spoofed.status_code == 401

    mismatch = client.get(
        f"{API_BASE_PATH}/windows",
        headers={
            **_auth_headers("tenant-a", "user-1", ["viewer"]),
            "X-Tenant-Id": "tenant-b",
        },
    )
    assert mismatch.status_code == 403

    # Viewer cannot create or delete SLO windows
    viewer_hdrs = _auth_headers("tenant-a", "viewer-1", ["viewer"])
    assert (
        client.post(
            f"{API_BASE_PATH}/windows",
            json={"name": "Viewer Denied"},
            headers=viewer_hdrs,
        ).status_code
        == 403
    )


def test_r27_f11_crud_idempotency_optimistic_lock_cascade_delete_and_ledger(
    tmp_path: Path,
) -> None:
    client = _make_client(tmp_path)
    admin_hdrs = _auth_headers("tenant-alpha", "admin-a", ["admin"])
    idem_hdrs = {**admin_hdrs, "Idempotency-Key": "create-slo-key-001"}

    created = client.post(
        f"{API_BASE_PATH}/windows",
        json={
            "name": "SIP Signaling SLO",
            "sample_rate_pct": 10.0,
            "latency_threshold_ms": 250.0,
            "cost_anomaly_multiplier": 2.5,
        },
        headers=idem_hdrs,
    )
    assert created.status_code == 201
    assert created.headers.get("cache-control") == "no-store"
    body = created.json()
    assert len(body["hmac_seal"]) == 64
    assert body["seal_verified"] is True
    assert TEST_SEAL_SECRET not in created.text
    assert body["cloudevent"]["specversion"] == "1.0"
    assert body["cloudevent"]["type"] == CLOUDEVENT_TYPE
    wid = body["id"]

    # Idempotency-Key replay returns exact same window ID without creating duplicate
    replayed = client.post(
        f"{API_BASE_PATH}/windows",
        json={
            "name": "SIP Signaling SLO",
            "sample_rate_pct": 10.0,
            "latency_threshold_ms": 250.0,
            "cost_anomaly_multiplier": 2.5,
        },
        headers=idem_hdrs,
    )
    assert replayed.status_code == 201
    assert replayed.headers.get("idempotency-replayed") == "true"
    assert replayed.json()["id"] == wid

    listed = client.get(f"{API_BASE_PATH}/windows", headers=admin_hdrs)
    assert listed.status_code == 200
    assert listed.json()["count"] == 1
    assert listed.json()["feature_id"] == FEATURE_ID

    fetched = client.get(f"{API_BASE_PATH}/windows/{wid}", headers=admin_hdrs)
    assert fetched.status_code == 200
    assert fetched.json()["seal_verified"] is True

    # Stale expected_version returns 409
    stale = client.patch(
        f"{API_BASE_PATH}/windows/{wid}",
        json={"expected_version": 9, "name": "Stale Update"},
        headers=admin_hdrs,
    )
    assert stale.status_code == 409

    # Valid update increments version and recomputes HMAC seal
    updated = client.patch(
        f"{API_BASE_PATH}/windows/{wid}",
        json={
            "expected_version": 1,
            "name": "SIP Signaling SLO v2",
            "latency_threshold_ms": 300.0,
        },
        headers=admin_hdrs,
    )
    assert updated.status_code == 200
    assert updated.json()["version"] == 2
    assert updated.json()["seal_verified"] is True
    assert updated.json()["hmac_seal"] != body["hmac_seal"]

    # Attach a span so cascading delete is verified
    span_resp = client.post(
        f"{API_BASE_PATH}/windows/{wid}/spans",
        json={
            "trace_id": "trace-cascade-1",
            "span_name": "sip.invite",
            "duration_ms": 420.0,
            "is_error": True,
            "cost_microusd": 1200,
        },
        headers=admin_hdrs,
    )
    assert span_resp.status_code == 201

    # Delete cascades spans with zero resurrection while immutable ledger remains
    deleted = client.delete(f"{API_BASE_PATH}/windows/{wid}", headers=admin_hdrs)
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True

    assert (
        client.get(f"{API_BASE_PATH}/windows/{wid}", headers=admin_hdrs).status_code
        == 404
    )
    assert (
        client.get(
            f"{API_BASE_PATH}/windows/{wid}/spans", headers=admin_hdrs
        ).status_code
        == 404
    )
    app_any = cast(Any, client.app)
    assert app_any.state.service.repo.count_spans("tenant-alpha", wid) == 0

    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=admin_hdrs)
    assert ledger.status_code == 200
    event_types = {entry["event_type"] for entry in ledger.json()["entries"]}
    assert {
        "CREATE_SLO_WINDOW",
        "UPDATE_SLO_WINDOW",
        "RECORD_TELEMETRY_SPAN",
        "DELETE_SLO_WINDOW",
    }.issubset(event_types)


def test_r27_f11_adaptive_head_and_tail_sampling(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    editor_hdrs = _auth_headers("tenant-sample", "editor-1", ["editor"])

    # Window with 0% head sample rate to prove 100% tail preservation of anomalies
    zero_head = client.post(
        f"{API_BASE_PATH}/windows",
        json={
            "name": "Zero Head Tail Guarantee",
            "sample_rate_pct": 0.0,
            "latency_threshold_ms": 200.0,
            "cost_anomaly_multiplier": 3.0,
        },
        headers=editor_hdrs,
    )
    assert zero_head.status_code == 201
    wid = zero_head.json()["id"]

    # 1. Normal healthy span -> head_dropped
    normal = client.post(
        f"{API_BASE_PATH}/windows/{wid}/spans",
        json={
            "trace_id": "trace-normal-1",
            "span_name": "media.rtp.rx",
            "duration_ms": 25.0,
            "is_error": False,
            "cost_microusd": 100,
            "baseline_cost_microusd": 100,
        },
        headers=editor_hdrs,
    )
    assert normal.status_code == 201
    assert normal.json()["sampling_decision"] == "head_dropped"
    assert normal.json()["preserved"] is False

    # 2. Error trace -> 100% tail preserved
    err_span = client.post(
        f"{API_BASE_PATH}/windows/{wid}/spans",
        json={
            "trace_id": "trace-err-1",
            "span_name": "stt.decode",
            "duration_ms": 40.0,
            "is_error": True,
            "cost_microusd": 100,
            "baseline_cost_microusd": 100,
        },
        headers=editor_hdrs,
    )
    assert err_span.status_code == 201
    assert err_span.json()["sampling_decision"] == "tail_preserved_error"
    assert err_span.json()["preserved"] is True

    # 3. High-latency trace (>= 200ms) -> 100% tail preserved
    slow_span = client.post(
        f"{API_BASE_PATH}/windows/{wid}/spans",
        json={
            "trace_id": "trace-slow-1",
            "span_name": "llm.turn",
            "duration_ms": 250.0,
            "is_error": False,
            "cost_microusd": 100,
            "baseline_cost_microusd": 100,
        },
        headers=editor_hdrs,
    )
    assert slow_span.status_code == 201
    assert slow_span.json()["sampling_decision"] == "tail_preserved_latency"
    assert slow_span.json()["preserved"] is True

    # 4. Cost anomaly trace (>= 100 * 3.0 = 300) -> 100% tail preserved
    cost_span = client.post(
        f"{API_BASE_PATH}/windows/{wid}/spans",
        json={
            "trace_id": "trace-cost-1",
            "span_name": "tts.synthesize",
            "duration_ms": 50.0,
            "is_error": False,
            "cost_microusd": 350,
            "baseline_cost_microusd": 100,
        },
        headers=editor_hdrs,
    )
    assert cost_span.status_code == 201
    assert cost_span.json()["sampling_decision"] == "tail_preserved_cost_anomaly"
    assert cost_span.json()["preserved"] is True

    window_state = client.get(f"{API_BASE_PATH}/windows/{wid}", headers=editor_hdrs)
    assert window_state.status_code == 200
    assert window_state.json()["head_sample_count"] == 0
    assert window_state.json()["tail_preserved_count"] == 3
    assert window_state.json()["seal_verified"] is True

    spans_list = client.get(f"{API_BASE_PATH}/windows/{wid}/spans", headers=editor_hdrs)
    assert spans_list.status_code == 200
    assert spans_list.json()["count"] == 4

    # Window with 100% head sample rate -> normal spans are head_sampled
    full_head = client.post(
        f"{API_BASE_PATH}/windows",
        json={
            "name": "Full Head Sample",
            "sample_rate_pct": 100.0,
            "latency_threshold_ms": 500.0,
            "cost_anomaly_multiplier": 5.0,
        },
        headers=editor_hdrs,
    )
    assert full_head.status_code == 201
    wid2 = full_head.json()["id"]
    sampled = client.post(
        f"{API_BASE_PATH}/windows/{wid2}/spans",
        json={
            "trace_id": "trace-head-1",
            "span_name": "audio.frame",
            "duration_ms": 15.0,
            "is_error": False,
            "cost_microusd": 50,
            "baseline_cost_microusd": 100,
        },
        headers=editor_hdrs,
    )
    assert sampled.status_code == 201
    assert sampled.json()["sampling_decision"] == "head_sampled"
    assert sampled.json()["preserved"] is True
    w2 = client.get(f"{API_BASE_PATH}/windows/{wid2}", headers=editor_hdrs).json()
    assert w2["head_sample_count"] == 1
    assert w2["tail_preserved_count"] == 0


def test_r27_f11_cross_tenant_isolation_degraded_mode_sse_and_ui(
    tmp_path: Path,
) -> None:
    client = _make_client(tmp_path)
    alpha_admin = _auth_headers("tenant-alpha", "admin-a", ["admin"])
    beta_admin = _auth_headers("tenant-beta", "admin-b", ["admin"])

    created = client.post(
        f"{API_BASE_PATH}/windows",
        json={"name": "Alpha Telemetry Window"},
        headers=alpha_admin,
    )
    assert created.status_code == 201
    wid = created.json()["id"]

    # Cross-tenant isolation returns 404
    assert (
        client.get(f"{API_BASE_PATH}/windows/{wid}", headers=beta_admin).status_code
        == 404
    )
    assert (
        client.patch(
            f"{API_BASE_PATH}/windows/{wid}",
            json={"expected_version": 1, "name": "Hijack"},
            headers=beta_admin,
        ).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/windows/{wid}", headers=beta_admin).status_code
        == 404
    )
    assert (
        client.post(
            f"{API_BASE_PATH}/windows/{wid}/spans",
            json={
                "trace_id": "t-cross",
                "span_name": "s",
                "duration_ms": 10.0,
            },
            headers=beta_admin,
        ).status_code
        == 404
    )

    # Per-tenant degraded mode isolation
    toggle = client.post(
        f"{API_BASE_PATH}/degraded-mode",
        json={"enabled": True},
        headers=alpha_admin,
    )
    assert toggle.status_code == 200
    assert toggle.json()["degraded_mode"] is True

    assert (
        client.get(f"{API_BASE_PATH}/health", headers=alpha_admin).json()["status"]
        == "degraded"
    )
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=beta_admin).json()["status"]
        == "healthy"
    )

    # CloudEvents 1.0 SSE stream
    stream = client.get(f"{API_BASE_PATH}/stream", headers=alpha_admin)
    assert stream.status_code == 200
    assert "text/event-stream" in stream.headers.get("content-type", "")
    assert stream.headers.get("cache-control") == "no-store"
    assert '"specversion": "1.0"' in stream.text
    assert CLOUDEVENT_TYPE in stream.text

    # UI console renders all 5 ARIA states and CRUD forms wired with fetch()
    for state in ("loading", "empty", "error", "active", "degraded"):
        ui_resp = client.get(
            f"{UI_BASE_PATH}?state_override={state}", headers=alpha_admin
        )
        assert ui_resp.status_code == 200
        assert ui_resp.headers.get("cache-control") == "no-store"
        assert f'data-ui-state="{state}"' in ui_resp.text
        assert "aria-live=" in ui_resp.text
        assert "<form" in ui_resp.text
        assert "fetch(" in ui_resp.text
        assert "f11-create-form" in ui_resp.text
        assert "f11-span-form" in ui_resp.text
        assert "f11-degraded-form" in ui_resp.text
        assert "f11-delete-form" in ui_resp.text
