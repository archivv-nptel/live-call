"""Positive and negative production tests for R27-F13 R03 CloudEvents & Durable Workflow Bridge."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import pytest
from fastapi.testclient import TestClient

from core.auth.cloudevents import TenantTokenBucketLimiter
from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, mint_hmac_token
from core.r27_f13_cloudevents_bridge import (
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    UI_BASE_PATH,
    create_cloudevents_bridge_app,
    verify_webhook_signature,
)

TEST_SECRET = "test-f13-auth-signing-secret-32-bytes"
TEST_SEAL_SECRET = "test-f13-cloudevents-seal-secret-32b"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=TEST_SECRET)
    app = create_cloudevents_bridge_app(
        db_path=tmp_path / "r27_f13.sqlite3",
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


def test_r27_f13_fail_closed_secret_and_auth_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=TEST_SECRET)
    with pytest.raises(ConfigValidationError):
        create_cloudevents_bridge_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )

    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/workflows").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401

    spoofed = client.get(
        f"{API_BASE_PATH}/workflows",
        headers={
            "X-Tenant-Id": "tenant-a",
            "X-Actor-Id": "spoof",
            f"X-Actor-{'Roles'}": "admin,owner",
            f"X-Actor-{'Permissions'}": "*",
        },
    )
    assert spoofed.status_code == 401

    mismatch = client.get(
        f"{API_BASE_PATH}/workflows",
        headers={
            **_auth_headers("tenant-a", "viewer-1", ["viewer"]),
            "X-Tenant-Id": "tenant-b",
        },
    )
    assert mismatch.status_code == 403

    viewer_write = client.post(
        f"{API_BASE_PATH}/workflows",
        json={
            "name": "Denied Viewer Bridge",
            "target_webhook_url": "https://hooks.example.com/events",
        },
        headers=_auth_headers("tenant-a", "viewer-1", ["viewer"]),
    )
    assert viewer_write.status_code == 403


def test_r27_f13_webhook_url_validation_idempotency_and_outbox_dispatch_lifecycle(
    tmp_path: Path,
) -> None:
    client = _make_client(tmp_path)
    editor_hdrs = _auth_headers("tenant-a", "editor-1", ["editor"])

    # Insecure non-HTTPS URLs rejected with 400
    for bad_url in (
        "http://insecure.example.com/hook",
        "ftp://files.example.com/hook",
        "https://",
    ):
        bad_resp = client.post(
            f"{API_BASE_PATH}/workflows",
            json={"name": "Bad Hook", "target_webhook_url": bad_url},
            headers=editor_hdrs,
        )
        assert bad_resp.status_code == 400
        assert "INVALID_WEBHOOK_URL" in bad_resp.text

    # Idempotency-Key deduplicates workflow creation
    idem_headers = {**editor_hdrs, "Idempotency-Key": "idem-wf-create-001"}
    first = client.post(
        f"{API_BASE_PATH}/workflows",
        json={
            "name": "Call Lifecycle Bridge",
            "target_webhook_url": "https://hooks.example.com/cloudevents",
            "retry_limit": 2,
            "backoff_ms": 100,
        },
        headers=idem_headers,
    )
    assert first.status_code == 201
    assert first.headers.get("cache-control") == "no-store"
    assert TEST_SEAL_SECRET not in first.text
    wf = first.json()
    wf_id = wf["id"]
    assert len(wf["hmac_seal"]) == 64

    replay = client.post(
        f"{API_BASE_PATH}/workflows",
        json={
            "name": "Call Lifecycle Bridge",
            "target_webhook_url": "https://hooks.example.com/cloudevents",
            "retry_limit": 2,
            "backoff_ms": 100,
        },
        headers=idem_headers,
    )
    assert replay.status_code == 201
    assert replay.headers.get("x-idempotency-replayed") == "true"
    assert replay.json()["id"] == wf_id

    listed = client.get(f"{API_BASE_PATH}/workflows", headers=editor_hdrs)
    assert listed.status_code == 200
    assert listed.json()["count"] == 1
    assert listed.json()["feature_id"] == FEATURE_ID

    # Enqueue CloudEvent 1.0 to transactional outbox
    enqueued = client.post(
        f"{API_BASE_PATH}/workflows/{wf_id}/events",
        json={
            "event_type": CLOUDEVENT_TYPE,
            "source": "/live-call/sessions",
            "data": {"call_id": "call-900", "state": "ended"},
        },
        headers=editor_hdrs,
    )
    assert enqueued.status_code == 201
    ev_body = enqueued.json()
    assert ev_body["delivery_status"] == "pending"
    assert ev_body["payload"]["specversion"] == "1.0"
    assert ev_body["payload"]["tenantid"] == "tenant-a"
    sig_hdr = enqueued.headers.get("x-livecall-signature", "")
    assert sig_hdr == ev_body["signature_header"]

    # Verify HMAC-SHA256 webhook signature helper with constant-time check
    canonical_payload = json.dumps(
        ev_body["payload"], sort_keys=True, separators=(",", ":")
    )
    assert verify_webhook_signature(
        TEST_SEAL_SECRET.encode("utf-8"),
        canonical_payload,
        ev_body["signature_timestamp"],
        sig_hdr,
    )
    assert not verify_webhook_signature(
        TEST_SEAL_SECRET.encode("utf-8"),
        canonical_payload + "tampered",
        ev_body["signature_timestamp"],
        sig_hdr,
    )

    # Healthy dispatch transitions pending -> dispatched
    dispatched = client.post(
        f"{API_BASE_PATH}/outbox/dispatch",
        json={"max_batch": 10},
        headers=editor_hdrs,
    )
    assert dispatched.status_code == 200
    disp_body = dispatched.json()
    assert disp_body["dispatched_count"] == 1
    assert disp_body["dead_letter_count"] == 0
    assert disp_body["results"][0]["delivery_status"] == "dispatched"
    assert disp_body["results"][0]["signature_header"].startswith("t=")

    # Second event with simulated failures transitions pending -> dead_letter after retry_limit (2)
    enq2 = client.post(
        f"{API_BASE_PATH}/workflows/{wf_id}/events",
        json={"data": {"call_id": "call-901"}},
        headers=editor_hdrs,
    )
    assert enq2.status_code == 201

    fail_1 = client.post(
        f"{API_BASE_PATH}/outbox/dispatch",
        json={"simulate_failure": True, "failure_reason": "DOWNSTREAM_503"},
        headers=editor_hdrs,
    )
    assert fail_1.status_code == 200
    assert fail_1.json()["pending_retry_count"] == 1
    assert fail_1.json()["dead_letter_count"] == 0
    assert fail_1.json()["results"][0]["delivery_status"] == "pending"
    assert fail_1.json()["results"][0]["attempts"] == 1

    fail_2 = client.post(
        f"{API_BASE_PATH}/outbox/dispatch",
        json={"simulate_failure": True, "failure_reason": "DOWNSTREAM_503"},
        headers=editor_hdrs,
    )
    assert fail_2.status_code == 200
    assert fail_2.json()["dead_letter_count"] == 1
    assert fail_2.json()["results"][0]["delivery_status"] == "dead_letter"
    assert fail_2.json()["results"][0]["attempts"] == 2

    dlq_list = client.get(
        f"{API_BASE_PATH}/outbox?delivery_status=dead_letter", headers=editor_hdrs
    )
    assert dlq_list.status_code == 200
    assert dlq_list.json()["count"] == 1


def test_r27_f13_optimistic_lock_cross_tenant_cascade_delete_degraded_rate_limit_sse_and_ui(
    tmp_path: Path,
) -> None:
    client = _make_client(tmp_path)
    alpha_admin = _auth_headers("tenant-alpha", "admin-a", ["admin"])
    beta_admin = _auth_headers("tenant-beta", "admin-b", ["admin"])

    created = client.post(
        f"{API_BASE_PATH}/workflows",
        json={
            "name": "Alpha Bridge",
            "target_webhook_url": "https://alpha.example.com/webhooks",
            "retry_limit": 2,
        },
        headers=alpha_admin,
    )
    assert created.status_code == 201
    wf_id = created.json()["id"]

    # Cross-tenant isolation returns 404
    assert (
        client.get(f"{API_BASE_PATH}/workflows/{wf_id}", headers=beta_admin).status_code
        == 404
    )
    assert (
        client.patch(
            f"{API_BASE_PATH}/workflows/{wf_id}",
            json={"expected_version": 1, "name": "Hijack"},
            headers=beta_admin,
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"{API_BASE_PATH}/workflows/{wf_id}/events",
            json={"data": {"hijack": True}},
            headers=beta_admin,
        ).status_code
        == 404
    )
    assert (
        client.delete(
            f"{API_BASE_PATH}/workflows/{wf_id}", headers=beta_admin
        ).status_code
        == 404
    )

    # GET verifies HMAC seal
    fetched = client.get(f"{API_BASE_PATH}/workflows/{wf_id}", headers=alpha_admin)
    assert fetched.status_code == 200
    assert fetched.json()["seal_verified"] is True

    # Optimistic lock conflict returns 409
    stale = client.patch(
        f"{API_BASE_PATH}/workflows/{wf_id}",
        json={"expected_version": 99, "name": "Stale Update"},
        headers=alpha_admin,
    )
    assert stale.status_code == 409

    # PATCH with invalid URL returns 400
    bad_patch = client.patch(
        f"{API_BASE_PATH}/workflows/{wf_id}",
        json={"expected_version": 1, "target_webhook_url": "http://bad.example.com"},
        headers=alpha_admin,
    )
    assert bad_patch.status_code == 400

    # Valid PATCH increments version
    updated = client.patch(
        f"{API_BASE_PATH}/workflows/{wf_id}",
        json={"expected_version": 1, "name": "Alpha Bridge v2"},
        headers=alpha_admin,
    )
    assert updated.status_code == 200
    assert updated.json()["version"] == 2

    # Enqueue an outbox event before testing degraded mode and cascading delete
    assert (
        client.post(
            f"{API_BASE_PATH}/workflows/{wf_id}/events",
            json={"data": {"step": "pre-delete"}},
            headers=alpha_admin,
        ).status_code
        == 201
    )

    # Per-tenant degraded mode isolation
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode",
            json={"enabled": True},
            headers=alpha_admin,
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

    # CloudEvents 1.0 SSE stream
    stream = client.get(f"{API_BASE_PATH}/stream", headers=alpha_admin)
    assert stream.status_code == 200
    assert "text/event-stream" in stream.headers.get("content-type", "")
    assert stream.headers.get("cache-control") == "no-store"
    assert "specversion" in stream.text and "1.0" in stream.text

    # UI CRUD console renders all 5 ARIA states and real forms + fetch()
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

    # Cascading delete without resurrection
    assert (
        client.delete(
            f"{API_BASE_PATH}/workflows/{wf_id}", headers=alpha_admin
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"{API_BASE_PATH}/workflows/{wf_id}", headers=alpha_admin
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"{API_BASE_PATH}/workflows/{wf_id}/events",
            json={"data": {"resurrect": False}},
            headers=alpha_admin,
        ).status_code
        == 404
    )
    app_any = cast(Any, client.app)
    assert (
        app_any.state.service.repo.count_outbox_for_workflow("tenant-alpha", wf_id) == 0
    )

    # Immutable ledger preserves lifecycle audit trail
    ledger_resp = client.get(f"{API_BASE_PATH}/ledger", headers=alpha_admin)
    assert ledger_resp.status_code == 200
    ledger_events = {e["event_type"] for e in ledger_resp.json()["entries"]}
    assert {
        "WORKFLOW_CREATED",
        "WORKFLOW_UPDATED",
        "OUTBOX_ENQUEUED",
        "WORKFLOW_DELETED",
    }.issubset(ledger_events)

    # Per-tenant rate limiter returns 429 when exhausted
    app_any.state.service.limiter = TenantTokenBucketLimiter(rate_rps=0.0, burst=1.0)
    ok_dispatch = client.post(f"{API_BASE_PATH}/outbox/dispatch", headers=alpha_admin)
    assert ok_dispatch.status_code == 200
    throttled = client.post(f"{API_BASE_PATH}/outbox/dispatch", headers=alpha_admin)
    assert throttled.status_code == 429
    # Other tenant remains unaffected
    beta_dispatch = client.post(f"{API_BASE_PATH}/outbox/dispatch", headers=beta_admin)
    assert beta_dispatch.status_code == 200
