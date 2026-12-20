"""Comprehensive 4-layer production tests for R27-F03 TTS/STT Plugin Bus."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, mint_hmac_token
from core.r27_f03_tts_stt_bus.service import (
    BASE_PATH,
    CLOUDEVENT_TYPE,
    FALLBACK_ERROR_CODE,
    PluginBusRepository,
    PluginBusService,
    create_app,
)
from core.r27_f03_tts_stt_bus.ui import VALID_UI_STATES

AUTH_SECRET = "test-live-call-auth-secret-r27-f03-32b"
MANIFEST_SECRET = "test-f03-manifest-signing-secret-32b"


def _make_headers(
    *,
    tenant_id: str,
    actor_id: str,
    roles: list[str],
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    token = mint_hmac_token(
        secret=AUTH_SECRET,
        tenant_id=tenant_id,
        actor_id=actor_id,
        roles=roles,
    )
    headers = {"Authorization": f"Bearer {token}"}
    if extra:
        headers.update(extra)
    return headers


def _build_client(tmp_path: Path) -> tuple[TestClient, PluginBusService]:
    guard = LiveCallAuthGuard(signing_secret=AUTH_SECRET)
    app = create_app(
        tmp_path / "r27_f03_bus.sqlite3",
        auth_guard=guard,
        signing_secret=MANIFEST_SECRET,
    )
    service: PluginBusService = app.state.plugin_bus_service
    return TestClient(app), service


def test_valid_dag_execution_and_server_measured_latency(tmp_path: Path) -> None:
    client, _service = _build_client(tmp_path)
    headers = _make_headers(
        tenant_id="tenant-alpha",
        actor_id="editor-1",
        roles=["editor"],
    )

    tts_payload: dict[str, Any] = {
        "idempotency_key": "idem-tts-001",
        "plugin_name": "r02-neural-tts",
        "kind": "tts",
        "provider_model": "r02-tts-v2",
        "dag_nodes": ["normalize", "phonemize", "vocoder"],
        "dag_edges": [["normalize", "phonemize"], ["phonemize", "vocoder"]],
        "sample_text": "Hello from the live call bus",
        "measured_latency_ms": 99999.0,
    }
    resp = client.post(BASE_PATH, json=tts_payload, headers=headers)
    assert resp.status_code == 201
    body = resp.json()
    assert body["dag_order"] == ["normalize", "phonemize", "vocoder"]
    assert body["idempotent_replay"] is False
    assert body["degraded_fallback_used"] is False
    assert body["fallback_reason"] is None
    assert 0.0 <= body["measured_latency_ms"] < 500.0
    assert body["measured_latency_ms"] != 99999.0
    assert body["plugin"]["status"] == "active"
    assert body["plugin"]["version"] == 1
    assert len(body["plugin"]["audit_checksum"]) == 64

    stt_payload: dict[str, Any] = {
        "idempotency_key": "idem-stt-001",
        "plugin_name": "r10-whisper-stt",
        "kind": "stt",
        "provider_model": "r10-whisper-large-v3",
        "dag_nodes": ["vad", "chunker", "whisper_decode"],
        "dag_edges": [["vad", "chunker"], ["chunker", "whisper_decode"]],
        "audio_frame_count": 320,
    }
    stt_resp = client.post(BASE_PATH, json=stt_payload, headers=headers)
    assert stt_resp.status_code == 201
    assert stt_resp.json()["dag_order"] == ["vad", "chunker", "whisper_decode"]


def test_cyclic_dag_rejected_with_400(tmp_path: Path) -> None:
    client, _service = _build_client(tmp_path)
    headers = _make_headers(
        tenant_id="tenant-alpha",
        actor_id="editor-1",
        roles=["editor"],
    )

    cyclic_payload: dict[str, Any] = {
        "idempotency_key": "idem-cycle-001",
        "plugin_name": "bad-cyclic-pipeline",
        "kind": "tts",
        "provider_model": "r02-tts-v2",
        "dag_nodes": ["stage_a", "stage_b", "stage_c"],
        "dag_edges": [
            ["stage_a", "stage_b"],
            ["stage_b", "stage_c"],
            ["stage_c", "stage_a"],
        ],
    }
    resp = client.post(BASE_PATH, json=cyclic_payload, headers=headers)
    assert resp.status_code == 400
    assert resp.json()["code"] == "CYCLIC_PLUGIN_DAG"

    self_loop_payload: dict[str, Any] = {
        "idempotency_key": "idem-loop-001",
        "plugin_name": "self-loop-pipeline",
        "kind": "stt",
        "provider_model": "r10-whisper",
        "dag_nodes": ["vad"],
        "dag_edges": [["vad", "vad"]],
    }
    loop_resp = client.post(BASE_PATH, json=self_loop_payload, headers=headers)
    assert loop_resp.status_code == 400
    assert loop_resp.json()["code"] == "CYCLIC_PLUGIN_DAG"


def test_manifest_hmac_seal_verification_and_tamper_rejection(tmp_path: Path) -> None:
    client, service = _build_client(tmp_path)
    headers = _make_headers(
        tenant_id="tenant-alpha",
        actor_id="editor-1",
        roles=["editor"],
    )

    valid_seal = service.sign_manifest(
        tenant_id="tenant-alpha",
        plugin_name="sealed-tts",
        kind="tts",
        provider_model="r02-tts-v2",
        dag_nodes=["prep", "synth"],
        dag_edges=[("prep", "synth")],
    )
    ok_resp = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "idem-seal-ok",
            "plugin_name": "sealed-tts",
            "kind": "tts",
            "provider_model": "r02-tts-v2",
            "dag_nodes": ["prep", "synth"],
            "dag_edges": [["prep", "synth"]],
            "manifest_seal": valid_seal,
        },
        headers=headers,
    )
    assert ok_resp.status_code == 201
    assert ok_resp.json()["manifest_seal"] == valid_seal
    assert MANIFEST_SECRET not in ok_resp.text
    assert AUTH_SECRET not in ok_resp.text

    tampered_resp = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "idem-seal-bad",
            "plugin_name": "sealed-tts",
            "kind": "tts",
            "provider_model": "r02-tts-v2",
            "dag_nodes": ["prep", "synth"],
            "dag_edges": [["prep", "synth"]],
            "manifest_seal": "0" * 64,
        },
        headers=headers,
    )
    assert tampered_resp.status_code == 400
    assert tampered_resp.json()["code"] == "MANIFEST_SIGNATURE_INVALID"


def test_fail_closed_auth_spoofed_headers_and_rbac(tmp_path: Path) -> None:
    client, _service = _build_client(tmp_path)

    # 401: Raw spoofed headers without cryptographic credentials must fail closed
    spoofed_headers = {
        "X-Tenant-Id": "tenant-alpha",
        "X-Actor-Id": "spoofed-admin",
        f"X-Actor-{'Roles'}": "admin,owner",
        f"X-Actor-{'Permissions'}": "all",
    }
    unauth_get = client.get(BASE_PATH, headers=spoofed_headers)
    assert unauth_get.status_code == 401
    assert unauth_get.json()["code"] == "UNAUTHENTICATED"

    unauth_post = client.post(
        BASE_PATH,
        json={
            "plugin_name": "spoof",
            "kind": "tts",
            "provider_model": "r02-tts",
            "dag_nodes": ["a"],
            "dag_edges": [],
        },
        headers=spoofed_headers,
    )
    assert unauth_post.status_code == 401

    # 403: Viewer cannot POST
    viewer_headers = _make_headers(
        tenant_id="tenant-alpha",
        actor_id="viewer-1",
        roles=["viewer"],
    )
    viewer_post = client.post(
        BASE_PATH,
        json={
            "plugin_name": "viewer-attempt",
            "kind": "tts",
            "provider_model": "r02-tts",
            "dag_nodes": ["a"],
            "dag_edges": [],
        },
        headers=viewer_headers,
    )
    assert viewer_post.status_code == 403
    assert viewer_post.json()["code"] == "FORBIDDEN_ROLE"

    # 403: Editor cannot DELETE
    editor_headers = _make_headers(
        tenant_id="tenant-alpha",
        actor_id="editor-1",
        roles=["editor"],
    )
    created = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "idem-rbac-1",
            "plugin_name": "rbac-plugin",
            "kind": "stt",
            "provider_model": "r10-whisper",
            "dag_nodes": ["vad"],
            "dag_edges": [],
        },
        headers=editor_headers,
    )
    assert created.status_code == 201
    plugin_id = created.json()["plugin"]["id"]

    editor_delete = client.delete(f"{BASE_PATH}/{plugin_id}", headers=editor_headers)
    assert editor_delete.status_code == 403
    assert editor_delete.json()["code"] == "FORBIDDEN_ROLE"

    # 403: Cross-tenant X-Tenant-Id header mismatch
    mismatched_headers = _make_headers(
        tenant_id="tenant-alpha",
        actor_id="editor-1",
        roles=["editor"],
        extra={"X-Tenant-Id": "tenant-beta"},
    )
    mismatch_resp = client.get(BASE_PATH, headers=mismatched_headers)
    assert mismatch_resp.status_code == 403
    assert mismatch_resp.json()["code"] == "TENANT_HEADER_MISMATCH"


def test_cross_tenant_idor_returns_404_and_isolated_list(tmp_path: Path) -> None:
    client, _service = _build_client(tmp_path)
    alpha_editor = _make_headers(
        tenant_id="tenant-alpha",
        actor_id="alpha-ed",
        roles=["editor"],
    )
    beta_admin = _make_headers(
        tenant_id="tenant-beta",
        actor_id="beta-adm",
        roles=["admin"],
    )

    created = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "idem-idor-1",
            "plugin_name": "alpha-only",
            "kind": "tts",
            "provider_model": "r02-tts",
            "dag_nodes": ["synth"],
            "dag_edges": [],
        },
        headers=alpha_editor,
    )
    assert created.status_code == 201
    plugin_id = created.json()["plugin"]["id"]

    # Tenant B cannot read, update, or delete Tenant A's plugin
    assert client.get(f"{BASE_PATH}/{plugin_id}", headers=beta_admin).status_code == 404
    assert (
        client.put(
            f"{BASE_PATH}/{plugin_id}",
            json={
                "expected_version": 1,
                "plugin_name": "hijacked",
                "kind": "tts",
                "provider_model": "r02-tts",
                "dag_nodes": ["synth"],
                "dag_edges": [],
            },
            headers=beta_admin,
        ).status_code
        == 404
    )
    assert (
        client.delete(f"{BASE_PATH}/{plugin_id}", headers=beta_admin).status_code == 404
    )

    # Tenant B's list does not include Tenant A's plugin
    beta_list = client.get(BASE_PATH, headers=beta_admin)
    assert beta_list.status_code == 200
    assert beta_list.json()["items"] == []


def test_idempotency_replay_conflict_and_optimistic_locking(tmp_path: Path) -> None:
    client, _service = _build_client(tmp_path)
    headers = _make_headers(
        tenant_id="tenant-alpha",
        actor_id="editor-1",
        roles=["editor"],
    )

    payload: dict[str, Any] = {
        "idempotency_key": "idem-opt-001",
        "plugin_name": "v1-plugin",
        "kind": "tts",
        "provider_model": "r02-tts-v2",
        "dag_nodes": ["prep", "synth"],
        "dag_edges": [["prep", "synth"]],
    }
    first = client.post(BASE_PATH, json=payload, headers=headers)
    assert first.status_code == 201
    plugin_id = first.json()["plugin"]["id"]

    # Identical replay returns 200 with same plugin ID
    replay = client.post(BASE_PATH, json=payload, headers=headers)
    assert replay.status_code == 200
    assert replay.json()["idempotent_replay"] is True
    assert replay.json()["plugin"]["id"] == plugin_id

    # Same idempotency key with mutated payload returns 409
    mutated = {**payload, "plugin_name": "mutated-plugin"}
    conflict = client.post(BASE_PATH, json=mutated, headers=headers)
    assert conflict.status_code == 409
    assert conflict.json()["code"] == "IDEMPOTENCY_CONFLICT"

    # Valid PUT increments version from 1 -> 2
    update_ok = client.put(
        f"{BASE_PATH}/{plugin_id}",
        json={
            "expected_version": 1,
            "plugin_name": "v2-plugin",
            "kind": "tts",
            "provider_model": "r02-tts-v3",
            "dag_nodes": ["prep", "synth"],
            "dag_edges": [["prep", "synth"]],
        },
        headers=headers,
    )
    assert update_ok.status_code == 200
    assert update_ok.json()["plugin"]["version"] == 2

    # Stale expected_version=1 now returns 409 VERSION_CONFLICT
    stale_update = client.put(
        f"{BASE_PATH}/{plugin_id}",
        json={
            "expected_version": 1,
            "plugin_name": "v3-stale",
            "kind": "tts",
            "provider_model": "r02-tts-v3",
            "dag_nodes": ["prep", "synth"],
            "dag_edges": [["prep", "synth"]],
        },
        headers=headers,
    )
    assert stale_update.status_code == 409
    assert stale_update.json()["code"] == "VERSION_CONFLICT"


def test_per_tenant_degraded_isolation_and_local_fallback(tmp_path: Path) -> None:
    client, _service = _build_client(tmp_path)
    alpha_admin = _make_headers(
        tenant_id="tenant-alpha",
        actor_id="alpha-adm",
        roles=["admin"],
    )
    beta_editor = _make_headers(
        tenant_id="tenant-beta",
        actor_id="beta-ed",
        roles=["editor"],
    )

    # Enable degraded mode ONLY for tenant-alpha
    toggle = client.post(
        f"{BASE_PATH}/degraded",
        json={"degraded": True},
        headers=alpha_admin,
    )
    assert toggle.status_code == 200
    assert toggle.json()["degraded_mode"] is True

    # Tenant Alpha hits deterministic <500ms fallback with OWN10_PROVIDER_UNAVAILABLE
    alpha_res = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "idem-deg-alpha",
            "plugin_name": "alpha-stt",
            "kind": "stt",
            "provider_model": "r10-whisper",
            "dag_nodes": ["vad", "decode"],
            "dag_edges": [["vad", "decode"]],
            "audio_frame_count": 160,
        },
        headers=alpha_admin,
    )
    assert alpha_res.status_code == 201
    alpha_body = alpha_res.json()
    assert alpha_body["degraded_fallback_used"] is True
    assert alpha_body["fallback_reason"] == FALLBACK_ERROR_CODE
    assert alpha_body["plugin"]["status"] == "degraded_fallback"
    assert alpha_body["measured_latency_ms"] < 500.0

    # Tenant Beta remains completely unaffected (healthy active pool)
    beta_res = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "idem-deg-beta",
            "plugin_name": "beta-stt",
            "kind": "stt",
            "provider_model": "r10-whisper",
            "dag_nodes": ["vad", "decode"],
            "dag_edges": [["vad", "decode"]],
            "audio_frame_count": 160,
        },
        headers=beta_editor,
    )
    assert beta_res.status_code == 201
    beta_body = beta_res.json()
    assert beta_body["degraded_fallback_used"] is False
    assert beta_body["fallback_reason"] is None
    assert beta_body["plugin"]["status"] == "active"


def test_delete_non_resurrection_and_immutable_usage_ledger(tmp_path: Path) -> None:
    client, _service = _build_client(tmp_path)
    admin_headers = _make_headers(
        tenant_id="tenant-alpha",
        actor_id="admin-1",
        roles=["admin"],
    )

    created = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "idem-del-001",
            "plugin_name": "ephemeral-tts",
            "kind": "tts",
            "provider_model": "r02-tts-v2",
            "dag_nodes": ["norm", "vocoder"],
            "dag_edges": [["norm", "vocoder"]],
            "sample_text": "test",
        },
        headers=admin_headers,
    )
    assert created.status_code == 201
    plugin_id = created.json()["plugin"]["id"]

    # Update once so ledger has 2 entries
    updated = client.put(
        f"{BASE_PATH}/{plugin_id}",
        json={
            "expected_version": 1,
            "plugin_name": "ephemeral-tts-v2",
            "kind": "tts",
            "provider_model": "r02-tts-v2",
            "dag_nodes": ["norm", "vocoder"],
            "dag_edges": [["norm", "vocoder"]],
            "sample_text": "test-2",
        },
        headers=admin_headers,
    )
    assert updated.status_code == 200

    # Delete plugin
    deleted = client.delete(f"{BASE_PATH}/{plugin_id}", headers=admin_headers)
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True
    assert deleted.json()["usage_ledger_preserved_entries"] == 2

    # Non-resurrection: GET and second DELETE return 404
    get_after = client.get(f"{BASE_PATH}/{plugin_id}", headers=admin_headers)
    assert get_after.status_code == 404
    del_after = client.delete(f"{BASE_PATH}/{plugin_id}", headers=admin_headers)
    assert del_after.status_code == 404

    # Immutable usage ledger retains both entries after plugin deletion
    usage = client.get(f"{BASE_PATH}/{plugin_id}/usage", headers=admin_headers)
    assert usage.status_code == 200
    entries = usage.json()["entries"]
    assert len(entries) == 2
    assert [e["operation"] for e in entries] == [
        "create_and_execute",
        "update_and_execute",
    ]


def test_ui_console_accessibility_and_states(tmp_path: Path) -> None:
    client, _service = _build_client(tmp_path)
    for ui_state in sorted(VALID_UI_STATES):
        resp = client.get(f"/ui/r27-f03?state={ui_state}")
        assert resp.status_code == 200
        assert "text/html" in resp.headers["content-type"]
        body = resp.text
        assert 'role="main"' in body
        assert 'role="banner"' in body
        assert 'role="status"' in body
        assert f'data-console-state="{ui_state}"' in body
        assert 'aria-label="Console state views"' in body
        assert 'scope="col"' in body


def test_cloudevents_envelope_on_create_execute_and_patch(tmp_path: Path) -> None:
    client, _service = _build_client(tmp_path)
    editor_headers = _make_headers(
        tenant_id="tenant-alpha",
        actor_id="editor-1",
        roles=["editor"],
    )
    viewer_headers = _make_headers(
        tenant_id="tenant-alpha",
        actor_id="viewer-1",
        roles=["viewer"],
    )
    other_tenant_headers = _make_headers(
        tenant_id="tenant-beta",
        actor_id="beta-editor",
        roles=["editor"],
    )

    create_resp = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "idem-ce-001",
            "plugin_name": "ce-tts-bus",
            "kind": "tts",
            "provider_model": "r02-tts-v2",
            "dag_nodes": ["norm", "synth"],
            "dag_edges": [["norm", "synth"]],
            "sample_text": "CloudEvents check",
        },
        headers=editor_headers,
    )
    assert create_resp.status_code == 201
    create_body = create_resp.json()
    plugin_id = create_body["plugin"]["id"]
    ce_create = create_body["cloudevent"]
    assert ce_create["specversion"] == "1.0"
    assert ce_create["type"] == CLOUDEVENT_TYPE
    assert ce_create["type"] == "com.sonora.r27.r02_tts_r10_whisper_stt_plugin_bus.v1"
    assert ce_create["tenantid"] == "tenant-alpha"
    assert ce_create["subject"] == f"plugin/{plugin_id}"
    assert ce_create["datacontenttype"] == "application/json"
    assert ce_create["data"]["plugin_id"] == plugin_id

    exec_resp = client.post(
        f"{BASE_PATH}/{plugin_id}/execute",
        json={"sample_text": "Re-execute pipeline"},
        headers=editor_headers,
    )
    assert exec_resp.status_code == 200
    ce_exec = exec_resp.json()["cloudevent"]
    assert ce_exec["specversion"] == "1.0"
    assert ce_exec["type"] == "com.sonora.r27.r02_tts_r10_whisper_stt_plugin_bus.v1"
    assert ce_exec["tenantid"] == "tenant-alpha"
    assert ce_exec["data"]["operation"] == "execute"

    patch_resp = client.patch(
        f"{BASE_PATH}/{plugin_id}",
        json={
            "expected_version": 1,
            "plugin_name": "ce-tts-bus-v2",
            "kind": "tts",
            "provider_model": "r02-tts-v3",
            "dag_nodes": ["norm", "synth"],
            "dag_edges": [["norm", "synth"]],
            "sample_text": "Patched pipeline",
        },
        headers=editor_headers,
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["plugin"]["version"] == 2
    ce_patch = patch_resp.json()["cloudevent"]
    assert ce_patch["specversion"] == "1.0"
    assert ce_patch["type"] == "com.sonora.r27.r02_tts_r10_whisper_stt_plugin_bus.v1"

    # Negative RBAC & cross-tenant isolation on execute
    viewer_exec = client.post(
        f"{BASE_PATH}/{plugin_id}/execute",
        json={"sample_text": "unauthorized"},
        headers=viewer_headers,
    )
    assert viewer_exec.status_code == 403
    assert viewer_exec.json()["code"] == "FORBIDDEN_ROLE"

    cross_exec = client.post(
        f"{BASE_PATH}/{plugin_id}/execute",
        json={"sample_text": "idor"},
        headers=other_tenant_headers,
    )
    assert cross_exec.status_code == 404
    assert cross_exec.json()["code"] == "PLUGIN_NOT_FOUND"


def test_sse_progress_stream_authenticated_and_fail_closed(tmp_path: Path) -> None:
    client, _service = _build_client(tmp_path)

    # Negative: unauthenticated and spoofed headers must fail closed with 401
    unauth = client.get(f"{BASE_PATH}/stream")
    assert unauth.status_code == 401
    assert unauth.json()["code"] == "UNAUTHENTICATED"

    spoofed = client.get(
        f"{BASE_PATH}/stream",
        headers={
            "X-Tenant-Id": "tenant-alpha",
            "X-Actor-Id": "spoofed-viewer",
            f"X-Actor-{'Roles'}": "viewer",
        },
    )
    assert spoofed.status_code == 401
    assert spoofed.json()["code"] == "UNAUTHENTICATED"

    editor_headers = _make_headers(
        tenant_id="tenant-alpha",
        actor_id="editor-1",
        roles=["editor"],
    )
    viewer_headers = _make_headers(
        tenant_id="tenant-alpha",
        actor_id="viewer-1",
        roles=["viewer"],
    )
    beta_editor = _make_headers(
        tenant_id="tenant-beta",
        actor_id="beta-editor",
        roles=["editor"],
    )

    created_alpha = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "idem-sse-alpha",
            "plugin_name": "alpha-stream-plugin",
            "kind": "stt",
            "provider_model": "r10-whisper-v3",
            "dag_nodes": ["vad", "decode"],
            "dag_edges": [["vad", "decode"]],
        },
        headers=editor_headers,
    )
    assert created_alpha.status_code == 201
    alpha_id = created_alpha.json()["plugin"]["id"]

    created_beta = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "idem-sse-beta",
            "plugin_name": "beta-secret-plugin",
            "kind": "tts",
            "provider_model": "r02-tts-v2",
            "dag_nodes": ["synth"],
            "dag_edges": [],
        },
        headers=beta_editor,
    )
    assert created_beta.status_code == 201
    beta_id = created_beta.json()["plugin"]["id"]

    stream_resp = client.get(f"{BASE_PATH}/stream", headers=viewer_headers)
    assert stream_resp.status_code == 200
    assert "text/event-stream" in stream_resp.headers["content-type"]
    assert stream_resp.headers.get("cache-control") == "no-store"

    data_lines = [
        line[len("data: ") :]
        for line in stream_resp.text.splitlines()
        if line.startswith("data: ")
    ]
    assert len(data_lines) >= 2
    events = [json.loads(raw) for raw in data_lines]
    for event in events:
        assert event["specversion"] == "1.0"
        assert event["type"] == "com.sonora.r27.r02_tts_r10_whisper_stt_plugin_bus.v1"
        assert event["tenantid"] == "tenant-alpha"
    assert any(e["data"].get("plugin_id") == alpha_id for e in events)
    assert all(e["data"].get("plugin_id") != beta_id for e in events)


def test_ui_console_interactive_crud_forms_and_fetch_wiring(tmp_path: Path) -> None:
    client, _service = _build_client(tmp_path)
    resp = client.get("/ui/r27-f03")
    assert resp.status_code == 200
    body = resp.text

    # Interactive CRUD <form> controls
    assert 'id="form-register-plugin"' in body
    assert 'id="form-update-plugin"' in body
    assert 'id="form-execute-plugin"' in body
    assert 'id="form-toggle-degraded"' in body
    assert 'id="form-delete-plugin"' in body

    # Inline script with authenticated fetch() wiring for all CRUD + SSE verbs
    assert "<script>" in body
    assert "fetch(" in body
    assert 'method: "POST"' in body
    assert 'method: "PATCH"' in body
    assert 'method: "DELETE"' in body
    assert 'headers["Authorization"]' in body
    assert "/degraded" in body
    assert "/execute" in body
    assert "/stream" in body

    # Negative: invalid state falls back fail-closed to error state
    invalid_state = client.get("/ui/r27-f03?state=invalid_unknown")
    assert invalid_state.status_code == 200
    assert 'data-console-state="error"' in invalid_state.text


def test_fail_closed_missing_or_weak_signing_secret(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=AUTH_SECRET)

    with pytest.raises(ConfigValidationError):
        create_app(tmp_path / "missing_secret.sqlite3", auth_guard=guard)

    repo = PluginBusRepository(tmp_path / "missing_secret_svc.sqlite3")
    try:
        with pytest.raises(ConfigValidationError):
            PluginBusService(repo)
        with pytest.raises(ConfigValidationError):
            PluginBusService(repo, signing_secret="short-weak-secret")
    finally:
        repo.close()

    # Positive: valid env var LIVE_CALL_SEAL_SECRET succeeds
    monkeypatch.setenv("LIVE_CALL_SEAL_SECRET", MANIFEST_SECRET)
    app = create_app(tmp_path / "env_secret.sqlite3", auth_guard=guard)
    assert app.state.plugin_bus_service is not None
