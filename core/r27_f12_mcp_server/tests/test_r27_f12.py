"""Comprehensive positive and negative tests for R27-F12 Typed MCP Server & Tool-Schema Contract."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from core.auth.cloudevents import TenantTokenBucketLimiter
from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, mint_hmac_token
from core.r27_f12_mcp_server import (
    API_BASE_PATH,
    CLOUDEVENT_TYPE,
    FEATURE_ID,
    UI_BASE_PATH,
    create_mcp_server_app,
    hash_capability_token,
    render_mcp_server_console,
)

AUTH_SECRET = "auth-secret-r27-f12-must-be-at-least-32-chars-long"
SEAL_SECRET = "seal-secret-r27-f12-must-be-at-least-32-chars-long"

SAMPLE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "call_id": {"type": "string"},
        "max_retries": {"type": "integer"},
        "confidence": {"type": "number"},
        "urgent": {"type": "boolean"},
        "metadata": {"type": "object"},
        "tags": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["call_id", "max_retries"],
    "additionalProperties": False,
}


def _headers(tenant_id: str, actor_id: str, roles: list[str]) -> dict[str, str]:
    token = mint_hmac_token(
        secret=AUTH_SECRET,
        tenant_id=tenant_id,
        actor_id=actor_id,
        roles=roles,
    )
    return {"Authorization": f"Bearer {token}"}


def _build_client(tmp_path: Path) -> tuple[TestClient, Any]:
    guard = LiveCallAuthGuard(signing_secret=AUTH_SECRET)
    app = create_mcp_server_app(
        db_path=tmp_path / "r27_f12.sqlite3",
        auth_guard=guard,
        seal_secret=SEAL_SECRET,
    )
    return TestClient(app), app.state.service


def test_fail_closed_missing_or_weak_seal_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=AUTH_SECRET)

    with pytest.raises(ConfigValidationError):
        create_mcp_server_app(
            db_path=tmp_path / "missing_secret.sqlite3",
            auth_guard=guard,
            seal_secret=None,
        )

    with pytest.raises(ConfigValidationError):
        create_mcp_server_app(
            db_path=tmp_path / "weak_secret.sqlite3",
            auth_guard=guard,
            seal_secret="too-short",
        )


def test_unauthenticated_and_spoofable_headers_rejected_401(tmp_path: Path) -> None:
    client, _ = _build_client(tmp_path)
    spoofed = {
        "X-Tenant-Id": "tenant-a",
        "X-Actor-Id": "spoof-admin",
        "X-Actor-" + "Roles": "admin,owner",
    }

    for method, path in [
        ("GET", f"{API_BASE_PATH}/health"),
        ("GET", f"{API_BASE_PATH}/tools"),
        ("GET", f"{API_BASE_PATH}/ledger"),
        ("GET", f"{API_BASE_PATH}/stream"),
        ("GET", UI_BASE_PATH),
    ]:
        res = client.request(method, path, headers=spoofed)
        assert res.status_code == 401
        assert res.headers["cache-control"] == "no-store"


def test_schema_validation_rejections_400(tmp_path: Path) -> None:
    client, service = _build_client(tmp_path)
    admin_hdr = _headers("tenant-a", "alice", ["admin"])

    bad_schema_res = client.post(
        f"{API_BASE_PATH}/tools",
        headers=admin_hdr,
        json={
            "tool_name": "invalid_root",
            "schema": {"type": "array"},
            "required_capability": "",
            "requires_approval": False,
        },
    )
    assert bad_schema_res.status_code == 400
    assert bad_schema_res.json()["code"] == "SCHEMA_VALIDATION_ERROR"

    create_res = client.post(
        f"{API_BASE_PATH}/tools",
        headers=admin_hdr,
        json={
            "tool_name": "strict_call_router",
            "schema": SAMPLE_SCHEMA,
            "required_capability": "call:route",
            "requires_approval": False,
        },
    )
    assert create_res.status_code == 201
    tool_id = create_res.json()["id"]
    cap_token = service.issue_capability_token("tenant-a", "call:route")

    # Missing required field
    res_missing = client.post(
        f"{API_BASE_PATH}/tools/{tool_id}/invoke",
        headers=admin_hdr,
        json={"arguments": {"call_id": "c-1"}, "capability_token": cap_token},
    )
    assert res_missing.status_code == 400
    assert res_missing.json()["code"] == "SCHEMA_VALIDATION_ERROR"

    # Boolean must NOT be accepted as integer
    res_bool_int = client.post(
        f"{API_BASE_PATH}/tools/{tool_id}/invoke",
        headers=admin_hdr,
        json={
            "arguments": {"call_id": "c-1", "max_retries": True},
            "capability_token": cap_token,
        },
    )
    assert res_bool_int.status_code == 400

    # Wrong array element type
    res_bad_array = client.post(
        f"{API_BASE_PATH}/tools/{tool_id}/invoke",
        headers=admin_hdr,
        json={
            "arguments": {"call_id": "c-1", "max_retries": 2, "tags": ["ok", 99]},
            "capability_token": cap_token,
        },
    )
    assert res_bad_array.status_code == 400

    # additionalProperties=false rejection
    res_extra = client.post(
        f"{API_BASE_PATH}/tools/{tool_id}/invoke",
        headers=admin_hdr,
        json={
            "arguments": {
                "call_id": "c-1",
                "max_retries": 2,
                "unexpected_param": "nope",
            },
            "capability_token": cap_token,
        },
    )
    assert res_extra.status_code == 400
    assert "Additional properties" in res_extra.json()["message"]


def test_capability_token_verification_sha256_and_zero_raw_storage(
    tmp_path: Path,
) -> None:
    client, service = _build_client(tmp_path)
    editor_hdr = _headers("tenant-a", "bob", ["editor"])

    create_res = client.post(
        f"{API_BASE_PATH}/tools",
        headers=editor_hdr,
        json={
            "tool_name": "billing_refund",
            "schema": SAMPLE_SCHEMA,
            "required_capability": "billing:refund",
            "requires_approval": False,
        },
    )
    assert create_res.status_code == 201
    tool_id = create_res.json()["id"]
    valid_args = {
        "call_id": "call-42",
        "max_retries": 1,
        "confidence": 0.95,
        "urgent": True,
        "metadata": {"source": "voice"},
        "tags": ["vip"],
    }

    # Missing token -> 403
    res_missing = client.post(
        f"{API_BASE_PATH}/tools/{tool_id}/invoke",
        headers=editor_hdr,
        json={"arguments": valid_args},
    )
    assert res_missing.status_code == 403
    assert res_missing.json()["code"] == "CAPABILITY_DENIED"

    # Wrong token -> 403
    res_wrong = client.post(
        f"{API_BASE_PATH}/tools/{tool_id}/invoke",
        headers=editor_hdr,
        json={"arguments": valid_args, "capability_token": "wrong-token"},
    )
    assert res_wrong.status_code == 403

    # Registered custom token -> 201 and only SHA-256 hash stored
    raw_secret_cap = "cap-secret-999-never-store-plaintext"
    expected_digest = service.register_capability_token(
        "tenant-a", "billing:refund", raw_secret_cap
    )
    assert expected_digest == hash_capability_token(raw_secret_cap)

    res_ok = client.post(
        f"{API_BASE_PATH}/tools/{tool_id}/invoke",
        headers=editor_hdr,
        json={"arguments": valid_args, "capability_token": raw_secret_cap},
    )
    assert res_ok.status_code == 201
    body = res_ok.json()
    assert body["approval_status"] == "executed"
    assert body["capability_token_hash"] == expected_digest
    assert raw_secret_cap not in json.dumps(body)


def test_hitl_approval_state_machine_and_invalid_transitions_409(
    tmp_path: Path,
) -> None:
    client, service = _build_client(tmp_path)
    admin_hdr = _headers("tenant-a", "alice", ["admin"])
    editor_hdr = _headers("tenant-a", "bob", ["editor"])

    tool_res = client.post(
        f"{API_BASE_PATH}/tools",
        headers=editor_hdr,
        json={
            "tool_name": "wire_transfer",
            "schema": SAMPLE_SCHEMA,
            "required_capability": "finance:wire",
            "requires_approval": True,
        },
    )
    assert tool_res.status_code == 201
    tool_id = tool_res.json()["id"]
    cap_token = service.issue_capability_token("tenant-a", "finance:wire")
    args = {"call_id": "call-7", "max_retries": 1}

    # 1. Two-step: pending -> approved -> executed
    inv1 = client.post(
        f"{API_BASE_PATH}/tools/{tool_id}/invoke",
        headers=editor_hdr,
        json={"arguments": args, "capability_token": cap_token},
    )
    assert inv1.status_code == 201
    exec1_id = inv1.json()["id"]
    assert inv1.json()["approval_status"] == "pending"

    # Editor cannot approve (requires ADMIN)
    forbid_dec = client.post(
        f"{API_BASE_PATH}/executions/{exec1_id}/decision",
        headers=editor_hdr,
        json={"decision": "approved"},
    )
    assert forbid_dec.status_code == 403

    # Cannot jump directly pending -> execute
    bad_jump = client.post(
        f"{API_BASE_PATH}/executions/{exec1_id}/decision",
        headers=admin_hdr,
        json={"decision": "execute"},
    )
    assert bad_jump.status_code == 409
    assert bad_jump.json()["code"] == "INVALID_STATE_TRANSITION"

    # Approve without auto-execute -> approved
    app1 = client.post(
        f"{API_BASE_PATH}/executions/{exec1_id}/decision",
        headers=admin_hdr,
        json={"decision": "approved", "auto_execute": False},
    )
    assert app1.status_code == 200
    assert app1.json()["approval_status"] == "approved"
    assert app1.json()["approved_by"] == "alice"
    assert app1.json()["seal_verified"] is True

    # Execute approved -> executed
    exec1 = client.post(
        f"{API_BASE_PATH}/executions/{exec1_id}/decision",
        headers=admin_hdr,
        json={"decision": "execute"},
    )
    assert exec1.status_code == 200
    assert exec1.json()["approval_status"] == "executed"
    assert exec1.json()["result"]["status"] == "executed"

    # Rejecting an already executed invocation -> 409
    invalid_after_exec = client.post(
        f"{API_BASE_PATH}/executions/{exec1_id}/decision",
        headers=admin_hdr,
        json={"decision": "rejected"},
    )
    assert invalid_after_exec.status_code == 409

    # 2. Single-step approve + execute: pending -> approved -> executed
    inv2 = client.post(
        f"{API_BASE_PATH}/tools/{tool_id}/invoke",
        headers=editor_hdr,
        json={"arguments": args, "capability_token": cap_token},
    )
    exec2_id = inv2.json()["id"]
    app2 = client.post(
        f"{API_BASE_PATH}/executions/{exec2_id}/decision",
        headers=admin_hdr,
        json={"decision": "approved", "auto_execute": True},
    )
    assert app2.status_code == 200
    assert app2.json()["approval_status"] == "executed"

    # 3. Rejection path: pending -> rejected, then cannot approve -> 409
    inv3 = client.post(
        f"{API_BASE_PATH}/tools/{tool_id}/invoke",
        headers=editor_hdr,
        json={"arguments": args, "capability_token": cap_token},
    )
    exec3_id = inv3.json()["id"]
    rej3 = client.post(
        f"{API_BASE_PATH}/executions/{exec3_id}/decision",
        headers=admin_hdr,
        json={"decision": "rejected"},
    )
    assert rej3.status_code == 200
    assert rej3.json()["approval_status"] == "rejected"

    reapprove_rejected = client.post(
        f"{API_BASE_PATH}/executions/{exec3_id}/decision",
        headers=admin_hdr,
        json={"decision": "approved"},
    )
    assert reapprove_rejected.status_code == 409


def test_optimistic_locking_idempotency_cascading_delete_and_isolation(
    tmp_path: Path,
) -> None:
    client, service = _build_client(tmp_path)
    admin_a = _headers("tenant-a", "alice", ["admin"])
    admin_b = _headers("tenant-b", "zoe", ["admin"])

    # Idempotent create
    idem_headers = {**admin_a, "Idempotency-Key": "idem-f12-001"}
    payload = {
        "tool_name": "crm_lookup",
        "schema": SAMPLE_SCHEMA,
        "required_capability": "",
        "requires_approval": False,
    }
    first = client.post(f"{API_BASE_PATH}/tools", headers=idem_headers, json=payload)
    second = client.post(f"{API_BASE_PATH}/tools", headers=idem_headers, json=payload)
    assert first.status_code == 201
    assert second.status_code == 201
    assert first.json()["id"] == second.json()["id"]
    assert second.headers.get("x-idempotent-replay") == "true"

    tool_id = first.json()["id"]
    list_a = client.get(f"{API_BASE_PATH}/tools", headers=admin_a)
    assert list_a.status_code == 200
    assert list_a.json()["count"] == 1

    # Verify HMAC seal on GET
    get_a = client.get(f"{API_BASE_PATH}/tools/{tool_id}", headers=admin_a)
    assert get_a.status_code == 200
    assert get_a.json()["seal_verified"] is True

    # Cross-tenant isolation -> 404
    assert (
        client.get(f"{API_BASE_PATH}/tools/{tool_id}", headers=admin_b).status_code
        == 404
    )
    assert (
        client.patch(
            f"{API_BASE_PATH}/tools/{tool_id}",
            headers=admin_b,
            json={"expected_version": 1, "tool_name": "hijack"},
        ).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/tools/{tool_id}", headers=admin_b).status_code
        == 404
    )
    assert (
        client.post(
            f"{API_BASE_PATH}/tools/{tool_id}/invoke",
            headers=admin_b,
            json={"arguments": {"call_id": "c-1", "max_retries": 1}},
        ).status_code
        == 404
    )

    # Optimistic locking
    patch_ok = client.patch(
        f"{API_BASE_PATH}/tools/{tool_id}",
        headers=admin_a,
        json={"expected_version": 1, "tool_name": "crm_lookup_v2"},
    )
    assert patch_ok.status_code == 200
    assert patch_ok.json()["version"] == 2

    patch_stale = client.patch(
        f"{API_BASE_PATH}/tools/{tool_id}",
        headers=admin_a,
        json={"expected_version": 1, "tool_name": "crm_lookup_stale"},
    )
    assert patch_stale.status_code == 409
    assert patch_stale.json()["code"] == "OPTIMISTIC_LOCK_CONFLICT"

    # Invoke to create child execution row, then cascading delete without resurrection
    inv = client.post(
        f"{API_BASE_PATH}/tools/{tool_id}/invoke",
        headers=admin_a,
        json={"arguments": {"call_id": "c-9", "max_retries": 0}},
    )
    assert inv.status_code == 201
    exec_id = inv.json()["id"]
    assert service.repo.count_executions_for_tool("tenant-a", tool_id) == 1

    del_res = client.delete(f"{API_BASE_PATH}/tools/{tool_id}", headers=admin_a)
    assert del_res.status_code == 200
    assert del_res.json()["deleted"] is True
    assert service.repo.count_executions_for_tool("tenant-a", tool_id) == 0

    # No resurrection
    assert (
        client.get(f"{API_BASE_PATH}/tools/{tool_id}", headers=admin_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/tools/{tool_id}", headers=admin_a).status_code
        == 404
    )
    assert (
        client.get(f"{API_BASE_PATH}/executions/{exec_id}", headers=admin_a).status_code
        == 404
    )

    # Immutable ledger preserves full audit history
    ledger_res = client.get(f"{API_BASE_PATH}/ledger", headers=admin_a)
    assert ledger_res.status_code == 200
    event_types = {e["event_type"] for e in ledger_res.json()["entries"]}
    assert {
        "MCP_TOOL_REGISTERED",
        "MCP_TOOL_UPDATED",
        "MCP_EXECUTION_COMPLETED",
        "MCP_TOOL_DELETED",
    }.issubset(event_types)


def test_degraded_mode_rate_limit_cloudevents_sse_and_ui_console(
    tmp_path: Path,
) -> None:
    client, service = _build_client(tmp_path)
    admin_a = _headers("tenant-a", "alice", ["admin"])
    admin_b = _headers("tenant-b", "zoe", ["admin"])

    # Per-tenant degraded mode isolation
    deg_res = client.post(
        f"{API_BASE_PATH}/degraded-mode",
        headers=admin_a,
        json={"enabled": True},
    )
    assert deg_res.status_code == 200
    assert deg_res.json()["degraded_mode"] is True

    health_a = client.get(f"{API_BASE_PATH}/health", headers=admin_a)
    health_b = client.get(f"{API_BASE_PATH}/health", headers=admin_b)
    assert health_a.status_code == 200
    assert health_a.json()["feature_id"] == FEATURE_ID
    assert health_a.json()["status"] == "degraded"
    assert health_a.json()["degraded_fallback_used"] is True
    assert health_b.json()["status"] == "healthy"
    assert health_b.json()["degraded_fallback_used"] is False

    # Per-tenant rate limit 429
    service.limiter = TenantTokenBucketLimiter(rate_rps=0.01, burst=1.0)
    t_a = client.post(
        f"{API_BASE_PATH}/tools",
        headers=admin_a,
        json={"tool_name": "rl_a", "schema": SAMPLE_SCHEMA},
    ).json()["id"]
    t_b = client.post(
        f"{API_BASE_PATH}/tools",
        headers=admin_b,
        json={"tool_name": "rl_b", "schema": SAMPLE_SCHEMA},
    ).json()["id"]
    args = {"call_id": "c-1", "max_retries": 1}
    assert (
        client.post(
            f"{API_BASE_PATH}/tools/{t_a}/invoke",
            headers=admin_a,
            json={"arguments": args},
        ).status_code
        == 201
    )
    rl_hit = client.post(
        f"{API_BASE_PATH}/tools/{t_a}/invoke",
        headers=admin_a,
        json={"arguments": args},
    )
    assert rl_hit.status_code == 429
    assert rl_hit.json()["retryable"] is True
    # Tenant B unaffected
    assert (
        client.post(
            f"{API_BASE_PATH}/tools/{t_b}/invoke",
            headers=admin_b,
            json={"arguments": args},
        ).status_code
        == 201
    )

    # CloudEvents 1.0 SSE stream
    sse = client.get(f"{API_BASE_PATH}/stream", headers=admin_a)
    assert sse.status_code == 200
    assert sse.headers["content-type"].startswith("text/event-stream")
    assert sse.headers["cache-control"] == "no-store"
    assert f"event: {CLOUDEVENT_TYPE}" in sse.text
    data_line = next(
        line for line in sse.text.splitlines() if line.startswith("data: ")
    )
    envelope = json.loads(data_line[len("data: ") :])
    assert envelope["specversion"] == "1.0"
    assert envelope["type"] == CLOUDEVENT_TYPE
    assert envelope["tenantid"] == "tenant-a"
    assert envelope["data"]["degraded_mode"] is True

    # UI CRUD console & ARIA states
    for ui_state in ("loading", "empty", "error", "active", "degraded"):
        ui_res = client.get(
            f"{UI_BASE_PATH}?state_override={ui_state}", headers=admin_a
        )
        assert ui_res.status_code == 200
        assert ui_res.headers["cache-control"] == "no-store"
        html_body = ui_res.text
        assert f'data-ui-state="{ui_state}"' in html_body
        assert 'id="f12-register-form"' in html_body
        assert 'id="f12-invoke-form"' in html_body
        assert 'id="f12-decision-form"' in html_body
        assert 'id="f12-degraded-form"' in html_body
        assert 'id="f12-delete-form"' in html_body
        assert "fetch(" in html_body

    # Direct helper call with required 2-arg signature
    standalone_html = render_mcp_server_console("tenant-a", API_BASE_PATH)
    assert "Typed MCP Server" in standalone_html
    assert API_BASE_PATH in standalone_html
