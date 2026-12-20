"""Regression tests for R27-F62 MCP Live-Call Control & Diagnostics."""

from __future__ import annotations

import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard
from core.r27_f62_mcp_live_call_control import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_f62_app,
)


def _setup(tmp_path: Path) -> tuple[TestClient, str, str, str]:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    admin_a = f"lc_f62_admin_a_{secrets.token_hex(8)}"
    viewer_a = f"lc_f62_viewer_a_{secrets.token_hex(8)}"
    admin_b = f"lc_f62_admin_b_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=admin_a, tenant_id="tenant-a", actor_id="a-admin", roles=["admin"]
    )
    auth_repo.create_api_key(
        raw_api_key=viewer_a,
        tenant_id="tenant-a",
        actor_id="a-viewer",
        roles=["viewer"],
    )
    auth_repo.create_api_key(
        raw_api_key=admin_b, tenant_id="tenant-b", actor_id="b-admin", roles=["admin"]
    )
    guard = LiveCallAuthGuard(
        signing_secret=secrets.token_hex(32).encode(),
        auth_repo=auth_repo,
    )
    app = create_f62_app(
        db_path=tmp_path / "f62.sqlite3",
        auth_guard=guard,
        seal_secret=secrets.token_hex(32).encode(),
    )
    return TestClient(app), admin_a, viewer_a, admin_b


def test_f62_auth_allowlist_and_spend_cap(tmp_path: Path) -> None:
    client, admin_a, viewer_a, _ = _setup(tmp_path)
    assert client.get(f"{API_BASE_PATH}/bindings").status_code == 401
    assert (
        client.post(
            f"{API_BASE_PATH}/bindings",
            headers={"X-API-Key": viewer_a},
            json={
                "binding_name": "b-1",
                "call_id": "call-1",
                "mcp_server_url": "https://mcp.example/v1",
            },
        ).status_code
        == 403
    )

    cr = client.post(
        f"{API_BASE_PATH}/bindings",
        headers={"X-API-Key": admin_a},
        json={
            "binding_name": "live-mcp-01",
            "call_id": "call-101",
            "mcp_server_url": "https://mcp.example/live",
            "max_spend_usd_per_call": 1.0,
        },
    )
    assert cr.status_code == 201
    assert cr.headers.get("cache-control") == "no-store"
    bid = cr.json()["item"]["id"]

    # Unknown / disallowed tool must fail with 403 TOOL_NOT_ALLOWLISTED
    bad_tool = client.post(
        f"{API_BASE_PATH}/bindings/{bid}/invoke",
        headers={"X-API-Key": admin_a},
        json={"tool_name": "drop_database", "estimated_cost_usd": 0.01},
    )
    assert bad_tool.status_code == 403
    assert bad_tool.json()["code"] == "TOOL_NOT_ALLOWLISTED"

    # Allowlisted tool within spend cap succeeds and updates current_spend_usd
    ok_call = client.post(
        f"{API_BASE_PATH}/bindings/{bid}/invoke",
        headers={"X-API-Key": admin_a},
        json={"tool_name": "inspect_room", "estimated_cost_usd": 0.4},
    )
    assert ok_call.status_code == 200
    assert ok_call.json()["invocation"]["current_spend_usd"] == 0.4

    # Exceeding spend cap must fail with 403 SPEND_CAP_EXCEEDED
    over_cap = client.post(
        f"{API_BASE_PATH}/bindings/{bid}/invoke",
        headers={"X-API-Key": admin_a},
        json={"tool_name": "dial_call", "estimated_cost_usd": 0.75},
    )
    assert over_cap.status_code == 403
    assert over_cap.json()["code"] == "SPEND_CAP_EXCEEDED"


def test_f62_crud_idempotency_degraded_and_hardening(tmp_path: Path) -> None:
    client, admin_a, viewer_a, admin_b = _setup(tmp_path)
    hdr_a = {"X-API-Key": admin_a}
    hdr_b = {"X-API-Key": admin_b}

    c1 = client.post(
        f"{API_BASE_PATH}/bindings",
        headers={**hdr_a, "Idempotency-Key": "idem-f62-1"},
        json={
            "binding_name": "mcp-prod",
            "call_id": "call-202",
            "mcp_server_url": "https://mcp.example/prod",
        },
    )
    c2 = client.post(
        f"{API_BASE_PATH}/bindings",
        headers={**hdr_a, "Idempotency-Key": "idem-f62-1"},
        json={
            "binding_name": "mcp-prod",
            "call_id": "call-202",
            "mcp_server_url": "https://mcp.example/prod",
        },
    )
    assert c1.status_code == 201 and c2.status_code == 201
    bid = c1.json()["item"]["id"]
    assert bid == c2.json()["item"]["id"]

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/bindings/{bid}", headers=hdr_b).status_code == 404
    )

    # Enable degraded read_only_diagnostics_only mode
    deg_on = client.post(
        f"{API_BASE_PATH}/degraded-mode",
        headers=hdr_a,
        json={"enabled": True},
    )
    assert deg_on.status_code == 200
    assert deg_on.json()["mode"] == "read_only_diagnostics_only"

    deg_get = client.get(
        f"{API_BASE_PATH}/degraded-mode", headers={"X-API-Key": viewer_a}
    )
    assert deg_get.status_code == 200
    assert deg_get.json()["degraded_mode"] is True

    # Mutating tool blocked in degraded mode (503)
    mut_blocked = client.post(
        f"{API_BASE_PATH}/bindings/{bid}/invoke",
        headers=hdr_a,
        json={"tool_name": "end_call", "estimated_cost_usd": 0.05},
    )
    assert mut_blocked.status_code == 503
    assert mut_blocked.json()["code"] == "DEGRADED_READ_ONLY_MODE"

    # Read-only diagnostic tools remain allowed in degraded mode
    diag_ok = client.post(
        f"{API_BASE_PATH}/bindings/{bid}/invoke",
        headers=hdr_a,
        json={"tool_name": "get_mos_stats", "estimated_cost_usd": 0.05},
    )
    assert diag_ok.status_code == 200
    assert diag_ok.json()["invocation"]["result_status"] == "ok_degraded_readonly"

    # Optimistic locking conflict (409) & valid PATCH
    assert (
        client.patch(
            f"{API_BASE_PATH}/bindings/{bid}",
            headers=hdr_a,
            json={"expected_version": 99, "status": "archived"},
        ).status_code
        == 409
    )
    upd = client.patch(
        f"{API_BASE_PATH}/bindings/{bid}",
        headers=hdr_a,
        json={
            "expected_version": 1,
            "status": "active",
            "max_spend_usd_per_call": 10.0,
        },
    )
    assert upd.status_code == 200 and upd.json()["item"]["version"] == 2

    # Cascade delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/bindings/{bid}", headers=hdr_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/bindings/{bid}", headers=hdr_a).status_code == 404
    )

    # Hardening endpoints: ledger verify, SSE CloudEvents, and UI console
    ver = client.get(f"{API_BASE_PATH}/ledger/verify", headers={"X-API-Key": viewer_a})
    assert ver.status_code == 200 and ver.json()["verified"] is True

    sse = client.get(f"{API_BASE_PATH}/events/stream", headers={"X-API-Key": viewer_a})
    assert sse.status_code == 200 and '"specversion": "1.0"' in sse.text

    ui = client.get(UI_BASE_PATH, headers={"X-API-Key": viewer_a})
    assert ui.status_code == 200 and "PATCH" in ui.text and "fetch(" in ui.text
