"""Comprehensive positive and negative tests for R27-F80 Autonomous NL AI Execution."""

from __future__ import annotations

import secrets
from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.db_auth_repo import SQLiteAuthRepository
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier
from core.r27_f80_autonomous_nl_ai_execution.service import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_autonomous_nl_execution_app,
)

AUTH_SECRET = "test-f80-auth-secret-material-32bytes-minimum"
SEAL_SECRET = "test-f80-seal-secret-material-32bytes-minimum"


def _make_headers(
    auth_repo: SQLiteAuthRepository, tenant_id: str, actor_id: str, tier: RoleTier
) -> dict[str, str]:
    raw_key = f"lc_f80_{tenant_id}_{actor_id}_{secrets.token_hex(8)}"
    auth_repo.create_api_key(
        raw_api_key=raw_key,
        tenant_id=tenant_id,
        actor_id=actor_id,
        roles=[tier.value],
    )
    return {"X-API-Key": raw_key}


def test_r27_f80_mcp_allowlist_guardrails_dag_cycle_crud_and_hardening(
    tmp_path: Path,
) -> None:
    auth_repo = SQLiteAuthRepository(tmp_path / "auth.sqlite3")
    guard = LiveCallAuthGuard(signing_secret=AUTH_SECRET, auth_repo=auth_repo)
    app = create_autonomous_nl_execution_app(
        db_path=tmp_path / "r27_f80.sqlite3",
        auth_guard=guard,
        seal_secret=SEAL_SECRET,
    )
    admin_a = _make_headers(auth_repo, "tenant_alpha", "admin_a", RoleTier.ADMIN)
    viewer_a = _make_headers(auth_repo, "tenant_alpha", "viewer_a", RoleTier.VIEWER)
    admin_b = _make_headers(auth_repo, "tenant_beta", "admin_b", RoleTier.ADMIN)

    with TestClient(app) as client:
        # Fail-closed unauthenticated
        assert client.get(f"{API_BASE_PATH}/executions").status_code == 401
        assert client.get(UI_BASE_PATH).status_code == 401

        # Viewer RBAC denial
        assert (
            client.post(
                f"{API_BASE_PATH}/executions", json={"name": "Nope"}, headers=viewer_a
            ).status_code
            == 403
        )

        # Unapproved MCP tool rejected (403)
        bad_tool = client.post(
            f"{API_BASE_PATH}/executions",
            json={"name": "Bad Tool", "mcp_tools": ["drop_all_tables"]},
            headers=admin_a,
        )
        assert bad_tool.status_code == 403
        assert bad_tool.json()["code"] == "UNAPPROVED_MCP_TOOL"

        # Durable guardrail violation rejected (422)
        bad_guard = client.post(
            f"{API_BASE_PATH}/executions",
            json={"name": "Too Long", "max_call_duration_min": 60},
            headers=admin_a,
        )
        assert bad_guard.status_code == 422
        assert bad_guard.json()["code"] == "GUARDRAIL_VIOLATION"

        # Kahn DAG cycle detection (400)
        cyclic = client.post(
            f"{API_BASE_PATH}/executions",
            json={
                "name": "Cyclic Pipeline",
                "mcp_tools": ["provision_sip_trunk", "deploy_voice_agent_worker"],
                "dag_edges": [
                    ["provision_sip_trunk", "deploy_voice_agent_worker"],
                    ["deploy_voice_agent_worker", "provision_sip_trunk"],
                ],
            },
            headers=admin_a,
        )
        assert cyclic.status_code == 400
        assert cyclic.json()["code"] == "WORKFLOW_CYCLE_DETECTED"

        # Valid create with Idempotency-Key
        idem = {**admin_a, "Idempotency-Key": "f80-idem-001"}
        created = client.post(
            f"{API_BASE_PATH}/executions",
            json={
                "name": "Contact Center Bilingual Booking",
                "worker_version": "v2.0.0",
            },
            headers=idem,
        )
        assert created.status_code == 201
        body = created.json()
        exec_id = body["id"]
        assert body["topo_order"][0] == "provision_sip_trunk"
        assert len(body["audit_digest_sha256"]) == 64
        assert body["cloudevent"]["specversion"] == "1.0"

        # Idempotent replay
        replay = client.post(
            f"{API_BASE_PATH}/executions",
            json={"name": "Contact Center Bilingual Booking"},
            headers=idem,
        )
        assert replay.status_code == 201
        assert replay.json()["id"] == exec_id

        # Cross-tenant isolation (404)
        assert (
            client.get(
                f"{API_BASE_PATH}/executions/{exec_id}", headers=admin_b
            ).status_code
            == 404
        )

        # Optimistic lock conflict (409) & valid rollback PATCH
        assert (
            client.patch(
                f"{API_BASE_PATH}/executions/{exec_id}",
                json={"version": 99, "hitl_approval_status": "rolled_back"},
                headers=admin_a,
            ).status_code
            == 409
        )
        patched = client.patch(
            f"{API_BASE_PATH}/executions/{exec_id}",
            json={
                "version": 1,
                "worker_version": "v1.9.0",
                "hitl_approval_status": "rolled_back",
            },
            headers=admin_a,
        )
        assert patched.status_code == 200
        assert patched.json()["version"] == 2
        assert patched.json()["rollback_version"] == "v2.0.0"
        assert patched.json()["hitl_approval_status"] == "rolled_back"

        # Degraded mode forces deterministic_human_transfer_only
        deg = client.post(
            f"{API_BASE_PATH}/degraded-mode", json={"enabled": True}, headers=admin_a
        )
        assert deg.status_code == 200
        assert deg.json()["effective_mode"] == "deterministic_human_transfer_only"

        deg_exec = client.post(
            f"{API_BASE_PATH}/executions",
            json={"name": "Degraded Human Bridge"},
            headers=admin_a,
        )
        assert deg_exec.status_code == 201
        assert deg_exec.json()["execution_mode"] == "deterministic_human_transfer_only"

        # SSE + UI + Delete + Ledger Verify
        sse = client.get(f"{API_BASE_PATH}/events/stream", headers=viewer_a)
        assert sse.status_code == 200
        assert "text/event-stream" in sse.headers.get("content-type", "")

        ui = client.get(UI_BASE_PATH, headers=viewer_a)
        assert ui.status_code == 200
        assert "R27-F80" in ui.text
        assert "fetch(" in ui.text

        assert (
            client.delete(
                f"{API_BASE_PATH}/executions/{exec_id}", headers=admin_a
            ).status_code
            == 200
        )
        ledger = client.get(f"{API_BASE_PATH}/ledger/verify", headers=viewer_a)
        assert ledger.status_code == 200
        assert ledger.json()["verified"] is True
        assert ledger.json()["checked"] >= 3
