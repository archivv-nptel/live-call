"""Positive and negative regression tests for R27-F35 Autonomous Domain Agent v2."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f35_autonomous_agent import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_autonomous_agent_app,
)

_AUTH_SECRET = "test-f35-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f35-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_autonomous_agent_app(
        db_path=tmp_path / "r27_f35.sqlite3",
        auth_guard=guard,
        seal_secret=_SEAL_SECRET,
    )
    return TestClient(app)


def _headers(tenant: str, tier: RoleTier) -> dict[str, str]:
    token = mint_hmac_token(
        secret=_AUTH_SECRET,
        actor_id=f"user-{tenant}",
        tenant_id=tenant,
        roles=[tier.value],
    )
    return {"Authorization": f"Bearer {token}"}


def test_f35_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_autonomous_agent_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f35_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/agents").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f35_crud_kahn_dag_cycle_and_bounded_runs(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    # Cyclic state graph rejected via Kahn DAG validation (400)
    cyclic = client.post(
        f"{API_BASE_PATH}/agents",
        headers=ed_a,
        json={
            "agent_name": "cyclic-agent",
            "nodes": ["a", "b"],
            "edges": [["a", "b"], ["b", "a"]],
        },
    )
    assert cyclic.status_code == 400
    assert cyclic.json()["code"] == "DAG_CYCLE_DETECTED"

    r1 = client.post(
        f"{API_BASE_PATH}/agents",
        headers={**ed_a, "Idempotency-Key": "idem-f35-1"},
        json={
            "agent_name": "triage-v2",
            "max_steps": 2,
            "nodes": ["plan", "act", "verify"],
            "edges": [["plan", "act"], ["act", "verify"]],
        },
    )
    assert r1.status_code == 201
    graph_id = r1.json()["item"]["id"]

    r1_dup = client.post(
        f"{API_BASE_PATH}/agents",
        headers={**ed_a, "Idempotency-Key": "idem-f35-1"},
        json={"agent_name": "triage-v2"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == graph_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/agents/{graph_id}", headers=ed_b).status_code
        == 404
    )

    # Bounded execution respects max_steps=2 and SLA (< 1500ms)
    run = client.post(
        f"{API_BASE_PATH}/agents/{graph_id}/run",
        headers=ed_a,
        json={"goal_prompt": "escalate billing refund"},
    )
    assert run.status_code == 201
    assert run.json()["run"]["executed_steps"] == ["plan", "act"]
    assert run.json()["run"]["run_status"] == "completed"
    assert run.json()["run"]["spinup_ms"] < 1500

    # Per-tenant degraded mode switches to single-step human review
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    run_deg = client.post(
        f"{API_BASE_PATH}/agents/{graph_id}/run",
        headers=ed_a,
        json={"goal_prompt": "refund"},
    )
    assert run_deg.json()["run"]["run_status"] == "degraded_human_review"
    assert run_deg.json()["run"]["executed_steps"] == ["plan"]
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/agents/{graph_id}",
            headers=ed_a,
            json={"expected_version": 99, "max_steps": 4},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/agents/{graph_id}",
        headers=ed_a,
        json={"expected_version": 1, "max_steps": 4},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/agents/{graph_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/agents/{graph_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/agents/{graph_id}", headers=ed_a).status_code
        == 404
    )


def test_f35_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed = _headers("tenant-ui", RoleTier.EDITOR)

    sse = client.get(f"{API_BASE_PATH}/stream?max_events=2", headers=ed)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers["content-type"]
    assert '"specversion": "1.0"' in sse.text

    ui = client.get(UI_BASE_PATH, headers=ed)
    assert ui.status_code == 200
    assert "<form" in ui.text
    assert "fetch(" in ui.text
    assert ui.headers["cache-control"] == "no-store"

    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=ed)
    assert ledger.status_code == 200
    assert "items" in ledger.json()
