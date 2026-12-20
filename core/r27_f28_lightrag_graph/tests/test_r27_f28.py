"""Positive and negative regression tests for R27-F28 LightRAG Graph."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f28_lightrag_graph import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_lightrag_graph_app,
)

_AUTH_SECRET = "test-f28-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f28-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_lightrag_graph_app(
        db_path=tmp_path / "r27_f28.sqlite3",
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


def test_f28_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_lightrag_graph_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f28_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/graphs").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f28_dag_cycle_rejection(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed = _headers("tenant-dag", RoleTier.EDITOR)

    cyclic = client.post(
        f"{API_BASE_PATH}/graphs",
        headers=ed,
        json={
            "graph_name": "cyclic-graph",
            "nodes": ["a", "b", "c"],
            "edges": [
                {"source": "a", "target": "b", "relation": "next"},
                {"source": "b", "target": "c", "relation": "next"},
                {"source": "c", "target": "a", "relation": "loop"},
            ],
        },
    )
    assert cyclic.status_code == 400
    assert cyclic.json()["code"] == "DAG_CYCLE_DETECTED"

    valid = client.post(
        f"{API_BASE_PATH}/graphs",
        headers=ed,
        json={
            "graph_name": "acyclic-graph",
            "nodes": ["a", "b"],
            "edges": [{"source": "a", "target": "b", "relation": "next"}],
        },
    )
    assert valid.status_code == 201
    graph_id = valid.json()["item"]["id"]

    bad_patch = client.patch(
        f"{API_BASE_PATH}/graphs/{graph_id}",
        headers=ed,
        json={
            "expected_version": 1,
            "edges": [
                {"source": "a", "target": "b", "relation": "next"},
                {"source": "b", "target": "a", "relation": "back"},
            ],
        },
    )
    assert bad_patch.status_code == 400
    assert bad_patch.json()["code"] == "DAG_CYCLE_DETECTED"


def test_f28_crud_bfs_2hop_degraded_1hop_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/graphs",
        headers={**ed_a, "Idempotency-Key": "idem-f28-1"},
        json={
            "graph_name": "support-kb",
            "nodes": ["billing", "refund", "policy", "archive"],
            "edges": [
                {"source": "billing", "target": "refund", "relation": "triggers"},
                {"source": "refund", "target": "policy", "relation": "governed_by"},
                {"source": "policy", "target": "archive", "relation": "logged_in"},
            ],
        },
    )
    assert r1.status_code == 201
    graph_id = r1.json()["item"]["id"]

    # Idempotency deduplication
    r1_dup = client.post(
        f"{API_BASE_PATH}/graphs",
        headers={**ed_a, "Idempotency-Key": "idem-f28-1"},
        json={"graph_name": "support-kb"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == graph_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/graphs/{graph_id}", headers=ed_b).status_code
        == 404
    )

    # Deterministic 2-hop BFS traversal
    q2 = client.post(
        f"{API_BASE_PATH}/graphs/{graph_id}/query",
        headers=ed_a,
        json={"seed_node": "billing", "max_hops": 2},
    )
    assert q2.status_code == 200
    assert q2.json()["query"]["query_mode"] == "hybrid_2hop"
    assert q2.json()["query"]["max_hops"] == 2
    assert q2.json()["query"]["matched_nodes"] == ["refund", "policy"]

    # Optimistic locking (409 on stale version)
    assert (
        client.patch(
            f"{API_BASE_PATH}/graphs/{graph_id}",
            headers=ed_a,
            json={"expected_version": 99, "status": "archived"},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/graphs/{graph_id}",
        headers=ed_a,
        json={"expected_version": 1, "status": "active"},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2

    # Per-tenant degraded mode caps queries at 1 hop
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_a).json()["degraded_mode"]
        is True
    )
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    q1 = client.post(
        f"{API_BASE_PATH}/graphs/{graph_id}/query",
        headers=ed_a,
        json={"seed_node": "billing", "max_hops": 2},
    )
    assert q1.status_code == 200
    assert q1.json()["query"]["query_mode"] == "degraded_1hop"
    assert q1.json()["query"]["max_hops"] == 1
    assert q1.json()["query"]["matched_nodes"] == ["refund"]

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/graphs/{graph_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/graphs/{graph_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/graphs/{graph_id}", headers=ed_a).status_code
        == 404
    )


def test_f28_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
