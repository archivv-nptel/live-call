"""Positive and negative regression tests for R27-F14 Hybrid Lexical-Vector Search."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f14_hybrid_search import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_hybrid_search_app,
)

_AUTH_SECRET = "test-f14-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f14-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> tuple[TestClient, LiveCallAuthGuard]:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_hybrid_search_app(
        db_path=tmp_path / "r27_f14.sqlite3",
        auth_guard=guard,
        seal_secret=_SEAL_SECRET,
    )
    return TestClient(app), guard


def _headers(_guard: LiveCallAuthGuard, tenant: str, tier: RoleTier) -> dict[str, str]:
    token = mint_hmac_token(
        secret=_AUTH_SECRET,
        actor_id=f"user-{tenant}",
        tenant_id=tenant,
        roles=[tier.value],
    )
    return {"Authorization": f"Bearer {token}"}


def test_f14_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_hybrid_search_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f14_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/indexes").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f14_crud_hybrid_rrf_search_and_isolation(tmp_path: Path) -> None:
    client, guard = _make_client(tmp_path)
    op_a = _headers(guard, "tenant-a", RoleTier.EDITOR)
    adm_a = _headers(guard, "tenant-a", RoleTier.ADMIN)
    op_b = _headers(guard, "tenant-b", RoleTier.EDITOR)

    # Create with idempotency
    r1 = client.post(
        f"{API_BASE_PATH}/indexes",
        headers={**op_a, "Idempotency-Key": "idem-f14-1"},
        json={
            "index_name": "voice-kb",
            "rrf_k": 60,
            "bm25_weight": 0.5,
            "vector_weight": 0.5,
        },
    )
    assert r1.status_code == 201
    assert r1.headers["cache-control"] == "no-store"
    idx_id = r1.json()["item"]["id"]

    r1_dup = client.post(
        f"{API_BASE_PATH}/indexes",
        headers={**op_a, "Idempotency-Key": "idem-f14-1"},
        json={"index_name": "voice-kb"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == idx_id

    # Cross-tenant read blocked
    assert (
        client.get(f"{API_BASE_PATH}/indexes/{idx_id}", headers=op_b).status_code == 404
    )

    # Index documents and run hybrid RRF search
    d1 = client.post(
        f"{API_BASE_PATH}/indexes/{idx_id}/documents",
        headers=op_a,
        json={
            "title": "SIP Trunk Failover Guide",
            "content": "Configure multi-carrier SIP failover with automatic retries.",
            "embedding": [0.9, 0.1, 0.0, 0.0],
        },
    )
    assert d1.status_code == 201
    d2 = client.post(
        f"{API_BASE_PATH}/indexes/{idx_id}/documents",
        headers=op_a,
        json={
            "title": "Billing Invoice Template",
            "content": "Monthly invoice ledger and tax summary.",
            "embedding": [0.0, 0.0, 0.9, 0.1],
        },
    )
    assert d2.status_code == 201

    search = client.post(
        f"{API_BASE_PATH}/indexes/{idx_id}/search",
        headers=op_a,
        json={
            "query_text": "SIP failover",
            "query_vector": [0.85, 0.15, 0.0, 0.0],
            "top_k": 2,
        },
    )
    assert search.status_code == 200
    assert search.json()["mode"] == "hybrid_rrf"
    assert search.json()["hits"][0]["title"] == "SIP Trunk Failover Guide"

    # Toggle per-tenant degraded mode (lexical-only fallback)
    deg = client.post(
        f"{API_BASE_PATH}/degraded-mode",
        headers=adm_a,
        json={"enabled": True},
    )
    assert deg.status_code == 200
    assert deg.json()["degraded_mode"] is True

    search_deg = client.post(
        f"{API_BASE_PATH}/indexes/{idx_id}/search",
        headers=op_a,
        json={
            "query_text": "SIP failover",
            "query_vector": [0.0, 0.0, 1.0, 0.0],
            "top_k": 2,
        },
    )
    assert search_deg.status_code == 200
    assert search_deg.json()["mode"] == "lexical_only_degraded"
    assert search_deg.json()["hits"][0]["vector_score"] == 0.0

    # Tenant B remains unaffected
    health_b = client.get(f"{API_BASE_PATH}/health", headers=op_b)
    assert health_b.status_code == 200
    assert health_b.json()["degraded_mode"] is False

    # Optimistic lock conflict (409)
    bad_patch = client.patch(
        f"{API_BASE_PATH}/indexes/{idx_id}",
        headers=op_a,
        json={"expected_version": 99, "index_name": "stale"},
    )
    assert bad_patch.status_code == 409

    ok_patch = client.patch(
        f"{API_BASE_PATH}/indexes/{idx_id}",
        headers=op_a,
        json={"expected_version": 1, "index_name": "voice-kb-v2"},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/indexes/{idx_id}", headers=op_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/indexes/{idx_id}", headers=op_a).status_code == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/indexes/{idx_id}", headers=op_a).status_code
        == 404
    )


def test_f14_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
    client, guard = _make_client(tmp_path)
    op = _headers(guard, "tenant-ui", RoleTier.EDITOR)

    sse = client.get(f"{API_BASE_PATH}/stream?max_events=2", headers=op)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers["content-type"]
    assert '"specversion": "1.0"' in sse.text

    ui = client.get(UI_BASE_PATH, headers=op)
    assert ui.status_code == 200
    assert "<form" in ui.text
    assert "fetch(" in ui.text
    assert ui.headers["cache-control"] == "no-store"

    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=op)
    assert ledger.status_code == 200
    assert "items" in ledger.json()
