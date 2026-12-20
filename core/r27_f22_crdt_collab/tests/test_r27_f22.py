"""Positive and negative regression tests for R27-F22 CRDT Co-Editing."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f22_crdt_collab import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_crdt_collab_app,
)

_AUTH_SECRET = "test-f22-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f22-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_crdt_collab_app(
        db_path=tmp_path / "r27_f22.sqlite3",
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


def test_f22_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_crdt_collab_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f22_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/documents").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f22_crdt_convergence_locking_degraded_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/documents",
        headers={**ed_a, "Idempotency-Key": "idem-f22-1"},
        json={"doc_title": "call-notes", "max_editors": 12},
    )
    assert r1.status_code == 201
    doc_id = r1.json()["item"]["id"]

    # Idempotent replay returns identical document ID
    r1_dup = client.post(
        f"{API_BASE_PATH}/documents",
        headers={**ed_a, "Idempotency-Key": "idem-f22-1"},
        json={"doc_title": "call-notes", "max_editors": 12},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == doc_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/documents/{doc_id}", headers=ed_b).status_code
        == 404
    )

    # Apply newer delta (clock_seq=5)
    d1 = client.post(
        f"{API_BASE_PATH}/documents/{doc_id}/deltas",
        headers=ed_a,
        json={
            "client_id": "client-a",
            "clock_seq": 5,
            "key_name": "summary",
            "value_text": "latest-text",
        },
    )
    assert d1.status_code == 200
    assert d1.json()["applied"] is True
    assert d1.json()["winner"]["value"] == "latest-text"
    assert d1.json()["item"]["version"] == 2

    # Out-of-order stale delta (clock_seq=3) is ignored
    d2 = client.post(
        f"{API_BASE_PATH}/documents/{doc_id}/deltas",
        headers=ed_a,
        json={
            "client_id": "client-b",
            "clock_seq": 3,
            "key_name": "summary",
            "value_text": "stale-text",
        },
    )
    assert d2.status_code == 200
    assert d2.json()["applied"] is False
    assert d2.json()["winner"]["value"] == "latest-text"
    assert d2.json()["item"]["content_map"]["summary"]["value"] == "latest-text"

    # Equal clock tie-break favors lexicographically higher client_id
    d3 = client.post(
        f"{API_BASE_PATH}/documents/{doc_id}/deltas",
        headers=ed_a,
        json={
            "client_id": "client-z",
            "clock_seq": 5,
            "key_name": "summary",
            "value_text": "tie-break-winner",
        },
    )
    assert d3.status_code == 200
    assert d3.json()["applied"] is True
    assert d3.json()["winner"]["value"] == "tie-break-winner"

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/documents/{doc_id}",
            headers=ed_a,
            json={"expected_version": 99, "doc_title": "bad-update"},
        ).status_code
        == 409
    )
    cur_ver = d3.json()["item"]["version"]
    ok_patch = client.patch(
        f"{API_BASE_PATH}/documents/{doc_id}",
        headers=ed_a,
        json={"expected_version": cur_ver, "doc_title": "call-notes-final"},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["doc_title"] == "call-notes-final"
    assert ok_patch.json()["item"]["version"] == cur_ver + 1

    # Per-tenant degraded read-only mode rejects delta writes with 409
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
    blocked = client.post(
        f"{API_BASE_PATH}/documents/{doc_id}/deltas",
        headers=ed_a,
        json={
            "client_id": "client-z",
            "clock_seq": 10,
            "key_name": "summary",
            "value_text": "blocked-while-degraded",
        },
    )
    assert blocked.status_code == 409
    assert blocked.json()["code"] == "DEGRADED_READ_ONLY"

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/documents/{doc_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/documents/{doc_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/documents/{doc_id}", headers=ed_a).status_code
        == 404
    )


def test_f22_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
