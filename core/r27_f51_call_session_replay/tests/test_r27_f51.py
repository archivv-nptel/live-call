"""Positive and negative regression tests for R27-F51 Call-Session Replay & Diff."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f51_call_session_replay import (
    API_BASE_PATH,
    FEATURE_ID,
    UI_BASE_PATH,
    CallSessionReplayRepository,
    create_call_session_replay_app,
)

_AUTH_SECRET = "test-f51-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f51-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_call_session_replay_app(
        db_path=tmp_path / "r27_f51.sqlite3",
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


def test_f51_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_call_session_replay_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f51_auth_401_and_rbac_403(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    viewer = _headers("tenant-a", RoleTier.VIEWER)
    editor = _headers("tenant-a", RoleTier.EDITOR)

    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/sessions").status_code == 401
    assert client.get(f"{API_BASE_PATH}/events/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/ledger/verify").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401

    assert (
        client.post(
            f"{API_BASE_PATH}/sessions",
            headers=viewer,
            json={"session_name": "denied", "call_id": "call-denied"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode",
            headers=editor,
            json={"enabled": True},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"{API_BASE_PATH}/circuit-breaker/trip",
            headers=editor,
        ).status_code
        == 403
    )


def test_f51_crud_pii_idempotency_diff_degraded_and_cascade(tmp_path: Path) -> None:
    db_file = tmp_path / "r27_f51_crud.sqlite3"
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_call_session_replay_app(
        db_path=db_file, auth_guard=guard, seal_secret=_SEAL_SECRET
    )
    client = TestClient(app)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    # Unmasked PII rejected with 403
    pii_err = client.post(
        f"{API_BASE_PATH}/sessions",
        headers=ed_a,
        json={"session_name": "bad-pii", "call_id": "call-pii", "pii_masked": False},
    )
    assert pii_err.status_code == 403
    assert pii_err.json()["code"] == "UNMASKED_PII_REJECTED"

    # Create session with Idempotency-Key
    r1 = client.post(
        f"{API_BASE_PATH}/sessions",
        headers={**ed_a, "Idempotency-Key": "idem-f51-1"},
        json={
            "session_name": "baseline-replay",
            "call_id": "call-5101",
            "format_mode": "opus_event_json",
            "pii_masked": True,
        },
    )
    assert r1.status_code == 201
    session_id = r1.json()["item"]["id"]
    assert r1.headers["cache-control"] == "no-store"

    # Idempotency deduplication
    r1_dup = client.post(
        f"{API_BASE_PATH}/sessions",
        headers={**ed_a, "Idempotency-Key": "idem-f51-1"},
        json={"session_name": "baseline-replay", "call_id": "call-5101"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == session_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/sessions/{session_id}", headers=ed_b).status_code
        == 404
    )

    # Deterministic replay diff produces identical hash across repeated runs
    d1 = client.post(
        f"{API_BASE_PATH}/sessions/{session_id}/replay-diff",
        headers=ed_a,
        json={"baseline_turn_ms": 340, "candidate_turn_ms": 295},
    )
    d2 = client.post(
        f"{API_BASE_PATH}/sessions/{session_id}/replay-diff",
        headers=ed_a,
        json={"baseline_turn_ms": 340, "candidate_turn_ms": 295},
    )
    assert d1.status_code == 201
    assert d2.status_code == 201
    diff1 = d1.json()["diff"]
    diff2 = d2.json()["diff"]
    assert diff1["delta_ms"] == -45
    assert diff1["replay_mode"] == "opus_event_json"
    assert diff1["deterministic_hash"] == diff2["deterministic_hash"]
    assert len(diff1["deterministic_hash"]) == 64

    # Degraded mode persists in SQLite and switches replay mode to event_json_only_fallback
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    repo_reloaded = CallSessionReplayRepository(db_file, _SEAL_SECRET.encode())
    assert repo_reloaded.is_degraded("tenant-a") is True
    assert repo_reloaded.is_degraded("tenant-b") is False

    deg_diff = client.post(
        f"{API_BASE_PATH}/sessions/{session_id}/replay-diff",
        headers=ed_a,
        json={"baseline_turn_ms": 340, "candidate_turn_ms": 295},
    )
    assert deg_diff.status_code == 201
    assert deg_diff.json()["diff"]["replay_mode"] == "event_json_only_fallback"
    assert deg_diff.json()["diff"]["deterministic_hash"] != diff1["deterministic_hash"]
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409) & valid PATCH
    assert (
        client.patch(
            f"{API_BASE_PATH}/sessions/{session_id}",
            headers=ed_a,
            json={"expected_version": 99, "status": "archived"},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/sessions/{session_id}",
        headers=ed_a,
        json={"expected_version": 1, "status": "archived", "session_name": "renamed"},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2
    assert ok_patch.json()["item"]["status"] == "archived"
    assert ok_patch.json()["item"]["session_name"] == "renamed"

    # Cascading delete removes child diffs without resurrection
    assert (
        client.delete(
            f"{API_BASE_PATH}/sessions/{session_id}", headers=ed_a
        ).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/sessions/{session_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(
            f"{API_BASE_PATH}/sessions/{session_id}", headers=ed_a
        ).status_code
        == 404
    )
    with sqlite3.connect(str(db_file)) as conn:
        remaining = conn.execute(
            "SELECT COUNT(*) FROM live_call_replay_diffs_f51 WHERE session_id = ?",
            (session_id,),
        ).fetchone()[0]
    assert remaining == 0


def test_f51_pagination_ledger_verify_and_circuit_breaker(tmp_path: Path) -> None:
    db_file = tmp_path / "r27_f51_hardening.sqlite3"
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_call_session_replay_app(
        db_path=db_file, auth_guard=guard, seal_secret=_SEAL_SECRET
    )
    client = TestClient(app)
    ed = _headers("tenant-h", RoleTier.EDITOR)
    adm = _headers("tenant-h", RoleTier.ADMIN)

    for idx in range(3):
        res = client.post(
            f"{API_BASE_PATH}/sessions",
            headers=ed,
            json={"session_name": f"sess-{idx}", "call_id": f"call-{idx}"},
        )
        assert res.status_code == 201

    page1 = client.get(f"{API_BASE_PATH}/sessions?limit=2&offset=0", headers=ed)
    assert page1.status_code == 200
    body1 = page1.json()
    assert len(body1["items"]) == 2
    assert body1["total"] == 3
    assert body1["limit"] == 2
    assert body1["offset"] == 0
    assert body1["has_more"] is True
    assert "elapsed_ms" in body1

    page2 = client.get(f"{API_BASE_PATH}/sessions?limit=2&offset=2", headers=ed)
    assert page2.status_code == 200
    assert len(page2.json()["items"]) == 1
    assert page2.json()["has_more"] is False

    # Ledger list + cryptographic verify
    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=ed)
    assert ledger.status_code == 200
    assert len(ledger.json()["items"]) == 3

    verify = client.get(f"{API_BASE_PATH}/ledger/verify", headers=ed)
    assert verify.status_code == 200
    vbody = verify.json()
    assert vbody["feature_id"] == FEATURE_ID
    assert vbody["verified"] is True
    assert vbody["checked"] == 3
    assert vbody["tampered_ids"] == []

    # Circuit breaker trip -> 503 on verify -> reset -> 200
    assert (
        client.post(f"{API_BASE_PATH}/circuit-breaker/trip", headers=adm).status_code
        == 200
    )
    cb_state = client.get(f"{API_BASE_PATH}/circuit-breaker", headers=ed)
    assert cb_state.status_code == 200
    assert cb_state.json()["circuit"]["state"] == "OPEN"

    blocked = client.get(f"{API_BASE_PATH}/ledger/verify", headers=ed)
    assert blocked.status_code == 503
    assert blocked.json()["code"] == "CIRCUIT_OPEN"

    assert (
        client.post(f"{API_BASE_PATH}/circuit-breaker/reset", headers=adm).status_code
        == 200
    )
    assert client.get(f"{API_BASE_PATH}/ledger/verify", headers=ed).status_code == 200

    # Tamper detection returns 409
    with sqlite3.connect(str(db_file)) as conn:
        conn.execute(
            "UPDATE live_call_replay_usage_ledger_f51 SET payload_json = ? WHERE tenant_id = ?",
            ('{"tampered":true}', "tenant-h"),
        )
        conn.commit()
    tampered = client.get(f"{API_BASE_PATH}/ledger/verify", headers=ed)
    assert tampered.status_code == 409
    assert tampered.json()["verified"] is False
    assert tampered.json()["code"] == "LEDGER_INTEGRITY_VIOLATION"


def test_f51_sse_stream_and_ui_console_forms(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed = _headers("tenant-ui", RoleTier.EDITOR)

    sse = client.get(f"{API_BASE_PATH}/events/stream?max_events=2", headers=ed)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers["content-type"]
    assert sse.headers["cache-control"] == "no-store"
    assert '"specversion": "1.0"' in sse.text

    ui = client.get(UI_BASE_PATH, headers=ed)
    assert ui.status_code == 200
    assert ui.headers["cache-control"] == "no-store"
    assert "<form" in ui.text
    assert "fetch(" in ui.text
    assert 'method: "PATCH"' in ui.text
    assert 'name="expected_version"' in ui.text
    assert "/replay-diff" in ui.text
    assert 'method: "DELETE"' in ui.text
    assert "/degraded-mode" in ui.text
