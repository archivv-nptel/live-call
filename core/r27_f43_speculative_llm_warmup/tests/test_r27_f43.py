"""Positive and negative regression tests for R27-F43 Speculative Pre-Utterance LLM Warmup."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f43_speculative_llm_warmup import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_speculative_warmup_app,
)

_AUTH_SECRET = "test-f43-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f43-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_speculative_warmup_app(
        db_path=tmp_path / "r27_f43.sqlite3",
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


def test_f43_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_speculative_warmup_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f43_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/policies").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f43_crud_confidence_gate_degraded_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/policies",
        headers={**ed_a, "Idempotency-Key": "idem-f43-1"},
        json={
            "policy_name": "default-warmup",
            "confidence_gate": 0.75,
            "max_prefetch_tokens": 128,
        },
    )
    assert r1.status_code == 201
    policy_id = r1.json()["item"]["id"]

    # Idempotency deduplication returns the same policy
    r1_dup = client.post(
        f"{API_BASE_PATH}/policies",
        headers={**ed_a, "Idempotency-Key": "idem-f43-1"},
        json={"policy_name": "default-warmup"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == policy_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/policies/{policy_id}", headers=ed_b).status_code
        == 404
    )

    # Confidence >= 0.75 triggers speculative prefetch with saved_latency_ms=145
    p_hit = client.post(
        f"{API_BASE_PATH}/policies/{policy_id}/prefetch",
        headers=ed_a,
        json={
            "interim_transcript": "Can you transfer me to billing",
            "confidence": 0.75,
        },
    )
    assert p_hit.status_code == 201
    assert p_hit.json()["prefetch"]["decision"] == "prefetched"
    assert p_hit.json()["prefetch"]["saved_latency_ms"] == 145

    # Confidence < 0.75 discards prefetch with saved_latency_ms=0
    p_miss = client.post(
        f"{API_BASE_PATH}/policies/{policy_id}/prefetch",
        headers=ed_a,
        json={
            "interim_transcript": "uh maybe",
            "confidence": 0.62,
        },
    )
    assert p_miss.status_code == 201
    assert p_miss.json()["prefetch"]["decision"] == "discarded_low_confidence"
    assert p_miss.json()["prefetch"]["saved_latency_ms"] == 0

    # Per-tenant degraded mode bypasses speculative prefetch
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    p_deg = client.post(
        f"{API_BASE_PATH}/policies/{policy_id}/prefetch",
        headers=ed_a,
        json={
            "interim_transcript": "Please schedule a follow up",
            "confidence": 0.95,
        },
    )
    assert p_deg.status_code == 201
    assert p_deg.json()["prefetch"]["decision"] == "bypassed_degraded"
    assert p_deg.json()["prefetch"]["saved_latency_ms"] == 0
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/policies/{policy_id}",
            headers=ed_a,
            json={"expected_version": 99, "confidence_gate": 0.85},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/policies/{policy_id}",
        headers=ed_a,
        json={"expected_version": 1, "confidence_gate": 0.85},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2
    assert ok_patch.json()["item"]["confidence_gate"] == 0.85

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/policies/{policy_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/policies/{policy_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/policies/{policy_id}", headers=ed_a).status_code
        == 404
    )


def test_f43_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
