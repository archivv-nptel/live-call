"""Positive and negative regression tests for R27-F15 CI Quality Suite."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f15_ci_suite import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_ci_suite_app,
)

_AUTH_SECRET = "test-f15-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f15-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> tuple[TestClient, LiveCallAuthGuard]:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_ci_suite_app(
        db_path=tmp_path / "r27_f15.sqlite3",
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


def test_f15_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_ci_suite_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f15_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/suites").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f15_crud_snapshot_evaluation_and_isolation(tmp_path: Path) -> None:
    client, guard = _make_client(tmp_path)
    op_a = _headers(guard, "tenant-a", RoleTier.EDITOR)
    adm_a = _headers(guard, "tenant-a", RoleTier.ADMIN)
    op_b = _headers(guard, "tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/suites",
        headers={**op_a, "Idempotency-Key": "idem-f15-1"},
        json={
            "suite_name": "contract-gate-v1",
            "runtime_budget_sec": 480,
            "p95_latency_budget_ms": 250,
            "error_rate_budget_pct": 0.5,
        },
    )
    assert r1.status_code == 201
    suite_id = r1.json()["item"]["id"]

    r1_dup = client.post(
        f"{API_BASE_PATH}/suites",
        headers={**op_a, "Idempotency-Key": "idem-f15-1"},
        json={"suite_name": "contract-gate-v1"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == suite_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/suites/{suite_id}", headers=op_b).status_code
        == 404
    )

    # Passing run
    ok_run = client.post(
        f"{API_BASE_PATH}/suites/{suite_id}/runs",
        headers=op_a,
        json={
            "commit_sha": "abc1234",
            "contract_passed": True,
            "total_tests": 120,
            "failed_tests": 0,
            "skipped_tests": 0,
            "runtime_sec": 45.0,
            "p95_latency_ms": 110.0,
        },
    )
    assert ok_run.status_code == 201
    assert ok_run.json()["run"]["verdict"] == "PASSED"

    # Failing run (skipped tests + latency budget exceeded)
    fail_run = client.post(
        f"{API_BASE_PATH}/suites/{suite_id}/runs",
        headers=op_a,
        json={
            "commit_sha": "def5678",
            "contract_passed": True,
            "total_tests": 120,
            "failed_tests": 0,
            "skipped_tests": 2,
            "runtime_sec": 520.0,
            "p95_latency_ms": 310.0,
        },
    )
    assert fail_run.status_code == 201
    assert fail_run.json()["run"]["verdict"] == "FAILED"
    reasons = fail_run.json()["run"]["failure_reasons"]
    assert "SKIPPED_TESTS:2" in reasons
    assert "RUNTIME_BUDGET_EXCEEDED" in reasons
    assert "P95_LATENCY_BUDGET_EXCEEDED" in reasons

    # Degraded mode skips latency/runtime budgets but still rejects skipped/failed
    deg = client.post(
        f"{API_BASE_PATH}/degraded-mode",
        headers=adm_a,
        json={"enabled": True},
    )
    assert deg.status_code == 200
    deg_run = client.post(
        f"{API_BASE_PATH}/suites/{suite_id}/runs",
        headers=op_a,
        json={
            "commit_sha": "999aaaa",
            "contract_passed": True,
            "total_tests": 100,
            "failed_tests": 0,
            "skipped_tests": 0,
            "runtime_sec": 999.0,
            "p95_latency_ms": 999.0,
        },
    )
    assert deg_run.status_code == 201
    assert deg_run.json()["run"]["verdict"] == "PASSED"

    # Tenant B unaffected
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=op_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409)
    assert (
        client.patch(
            f"{API_BASE_PATH}/suites/{suite_id}",
            headers=op_a,
            json={"expected_version": 99, "suite_name": "stale"},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/suites/{suite_id}",
        headers=op_a,
        json={"expected_version": 1, "suite_name": "contract-gate-v2"},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/suites/{suite_id}", headers=op_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/suites/{suite_id}", headers=op_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/suites/{suite_id}", headers=op_a).status_code
        == 404
    )


def test_f15_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
