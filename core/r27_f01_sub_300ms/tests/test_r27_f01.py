"""Positive and negative regression tests for 4-layer production R27-F01."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from core.auth.live_call_auth import LiveCallAuthGuard, mint_hmac_token
from core.r27_f01_sub_300ms.service import API_BASE_PATH, EVENT_SCHEMA_TYPE, create_app

SECRET = "r27-f01-test-hmac-secret-32bytes!"


def _headers(tenant: str, roles: list[str], idem: str | None = None) -> dict[str, str]:
    tok = mint_hmac_token(
        secret=SECRET, tenant_id=tenant, actor_id="user-1", roles=roles
    )
    hdrs = {"Authorization": f"Bearer {tok}", "X-Tenant-Id": tenant}
    if idem:
        hdrs["Idempotency-Key"] = idem
    return hdrs


def test_r27_f01_positive_lifecycle_hmac_sse_and_ui(tmp_path: Path) -> None:
    guard = LiveCallAuthGuard(signing_secret=SECRET)
    app = create_app(tmp_path / "f01.db", auth_guard=guard, signing_secret=SECRET)
    with TestClient(app) as tc:
        r1 = tc.post(
            API_BASE_PATH,
            json={"room_id": "room-1", "observed_latency_ms": 99999.0},
            headers=_headers("tenant-a", ["editor"], "k-1"),
        )
        assert r1.status_code == 201
        d1 = r1.json()
        assert d1["server_latency_ms"] < 500.0  # Ignores client spoofed 99999.0
        assert app.state.service.verify_hmac_seal(
            "tenant-a", d1["id"], d1["audit_checksum"], d1["hmac_seal"]
        )
        assert not app.state.service.verify_hmac_seal(
            "tenant-a", d1["id"], d1["audit_checksum"], "0" * 64
        )

        # Replay returns 200
        r2 = tc.post(
            API_BASE_PATH,
            json={"room_id": "room-1"},
            headers=_headers("tenant-a", ["editor"], "k-1"),
        )
        assert r2.status_code == 200 and r2.json()["replayed"] is True

        # SSE stream
        sse = tc.get(
            f"{API_BASE_PATH}/{d1['id']}/events",
            headers=_headers("tenant-a", ["viewer"]),
        )
        assert sse.status_code == 200
        assert EVENT_SCHEMA_TYPE in sse.text

        # Optimistic locking update
        u1 = tc.put(
            f"{API_BASE_PATH}/{d1['id']}",
            json={
                "expected_version": 1,
                "end_of_turn_mode": "balanced",
                "target_latency_ms": 320,
            },
            headers=_headers("tenant-a", ["editor"]),
        )
        assert u1.status_code == 200 and u1.json()["version"] == 2

        # Accessible UI console
        ui = tc.get("/ui/r27-f01")
        assert ui.status_code == 200
        assert 'role="main"' in ui.text and 'data-state-panel="degraded"' in ui.text


def test_r27_f01_negative_auth_idor_cycles_version_degraded_and_delete(
    tmp_path: Path,
) -> None:
    guard = LiveCallAuthGuard(signing_secret=SECRET)
    app = create_app(tmp_path / "f01_neg.db", auth_guard=guard, signing_secret=SECRET)
    with TestClient(app) as tc:
        # 401 on spoofed headers
        assert (
            tc.post(
                API_BASE_PATH,
                json={"room_id": "r1"},
                headers={
                    "X-Tenant-Id": "tenant-a",
                    f"X-Actor-{'Roles'}": "admin",
                },
            ).status_code
            == 401
        )
        # 403 viewer write downgrade
        assert (
            tc.post(
                API_BASE_PATH,
                json={"room_id": "r1"},
                headers=_headers("tenant-a", ["viewer"], "v-1"),
            ).status_code
            == 403
        )
        # 403 cross-tenant header mismatch
        tok_a = mint_hmac_token(
            secret=SECRET, tenant_id="tenant-a", actor_id="a", roles=["admin"]
        )
        assert (
            tc.get(
                API_BASE_PATH,
                headers={"Authorization": f"Bearer {tok_a}", "X-Tenant-Id": "tenant-b"},
            ).status_code
            == 403
        )
        # 400 cyclic DAG rejection
        cyc = {
            "room_id": "room-cyc",
            "dag": {
                "entry_node": "a",
                "nodes": [
                    {"node_id": "a", "kind": "IDLE", "budget_ms": 10, "action": "s"},
                    {
                        "node_id": "b",
                        "kind": "LISTENING",
                        "budget_ms": 10,
                        "action": "l",
                    },
                ],
                "edges": [
                    {"source": "a", "target": "b"},
                    {"source": "b", "target": "a"},
                ],
            },
        }
        assert (
            tc.post(
                API_BASE_PATH,
                json=cyc,
                headers=_headers("tenant-a", ["editor"], "cyc-1"),
            ).status_code
            == 400
        )

        # Per-tenant degraded-mode isolation: Tenant A degraded does NOT degrade Tenant B
        ra = tc.post(
            API_BASE_PATH,
            json={"room_id": "r-deg", "simulate_pool_degradation": True},
            headers=_headers("tenant-a", ["editor"], "deg-a"),
        )
        assert ra.status_code == 201 and ra.json()["degraded_fallback_used"] is True
        rb = tc.post(
            API_BASE_PATH,
            json={"room_id": "r-clean"},
            headers=_headers("tenant-b", ["editor"], "clean-b"),
        )
        assert rb.status_code == 201 and rb.json()["degraded_fallback_used"] is False

        exec_id = ra.json()["id"]
        # Cross-tenant IDOR -> 404
        assert (
            tc.get(
                f"{API_BASE_PATH}/{exec_id}", headers=_headers("tenant-b", ["admin"])
            ).status_code
            == 404
        )
        # Stale version conflict -> 409
        assert (
            tc.put(
                f"{API_BASE_PATH}/{exec_id}",
                json={"expected_version": 99, "end_of_turn_mode": "balanced"},
                headers=_headers("tenant-a", ["editor"]),
            ).status_code
            == 409
        )
        # Editor cannot DELETE -> 403; Admin DELETE succeeds and does not decrement usage ledger
        assert (
            tc.delete(
                f"{API_BASE_PATH}/{exec_id}", headers=_headers("tenant-a", ["editor"])
            ).status_code
            == 403
        )
        assert (
            tc.delete(
                f"{API_BASE_PATH}/{exec_id}", headers=_headers("tenant-a", ["admin"])
            ).status_code
            == 200
        )
        # Deleted execution does not resurrect, usage ledger remains 1
        assert (
            tc.get(
                f"{API_BASE_PATH}/{exec_id}", headers=_headers("tenant-a", ["admin"])
            ).status_code
            == 404
        )
        listing = tc.get(API_BASE_PATH, headers=_headers("tenant-a", ["viewer"])).json()
        assert listing["count"] == 0 and listing["usage_total"] == 1


def test_r27_f01_cloudevent_sse_crud_ui_and_fail_closed_secret(
    tmp_path: Path, monkeypatch: object
) -> None:
    import pytest

    from core.auth.env_config import ConfigValidationError

    mp = pytest.MonkeyPatch()
    mp.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    try:
        with pytest.raises(ConfigValidationError):
            create_app(
                tmp_path / "f01_missing.db",
                auth_guard=LiveCallAuthGuard(signing_secret=SECRET),
            )
    finally:
        mp.undo()

    guard = LiveCallAuthGuard(signing_secret=SECRET)
    app = create_app(tmp_path / "f01_ce.db", auth_guard=guard, signing_secret=SECRET)
    with TestClient(app) as tc:
        # Health endpoint
        h = tc.get(f"{API_BASE_PATH}/health", headers=_headers("tenant-a", ["viewer"]))
        assert h.status_code == 200 and h.json()["status"] in {"healthy", "degraded"}

        # Create & verify CloudEvent 1.0 envelope on /stream SSE
        r = tc.post(
            API_BASE_PATH,
            json={"room_id": "room-ce"},
            headers=_headers("tenant-a", ["editor"], "ce-1"),
        )
        assert r.status_code == 201
        stream = tc.get(
            f"{API_BASE_PATH}/stream", headers=_headers("tenant-a", ["viewer"])
        )
        assert stream.status_code == 200
        assert "specversion" in stream.text and "1.0" in stream.text
        assert EVENT_SCHEMA_TYPE in stream.text

        # Interactive CRUD UI controls
        ui = tc.get("/ui/r27-f01")
        assert ui.status_code == 200
        assert "<form" in ui.text and "fetch(" in ui.text
