"""Positive and negative regression tests for R27-F53 WebRTC Screen-Vision."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f53_webrtc_screen_vision import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_screen_vision_app,
)

_AUTH_SECRET = "test-f53-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f53-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_screen_vision_app(
        db_path=tmp_path / "r27_f53.sqlite3",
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


def test_f53_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_screen_vision_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f53_unauthenticated_and_forbidden_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/events/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/pipelines").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401

    viewer = _headers("tenant-rbac", RoleTier.VIEWER)
    editor = _headers("tenant-rbac", RoleTier.EDITOR)
    assert (
        client.post(
            f"{API_BASE_PATH}/pipelines",
            headers=viewer,
            json={"pipeline_name": "blocked-pipe"},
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


def test_f53_crud_pii_blur_frame_diff_degraded_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/pipelines",
        headers={**ed_a, "Idempotency-Key": "idem-f53-1"},
        json={
            "pipeline_name": "screen-vision-prod",
            "resolution": "1080p",
            "frame_diff_threshold_pct": 5.0,
            "vlm_target": "r38_vlm",
        },
    )
    assert r1.status_code == 201
    pipeline_id = r1.json()["item"]["id"]

    # Idempotency deduplication
    r1_dup = client.post(
        f"{API_BASE_PATH}/pipelines",
        headers={**ed_a, "Idempotency-Key": "idem-f53-1"},
        json={"pipeline_name": "screen-vision-prod"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == pipeline_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/pipelines/{pipeline_id}", headers=ed_b).status_code
        == 404
    )

    # Missing PII blur rejected with 403
    no_blur = client.post(
        f"{API_BASE_PATH}/pipelines/{pipeline_id}/analyze-frame",
        headers=ed_a,
        json={"frame_diff_pct": 12.0, "pii_blur_applied": False},
    )
    assert no_blur.status_code == 403
    assert no_blur.json()["code"] == "PII_BLUR_REQUIRED"

    # Below threshold skips VLM dispatch
    skipped = client.post(
        f"{API_BASE_PATH}/pipelines/{pipeline_id}/analyze-frame",
        headers=ed_a,
        json={"frame_diff_pct": 2.3, "pii_blur_applied": True},
    )
    assert skipped.status_code == 201
    skip_frame = skipped.json()["frame"]
    assert skip_frame["dispatched_to_vlm"] is False
    assert skip_frame["resolution_used"] == "1080p"
    assert isinstance(skip_frame["latency_ms"], float)
    assert skip_frame["latency_ms"] >= 0.0

    # At or above threshold dispatches to VLM
    dispatched = client.post(
        f"{API_BASE_PATH}/pipelines/{pipeline_id}/analyze-frame",
        headers=ed_a,
        json={"frame_diff_pct": 12.5, "pii_blur_applied": True},
    )
    assert dispatched.status_code == 201
    disp_frame = dispatched.json()["frame"]
    assert disp_frame["dispatched_to_vlm"] is True
    assert disp_frame["resolution_used"] == "1080p"

    # Degraded mode downshifts resolution_used to 720p_coarse_diff (per tenant)
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    deg = client.post(
        f"{API_BASE_PATH}/pipelines/{pipeline_id}/analyze-frame",
        headers=ed_a,
        json={"frame_diff_pct": 18.0, "pii_blur_applied": True},
    )
    assert deg.status_code == 201
    deg_frame = deg.json()["frame"]
    assert deg_frame["resolution_used"] == "720p_coarse_diff"
    assert deg_frame["dispatched_to_vlm"] is True
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409) & valid PATCH update
    assert (
        client.patch(
            f"{API_BASE_PATH}/pipelines/{pipeline_id}",
            headers=ed_a,
            json={"expected_version": 99, "resolution": "1440p"},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/pipelines/{pipeline_id}",
        headers=ed_a,
        json={
            "expected_version": 1,
            "resolution": "1440p",
            "frame_diff_threshold_pct": 8.0,
        },
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2
    assert ok_patch.json()["item"]["resolution"] == "1440p"
    assert ok_patch.json()["item"]["frame_diff_threshold_pct"] == 8.0

    # Cascading delete without resurrection
    assert (
        client.delete(
            f"{API_BASE_PATH}/pipelines/{pipeline_id}", headers=ed_a
        ).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/pipelines/{pipeline_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(
            f"{API_BASE_PATH}/pipelines/{pipeline_id}", headers=ed_a
        ).status_code
        == 404
    )


def test_f53_pagination_ledger_verify_circuit_breaker_sse_and_ui(
    tmp_path: Path,
) -> None:
    client = _make_client(tmp_path)
    ed = _headers("tenant-ops", RoleTier.EDITOR)
    adm = _headers("tenant-ops", RoleTier.ADMIN)

    for idx in range(3):
        res = client.post(
            f"{API_BASE_PATH}/pipelines",
            headers=ed,
            json={"pipeline_name": f"pipe-{idx}"},
        )
        assert res.status_code == 201

    page1 = client.get(f"{API_BASE_PATH}/pipelines?limit=2&offset=0", headers=ed)
    assert page1.status_code == 200
    p1 = page1.json()
    assert len(p1["items"]) == 2
    assert p1["total"] == 3
    assert p1["limit"] == 2
    assert p1["offset"] == 0
    assert p1["has_more"] is True

    page2 = client.get(f"{API_BASE_PATH}/pipelines?limit=2&offset=2", headers=ed)
    assert page2.status_code == 200
    p2 = page2.json()
    assert len(p2["items"]) == 1
    assert p2["has_more"] is False

    # Ledger & HMAC verification endpoint
    ledger = client.get(f"{API_BASE_PATH}/ledger", headers=ed)
    assert ledger.status_code == 200
    assert len(ledger.json()["items"]) >= 3

    verify = client.get(f"{API_BASE_PATH}/ledger/verify", headers=ed)
    assert verify.status_code == 200
    assert verify.json()["verified"] is True

    # Circuit breaker trip -> 503 CIRCUIT_OPEN -> reset -> 200
    cb_state = client.get(f"{API_BASE_PATH}/circuit-breaker", headers=ed)
    assert cb_state.status_code == 200
    assert (
        client.post(f"{API_BASE_PATH}/circuit-breaker/trip", headers=adm).status_code
        == 200
    )
    tripped = client.get(f"{API_BASE_PATH}/ledger/verify", headers=ed)
    assert tripped.status_code == 503
    assert tripped.json()["code"] == "CIRCUIT_OPEN"
    assert (
        client.post(f"{API_BASE_PATH}/circuit-breaker/reset", headers=adm).status_code
        == 200
    )
    assert client.get(f"{API_BASE_PATH}/ledger/verify", headers=ed).status_code == 200

    # SSE stream
    sse = client.get(f"{API_BASE_PATH}/events/stream?max_events=2", headers=ed)
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers["content-type"]
    assert '"specversion": "1.0"' in sse.text

    # UI console includes PATCH update form and authenticated fetch()
    ui = client.get(UI_BASE_PATH, headers=ed)
    assert ui.status_code == 200
    assert "<form" in ui.text
    assert "f53-update-form" in ui.text
    assert 'method: "PATCH"' in ui.text
    assert "expected_version" in ui.text
    assert "fetch(" in ui.text
    assert ui.headers["cache-control"] == "no-store"
