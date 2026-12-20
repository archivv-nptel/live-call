"""Positive and negative regression tests for R27-F30 Neural OCR & Attachment Ingestion."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f30_neural_ocr import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_neural_ocr_app,
)

_AUTH_SECRET = "test-f30-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f30-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_neural_ocr_app(
        db_path=tmp_path / "r27_f30.sqlite3",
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


def test_f30_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_neural_ocr_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f30_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/pipelines").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f30_crud_confidence_routing_markdown_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/pipelines",
        headers={**ed_a, "Idempotency-Key": "idem-f30-1"},
        json={"pipeline_name": "invoice-ingest", "confidence_threshold": 0.85},
    )
    assert r1.status_code == 201
    pipe_id = r1.json()["item"]["id"]

    r1_dup = client.post(
        f"{API_BASE_PATH}/pipelines",
        headers={**ed_a, "Idempotency-Key": "idem-f30-1"},
        json={"pipeline_name": "invoice-ingest"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == pipe_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/pipelines/{pipe_id}", headers=ed_b).status_code
        == 404
    )

    # High confidence -> tesseract_cpu_fastpath; low confidence -> minicpm_v_vision_fallback
    hi = client.post(
        f"{API_BASE_PATH}/pipelines/{pipe_id}/extract",
        headers=ed_a,
        json={
            "filename": "bill.png",
            "raw_text": "Item,Amount\nSIP Trunk,25.00",
            "observed_confidence": 0.94,
        },
    )
    assert hi.status_code == 201
    assert hi.json()["job"]["selected_engine"] == "tesseract_cpu_fastpath"
    assert "| Item | Amount |" in hi.json()["job"]["markdown_table"]
    assert len(hi.json()["job"]["word_boxes"]) >= 4

    lo = client.post(
        f"{API_BASE_PATH}/pipelines/{pipe_id}/extract",
        headers=ed_a,
        json={
            "filename": "blurry.jpg",
            "raw_text": "Total,99.00",
            "observed_confidence": 0.45,
        },
    )
    assert lo.status_code == 201
    assert lo.json()["job"]["selected_engine"] == "minicpm_v_vision_fallback"

    # Per-tenant degraded mode forces CPU fast-path even on low confidence
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    lo_deg = client.post(
        f"{API_BASE_PATH}/pipelines/{pipe_id}/extract",
        headers=ed_a,
        json={
            "filename": "blurry2.jpg",
            "raw_text": "Total,10.00",
            "observed_confidence": 0.4,
        },
    )
    assert lo_deg.json()["job"]["selected_engine"] == "tesseract_cpu_fastpath"
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/pipelines/{pipe_id}",
            headers=ed_a,
            json={"expected_version": 99, "confidence_threshold": 0.9},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/pipelines/{pipe_id}",
        headers=ed_a,
        json={"expected_version": 1, "confidence_threshold": 0.9},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/pipelines/{pipe_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/pipelines/{pipe_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/pipelines/{pipe_id}", headers=ed_a).status_code
        == 404
    )


def test_f30_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
