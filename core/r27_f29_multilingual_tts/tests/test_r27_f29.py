"""Positive and negative regression tests for R27-F29 Multilingual TTS & Voice Mode."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f29_multilingual_tts import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_multilingual_tts_app,
)

_AUTH_SECRET = "test-f29-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f29-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_multilingual_tts_app(
        db_path=tmp_path / "r27_f29.sqlite3",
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


def test_f29_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_multilingual_tts_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f29_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/sessions").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f29_crud_voice_commands_degraded_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/sessions",
        headers={**ed_a, "Idempotency-Key": "idem-f29-1"},
        json={"session_name": "desk-es", "locale_code": "es-MX", "codec": "opus"},
    )
    assert r1.status_code == 201
    sess_id = r1.json()["item"]["id"]

    r1_dup = client.post(
        f"{API_BASE_PATH}/sessions",
        headers={**ed_a, "Idempotency-Key": "idem-f29-1"},
        json={"session_name": "desk-es"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == sess_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/sessions/{sess_id}", headers=ed_b).status_code
        == 404
    )

    # Voice command classification & TTFA SLA (< 220ms)
    cmd = client.post(
        f"{API_BASE_PATH}/sessions/{sess_id}/commands",
        headers=ed_a,
        json={"utterance_text": "Please transfer me to a human agent"},
    )
    assert cmd.status_code == 201
    assert cmd.json()["command"]["detected_intent"] == "transfer_call"
    assert cmd.json()["command"]["estimated_ttfa_ms"] < 220
    assert cmd.json()["command"]["dispatch_mode"] == "streaming_opus"

    # Per-tenant degraded mode switches to text fallback for tenant-a only
    assert (
        client.post(
            f"{API_BASE_PATH}/degraded-mode", headers=adm_a, json={"enabled": True}
        ).status_code
        == 200
    )
    cmd_deg = client.post(
        f"{API_BASE_PATH}/sessions/{sess_id}/commands",
        headers=ed_a,
        json={"utterance_text": "mute microphone"},
    )
    assert cmd_deg.status_code == 201
    assert cmd_deg.json()["command"]["dispatch_mode"] == "degraded_text_fallback"
    assert (
        client.get(f"{API_BASE_PATH}/health", headers=ed_b).json()["degraded_mode"]
        is False
    )

    # Optimistic lock conflict (409) & valid update
    assert (
        client.patch(
            f"{API_BASE_PATH}/sessions/{sess_id}",
            headers=ed_a,
            json={"expected_version": 99, "locale_code": "fr-FR"},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/sessions/{sess_id}",
        headers=ed_a,
        json={"expected_version": 1, "locale_code": "fr-FR"},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/sessions/{sess_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/sessions/{sess_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/sessions/{sess_id}", headers=ed_a).status_code
        == 404
    )


def test_f29_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
