"""Positive and negative regression tests for R27-F26 Branded Email Edge."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.auth.env_config import ConfigValidationError
from core.auth.live_call_auth import LiveCallAuthGuard, RoleTier, mint_hmac_token
from core.r27_f26_branded_email import (
    API_BASE_PATH,
    UI_BASE_PATH,
    create_branded_email_app,
)

_AUTH_SECRET = "test-f26-auth-signing-secret-0123456789abcdef"
_SEAL_SECRET = "test-f26-seal-signing-secret-0123456789abcdef"


def _make_client(tmp_path: Path) -> TestClient:
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    app = create_branded_email_app(
        db_path=tmp_path / "r27_f26.sqlite3",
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


def test_f26_fail_closed_missing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_CALL_SEAL_SECRET", raising=False)
    guard = LiveCallAuthGuard(signing_secret=_AUTH_SECRET)
    with pytest.raises(ConfigValidationError):
        create_branded_email_app(
            db_path=tmp_path / "missing_secret.sqlite3", auth_guard=guard
        )


def test_f26_unauthenticated_requests_rejected(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get(f"{API_BASE_PATH}/health").status_code == 401
    assert client.get(f"{API_BASE_PATH}/stream?max_events=1").status_code == 401
    assert client.get(f"{API_BASE_PATH}/domains").status_code == 401
    assert client.get(UI_BASE_PATH).status_code == 401


def test_f26_crud_dkim_dispatch_degraded_and_isolation(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ed_a = _headers("tenant-a", RoleTier.EDITOR)
    adm_a = _headers("tenant-a", RoleTier.ADMIN)
    ed_b = _headers("tenant-b", RoleTier.EDITOR)

    r1 = client.post(
        f"{API_BASE_PATH}/domains",
        headers={**ed_a, "Idempotency-Key": "idem-f26-1"},
        json={
            "sender_domain": "mail.alpha.example",
            "dkim_selector": "s2026",
            "mta_sts_mode": "enforce",
        },
    )
    assert r1.status_code == 201
    domain_id = r1.json()["item"]["id"]

    # Idempotency deduplication
    r1_dup = client.post(
        f"{API_BASE_PATH}/domains",
        headers={**ed_a, "Idempotency-Key": "idem-f26-1"},
        json={"sender_domain": "mail.alpha.example"},
    )
    assert r1_dup.status_code == 201
    assert r1_dup.json()["item"]["id"] == domain_id

    # Cross-tenant isolation
    assert (
        client.get(f"{API_BASE_PATH}/domains/{domain_id}", headers=ed_b).status_code
        == 404
    )

    # Signed outbound DKIM dispatch
    d_out = client.post(
        f"{API_BASE_PATH}/domains/{domain_id}/dispatch",
        headers=ed_a,
        json={
            "recipient_email": "caller@customer.example",
            "subject": "Call Follow-up",
            "body": "Here is your summary.",
            "direction": "outbound",
        },
    )
    assert d_out.status_code == 201
    delivery = d_out.json()["delivery"]
    assert delivery["delivery_status"] == "enqueued"
    assert delivery["dkim_signature"].startswith(
        "v=1; a=hmac-sha256; d=mail.alpha.example; s=s2026; bh="
    )
    assert "; b=" in delivery["dkim_signature"]

    # Inbound reply pipe ingestion
    d_in = client.post(
        f"{API_BASE_PATH}/domains/{domain_id}/dispatch",
        headers=ed_a,
        json={
            "recipient_email": "support@mail.alpha.example",
            "subject": "Re: Call Follow-up",
            "body": "Thanks, confirmed.",
            "direction": "inbound",
        },
    )
    assert d_in.status_code == 201
    assert d_in.json()["delivery"]["delivery_status"] == "received"

    # Optimistic locking (409 on stale version)
    assert (
        client.patch(
            f"{API_BASE_PATH}/domains/{domain_id}",
            headers=ed_a,
            json={"expected_version": 99, "mta_sts_mode": "testing"},
        ).status_code
        == 409
    )
    ok_patch = client.patch(
        f"{API_BASE_PATH}/domains/{domain_id}",
        headers=ed_a,
        json={"expected_version": 1, "mta_sts_mode": "testing"},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["item"]["version"] == 2
    assert ok_patch.json()["item"]["mta_sts_mode"] == "testing"

    # Per-tenant degraded mode isolation & queued_degraded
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
    d_deg = client.post(
        f"{API_BASE_PATH}/domains/{domain_id}/dispatch",
        headers=ed_a,
        json={
            "recipient_email": "caller@customer.example",
            "subject": "Queued Notice",
            "body": "Held during degraded window.",
            "direction": "outbound",
        },
    )
    assert d_deg.status_code == 201
    assert d_deg.json()["delivery"]["delivery_status"] == "queued_degraded"

    # Cascading delete without resurrection
    assert (
        client.delete(f"{API_BASE_PATH}/domains/{domain_id}", headers=ed_a).status_code
        == 200
    )
    assert (
        client.get(f"{API_BASE_PATH}/domains/{domain_id}", headers=ed_a).status_code
        == 404
    )
    assert (
        client.delete(f"{API_BASE_PATH}/domains/{domain_id}", headers=ed_a).status_code
        == 404
    )


def test_f26_sse_stream_ledger_and_ui_console(tmp_path: Path) -> None:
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
