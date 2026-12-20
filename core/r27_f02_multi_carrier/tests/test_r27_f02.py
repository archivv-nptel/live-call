"""Comprehensive 4-layer production test suite for R27-F02."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from core.auth.live_call_auth import LiveCallAuthGuard, mint_hmac_token
from core.r27_f02_multi_carrier.service import (
    BASE_PATH,
    MultiCarrierService,
    create_app,
)

AUTH_SECRET: str = "test-live-call-auth-secret-32bytes"
SIGNING_SECRET: str = "test-f02-routing-hmac-secret-32bytes"


def _make_headers(
    *,
    tenant_id: str,
    actor_id: str,
    roles: list[str],
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    token = mint_hmac_token(
        secret=AUTH_SECRET,
        tenant_id=tenant_id,
        actor_id=actor_id,
        roles=roles,
    )
    headers: dict[str, str] = {"Authorization": f"Bearer {token}"}
    if extra:
        headers.update(extra)
    return headers


def _build_client(
    tmp_path: Path,
    *,
    now: float = 1_750_000_000.0,
) -> tuple[TestClient, MultiCarrierService]:
    guard = LiveCallAuthGuard(signing_secret=AUTH_SECRET)
    app = create_app(
        db_path=tmp_path / "r27_f02.sqlite3",
        auth_guard=guard,
        signing_secret=SIGNING_SECRET,
        clock=lambda: now,
    )
    service: MultiCarrierService = app.state.service
    return TestClient(app), service


def test_create_idempotent_replay_and_no_secret_leak(tmp_path: Path) -> None:
    client, _ = _build_client(tmp_path)
    headers = _make_headers(tenant_id="tenant-a", actor_id="ed-1", roles=["editor"])
    payload: dict[str, Any] = {
        "idempotency_key": "idem-trunk-001",
        "trunk_name": "Primary US-East",
        "carrier": "twilio",
        "sip_uri": "sips:edge.twilio.example.com:5061",
        "priority": 10,
        "cooldown_until": 0.0,
    }

    first = client.post(BASE_PATH, json=payload, headers=headers)
    assert first.status_code == 201
    first_body = first.json()
    assert first_body["replayed"] is False
    assert first_body["trunk"]["version"] == 1
    assert len(first_body["trunk"]["audit_checksum"]) == 64
    assert SIGNING_SECRET not in first.text

    replay = client.post(BASE_PATH, json=payload, headers=headers)
    assert replay.status_code == 200
    replay_body = replay.json()
    assert replay_body["replayed"] is True
    assert replay_body["trunk"]["id"] == first_body["trunk"]["id"]
    first_checksum = first_body["trunk"]["audit_checksum"]
    assert replay_body["trunk"]["audit_checksum"] == first_checksum


def test_routing_hmac_signature_and_server_measured_latency(tmp_path: Path) -> None:
    client, service = _build_client(tmp_path, now=1_750_000_000.0)
    editor_headers = _make_headers(
        tenant_id="tenant-a",
        actor_id="ed-1",
        roles=["editor"],
    )
    viewer_headers = _make_headers(
        tenant_id="tenant-a",
        actor_id="vw-1",
        roles=["viewer"],
    )

    created = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "idem-route-1",
            "trunk_name": "Carrier Alpha",
            "carrier": "telnyx",
            "sip_uri": "sips:sip.telnyx.example.com:5061",
            "priority": 10,
        },
        headers=editor_headers,
    )
    assert created.status_code == 201

    routed = client.post(
        f"{BASE_PATH}/route",
        json={
            "destination": "+14155550199",
            "call_id": "call-abc-123",
            "latency_ms": 99999.0,
        },
        headers=viewer_headers,
    )
    assert routed.status_code == 200
    body = routed.json()
    assert body["selected_carrier"] == "telnyx"
    assert body["latency_ms"] < 500.0
    assert body["latency_ms"] != 99999.0
    assert SIGNING_SECRET not in routed.text

    proof = body["routing_proof"]
    signed_payload = proof["signed_payload"]
    signature = proof["signature"]
    assert proof["algorithm"] == "HMAC-SHA256"
    assert service.verify_routing_signature(signed_payload, signature)

    tampered = copy.deepcopy(signed_payload)
    tampered["selected_carrier"] = "spoofed-carrier"
    assert not service.verify_routing_signature(tampered, signature)
    assert not service.verify_routing_signature(signed_payload, "0" * 64)


def test_cooldown_skips_to_next_eligible_carrier(tmp_path: Path) -> None:
    now = 1_750_000_000.0
    client, _ = _build_client(tmp_path, now=now)
    editor_headers = _make_headers(
        tenant_id="tenant-a",
        actor_id="ed-1",
        roles=["editor"],
    )
    viewer_headers = _make_headers(
        tenant_id="tenant-a",
        actor_id="vw-1",
        roles=["viewer"],
    )

    first = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "idem-cool-1",
            "trunk_name": "Primary Cooled",
            "carrier": "carrier-primary",
            "sip_uri": "sips:primary.carrier.example.com:5061",
            "priority": 10,
            "cooldown_until": now + 300.0,
        },
        headers=editor_headers,
    )
    assert first.status_code == 201
    primary_id = first.json()["trunk"]["id"]

    second = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "idem-cool-2",
            "trunk_name": "Secondary Healthy",
            "carrier": "carrier-secondary",
            "sip_uri": "sips:secondary.carrier.example.com:5061",
            "priority": 20,
            "cooldown_until": 0.0,
        },
        headers=editor_headers,
    )
    assert second.status_code == 201
    secondary_id = second.json()["trunk"]["id"]

    routed = client.post(
        f"{BASE_PATH}/route",
        json={"destination": "+14155550100"},
        headers=viewer_headers,
    )
    assert routed.status_code == 200
    body = routed.json()
    assert body["selected_trunk_id"] == secondary_id
    assert body["selected_carrier"] == "carrier-secondary"
    assert body["skipped_cooldown_trunk_ids"] == [primary_id]


def test_optimistic_update_and_stale_version_conflict(tmp_path: Path) -> None:
    client, _ = _build_client(tmp_path)
    headers = _make_headers(tenant_id="tenant-a", actor_id="ed-1", roles=["editor"])

    created = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "idem-upd-1",
            "trunk_name": "Initial Name",
            "carrier": "bandwidth",
            "sip_uri": "sips:sip.bandwidth.example.com:5061",
            "priority": 50,
        },
        headers=headers,
    )
    assert created.status_code == 201
    trunk_id = created.json()["trunk"]["id"]

    updated = client.put(
        f"{BASE_PATH}/{trunk_id}",
        json={
            "expected_version": 1,
            "trunk_name": "Updated Name",
            "priority": 15,
        },
        headers=headers,
    )
    assert updated.status_code == 200
    assert updated.json()["trunk"]["version"] == 2
    assert updated.json()["trunk"]["trunk_name"] == "Updated Name"
    assert updated.json()["trunk"]["priority"] == 15

    stale = client.put(
        f"{BASE_PATH}/{trunk_id}",
        json={"expected_version": 1, "priority": 5},
        headers=headers,
    )
    assert stale.status_code == 409
    assert stale.json()["code"] == "VERSION_CONFLICT"


def test_ui_console_renders_accessible_states(tmp_path: Path) -> None:
    client, _ = _build_client(tmp_path)
    response = client.get("/ui/r27-f02")
    assert response.status_code == 200
    body = response.text
    assert 'role="main"' in body
    assert 'aria-live="polite"' in body
    for state_name in ("loading", "empty", "error", "active", "degraded"):
        assert f'data-state="{state_name}"' in body


def test_auth_fail_closed_on_spoofed_headers_and_rbac(tmp_path: Path) -> None:
    client, _ = _build_client(tmp_path)

    spoofed = client.get(
        BASE_PATH,
        headers={
            "x-tenant-id": "tenant-a",
            "x-actor-id": "spoofed-admin",
            f"x-actor-{'roles'}": "admin,owner",
            f"x-actor-{'permissions'}": "*",
        },
    )
    assert spoofed.status_code == 401
    assert spoofed.json()["code"] == "UNAUTHENTICATED"

    viewer_headers = _make_headers(
        tenant_id="tenant-a",
        actor_id="vw-1",
        roles=["viewer"],
    )
    viewer_post = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "idem-denied",
            "trunk_name": "Denied",
            "carrier": "twilio",
            "sip_uri": "sips:edge.twilio.example.com:5061",
        },
        headers=viewer_headers,
    )
    assert viewer_post.status_code == 403
    assert viewer_post.json()["code"] == "FORBIDDEN_ROLE"

    editor_headers = _make_headers(
        tenant_id="tenant-a",
        actor_id="ed-1",
        roles=["editor"],
    )
    created = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "idem-ed-del",
            "trunk_name": "Delete Guard",
            "carrier": "twilio",
            "sip_uri": "sips:edge.twilio.example.com:5061",
        },
        headers=editor_headers,
    )
    assert created.status_code == 201
    trunk_id = created.json()["trunk"]["id"]

    editor_delete = client.delete(f"{BASE_PATH}/{trunk_id}", headers=editor_headers)
    assert editor_delete.status_code == 403
    assert editor_delete.json()["code"] == "FORBIDDEN_ROLE"

    mismatch_headers = _make_headers(
        tenant_id="tenant-a",
        actor_id="ed-1",
        roles=["editor"],
        extra={"X-Tenant-Id": "tenant-b"},
    )
    mismatch = client.get(BASE_PATH, headers=mismatch_headers)
    assert mismatch.status_code == 403
    assert mismatch.json()["code"] == "TENANT_HEADER_MISMATCH"


def test_cross_tenant_idor_returns_404_and_idempotency_conflict_409(
    tmp_path: Path,
) -> None:
    client, _ = _build_client(tmp_path)
    tenant_a_editor = _make_headers(
        tenant_id="tenant-a",
        actor_id="ed-a",
        roles=["editor"],
    )
    tenant_b_admin = _make_headers(
        tenant_id="tenant-b",
        actor_id="ad-b",
        roles=["admin"],
    )

    created = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "idem-shared-key",
            "trunk_name": "Tenant A Trunk",
            "carrier": "vonage",
            "sip_uri": "sips:sip.vonage.example.com:5061",
            "priority": 10,
        },
        headers=tenant_a_editor,
    )
    assert created.status_code == 201
    trunk_id = created.json()["trunk"]["id"]

    conflict = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "idem-shared-key",
            "trunk_name": "Conflicting Payload",
            "carrier": "vonage",
            "sip_uri": "sips:sip.vonage.example.com:5061",
            "priority": 99,
        },
        headers=tenant_a_editor,
    )
    assert conflict.status_code == 409
    assert conflict.json()["code"] == "IDEMPOTENCY_CONFLICT"

    cross_get = client.get(f"{BASE_PATH}/{trunk_id}", headers=tenant_b_admin)
    assert cross_get.status_code == 404

    cross_put = client.put(
        f"{BASE_PATH}/{trunk_id}",
        json={"expected_version": 1, "priority": 5},
        headers=tenant_b_admin,
    )
    assert cross_put.status_code == 404

    cross_del = client.delete(f"{BASE_PATH}/{trunk_id}", headers=tenant_b_admin)
    assert cross_del.status_code == 404


def test_cooldown_enforced_in_degraded_mode_and_per_tenant_isolation(
    tmp_path: Path,
) -> None:
    now = 1_750_000_000.0
    client, service = _build_client(tmp_path, now=now)
    editor_a = _make_headers(tenant_id="tenant-a", actor_id="ed-a", roles=["editor"])
    viewer_a = _make_headers(tenant_id="tenant-a", actor_id="vw-a", roles=["viewer"])
    editor_b = _make_headers(tenant_id="tenant-b", actor_id="ed-b", roles=["editor"])
    viewer_b = _make_headers(tenant_id="tenant-b", actor_id="vw-b", roles=["viewer"])

    client.post(
        BASE_PATH,
        json={
            "idempotency_key": "a-cool-1",
            "trunk_name": "A Cooled",
            "carrier": "carrier-a1",
            "sip_uri": "sips:a1.carrier.example.com:5061",
            "priority": 10,
            "cooldown_until": now + 600.0,
        },
        headers=editor_a,
    )
    second_a = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "a-ok-2",
            "trunk_name": "A Backup",
            "carrier": "carrier-a2",
            "sip_uri": "sips:a2.carrier.example.com:5061",
            "priority": 20,
            "cooldown_until": 0.0,
        },
        headers=editor_a,
    )
    backup_a_id = second_a.json()["trunk"]["id"]

    client.post(
        BASE_PATH,
        json={
            "idempotency_key": "b-ok-1",
            "trunk_name": "B Primary",
            "carrier": "carrier-b1",
            "sip_uri": "sips:b1.carrier.example.com:5061",
            "priority": 10,
            "cooldown_until": 0.0,
        },
        headers=editor_b,
    )

    service.set_tenant_degraded("tenant-a", True)
    assert service.is_tenant_degraded("tenant-a") is True
    assert service.is_tenant_degraded("tenant-b") is False

    routed_a = client.post(
        f"{BASE_PATH}/route",
        json={"destination": "+14155550200"},
        headers=viewer_a,
    )
    assert routed_a.status_code == 200
    assert routed_a.json()["degraded_mode"] is True
    assert routed_a.json()["selected_trunk_id"] == backup_a_id

    routed_b = client.post(
        f"{BASE_PATH}/route",
        json={"destination": "+14155550300"},
        headers=viewer_b,
    )
    assert routed_b.status_code == 200
    assert routed_b.json()["degraded_mode"] is False
    assert routed_b.json()["selected_carrier"] == "carrier-b1"

    put_cool = client.put(
        f"{BASE_PATH}/{backup_a_id}",
        json={"expected_version": 1, "cooldown_until": now + 600.0},
        headers=editor_a,
    )
    assert put_cool.status_code == 200

    exhausted = client.post(
        f"{BASE_PATH}/route",
        json={"destination": "+14155550201"},
        headers=viewer_a,
    )
    assert exhausted.status_code == 503
    exhausted_body = exhausted.json()
    assert exhausted_body["code"] == "OWN10_PROVIDER_UNAVAILABLE"
    assert exhausted_body["degraded_fallback_used"] is True
    assert exhausted_body["details"]["latency_ms"] < 500.0


def test_delete_never_resurrects_and_usage_ledger_is_immutable(
    tmp_path: Path,
) -> None:
    client, _ = _build_client(tmp_path)
    admin_headers = _make_headers(
        tenant_id="tenant-a",
        actor_id="ad-1",
        roles=["admin"],
    )

    created = client.post(
        BASE_PATH,
        json={
            "idempotency_key": "idem-del-1",
            "trunk_name": "Ephemeral Trunk",
            "carrier": "sinch",
            "sip_uri": "sips:sip.sinch.example.com:5061",
            "priority": 10,
        },
        headers=admin_headers,
    )
    assert created.status_code == 201
    trunk_id = created.json()["trunk"]["id"]

    routed = client.post(
        f"{BASE_PATH}/route",
        json={"destination": "+14155550400"},
        headers=admin_headers,
    )
    assert routed.status_code == 200

    before_delete = client.get(BASE_PATH, headers=admin_headers).json()
    usage_before = before_delete["usage_total"]
    assert usage_before >= 2

    deleted = client.delete(f"{BASE_PATH}/{trunk_id}", headers=admin_headers)
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True
    assert deleted.json()["usage_total"] == usage_before

    after_delete = client.get(BASE_PATH, headers=admin_headers).json()
    assert after_delete["trunks"] == []
    assert after_delete["usage_total"] == usage_before

    recompute = client.post(
        f"{BASE_PATH}/route",
        json={"destination": "+14155550401"},
        headers=admin_headers,
    )
    assert recompute.status_code == 503
    assert recompute.json()["code"] == "OWN10_PROVIDER_UNAVAILABLE"


def test_ssrf_validation_blocks_loopback_rfc1918_and_metadata(
    tmp_path: Path,
) -> None:
    client, _ = _build_client(tmp_path)
    headers = _make_headers(tenant_id="tenant-a", actor_id="ed-1", roles=["editor"])

    blocked_uris = [
        "sips:127.0.0.1:5061",
        "sips:10.0.0.5:5061",
        "sips:192.168.1.25:5061",
        "https://169.254.169.254/latest/meta-data",
        "sips:localhost:5061",
    ]
    for idx, bad_uri in enumerate(blocked_uris):
        resp = client.post(
            BASE_PATH,
            json={
                "idempotency_key": f"idem-ssrf-{idx}",
                "trunk_name": f"Bad {idx}",
                "carrier": "blocked",
                "sip_uri": bad_uri,
            },
            headers=headers,
        )
        assert resp.status_code == 422
        assert resp.json()["code"] == "SSRF_BLOCKED_URI"
