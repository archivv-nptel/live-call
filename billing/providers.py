"""Stripe and Razorpay webhook signature verification and credit settlement."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any

from billing.wallet import CreditWallet, PLANS


def verify_stripe_signature(
    payload: bytes,
    sig_header: str,
    webhook_secret: str,
    tolerance_seconds: int = 300,
    now: float | None = None,
) -> bool:
    """Verify a Stripe-Signature header (`t=<ts>,v1=<hmac>`)."""
    if not sig_header or not webhook_secret:
        return False
    parts: dict[str, list[str]] = {}
    for item in sig_header.split(","):
        if "=" not in item:
            continue
        k, v = item.strip().split("=", 1)
        parts.setdefault(k, []).append(v)
    timestamps = parts.get("t", [])
    signatures = parts.get("v1", [])
    if not timestamps or not signatures:
        return False
    try:
        ts = int(timestamps[0])
    except ValueError:
        return False
    current_time = time.time() if now is None else now
    if tolerance_seconds > 0 and abs(current_time - ts) > tolerance_seconds:
        return False
    signed_payload = f"{ts}.".encode("utf-8") + payload
    expected = hmac.new(
        webhook_secret.encode("utf-8"), signed_payload, hashlib.sha256
    ).hexdigest()
    return any(hmac.compare_digest(expected, sig) for sig in signatures)


def verify_razorpay_signature(
    payload: bytes, sig_header: str, webhook_secret: str
) -> bool:
    """Verify an X-Razorpay-Signature header (hex HMAC-SHA256 of raw body)."""
    if not sig_header or not webhook_secret:
        return False
    expected = hmac.new(
        webhook_secret.encode("utf-8"), payload, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, sig_header.strip())


def handle_stripe_event(wallet: CreditWallet, event: dict[str, Any]) -> dict[str, Any]:
    """Process a verified Stripe webhook payload into wallet credits or plan updates."""
    event_id = str(event.get("id") or "")
    event_type = str(event.get("type") or "")
    if not event_id or not event_type:
        raise ValueError("Missing Stripe event id or type")
    if not wallet.record_webhook_event(event_id, "stripe", event_type):
        return {"processed": False, "duplicate": True, "event_id": event_id}

    obj = event.get("data", {}).get("object", {}) or {}
    metadata = obj.get("metadata") or {}
    account_id = str(metadata.get("account_id") or "")
    plan_id = metadata.get("plan_id")

    if event_type in {"checkout.session.completed", "invoice.paid"}:
        if not account_id:
            return {"processed": False, "reason": "missing_account_id", "event_id": event_id}
        if plan_id and plan_id in PLANS:
            acct = wallet.set_plan(
                account_id=account_id,
                plan_id=plan_id,
                grant_included_credits=True,
                idempotency_key=f"stripe:{event_id}",
            )
            return {
                "processed": True,
                "action": "plan_activated",
                "plan_id": plan_id,
                "balance_cents": acct["balance_cents"],
            }
        amount_cents = int(
            metadata.get("credits_cents")
            or obj.get("amount_total")
            or obj.get("amount_paid")
            or 0
        )
        if amount_cents > 0:
            res = wallet.credit_account(
                account_id=account_id,
                amount_cents=amount_cents,
                reason=f"stripe:{event_type}",
                idempotency_key=f"stripe:{event_id}",
            )
            return {
                "processed": True,
                "action": "credits_added",
                "amount_cents": amount_cents,
                "balance_cents": res["account"]["balance_cents"],
            }
    elif event_type == "customer.subscription.deleted" and account_id:
        acct = wallet.set_plan(
            account_id=account_id,
            plan_id="free",
            grant_included_credits=False,
        )
        return {
            "processed": True,
            "action": "plan_downgraded",
            "plan_id": "free",
            "balance_cents": acct["balance_cents"],
        }
    return {"processed": True, "action": "ignored", "event_type": event_type}


def handle_razorpay_event(wallet: CreditWallet, event: dict[str, Any]) -> dict[str, Any]:
    """Process a verified Razorpay webhook payload into wallet credits or plan updates."""
    event_type = str(event.get("event") or "")
    payload = event.get("payload") or {}
    payment_entity = (payload.get("payment") or {}).get("entity") or {}
    sub_entity = (payload.get("subscription") or {}).get("entity") or {}
    entity = payment_entity or sub_entity
    notes = entity.get("notes") or {}
    event_id = str(
        event.get("id")
        or f"rzp:{event_type}:{entity.get('id') or hashlib.sha256(json.dumps(event, sort_keys=True).encode()).hexdigest()[:16]}"
    )
    if not event_type:
        raise ValueError("Missing Razorpay event type")
    if not wallet.record_webhook_event(event_id, "razorpay", event_type):
        return {"processed": False, "duplicate": True, "event_id": event_id}

    account_id = str(notes.get("account_id") or "")
    plan_id = notes.get("plan_id")

    if event_type in {"payment.captured", "subscription.charged"}:
        if not account_id:
            return {"processed": False, "reason": "missing_account_id", "event_id": event_id}
        if plan_id and plan_id in PLANS:
            acct = wallet.set_plan(
                account_id=account_id,
                plan_id=plan_id,
                grant_included_credits=True,
                idempotency_key=f"razorpay:{event_id}",
            )
            return {
                "processed": True,
                "action": "plan_activated",
                "plan_id": plan_id,
                "balance_cents": acct["balance_cents"],
            }
        amount_credits = int(notes.get("credits_cents") or entity.get("amount") or 0)
        if amount_credits > 0:
            res = wallet.credit_account(
                account_id=account_id,
                amount_cents=amount_credits,
                reason=f"razorpay:{event_type}",
                idempotency_key=f"razorpay:{event_id}",
            )
            return {
                "processed": True,
                "action": "credits_added",
                "amount_cents": amount_credits,
                "balance_cents": res["account"]["balance_cents"],
            }
    elif event_type == "subscription.cancelled" and account_id:
        acct = wallet.set_plan(
            account_id=account_id,
            plan_id="free",
            grant_included_credits=False,
        )
        return {
            "processed": True,
            "action": "plan_downgraded",
            "plan_id": "free",
            "balance_cents": acct["balance_cents"],
        }
    return {"processed": True, "action": "ignored", "event_type": event_type}
