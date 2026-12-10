"""HTTP delivery for signed webhooks, HubSpot contacts/notes, and Google Sheets."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import html
import time
from urllib.parse import quote

import aiohttp


class DeliveryError(Exception):
    """A destination rejected delivery, optionally permanently or with a retry delay."""

    def __init__(
        self, message: str, *, permanent: bool = False, retry_after: float = 0
    ):
        super().__init__(message)
        self.permanent = permanent
        self.retry_after = retry_after


def signature(secret: str, timestamp: str, body: bytes) -> str:
    """Sign the timestamp and exact request body with HMAC-SHA256."""
    digest = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256)
    return "v1=" + digest.hexdigest()


def verify_signature(
    secret: str,
    timestamp: str,
    supplied: str,
    body: bytes,
    *,
    now: float | None = None,
    tolerance: int = 300,
) -> bool:
    """Verify a raw webhook body and reject timestamps outside the receiver's window."""
    if not secret or not isinstance(supplied, str):
        return False
    try:
        sent_at = int(timestamp)
    except (TypeError, ValueError):
        return False
    now = time.time() if now is None else now
    return abs(now - sent_at) <= tolerance and hmac.compare_digest(
        signature(secret, timestamp, body), supplied
    )


def transcript_text(event: dict) -> str:
    """Render the public user/assistant transcript for CRM and spreadsheet fields."""
    return "\n".join(
        f"{turn['role']}: {turn['text']}" for turn in event["data"]["transcript"]
    )


def sheet_cell(value: str) -> str:
    """Keep a spreadsheet view below Google's 50,000 UTF-16-unit cell limit."""
    encoded = value.encode("utf-16-le")
    if len(encoded) <= 98000:
        return value
    return encoded[:96000].decode("utf-16-le", errors="ignore") + (
        "\n[Truncated; full transcript retained in the event/outbox]"
    )


class Integrations:
    """Deliver one immutable event to its configured destination."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        *,
        signing_secret: str = "",
        hubspot_token: str = "",
        hubspot_base: str = "https://api.hubapi.com",
        sheets_base: str = "https://sheets.googleapis.com",
    ):
        self.session = session
        self.signing_secret = signing_secret
        self.hubspot_token = hubspot_token
        self.hubspot_base = hubspot_base
        self.sheets_base = sheets_base
        self._google_credentials = None

    async def _json(self, method: str, url: str, **kwargs) -> dict:
        async with self.session.request(method, url, **kwargs) as response:
            if not 200 <= response.status < 300:
                delay = response.headers.get("Retry-After", "0")
                try:
                    retry_after = min(86400, max(0, float(delay)))
                except ValueError:
                    retry_after = 0
                raise DeliveryError(
                    f"Destination returned HTTP {response.status}",
                    permanent=400 <= response.status < 500
                    and response.status not in {408, 409, 425, 429},
                    retry_after=retry_after,
                )
            if response.content_type == "application/json":
                return await response.json()
            await response.read()
            return {}

    async def deliver(self, kind: str, target: dict, event: dict, body: bytes) -> None:
        """Dispatch without sending native integration credentials to webhooks."""
        if kind == "webhook":
            if not self.signing_secret:
                raise DeliveryError("Webhook signing secret is unavailable")
            timestamp = str(int(time.time()))
            await self._json(
                "POST",
                target["url"],
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "X-Live-Call-Event-Id": event["id"],
                    "X-Live-Call-Timestamp": timestamp,
                    "X-Live-Call-Signature": signature(
                        self.signing_secret, timestamp, body
                    ),
                },
                allow_redirects=False,
            )
        elif kind == "hubspot":
            await self._hubspot(event)
        elif kind == "sheets":
            await self._sheets(target, event)
        else:
            raise DeliveryError("Unknown delivery destination", permanent=True)

    async def _hubspot(self, event: dict) -> None:
        if not self.hubspot_token:
            raise DeliveryError("HubSpot access token is unavailable")
        headers = {"Authorization": f"Bearer {self.hubspot_token}"}
        data = event["data"]
        lead = data["lead"]
        identity = "email" if lead.get("email") else "phone"
        value = lead.get(identity)
        if not value:
            raise DeliveryError(
                "HubSpot sync requires a lead email or phone", permanent=True
            )
        properties = {key: lead[key] for key in ("email", "phone") if lead.get(key)}
        if lead.get("name") and lead["name"].strip():
            name = lead["name"].strip().split(maxsplit=1)
            properties["firstname"] = name[0]
            if len(name) == 2:
                properties["lastname"] = name[1]
        contacts = self.hubspot_base + "/crm/v3/objects/contacts"
        found = await self._json(
            "POST",
            contacts + "/search",
            headers=headers,
            json={
                "filterGroups": [
                    {
                        "filters": [
                            {"propertyName": identity, "operator": "EQ", "value": value}
                        ]
                    }
                ],
                "limit": 1,
            },
        )
        if found.get("results"):
            contact_id = str(found["results"][0]["id"])
            await self._json(
                "PATCH",
                contacts + "/" + quote(contact_id, safe=""),
                headers=headers,
                json={"properties": properties},
            )
        else:
            contact = await self._json(
                "POST", contacts, headers=headers, json={"properties": properties}
            )
            contact_id = str(contact["id"])

        # Keep the event id in the note, so a retried delivery can find its prior note.
        note_text = "\n".join(
            [
                f"Live Call {event['id']}",
                data.get("summary") or "Analysis unavailable",
                f"Intent: {lead.get('intent') or ''}",
                f"Outcome: {lead.get('outcome') or ''}",
                f"Recording: {data.get('recording_url') or ''}",
            ]
        )
        note_body = "<p>" + html.escape(note_text).replace("\n", "<br>") + "</p>"
        notes = self.hubspot_base + "/crm/v3/objects/notes"
        found_note = await self._json(
            "POST",
            notes + "/search",
            headers=headers,
            json={"query": event["id"], "limit": 1},
        )
        if found_note.get("results"):
            note_id = str(found_note["results"][0]["id"])
        else:
            note = await self._json(
                "POST",
                notes,
                headers=headers,
                json={
                    "properties": {
                        "hs_timestamp": event["occurred_at"],
                        "hs_note_body": note_body,
                    }
                },
            )
            note_id = str(note["id"])
        await self._json(
            "PUT",
            self.hubspot_base
            + f"/crm/v4/objects/notes/{quote(note_id, safe='')}/associations/default/contacts/{quote(contact_id, safe='')}",
            headers=headers,
        )

    def _google_token(self) -> str:
        import google.auth
        from google.auth.transport.requests import Request

        if self._google_credentials is None:
            self._google_credentials, _ = google.auth.default(
                scopes=["https://www.googleapis.com/auth/spreadsheets"]
            )
        if not self._google_credentials.valid:
            transport = Request()

            def request(*args, **kwargs):
                kwargs["timeout"] = 5
                return transport(*args, **kwargs)

            self._google_credentials.refresh(request)
        return self._google_credentials.token

    async def _sheets(self, target: dict, event: dict) -> None:
        token = await asyncio.to_thread(self._google_token)
        headers = {"Authorization": f"Bearer {token}"}
        sheet = "'" + target["sheet"].replace("'", "''") + "'"
        base = (
            self.sheets_base
            + "/v4/spreadsheets/"
            + quote(target["id"], safe="")
            + "/values/"
        )
        ids = await self._json(
            "GET", base + quote(sheet + "!A:A", safe=""), headers=headers
        )
        if any(row and row[0] == event["id"] for row in ids.get("values", [])):
            return
        data = event["data"]
        lead = data["lead"]
        row = [
            event["id"],
            event["occurred_at"],
            data["room"],
            lead.get("name") or "",
            lead.get("email") or "",
            lead.get("phone") or "",
            lead.get("intent") or "",
            lead.get("outcome") or "",
            data.get("sentiment") or "unknown",
            data.get("summary") or "",
            data.get("recording_url") or "",
            transcript_text(event),
        ]
        await self._json(
            "POST",
            base + quote(sheet + "!A:L", safe="") + ":append",
            headers=headers,
            params={"valueInputOption": "RAW", "insertDataOption": "INSERT_ROWS"},
            json={"values": [[sheet_cell(value) for value in row]]},
        )
