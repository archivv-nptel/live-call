"""Google Calendar and Twilio HTTP adapters for optional appointment booking."""

from __future__ import annotations

import asyncio
import base64
import json
from urllib.parse import quote

import aiohttp


class ProviderError(Exception):
    """A provider failure without credentials, response bodies, or personal data."""

    def __init__(self, message: str, *, status=None, permanent=False, retry_after=0):
        super().__init__(message)
        self.status = status
        self.permanent = permanent
        self.retry_after = retry_after


class BookingAPI:
    """Use standard ADC and explicit Twilio credentials, preserving proxy/TLS settings."""

    def __init__(
        self,
        config,
        *,
        calendar_base="https://www.googleapis.com/calendar/v3",
        twilio_base="https://api.twilio.com",
    ):
        self.config = config
        self.calendar_base = calendar_base
        self.twilio_base = twilio_base
        self.credentials = None
        self.session = None

    async def __aenter__(self):
        self.session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=10), trust_env=True
        )
        return self

    async def __aexit__(self, *args):
        await self.session.close()

    def token(self):
        import google.auth
        from google.auth.transport.requests import Request

        if self.credentials is None:
            self.credentials, _ = google.auth.default(
                scopes=[
                    "https://www.googleapis.com/auth/calendar.events",
                    "https://www.googleapis.com/auth/calendar.freebusy",
                ]
            )
        if not self.credentials.valid:
            transport = Request()

            def request(*args, **kwargs):
                kwargs["timeout"] = 5
                return transport(*args, **kwargs)

            self.credentials.refresh(request)
        return self.credentials.token

    async def _request(self, method, url, *, missing=False, **kwargs):
        async with self.session.request(
            method, url, allow_redirects=False, **kwargs
        ) as response:
            if missing and response.status == 404:
                return None
            if missing and response.status == 410:
                return {"status": "cancelled"}
            if not 200 <= response.status < 300:
                try:
                    delay = min(
                        86400, max(0, float(response.headers.get("Retry-After", "0")))
                    )
                except ValueError:
                    delay = 0
                raise ProviderError(
                    f"Provider returned HTTP {response.status}",
                    status=response.status,
                    permanent=400 <= response.status < 500
                    and response.status not in {408, 409, 425, 429},
                    retry_after=delay,
                )
            return await response.json()

    async def headers(self):
        return {"Authorization": "Bearer " + await asyncio.to_thread(self.token)}

    def events_url(self, calendar):
        return self.calendar_base + "/calendars/" + quote(calendar, safe="") + "/events"

    async def get_event(self, calendar, event_id):
        return await self._request(
            "GET",
            self.events_url(calendar) + "/" + event_id,
            missing=True,
            headers=await self.headers(),
        )

    async def busy(self, calendar, start, end):
        body = await self._request(
            "POST",
            self.calendar_base + "/freeBusy",
            headers=await self.headers(),
            json={"timeMin": start, "timeMax": end, "items": [{"id": calendar}]},
        )
        result = body.get("calendars", {}).get(calendar)
        if (
            not isinstance(result, dict)
            or result.get("errors")
            or not isinstance(result.get("busy"), list)
        ):
            raise ProviderError("Calendar availability is unavailable")
        return result["busy"]

    async def insert_event(self, calendar, event):
        try:
            return await self._request(
                "POST",
                self.events_url(calendar),
                headers=await self.headers(),
                params={"sendUpdates": "none"},
                json=event,
            )
        except ProviderError as error:
            if error.status == 409:
                existing = await self.get_event(calendar, event["id"])
                if existing is not None:
                    return existing
            raise

    async def send_message(self, notice):
        if not self.config.twilio_sid or not self.config.twilio_token:
            raise ProviderError("Twilio credentials are unavailable")
        prefix = "whatsapp:" if notice["channel"] == "whatsapp" else ""
        fields = {"From": prefix + notice["sender"], "To": prefix + notice["phone"]}
        if notice["channel"] == "whatsapp":
            if not notice.get("template_sid"):
                raise ProviderError(
                    "WhatsApp requires an approved confirmation template",
                    permanent=True,
                )
            fields.update(
                ContentSid=notice["template_sid"],
                ContentVariables=json.dumps(notice["variables"]),
            )
        else:
            fields["Body"] = notice["body"]
        credentials = f"{self.config.twilio_sid}:{self.config.twilio_token}".encode()
        result = await self._request(
            "POST",
            self.twilio_base
            + "/2010-04-01/Accounts/"
            + quote(self.config.twilio_sid, safe="")
            + "/Messages.json",
            headers={
                "Authorization": "Basic "
                + base64.b64encode(credentials).decode("ascii")
            },
            data=fields,
        )
        if result.get("status") in {"failed", "undelivered", "canceled"}:
            raise ProviderError("Twilio rejected the confirmation", permanent=True)
        if not isinstance(result.get("sid"), str) or not result["sid"]:
            raise ProviderError("Twilio did not return a message identifier")
        return result["sid"]
