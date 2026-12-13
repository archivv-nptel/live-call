"""Local appointment rules, durable booking coordination, and retry worker."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import html
import json
import logging
import os
import re
import sqlite3
import time
import uuid
from dataclasses import dataclass, field
from datetime import date, datetime, time as wall_time, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

if __package__:
    from .booking_api import BookingAPI, ProviderError
else:
    from booking_api import BookingAPI, ProviderError

UTC = timezone.utc
LEASE_SECONDS = 180
logger = logging.getLogger("live-call.appointments")


def instant(value: str) -> datetime:
    """Parse an offset-bearing instant so repeated DST times are unambiguous."""
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("Appointment timestamps must include an explicit UTC offset")
    return parsed.astimezone(UTC)


@dataclass(frozen=True)
class Config:
    calendar: str
    timezone: str = "UTC"
    days: tuple[int, ...] = (0, 1, 2, 3, 4)
    opens: str = "09:00"
    closes: str = "17:00"
    minutes: int = 30
    notice_hours: int = 2
    horizon_days: int = 30
    business: str = "Live Call"
    path: str = "data/appointments/appointments.sqlite3"
    channel: str = "none"
    twilio_sid: str = ""
    twilio_token: str = field(default="", repr=False)
    sender: str = ""
    whatsapp_template: str = ""

    def __post_init__(self):
        try:
            ZoneInfo(self.timezone)
        except ZoneInfoNotFoundError as error:
            raise ValueError(
                "BOOKING_TIMEZONE must be a valid IANA timezone"
            ) from error
        if (
            not self.calendar
            or not self.days
            or any(day not in range(7) for day in self.days)
        ):
            raise ValueError("Configure a calendar ID and business weekdays 0–6")
        if not all(
            re.fullmatch(r"[0-2][0-9]:[0-5][0-9]", value)
            for value in (self.opens, self.closes)
        ):
            raise ValueError("Business hours must use HH:MM")
        if not wall_time.fromisoformat(self.opens) < wall_time.fromisoformat(
            self.closes
        ):
            raise ValueError("Opening time must precede closing time on the same day")
        if (
            not 5 <= self.minutes <= 240
            or not 0 <= self.notice_hours <= 168
            or not 1 <= self.horizon_days <= 90
        ):
            raise ValueError("Invalid slot duration, notice period, or booking horizon")
        if not self.business.strip() or len(self.business) > 80:
            raise ValueError("Business name must contain 1–80 characters")
        if self.channel not in {"none", "sms", "whatsapp"}:
            raise ValueError("Confirmation channel must be none, sms, or whatsapp")
        if self.channel != "none" and (
            not self.twilio_sid
            or not self.twilio_token
            or not re.fullmatch(r"\+[1-9]\d{6,14}", self.sender)
        ):
            raise ValueError(
                "Text confirmations require Twilio credentials and an E.164 sender"
            )
        if self.channel == "whatsapp" and not self.whatsapp_template:
            raise ValueError(
                "WhatsApp confirmations require TWILIO_WHATSAPP_CONTENT_SID"
            )

    @classmethod
    def from_env(cls):
        enabled = os.getenv("BOOKING_ENABLED", "false").strip().lower()
        if enabled in {"false", "0", "no", ""}:
            return None
        if enabled not in {"true", "1", "yes"}:
            raise ValueError("BOOKING_ENABLED must be true or false")
        return cls(
            calendar=os.getenv("GOOGLE_CALENDAR_ID", "").strip(),
            timezone=os.getenv("BOOKING_TIMEZONE", "UTC"),
            days=tuple(
                int(day)
                for day in os.getenv("BOOKING_WEEKDAYS", "0,1,2,3,4").split(",")
            ),
            opens=os.getenv("BOOKING_OPENS", "09:00"),
            closes=os.getenv("BOOKING_CLOSES", "17:00"),
            minutes=int(os.getenv("BOOKING_SLOT_MINUTES", "30")),
            notice_hours=int(os.getenv("BOOKING_NOTICE_HOURS", "2")),
            horizon_days=int(os.getenv("BOOKING_HORIZON_DAYS", "30")),
            business=os.getenv("BOOKING_BUSINESS_NAME", "Live Call"),
            path=os.getenv("BOOKING_DB_PATH", "data/appointments/appointments.sqlite3"),
            channel=os.getenv("BOOKING_CONFIRMATION_CHANNEL", "none"),
            twilio_sid=os.getenv("TWILIO_ACCOUNT_SID", ""),
            twilio_token=os.getenv("TWILIO_AUTH_TOKEN", ""),
            sender=os.getenv("TWILIO_FROM_NUMBER", ""),
            whatsapp_template=os.getenv("TWILIO_WHATSAPP_CONTENT_SID", ""),
        )


def candidates(config: Config, day: str, now: datetime) -> list[datetime]:
    """Generate real elapsed-time slots and preserve both offsets during a DST fold."""
    target = date.fromisoformat(day)
    zone = ZoneInfo(config.timezone)
    today = now.astimezone(zone).date()
    if not today <= target <= today + timedelta(days=config.horizon_days):
        raise ValueError("Date is outside the configured booking horizon")
    if target.weekday() not in config.days:
        return []
    opening = wall_time.fromisoformat(config.opens)
    closing = wall_time.fromisoformat(config.closes)
    start = datetime.combine(target, opening, zone).astimezone(UTC)
    end = datetime.combine(target, closing, zone).replace(fold=1).astimezone(UTC)
    step = timedelta(minutes=config.minutes)
    slots = []
    while start + step <= end:
        local = start.astimezone(zone)
        if opening <= local.time() < closing and start >= now + timedelta(
            hours=config.notice_hours
        ):
            slots.append(start)
        start += step
    return slots


def overlaps(start: float, end: float, busy: list[tuple[float, float]]) -> bool:
    return any(start < stop and end > begin for begin, stop in busy)


def provider_busy(items: list) -> list[tuple[float, float]]:
    try:
        intervals = [
            (instant(item["start"]).timestamp(), instant(item["end"]).timestamp())
            for item in items
        ]
        if any(start >= end for start, end in intervals):
            raise ValueError("Reversed busy interval")
        return intervals
    except (ValueError, TypeError, KeyError) as error:
        raise ProviderError("Calendar returned invalid availability") from error


def verify_event(event: dict, booking: dict) -> None:
    """Bind a Google event to the exact request before confirming it or sending a text."""
    if (
        event.get("status") != "confirmed"
        or event.get("id") != booking["id"]
        or event.get("extendedProperties", {})
        .get("private", {})
        .get("live_call_booking_id")
        != booking["id"]
        or instant(event["start"]["dateTime"]).timestamp() != booking["start"]
        or instant(event["end"]["dateTime"]).timestamp() != booking["end"]
    ):
        raise ProviderError("Calendar event requires operator review", permanent=True)


class Store:
    """SQLite leases coordinate jobs and persist approved requests before network calls."""

    def __init__(self, path):
        self.path = Path(path)

    @contextlib.contextmanager
    def db(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            os.chmod(self.path, 0o600)
            db.row_factory = sqlite3.Row
            # Changing the journal mode requires an exclusive lock and can fail
            # on concurrent first use. Keep SQLite's default rollback journal.
            db.executescript("""
            CREATE TABLE IF NOT EXISTS bookings (
                id TEXT PRIMARY KEY, calendar TEXT NOT NULL, start REAL NOT NULL, end REAL NOT NULL,
                payload TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0, due REAL NOT NULL DEFAULT 0,
                lease TEXT, lease_until REAL NOT NULL DEFAULT 0, error TEXT
            );
            CREATE TABLE IF NOT EXISTS notices (
                id TEXT PRIMARY KEY, payload TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0, due REAL NOT NULL DEFAULT 0,
                lease TEXT, lease_until REAL NOT NULL DEFAULT 0, error TEXT, provider_id TEXT
            );
            CREATE INDEX IF NOT EXISTS calendar_slots ON bookings(calendar, state, start, end);
            CREATE INDEX IF NOT EXISTS bookings_due ON bookings(due) WHERE state='pending';
            CREATE INDEX IF NOT EXISTS notices_due ON notices(due) WHERE state='pending';
            """)
            with db:
                yield db
        finally:
            db.close()

    def reserve(self, payload: dict, *, claim=False) -> dict | None:
        """Optionally lease a new booking to the active call in the same transaction."""
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            old = db.execute(
                "SELECT * FROM bookings WHERE id=?", (payload["id"],)
            ).fetchone()
            if old is not None:
                if old["payload"] != encoded:
                    raise ValueError(
                        "A booking for this call and time already has different customer details"
                    )
                return None
            conflict = db.execute(
                """SELECT 1 FROM bookings WHERE calendar=?
                AND state IN ('pending','confirmed','review') AND start<? AND end>? LIMIT 1""",
                (payload["calendar"], payload["end"], payload["start"]),
            ).fetchone()
            if conflict:
                raise ValueError(
                    "That appointment time is already reserved; check other slots"
                )
            lease = uuid.uuid4().hex if claim else None
            db.execute(
                """INSERT INTO bookings(id,calendar,start,end,payload,attempts,lease,lease_until)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (
                    payload["id"],
                    payload["calendar"],
                    payload["start"],
                    payload["end"],
                    encoded,
                    int(claim),
                    lease,
                    time.time() + LEASE_SECONDS if claim else 0,
                ),
            )
            return dict(
                db.execute(
                    "SELECT * FROM bookings WHERE id=?", (payload["id"],)
                ).fetchone()
            )

    def claim(self, table: str, now: float | None = None):
        assert table in {"bookings", "notices"}
        now = time.time() if now is None else now
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                f"""SELECT * FROM {table} WHERE state='pending' AND due<=? AND lease_until<=?
                    ORDER BY due, rowid LIMIT 1""",
                (now, now),
            ).fetchone()
            if row is None:
                return None
            lease = uuid.uuid4().hex
            db.execute(
                f"UPDATE {table} SET lease=?,lease_until=?,attempts=attempts+1 WHERE id=?",
                (lease, now + LEASE_SECONDS, row["id"]),
            )
            return {**dict(row), "lease": lease, "attempts": row["attempts"] + 1}

    def local_busy(self, calendar: str, start: float, end: float):
        with self.db() as db:
            return [
                (row[0], row[1])
                for row in db.execute(
                    """SELECT start,end FROM bookings
                WHERE calendar=? AND state IN ('pending','confirmed','review') AND start<? AND end>?""",
                    (calendar, end, start),
                )
            ]

    def finish(self, row: dict, state: str, notice: dict | None = None):
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute(
                "UPDATE bookings SET state=?,lease=NULL,lease_until=0,error=NULL WHERE id=? AND lease=?",
                (state, row["id"], row["lease"]),
            ).rowcount
            if changed and notice:
                db.execute(
                    "INSERT OR IGNORE INTO notices(id,payload) VALUES(?,?)",
                    (row["id"], json.dumps(notice)),
                )

    def failure(self, table: str, row: dict, error: ProviderError, now=None):
        assert table in {"bookings", "notices"}
        now = time.time() if now is None else now
        limit = 6 if table == "bookings" else 12
        state = (
            ("review" if table == "bookings" else "dead")
            if error.permanent or row["attempts"] >= limit
            else "pending"
        )
        delay = max(error.retry_after, min(3600, 5 * 2 ** min(row["attempts"] - 1, 10)))
        with self.db() as db:
            db.execute(
                f"UPDATE {table} SET state=?,due=?,lease=NULL,lease_until=0,error=? WHERE id=? AND lease=?",
                (state, now + delay, str(error), row["id"], row["lease"]),
            )

    def sent(self, row, provider_id):
        with self.db() as db:
            db.execute(
                "UPDATE notices SET state='accepted',provider_id=?,lease=NULL,lease_until=0,error=NULL WHERE id=? AND lease=?",
                (provider_id, row["id"], row["lease"]),
            )

    def result(self, booking_id):
        with self.db() as db:
            row = db.execute(
                "SELECT * FROM bookings WHERE id=?", (booking_id,)
            ).fetchone()
            notice = db.execute(
                "SELECT state FROM notices WHERE id=?", (booking_id,)
            ).fetchone()
        payload = json.loads(row["payload"])
        return {
            "status": row["state"],
            "reference": booking_id[:12],
            "start_time": datetime.fromtimestamp(
                payload["start"], ZoneInfo(payload["timezone"])
            ).isoformat(),
            "timezone": payload["timezone"],
            "confirmation": notice[0] if notice else "not_requested",
            "guidance": "Only confirmed status means the calendar accepted the appointment. Do not promise a pending/review booking.",
        }

    def lookup(self, booking_id):
        with self.db() as db:
            row = db.execute(
                "SELECT * FROM bookings WHERE id=?", (booking_id,)
            ).fetchone()
            return dict(row) if row is not None else None

    def status(self):
        with self.db() as db:
            result = {
                table: {
                    row[0]: row[1]
                    for row in db.execute(
                        f"SELECT state,count(*) FROM {table} GROUP BY state"
                    )
                }
                for table in ("bookings", "notices")
            }
            result["needs_attention"] = [
                {
                    "reference": row["id"][:12],
                    "kind": row["kind"],
                    "error": row["error"],
                }
                for row in db.execute("""
                    SELECT id, 'booking' AS kind, error FROM bookings WHERE state='review'
                    UNION ALL
                    SELECT id, 'confirmation', error FROM notices WHERE state='dead'
                """)
            ]
            return result

    def find(self, reference):
        if not re.fullmatch(r"[a-f0-9]{12,64}", reference):
            raise ValueError("Reference must contain 12–64 hexadecimal characters")
        with self.db() as db:
            rows = db.execute(
                "SELECT * FROM bookings WHERE id LIKE ?", (reference + "%",)
            ).fetchall()
        if len(rows) != 1:
            raise ValueError("Reference must identify exactly one booking")
        return dict(rows[0])

    def retry(self, booking_id):
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "UPDATE bookings SET state='pending',attempts=0,due=0 WHERE id=? AND state='review'",
                (booking_id,),
            )
            db.execute(
                """UPDATE notices SET state='pending',attempts=0,due=0
                   WHERE id=? AND state='dead' AND EXISTS (
                     SELECT 1 FROM bookings b WHERE b.id=notices.id AND b.state='confirmed'
                   )""",
                (booking_id,),
            )

    def release_canceled(self, booking_id):
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute(
                "UPDATE bookings SET state='cancelled' WHERE id=? AND state IN ('confirmed','review')",
                (booking_id,),
            ).rowcount
            if changed:
                db.execute(
                    """UPDATE notices SET state='cancelled',lease=NULL,lease_until=0
                       WHERE id=? AND state IN ('pending','dead')""",
                    (booking_id,),
                )


class BookingService:
    def __init__(self, config: Config):
        self.config = config
        self.store = Store(config.path)

    async def available(self, day: str, api, now=None, after=""):
        config = self.config
        now = datetime.now(UTC) if now is None else now
        slots = candidates(config, day, now)
        if after:
            cursor = instant(after)
            slots = [slot for slot in slots if slot > cursor]
        if not slots:
            return {
                "timezone": config.timezone,
                "slots": [],
                "duration_minutes": config.minutes,
                "next_cursor": None,
            }
        end = slots[-1] + timedelta(minutes=config.minutes)
        busy = provider_busy(
            await api.busy(config.calendar, slots[0].isoformat(), end.isoformat())
        )
        busy += await asyncio.to_thread(
            self.store.local_busy,
            config.calendar,
            slots[0].timestamp(),
            end.timestamp(),
        )
        available = [
            slot
            for slot in slots
            if not overlaps(
                slot.timestamp(),
                (slot + timedelta(minutes=config.minutes)).timestamp(),
                busy,
            )
        ]
        return {
            "timezone": config.timezone,
            "duration_minutes": config.minutes,
            "slots": [
                slot.astimezone(ZoneInfo(config.timezone)).isoformat()
                for slot in available[:24]
            ],
            "next_cursor": available[23].isoformat() if len(available) > 24 else None,
        }

    async def book(
        self,
        call_id,
        start_time,
        name,
        email,
        phone,
        confirmed,
        send_confirmation,
        api,
        now=None,
    ):
        if confirmed is not True:
            raise ValueError(
                "Ask the caller to explicitly confirm the appointment first"
            )
        if not isinstance(send_confirmation, bool):
            raise ValueError("Text confirmation consent must be true or false")
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 120:
            raise ValueError("Customer name must contain 1–120 characters")
        name = " ".join(name.split())
        email = email.strip().lower()
        phone = phone.strip()
        if email and (
            len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email)
        ):
            raise ValueError("Use a valid email address or leave it empty")
        if phone and not re.fullmatch(r"\+[1-9]\d{6,14}", phone):
            raise ValueError("Phone number must use E.164 format")
        if send_confirmation and (self.config.channel == "none" or not phone):
            raise ValueError(
                "Text confirmation is unavailable or a caller-approved phone number is missing"
            )
        start = instant(start_time)
        local = start.astimezone(ZoneInfo(self.config.timezone))
        now = datetime.now(UTC) if now is None else now
        booking_id = hashlib.sha256(
            (self.config.calendar + "\0" + call_id + "\0" + start.isoformat()).encode()
        ).hexdigest()
        existing = await asyncio.to_thread(self.store.lookup, booking_id)
        if existing is None and start not in candidates(
            self.config, local.date().isoformat(), now
        ):
            raise ValueError(
                "Choose an available slot within business hours and notice limits"
            )
        payload = {
            "id": booking_id,
            "calendar": self.config.calendar,
            "start": start.timestamp(),
            "end": (start + timedelta(minutes=self.config.minutes)).timestamp(),
            "timezone": self.config.timezone,
            "name": name,
            "email": email,
            "phone": phone,
            "notify": bool(send_confirmation),
            "channel": self.config.channel,
            "sender": self.config.sender,
            "template": self.config.whatsapp_template,
            "business": self.config.business,
        }
        lease = await asyncio.to_thread(self.store.reserve, payload, claim=True)
        if lease:
            await self.process(lease, api)
        return await asyncio.to_thread(self.store.result, booking_id)

    async def process(self, row, api):
        payload = json.loads(row["payload"])
        try:
            event = await api.get_event(payload["calendar"], row["id"])
            if event is None:
                start = datetime.fromtimestamp(payload["start"], UTC)
                end = datetime.fromtimestamp(payload["end"], UTC)
                if start <= datetime.now(UTC):
                    await asyncio.to_thread(self.store.finish, row, "failed")
                    return
                busy = provider_busy(
                    await api.busy(
                        payload["calendar"], start.isoformat(), end.isoformat()
                    )
                )
                if overlaps(payload["start"], payload["end"], busy):
                    await asyncio.to_thread(self.store.finish, row, "failed")
                    return
                event = await api.insert_event(
                    payload["calendar"],
                    {
                        "id": row["id"],
                        "summary": payload["business"] + ": " + payload["name"],
                        "description": html.escape(
                            f"Live Call appointment {row['id'][:12]}\n"
                            f"Name: {payload['name']}\nEmail: {payload['email']}\n"
                            f"Phone: {payload['phone']}"
                        ),
                        "start": {
                            "dateTime": start.isoformat(),
                            "timeZone": payload["timezone"],
                        },
                        "end": {
                            "dateTime": end.isoformat(),
                            "timeZone": payload["timezone"],
                        },
                        "transparency": "opaque",
                        "extendedProperties": {
                            "private": {"live_call_booking_id": row["id"]}
                        },
                    },
                )
            if event.get("status") == "cancelled":
                await asyncio.to_thread(self.store.finish, row, "failed")
                return
            verify_event(event, row)
            notice = None
            if payload["notify"]:
                start = datetime.fromtimestamp(
                    payload["start"], ZoneInfo(payload["timezone"])
                )
                notice = {
                    "phone": payload["phone"],
                    "channel": payload["channel"],
                    "sender": payload["sender"],
                    "template_sid": payload["template"],
                    "variables": {
                        "1": payload["business"],
                        "2": f"{start:%a %d %b %Y %H:%M %Z}",
                        "3": row["id"][:12],
                    },
                    "body": f"{payload['business']} appointment confirmed for {start:%a %d %b %Y %H:%M %Z}. Reference: {row['id'][:12]}. Contact the business to make changes.",
                }
            await asyncio.to_thread(self.store.finish, row, "confirmed", notice)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            failure = (
                error
                if isinstance(error, ProviderError)
                else ProviderError("Calendar request could not be completed")
            )
            await asyncio.to_thread(self.store.failure, "bookings", row, failure)

    async def tick(self, api, now=None):
        row = await asyncio.to_thread(self.store.claim, "bookings", now)
        if row:
            await self.process(row, api)
        notice = await asyncio.to_thread(self.store.claim, "notices", now)
        if notice:
            try:
                booking = await asyncio.to_thread(self.store.lookup, notice["id"])
                if booking["state"] != "confirmed" or booking["start"] <= time.time():
                    raise ProviderError(
                        "Appointment is no longer current", permanent=True
                    )
                event = await api.get_event(booking["calendar"], booking["id"])
                if event is None:
                    raise ProviderError("Calendar event cannot be verified")
                if event.get("status") == "cancelled":
                    await asyncio.to_thread(self.store.release_canceled, booking["id"])
                    return True
                verify_event(event, booking)
                sid = await api.send_message(json.loads(notice["payload"]))
                await asyncio.to_thread(self.store.sent, notice, sid)
            except asyncio.CancelledError:
                raise
            except Exception as error:
                failure = (
                    error
                    if isinstance(error, ProviderError)
                    else ProviderError("Confirmation request could not be completed")
                )
                await asyncio.to_thread(self.store.failure, "notices", notice, failure)
        return bool(row or notice)


class BookingWorker:
    def __init__(self, config):
        self.service = BookingService(config)
        self.task = None

    def start(self):
        if self.task is None or self.task.done():
            self.task = asyncio.create_task(self.run(), name="appointment-delivery")

    async def run(self):
        async with BookingAPI(self.service.config) as api:
            while True:
                try:
                    active = await self.service.tick(api)
                except Exception:
                    logger.warning("Appointment journal is temporarily unavailable")
                    active = False
                if not active:
                    await asyncio.sleep(1)


async def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Inspect or retry approved appointment requests"
    )
    parser.add_argument("command", choices=("status", "retry", "refresh"))
    parser.add_argument("--reference")
    args = parser.parse_args(argv)
    store = Store(
        os.getenv("BOOKING_DB_PATH", "data/appointments/appointments.sqlite3")
    )
    try:
        if args.command != "status":
            if not args.reference:
                raise ValueError("A booking reference is required")
            row = store.find(args.reference)
            if args.command == "retry":
                store.retry(row["id"])
            else:
                config = Config.from_env()
                if config is None:
                    raise ValueError("Enable booking to refresh Calendar state")
                payload = json.loads(row["payload"])
                async with BookingAPI(config) as api:
                    event = await api.get_event(payload["calendar"], row["id"])
                if event is None or event.get("status") == "cancelled":
                    store.release_canceled(row["id"])
        print(json.dumps(store.status()))
    except (ValueError, OSError, sqlite3.Error, ProviderError) as error:
        parser.error(str(error))
    except Exception:
        parser.error("Calendar refresh could not be completed")


if __name__ == "__main__":
    asyncio.run(main())
