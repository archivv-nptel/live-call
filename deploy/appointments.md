# Book appointments during a call

The standalone agent can look up open times in one Google Calendar, confirm a slot with the caller, and insert an appointment. It can also send a Twilio SMS or WhatsApp confirmation if the caller opts in. Both integrations are disabled by default. The four-service Compose deployment stores bookings and outgoing messages in a local SQLite database.

## Connect Google Calendar

1. Enable the Google Calendar API in your Google Cloud project. Use a dedicated business calendar. Share it with the service account as **Make changes to events** and copy the calendar ID from the calendar's **Integrate calendar** settings.
2. Configure Google Application Default Credentials (ADC). For a Compose deployment with a JSON credential file, place the file outside the repository, readable by the container's `agent` user. Set `BOOKING_GOOGLE_CREDENTIALS_HOST` to its absolute host path. The optional Compose file mounts it read-only. A Gemini API key cannot authorize Calendar requests.
3. Choose a model that supports function calling. Set the private `.env` values below for your business. The example uses weekdays in India and 30-minute appointments.

```dotenv
BOOKING_ENABLED=true
GOOGLE_CALENDAR_ID=replace-with-the-calendar-id
BOOKING_GOOGLE_CREDENTIALS_HOST=/srv/live-call/credentials/calendar.json
BOOKING_TIMEZONE=Asia/Kolkata
BOOKING_WEEKDAYS=0,1,2,3,4
BOOKING_OPENS=09:00
BOOKING_CLOSES=17:00
BOOKING_SLOT_MINUTES=30
BOOKING_NOTICE_HOURS=2
BOOKING_HORIZON_DAYS=30
BOOKING_BUSINESS_NAME=Example Clinic
BOOKING_CONFIRMATION_CHANNEL=none
```

From the repository root, validate the configuration and recreate the agent.

```sh
docker compose -f docker-compose.local.yml -f deploy/booking-google.compose.yml config --quiet
docker compose -f docker-compose.local.yml -f deploy/booking-google.compose.yml up --build -d agent
```

Use both Compose files when recreating the agent with file-based credentials. On a host that already supplies ADC inside the container, use the base Compose file alone. A native Python worker can use `GOOGLE_APPLICATION_CREDENTIALS` directly. Google authorization requests the `calendar.events` and `calendar.freebusy` scopes.

The schedule uses an IANA timezone. Weekdays run from Monday (`0`) through Sunday (`6`). Configure one same-day opening interval in 24-hour time. Slots last 5–240 minutes. The minimum notice is 0–168 hours. The last bookable date is today plus 1–90 days, inclusive. Use busy Calendar events for holidays and breaks.

## What callers can do

The agent calls `check_appointment_slots` with a local date such as `2030-01-07`. It filters out Calendar busy intervals and local reservations. Each page returns up to 24 starts with their UTC offsets, the timezone and duration. To see later times on the same day, pass `next_cursor` as `after`. The offset distinguishes repeated times during daylight saving transitions.

The agent reads back the chosen date, time, timezone and name. The booking tool requires a time returned during this call, a later caller turn and `confirmed=true`. Calendar availability is checked again before the write. The model interprets the caller's words and sets the confirmation and messaging consent flags. Evaluate this behavior with your configured model, including declined bookings, ambiguous dates, and requests to change times.

| Result | What the agent should say |
| --- | --- |
| `confirmed` | Confirm the time and share the short reference. |
| `pending` | Verification is still in progress. Share the reference and avoid booking a substitute. |
| `review` | The business needs to check this request. Give the reference. |
| `failed` or `cancelled` | There is no confirmed appointment for this request. Check availability before offering another time. |

The Calendar description includes the short booking reference, name and any supplied contact details. No email invitations are sent. Handle cancellations directly in Google Calendar and use the reference to refresh the local reservation.

## Enable optional confirmations

Set `BOOKING_CONFIRMATION_CHANNEL=sms` or `whatsapp` in the private `.env` and recreate the agent. Configure the following Twilio values.

| Variable | Value |
| --- | --- |
| `TWILIO_ACCOUNT_SID` | Account owning the sending number |
| `TWILIO_AUTH_TOKEN` | Account authentication token |
| `TWILIO_FROM_NUMBER` | SMS-capable number or registered WhatsApp sender in E.164 format, including `+` |
| `TWILIO_WHATSAPP_CONTENT_SID` | Approved WhatsApp Content Template SID for WhatsApp only |

For WhatsApp, use a template such as “{{1}} confirms your appointment for {{2}}. Your reference is {{3}}.” Variables are the business name, local date and time with timezone abbreviation, and booking reference. Enter plain E.164 numbers. The sender adds the `whatsapp:` prefix.

The agent asks for separate permission and verifies the phone number before requesting a message. A confirmed booking queues a message only with `send_confirmation=true`. The worker verifies the event again before sending. A pending message is queued. An accepted message has a Twilio message SID. Delivery to the handset is unverified. If Twilio accepts a message but its response is lost, a retry can produce a duplicate message.

## Monitor and recover

Run these commands from the checkout. Replace the example reference with one from the Calendar description, the caller or the status report.

```sh
docker compose -f docker-compose.local.yml exec agent python appointments.py status
docker compose -f docker-compose.local.yml exec agent python appointments.py retry --reference 0123456789ab
docker compose -f docker-compose.local.yml exec agent python appointments.py refresh --reference 0123456789ab
```

- `status` reports counts and lists references and errors under `needs_attention` without showing customer names, email addresses, or phone numbers.
- `retry` requeues a booking in review or a failed confirmation for a confirmed booking. Check Calendar and Twilio first and correct any credentials or permissions. The worker keeps the original booking details and event ID. Replaying a text leaves the calendar entry untouched.
- After canceling an event in Calendar, run `refresh` for that reference. A missing or canceled event releases the local reservation and stops pending or failed messages from being retried. A message already submitted to Twilio cannot be recalled.

The journal reserves overlapping times across jobs sharing the same database. A deterministic event ID ties the calendar, job and starting instant together. A worker recovering an interrupted insert checks for that event before attempting a write. Abandoned work becomes available after a three-minute lease expires. Temporary errors back off from five seconds to an hour, respecting numeric `Retry-After` delays up to a day. After six failed calendar attempts the request needs review and still blocks the slot. After twelve message attempts a failed message is marked `dead`. Permanent provider rejections reach these states immediately.

Google Calendar exposes separate availability and insert operations. Another system writing to the same calendar between those operations can still cause an overlap. Use one shared local journal for the agent processes and avoid independent scheduling systems writing to the same capacity.

The named volume `appointment-data` is mounted at `/app/data/appointments`. Keep `BOOKING_DB_PATH` inside that volume. The database retains customer details, appointment times and approved confirmation payloads. Restrict access, plan retention, and use SQLite's backup API for live backups. Removing the volume with `down -v` discards pending work and booking history.

## Keyless verification

For a native development environment, install the packages from the root [development instructions](../README.md#development-and-verification) and `google-auth[requests]>=2,<3`. Run the focused suite from the repository root.

```sh
../live-call-venv/bin/python -m unittest discover -s deploy -p test_appointments.py -v
```

To run the same tests against the production image with only loopback networking, use the following commands.

```sh
docker build -f deploy/Dockerfile.agent -t live-call-agent:appointments .
docker run --rm --network none -i live-call-agent:appointments python - -v < deploy/test_appointments.py
```

The suite uses local Calendar, Twilio and model fixtures. Validate the chosen Google identity and messaging sender separately with a test calendar and an opted-in recipient before using them for live calls.
