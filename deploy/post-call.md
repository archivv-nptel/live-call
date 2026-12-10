# Post-call webhooks and CRM sync

F8 sends one `call.completed` event for each completed starter-agent job when at least one destination is enabled. The job's session-end callback persists the transcript and metadata to SQLite. A background worker in the existing agent service enriches the event using the configured local or BYOK LLM, then delivers it independently to each destination. No LiveKit Cloud account or additional Compose service is required.

## Enable destinations

Set any combination of these variables in the private `.env` file, then rebuild and recreate the agent.

| Variable | Purpose |
| --- | --- |
| `POST_CALL_WEBHOOK_URL` | HTTP(S) receiver, including a Zapier Catch Hook or n8n Webhook URL |
| `POST_CALL_WEBHOOK_SECRET` | Shared HMAC secret required when the webhook URL is set |
| `POST_CALL_HUBSPOT_TOKEN` | Optional HubSpot private-app access token |
| `POST_CALL_GOOGLE_SHEET_ID` | Optional spreadsheet ID from its URL |
| `POST_CALL_GOOGLE_SHEET_NAME` | Existing worksheet tab, default `Calls` |
| `POST_CALL_OUTBOX_PATH` | SQLite path, default `data/post-calls.sqlite3` in the agent |

```sh
docker compose -f docker-compose.local.yml up --build -d agent
```

Leave all three destinations empty to disable capture and delivery. Use HTTPS for receivers outside a trusted local network. Supply a randomly generated webhook secret to both sender and receiver. Credentials stay in the process environment or an externally mounted file and are omitted from event payloads and the outbox. Avoid embedding credentials in a webhook URL because routing URLs are retained in the outbox. URL user info is rejected. Redirects are not followed.

### HubSpot

Create a private app with contact read/write permissions and permissions to search/create notes and associate them with contacts in your HubSpot account. Set its token as `POST_CALL_HUBSPOT_TOKEN`. The worker searches by extracted email, falling back to the SIP caller phone number, then creates or updates a contact. It creates a note containing the event ID, summary, intent, outcome, and recording URL and associates that note with the contact. Names are split into first name and remaining last name. A call without either email or phone is retained as a dead letter for this destination. A webhook can still receive that event.

The note includes the event ID and is searched before creation to reduce duplicates on retry. HubSpot search indexing can lag, so native remote writes remain at least once. The webhook carries the complete transcript for custom CRM mapping.

### Google Sheets

Enable the Google Sheets API, create a service account or another supported Google Application Default Credentials (ADC) identity, and share the spreadsheet with that identity as an editor. Create a tab named `Calls` or set `POST_CALL_GOOGLE_SHEET_NAME`. Add these headers in columns A–L.

```text
event_id | occurred_at | room | name | email | phone | intent | outcome | sentiment | summary | recording_url | transcript
```

For a service-account JSON file, keep the file outside the checkout. Set `GOOGLE_APPLICATION_CREDENTIALS_HOST` in `.env` to its host path and use the optional overlay. The overlay mounts the file read-only and supplies `GOOGLE_APPLICATION_CREDENTIALS` inside the agent.

```sh
docker compose -f docker-compose.local.yml -f deploy/google-sheets.compose.yml config --quiet
docker compose -f docker-compose.local.yml -f deploy/google-sheets.compose.yml up --build -d agent
```

For a native Python worker, configure ADC using Google's standard environment or workload identity support. The token requests only the spreadsheets scope. The worker checks column A for the event ID before appending a row. Values use `RAW` input so caller text cannot become spreadsheet formulas. A cell over 49,000 UTF-16 units is shortened with an explicit marker to respect Google's cell limit. The full transcript remains in the event and outbox. Check-before-append reduces duplicates but cannot guarantee exactly-once writes after an ambiguous API timeout.

## Event schema

The webhook's UTF-8 JSON body has this shape. Timestamps inside transcript turns are Unix seconds. Optional values are `null` when unavailable.

```json
{
  "schema_version": 1,
  "id": "lcpc_81e9f5e138ad4bc0a827bf8deeb70c62",
  "type": "call.completed",
  "occurred_at": "2026-12-10T12:00:00+00:00",
  "data": {
    "call_id": "AJ_example",
    "room_id": "RM_example",
    "room": "customer-call",
    "duration_seconds": 42.0,
    "transcript": [
      {"id": "turn-1", "role": "user", "text": "Please call me tomorrow.", "timestamp": 1796903980.0}
    ],
    "summary": "The caller requested a callback tomorrow.",
    "sentiment": "neutral",
    "lead": {"name": null, "email": null, "phone": "+15550100001", "intent": "callback", "outcome": "callback requested"},
    "recording_url": null,
    "analysis_status": "generated",
    "analysis_truncated": false,
    "close_reason": "user_initiated"
  }
}
```

Only user and assistant message text is exported. System prompts, tool arguments/results, and local recording paths are excluded. The stable event ID is derived from the agent job ID and room ID. Distinct agent jobs in the same room produce distinct events. An orderly job ending before a session report exists still produces a minimal event. A forcibly killed job cannot run its final callback.

Analysis requests structured JSON from the existing `LLM_PROVIDER`, `LLM_BASE_URL`, model, and credentials. It has a 15-second deadline and validates summary, sentiment (`positive`, `neutral`, `negative`, or `unknown`), and lead fields. If analysis fails, the event still carries the transcript and SIP caller phone with `analysis_status: unavailable`. Calls without message text have `analysis_status: empty`. Analysis of long transcripts uses the first and last 12,000 characters and sets `analysis_truncated: true`; the event retains every transcript turn. Enrichment is persisted before the first delivery and reused across destination retries.

To include an existing recording, set the room's JSON metadata to an HTTP(S) URL, for example `{"recording_url":"https://recordings.example.org/call-123.wav"}`. F8 does not start recordings or upload audio. The field remains `null` until a recording URL is provided before the callback runs. Treat signed recording links as private event data and choose expiry times appropriate for delayed deliveries.

## Verify signed webhooks

Each delivery includes `X-Live-Call-Event-Id`, `X-Live-Call-Timestamp`, and `X-Live-Call-Signature`. The signature is `v1=` followed by HMAC-SHA256 of the ASCII timestamp, a period, and the exact raw body bytes. A new timestamp and signature are generated for each attempt while the event ID and body remain stable.

A receiver can reuse `deploy.post_call_sync.verify_signature`. This aiohttp handler illustrates verification before JSON parsing. Replace `persist_once` with a durable transaction that records the event ID and enqueues its work atomically.

```python
import json
import os
from aiohttp import web
from deploy.post_call_sync import verify_signature

async def receive(request):
    body = await request.read()
    headers = request.headers
    if not verify_signature(
        os.environ["POST_CALL_WEBHOOK_SECRET"],
        headers.get("X-Live-Call-Timestamp", ""),
        headers.get("X-Live-Call-Signature", ""),
        body,
    ):
        raise web.HTTPUnauthorized()
    event = json.loads(body)
    if event["id"] != headers.get("X-Live-Call-Event-Id"):
        raise web.HTTPBadRequest()
    await persist_once(event["id"], event)
    return web.Response(status=204)
```

The verifier uses a five-minute clock window and constant-time comparison. Keep receiver clocks synchronized and deduplicate by event ID even within that window. A signature check requires the original bytes, without JSON reserialization. For n8n, enable raw-body access and verify in a Code node or a validating ingress. Zapier Catch Hooks can receive the payload and headers; put a validating receiver ahead of the hook when the trigger cannot expose the exact raw body. Return a 2xx response only after durable acceptance.

## Delivery and operations

Compose mounts the named `post-call-data` volume at `/app/data`, owned by the non-root agent user. SQLite uses WAL transactions, an event ID uniqueness constraint, and 180-second leases so restarted workers reclaim abandoned deliveries. Jobs and workers can share this local volume. Do not share SQLite across network filesystems. Multi-host deployments need a shared queue or outbox service.

Delivery is at least once. Successful destinations are acknowledged independently and are not retried when another destination fails. Retries keep the original ID and enriched payload. Network failures, 408/409/425/429, redirects, and 5xx responses retry with exponential delays from five seconds up to one hour, honoring numeric `Retry-After` seconds up to one day. Other 4xx responses become dead letters immediately. A destination also becomes a dead letter after 12 attempts. Missing credentials at delivery time remain retryable. External HTTP requests have a ten-second timeout; Google token refresh uses a five-second transport timeout. The worker honors proxy and `NO_PROXY` settings.

Inspect counts or replay dead letters after correcting the destination or credentials.

```sh
docker compose -f docker-compose.local.yml exec agent python post_call.py
docker compose -f docker-compose.local.yml exec agent python post_call.py --replay-dead
docker compose -f docker-compose.local.yml logs agent
```

Replay preserves event IDs and payloads. Routing identifiers are captured when the event is enqueued, while credentials come from the current process environment. Changing a webhook URL or spreadsheet ID affects new events. Retain access to old targets while draining queued events. Keep the same enabled destination configuration across restarts until the outbox has drained.

The database contains transcripts and lead information and is created with mode 0600. Restrict volume access, back it up according to your retention policy, and monitor pending/dead counts. Delivered records remain available for audit and are not automatically purged. Removing the Compose volume with `down -v` deletes the outbox and undelivered work. Never commit database files, credentials, or recordings.

## Local verification

Install the local agent and OpenAI plugin in an external virtual environment, plus `google-auth[requests]`, then run the focused tests from the repository root.

```sh
python -m unittest discover -s deploy -p test_post_call.py -v
ruff check deploy
ruff format --check deploy
docker compose -f docker-compose.local.yml config --quiet
```

Tests use local HTTP/SSE servers and mocked Google credentials. They cover signed payloads, real OpenAI-plugin analysis, transcript preservation, lease recovery and concurrency, retry/dead-letter behavior, independent destinations, HubSpot requests, and RAW spreadsheet writes. Live HubSpot and Google Sheets accounts require separate credentialed verification.
