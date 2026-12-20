"""Accessible ARIA HTML/JS CRUD console renderer for R27-F13 CloudEvents & Durable Workflow Bridge."""

from __future__ import annotations

import html
import json
from typing import Any

ALLOWED_UI_STATES: frozenset[str] = frozenset(
    {"loading", "empty", "error", "active", "degraded"}
)


def render_cloudevents_bridge_console(
    tenant_id: str,
    api_base: str,
    *,
    state: str = "active",
    workflows: list[dict[str, Any]] | None = None,
    outbox_entries: list[dict[str, Any]] | None = None,
    error_message: str = "",
) -> str:
    """Render an accessible server-side HTML/JS CRUD console for R27-F13."""
    normalized_state = state if state in ALLOWED_UI_STATES else "error"
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api_base = html.escape(api_base, quote=True)
    safe_error = html.escape(error_message, quote=True)
    js_api_base = json.dumps(api_base)

    banners: dict[str, str] = {
        "loading": (
            '<div role="status" aria-live="polite" data-ui-state="loading">'
            "Loading R03 CloudEvents durable workflow bridges and transactional outbox..."
            "</div>"
        ),
        "empty": (
            '<div role="status" aria-live="polite" data-ui-state="empty">'
            "No CloudEvents workflow bridges configured for this tenant yet."
            "</div>"
        ),
        "error": (
            '<div role="alert" aria-live="assertive" data-ui-state="error">'
            f"CloudEvents bridge fault: {safe_error or 'Unable to reach durable outbox worker.'}"
            "</div>"
        ),
        "degraded": (
            '<div role="status" aria-live="polite" data-ui-state="degraded">'
            "Degraded mode active: outbox dispatch is paused/failing closed while webhook delivery recovers."
            "</div>"
        ),
        "active": (
            '<div role="status" aria-live="polite" data-ui-state="active">'
            "R03 CloudEvents 1.0 Durable Workflow Bridge healthy (HMAC-SHA256 webhook signing active)."
            "</div>"
        ),
    }

    wf_rows: list[str] = []
    for item in workflows or []:
        wid = html.escape(str(item.get("id", "")), quote=True)
        name = html.escape(str(item.get("name", "")), quote=True)
        url = html.escape(str(item.get("target_webhook_url", "")), quote=True)
        status = html.escape(str(item.get("status", "")), quote=True)
        ver = html.escape(str(item.get("version", 1)), quote=True)
        retry_limit = html.escape(str(item.get("retry_limit", 3)), quote=True)
        seal = html.escape(str(item.get("hmac_seal", ""))[:16], quote=True)
        wf_rows.append(
            "<tr>"
            f"<td><code>{wid}</code></td>"
            f"<td>{name}</td>"
            f"<td><code>{url}</code></td>"
            f"<td>{status}</td>"
            f"<td>v{ver}</td>"
            f"<td>{retry_limit}</td>"
            f"<td><code>{seal}</code></td>"
            "</tr>"
        )

    wf_tbody = (
        "".join(wf_rows)
        if wf_rows
        else '<tr><td colspan="7">No workflow bridges registered.</td></tr>'
    )

    outbox_rows: list[str] = []
    for entry in outbox_entries or []:
        oid = html.escape(str(entry.get("id", "")), quote=True)
        wid = html.escape(str(entry.get("workflow_id", "")), quote=True)
        ce_id = html.escape(str(entry.get("cloudevent_id", "")), quote=True)
        ev_type = html.escape(str(entry.get("event_type", "")), quote=True)
        delivery = html.escape(str(entry.get("delivery_status", "")), quote=True)
        attempts = html.escape(str(entry.get("attempts", 0)), quote=True)
        outbox_rows.append(
            "<tr>"
            f"<td><code>{oid}</code></td>"
            f"<td><code>{wid}</code></td>"
            f"<td><code>{ce_id}</code></td>"
            f"<td><code>{ev_type}</code></td>"
            f"<td>{delivery}</td>"
            f"<td>{attempts}</td>"
            "</tr>"
        )

    outbox_tbody = (
        "".join(outbox_rows)
        if outbox_rows
        else '<tr><td colspan="6">No outbox events queued.</td></tr>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Live Call R27-F13 — R03 CloudEvents &amp; Durable Workflow Bridge</title>
</head>
<body>
  <main aria-label="R03 CloudEvents and Durable Workflow Bridge Console" data-tenant="{safe_tenant}" data-ui-state="{normalized_state}">
    <header>
      <h1>R03 CloudEvents &amp; Durable Workflow Bridge (R27-F13)</h1>
      <p>Tenant: <strong>{safe_tenant}</strong></p>
    </header>
    <section aria-label="Bridge Status">
      {banners[normalized_state]}
    </section>
    <section aria-label="Registered Workflow Bridges">
      <table>
        <caption>Durable Workflow Bridges &amp; HMAC-SHA256 Seals</caption>
        <thead>
          <tr>
            <th scope="col">Workflow ID</th>
            <th scope="col">Name</th>
            <th scope="col">Target Webhook URL</th>
            <th scope="col">Status</th>
            <th scope="col">Version</th>
            <th scope="col">Retry Limit</th>
            <th scope="col">HMAC Seal</th>
          </tr>
        </thead>
        <tbody>
          {wf_tbody}
        </tbody>
      </table>
    </section>
    <section aria-label="Transactional Outbox">
      <table>
        <caption>CloudEvents 1.0 Transactional Outbox</caption>
        <thead>
          <tr>
            <th scope="col">Outbox ID</th>
            <th scope="col">Workflow ID</th>
            <th scope="col">CloudEvent ID</th>
            <th scope="col">Event Type</th>
            <th scope="col">Delivery Status</th>
            <th scope="col">Attempts</th>
          </tr>
        </thead>
        <tbody>
          {outbox_tbody}
        </tbody>
      </table>
    </section>
    <section aria-label="Interactive CloudEvents Bridge Controls">
      <form id="f13-create-workflow-form" method="post" action="{safe_api_base}/workflows">
        <h2>Create Workflow Bridge</h2>
        <label for="f13-wf-name">Workflow Name</label>
        <input id="f13-wf-name" name="name" type="text" required value="call-lifecycle-bridge">
        <label for="f13-wf-url">HTTPS Webhook URL</label>
        <input id="f13-wf-url" name="target_webhook_url" type="url" required value="https://hooks.example.com/cloudevents">
        <label for="f13-wf-retry">Retry Limit</label>
        <input id="f13-wf-retry" name="retry_limit" type="number" min="1" max="20" value="3">
        <label for="f13-wf-backoff">Backoff (ms)</label>
        <input id="f13-wf-backoff" name="backoff_ms" type="number" min="0" max="60000" value="250">
        <button type="submit">Create Workflow Bridge</button>
      </form>

      <form id="f13-enqueue-event-form" method="post" action="{safe_api_base}/workflows/workflow-id/events">
        <h2>Enqueue CloudEvent</h2>
        <label for="f13-ev-wf-id">Workflow ID</label>
        <input id="f13-ev-wf-id" name="workflow_id" type="text" required placeholder="wf-...">
        <label for="f13-ev-type">Event Type</label>
        <input id="f13-ev-type" name="event_type" type="text" required value="com.sonora.r27.r03_cloudevents_durable_workflow_bridge.v1">
        <label for="f13-ev-source">Source</label>
        <input id="f13-ev-source" name="source" type="text" required value="/live-call/session">
        <label for="f13-ev-payload">Payload JSON</label>
        <textarea id="f13-ev-payload" name="payload_json" rows="2">{{"call_id":"call-001","state":"completed"}}</textarea>
        <button type="submit">Enqueue CloudEvent</button>
      </form>

      <form id="f13-dispatch-outbox-form" method="post" action="{safe_api_base}/outbox/dispatch">
        <h2>Poll &amp; Dispatch Outbox</h2>
        <label for="f13-dispatch-batch">Max Batch</label>
        <input id="f13-dispatch-batch" name="max_batch" type="number" min="1" max="200" value="50">
        <button type="submit">Poll / Dispatch Outbox</button>
      </form>

      <form id="f13-degraded-form" method="post" action="{safe_api_base}/degraded-mode">
        <h2>Tenant Degraded Mode</h2>
        <label><input id="f13-degraded" name="degraded" type="checkbox"> Enable Degraded Mode</label>
        <button type="submit">Toggle Degraded Mode</button>
      </form>

      <form id="f13-delete-workflow-form" method="post" action="{safe_api_base}/workflows/workflow-id">
        <h2>Delete Workflow Bridge</h2>
        <label for="f13-del-wf-id">Workflow ID</label>
        <input id="f13-del-wf-id" name="workflow_id" type="text" required placeholder="wf-...">
        <button type="submit">Delete Workflow</button>
      </form>

      <output id="f13-status" role="status" aria-live="polite"></output>
    </section>
  </main>
  <script>
    (function () {{
      var base = {js_api_base};
      var out = document.getElementById("f13-status");

      var createForm = document.getElementById("f13-create-workflow-form");
      if (createForm) {{
        createForm.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var res = await fetch(base + "/workflows", {{
            method: "POST",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{
              name: document.getElementById("f13-wf-name").value,
              target_webhook_url: document.getElementById("f13-wf-url").value,
              retry_limit: Number(document.getElementById("f13-wf-retry").value),
              backoff_ms: Number(document.getElementById("f13-wf-backoff").value)
            }})
          }});
          out.textContent = res.ok ? "Workflow bridge created." : "Create failed: " + res.status;
        }});
      }}

      var enqueueForm = document.getElementById("f13-enqueue-event-form");
      if (enqueueForm) {{
        enqueueForm.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var wfId = encodeURIComponent(document.getElementById("f13-ev-wf-id").value.trim());
          var parsedPayload = {{}};
          try {{
            parsedPayload = JSON.parse(document.getElementById("f13-ev-payload").value || "{{}}");
          }} catch (_err) {{
            out.textContent = "Invalid JSON payload.";
            return;
          }}
          var res = await fetch(base + "/workflows/" + wfId + "/events", {{
            method: "POST",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{
              event_type: document.getElementById("f13-ev-type").value,
              source: document.getElementById("f13-ev-source").value,
              data: parsedPayload
            }})
          }});
          out.textContent = res.ok ? "CloudEvent enqueued to outbox." : "Enqueue failed: " + res.status;
        }});
      }}

      var dispatchForm = document.getElementById("f13-dispatch-outbox-form");
      if (dispatchForm) {{
        dispatchForm.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var res = await fetch(base + "/outbox/dispatch", {{
            method: "POST",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{
              max_batch: Number(document.getElementById("f13-dispatch-batch").value)
            }})
          }});
          out.textContent = res.ok ? "Outbox dispatch completed." : "Dispatch failed: " + res.status;
        }});
      }}

      var degradedForm = document.getElementById("f13-degraded-form");
      if (degradedForm) {{
        degradedForm.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var res = await fetch(base + "/degraded-mode", {{
            method: "POST",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{
              enabled: document.getElementById("f13-degraded").checked
            }})
          }});
          out.textContent = res.ok ? "Degraded mode updated." : "Toggle failed: " + res.status;
        }});
      }}

      var deleteForm = document.getElementById("f13-delete-workflow-form");
      if (deleteForm) {{
        deleteForm.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var wfId = encodeURIComponent(document.getElementById("f13-del-wf-id").value.trim());
          var res = await fetch(base + "/workflows/" + wfId, {{
            method: "DELETE",
            credentials: "same-origin"
          }});
          out.textContent = res.ok ? "Workflow bridge deleted." : "Delete failed: " + res.status;
        }});
      }}
    }})();
  </script>
</body>
</html>
"""
