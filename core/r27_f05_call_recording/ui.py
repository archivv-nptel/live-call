"""Accessible interactive ARIA CRUD HTML console for R27-F05 Call Recording & Redaction Compliance."""

from __future__ import annotations

import html
from typing import Any

ALLOWED_UI_STATES: frozenset[str] = frozenset(
    {"loading", "empty", "error", "active", "degraded"}
)


def render_call_recording_console(
    *,
    tenant_id: str,
    state: str,
    recordings: list[dict[str, Any]],
    error_message: str = "",
) -> str:
    """Render an accessible interactive CRUD HTML console for R27-F05 with all 5 UI states."""
    normalized_state = state if state in ALLOWED_UI_STATES else "error"
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_error = html.escape(error_message, quote=True)

    status_banners = {
        "loading": (
            '<div role="status" aria-live="polite" data-ui-state="loading">'
            "Loading encrypted call recordings and redaction audit trail..."
            "</div>"
        ),
        "empty": (
            '<div role="status" aria-live="polite" data-ui-state="empty">'
            "No call recordings found for this tenant. Create a compliant recording policy to begin."
            "</div>"
        ),
        "error": (
            '<div role="alert" aria-live="assertive" data-ui-state="error">'
            f"Unable to load call recordings: {safe_error or 'Unexpected compliance vault error.'}"
            "</div>"
        ),
        "degraded": (
            '<div role="status" aria-live="polite" data-ui-state="degraded">'
            "Degraded mode active: deterministic regex/DTMF redaction fallback enabled while neural PII classifier recovers."
            "</div>"
        ),
        "active": (
            '<div role="status" aria-live="polite" data-ui-state="active">'
            "Compliance recording vault healthy (PCI-DSS / HIPAA HMAC-SHA256 sealing active)."
            "</div>"
        ),
    }

    rows_html: list[str] = []
    for item in recordings:
        rec_id = html.escape(str(item.get("id", "")), quote=True)
        title = html.escape(str(item.get("title", "")), quote=True)
        profile = html.escape(str(item.get("compliance_profile", "")), quote=True)
        status = html.escape(str(item.get("status", "")), quote=True)
        version = html.escape(str(item.get("version", 1)), quote=True)
        spans = html.escape(str(item.get("redacted_span_count", 0)), quote=True)
        seal_short = html.escape(
            str(item.get("compliance_seal_sha256", ""))[:16], quote=True
        )
        rows_html.append(
            "<tr>"
            f"<td><code>{rec_id}</code></td>"
            f"<td>{title}</td>"
            f"<td>{profile}</td>"
            f"<td>{status}</td>"
            f"<td>v{version}</td>"
            f"<td>{spans}</td>"
            f"<td><code>{seal_short}</code></td>"
            f'<td><button type="button" data-action="delete" data-id="{rec_id}">Delete</button></td>'
            "</tr>"
        )

    table_body = (
        "".join(rows_html)
        if rows_html
        else '<tr><td colspan="8">No recording records displayed.</td></tr>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Live Call R27-F05 — Call Recording &amp; Redaction Compliance</title>
</head>
<body>
  <main aria-label="Call Recording and Redaction Compliance Console" data-tenant="{safe_tenant}" data-ui-state="{normalized_state}">
    <header>
      <nav aria-label="Platform Navigation"><a href="/ui">Live Call Platform Console</a></nav>
      <h1>Call Recording &amp; Redaction Compliance Vault (R27-F05)</h1>
      <p>Tenant: <strong>{safe_tenant}</strong></p>
    </header>
    <section aria-label="Vault Status">
      {status_banners[normalized_state]}
      <div id="f05-feedback" role="status" aria-live="polite"></div>
    </section>
    <section aria-label="Authentication Credentials">
      <label for="f05-api-key">API Key or Bearer Token</label>
      <input id="f05-api-key" name="api_key" type="password" autocomplete="off" placeholder="Enter X-API-Key or Bearer token">
      <button type="button" id="f05-toggle-degraded">Toggle Degraded Mode</button>
    </section>
    <section aria-label="Create Compliant Recording">
      <form id="f05-create-form" method="post" action="/api/v2/live_call/call-recording-redaction-compliance/recordings">
        <label for="f05-session-id">Call Session ID</label>
        <input id="f05-session-id" name="call_session_id" type="text" required>
        <label for="f05-title">Title</label>
        <input id="f05-title" name="title" type="text" required>
        <label for="f05-uri">Storage URI</label>
        <input id="f05-uri" name="storage_uri" type="text" value="vault://recordings/call.opus" required>
        <label for="f05-transcript">Transcript Sample (Auto-Redacted)</label>
        <textarea id="f05-transcript" name="transcript_sample"></textarea>
        <button type="submit">Create Sealed Recording</button>
      </form>
    </section>
    <section aria-label="Update Recording Policy">
      <form id="f05-update-form" method="post">
        <label for="f05-upd-id">Recording ID</label>
        <input id="f05-upd-id" name="recording_id" type="text" required>
        <label for="f05-upd-ver">Expected Version</label>
        <input id="f05-upd-ver" name="expected_version" type="number" min="1" value="1" required>
        <label for="f05-upd-title">Updated Title</label>
        <input id="f05-upd-title" name="title" type="text" required>
        <button type="submit">Update Recording</button>
      </form>
    </section>
    <section aria-label="Recorded Calls">
      <table>
        <caption>Encrypted Call Recordings and Redaction Seals</caption>
        <thead>
          <tr>
            <th scope="col">Recording ID</th>
            <th scope="col">Title</th>
            <th scope="col">Compliance Profile</th>
            <th scope="col">Status</th>
            <th scope="col">Version</th>
            <th scope="col">Redacted Spans</th>
            <th scope="col">HMAC Seal</th>
            <th scope="col">Actions</th>
          </tr>
        </thead>
        <tbody>
          {table_body}
        </tbody>
      </table>
    </section>
  </main>
  <script>
    (function() {{
      const base = "/api/v2/live_call/call-recording-redaction-compliance";
      const feedback = document.getElementById("f05-feedback");
      function authHeaders() {{
        const raw = (document.getElementById("f05-api-key") || {{value: ""}}).value.trim();
        const hdrs = {{"Content-Type": "application/json"}};
        if (raw.startsWith("Bearer ")) hdrs["Authorization"] = raw;
        else if (raw) hdrs["X-API-Key"] = raw;
        return hdrs;
      }}
      const createForm = document.getElementById("f05-create-form");
      if (createForm) {{
        createForm.addEventListener("submit", async (e) => {{
          e.preventDefault();
          const fd = new FormData(createForm);
          const res = await fetch(base + "/recordings", {{
            method: "POST",
            headers: authHeaders(),
            body: JSON.stringify({{
              call_session_id: fd.get("call_session_id"),
              title: fd.get("title"),
              storage_uri: fd.get("storage_uri"),
              transcript_sample: fd.get("transcript_sample") || ""
            }})
          }});
          feedback.textContent = res.ok ? "Recording created and sealed." : "Error: " + res.status;
        }});
      }}
      const updateForm = document.getElementById("f05-update-form");
      if (updateForm) {{
        updateForm.addEventListener("submit", async (e) => {{
          e.preventDefault();
          const fd = new FormData(updateForm);
          const id = encodeURIComponent(String(fd.get("recording_id") || ""));
          const res = await fetch(base + "/recordings/" + id, {{
            method: "PATCH",
            headers: authHeaders(),
            body: JSON.stringify({{
              expected_version: Number(fd.get("expected_version") || 1),
              title: fd.get("title")
            }})
          }});
          feedback.textContent = res.ok ? "Recording updated." : "Update failed: " + res.status;
        }});
      }}
      document.querySelectorAll('button[data-action="delete"]').forEach((btn) => {{
        btn.addEventListener("click", async () => {{
          const id = encodeURIComponent(btn.getAttribute("data-id") || "");
          const res = await fetch(base + "/recordings/" + id, {{
            method: "DELETE",
            headers: authHeaders()
          }});
          feedback.textContent = res.ok ? "Recording deleted." : "Delete failed: " + res.status;
        }});
      }});
      const degBtn = document.getElementById("f05-toggle-degraded");
      if (degBtn) {{
        degBtn.addEventListener("click", async () => {{
          const res = await fetch(base + "/degraded-mode?enabled=true", {{
            method: "POST",
            headers: authHeaders()
          }});
          feedback.textContent = res.ok ? "Degraded mode updated." : "Toggle failed: " + res.status;
        }});
      }}
    }})();
  </script>
</body>
</html>
"""
