"""Accessible ARIA HTML console renderer for R27-F08 Real-Time MOS/Jitter Telemetry."""

from __future__ import annotations

import html
import json
from typing import Any

ALLOWED_UI_STATES: frozenset[str] = frozenset(
    {"loading", "empty", "error", "active", "degraded"}
)
DEFAULT_API_BASE_PATH = "/api/v2/live_call/real-time-mos-jitter-telemetry-r07"


def render_mos_telemetry_console(
    *,
    tenant_id: str,
    state: str,
    sessions: list[dict[str, Any]],
    error_message: str = "",
    api_base_path: str = DEFAULT_API_BASE_PATH,
) -> str:
    """Render an accessible server-side HTML console for R27-F08 with all 5 UI states and CRUD forms."""
    normalized_state = state if state in ALLOWED_UI_STATES else "error"
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_error = html.escape(error_message, quote=True)
    api_base_js = json.dumps(api_base_path)

    status_banners = {
        "loading": (
            '<div role="status" aria-live="polite" data-ui-state="loading">'
            "Loading real-time MOS/jitter telemetry streams and E-Model quality metrics..."
            "</div>"
        ),
        "empty": (
            '<div role="status" aria-live="polite" data-ui-state="empty">'
            "No active MOS/jitter telemetry sessions found for this tenant."
            "</div>"
        ),
        "error": (
            '<div role="alert" aria-live="assertive" data-ui-state="error">'
            f"Unable to load MOS telemetry: {safe_error or 'Unexpected telemetry pipeline fault.'}"
            "</div>"
        ),
        "degraded": (
            '<div role="status" aria-live="polite" data-ui-state="degraded">'
            "Degraded mode active: deterministic ITU-T G.107 E-Model fallback engaged while streaming estimator recovers."
            "</div>"
        ),
        "active": (
            '<div role="status" aria-live="polite" data-ui-state="active">'
            "Real-time MOS/jitter telemetry pipeline healthy (ITU-T G.107 E-Model &amp; HMAC-SHA256 attestation active)."
            "</div>"
        ),
    }

    rows_html: list[str] = []
    for item in sessions:
        session_id = html.escape(str(item.get("id", "")), quote=True)
        call_session_id = html.escape(str(item.get("call_session_id", "")), quote=True)
        codec = html.escape(str(item.get("codec", "")), quote=True)
        r_factor = html.escape(
            f"{float(item.get('latest_r_factor', 0.0)):.2f}", quote=True
        )
        mos = html.escape(f"{float(item.get('latest_mos', 1.0)):.3f}", quote=True)
        anomaly = html.escape(str(item.get("anomaly_state", "healthy")), quote=True)
        version = html.escape(str(item.get("version", 1)), quote=True)
        seal_short = html.escape(
            str(item.get("telemetry_seal_sha256", ""))[:16], quote=True
        )
        rows_html.append(
            "<tr>"
            f"<td><code>{session_id}</code></td>"
            f"<td><code>{call_session_id}</code></td>"
            f"<td>{codec}</td>"
            f"<td>{r_factor}</td>"
            f"<td>{mos}</td>"
            f"<td>{anomaly}</td>"
            f"<td>v{version}</td>"
            f"<td><code>{seal_short}</code></td>"
            "</tr>"
        )

    table_body = (
        "".join(rows_html)
        if rows_html
        else '<tr><td colspan="8">No telemetry sessions displayed.</td></tr>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Live Call R27-F08 — Real-Time MOS/Jitter Telemetry</title>
</head>
<body>
  <main aria-label="Real-Time MOS and Jitter Telemetry Console" data-tenant="{safe_tenant}" data-ui-state="{normalized_state}">
    <header>
      <h1>Real-Time MOS/Jitter Telemetry Console (R27-F08)</h1>
      <p>Tenant: <strong>{safe_tenant}</strong></p>
    </header>
    <section aria-label="Telemetry Pipeline Status">
      {status_banners[normalized_state]}
    </section>
    <section aria-label="Telemetry Session Controls">
      <h2>Manage Telemetry Sessions</h2>
      <div id="f08-action-status" role="status" aria-live="polite"></div>

      <form id="f08-create-form" aria-label="Create Telemetry Session">
        <fieldset>
          <legend>Create Telemetry Session</legend>
          <label for="f08-create-call-id">Call Session ID</label>
          <input id="f08-create-call-id" name="call_session_id" type="text" required minlength="3" maxlength="128" placeholder="call-mos-001">
          <label for="f08-create-codec">Codec</label>
          <select id="f08-create-codec" name="codec">
            <option value="opus" selected>opus</option>
            <option value="g711_ulaw">g711_ulaw</option>
            <option value="g711_alaw">g711_alaw</option>
            <option value="g722">g722</option>
            <option value="evs">evs</option>
          </select>
          <label for="f08-create-rtt">RTT (ms)</label>
          <input id="f08-create-rtt" name="rtt_ms" type="number" step="0.1" min="0" max="30000" value="25.0" required>
          <label for="f08-create-jitter">Jitter (ms)</label>
          <input id="f08-create-jitter" name="jitter_ms" type="number" step="0.1" min="0" max="10000" value="4.0" required>
          <label for="f08-create-loss">Packet Loss (%)</label>
          <input id="f08-create-loss" name="packet_loss_pct" type="number" step="0.1" min="0" max="100" value="0.0" required>
          <button type="submit">Create Session</button>
        </fieldset>
      </form>

      <form id="f08-update-form" aria-label="Update Telemetry Session">
        <fieldset>
          <legend>Ingest Telemetry Sample</legend>
          <label for="f08-update-session-id">Session ID</label>
          <input id="f08-update-session-id" name="session_id" type="text" required placeholder="mos-...">
          <label for="f08-update-version">Expected Version</label>
          <input id="f08-update-version" name="expected_version" type="number" min="1" value="1" required>
          <label for="f08-update-rtt">RTT (ms)</label>
          <input id="f08-update-rtt" name="rtt_ms" type="number" step="0.1" min="0" max="30000" value="35.0" required>
          <label for="f08-update-jitter">Jitter (ms)</label>
          <input id="f08-update-jitter" name="jitter_ms" type="number" step="0.1" min="0" max="10000" value="6.0" required>
          <label for="f08-update-loss">Packet Loss (%)</label>
          <input id="f08-update-loss" name="packet_loss_pct" type="number" step="0.1" min="0" max="100" value="0.5" required>
          <button type="submit">Update Session</button>
        </fieldset>
      </form>

      <form id="f08-delete-form" aria-label="Delete Telemetry Session">
        <fieldset>
          <legend>Delete Telemetry Session</legend>
          <label for="f08-delete-session-id">Session ID</label>
          <input id="f08-delete-session-id" name="session_id" type="text" required placeholder="mos-...">
          <button type="submit">Delete Session</button>
        </fieldset>
      </form>

      <form id="f08-degraded-form" aria-label="Toggle Degraded Mode">
        <fieldset>
          <legend>Tenant Degraded Mode</legend>
          <label for="f08-degraded-enabled">Degraded Mode</label>
          <select id="f08-degraded-enabled" name="enabled">
            <option value="true">Enable Degraded Mode</option>
            <option value="false">Disable Degraded Mode</option>
          </select>
          <button type="submit">Apply Mode</button>
        </fieldset>
      </form>
    </section>
    <section aria-label="Active Telemetry Sessions">
      <table>
        <caption>ITU-T G.107 E-Model MOS Scores and Attestation Seals</caption>
        <thead>
          <tr>
            <th scope="col">Session ID</th>
            <th scope="col">Call Session</th>
            <th scope="col">Codec</th>
            <th scope="col">R-Factor</th>
            <th scope="col">MOS</th>
            <th scope="col">Anomaly State</th>
            <th scope="col">Version</th>
            <th scope="col">HMAC Seal</th>
          </tr>
        </thead>
        <tbody>
          {table_body}
        </tbody>
      </table>
    </section>
  </main>
  <script>
    (function () {{
      const API_BASE = {api_base_js};
      const statusEl = document.getElementById("f08-action-status");

      function buildHeaders() {{
        const headers = {{"Content-Type": "application/json"}};
        const token = window.sessionStorage.getItem("live_call_bearer_token");
        if (token) {{
          headers["Authorization"] = "Bearer " + token;
        }}
        return headers;
      }}

      function setStatus(message) {{
        if (statusEl) {{
          statusEl.textContent = message;
        }}
      }}

      const createForm = document.getElementById("f08-create-form");
      if (createForm) {{
        createForm.addEventListener("submit", async function (event) {{
          event.preventDefault();
          const data = new FormData(createForm);
          const payload = {{
            call_session_id: String(data.get("call_session_id") || ""),
            codec: String(data.get("codec") || "opus"),
            rtt_ms: Number(data.get("rtt_ms")),
            jitter_ms: Number(data.get("jitter_ms")),
            packet_loss_pct: Number(data.get("packet_loss_pct")),
          }};
          const resp = await fetch(API_BASE + "/sessions", {{
            method: "POST",
            credentials: "same-origin",
            headers: buildHeaders(),
            body: JSON.stringify(payload),
          }});
          setStatus(resp.ok ? "Telemetry session created." : "Create failed: " + resp.status);
          if (resp.ok) {{
            window.location.reload();
          }}
        }});
      }}

      const updateForm = document.getElementById("f08-update-form");
      if (updateForm) {{
        updateForm.addEventListener("submit", async function (event) {{
          event.preventDefault();
          const data = new FormData(updateForm);
          const sessionId = String(data.get("session_id") || "").trim();
          const payload = {{
            expected_version: Number(data.get("expected_version")),
            rtt_ms: Number(data.get("rtt_ms")),
            jitter_ms: Number(data.get("jitter_ms")),
            packet_loss_pct: Number(data.get("packet_loss_pct")),
          }};
          const resp = await fetch(API_BASE + "/sessions/" + encodeURIComponent(sessionId), {{
            method: "PATCH",
            credentials: "same-origin",
            headers: buildHeaders(),
            body: JSON.stringify(payload),
          }});
          setStatus(resp.ok ? "Telemetry session updated." : "Update failed: " + resp.status);
          if (resp.ok) {{
            window.location.reload();
          }}
        }});
      }}

      const deleteForm = document.getElementById("f08-delete-form");
      if (deleteForm) {{
        deleteForm.addEventListener("submit", async function (event) {{
          event.preventDefault();
          const data = new FormData(deleteForm);
          const sessionId = String(data.get("session_id") || "").trim();
          const resp = await fetch(API_BASE + "/sessions/" + encodeURIComponent(sessionId), {{
            method: "DELETE",
            credentials: "same-origin",
            headers: buildHeaders(),
          }});
          setStatus(resp.ok ? "Telemetry session deleted." : "Delete failed: " + resp.status);
          if (resp.ok) {{
            window.location.reload();
          }}
        }});
      }}

      const degradedForm = document.getElementById("f08-degraded-form");
      if (degradedForm) {{
        degradedForm.addEventListener("submit", async function (event) {{
          event.preventDefault();
          const data = new FormData(degradedForm);
          const enabled = String(data.get("enabled") || "false");
          const resp = await fetch(API_BASE + "/degraded-mode?enabled=" + encodeURIComponent(enabled), {{
            method: "POST",
            credentials: "same-origin",
            headers: buildHeaders(),
          }});
          setStatus(resp.ok ? "Degraded mode updated." : "Toggle failed: " + resp.status);
          if (resp.ok) {{
            window.location.reload();
          }}
        }});
      }}
    }})();
  </script>
</body>
</html>
"""
