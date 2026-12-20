"""Accessible ARIA HTML console renderer for R27-F07 Multi-Region Edge TURN/SFU Routing."""

from __future__ import annotations

import html
import json
from typing import Any

ALLOWED_UI_STATES: frozenset[str] = frozenset(
    {"loading", "empty", "error", "active", "degraded"}
)
DEFAULT_API_BASE_PATH = "/api/v2/live_call/multi-region-edge-turn-sfu-routing"


def render_edge_routing_console(
    *,
    tenant_id: str,
    state: str,
    nodes: list[dict[str, Any]],
    error_message: str = "",
    api_base_path: str = DEFAULT_API_BASE_PATH,
) -> str:
    """Render an accessible interactive HTML console for R27-F07 with all 5 UI states and CRUD forms."""
    normalized_state = state if state in ALLOWED_UI_STATES else "error"
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_error = html.escape(error_message, quote=True)
    safe_api_base = html.escape(api_base_path, quote=True)
    js_api_base = json.dumps(api_base_path)

    status_banners = {
        "loading": (
            '<div role="status" aria-live="polite" data-ui-state="loading">'
            "Loading multi-region TURN/SFU edge topology and circuit-breaker telemetry..."
            "</div>"
        ),
        "empty": (
            '<div role="status" aria-live="polite" data-ui-state="empty">'
            "No edge TURN/SFU nodes registered for this tenant. Register a regional edge node to enable routing."
            "</div>"
        ),
        "error": (
            '<div role="alert" aria-live="assertive" data-ui-state="error">'
            f"Unable to load edge routing console: {safe_error or 'Unexpected edge control-plane error.'}"
            "</div>"
        ),
        "degraded": (
            '<div role="status" aria-live="polite" data-ui-state="degraded">'
            "Degraded mode active: deterministic static-weight TURN/SFU routing fallback enabled while telemetry recovers."
            "</div>"
        ),
        "active": (
            '<div role="status" aria-live="polite" data-ui-state="active">'
            "Multi-region edge TURN/SFU routing healthy (circuit-breaker cooldown and HMAC-SHA256 attestation active)."
            "</div>"
        ),
    }

    rows_html: list[str] = []
    for item in nodes:
        node_id = html.escape(str(item.get("id", "")), quote=True)
        region = html.escape(str(item.get("region", "")), quote=True)
        turn_uri = html.escape(str(item.get("turn_uri", "")), quote=True)
        sfu_uri = html.escape(str(item.get("sfu_uri", "")), quote=True)
        capacity_pct = html.escape(
            f"{float(item.get('capacity_pct', 0.0)):.1f}%", quote=True
        )
        rtt_ms = html.escape(f"{float(item.get('rtt_ms', 0.0)):.1f} ms", quote=True)
        status = html.escape(str(item.get("status", "")), quote=True)
        version = html.escape(str(item.get("version", 1)), quote=True)
        seal_short = html.escape(str(item.get("node_seal_sha256", ""))[:16], quote=True)
        rows_html.append(
            "<tr>"
            f"<td><code>{node_id}</code></td>"
            f"<td>{region}</td>"
            f"<td><code>{turn_uri}</code></td>"
            f"<td><code>{sfu_uri}</code></td>"
            f"<td>{capacity_pct}</td>"
            f"<td>{rtt_ms}</td>"
            f"<td>{status}</td>"
            f"<td>v{version}</td>"
            f"<td><code>{seal_short}</code></td>"
            "</tr>"
        )

    table_body = (
        "".join(rows_html)
        if rows_html
        else '<tr><td colspan="9">No edge TURN/SFU nodes displayed.</td></tr>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Live Call R27-F07 — Multi-Region Edge TURN/SFU Routing</title>
</head>
<body>
  <main aria-label="Multi-Region Edge TURN and SFU Routing Console" data-tenant="{safe_tenant}" data-ui-state="{normalized_state}" data-api-base="{safe_api_base}">
    <header>
      <h1>Multi-Region Edge TURN/SFU Routing Console (R27-F07)</h1>
      <p>Tenant: <strong>{safe_tenant}</strong></p>
    </header>
    <section aria-label="Routing Control Plane Status">
      {status_banners[normalized_state]}
      <div id="r27-f07-action-feedback" role="status" aria-live="polite"></div>
    </section>
    <section aria-label="Interactive Edge Routing Controls">
      <h2>Control Plane Operations</h2>
      <form id="r27-f07-create-node-form" aria-label="Register Edge Node">
        <fieldset>
          <legend>Create Edge Node</legend>
          <label for="f07-create-region">Region</label>
          <input id="f07-create-region" name="region" type="text" required placeholder="us-east-1">
          <label for="f07-create-turn-uri">TURN URI</label>
          <input id="f07-create-turn-uri" name="turn_uri" type="text" required placeholder="turns:turn.edge.example.com:5349">
          <label for="f07-create-sfu-uri">SFU URI</label>
          <input id="f07-create-sfu-uri" name="sfu_uri" type="text" required placeholder="wss://sfu.edge.example.com/rtc">
          <label for="f07-create-capacity">Capacity %</label>
          <input id="f07-create-capacity" name="capacity_pct" type="number" step="0.1" min="0" max="100" value="15.0">
          <label for="f07-create-rtt">RTT (ms)</label>
          <input id="f07-create-rtt" name="rtt_ms" type="number" step="0.1" min="0.1" max="10000" value="20.0">
          <button type="submit">Create Edge Node</button>
        </fieldset>
      </form>
      <form id="r27-f07-route-form" aria-label="Select Edge Route">
        <fieldset>
          <legend>Select Route</legend>
          <label for="f07-route-session">Call Session ID</label>
          <input id="f07-route-session" name="call_session_id" type="text" required placeholder="call-session-001">
          <label for="f07-route-region">Caller Region</label>
          <input id="f07-route-region" name="caller_region" type="text" required placeholder="us-east-1">
          <label for="f07-route-max-cap">Max Capacity %</label>
          <input id="f07-route-max-cap" name="max_capacity_pct" type="number" step="0.1" min="1" max="100" value="95.0">
          <button type="submit">Select Route</button>
        </fieldset>
      </form>
      <form id="r27-f07-update-node-form" aria-label="Update Edge Node">
        <fieldset>
          <legend>Update Edge Node</legend>
          <label for="f07-update-node-id">Node ID</label>
          <input id="f07-update-node-id" name="node_id" type="text" required placeholder="edge-xxxxxxxxxxxx">
          <label for="f07-update-version">Expected Version</label>
          <input id="f07-update-version" name="expected_version" type="number" min="1" value="1" required>
          <label for="f07-update-rtt">RTT (ms)</label>
          <input id="f07-update-rtt" name="rtt_ms" type="number" step="0.1" min="0.1" max="10000" value="18.0">
          <label for="f07-update-capacity">Capacity %</label>
          <input id="f07-update-capacity" name="capacity_pct" type="number" step="0.1" min="0" max="100" value="25.0">
          <label for="f07-update-status">Status</label>
          <select id="f07-update-status" name="status">
            <option value="active">active</option>
            <option value="cooldown">cooldown</option>
            <option value="draining">draining</option>
            <option value="degraded">degraded</option>
          </select>
          <button type="submit">Update Edge Node</button>
        </fieldset>
      </form>
      <form id="r27-f07-delete-node-form" aria-label="Delete Edge Node">
        <fieldset>
          <legend>Delete Edge Node</legend>
          <label for="f07-delete-node-id">Node ID</label>
          <input id="f07-delete-node-id" name="node_id" type="text" required placeholder="edge-xxxxxxxxxxxx">
          <button type="submit">Delete Edge Node</button>
        </fieldset>
      </form>
      <form id="r27-f07-degraded-form" aria-label="Toggle Degraded Mode">
        <fieldset>
          <legend>Degraded Mode Toggle</legend>
          <label for="f07-degraded-enabled">Degraded Fallback Mode</label>
          <select id="f07-degraded-enabled" name="enabled">
            <option value="true">Enable Degraded Mode</option>
            <option value="false">Disable Degraded Mode</option>
          </select>
          <button type="submit">Apply Degraded Mode</button>
        </fieldset>
      </form>
    </section>
    <section aria-label="Registered Edge Nodes">
      <table>
        <caption>Multi-Region Edge TURN/SFU Nodes and HMAC Attestation Seals</caption>
        <thead>
          <tr>
            <th scope="col">Node ID</th>
            <th scope="col">Region</th>
            <th scope="col">TURN URI</th>
            <th scope="col">SFU URI</th>
            <th scope="col">Capacity</th>
            <th scope="col">RTT</th>
            <th scope="col">Status</th>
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
    (() => {{
      const API_BASE = {js_api_base};
      const feedback = document.getElementById("r27-f07-action-feedback");
      const showFeedback = (msg) => {{
        if (feedback) {{
          feedback.textContent = msg;
        }}
      }};
      const authHeaders = () => {{
        const headers = {{"Content-Type": "application/json"}};
        const token = window.sessionStorage ? window.sessionStorage.getItem("live_call_bearer_token") : null;
        if (token) {{
          headers["Authorization"] = `Bearer ${{token}}`;
        }}
        return headers;
      }};
      const sendRequest = async (url, options) => {{
        const response = await fetch(url, {{
          credentials: "same-origin",
          ...options,
          headers: {{...authHeaders(), ...(options.headers || {{}})}},
        }});
        const payload = await response.json();
        showFeedback(`HTTP ${{response.status}}: ${{JSON.stringify(payload)}}`);
        return payload;
      }};

      const createForm = document.getElementById("r27-f07-create-node-form");
      if (createForm) {{
        createForm.addEventListener("submit", async (event) => {{
          event.preventDefault();
          const data = new FormData(createForm);
          await sendRequest(`${{API_BASE}}/nodes`, {{
            method: "POST",
            body: JSON.stringify({{
              region: String(data.get("region") || ""),
              turn_uri: String(data.get("turn_uri") || ""),
              sfu_uri: String(data.get("sfu_uri") || ""),
              capacity_pct: Number(data.get("capacity_pct") || 15.0),
              rtt_ms: Number(data.get("rtt_ms") || 20.0),
            }}),
          }});
        }});
      }}

      const routeForm = document.getElementById("r27-f07-route-form");
      if (routeForm) {{
        routeForm.addEventListener("submit", async (event) => {{
          event.preventDefault();
          const data = new FormData(routeForm);
          await sendRequest(`${{API_BASE}}/route`, {{
            method: "POST",
            body: JSON.stringify({{
              call_session_id: String(data.get("call_session_id") || ""),
              caller_region: String(data.get("caller_region") || ""),
              max_capacity_pct: Number(data.get("max_capacity_pct") || 95.0),
            }}),
          }});
        }});
      }}

      const updateForm = document.getElementById("r27-f07-update-node-form");
      if (updateForm) {{
        updateForm.addEventListener("submit", async (event) => {{
          event.preventDefault();
          const data = new FormData(updateForm);
          const nodeId = encodeURIComponent(String(data.get("node_id") || ""));
          await sendRequest(`${{API_BASE}}/nodes/${{nodeId}}`, {{
            method: "PATCH",
            body: JSON.stringify({{
              expected_version: Number(data.get("expected_version") || 1),
              rtt_ms: Number(data.get("rtt_ms") || 18.0),
              capacity_pct: Number(data.get("capacity_pct") || 25.0),
              status: String(data.get("status") || "active"),
            }}),
          }});
        }});
      }}

      const deleteForm = document.getElementById("r27-f07-delete-node-form");
      if (deleteForm) {{
        deleteForm.addEventListener("submit", async (event) => {{
          event.preventDefault();
          const data = new FormData(deleteForm);
          const nodeId = encodeURIComponent(String(data.get("node_id") || ""));
          await sendRequest(`${{API_BASE}}/nodes/${{nodeId}}`, {{
            method: "DELETE",
          }});
        }});
      }}

      const degradedForm = document.getElementById("r27-f07-degraded-form");
      if (degradedForm) {{
        degradedForm.addEventListener("submit", async (event) => {{
          event.preventDefault();
          const data = new FormData(degradedForm);
          const enabled = encodeURIComponent(String(data.get("enabled") || "false"));
          await sendRequest(`${{API_BASE}}/degraded-mode?enabled=${{enabled}}`, {{
            method: "POST",
          }});
        }});
      }}
    }})();
  </script>
</body>
</html>
"""
