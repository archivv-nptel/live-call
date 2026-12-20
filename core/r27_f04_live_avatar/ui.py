"""Accessible interactive HTML/ARIA CRUD console renderer for R27-F04 Live Avatar."""

from __future__ import annotations

import html
from collections.abc import Sequence
from typing import Any

VALID_CONSOLE_STATES: frozenset[str] = frozenset(
    {"loading", "empty", "error", "active", "degraded"}
)
DEFAULT_API_BASE_PATH: str = "/api/v2/live_call/live-avatar-multimodal-video-agents"


def render_live_avatar_console_html(
    *,
    state: str = "active",
    tenant_id: str = "tenant-console",
    sessions: Sequence[dict[str, Any]] = (),
    error_message: str = "",
    degraded_reason: str = "OWN10_PROVIDER_UNAVAILABLE",
    api_base_path: str = DEFAULT_API_BASE_PATH,
) -> str:
    """Render an accessible HTML5/ARIA CRUD console supporting all 5 operational states."""
    normalized_state = state.strip().lower()
    if normalized_state not in VALID_CONSOLE_STATES:
        normalized_state = "active"

    safe_tenant = html.escape(tenant_id, quote=True)
    safe_error = html.escape(
        error_message or "Unable to load live avatar telemetry.",
        quote=True,
    )
    safe_degraded_reason = html.escape(degraded_reason, quote=True)
    safe_api_base = html.escape(api_base_path, quote=True)

    is_loading = normalized_state == "loading"
    busy_attr = "true" if is_loading else "false"

    session_rows: list[str] = []
    for item in sessions:
        sid = html.escape(str(item.get("id", "")), quote=True)
        room = html.escape(str(item.get("room_id", "")), quote=True)
        profile = html.escape(str(item.get("avatar_profile", "")), quote=True)
        status = html.escape(str(item.get("status", "")), quote=True)
        fps = html.escape(str(item.get("fps_target", "")), quote=True)
        score = html.escape(str(item.get("lip_sync_score", "")), quote=True)
        version = html.escape(str(item.get("version", 1)), quote=True)
        session_rows.append(
            f"<tr>"
            f"<td>{sid}</td>"
            f"<td>{room}</td>"
            f"<td>{profile}</td>"
            f"<td>{fps}</td>"
            f"<td>{score}</td>"
            f"<td>{version}</td>"
            f"<td>{status}</td>"
            f"</tr>"
        )

    rows_html = (
        "".join(session_rows)
        if session_rows
        else (
            '<tr><td colspan="7">No active avatar sessions for this tenant.</td></tr>'
        )
    )

    state_panels = f"""
    <section
      id="panel-loading"
      data-state="loading"
      role="status"
      aria-live="polite"
      aria-busy="{busy_attr}"
      {"hidden" if normalized_state != "loading" else ""}
    >
      <h2>Loading Live Avatar Sessions</h2>
      <p>Synchronizing multimodal video agents and lip-sync telemetry...</p>
    </section>

    <section
      id="panel-empty"
      data-state="empty"
      role="status"
      aria-live="polite"
      {"hidden" if normalized_state != "empty" else ""}
    >
      <h2>No Active Avatar Sessions</h2>
      <p>Create a live avatar session to begin multimodal video streaming.</p>
    </section>

    <section
      id="panel-error"
      data-state="error"
      role="alert"
      aria-live="assertive"
      {"hidden" if normalized_state != "error" else ""}
    >
      <h2>Avatar Stream Error</h2>
      <p id="console-error-text">{safe_error}</p>
    </section>

    <section
      id="panel-degraded"
      data-state="degraded"
      role="alert"
      aria-live="assertive"
      {"hidden" if normalized_state != "degraded" else ""}
    >
      <h2>Degraded Mode: Audio-Only Avatar Fallback Active</h2>
      <p>
        Fallback code: <code>{safe_degraded_reason}</code>.
        Deterministic sub-500ms audio-only avatar synthesis is enabled for this tenant.
      </p>
    </section>

    <section
      id="panel-active"
      data-state="active"
      aria-label="Active Live Avatar Sessions"
      {"hidden" if normalized_state not in {"active", "degraded"} else ""}
    >
      <div class="panel-header">
        <h2>Live Avatar Sessions</h2>
        <div class="toolbar">
          <button type="button" id="btn-refresh-sessions">Refresh Sessions</button>
          <button type="button" id="btn-connect-stream">Read SSE Stream</button>
        </div>
      </div>
      <table aria-label="Live avatar session table">
        <thead>
          <tr>
            <th scope="col">Session ID</th>
            <th scope="col">Room</th>
            <th scope="col">Avatar Profile</th>
            <th scope="col">Target FPS</th>
            <th scope="col">Lip-Sync Score</th>
            <th scope="col">Version</th>
            <th scope="col">Status</th>
          </tr>
        </thead>
        <tbody id="sessions-tbody">
          {rows_html}
        </tbody>
      </table>
    </section>
    """

    crud_controls = f"""
    <section id="panel-auth" aria-label="API Authentication">
      <h2>Session Credentials</h2>
      <div class="form-grid">
        <label for="auth-bearer-token">Bearer Token</label>
        <input
          id="auth-bearer-token"
          name="bearer_token"
          type="password"
          autocomplete="off"
          placeholder="Paste signed HS256 Bearer token (or use session cookie)"
        />
        <label for="auth-api-key">API Key (optional)</label>
        <input
          id="auth-api-key"
          name="api_key"
          type="password"
          autocomplete="off"
          placeholder="Registered X-API-Key"
        />
      </div>
    </section>

    <section id="panel-crud" aria-label="Live Avatar CRUD Controls">
      <h2>Interactive Avatar Session Controls</h2>
      <div class="crud-grid">
        <form id="form-create-session" method="post" action="{safe_api_base}">
          <h3>Create Avatar Session (POST)</h3>
          <label for="create-room-id">Room ID</label>
          <input id="create-room-id" name="room_id" type="text" required value="room-live-01" />
          <label for="create-avatar-profile">Avatar Profile</label>
          <input
            id="create-avatar-profile"
            name="avatar_profile"
            type="text"
            required
            value="studio-hd-v1"
          />
          <label for="create-fps-target">Target FPS</label>
          <input
            id="create-fps-target"
            name="fps_target"
            type="number"
            min="15"
            max="120"
            value="30"
          />
          <label for="create-audio-offset">Audio Offset (ms)</label>
          <input
            id="create-audio-offset"
            name="audio_offset_ms"
            type="number"
            step="0.1"
            min="-500"
            max="500"
            value="4.5"
          />
          <label for="create-viseme-alignment">Viseme Alignment (0-1)</label>
          <input
            id="create-viseme-alignment"
            name="viseme_alignment"
            type="number"
            step="0.01"
            min="0"
            max="1"
            value="0.96"
          />
          <label for="create-jitter-ms">Jitter (ms)</label>
          <input
            id="create-jitter-ms"
            name="jitter_ms"
            type="number"
            step="0.1"
            min="0"
            max="500"
            value="3.0"
          />
          <label for="create-idempotency-key">Idempotency Key</label>
          <input
            id="create-idempotency-key"
            name="idempotency_key"
            type="text"
            required
            value="idem-avatar-001"
          />
          <button type="submit">Create Avatar Session</button>
        </form>

        <form id="form-update-session" method="post" action="{safe_api_base}">
          <h3>Update Session (PATCH)</h3>
          <label for="update-session-id">Session ID</label>
          <input id="update-session-id" name="session_id" type="text" required />
          <label for="update-expected-version">Expected Version</label>
          <input
            id="update-expected-version"
            name="expected_version"
            type="number"
            min="1"
            required
            value="1"
          />
          <label for="update-avatar-profile">Avatar Profile</label>
          <input id="update-avatar-profile" name="avatar_profile" type="text" value="studio-4k" />
          <label for="update-fps-target">Target FPS</label>
          <input
            id="update-fps-target"
            name="fps_target"
            type="number"
            min="15"
            max="120"
            value="60"
          />
          <label for="update-audio-offset">Audio Offset (ms)</label>
          <input
            id="update-audio-offset"
            name="audio_offset_ms"
            type="number"
            step="0.1"
            min="-500"
            max="500"
            value="2.0"
          />
          <label for="update-viseme-alignment">Viseme Alignment (0-1)</label>
          <input
            id="update-viseme-alignment"
            name="viseme_alignment"
            type="number"
            step="0.01"
            min="0"
            max="1"
            value="0.98"
          />
          <button type="submit">Update Session</button>
        </form>

        <form id="form-toggle-degraded" method="post" action="{safe_api_base}/degraded">
          <h3>Toggle Degraded Mode (POST)</h3>
          <label for="toggle-degraded-select">Audio-Only Fallback State</label>
          <select id="toggle-degraded-select" name="degraded">
            <option value="true">Enable Degraded Audio-Only Fallback</option>
            <option value="false">Disable Degraded Mode (Normal Video)</option>
          </select>
          <button type="submit">Toggle Degraded Mode</button>
        </form>

        <form id="form-delete-session" method="post" action="{safe_api_base}">
          <h3>Delete Session (DELETE)</h3>
          <label for="delete-session-id">Session ID</label>
          <input id="delete-session-id" name="session_id" type="text" required />
          <button type="submit" class="danger">Delete Session</button>
        </form>
      </div>
    </section>

    <section id="panel-output" aria-label="Operation Response" role="status" aria-live="polite">
      <h2>Latest CloudEvent &amp; API Response</h2>
      <pre id="console-output">Ready.</pre>
    </section>
    """

    inline_script = f"""
  <script>
    (function () {{
      const API_BASE = "{safe_api_base}";
      const outputEl = document.getElementById("console-output");
      const tbodyEl = document.getElementById("sessions-tbody");

      function buildAuthHeaders(extra) {{
        const headers = Object.assign({{}}, extra || {{}});
        const bearer = (document.getElementById("auth-bearer-token")?.value || "").trim();
        const apiKey = (document.getElementById("auth-api-key")?.value || "").trim();
        if (bearer) {{
          headers["Authorization"] = "Bearer " + bearer;
        }} else if (apiKey) {{
          headers["X-API-Key"] = apiKey;
        }}
        return headers;
      }}

      function showOutput(label, payload) {{
        if (!outputEl) return;
        const body = typeof payload === "string"
          ? payload
          : JSON.stringify(payload, null, 2);
        outputEl.textContent = label + "\\n" + body;
      }}

      function renderRows(items) {{
        if (!tbodyEl) return;
        tbodyEl.textContent = "";
        if (!Array.isArray(items) || items.length === 0) {{
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 7;
          td.textContent = "No active avatar sessions for this tenant.";
          tr.appendChild(td);
          tbodyEl.appendChild(tr);
          return;
        }}
        for (const item of items) {{
          const tr = document.createElement("tr");
          const values = [
            item.id,
            item.room_id,
            item.avatar_profile,
            item.fps_target,
            item.lip_sync_score,
            item.version,
            item.status,
          ];
          for (const val of values) {{
            const td = document.createElement("td");
            td.textContent = String(val ?? "");
            tr.appendChild(td);
          }}
          tbodyEl.appendChild(tr);
        }}
      }}

      async function refreshSessions() {{
        const resp = await fetch(API_BASE, {{
          method: "GET",
          credentials: "same-origin",
          headers: buildAuthHeaders(),
        }});
        const data = await resp.json();
        showOutput("GET " + API_BASE + " (" + resp.status + ")", data);
        if (resp.ok && Array.isArray(data.items)) {{
          renderRows(data.items);
        }}
      }}

      document.getElementById("btn-refresh-sessions")?.addEventListener("click", () => {{
        refreshSessions().catch((err) => showOutput("Refresh failed", String(err)));
      }});

      document.getElementById("btn-connect-stream")?.addEventListener("click", async () => {{
        try {{
          const resp = await fetch(API_BASE + "/stream", {{
            method: "GET",
            credentials: "same-origin",
            headers: buildAuthHeaders({{ Accept: "text/event-stream" }}),
          }});
          const text = await resp.text();
          showOutput("GET " + API_BASE + "/stream (" + resp.status + ")", text);
        }} catch (err) {{
          showOutput("SSE stream failed", String(err));
        }}
      }});

      document.getElementById("form-create-session")?.addEventListener("submit", async (evt) => {{
        evt.preventDefault();
        const form = evt.currentTarget;
        const fd = new FormData(form);
        const idemKey = String(fd.get("idempotency_key") || "").trim();
        const payload = {{
          room_id: String(fd.get("room_id") || "").trim(),
          avatar_profile: String(fd.get("avatar_profile") || "").trim(),
          fps_target: Number(fd.get("fps_target") || 30),
          audio_offset_ms: Number(fd.get("audio_offset_ms") || 0),
          viseme_alignment: Number(fd.get("viseme_alignment") || 0.95),
          jitter_ms: Number(fd.get("jitter_ms") || 4),
          idempotency_key: idemKey,
        }};
        const resp = await fetch(API_BASE, {{
          method: "POST",
          credentials: "same-origin",
          headers: buildAuthHeaders({{
            "Content-Type": "application/json",
            "Idempotency-Key": idemKey,
          }}),
          body: JSON.stringify(payload),
        }});
        const data = await resp.json();
        showOutput("POST " + API_BASE + " (" + resp.status + ")", data);
        if (resp.ok) {{
          await refreshSessions();
        }}
      }});

      document.getElementById("form-update-session")?.addEventListener("submit", async (evt) => {{
        evt.preventDefault();
        const form = evt.currentTarget;
        const fd = new FormData(form);
        const sessionId = String(fd.get("session_id") || "").trim();
        const payload = {{
          expected_version: Number(fd.get("expected_version") || 1),
          avatar_profile: String(fd.get("avatar_profile") || "").trim() || null,
          fps_target: Number(fd.get("fps_target") || 30),
          audio_offset_ms: Number(fd.get("audio_offset_ms") || 0),
          viseme_alignment: Number(fd.get("viseme_alignment") || 0.95),
        }};
        const url = API_BASE + "/" + encodeURIComponent(sessionId);
        const resp = await fetch(url, {{
          method: "PATCH",
          credentials: "same-origin",
          headers: buildAuthHeaders({{ "Content-Type": "application/json" }}),
          body: JSON.stringify(payload),
        }});
        const data = await resp.json();
        showOutput("PATCH " + url + " (" + resp.status + ")", data);
        if (resp.ok) {{
          await refreshSessions();
        }}
      }});

      document.getElementById("form-toggle-degraded")?.addEventListener("submit", async (evt) => {{
        evt.preventDefault();
        const form = evt.currentTarget;
        const fd = new FormData(form);
        const degraded = String(fd.get("degraded") || "false") === "true";
        const url = API_BASE + "/degraded";
        const resp = await fetch(url, {{
          method: "POST",
          credentials: "same-origin",
          headers: buildAuthHeaders({{ "Content-Type": "application/json" }}),
          body: JSON.stringify({{ degraded }}),
        }});
        const data = await resp.json();
        showOutput("POST " + url + " (" + resp.status + ")", data);
        if (resp.ok) {{
          await refreshSessions();
        }}
      }});

      document.getElementById("form-delete-session")?.addEventListener("submit", async (evt) => {{
        evt.preventDefault();
        const form = evt.currentTarget;
        const fd = new FormData(form);
        const sessionId = String(fd.get("session_id") || "").trim();
        const url = API_BASE + "/" + encodeURIComponent(sessionId);
        const resp = await fetch(url, {{
          method: "DELETE",
          credentials: "same-origin",
          headers: buildAuthHeaders(),
        }});
        const data = await resp.json();
        showOutput("DELETE " + url + " (" + resp.status + ")", data);
        if (resp.ok) {{
          await refreshSessions();
        }}
      }});
    }})();
  </script>
"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>R27-F04 Live Avatar &amp; Multimodal Video Agents Console</title>
  <style>
    body {{
      font-family: system-ui, -apple-system, sans-serif;
      margin: 0;
      padding: 1.5rem;
      background: #0f172a;
      color: #f8fafc;
      line-height: 1.5;
    }}
    .skip-link {{
      position: absolute;
      left: -9999px;
    }}
    .skip-link:focus {{
      position: static;
      display: inline-block;
      padding: 0.5rem 0.75rem;
      background: #38bdf8;
      color: #0f172a;
      font-weight: 600;
    }}
    header, main, footer {{
      max-width: 1040px;
      margin: 0 auto 1.5rem auto;
    }}
    nav ul {{
      list-style: none;
      padding: 0;
      display: flex;
      gap: 0.75rem;
      flex-wrap: wrap;
    }}
    nav a {{
      color: #38bdf8;
      text-decoration: underline;
    }}
    section {{
      background: #1e293b;
      border: 1px solid #334155;
      border-radius: 0.5rem;
      padding: 1rem 1.25rem;
      margin-bottom: 1rem;
    }}
    .panel-header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 1rem;
      flex-wrap: wrap;
    }}
    .toolbar {{
      display: flex;
      gap: 0.5rem;
    }}
    .crud-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 1rem;
    }}
    .form-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 0.5rem 1rem;
      align-items: center;
    }}
    form {{
      display: flex;
      flex-direction: column;
      gap: 0.4rem;
      background: #0f172a;
      border: 1px solid #334155;
      border-radius: 0.5rem;
      padding: 0.9rem;
    }}
    label {{
      font-size: 0.85rem;
      color: #cbd5e1;
    }}
    input, select, button {{
      font: inherit;
      padding: 0.45rem 0.6rem;
      border-radius: 0.35rem;
      border: 1px solid #475569;
      background: #1e293b;
      color: #f8fafc;
    }}
    button {{
      margin-top: 0.4rem;
      background: #0284c7;
      border-color: #0369a1;
      font-weight: 600;
      cursor: pointer;
    }}
    button.danger {{
      background: #b91c1c;
      border-color: #991b1b;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
    }}
    th, td {{
      text-align: left;
      padding: 0.5rem;
      border-bottom: 1px solid #334155;
    }}
    code, pre {{
      background: #0f172a;
      padding: 0.15rem 0.35rem;
      border-radius: 0.25rem;
    }}
    pre {{
      padding: 0.75rem;
      overflow-x: auto;
      max-height: 260px;
    }}
  </style>
</head>
<body data-console-state="{normalized_state}" data-tenant="{safe_tenant}">
  <a class="skip-link" href="#main-content">Skip to main content</a>
  <header role="banner">
    <h1>R27-F04 Live Avatar &amp; Multimodal Video Agents</h1>
    <p>Tenant scope: <strong>{safe_tenant}</strong> | State: <code>{normalized_state}</code></p>
    <nav aria-label="Console state views">
      <ul>
        <li><a href="/ui/r27-f04?state=active">Active</a></li>
        <li><a href="/ui/r27-f04?state=loading">Loading</a></li>
        <li><a href="/ui/r27-f04?state=empty">Empty</a></li>
        <li><a href="/ui/r27-f04?state=degraded">Degraded</a></li>
        <li><a href="/ui/r27-f04?state=error">Error</a></li>
      </ul>
    </nav>
  </header>
  <main id="main-content" role="main" aria-busy="{busy_attr}">
    {state_panels}
    {crud_controls}
  </main>
  <footer role="contentinfo">
    <p>Fail-closed authenticated multimodal avatar control plane.</p>
  </footer>
  {inline_script}
</body>
</html>
"""
