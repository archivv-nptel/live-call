"""Accessible interactive HTML/ARIA CRUD console for R27-F02 Multi-Carrier SIP Trunk Mesh."""

from __future__ import annotations

import html
import json


def render_console_html(
    *,
    title: str = "R27-F02 Multi-Carrier PSTN SIP Trunk Mesh",
    base_path: str = "/api/v2/live_call/multi-carrier-pstn-sip-trunk-mesh",
) -> str:
    """Render an accessible HTML5/ARIA CRUD console with all 5 operational states."""
    safe_title = html.escape(title, quote=True)
    safe_base_path = html.escape(base_path, quote=True)
    js_base_path = json.dumps(base_path)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{safe_title}</title>
  <style>
    :root {{
      color-scheme: light dark;
      --bg: #0f172a;
      --panel: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --muted: #cbd5e1;
      --accent: #38bdf8;
      --ok: #22c55e;
      --warn: #f59e0b;
      --err: #ef4444;
    }}
    body {{
      margin: 0;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    header, main {{
      max-width: 1080px;
      margin: 0 auto;
      padding: 1.25rem;
    }}
    .panel {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 0.75rem;
      padding: 1rem 1.25rem;
      margin-bottom: 1rem;
    }}
    .badge {{
      display: inline-block;
      padding: 0.2rem 0.6rem;
      border-radius: 9999px;
      font-size: 0.85rem;
      font-weight: 600;
    }}
    .badge-active {{ background: rgba(34, 197, 94, 0.2); color: var(--ok); }}
    .badge-degraded {{ background: rgba(245, 158, 11, 0.2); color: var(--warn); }}
    .badge-error {{ background: rgba(239, 68, 68, 0.2); color: var(--err); }}
    .state-grid, .form-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 0.75rem;
    }}
    label {{
      display: flex;
      flex-direction: column;
      gap: 0.25rem;
      font-size: 0.9rem;
      color: var(--muted);
    }}
    input, select, button {{
      font: inherit;
      padding: 0.45rem 0.6rem;
      border-radius: 0.45rem;
      border: 1px solid var(--border);
      background: #0b1220;
      color: var(--text);
    }}
    button {{
      cursor: pointer;
      background: #1d4ed8;
      border-color: #2563eb;
      font-weight: 600;
    }}
    button.danger {{
      background: #b91c1c;
      border-color: #dc2626;
    }}
    button.secondary {{
      background: #334155;
      border-color: #475569;
    }}
    .actions-row {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      margin-top: 0.75rem;
    }}
    pre {{
      background: #020617;
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      padding: 0.75rem;
      overflow-x: auto;
      font-size: 0.85rem;
    }}
    code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.9rem;
    }}
  </style>
</head>
<body>
  <header>
    <h1 id="console-title">{safe_title}</h1>
    <p>Fail-closed PSTN SIP trunk routing console backed by <code>{safe_base_path}</code>.</p>
  </header>

  <main role="main" aria-labelledby="console-title">
    <section
      id="mesh-live-status"
      class="panel"
      aria-live="polite"
      aria-atomic="true"
      aria-label="Trunk Mesh Live Status"
    >
      <h2>Operational States</h2>
      <div class="state-grid">
        <div id="state-loading" data-state="loading" class="panel" aria-busy="true">
          <h3>Loading</h3>
          <p>Synchronizing tenant carrier mesh and cooldown windows.</p>
        </div>

        <div id="state-empty" data-state="empty" class="panel" hidden>
          <h3>Empty</h3>
          <p>No active SIP trunks configured for this tenant.</p>
        </div>

        <div id="state-error" data-state="error" class="panel" role="alert" hidden>
          <h3>Error <span class="badge badge-error">OWN10_PROVIDER_UNAVAILABLE</span></h3>
          <p id="error-message">All carriers unavailable or request failed authentication.</p>
        </div>

        <div id="state-active" data-state="active" class="panel">
          <h3>Active <span class="badge badge-active">Healthy</span></h3>
          <p>Eligible SIP trunks are online with HMAC-SHA256 signed routing proofs.</p>
        </div>

        <div id="state-degraded" data-state="degraded" class="panel" hidden>
          <h3>Degraded <span class="badge badge-degraded">Per-Tenant Isolation</span></h3>
          <p>Tenant failover active; carrier cooldowns remain strictly enforced.</p>
        </div>
      </div>
    </section>

    <section class="panel" aria-label="Authentication Controls">
      <h2>Authentication &amp; Live Mesh Sync</h2>
      <div class="form-grid">
        <label for="auth-scheme">
          Credential Header
          <select id="auth-scheme" name="auth_scheme">
            <option value="bearer">Authorization: Bearer</option>
            <option value="apikey">X-API-Key</option>
          </select>
        </label>
        <label for="auth-token">
          API Token / Key
          <input
            id="auth-token"
            name="auth_token"
            type="password"
            autocomplete="off"
            placeholder="Paste Bearer token or X-API-Key"
          />
        </label>
      </div>
      <div class="actions-row">
        <button type="button" id="btn-refresh" class="secondary">Refresh Inventory</button>
        <button type="button" id="btn-stream" class="secondary">Stream CloudEvents (SSE)</button>
      </div>
    </section>

    <section class="panel" aria-label="Create SIP Trunk">
      <h2>Create SIP Trunk (POST)</h2>
      <form id="form-create-trunk" method="post" action="{safe_base_path}">
        <div class="form-grid">
          <label for="create-idempotency-key">
            Idempotency Key
            <input id="create-idempotency-key" name="idempotency_key" required placeholder="idem-trunk-001" />
          </label>
          <label for="create-trunk-name">
            Trunk Name
            <input id="create-trunk-name" name="trunk_name" required placeholder="Primary US-East" />
          </label>
          <label for="create-carrier">
            Carrier
            <input id="create-carrier" name="carrier" required placeholder="twilio" />
          </label>
          <label for="create-sip-uri">
            SIP URI
            <input id="create-sip-uri" name="sip_uri" required placeholder="sips:sip.example.com:5061" />
          </label>
          <label for="create-priority">
            Weight / Priority
            <input id="create-priority" name="priority" type="number" min="1" max="10000" value="10" required />
          </label>
          <label for="create-status">
            Status
            <select id="create-status" name="status">
              <option value="active">active</option>
              <option value="draining">draining</option>
              <option value="disabled">disabled</option>
            </select>
          </label>
        </div>
        <div class="actions-row">
          <button type="submit">Create Trunk</button>
        </div>
      </form>
    </section>

    <section class="panel" aria-label="Update Trunk Weight">
      <h2>Update Weight / Priority (PATCH)</h2>
      <form id="form-update-weight">
        <div class="form-grid">
          <label for="patch-trunk-id">
            Trunk ID
            <input id="patch-trunk-id" name="trunk_id" required placeholder="trk_..." />
          </label>
          <label for="patch-expected-version">
            Expected Version
            <input id="patch-expected-version" name="expected_version" type="number" min="1" value="1" required />
          </label>
          <label for="patch-weight">
            New Weight / Priority
            <input id="patch-weight" name="weight" type="number" min="1" max="10000" value="20" required />
          </label>
          <label for="patch-status">
            Status
            <select id="patch-status" name="status">
              <option value="active">active</option>
              <option value="draining">draining</option>
              <option value="disabled">disabled</option>
            </select>
          </label>
        </div>
        <div class="actions-row">
          <button type="submit">Update Weight</button>
        </div>
      </form>
    </section>

    <section class="panel" aria-label="Route Call">
      <h2>Route Call (POST /route)</h2>
      <form id="form-route-call" method="post" action="{safe_base_path}/route">
        <div class="form-grid">
          <label for="route-destination">
            Destination (E.164)
            <input id="route-destination" name="destination" required placeholder="+14155550199" />
          </label>
          <label for="route-call-id">
            Call ID (optional)
            <input id="route-call-id" name="call_id" placeholder="call-demo-001" />
          </label>
          <label for="route-preferred-carrier">
            Preferred Carrier (optional)
            <input id="route-preferred-carrier" name="preferred_carrier" placeholder="twilio" />
          </label>
        </div>
        <div class="actions-row">
          <button type="submit">Route Call</button>
        </div>
      </form>
    </section>

    <section class="panel" aria-label="Toggle Degraded Mode">
      <h2>Toggle Degraded Mode (POST /degraded-mode)</h2>
      <form id="form-degraded-mode" method="post" action="{safe_base_path}/degraded-mode">
        <div class="form-grid">
          <label for="degraded-flag">
            Tenant Degraded Mode
            <select id="degraded-flag" name="degraded">
              <option value="true">Enable Degraded Mode</option>
              <option value="false">Disable Degraded Mode</option>
            </select>
          </label>
        </div>
        <div class="actions-row">
          <button type="submit">Toggle Degraded Mode</button>
        </div>
      </form>
    </section>

    <section class="panel" aria-label="Delete SIP Trunk">
      <h2>Delete SIP Trunk (DELETE)</h2>
      <form id="form-delete-trunk">
        <div class="form-grid">
          <label for="delete-trunk-id">
            Trunk ID
            <input id="delete-trunk-id" name="trunk_id" required placeholder="trk_..." />
          </label>
        </div>
        <div class="actions-row">
          <button type="submit" class="danger">Delete Trunk</button>
        </div>
      </form>
    </section>

    <section class="panel" aria-label="Live Console Output">
      <h2>Response &amp; CloudEvents Stream Output</h2>
      <pre id="console-output" aria-live="polite">Ready. Provide a Bearer token or X-API-Key to interact with the trunk mesh.</pre>
    </section>

    <section class="panel" aria-label="API Endpoints">
      <h2>Authenticated v2 Endpoints</h2>
      <ul>
        <li><code>POST {safe_base_path}</code> — Create or idempotently replay SIP trunk (Editor)</li>
        <li><code>PATCH {safe_base_path}/&#123;trunk_id&#125;</code> — Optimistic-locked trunk weight/status update (Editor)</li>
        <li><code>PUT {safe_base_path}/&#123;trunk_id&#125;</code> — Optimistic-locked full trunk update (Editor)</li>
        <li><code>POST {safe_base_path}/route</code> — Signed carrier failover routing (Viewer)</li>
        <li><code>POST {safe_base_path}/degraded-mode</code> — Per-tenant degraded mode toggle (Editor)</li>
        <li><code>GET {safe_base_path}/stream</code> — Authenticated CloudEvents 1.0 SSE stream (Viewer)</li>
        <li><code>GET {safe_base_path}</code> — Tenant-isolated trunk inventory (Viewer)</li>
        <li><code>DELETE {safe_base_path}/&#123;trunk_id&#125;</code> — Cascading trunk purge with immutable usage ledger (Admin)</li>
      </ul>
    </section>
  </main>

  <script>
    (() => {{
      const API_BASE = {js_base_path};
      const outputEl = document.getElementById("console-output");
      const errorMsgEl = document.getElementById("error-message");
      const states = {{
        loading: document.getElementById("state-loading"),
        empty: document.getElementById("state-empty"),
        error: document.getElementById("state-error"),
        active: document.getElementById("state-active"),
        degraded: document.getElementById("state-degraded"),
      }};

      function setAriaState(activeKey, errorText) {{
        Object.entries(states).forEach(([key, el]) => {{
          if (!el) return;
          el.hidden = key !== activeKey;
        }});
        if (errorText && errorMsgEl) {{
          errorMsgEl.textContent = errorText;
        }}
      }}

      function buildAuthHeaders(extraHeaders) {{
        const headers = Object.assign({{}}, extraHeaders || {{}});
        const schemeEl = document.getElementById("auth-scheme");
        const tokenEl = document.getElementById("auth-token");
        const token = tokenEl ? tokenEl.value.trim() : "";
        const scheme = schemeEl ? schemeEl.value : "bearer";
        if (token) {{
          if (scheme === "apikey") {{
            headers["X-API-Key"] = token;
          }} else {{
            headers["Authorization"] = `Bearer ${{token}}`;
          }}
        }}
        return headers;
      }}

      async function apiRequest(path, options) {{
        setAriaState("loading");
        try {{
          const opts = Object.assign({{}}, options || {{}});
          opts.headers = buildAuthHeaders(opts.headers);
          const response = await fetch(path, opts);
          const text = await response.text();
          let parsed = text;
          try {{
            parsed = JSON.parse(text);
          }} catch (_) {{
            // Non-JSON response body (such as SSE text)
          }}
          if (outputEl) {{
            outputEl.textContent =
              typeof parsed === "string" ? parsed : JSON.stringify(parsed, null, 2);
          }}
          if (!response.ok) {{
            setAriaState("error", `HTTP ${{response.status}}: ${{typeof parsed === "string" ? parsed : parsed.message || "Request failed"}}`);
            return null;
          }}
          if (parsed && typeof parsed === "object") {{
            if (parsed.degraded_mode === true) {{
              setAriaState("degraded");
            }} else if (Array.isArray(parsed.trunks) && parsed.trunks.length === 0) {{
              setAriaState("empty");
            }} else {{
              setAriaState("active");
            }}
          }} else {{
            setAriaState("active");
          }}
          return parsed;
        }} catch (err) {{
          setAriaState("error", String(err));
          if (outputEl) {{
            outputEl.textContent = String(err);
          }}
          return null;
        }}
      }}

      document.getElementById("btn-refresh")?.addEventListener("click", () => {{
        apiRequest(API_BASE, {{ method: "GET" }});
      }});

      document.getElementById("btn-stream")?.addEventListener("click", () => {{
        apiRequest(`${{API_BASE}}/stream`, {{
          method: "GET",
          headers: {{ Accept: "text/event-stream" }},
        }});
      }});

      document.getElementById("form-create-trunk")?.addEventListener("submit", (event) => {{
        event.preventDefault();
        const form = event.currentTarget;
        const payload = {{
          idempotency_key: form.idempotency_key.value.trim(),
          trunk_name: form.trunk_name.value.trim(),
          carrier: form.carrier.value.trim(),
          sip_uri: form.sip_uri.value.trim(),
          priority: Number(form.priority.value),
          status: form.status.value,
        }};
        apiRequest(API_BASE, {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify(payload),
        }});
      }});

      document.getElementById("form-update-weight")?.addEventListener("submit", (event) => {{
        event.preventDefault();
        const form = event.currentTarget;
        const trunkId = encodeURIComponent(form.trunk_id.value.trim());
        const payload = {{
          expected_version: Number(form.expected_version.value),
          weight: Number(form.weight.value),
          status: form.status.value,
        }};
        apiRequest(`${{API_BASE}}/${{trunkId}}`, {{
          method: "PATCH",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify(payload),
        }});
      }});

      document.getElementById("form-route-call")?.addEventListener("submit", (event) => {{
        event.preventDefault();
        const form = event.currentTarget;
        const payload = {{
          destination: form.destination.value.trim(),
        }};
        if (form.call_id.value.trim()) {{
          payload.call_id = form.call_id.value.trim();
        }}
        if (form.preferred_carrier.value.trim()) {{
          payload.preferred_carrier = form.preferred_carrier.value.trim();
        }}
        apiRequest(`${{API_BASE}}/route`, {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify(payload),
        }});
      }});

      document.getElementById("form-degraded-mode")?.addEventListener("submit", (event) => {{
        event.preventDefault();
        const form = event.currentTarget;
        const payload = {{
          degraded: form.degraded.value === "true",
        }};
        apiRequest(`${{API_BASE}}/degraded-mode`, {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify(payload),
        }});
      }});

      document.getElementById("form-delete-trunk")?.addEventListener("submit", (event) => {{
        event.preventDefault();
        const form = event.currentTarget;
        const trunkId = encodeURIComponent(form.trunk_id.value.trim());
        apiRequest(`${{API_BASE}}/${{trunkId}}`, {{
          method: "DELETE",
        }});
      }});
    }})();
  </script>
</body>
</html>
"""
