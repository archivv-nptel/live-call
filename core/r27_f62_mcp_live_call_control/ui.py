"""Interactive accessible HTML/JS CRUD console for R27-F62 MCP Live-Call Control & Diagnostics."""

from __future__ import annotations

import html


def render_mcp_control_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/Update(PATCH)/Delete/Invoke/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F62 — MCP Live-Call Control &amp; Diagnostics</title>
</head>
<body>
  <main aria-label="R27-F62 MCP Live-Call Control and Diagnostics Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F62: MCP Live-Call Control &amp; Diagnostics</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f62-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f62-create-heading">
      <h2 id="f62-create-heading">Create MCP Call Binding</h2>
      <form id="f62-create-form">
        <label>Binding Name <input name="binding_name" required maxlength="128" placeholder="prod-voice-mcp-01"></label>
        <label>Call ID <input name="call_id" required maxlength="128" placeholder="call-001"></label>
        <label>MCP Server URL <input name="mcp_server_url" required maxlength="256" placeholder="https://mcp.internal/live-call"></label>
        <label>Max Spend USD / Call <input name="max_spend_usd_per_call" type="number" step="0.01" min="0" value="5.0" required></label>
        <button type="submit">Create Binding</button>
      </form>
    </section>

    <section aria-labelledby="f62-update-heading">
      <h2 id="f62-update-heading">Update MCP Binding (PATCH)</h2>
      <form id="f62-update-form">
        <label>Binding ID <input name="binding_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Max Spend USD / Call <input name="max_spend_usd_per_call" type="number" step="0.01" min="0"></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Binding</button>
      </form>
    </section>

    <section aria-labelledby="f62-invoke-heading">
      <h2 id="f62-invoke-heading">Invoke Allowlisted MCP Tool</h2>
      <form id="f62-invoke-form">
        <label>Binding ID <input name="binding_id" required></label>
        <label>Tool Name
          <select name="tool_name">
            <option value="inspect_room">inspect_room</option>
            <option value="get_mos_stats">get_mos_stats</option>
            <option value="dial_call">dial_call</option>
            <option value="transfer_call">transfer_call</option>
            <option value="mute_track">mute_track</option>
            <option value="unmute_track">unmute_track</option>
            <option value="send_dtmf">send_dtmf</option>
            <option value="start_recording">start_recording</option>
            <option value="stop_recording">stop_recording</option>
            <option value="end_call">end_call</option>
          </select>
        </label>
        <label>Estimated Cost (USD) <input name="estimated_cost_usd" type="number" step="0.01" min="0" value="0.05" required></label>
        <button type="submit">Invoke Tool</button>
      </form>
      <pre id="f62-invoke-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f62-degraded-heading">
      <h2 id="f62-degraded-heading">Toggle Degraded Mode (read_only_diagnostics_only)</h2>
      <form id="f62-degraded-form">
        <label><input type="checkbox" name="enabled"> Restrict to read_only_diagnostics_only</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f62-list-heading">
      <h2 id="f62-list-heading">Configured MCP Bindings</h2>
      <ul id="f62-binding-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f62-state");
      const listEl = document.getElementById("f62-binding-list");
      const resultEl = document.getElementById("f62-invoke-result");

      async function apiFetch(path, options = {{}}) {{
        const res = await fetch(apiBase + path, {{
          credentials: "same-origin",
          headers: {{ "Content-Type": "application/json", ...(options.headers || {{}}) }},
          ...options,
        }});
        if (!res.ok) {{
          const txt = await res.text();
          stateEl.textContent = "error";
          throw new Error(txt || ("HTTP " + res.status));
        }}
        return res.json();
      }}

      async function refresh() {{
        stateEl.textContent = "loading";
        try {{
          const data = await apiFetch("/bindings");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = data.degraded_mode ? "read_only_diagnostics_only" : "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.binding_name + " (call=" + item.call_id + ", spend=$" + Number(item.current_spend_usd).toFixed(2) + "/$" + Number(item.max_spend_usd_per_call).toFixed(2) + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Binding";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/bindings/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
              await refresh();
            }});
            li.appendChild(delBtn);
            listEl.appendChild(li);
          }}
          stateEl.textContent = data.degraded_mode ? "read_only_diagnostics_only" : "active";
        }} catch (_err) {{
          stateEl.textContent = "error";
        }}
      }}

      document.getElementById("f62-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/bindings", {{
          method: "POST",
          body: JSON.stringify({{
            binding_name: String(fd.get("binding_name")),
            call_id: String(fd.get("call_id")),
            mcp_server_url: String(fd.get("mcp_server_url")),
            max_spend_usd_per_call: Number(fd.get("max_spend_usd_per_call")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f62-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const bindingId = String(fd.get("binding_id"));
        const payload = {{
          expected_version: Number(fd.get("expected_version")),
          status: String(fd.get("status")),
        }};
        const maxSpend = fd.get("max_spend_usd_per_call");
        if (maxSpend !== null && String(maxSpend).trim() !== "") {{
          payload.max_spend_usd_per_call = Number(maxSpend);
        }}
        await apiFetch("/bindings/" + encodeURIComponent(bindingId), {{
          method: "PATCH",
          body: JSON.stringify(payload),
        }});
        await refresh();
      }});

      document.getElementById("f62-invoke-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const bindingId = String(fd.get("binding_id"));
        const out = await apiFetch("/bindings/" + encodeURIComponent(bindingId) + "/invoke", {{
          method: "POST",
          body: JSON.stringify({{
            tool_name: String(fd.get("tool_name")),
            estimated_cost_usd: Number(fd.get("estimated_cost_usd")),
            arguments: {{}},
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f62-degraded-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/degraded-mode", {{
          method: "POST",
          body: JSON.stringify({{ enabled: fd.get("enabled") === "on" }}),
        }});
        await refresh();
      }});

      refresh();
    }})();
  </script>
</body>
</html>
"""
