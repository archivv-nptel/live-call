"""Interactive accessible HTML/JS CRUD console for R27-F49 Zero-Downtime SFU Migration."""

from __future__ import annotations

import html


def render_sfu_live_migration_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F49 — Zero-Downtime Live-Call SFU Migration</title>
</head>
<body>
  <main aria-label="R27-F49 SFU Live Migration Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F49: Zero-Downtime Live-Call SFU Migration</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f49-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f49-create-heading">
      <h2 id="f49-create-heading">Create SFU Node Drain Plan</h2>
      <form id="f49-create-form">
        <label>Source Node <input name="source_node" required placeholder="sfu-us-east-01"></label>
        <label>Target Node <input name="target_node" required placeholder="sfu-us-east-02"></label>
        <button type="submit">Create Drain Plan</button>
      </form>
    </section>

    <section aria-labelledby="f49-update-heading">
      <h2 id="f49-update-heading">Update SFU Node Drain Plan</h2>
      <form id="f49-update-form">
        <label>Plan ID <input name="plan_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Drain Plan</button>
      </form>
    </section>

    <section aria-labelledby="f49-handoff-heading">
      <h2 id="f49-handoff-heading">Execute Live ICE-Restart Handoff</h2>
      <form id="f49-handoff-form">
        <label>Plan ID <input name="plan_id" required></label>
        <label>Room ID <input name="room_id" required value="room-live-01"></label>
        <button type="submit">Migrate Room</button>
      </form>
      <pre id="f49-handoff-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f49-degraded-heading">
      <h2 id="f49-degraded-heading">Tenant Degraded Mode (Dual-Publish 3s Overlap)</h2>
      <form id="f49-degraded-form">
        <label><input type="checkbox" name="enabled"> Force dual-publish 3s overlap for high-lag clients</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f49-list-heading">
      <h2 id="f49-list-heading">Active SFU Drain Plans</h2>
      <ul id="f49-plan-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f49-state");
      const listEl = document.getElementById("f49-plan-list");
      const resultEl = document.getElementById("f49-handoff-result");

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
          const data = await apiFetch("/plans");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.source_node + " -> " + item.target_node + " (v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/plans/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
              await refresh();
            }});
            li.appendChild(delBtn);
            listEl.appendChild(li);
          }}
          stateEl.textContent = data.degraded_mode ? "degraded" : "active";
        }} catch (_err) {{
          stateEl.textContent = "error";
        }}
      }}

      document.getElementById("f49-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/plans", {{
          method: "POST",
          body: JSON.stringify({{
            source_node: String(fd.get("source_node")),
            target_node: String(fd.get("target_node")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f49-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const planId = String(fd.get("plan_id"));
        await apiFetch("/plans/" + encodeURIComponent(planId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f49-handoff-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const planId = String(fd.get("plan_id"));
        const out = await apiFetch("/plans/" + encodeURIComponent(planId) + "/handoff", {{
          method: "POST",
          body: JSON.stringify({{ room_id: String(fd.get("room_id")) }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f49-degraded-form").addEventListener("submit", async (e) => {{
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
