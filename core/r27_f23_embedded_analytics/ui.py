"""Interactive accessible HTML/JS CRUD console for R27-F23 Embedded Analytics."""

from __future__ import annotations

import html


def render_embedded_analytics_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F23 — Embedded Analytics &amp; Executive Dashboards</title>
</head>
<body>
  <main aria-label="R27-F23 Embedded Analytics Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F23: Embedded Analytics &amp; Executive Dashboards</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f23-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f23-create-heading">
      <h2 id="f23-create-heading">Create Dashboard Schedule</h2>
      <form id="f23-create-form">
        <label>Dashboard Name <input name="dashboard_name" required maxlength="128" placeholder="exec-kpi-overview"></label>
        <label>Cron Expression <input name="cron_expr" required maxlength="64" value="0 * * * *"></label>
        <label>Widget IDs (comma-separated) <input name="widget_ids" value="calls-total,sla-pct"></label>
        <label>Embed TTL (seconds) <input name="embed_ttl_sec" type="number" min="60" max="3600" value="900" required></label>
        <button type="submit">Create Schedule</button>
      </form>
    </section>

    <section aria-labelledby="f23-update-heading">
      <h2 id="f23-update-heading">Update Dashboard Schedule</h2>
      <form id="f23-update-form">
        <label>Dashboard ID <input name="dashboard_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Schedule</button>
      </form>
    </section>

    <section aria-labelledby="f23-token-heading">
      <h2 id="f23-token-heading">Mint Signed Embed Token</h2>
      <form id="f23-token-form">
        <label>Dashboard ID <input name="dashboard_id" required></label>
        <label>Issued To <input name="issued_to" required maxlength="128" placeholder="exec-portal"></label>
        <label>TTL (seconds) <input name="ttl_sec" type="number" min="60" max="3600" value="600" required></label>
        <button type="submit">Mint Embed Token</button>
      </form>
      <pre id="f23-token-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f23-degraded-heading">
      <h2 id="f23-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f23-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded analytics cache mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f23-list-heading">
      <h2 id="f23-list-heading">Dashboard Schedules</h2>
      <ul id="f23-schedule-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f23-state");
      const listEl = document.getElementById("f23-schedule-list");
      const tokenEl = document.getElementById("f23-token-result");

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
          const data = await apiFetch("/dashboards");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = data.degraded_mode ? "degraded" : "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.dashboard_name + " [" + item.status + "] (v" + item.version + ", ttl=" + item.embed_ttl_sec + "s) ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/dashboards/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f23-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const widgets = String(fd.get("widget_ids") || "")
          .split(",")
          .map((s) => s.trim())
          .filter((s) => s.length > 0);
        await apiFetch("/dashboards", {{
          method: "POST",
          body: JSON.stringify({{
            dashboard_name: String(fd.get("dashboard_name")),
            cron_expr: String(fd.get("cron_expr")),
            widget_ids: widgets,
            embed_ttl_sec: Number(fd.get("embed_ttl_sec")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f23-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const dashboardId = String(fd.get("dashboard_id"));
        await apiFetch("/dashboards/" + encodeURIComponent(dashboardId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f23-token-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const dashboardId = String(fd.get("dashboard_id"));
        const out = await apiFetch("/dashboards/" + encodeURIComponent(dashboardId) + "/embed-token", {{
          method: "POST",
          body: JSON.stringify({{
            issued_to: String(fd.get("issued_to")),
            ttl_sec: Number(fd.get("ttl_sec")),
          }}),
        }});
        tokenEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f23-degraded-form").addEventListener("submit", async (e) => {{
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
