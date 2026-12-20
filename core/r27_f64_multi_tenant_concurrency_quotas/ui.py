"""Interactive accessible HTML/JS CRUD console for R27-F64 Multi-Tenant Concurrency & Burst Quotas."""

from __future__ import annotations

import html


def render_concurrency_quota_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/Update(PATCH)/Delete/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F64 — Multi-Tenant Concurrency &amp; Burst Quotas</title>
</head>
<body>
  <main aria-label="R27-F64 Multi-Tenant Concurrency and Burst Quotas Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F64: Multi-Tenant Concurrency &amp; Burst Quotas</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f64-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f64-create-heading">
      <h2 id="f64-create-heading">Create Concurrency Quota Pool</h2>
      <form id="f64-create-form">
        <label>Pool Name <input name="pool_name" required maxlength="128" placeholder="pstn-prod-pool"></label>
        <label>Base Limit <input name="base_limit" type="number" min="1" max="10000" value="20" required></label>
        <label>Burst Limit <input name="burst_limit" type="number" min="0" max="5000" value="10" required></label>
        <label>QoS Tier
          <select name="qos_tier">
            <option value="standard">standard</option>
            <option value="priority">priority</option>
            <option value="dedicated">dedicated</option>
          </select>
        </label>
        <button type="submit">Create Quota</button>
      </form>
    </section>

    <section aria-labelledby="f64-update-heading">
      <h2 id="f64-update-heading">Update Concurrency Quota (PATCH)</h2>
      <form id="f64-update-form">
        <label>Quota ID <input name="quota_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Base Limit <input name="base_limit" type="number" min="1" max="10000" value="25"></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Quota</button>
      </form>
    </section>

    <section aria-labelledby="f64-acquire-heading">
      <h2 id="f64-acquire-heading">Acquire Call Slot Lease</h2>
      <form id="f64-acquire-form">
        <label>Quota ID <input name="quota_id" required></label>
        <label>Call ID <input name="call_id" required placeholder="call-123"></label>
        <button type="submit">Acquire Slot</button>
      </form>
      <pre id="f64-acquire-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f64-degraded-heading">
      <h2 id="f64-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f64-degraded-form">
        <label><input type="checkbox" name="enabled"> Enforce strict base quota only (disable burst)</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f64-list-heading">
      <h2 id="f64-list-heading">Configured Quota Pools</h2>
      <ul id="f64-quota-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f64-state");
      const listEl = document.getElementById("f64-quota-list");
      const resultEl = document.getElementById("f64-acquire-result");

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
          const data = await apiFetch("/quotas");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.pool_name + " (" + item.active_slots + "/" + item.base_limit + " +burst " + item.burst_limit + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Quota";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/quotas/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f64-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/quotas", {{
          method: "POST",
          body: JSON.stringify({{
            pool_name: String(fd.get("pool_name")),
            base_limit: Number(fd.get("base_limit")),
            burst_limit: Number(fd.get("burst_limit")),
            qos_tier: String(fd.get("qos_tier")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f64-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const quotaId = String(fd.get("quota_id"));
        await apiFetch("/quotas/" + encodeURIComponent(quotaId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            base_limit: Number(fd.get("base_limit")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f64-acquire-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const quotaId = String(fd.get("quota_id"));
        const out = await apiFetch("/quotas/" + encodeURIComponent(quotaId) + "/acquire", {{
          method: "POST",
          body: JSON.stringify({{ call_id: String(fd.get("call_id")) }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f64-degraded-form").addEventListener("submit", async (e) => {{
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
