"""Interactive accessible HTML/JS CRUD console for R27-F50 Dynamic SIP LCR Router."""

from __future__ import annotations

import html


def render_sip_lcr_router_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F50 — Dynamic SIP Trunk Least-Cost Router</title>
</head>
<body>
  <main aria-label="R27-F50 SIP LCR Router Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F50: Dynamic SIP Trunk Least-Cost Router</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f50-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f50-create-heading">
      <h2 id="f50-create-heading">Register Carrier Trunk Rate</h2>
      <form id="f50-create-form">
        <label>Carrier Name <input name="carrier_name" required placeholder="telnyx-us"></label>
        <label>Country Prefix <input name="country_prefix" required value="+1"></label>
        <label>Rate (micros/min) <input name="rate_per_min_micros" type="number" value="4000" min="100"></label>
        <label>MOS Score <input name="mos_score" type="number" step="0.1" value="4.3" min="1.0" max="5.0"></label>
        <button type="submit">Add Carrier Trunk</button>
      </form>
    </section>

    <section aria-labelledby="f50-update-heading">
      <h2 id="f50-update-heading">Update Carrier Trunk</h2>
      <form id="f50-update-form">
        <label>Trunk ID <input name="trunk_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Trunk</button>
      </form>
    </section>

    <section aria-labelledby="f50-route-heading">
      <h2 id="f50-route-heading">Resolve Least-Cost Route</h2>
      <form id="f50-route-form">
        <label>Destination Prefix <input name="dest_prefix" required value="+1"></label>
        <label>Min MOS <input name="min_mos" type="number" step="0.1" value="3.8" min="1.0" max="5.0"></label>
        <button type="submit">Select Trunk</button>
      </form>
      <pre id="f50-route-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f50-degraded-heading">
      <h2 id="f50-degraded-heading">Tenant Degraded Mode (MOS-Priority Safe Routing)</h2>
      <form id="f50-degraded-form">
        <label><input type="checkbox" name="enabled"> Prioritize highest-MOS healthy carrier over lowest cost</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f50-list-heading">
      <h2 id="f50-list-heading">Registered Carrier Trunks</h2>
      <ul id="f50-trunk-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f50-state");
      const listEl = document.getElementById("f50-trunk-list");
      const resultEl = document.getElementById("f50-route-result");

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
          const data = await apiFetch("/trunks");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.carrier_name + " (" + item.country_prefix + ", " + item.rate_per_min_micros + "u, MOS=" + item.mos_score + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/trunks/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f50-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/trunks", {{
          method: "POST",
          body: JSON.stringify({{
            carrier_name: String(fd.get("carrier_name")),
            country_prefix: String(fd.get("country_prefix")),
            rate_per_min_micros: Number(fd.get("rate_per_min_micros")),
            mos_score: Number(fd.get("mos_score")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f50-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const trunkId = String(fd.get("trunk_id"));
        await apiFetch("/trunks/" + encodeURIComponent(trunkId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f50-route-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const out = await apiFetch("/route", {{
          method: "POST",
          body: JSON.stringify({{
            dest_prefix: String(fd.get("dest_prefix")),
            min_mos: Number(fd.get("min_mos")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f50-degraded-form").addEventListener("submit", async (e) => {{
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
