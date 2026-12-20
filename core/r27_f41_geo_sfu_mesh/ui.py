"""Interactive accessible HTML/JS CRUD console for R27-F41 Cascaded Geo-SFU Mesh Routing."""

from __future__ import annotations

import html


def render_geo_sfu_mesh_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F41 — Cascaded Geo-SFU Mesh Routing</title>
</head>
<body>
  <main aria-label="R27-F41 Geo-SFU Mesh Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F41: Cascaded Geo-SFU Mesh Routing</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f41-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f41-create-heading">
      <h2 id="f41-create-heading">Create SFU Mesh Topology</h2>
      <form id="f41-create-form">
        <label>Mesh Name <input name="mesh_name" required maxlength="128" placeholder="global-edge-mesh"></label>
        <label>Origin Region <input name="origin_region" required maxlength="64" value="us-east-1"></label>
        <label>Cascade Regions (comma-separated) <input name="cascade_regions" required value="eu-central-1,ap-south-1"></label>
        <label>Max RTT (ms) <input name="max_rtt_ms" type="number" value="140" min="10" max="150"></label>
        <button type="submit">Create Topology</button>
      </form>
    </section>

    <section aria-labelledby="f41-update-heading">
      <h2 id="f41-update-heading">Update SFU Mesh Topology</h2>
      <form id="f41-update-form">
        <label>Topology ID <input name="topology_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Topology</button>
      </form>
    </section>

    <section aria-labelledby="f41-cascade-heading">
      <h2 id="f41-cascade-heading">Compute Cascade Hop</h2>
      <form id="f41-cascade-form">
        <label>Topology ID <input name="topology_id" required></label>
        <label>Caller Region <input name="caller_region" required value="eu-central-1"></label>
        <label>Callee Region <input name="callee_region" required value="ap-south-1"></label>
        <button type="submit">Compute Hop</button>
      </form>
      <pre id="f41-cascade-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f41-degraded-heading">
      <h2 id="f41-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f41-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded regional fallback room mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f41-list-heading">
      <h2 id="f41-list-heading">Active SFU Mesh Topologies</h2>
      <ul id="f41-topology-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f41-state");
      const listEl = document.getElementById("f41-topology-list");
      const resultEl = document.getElementById("f41-cascade-result");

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
          const data = await apiFetch("/topologies");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.mesh_name + " (origin=" + item.origin_region + ", cascade=" + item.cascade_regions.join(",") + ", max_rtt=" + item.max_rtt_ms + "ms, v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/topologies/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f41-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const rawRegions = String(fd.get("cascade_regions") || "");
        const regions = rawRegions.split(",").map((r) => r.trim()).filter(Boolean);
        await apiFetch("/topologies", {{
          method: "POST",
          body: JSON.stringify({{
            mesh_name: String(fd.get("mesh_name")),
            origin_region: String(fd.get("origin_region")),
            cascade_regions: regions,
            max_rtt_ms: Number(fd.get("max_rtt_ms")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f41-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const topologyId = String(fd.get("topology_id"));
        await apiFetch("/topologies/" + encodeURIComponent(topologyId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f41-cascade-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const topologyId = String(fd.get("topology_id"));
        const out = await apiFetch("/topologies/" + encodeURIComponent(topologyId) + "/cascade", {{
          method: "POST",
          body: JSON.stringify({{
            caller_region: String(fd.get("caller_region")),
            callee_region: String(fd.get("callee_region")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f41-degraded-form").addEventListener("submit", async (e) => {{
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
