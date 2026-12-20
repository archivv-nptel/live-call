"""Interactive accessible HTML/JS CRUD console for R27-F36 Active-Active Multi-Region Geo-Replication."""

from __future__ import annotations

import html


def render_multi_region_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F36 — Active-Active Multi-Region Geo-Replication</title>
</head>
<body>
  <main aria-label="R27-F36 Multi-Region Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F36: Active-Active Multi-Region Geo-Replication</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f36-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f36-create-heading">
      <h2 id="f36-create-heading">Register Regional Shard</h2>
      <form id="f36-create-form">
        <label>Home Region <input name="home_region" required maxlength="64" placeholder="us-east-1"></label>
        <label>Replica Regions (comma-separated) <input name="replica_regions" value="eu-west-1,ap-south-1"></label>
        <label>RPO (ms) <input name="rpo_ms" type="number" value="500" min="0" max="60000"></label>
        <button type="submit">Register Shard</button>
      </form>
    </section>

    <section aria-labelledby="f36-update-heading">
      <h2 id="f36-update-heading">Update Regional Shard</h2>
      <form id="f36-update-form">
        <label>Shard ID <input name="shard_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Shard</button>
      </form>
    </section>

    <section aria-labelledby="f36-route-heading">
      <h2 id="f36-route-heading">Resolve Geo-DNS Route</h2>
      <form id="f36-route-form">
        <label>Shard ID <input name="shard_id" required></label>
        <label>Client Region <input name="client_region" required placeholder="eu-west-1"></label>
        <button type="submit">Resolve Route</button>
      </form>
      <pre id="f36-route-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f36-degraded-heading">
      <h2 id="f36-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f36-degraded-form">
        <label><input type="checkbox" name="enabled"> Pin all traffic to home region (degraded mode)</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f36-list-heading">
      <h2 id="f36-list-heading">Registered Regional Shards</h2>
      <ul id="f36-shard-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f36-state");
      const listEl = document.getElementById("f36-shard-list");
      const resultEl = document.getElementById("f36-route-result");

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
          const data = await apiFetch("/shards");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = data.degraded_mode ? "degraded" : "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            const replicas = (item.replica_regions || []).join(", ");
            li.textContent = item.id + " — home=" + item.home_region + " replicas=[" + replicas + "] (rpo=" + item.rpo_ms + "ms, " + item.status + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/shards/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f36-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const rawReplicas = String(fd.get("replica_regions") || "");
        const replicaRegions = rawReplicas.split(",").map((s) => s.trim()).filter(Boolean);
        await apiFetch("/shards", {{
          method: "POST",
          body: JSON.stringify({{
            home_region: String(fd.get("home_region")),
            replica_regions: replicaRegions,
            rpo_ms: Number(fd.get("rpo_ms")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f36-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const shardId = String(fd.get("shard_id"));
        await apiFetch("/shards/" + encodeURIComponent(shardId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f36-route-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const shardId = String(fd.get("shard_id"));
        const out = await apiFetch("/shards/" + encodeURIComponent(shardId) + "/route", {{
          method: "POST",
          body: JSON.stringify({{
            client_region: String(fd.get("client_region")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f36-degraded-form").addEventListener("submit", async (e) => {{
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
