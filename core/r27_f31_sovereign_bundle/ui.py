"""Interactive accessible HTML/JS CRUD console for R27-F31 Air-Gapped Sovereign Docker/Helm Bundle."""

from __future__ import annotations

import html


def render_sovereign_bundle_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F31 — Air-Gapped Sovereign Docker/Helm Bundle</title>
</head>
<body>
  <main aria-label="R27-F31 Sovereign Bundle Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F31: Air-Gapped Sovereign Docker/Helm Bundle</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f31-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f31-create-heading">
      <h2 id="f31-create-heading">Create Sovereign Release</h2>
      <form id="f31-create-form">
        <label>Release Name <input name="release_name" required maxlength="128" placeholder="sonora-sovereign"></label>
        <label>Chart Version <input name="chart_version" required maxlength="64" value="2.7.0"></label>
        <label><input type="checkbox" name="air_gapped" checked> Air-gapped (require @sha256: pinned digests)</label>
        <label>Images (one per line) <textarea name="images" required>registry.local/sonora/core@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef</textarea></label>
        <button type="submit">Create Release</button>
      </form>
    </section>

    <section aria-labelledby="f31-update-heading">
      <h2 id="f31-update-heading">Update Sovereign Release</h2>
      <form id="f31-update-form">
        <label>Release ID <input name="release_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Release</button>
      </form>
    </section>

    <section aria-labelledby="f31-reconcile-heading">
      <h2 id="f31-reconcile-heading">Trigger GitOps Reconcile</h2>
      <form id="f31-reconcile-form">
        <label>Release ID <input name="release_id" required></label>
        <label>Target Cluster <input name="target_cluster" required maxlength="128" value="prod-airgap-eu-1"></label>
        <button type="submit">Reconcile Release</button>
      </form>
      <pre id="f31-reconcile-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f31-degraded-heading">
      <h2 id="f31-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f31-degraded-form">
        <label><input type="checkbox" name="enabled"> Freeze mutations (degraded read-only reconcile mode)</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f31-list-heading">
      <h2 id="f31-list-heading">Sovereign Releases</h2>
      <ul id="f31-release-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f31-state");
      const listEl = document.getElementById("f31-release-list");
      const resultEl = document.getElementById("f31-reconcile-result");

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
          const data = await apiFetch("/releases");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = data.degraded_mode ? "degraded" : "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.release_name + " (chart=" + item.chart_version + ", air_gapped=" + item.air_gapped + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Release";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/releases/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f31-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const images = String(fd.get("images")).split(/\\r?\\n/).map((s) => s.trim()).filter(Boolean);
        await apiFetch("/releases", {{
          method: "POST",
          body: JSON.stringify({{
            release_name: String(fd.get("release_name")),
            chart_version: String(fd.get("chart_version")),
            air_gapped: fd.get("air_gapped") === "on",
            images,
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f31-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const releaseId = String(fd.get("release_id"));
        await apiFetch("/releases/" + encodeURIComponent(releaseId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f31-reconcile-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const releaseId = String(fd.get("release_id"));
        const out = await apiFetch("/releases/" + encodeURIComponent(releaseId) + "/reconcile", {{
          method: "POST",
          body: JSON.stringify({{
            target_cluster: String(fd.get("target_cluster")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f31-degraded-form").addEventListener("submit", async (e) => {{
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
