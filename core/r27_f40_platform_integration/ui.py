"""Interactive accessible HTML/JS CRUD console for R27-F40 P4 Sonora Voice Cloud Integration."""

from __future__ import annotations

import html


def render_platform_integration_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F40 — P4 Sonora Voice Cloud Platform Integration</title>
</head>
<body>
  <main aria-label="R27-F40 Platform Integration Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F40: P4 Sonora Voice Cloud Platform Integration</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f40-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f40-create-heading">
      <h2 id="f40-create-heading">Create Wave 1 Platform Binding</h2>
      <form id="f40-create-form">
        <label>Binding Name <input name="binding_name" required maxlength="128" placeholder="sonora-p4-wave1"></label>
        <label>Wave Tag <input name="wave_tag" required value="wave-1"></label>
        <button type="submit">Create Binding</button>
      </form>
    </section>

    <section aria-labelledby="f40-dispatch-heading">
      <h2 id="f40-dispatch-heading">Dispatch End-to-End Voice Cloud Pipeline</h2>
      <form id="f40-dispatch-form">
        <label>Binding ID <input name="binding_id" required></label>
        <label>Call Session ID <input name="call_session_id" required value="call-p4-001"></label>
        <button type="submit">Run Pipeline Dispatch</button>
      </form>
      <pre id="f40-dispatch-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f40-degraded-heading">
      <h2 id="f40-degraded-heading">Tenant Degraded Mode (Standalone L1 Guarantee)</h2>
      <form id="f40-degraded-form">
        <label><input type="checkbox" name="enabled"> Fallback to standalone L1 execution (zero P4 dependency)</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f40-list-heading">
      <h2 id="f40-list-heading">Configured Platform Bindings</h2>
      <ul id="f40-binding-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f40-state");
      const listEl = document.getElementById("f40-binding-list");
      const resultEl = document.getElementById("f40-dispatch-result");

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
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.binding_name + " (" + item.wave_tag + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/bindings/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f40-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/bindings", {{
          method: "POST",
          body: JSON.stringify({{
            binding_name: String(fd.get("binding_name")),
            wave_tag: String(fd.get("wave_tag")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f40-dispatch-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const bindingId = String(fd.get("binding_id"));
        const out = await apiFetch("/bindings/" + encodeURIComponent(bindingId) + "/dispatch", {{
          method: "POST",
          body: JSON.stringify({{ call_session_id: String(fd.get("call_session_id")) }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f40-degraded-form").addEventListener("submit", async (e) => {{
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
