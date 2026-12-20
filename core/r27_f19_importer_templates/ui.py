"""Interactive accessible HTML/JS CRUD console for R27-F19 Importer & Templates."""

from __future__ import annotations

import html


def render_importer_templates_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F19 — Zero-Friction Importer &amp; Interactive Templates</title>
</head>
<body>
  <main aria-label="R27-F19 Importer & Templates Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F19: Zero-Friction Importer &amp; Interactive Templates</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f19-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f19-create-heading">
      <h2 id="f19-create-heading">Create Interactive Template</h2>
      <form id="f19-create-form">
        <label>Template Name <input name="template_name" required maxlength="128" placeholder="clinic-intake-v1"></label>
        <label>Category <input name="category" required maxlength="64" value="voice_agent"></label>
        <button type="submit">Create Template</button>
      </form>
    </section>

    <section aria-labelledby="f19-update-heading">
      <h2 id="f19-update-heading">Update Interactive Template</h2>
      <form id="f19-update-form">
        <label>Template ID <input name="template_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Template</button>
      </form>
    </section>

    <section aria-labelledby="f19-import-heading">
      <h2 id="f19-import-heading">Run Zero-Friction Import</h2>
      <form id="f19-import-form">
        <label>Template ID <input name="template_id" required></label>
        <label>Format
          <select name="source_format">
            <option value="json">json</option>
            <option value="csv">csv</option>
            <option value="yaml">yaml</option>
          </select>
        </label>
        <label>Payload (JSON array or CSV rows) <textarea name="raw_payload" required>[{{"name":"Main Desk","phone":"+15550101"}}]</textarea></label>
        <button type="submit">Import Records</button>
      </form>
      <pre id="f19-import-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f19-degraded-heading">
      <h2 id="f19-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f19-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded dry-run validation mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f19-list-heading">
      <h2 id="f19-list-heading">Templates &amp; Onboarding State</h2>
      <ul id="f19-template-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f19-state");
      const listEl = document.getElementById("f19-template-list");
      const resultEl = document.getElementById("f19-import-result");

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
          const data = await apiFetch("/templates");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.template_name + " [" + item.stage + "] (v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/templates/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f19-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/templates", {{
          method: "POST",
          body: JSON.stringify({{
            template_name: String(fd.get("template_name")),
            category: String(fd.get("category")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f19-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const tplId = String(fd.get("template_id"));
        await apiFetch("/templates/" + encodeURIComponent(tplId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f19-import-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const tplId = String(fd.get("template_id"));
        const out = await apiFetch("/templates/" + encodeURIComponent(tplId) + "/import", {{
          method: "POST",
          body: JSON.stringify({{
            source_format: String(fd.get("source_format")),
            raw_payload: String(fd.get("raw_payload")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f19-degraded-form").addEventListener("submit", async (e) => {{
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
