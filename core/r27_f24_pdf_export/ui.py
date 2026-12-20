"""Interactive accessible HTML/JS CRUD console for R27-F24 PDF Report Export."""

from __future__ import annotations

import html


def render_pdf_export_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F24 — Deterministic PDF &amp; Branded Report Export</title>
</head>
<body>
  <main aria-label="R27-F24 PDF Export Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F24: R01 Deterministic PDF &amp; Branded Report Export</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f24-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f24-create-heading">
      <h2 id="f24-create-heading">Create Branded Report Template</h2>
      <form id="f24-create-form">
        <label>Template Name <input name="template_name" required maxlength="128" placeholder="exec-call-summary"></label>
        <label>Brand Title <input name="brand_title" required maxlength="128" value="Live Call Executive Report"></label>
        <label>Page Format
          <select name="page_format">
            <option value="A4">A4</option>
            <option value="LETTER">LETTER</option>
          </select>
        </label>
        <button type="submit">Create Template</button>
      </form>
    </section>

    <section aria-labelledby="f24-update-heading">
      <h2 id="f24-update-heading">Update Report Template</h2>
      <form id="f24-update-form">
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

    <section aria-labelledby="f24-render-heading">
      <h2 id="f24-render-heading">Render Deterministic PDF/A Artifact</h2>
      <form id="f24-render-form">
        <label>Template ID <input name="template_id" required></label>
        <label>Report Title <input name="report_title" required maxlength="160" value="Q3 Call Analytics"></label>
        <label>Body Summary <textarea name="body_text" required>Total calls: 1,420 | Avg MOS: 4.35</textarea></label>
        <button type="submit">Render Export</button>
      </form>
      <pre id="f24-render-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f24-degraded-heading">
      <h2 id="f24-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f24-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded HTML-only export fallback</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f24-list-heading">
      <h2 id="f24-list-heading">Configured Report Templates</h2>
      <ul id="f24-tpl-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f24-state");
      const listEl = document.getElementById("f24-tpl-list");
      const resultEl = document.getElementById("f24-render-result");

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
            li.textContent = item.id + " — " + item.template_name + " (" + item.page_format + ", v" + item.version + ") ";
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

      document.getElementById("f24-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/templates", {{
          method: "POST",
          body: JSON.stringify({{
            template_name: String(fd.get("template_name")),
            brand_title: String(fd.get("brand_title")),
            page_format: String(fd.get("page_format")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f24-update-form").addEventListener("submit", async (e) => {{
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
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f24-render-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const tplId = String(fd.get("template_id"));
        const out = await apiFetch("/templates/" + encodeURIComponent(tplId) + "/export", {{
          method: "POST",
          body: JSON.stringify({{
            report_title: String(fd.get("report_title")),
            body_text: String(fd.get("body_text")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f24-degraded-form").addEventListener("submit", async (e) => {{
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
