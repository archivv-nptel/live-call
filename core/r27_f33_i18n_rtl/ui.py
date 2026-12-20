"""Interactive accessible HTML/JS CRUD console for R27-F33 Full i18n, RTL & Regional Compliance Pack."""

from __future__ import annotations

import html


def render_i18n_rtl_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F33 — Full i18n, RTL &amp; Regional Compliance Pack</title>
</head>
<body>
  <main aria-label="R27-F33 i18n RTL Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F33: Full i18n, RTL &amp; Regional Compliance Pack</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f33-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f33-create-heading">
      <h2 id="f33-create-heading">Create Locale Bundle</h2>
      <form id="f33-create-form">
        <label>Locale Code <input name="locale_code" required maxlength="32" placeholder="ar-SA"></label>
        <label>Region Pack <input name="region_pack" required maxlength="64" value="global-default"></label>
        <label>Messages JSON <textarea name="messages_json" required>{{"greeting": "Hello {{name}}"}}</textarea></label>
        <button type="submit">Create Bundle</button>
      </form>
    </section>

    <section aria-labelledby="f33-update-heading">
      <h2 id="f33-update-heading">Update Locale Bundle</h2>
      <form id="f33-update-form">
        <label>Bundle ID <input name="bundle_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Bundle</button>
      </form>
    </section>

    <section aria-labelledby="f33-render-heading">
      <h2 id="f33-render-heading">Resolve ICU Message</h2>
      <form id="f33-render-form">
        <label>Bundle ID <input name="bundle_id" required></label>
        <label>Message Key <input name="key" required value="greeting"></label>
        <label>Params JSON <textarea name="params_json">{{"name": "World"}}</textarea></label>
        <button type="submit">Resolve Message</button>
      </form>
      <pre id="f33-render-result" role="status" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f33-degraded-heading">
      <h2 id="f33-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f33-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded English fallback mode</label>
        <button type="submit">Toggle Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f33-delete-heading">
      <h2 id="f33-delete-heading">Delete Locale Bundle</h2>
      <form id="f33-delete-form">
        <label>Bundle ID <input name="bundle_id" required></label>
        <button type="submit">Delete Bundle</button>
      </form>
    </section>

    <section aria-labelledby="f33-list-heading">
      <h2 id="f33-list-heading">Configured Locale Bundles</h2>
      <ul id="f33-bundle-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f33-state");
      const listEl = document.getElementById("f33-bundle-list");
      const resultEl = document.getElementById("f33-render-result");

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
          const data = await apiFetch("/bundles");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.setAttribute("dir", item.direction);
            li.textContent = item.id + " — " + item.locale_code + " [" + item.direction + "] (" + item.region_pack + ", " + item.gzip_bytes + "B, v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/bundles/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f33-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const messages = JSON.parse(String(fd.get("messages_json")));
        await apiFetch("/bundles", {{
          method: "POST",
          body: JSON.stringify({{
            locale_code: String(fd.get("locale_code")),
            region_pack: String(fd.get("region_pack")),
            messages,
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f33-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const bundleId = String(fd.get("bundle_id"));
        await apiFetch("/bundles/" + encodeURIComponent(bundleId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f33-render-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const bundleId = String(fd.get("bundle_id"));
        const params = JSON.parse(String(fd.get("params_json") || "{{}}"));
        const out = await apiFetch("/bundles/" + encodeURIComponent(bundleId) + "/render", {{
          method: "POST",
          body: JSON.stringify({{
            key: String(fd.get("key")),
            params,
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f33-degraded-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/degraded-mode", {{
          method: "POST",
          body: JSON.stringify({{ enabled: fd.get("enabled") === "on" }}),
        }});
        await refresh();
      }});

      document.getElementById("f33-delete-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const bundleId = String(fd.get("bundle_id"));
        await apiFetch("/bundles/" + encodeURIComponent(bundleId), {{ method: "DELETE" }});
        e.target.reset();
        await refresh();
      }});

      refresh();
    }})();
  </script>
</body>
</html>
"""
