"""Interactive accessible HTML/JS CRUD console for R27-F34 Offline-First PWA & Push Alerts."""

from __future__ import annotations

import html


def render_offline_pwa_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F34 — Offline-First Responsive PWA &amp; Push Alerts</title>
</head>
<body>
  <main aria-label="R27-F34 Offline PWA Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F34: Offline-First Responsive PWA &amp; Push Alerts</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f34-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f34-create-heading">
      <h2 id="f34-create-heading">Register PWA Sync Cursor</h2>
      <form id="f34-create-form">
        <label>Device ID <input name="device_id" required maxlength="128" placeholder="ios-pwa-01"></label>
        <label>Push Endpoint <input name="push_endpoint" required value="https://push.example.com/sub/1"></label>
        <button type="submit">Register Cursor</button>
      </form>
    </section>

    <section aria-labelledby="f34-update-heading">
      <h2 id="f34-update-heading">Update PWA Sync Cursor</h2>
      <form id="f34-update-form">
        <label>Cursor ID <input name="cursor_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Cursor</button>
      </form>
    </section>

    <section aria-labelledby="f34-sync-heading">
      <h2 id="f34-sync-heading">Flush Offline Mutation Batch</h2>
      <form id="f34-sync-form">
        <label>Cursor ID <input name="cursor_id" required></label>
        <label>Client Seq <input name="client_seq" type="number" value="1" min="1"></label>
        <label>Mutation Type <input name="mutation_type" required value="note.updated"></label>
        <button type="submit">Sync Mutation</button>
      </form>
      <pre id="f34-sync-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f34-degraded-heading">
      <h2 id="f34-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f34-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded offline-queue-only mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f34-list-heading">
      <h2 id="f34-list-heading">Registered Mobile Sync Cursors</h2>
      <ul id="f34-cursor-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f34-state");
      const listEl = document.getElementById("f34-cursor-list");
      const resultEl = document.getElementById("f34-sync-result");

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
          const data = await apiFetch("/cursors");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.device_id + " (seq=" + item.cursor_seq + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/cursors/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f34-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/cursors", {{
          method: "POST",
          body: JSON.stringify({{
            device_id: String(fd.get("device_id")),
            push_endpoint: String(fd.get("push_endpoint")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f34-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const cursorId = String(fd.get("cursor_id"));
        await apiFetch("/cursors/" + encodeURIComponent(cursorId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f34-sync-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const cursorId = String(fd.get("cursor_id"));
        const out = await apiFetch("/cursors/" + encodeURIComponent(cursorId) + "/sync", {{
          method: "POST",
          body: JSON.stringify({{
            client_seq: Number(fd.get("client_seq")),
            mutation_type: String(fd.get("mutation_type")),
            payload: {{ source: "pwa-console" }},
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f34-degraded-form").addEventListener("submit", async (e) => {{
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
