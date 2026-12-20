"""Interactive accessible HTML/JS CRUD console for R27-F22 CRDT Co-Editing."""

from __future__ import annotations

import html


def render_crdt_collab_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F22 — R11 CRDT Multiplayer Co-Editing &amp; Presence</title>
</head>
<body>
  <main aria-label="R27-F22 CRDT Co-Editing Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F22: R11 CRDT Multiplayer Co-Editing &amp; Presence</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f22-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f22-create-heading">
      <h2 id="f22-create-heading">Create CRDT Document</h2>
      <form id="f22-create-form">
        <label>Document Title <input name="doc_title" required maxlength="128" placeholder="incident-notes-v1"></label>
        <label>Max Editors <input name="max_editors" type="number" min="1" max="500" value="16" required></label>
        <button type="submit">Create Document</button>
      </form>
    </section>

    <section aria-labelledby="f22-update-heading">
      <h2 id="f22-update-heading">Update CRDT Document</h2>
      <form id="f22-update-form">
        <label>Document ID <input name="doc_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Document</button>
      </form>
    </section>

    <section aria-labelledby="f22-delta-heading">
      <h2 id="f22-delta-heading">Apply LWW-Element CRDT Delta</h2>
      <form id="f22-delta-form">
        <label>Document ID <input name="doc_id" required></label>
        <label>Client ID <input name="client_id" required maxlength="64" placeholder="editor-1"></label>
        <label>Clock Seq <input name="clock_seq" type="number" min="0" value="1" required></label>
        <label>Key <input name="key_name" required maxlength="128" placeholder="summary"></label>
        <label>Value <input name="value_text" required maxlength="4096" placeholder="Updated text"></label>
        <button type="submit">Apply Delta</button>
      </form>
      <pre id="f22-delta-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f22-degraded-heading">
      <h2 id="f22-degraded-heading">Tenant Degraded Read-Only Mode</h2>
      <form id="f22-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded read-only mode (rejects delta writes)</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f22-list-heading">
      <h2 id="f22-list-heading">CRDT Documents &amp; State Vectors</h2>
      <ul id="f22-doc-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f22-state");
      const listEl = document.getElementById("f22-doc-list");
      const resultEl = document.getElementById("f22-delta-result");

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
          const data = await apiFetch("/documents");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = data.degraded_mode ? "degraded" : "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent =
              item.id +
              " — " +
              item.doc_title +
              " [" +
              item.status +
              "] (v" +
              item.version +
              ", keys=" +
              Object.keys(item.content_map || {{}}).length +
              ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/documents/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f22-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/documents", {{
          method: "POST",
          body: JSON.stringify({{
            doc_title: String(fd.get("doc_title")),
            max_editors: Number(fd.get("max_editors")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f22-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const docId = String(fd.get("doc_id"));
        await apiFetch("/documents/" + encodeURIComponent(docId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f22-delta-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const docId = String(fd.get("doc_id"));
        const out = await apiFetch("/documents/" + encodeURIComponent(docId) + "/deltas", {{
          method: "POST",
          body: JSON.stringify({{
            client_id: String(fd.get("client_id")),
            clock_seq: Number(fd.get("clock_seq")),
            key_name: String(fd.get("key_name")),
            value_text: String(fd.get("value_text")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f22-degraded-form").addEventListener("submit", async (e) => {{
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
