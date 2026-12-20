"""Interactive accessible HTML/JS CRUD console for R27-F37 Cross-Org Federated Sharing."""

from __future__ import annotations

import html


def render_federation_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F37 — Cross-Org Federated Sharing &amp; Data Marketplace</title>
</head>
<body>
  <main aria-label="R27-F37 Federation Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F37: Cross-Org Federated Sharing &amp; Data Marketplace</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f37-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f37-create-heading">
      <h2 id="f37-create-heading">Create Federation Link</h2>
      <form id="f37-create-form">
        <label>Partner Org ID <input name="partner_org_id" required maxlength="128" placeholder="org-partner-01"></label>
        <label>Offered Scopes (comma-separated) <input name="offered_scopes" required value="calls:read,transcripts:read"></label>
        <button type="submit">Create Link</button>
      </form>
    </section>

    <section aria-labelledby="f37-update-heading">
      <h2 id="f37-update-heading">Update Federation Link</h2>
      <form id="f37-update-form">
        <label>Link ID <input name="link_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Link</button>
      </form>
    </section>

    <section aria-labelledby="f37-handshake-heading">
      <h2 id="f37-handshake-heading">Negotiate Capability Handshake</h2>
      <form id="f37-handshake-form">
        <label>Link ID <input name="link_id" required></label>
        <label>Requested Scopes (comma-separated) <input name="requested_scopes" required value="calls:read"></label>
        <button type="submit">Negotiate Handshake</button>
      </form>
      <pre id="f37-handshake-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f37-degraded-heading">
      <h2 id="f37-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f37-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded mode (block new handshakes)</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f37-revoke-heading">
      <h2 id="f37-revoke-heading">Revoke Federation Link</h2>
      <form id="f37-revoke-form">
        <label>Link ID <input name="link_id" required></label>
        <button type="submit">Revoke Link</button>
      </form>
    </section>

    <section aria-labelledby="f37-list-heading">
      <h2 id="f37-list-heading">Active Federation Links</h2>
      <ul id="f37-link-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f37-state");
      const listEl = document.getElementById("f37-link-list");
      const resultEl = document.getElementById("f37-handshake-result");

      function parseScopes(raw) {{
        return String(raw || "")
          .split(",")
          .map((s) => s.trim())
          .filter((s) => s.length > 0);
      }}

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
          const data = await apiFetch("/links");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = data.degraded_mode ? "degraded" : "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            const scopes = Array.isArray(item.offered_scopes) ? item.offered_scopes.join(", ") : "";
            li.textContent = item.id + " — " + item.partner_org_id + " [" + scopes + "] (" + item.status + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Revoke";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/links/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f37-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/links", {{
          method: "POST",
          body: JSON.stringify({{
            partner_org_id: String(fd.get("partner_org_id")),
            offered_scopes: parseScopes(fd.get("offered_scopes")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f37-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const linkId = String(fd.get("link_id"));
        await apiFetch("/links/" + encodeURIComponent(linkId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f37-handshake-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const linkId = String(fd.get("link_id"));
        const out = await apiFetch("/links/" + encodeURIComponent(linkId) + "/handshake", {{
          method: "POST",
          body: JSON.stringify({{
            requested_scopes: parseScopes(fd.get("requested_scopes")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f37-degraded-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/degraded-mode", {{
          method: "POST",
          body: JSON.stringify({{ enabled: fd.get("enabled") === "on" }}),
        }});
        await refresh();
      }});

      document.getElementById("f37-revoke-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const linkId = String(fd.get("link_id"));
        await apiFetch("/links/" + encodeURIComponent(linkId), {{ method: "DELETE" }});
        e.target.reset();
        await refresh();
      }});

      refresh();
    }})();
  </script>
</body>
</html>
"""
