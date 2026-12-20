"""Interactive accessible HTML/JS CRUD console for R27-F27 SSO, SCIM & Audit Log."""

from __future__ import annotations

import html


def render_sso_scim_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F27 — SSO SAML/OIDC, SCIM &amp; Immutable Audit Log</title>
</head>
<body>
  <main aria-label="R27-F27 SSO SCIM Audit Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F27: SSO SAML/OIDC, SCIM &amp; Immutable Audit Log</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f27-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f27-create-heading">
      <h2 id="f27-create-heading">Create SSO Provider</h2>
      <form id="f27-create-form">
        <label>Provider Name <input name="provider_name" required maxlength="128" placeholder="Okta Enterprise"></label>
        <label>Protocol
          <select name="protocol" required>
            <option value="oidc">OIDC</option>
            <option value="saml">SAML</option>
          </select>
        </label>
        <label>Issuer URL <input name="issuer_url" type="url" required maxlength="512" placeholder="https://idp.example.com"></label>
        <button type="submit">Create Provider</button>
      </form>
    </section>

    <section aria-labelledby="f27-update-heading">
      <h2 id="f27-update-heading">Update SSO Provider</h2>
      <form id="f27-update-form">
        <label>Provider ID <input name="provider_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Provider</button>
      </form>
    </section>

    <section aria-labelledby="f27-sync-heading">
      <h2 id="f27-sync-heading">Run SCIM-to-ReBAC Sync</h2>
      <form id="f27-sync-form">
        <label>Provider ID <input name="provider_id" required></label>
        <label>SCIM Group <input name="scim_group" required placeholder="eng-admins"></label>
        <label>ReBAC Relation <input name="rebac_relation" required placeholder="tenant_admin"></label>
        <label>Member Count <input name="member_count" type="number" value="1" min="0"></label>
        <button type="submit">Run SCIM Sync</button>
      </form>
      <pre id="f27-sync-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f27-degraded-heading">
      <h2 id="f27-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f27-degraded-form">
        <label><input type="checkbox" name="enabled"> Pause SCIM sync mutations in degraded mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f27-list-heading">
      <h2 id="f27-list-heading">Configured SSO Providers</h2>
      <ul id="f27-provider-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f27-state");
      const listEl = document.getElementById("f27-provider-list");
      const resultEl = document.getElementById("f27-sync-result");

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
          const data = await apiFetch("/providers");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = data.degraded_mode ? "degraded" : "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.provider_name + " (" + item.protocol.toUpperCase() + ", v" + item.version + ", " + item.status + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Provider";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/providers/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f27-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/providers", {{
          method: "POST",
          body: JSON.stringify({{
            provider_name: String(fd.get("provider_name")),
            protocol: String(fd.get("protocol")),
            issuer_url: String(fd.get("issuer_url")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f27-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const providerId = String(fd.get("provider_id"));
        await apiFetch("/providers/" + encodeURIComponent(providerId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f27-sync-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const providerId = String(fd.get("provider_id"));
        const out = await apiFetch("/providers/" + encodeURIComponent(providerId) + "/scim-sync", {{
          method: "POST",
          body: JSON.stringify({{
            scim_group: String(fd.get("scim_group")),
            rebac_relation: String(fd.get("rebac_relation")),
            member_count: Number(fd.get("member_count")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f27-degraded-form").addEventListener("submit", async (e) => {{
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
