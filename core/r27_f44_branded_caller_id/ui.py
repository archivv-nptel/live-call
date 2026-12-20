"""Interactive accessible HTML/JS CRUD console for R27-F44 Branded Caller-ID & CNAM."""

from __future__ import annotations

import html


def render_branded_caller_id_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F44 — Branded Caller-ID &amp; CNAM Attestation</title>
</head>
<body>
  <main aria-label="R27-F44 Branded Caller-ID Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F44: Branded Caller-ID &amp; CNAM Attestation</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f44-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f44-create-heading">
      <h2 id="f44-create-heading">Register Branded Caller-ID Profile</h2>
      <form id="f44-create-form">
        <label>Caller E.164 <input name="caller_e164" required placeholder="+14155550199"></label>
        <label>Brand Display Name <input name="brand_display_name" required maxlength="32" placeholder="Sonora Support"></label>
        <label>Attestation
          <select name="attestation_level">
            <option value="A">A (Full Attestation)</option>
            <option value="B">B (Partial)</option>
            <option value="C">C (Gateway)</option>
          </select>
        </label>
        <button type="submit">Register Caller-ID</button>
      </form>
    </section>

    <section aria-labelledby="f44-update-heading">
      <h2 id="f44-update-heading">Update Branded Caller-ID Profile</h2>
      <form id="f44-update-form">
        <label>Profile ID <input name="profile_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Profile</button>
      </form>
    </section>

    <section aria-labelledby="f44-attest-heading">
      <h2 id="f44-attest-heading">Sign STIR/SHAKEN PASSporT + RCD</h2>
      <form id="f44-attest-form">
        <label>Profile ID <input name="profile_id" required></label>
        <label>Callee E.164 <input name="callee_e164" required placeholder="+14155550100"></label>
        <button type="submit">Mint PASSporT</button>
      </form>
      <pre id="f44-attest-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f44-degraded-heading">
      <h2 id="f44-degraded-heading">Tenant Degraded Mode (Multi-Carrier Fallback)</h2>
      <form id="f44-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable backup carrier fallback route</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f44-list-heading">
      <h2 id="f44-list-heading">Registered Caller-ID Profiles</h2>
      <ul id="f44-profile-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f44-state");
      const listEl = document.getElementById("f44-profile-list");
      const resultEl = document.getElementById("f44-attest-result");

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
          const data = await apiFetch("/profiles");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.caller_e164 + " (" + item.brand_display_name + ", Level " + item.attestation_level + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/profiles/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f44-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/profiles", {{
          method: "POST",
          body: JSON.stringify({{
            caller_e164: String(fd.get("caller_e164")),
            brand_display_name: String(fd.get("brand_display_name")),
            attestation_level: String(fd.get("attestation_level")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f44-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const profileId = String(fd.get("profile_id"));
        await apiFetch("/profiles/" + encodeURIComponent(profileId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f44-attest-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const profileId = String(fd.get("profile_id"));
        const out = await apiFetch("/profiles/" + encodeURIComponent(profileId) + "/attest", {{
          method: "POST",
          body: JSON.stringify({{ callee_e164: String(fd.get("callee_e164")) }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f44-degraded-form").addEventListener("submit", async (e) => {{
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
