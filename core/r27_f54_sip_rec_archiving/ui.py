"""Interactive accessible HTML/JS CRUD console for R27-F54 Encrypted SIP-REC Compliance Archiving."""

from __future__ import annotations

import html


def render_sip_rec_archiving_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/Update(PATCH)/Delete/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F54 — Encrypted SIP-REC Compliance Archiving</title>
</head>
<body>
  <main aria-label="R27-F54 Encrypted SIP-REC Compliance Archiving Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F54: Encrypted SIP-REC Compliance Archiving</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f54-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f54-create-heading">
      <h2 id="f54-create-heading">Create SIP-REC WORM Archive</h2>
      <form id="f54-create-form">
        <label>Archive Name <input name="archive_name" required maxlength="128" placeholder="mifid-eu-desk-01"></label>
        <label>Compliance Regime
          <select name="compliance_regime">
            <option value="mifid_ii">mifid_ii</option>
            <option value="finra">finra</option>
            <option value="hipaa">hipaa</option>
          </select>
        </label>
        <label>Retention Days <input name="retention_days" type="number" value="2555" min="1"></label>
        <label>E2EE Key ID <input name="e2ee_key_id" required value="r08-kms-key-01"></label>
        <label><input type="checkbox" name="worm_locked" checked> WORM Retention Lock</label>
        <button type="submit">Create Archive</button>
      </form>
    </section>

    <section aria-labelledby="f54-update-heading">
      <h2 id="f54-update-heading">Update SIP-REC Archive (PATCH)</h2>
      <form id="f54-update-form">
        <label>Archive ID <input name="archive_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Archive</button>
      </form>
    </section>

    <section aria-labelledby="f54-capture-heading">
      <h2 id="f54-capture-heading">Record Encrypted SIP-REC Capture</h2>
      <form id="f54-capture-form">
        <label>Archive ID <input name="archive_id" required></label>
        <label>SIP-REC Session ID <input name="sip_rec_session_id" required placeholder="siprec-9001"></label>
        <label><input type="checkbox" name="e2ee_encrypted" checked> R08 E2EE Encrypted</label>
        <button type="submit">Capture Call</button>
      </form>
      <pre id="f54-capture-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f54-degraded-heading">
      <h2 id="f54-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f54-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable local encrypted spool fallback</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f54-list-heading">
      <h2 id="f54-list-heading">Configured SIP-REC Archives</h2>
      <ul id="f54-archive-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f54-state");
      const listEl = document.getElementById("f54-archive-list");
      const resultEl = document.getElementById("f54-capture-result");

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
          const data = await apiFetch("/archives");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.archive_name + " (" + item.compliance_regime + ", worm=" + item.worm_locked + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Archive";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/archives/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f54-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/archives", {{
          method: "POST",
          body: JSON.stringify({{
            archive_name: String(fd.get("archive_name")),
            compliance_regime: String(fd.get("compliance_regime")),
            retention_days: Number(fd.get("retention_days")),
            e2ee_key_id: String(fd.get("e2ee_key_id")),
            worm_locked: fd.get("worm_locked") === "on",
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f54-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const archiveId = String(fd.get("archive_id"));
        await apiFetch("/archives/" + encodeURIComponent(archiveId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f54-capture-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const archiveId = String(fd.get("archive_id"));
        const out = await apiFetch("/archives/" + encodeURIComponent(archiveId) + "/capture", {{
          method: "POST",
          body: JSON.stringify({{
            sip_rec_session_id: String(fd.get("sip_rec_session_id")),
            e2ee_encrypted: fd.get("e2ee_encrypted") === "on",
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f54-degraded-form").addEventListener("submit", async (e) => {{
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
