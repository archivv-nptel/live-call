"""Interactive accessible HTML/JS CRUD console for R27-F57 Programmable SIP Header & Context Inject."""

from __future__ import annotations

import html


def render_sip_header_inject_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/Update(PATCH)/Delete/Inject/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F57 — Programmable SIP Header &amp; Context Inject</title>
</head>
<body>
  <main aria-label="R27-F57 Programmable SIP Header and Context Inject Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F57: Programmable SIP Header &amp; Context Inject</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f57-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f57-create-heading">
      <h2 id="f57-create-heading">Create SIP Header Injection Rule</h2>
      <form id="f57-create-form">
        <label>Rule Name <input name="rule_name" required maxlength="128" placeholder="genesys-handoff-rule"></label>
        <label>PBX Vendor <input name="pbx_vendor" required maxlength="64" value="genesys"></label>
        <label>Allowlist (comma-separated) <input name="allowlist" value="X-Sonora-Context, User-to-User"></label>
        <button type="submit">Create Rule</button>
      </form>
    </section>

    <section aria-labelledby="f57-update-heading">
      <h2 id="f57-update-heading">Update SIP Header Rule (PATCH)</h2>
      <form id="f57-update-form">
        <label>Rule ID <input name="rule_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="disabled">disabled</option>
          </select>
        </label>
        <button type="submit">Update Rule</button>
      </form>
    </section>

    <section aria-labelledby="f57-inject-heading">
      <h2 id="f57-inject-heading">Inject SIP Headers &amp; Context</h2>
      <form id="f57-inject-form">
        <label>Rule ID <input name="rule_id" required></label>
        <label>User-to-User Value <input name="uui_value" placeholder="ctx-abc-123"></label>
        <label>Headers JSON <input name="headers_json" value='{{"X-Sonora-Context": "tier-1"}}'></label>
        <button type="submit">Inject Headers</button>
      </form>
      <pre id="f57-inject-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f57-degraded-heading">
      <h2 id="f57-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f57-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable uui_ani_only fallback</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f57-list-heading">
      <h2 id="f57-list-heading">Configured SIP Header Rules</h2>
      <ul id="f57-rule-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f57-state");
      const listEl = document.getElementById("f57-rule-list");
      const resultEl = document.getElementById("f57-inject-result");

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
          const data = await apiFetch("/rules");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.rule_name + " (" + item.pbx_vendor + ", " + item.status + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Rule";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/rules/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f57-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const allowlist = String(fd.get("allowlist") || "")
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        await apiFetch("/rules", {{
          method: "POST",
          body: JSON.stringify({{
            rule_name: String(fd.get("rule_name")),
            pbx_vendor: String(fd.get("pbx_vendor")),
            allowlist: allowlist,
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f57-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const ruleId = String(fd.get("rule_id"));
        await apiFetch("/rules/" + encodeURIComponent(ruleId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f57-inject-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const ruleId = String(fd.get("rule_id"));
        const headersObj = JSON.parse(String(fd.get("headers_json") || "{{}}"));
        const out = await apiFetch("/rules/" + encodeURIComponent(ruleId) + "/inject", {{
          method: "POST",
          body: JSON.stringify({{
            uui_value: String(fd.get("uui_value") || ""),
            headers: headersObj,
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f57-degraded-form").addEventListener("submit", async (e) => {{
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
