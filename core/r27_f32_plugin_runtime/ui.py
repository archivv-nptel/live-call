"""Interactive accessible HTML/JS CRUD console for R27-F32 Sandboxed Plugin & Marketplace Hook Runtime."""

from __future__ import annotations

import html


def render_plugin_runtime_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F32 — Sandboxed Plugin &amp; Marketplace Hook Runtime</title>
</head>
<body>
  <main aria-label="R27-F32 Plugin Runtime Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F32: Sandboxed Plugin &amp; Marketplace Hook Runtime</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f32-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f32-install-heading">
      <h2 id="f32-install-heading">Install Extension</h2>
      <form id="f32-install-form">
        <label>Plugin Slug <input name="plugin_slug" required maxlength="128" placeholder="crm-sync"></label>
        <label>Hook Event <input name="hook_event" required maxlength="128" value="call.ended"></label>
        <label>Capabilities (comma-separated) <input name="capabilities" required value="read_transcript,tag_call"></label>
        <button type="submit">Install Extension</button>
      </form>
    </section>

    <section aria-labelledby="f32-update-heading">
      <h2 id="f32-update-heading">Update Extension</h2>
      <form id="f32-update-form">
        <label>Extension ID <input name="extension_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Extension</button>
      </form>
    </section>

    <section aria-labelledby="f32-invoke-heading">
      <h2 id="f32-invoke-heading">Invoke Sandboxed Hook</h2>
      <form id="f32-invoke-form">
        <label>Extension ID <input name="extension_id" required></label>
        <label>Requested Capability <input name="requested_capability" required value="read_transcript"></label>
        <label>Payload (JSON) <textarea name="payload_json" required>{{}}</textarea></label>
        <button type="submit">Invoke Hook</button>
      </form>
      <pre id="f32-invoke-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f32-degraded-heading">
      <h2 id="f32-degraded-heading">Tenant Sandbox Degraded Mode</h2>
      <form id="f32-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded mode (blocks third-party hook execution)</label>
        <button type="submit">Toggle Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f32-uninstall-heading">
      <h2 id="f32-uninstall-heading">Uninstall Extension</h2>
      <form id="f32-uninstall-form">
        <label>Extension ID <input name="extension_id" required></label>
        <button type="submit">Uninstall Extension</button>
      </form>
    </section>

    <section aria-labelledby="f32-list-heading">
      <h2 id="f32-list-heading">Installed Extensions</h2>
      <ul id="f32-ext-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f32-state");
      const listEl = document.getElementById("f32-ext-list");
      const resultEl = document.getElementById("f32-invoke-result");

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
          const data = await apiFetch("/extensions");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = data.degraded_mode ? "degraded" : "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            const caps = Array.isArray(item.capabilities) ? item.capabilities.join(", ") : "";
            li.textContent = item.id + " — " + item.plugin_slug + " [" + item.hook_event + "] caps=(" + caps + ") v" + item.version + " ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Uninstall";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/extensions/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f32-install-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const caps = String(fd.get("capabilities"))
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        await apiFetch("/extensions", {{
          method: "POST",
          body: JSON.stringify({{
            plugin_slug: String(fd.get("plugin_slug")),
            hook_event: String(fd.get("hook_event")),
            capabilities: caps,
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f32-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const extId = String(fd.get("extension_id"));
        await apiFetch("/extensions/" + encodeURIComponent(extId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f32-invoke-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const extId = String(fd.get("extension_id"));
        let payloadObj = {{}};
        try {{
          payloadObj = JSON.parse(String(fd.get("payload_json") || "{{}}"));
        }} catch (_err) {{
          resultEl.textContent = "Invalid JSON payload";
          return;
        }}
        try {{
          const out = await apiFetch("/extensions/" + encodeURIComponent(extId) + "/invoke", {{
            method: "POST",
            body: JSON.stringify({{
              requested_capability: String(fd.get("requested_capability")),
              payload: payloadObj,
            }}),
          }});
          resultEl.textContent = JSON.stringify(out, null, 2);
        }} catch (err) {{
          resultEl.textContent = String(err);
        }}
      }});

      document.getElementById("f32-degraded-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/degraded-mode", {{
          method: "POST",
          body: JSON.stringify({{ enabled: fd.get("enabled") === "on" }}),
        }});
        await refresh();
      }});

      document.getElementById("f32-uninstall-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const extId = String(fd.get("extension_id"));
        await apiFetch("/extensions/" + encodeURIComponent(extId), {{ method: "DELETE" }});
        e.target.reset();
        await refresh();
      }});

      refresh();
    }})();
  </script>
</body>
</html>
"""
