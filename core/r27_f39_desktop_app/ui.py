"""Interactive accessible HTML/JS CRUD console for R27-F39 Standalone Desktop Application."""

from __future__ import annotations

import html


def render_desktop_app_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F39 — Standalone Desktop Application</title>
</head>
<body>
  <main aria-label="R27-F39 Standalone Desktop Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F39: Standalone Desktop Application (Tauri 2 SIP Workbench)</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f39-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f39-create-heading">
      <h2 id="f39-create-heading">Register Native Desktop Profile</h2>
      <form id="f39-create-form">
        <label>Device Name <input name="device_name" required maxlength="128" placeholder="studio-macbook-pro"></label>
        <label>OS Platform
          <select name="os_platform">
            <option value="macos">macOS (CoreAudio)</option>
            <option value="windows">Windows (ASIO)</option>
            <option value="linux">Linux (PipeWire)</option>
          </select>
        </label>
        <label>Audio Driver <input name="audio_driver" required value="CoreAudio"></label>
        <label><input type="checkbox" name="air_gapped"> Air-gapped local-only mode</label>
        <button type="submit">Register Profile</button>
      </form>
    </section>

    <section aria-labelledby="f39-update-heading">
      <h2 id="f39-update-heading">Update Native Desktop Profile</h2>
      <form id="f39-update-form">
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

    <section aria-labelledby="f39-reconcile-heading">
      <h2 id="f39-reconcile-heading">Reconcile Local SQLite Delta</h2>
      <form id="f39-reconcile-form">
        <label>Profile ID <input name="profile_id" required></label>
        <label>Base Revision <input name="base_revision" type="number" value="0" min="0"></label>
        <button type="submit">Reconcile Delta</button>
      </form>
      <pre id="f39-reconcile-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f39-degraded-heading">
      <h2 id="f39-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f39-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded local-airgap fallback mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f39-list-heading">
      <h2 id="f39-list-heading">Registered Desktop Workbenches</h2>
      <ul id="f39-profile-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f39-state");
      const listEl = document.getElementById("f39-profile-list");
      const resultEl = document.getElementById("f39-reconcile-result");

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
            li.textContent = item.id + " — " + item.device_name + " (" + item.os_platform + "/" + item.audio_driver + ", rev=" + item.sync_revision + ", v" + item.version + ") ";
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

      document.getElementById("f39-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/profiles", {{
          method: "POST",
          body: JSON.stringify({{
            device_name: String(fd.get("device_name")),
            os_platform: String(fd.get("os_platform")),
            audio_driver: String(fd.get("audio_driver")),
            air_gapped: fd.get("air_gapped") === "on",
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f39-update-form").addEventListener("submit", async (e) => {{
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
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f39-reconcile-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const profileId = String(fd.get("profile_id"));
        const out = await apiFetch("/profiles/" + encodeURIComponent(profileId) + "/reconcile", {{
          method: "POST",
          body: JSON.stringify({{
            base_revision: Number(fd.get("base_revision")),
            changes: {{ sip_hotkey: "Cmd+Shift+M" }},
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f39-degraded-form").addEventListener("submit", async (e) => {{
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
