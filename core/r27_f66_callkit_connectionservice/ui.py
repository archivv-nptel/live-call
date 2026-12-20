"""Interactive accessible HTML/JS CRUD console for R27-F66 Cross-Platform CallKit & ConnectionService."""

from __future__ import annotations

import html


def render_callkit_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/PATCH/DELETE/Wake/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F66 — Cross-Platform CallKit &amp; ConnectionService</title>
</head>
<body>
  <main aria-label="R27-F66 Cross-Platform CallKit and ConnectionService Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F66: Cross-Platform CallKit &amp; ConnectionService</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f66-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f66-create-heading">
      <h2 id="f66-create-heading">Register Device Binding</h2>
      <form id="f66-create-form">
        <label>User ID <input name="user_id" required maxlength="128" placeholder="user-123"></label>
        <label>Platform
          <select name="platform">
            <option value="ios_callkit">ios_callkit</option>
            <option value="android_connectionservice">android_connectionservice</option>
          </select>
        </label>
        <label>Push Transport
          <select name="push_transport">
            <option value="voip_apns_high_prio">voip_apns_high_prio</option>
            <option value="fcm_high_prio">fcm_high_prio</option>
          </select>
        </label>
        <label>Push Token <input name="push_token" type="password" required minlength="16" maxlength="512" autocomplete="off" placeholder="device push token (hashed server-side)"></label>
        <label>Device Label <input name="device_label" maxlength="128" placeholder="iPhone 15 Pro"></label>
        <label><input type="checkbox" name="lock_screen_enabled" checked> Lock-screen wake enabled</label>
        <button type="submit">Create Binding</button>
      </form>
    </section>

    <section aria-labelledby="f66-update-heading">
      <h2 id="f66-update-heading">Update Device Binding (PATCH)</h2>
      <form id="f66-update-form">
        <label>Binding ID <input name="binding_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Device Label <input name="device_label" maxlength="128"></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="suspended">suspended</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Binding</button>
      </form>
    </section>

    <section aria-labelledby="f66-wake-heading">
      <h2 id="f66-wake-heading">Dispatch Background Wake</h2>
      <form id="f66-wake-form">
        <label>Binding ID <input name="binding_id" required></label>
        <label>Call ID <input name="call_id" required placeholder="call-123"></label>
        <label>Caller Display <input name="caller_display" value="Incoming Call" maxlength="128"></label>
        <button type="submit">Dispatch Wake</button>
      </form>
      <pre id="f66-wake-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f66-degraded-heading">
      <h2 id="f66-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f66-degraded-form">
        <label><input type="checkbox" name="enabled"> Switch wake transport to sms_push_fallback</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f66-list-heading">
      <h2 id="f66-list-heading">Registered Device Bindings</h2>
      <ul id="f66-binding-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f66-state");
      const listEl = document.getElementById("f66-binding-list");
      const resultEl = document.getElementById("f66-wake-result");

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
          const data = await apiFetch("/bindings");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.platform + " (" + item.push_transport + ", sha256=" + item.token_sha256.slice(0, 12) + "..., v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Binding";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/bindings/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f66-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/bindings", {{
          method: "POST",
          body: JSON.stringify({{
            user_id: String(fd.get("user_id")),
            platform: String(fd.get("platform")),
            push_transport: String(fd.get("push_transport")),
            push_token: String(fd.get("push_token")),
            device_label: String(fd.get("device_label") || ""),
            lock_screen_enabled: fd.get("lock_screen_enabled") === "on",
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f66-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const bindingId = String(fd.get("binding_id"));
        const payload = {{
          expected_version: Number(fd.get("expected_version")),
          status: String(fd.get("status")),
        }};
        const label = String(fd.get("device_label") || "");
        if (label) {{
          payload.device_label = label;
        }}
        await apiFetch("/bindings/" + encodeURIComponent(bindingId), {{
          method: "PATCH",
          body: JSON.stringify(payload),
        }});
        await refresh();
      }});

      document.getElementById("f66-wake-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const bindingId = String(fd.get("binding_id"));
        const out = await apiFetch("/bindings/" + encodeURIComponent(bindingId) + "/wake", {{
          method: "POST",
          body: JSON.stringify({{
            call_id: String(fd.get("call_id")),
            caller_display: String(fd.get("caller_display") || "Incoming Call"),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f66-degraded-form").addEventListener("submit", async (e) => {{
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
