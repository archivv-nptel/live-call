"""Interactive accessible HTML/JS CRUD console for R27-F73 Instant Web-Widget Click-to-Call Embed."""

from __future__ import annotations

import html


def render_web_widget_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/PATCH/DELETE/Session/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F73 — Instant Web-Widget Click-to-Call Embed</title>
</head>
<body>
  <main aria-label="R27-F73 Instant Web-Widget Click-to-Call Embed Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F73: Instant Web-Widget Click-to-Call Embed</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f73-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f73-create-heading">
      <h2 id="f73-create-heading">Create Click-to-Call Widget Embed</h2>
      <form id="f73-create-form">
        <label>Widget Name <input name="name" required maxlength="128" placeholder="Pricing Page Call Widget"></label>
        <label>Allowed Origin <input name="allowed_origin" value="https://app.example.com" required maxlength="256"></label>
        <label>Target Room URI <input name="target_room_uri" value="sip:ai-concierge@livecall.local" required maxlength="256"></label>
        <label>Bundle Size (KB) <input name="bundle_size_kb" type="number" step="0.1" min="0.1" max="15.0" value="11.4" required></label>
        <label>Click-to-Talk (ms) <input name="click_to_talk_ms" type="number" step="1" min="0" value="280" required></label>
        <label><input type="checkbox" name="mic_permission_granted" checked> Mic permission granted</label>
        <button type="submit">Create Widget</button>
      </form>
    </section>

    <section aria-labelledby="f73-update-heading">
      <h2 id="f73-update-heading">Update Widget Embed (PATCH)</h2>
      <form id="f73-update-form">
        <label>Widget ID <input name="widget_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Widget Name <input name="name" maxlength="128"></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="suspended">suspended</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Widget</button>
      </form>
    </section>

    <section aria-labelledby="f73-session-heading">
      <h2 id="f73-session-heading">Verify Origin Token &amp; Mint Session</h2>
      <form id="f73-session-form">
        <label>Widget ID <input name="widget_id" required></label>
        <label>Request Origin <input name="request_origin" value="https://app.example.com" required></label>
        <label>Origin Token Signature <input name="origin_token_signature" required autocomplete="off"></label>
        <button type="submit">Mint Session</button>
      </form>
      <pre id="f73-session-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f73-degraded-heading">
      <h2 id="f73-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f73-degraded-form">
        <label><input type="checkbox" name="enabled"> Switch effective mode to callback_form_only</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f73-list-heading">
      <h2 id="f73-list-heading">Registered Web-Widget Embeds</h2>
      <ul id="f73-widget-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f73-state");
      const listEl = document.getElementById("f73-widget-list");
      const resultEl = document.getElementById("f73-session-result");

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
          const data = await apiFetch("/widgets");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = data.degraded_mode ? "degraded" : "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.name + " (" + item.allowed_origin + ", " + item.bundle_size_kb + "KB, " + item.effective_mode + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Widget";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/widgets/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f73-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/widgets", {{
          method: "POST",
          body: JSON.stringify({{
            name: String(fd.get("name")),
            allowed_origin: String(fd.get("allowed_origin")),
            target_room_uri: String(fd.get("target_room_uri")),
            bundle_size_kb: Number(fd.get("bundle_size_kb")),
            click_to_talk_ms: Number(fd.get("click_to_talk_ms")),
            mic_permission_granted: fd.get("mic_permission_granted") === "on",
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f73-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const widgetId = String(fd.get("widget_id"));
        const payload = {{
          expected_version: Number(fd.get("expected_version")),
          status: String(fd.get("status")),
        }};
        const name = String(fd.get("name") || "");
        if (name) {{
          payload.name = name;
        }}
        await apiFetch("/widgets/" + encodeURIComponent(widgetId), {{
          method: "PATCH",
          body: JSON.stringify(payload),
        }});
        await refresh();
      }});

      document.getElementById("f73-session-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const widgetId = String(fd.get("widget_id"));
        const out = await apiFetch("/widgets/" + encodeURIComponent(widgetId) + "/sessions", {{
          method: "POST",
          body: JSON.stringify({{
            request_origin: String(fd.get("request_origin")),
            origin_token_signature: String(fd.get("origin_token_signature")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f73-degraded-form").addEventListener("submit", async (e) => {{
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
