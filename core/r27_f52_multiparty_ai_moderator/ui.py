"""Interactive accessible HTML/JS CRUD console for R27-F52 Multi-Party AI Moderator & Breakout SFU."""

from __future__ import annotations

import html


def render_multiparty_moderator_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F52 — Multi-Party AI Moderator &amp; Breakout SFU</title>
</head>
<body>
  <main aria-label="R27-F52 Multi-Party AI Moderator Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F52: Multi-Party AI Moderator &amp; Breakout SFU</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f52-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f52-create-heading">
      <h2 id="f52-create-heading">Create Moderator Room</h2>
      <form id="f52-create-form">
        <label>Room Name <input name="room_name" required maxlength="128" placeholder="breakout-alpha"></label>
        <label>Max Active Talkers <input name="max_active_talkers" type="number" value="10" min="1" max="10" required></label>
        <label><input type="checkbox" name="spatial_mux_enabled" checked> Spatial Mux Enabled</label>
        <button type="submit">Create Room</button>
      </form>
    </section>

    <section aria-labelledby="f52-update-heading">
      <h2 id="f52-update-heading">Update Moderator Room</h2>
      <form id="f52-update-form">
        <label>Room ID <input name="room_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Max Active Talkers <input name="max_active_talkers" type="number" min="1" max="10"></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Room</button>
      </form>
    </section>

    <section aria-labelledby="f52-moderate-heading">
      <h2 id="f52-moderate-heading">Moderate Speaker Turn</h2>
      <form id="f52-moderate-form">
        <label>Room ID <input name="room_id" required></label>
        <label>Speaker ID <input name="speaker_id" required placeholder="spk-101"></label>
        <label>Overlapping Talkers <input name="overlapping_talkers" type="number" value="1" min="1" max="100" required></label>
        <label><input type="checkbox" name="acl_allowed" checked> Participant ACL Allowed</label>
        <button type="submit">Moderate Turn</button>
      </form>
      <pre id="f52-moderate-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f52-degraded-heading">
      <h2 id="f52-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f52-degraded-form">
        <label><input type="checkbox" name="enabled"> Force strict single-speaker lock</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f52-list-heading">
      <h2 id="f52-list-heading">Configured Moderator Rooms</h2>
      <ul id="f52-room-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f52-state");
      const listEl = document.getElementById("f52-room-list");
      const resultEl = document.getElementById("f52-moderate-result");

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
          const data = await apiFetch("/rooms");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.room_name + " (max_talkers=" + item.max_active_talkers + ", spatial_mux=" + item.spatial_mux_enabled + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Room";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/rooms/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f52-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/rooms", {{
          method: "POST",
          body: JSON.stringify({{
            room_name: String(fd.get("room_name")),
            max_active_talkers: Number(fd.get("max_active_talkers")),
            spatial_mux_enabled: fd.get("spatial_mux_enabled") === "on",
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f52-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const roomId = String(fd.get("room_id"));
        const body = {{
          expected_version: Number(fd.get("expected_version")),
          status: String(fd.get("status")),
        }};
        const maxTalkersRaw = fd.get("max_active_talkers");
        if (maxTalkersRaw) {{
          body.max_active_talkers = Number(maxTalkersRaw);
        }}
        await apiFetch("/rooms/" + encodeURIComponent(roomId), {{
          method: "PATCH",
          body: JSON.stringify(body),
        }});
        await refresh();
      }});

      document.getElementById("f52-moderate-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const roomId = String(fd.get("room_id"));
        const out = await apiFetch("/rooms/" + encodeURIComponent(roomId) + "/moderate", {{
          method: "POST",
          body: JSON.stringify({{
            speaker_id: String(fd.get("speaker_id")),
            overlapping_talkers: Number(fd.get("overlapping_talkers")),
            acl_allowed: fd.get("acl_allowed") === "on",
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f52-degraded-form").addEventListener("submit", async (e) => {{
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
