"""Interactive accessible HTML/JS CRUD console for R27-F55 Sub-Second Live Captions Data-Channel."""

from __future__ import annotations

import html


def render_live_captions_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/Update(PATCH)/Delete/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F55 — Sub-Second Live Captions Data-Channel</title>
</head>
<body>
  <main aria-label="R27-F55 Sub-Second Live Captions Data-Channel Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F55: Sub-Second Live Captions Data-Channel</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f55-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f55-create-heading">
      <h2 id="f55-create-heading">Create Live Captions SCTP Channel</h2>
      <form id="f55-create-form">
        <label>Channel Name <input name="channel_name" required maxlength="128" placeholder="wcag-en-room-01"></label>
        <label>Language Code <input name="language_code" required value="en-US" maxlength="32"></label>
        <label><input type="checkbox" name="sctp_ordered" checked> Ordered Reliable SCTP</label>
        <label><input type="checkbox" name="transcript_opt_in"> Opt-In Transcript Log</label>
        <button type="submit">Create Channel</button>
      </form>
    </section>

    <section aria-labelledby="f55-update-heading">
      <h2 id="f55-update-heading">Update Captions Channel (PATCH)</h2>
      <form id="f55-update-form">
        <label>Channel ID <input name="channel_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Channel</button>
      </form>
    </section>

    <section aria-labelledby="f55-emit-heading">
      <h2 id="f55-emit-heading">Emit Sub-Second Caption Frame</h2>
      <form id="f55-emit-form">
        <label>Channel ID <input name="channel_id" required></label>
        <label>Speaker Label <input name="speaker_label" required value="Agent"></label>
        <label>Caption Text <input name="caption_text" required placeholder="Welcome to Live Call support."></label>
        <button type="submit">Emit Caption</button>
      </form>
      <pre id="f55-emit-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f55-degraded-heading">
      <h2 id="f55-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f55-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable compact plain-text reliable SCTP mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f55-list-heading">
      <h2 id="f55-list-heading">Configured Live Caption Channels</h2>
      <ul id="f55-channel-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f55-state");
      const listEl = document.getElementById("f55-channel-list");
      const resultEl = document.getElementById("f55-emit-result");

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
          const data = await apiFetch("/channels");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.channel_name + " (" + item.language_code + ", wcag=" + item.wcag_profile + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Channel";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/channels/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f55-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/channels", {{
          method: "POST",
          body: JSON.stringify({{
            channel_name: String(fd.get("channel_name")),
            language_code: String(fd.get("language_code")),
            sctp_ordered: fd.get("sctp_ordered") === "on",
            transcript_opt_in: fd.get("transcript_opt_in") === "on",
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f55-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const channelId = String(fd.get("channel_id"));
        await apiFetch("/channels/" + encodeURIComponent(channelId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f55-emit-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const channelId = String(fd.get("channel_id"));
        const out = await apiFetch("/channels/" + encodeURIComponent(channelId) + "/captions", {{
          method: "POST",
          body: JSON.stringify({{
            speaker_label: String(fd.get("speaker_label")),
            caption_text: String(fd.get("caption_text")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f55-degraded-form").addEventListener("submit", async (e) => {{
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
