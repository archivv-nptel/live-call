"""Interactive accessible HTML/JS CRUD console for R27-F29 Multilingual TTS & Voice Mode."""

from __future__ import annotations

import html


def render_multilingual_tts_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F29 — Multilingual TTS &amp; Voice Command Mode</title>
</head>
<body>
  <main aria-label="R27-F29 Multilingual TTS Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F29: R02 Multilingual TTS &amp; R10 Voice Command Mode</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f29-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f29-create-heading">
      <h2 id="f29-create-heading">Create Audio Media Session</h2>
      <form id="f29-create-form">
        <label>Session Name <input name="session_name" required maxlength="128" placeholder="support-es-mx"></label>
        <label>Locale Code <input name="locale_code" required maxlength="16" value="en-US"></label>
        <label>Codec
          <select name="codec">
            <option value="opus">opus</option>
            <option value="pcm16">pcm16</option>
          </select>
        </label>
        <label>VAD Threshold (ms) <input name="vad_threshold_ms" type="number" value="180" min="50" max="1000"></label>
        <button type="submit">Create Session</button>
      </form>
    </section>

    <section aria-labelledby="f29-update-heading">
      <h2 id="f29-update-heading">Update Audio Media Session</h2>
      <form id="f29-update-form">
        <label>Session ID <input name="session_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Session</button>
      </form>
    </section>

    <section aria-labelledby="f29-synth-heading">
      <h2 id="f29-synth-heading">Synthesize &amp; Route Voice Command</h2>
      <form id="f29-synth-form">
        <label>Session ID <input name="session_id" required></label>
        <label>Utterance <input name="utterance_text" required maxlength="2000" value="transfer to billing"></label>
        <button type="submit">Synthesize</button>
      </form>
      <pre id="f29-synth-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f29-degraded-heading">
      <h2 id="f29-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f29-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded text-only fallback mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f29-list-heading">
      <h2 id="f29-list-heading">Active Audio Media Sessions</h2>
      <ul id="f29-session-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f29-state");
      const listEl = document.getElementById("f29-session-list");
      const resultEl = document.getElementById("f29-synth-result");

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
          const data = await apiFetch("/sessions");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.session_name + " (" + item.locale_code + "/" + item.codec + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/sessions/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f29-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/sessions", {{
          method: "POST",
          body: JSON.stringify({{
            session_name: String(fd.get("session_name")),
            locale_code: String(fd.get("locale_code")),
            codec: String(fd.get("codec")),
            vad_threshold_ms: Number(fd.get("vad_threshold_ms")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f29-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const sessionId = String(fd.get("session_id"));
        await apiFetch("/sessions/" + encodeURIComponent(sessionId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f29-synth-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const sessionId = String(fd.get("session_id"));
        const out = await apiFetch("/sessions/" + encodeURIComponent(sessionId) + "/commands", {{
          method: "POST",
          body: JSON.stringify({{ utterance_text: String(fd.get("utterance_text")) }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f29-degraded-form").addEventListener("submit", async (e) => {{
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
