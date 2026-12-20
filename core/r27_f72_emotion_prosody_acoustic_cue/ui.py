"""Interactive accessible HTML/JS CRUD console for R27-F72 Real-Time Emotion & Prosody Acoustic Cue."""

from __future__ import annotations

import html


def render_prosody_cue_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/PATCH/DELETE/Cue/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F72 — Real-Time Emotion &amp; Prosody Acoustic Cue</title>
</head>
<body>
  <main aria-label="R27-F72 Real-Time Emotion and Prosody Acoustic Cue Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F72: Real-Time Emotion &amp; Prosody Acoustic Cue</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f72-state" role="status" aria-live="polite" aria-busy="true">loading</span> | Mode: <span id="f72-mode" aria-live="polite">adaptive_prosody_soft_cue</span></p>
      <p>Advisory-only soft cues (SLA &lt; 80ms). Raw audio samples are digested in RAM and never persisted.</p>
    </header>

    <section aria-labelledby="f72-create-heading">
      <h2 id="f72-create-heading">Create Prosody Cue Session</h2>
      <form id="f72-create-form">
        <label>Session Name <input name="name" required maxlength="160" placeholder="Support Queue Prosody"></label>
        <label>Call Session ID <input name="call_session_id" value="call-default" maxlength="128"></label>
        <label>Pitch (Hz) <input name="pitch_hz" type="number" step="0.1" min="50" max="600" value="185.0"></label>
        <label>Energy (dBFS) <input name="energy_dbfs" type="number" step="0.1" min="-96" max="0" value="-18.0"></label>
        <label>Speaking Rate (WPM) <input name="speaking_rate_wpm" type="number" min="40" max="350" value="145"></label>
        <label>Signal Latency (ms) <input name="signal_latency_ms" type="number" step="0.1" min="0" max="10000" value="32.5"></label>
        <label>Ephemeral Raw Audio Sample (optional, hashed in RAM only) <input name="raw_audio_sample" type="password" autocomplete="off" placeholder="never stored"></label>
        <label><input type="checkbox" name="advisory_only" checked> Advisory-only soft cue (required)</label>
        <button type="submit">Create Session</button>
      </form>
    </section>

    <section aria-labelledby="f72-update-heading">
      <h2 id="f72-update-heading">Update Prosody Session (PATCH)</h2>
      <form id="f72-update-form">
        <label>Session ID <input name="session_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Name <input name="name" maxlength="160"></label>
        <label>Pitch (Hz) <input name="pitch_hz" type="number" step="0.1" min="50" max="600"></label>
        <label>Energy (dBFS) <input name="energy_dbfs" type="number" step="0.1" min="-96" max="0"></label>
        <label>Speaking Rate (WPM) <input name="speaking_rate_wpm" type="number" min="40" max="350"></label>
        <label>Signal Latency (ms) <input name="signal_latency_ms" type="number" step="0.1" min="0" max="10000"></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="paused">paused</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Session</button>
      </form>
    </section>

    <section aria-labelledby="f72-cue-heading">
      <h2 id="f72-cue-heading">Emit Real-Time Prosody Cue</h2>
      <form id="f72-cue-form">
        <label>Session ID <input name="session_id" required></label>
        <label>Pitch (Hz) <input name="pitch_hz" type="number" step="0.1" min="50" max="600" value="185.0"></label>
        <label>Energy (dBFS) <input name="energy_dbfs" type="number" step="0.1" min="-96" max="0" value="-18.0"></label>
        <label>Speaking Rate (WPM) <input name="speaking_rate_wpm" type="number" min="40" max="350" value="145"></label>
        <label>Signal Latency (ms) <input name="signal_latency_ms" type="number" step="0.1" min="0" max="10000" value="32.5"></label>
        <button type="submit">Emit Cue</button>
      </form>
      <pre id="f72-cue-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f72-degraded-heading">
      <h2 id="f72-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f72-degraded-form">
        <label><input type="checkbox" name="enabled"> Switch to neutral_advisory_passthrough</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f72-list-heading">
      <h2 id="f72-list-heading">Active Prosody Cue Sessions</h2>
      <div id="f72-error" role="alert" aria-live="assertive" hidden></div>
      <p id="f72-empty" hidden>No prosody cue sessions found.</p>
      <ul id="f72-session-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f72-state");
      const modeEl = document.getElementById("f72-mode");
      const errorEl = document.getElementById("f72-error");
      const emptyEl = document.getElementById("f72-empty");
      const listEl = document.getElementById("f72-session-list");
      const resultEl = document.getElementById("f72-cue-result");

      function setState(state, message) {{
        stateEl.textContent = state;
        stateEl.setAttribute("aria-busy", state === "loading" ? "true" : "false");
        if (state === "error" && message) {{
          errorEl.textContent = message;
          errorEl.hidden = false;
        }} else {{
          errorEl.textContent = "";
          errorEl.hidden = true;
        }}
      }}

      async function apiFetch(path, options = {{}}) {{
        const res = await fetch(apiBase + path, {{
          credentials: "same-origin",
          headers: {{ "Content-Type": "application/json", ...(options.headers || {{}}) }},
          ...options,
        }});
        if (!res.ok) {{
          const txt = await res.text();
          setState("error", txt || ("HTTP " + res.status));
          throw new Error(txt || ("HTTP " + res.status));
        }}
        return res.json();
      }}

      async function refresh() {{
        setState("loading");
        try {{
          const data = await apiFetch("/sessions");
          listEl.innerHTML = "";
          if (data.effective_mode) {{
            modeEl.textContent = data.effective_mode;
          }}
          if (!data.items || data.items.length === 0) {{
            emptyEl.hidden = false;
            setState(data.degraded_mode ? "degraded" : "empty");
            return;
          }}
          emptyEl.hidden = true;
          for (const item of data.items) {{
            const li = document.createElement("li");
            const digestPreview = item.ephemeral_frame_digest ? item.ephemeral_frame_digest.slice(0, 12) + "..." : "none";
            li.textContent = item.id + " — " + item.name + " (hint=" + item.tone_hint + ", latency=" + item.signal_latency_ms + "ms, sla_breached=" + item.sla_breached + ", digest=" + digestPreview + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Session";
            delBtn.setAttribute("aria-label", "DELETE " + item.id);
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/sessions/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
              await refresh();
            }});
            li.appendChild(delBtn);
            listEl.appendChild(li);
          }}
          setState(data.degraded_mode ? "degraded" : "active");
        }} catch (_err) {{
          if (stateEl.textContent !== "error") {{
            setState("error", "Failed to load prosody sessions.");
          }}
        }}
      }}

      document.getElementById("f72-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const payload = {{
          name: String(fd.get("name")),
          call_session_id: String(fd.get("call_session_id") || "call-default"),
          pitch_hz: Number(fd.get("pitch_hz") || 185.0),
          energy_dbfs: Number(fd.get("energy_dbfs") || -18.0),
          speaking_rate_wpm: Number(fd.get("speaking_rate_wpm") || 145),
          signal_latency_ms: Number(fd.get("signal_latency_ms") || 32.5),
          advisory_only: fd.get("advisory_only") === "on",
        }};
        const sample = String(fd.get("raw_audio_sample") || "");
        if (sample) {{
          payload.raw_audio_sample = sample;
        }}
        await apiFetch("/sessions", {{
          method: "POST",
          body: JSON.stringify(payload),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f72-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const sessionId = String(fd.get("session_id"));
        const payload = {{
          expected_version: Number(fd.get("expected_version")),
          status: String(fd.get("status")),
        }};
        for (const key of ["name"]) {{
          const val = String(fd.get(key) || "").trim();
          if (val) {{
            payload[key] = val;
          }}
        }}
        for (const key of ["pitch_hz", "energy_dbfs", "speaking_rate_wpm", "signal_latency_ms"]) {{
          const raw = String(fd.get(key) || "").trim();
          if (raw) {{
            payload[key] = Number(raw);
          }}
        }}
        await apiFetch("/sessions/" + encodeURIComponent(sessionId), {{
          method: "PATCH",
          body: JSON.stringify(payload),
        }});
        await refresh();
      }});

      document.getElementById("f72-cue-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const sessionId = String(fd.get("session_id"));
        const out = await apiFetch("/sessions/" + encodeURIComponent(sessionId) + "/cues", {{
          method: "POST",
          body: JSON.stringify({{
            pitch_hz: Number(fd.get("pitch_hz") || 185.0),
            energy_dbfs: Number(fd.get("energy_dbfs") || -18.0),
            speaking_rate_wpm: Number(fd.get("speaking_rate_wpm") || 145),
            signal_latency_ms: Number(fd.get("signal_latency_ms") || 32.5),
            advisory_only: true,
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f72-degraded-form").addEventListener("submit", async (e) => {{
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
