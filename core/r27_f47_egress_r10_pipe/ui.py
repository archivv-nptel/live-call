"""Interactive accessible HTML/JS CRUD console for R27-F47 Real-Time Egress Live-Stream R10 Pipe."""

from __future__ import annotations

import html


def render_egress_r10_pipe_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F47 — Real-Time Egress Live-Stream R10 Pipe</title>
</head>
<body>
  <main aria-label="R27-F47 Egress R10 Pipe Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F47: Real-Time Egress Live-Stream R10 Pipe</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f47-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f47-create-heading">
      <h2 id="f47-create-heading">Create Egress Pipe</h2>
      <form id="f47-create-form">
        <label>Pipe Name <input name="pipe_name" required maxlength="128" placeholder="r10-live-pcm"></label>
        <label>Sample Rate (Hz) <input name="sample_rate_hz" type="number" value="16000" min="8000" max="48000" step="8000"></label>
        <label>Ring Buffer Frames <input name="ring_buffer_frames" type="number" value="64" min="4" max="2048"></label>
        <label><input type="checkbox" name="r22_consent_required" checked> Require R22 Consent</label>
        <button type="submit">Create Egress Pipe</button>
      </form>
    </section>

    <section aria-labelledby="f47-update-heading">
      <h2 id="f47-update-heading">Update Egress Pipe</h2>
      <form id="f47-update-form">
        <label>Pipe ID <input name="pipe_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Pipe</button>
      </form>
    </section>

    <section aria-labelledby="f47-push-heading">
      <h2 id="f47-push-heading">Push PCM Frame Batch</h2>
      <form id="f47-push-form">
        <label>Pipe ID <input name="pipe_id" required></label>
        <label>Room ID <input name="room_id" required placeholder="room-alpha"></label>
        <label>Frame Count <input name="frame_count" type="number" value="32" min="1" max="4096"></label>
        <label><input type="checkbox" name="r22_consent_granted" checked> R22 Consent Granted</label>
        <button type="submit">Push PCM Frames</button>
      </form>
      <pre id="f47-push-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f47-degraded-heading">
      <h2 id="f47-degraded-heading">Tenant Degraded Mode (Ring Buffer Drop-Oldest)</h2>
      <form id="f47-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable ring_buffer_drop_oldest backpressure mode</label>
        <button type="submit">Toggle Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f47-list-heading">
      <h2 id="f47-list-heading">Configured Egress Pipes</h2>
      <ul id="f47-pipe-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f47-state");
      const listEl = document.getElementById("f47-pipe-list");
      const resultEl = document.getElementById("f47-push-result");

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
          const data = await apiFetch("/pipes");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = data.degraded_mode ? "degraded" : "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.pipe_name + " (" + item.sample_rate_hz + "Hz, buf=" + item.ring_buffer_frames + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Pipe";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/pipes/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f47-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/pipes", {{
          method: "POST",
          body: JSON.stringify({{
            pipe_name: String(fd.get("pipe_name")),
            sample_rate_hz: Number(fd.get("sample_rate_hz")),
            ring_buffer_frames: Number(fd.get("ring_buffer_frames")),
            r22_consent_required: fd.get("r22_consent_required") === "on",
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f47-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const pipeId = String(fd.get("pipe_id"));
        await apiFetch("/pipes/" + encodeURIComponent(pipeId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f47-push-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const pipeId = String(fd.get("pipe_id"));
        const out = await apiFetch("/pipes/" + encodeURIComponent(pipeId) + "/push", {{
          method: "POST",
          body: JSON.stringify({{
            room_id: String(fd.get("room_id")),
            frame_count: Number(fd.get("frame_count")),
            r22_consent_granted: fd.get("r22_consent_granted") === "on",
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f47-degraded-form").addEventListener("submit", async (e) => {{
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
