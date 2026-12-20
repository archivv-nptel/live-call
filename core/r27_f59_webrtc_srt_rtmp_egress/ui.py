"""Interactive accessible HTML/JS CRUD console for R27-F59 WebRTC-to-SRT/RTMP Broadcast Egress."""

from __future__ import annotations

import html


def render_broadcast_egress_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/Update(PATCH)/Delete/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F59 — WebRTC-to-SRT/RTMP Broadcast Egress</title>
</head>
<body>
  <main aria-label="R27-F59 WebRTC-to-SRT/RTMP Broadcast Egress Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F59: WebRTC-to-SRT/RTMP Broadcast Egress</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f59-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f59-create-heading">
      <h2 id="f59-create-heading">Create Broadcast Egress Stream</h2>
      <form id="f59-create-form">
        <label>Stream Name <input name="stream_name" required maxlength="128" placeholder="townhall-whep-01"></label>
        <label>Protocol
          <select name="protocol">
            <option value="whep">whep</option>
            <option value="srt">srt</option>
            <option value="rtmp">rtmp</option>
          </select>
        </label>
        <label>Keyframe Interval (s) <input name="keyframe_interval_sec" type="number" value="2" min="1" max="10"></label>
        <label>Signed Stream Key <input name="stream_key" required value="signed-key-live-01"></label>
        <label><input type="checkbox" name="stream_key_signed" checked> Stream Key Signed</label>
        <button type="submit">Create Stream</button>
      </form>
    </section>

    <section aria-labelledby="f59-update-heading">
      <h2 id="f59-update-heading">Update Broadcast Stream (PATCH)</h2>
      <form id="f59-update-form">
        <label>Stream ID <input name="stream_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Stream</button>
      </form>
    </section>

    <section aria-labelledby="f59-fanout-heading">
      <h2 id="f59-fanout-heading">Dispatch WHEP/SRT Fanout</h2>
      <form id="f59-fanout-form">
        <label>Stream ID <input name="stream_id" required></label>
        <label>Active Viewers <input name="active_viewers" type="number" value="1200" min="1"></label>
        <button type="submit">Dispatch Fanout</button>
      </form>
      <pre id="f59-fanout-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f59-degraded-heading">
      <h2 id="f59-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f59-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable SRT 720p 2s-keyframe lock fallback</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f59-list-heading">
      <h2 id="f59-list-heading">Configured Broadcast Egress Streams</h2>
      <ul id="f59-stream-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f59-state");
      const listEl = document.getElementById("f59-stream-list");
      const resultEl = document.getElementById("f59-fanout-result");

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
          const data = await apiFetch("/streams");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.stream_name + " (" + item.protocol + ", kf=" + item.keyframe_interval_sec + "s, v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Stream";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/streams/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f59-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/streams", {{
          method: "POST",
          body: JSON.stringify({{
            stream_name: String(fd.get("stream_name")),
            protocol: String(fd.get("protocol")),
            keyframe_interval_sec: Number(fd.get("keyframe_interval_sec")),
            stream_key: String(fd.get("stream_key")),
            stream_key_signed: fd.get("stream_key_signed") === "on",
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f59-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const streamId = String(fd.get("stream_id"));
        await apiFetch("/streams/" + encodeURIComponent(streamId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f59-fanout-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const streamId = String(fd.get("stream_id"));
        const out = await apiFetch("/streams/" + encodeURIComponent(streamId) + "/fanout", {{
          method: "POST",
          body: JSON.stringify({{ active_viewers: Number(fd.get("active_viewers")) }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f59-degraded-form").addEventListener("submit", async (e) => {{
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
