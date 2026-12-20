"""Interactive accessible HTML/JS CRUD console for R27-F46 Simulcast SVC Transcoder."""

from __future__ import annotations

import html


def render_simulcast_svc_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F46 — SIP-to-WebRTC Simulcast SVC Transcoder</title>
</head>
<body>
  <main aria-label="R27-F46 Simulcast SVC Transcoder Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F46: SIP-to-WebRTC Simulcast SVC Transcoder</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f46-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f46-create-heading">
      <h2 id="f46-create-heading">Create SVC Bridge</h2>
      <form id="f46-create-form">
        <label>Bridge Name <input name="bridge_name" required maxlength="128" placeholder="sip-gw-vp9-west"></label>
        <label>Target Codec
          <select name="target_codec">
            <option value="vp9_svc">vp9_svc</option>
            <option value="av1_svc">av1_svc</option>
          </select>
        </label>
        <label>Spatial Layers <input name="spatial_layers" type="number" value="3" min="1" max="3"></label>
        <button type="submit">Create Bridge</button>
      </form>
    </section>

    <section aria-labelledby="f46-update-heading">
      <h2 id="f46-update-heading">Update SVC Bridge</h2>
      <form id="f46-update-form">
        <label>Bridge ID <input name="bridge_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Bridge</button>
      </form>
    </section>

    <section aria-labelledby="f46-transcode-heading">
      <h2 id="f46-transcode-heading">Run Transcode Session</h2>
      <form id="f46-transcode-form">
        <label>Bridge ID <input name="bridge_id" required></label>
        <label>SIP Call ID <input name="sip_call_id" required placeholder="call-1001"></label>
        <label><input type="checkbox" name="srtp_encrypted" checked> SRTP Encrypted</label>
        <button type="submit">Run Transcode</button>
      </form>
      <pre id="f46-transcode-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f46-degraded-heading">
      <h2 id="f46-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f46-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable audio-priority CPU fallback (1 layer)</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f46-list-heading">
      <h2 id="f46-list-heading">Configured SVC Bridges</h2>
      <ul id="f46-bridge-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f46-state");
      const listEl = document.getElementById("f46-bridge-list");
      const resultEl = document.getElementById("f46-transcode-result");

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
          const data = await apiFetch("/bridges");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.bridge_name + " (" + item.target_codec + ", layers=" + item.spatial_layers + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Bridge";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/bridges/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f46-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/bridges", {{
          method: "POST",
          body: JSON.stringify({{
            bridge_name: String(fd.get("bridge_name")),
            target_codec: String(fd.get("target_codec")),
            spatial_layers: Number(fd.get("spatial_layers")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f46-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const bridgeId = String(fd.get("bridge_id"));
        await apiFetch("/bridges/" + encodeURIComponent(bridgeId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f46-transcode-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const bridgeId = String(fd.get("bridge_id"));
        const out = await apiFetch("/bridges/" + encodeURIComponent(bridgeId) + "/transcode", {{
          method: "POST",
          body: JSON.stringify({{
            sip_call_id: String(fd.get("sip_call_id")),
            srtp_encrypted: fd.get("srtp_encrypted") === "on",
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f46-degraded-form").addEventListener("submit", async (e) => {{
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
