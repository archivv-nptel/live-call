"""Interactive accessible HTML/JS CRUD console for R27-F77 Native Carrier WebRTC-to-WhatsApp Voice."""

from __future__ import annotations

import html


def render_whatsapp_voice_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/PATCH/DELETE/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F77 — Native Carrier WebRTC-to-WhatsApp Voice</title>
</head>
<body>
  <main aria-label="R27-F77 Native Carrier WebRTC-to-WhatsApp Voice Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F77: Native Carrier WebRTC-to-WhatsApp Voice</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f77-state" role="status" aria-live="polite" aria-busy="true">loading</span> | Mode: <span id="f77-mode" aria-live="polite">whatsapp_webrtc_native</span></p>
      <p>Native WebRTC-to-WhatsApp voice bridges (WA-to-agent SLA &lt; 250ms). Meta policy compliance is strictly required; quota exhaustion or degraded mode triggers PSTN auto-fallback.</p>
    </header>

    <section aria-labelledby="f77-create-heading">
      <h2 id="f77-create-heading">Create WhatsApp Voice Bridge</h2>
      <form id="f77-create-form">
        <label>Bridge Name <input name="name" required maxlength="160" placeholder="India Carrier WA Bridge"></label>
        <label>WA Phone Number ID <input name="wa_phone_number_id" value="wa-num-001" maxlength="128"></label>
        <label>Region <input name="region" value="IN" maxlength="16"></label>
        <label>WA-to-Agent Latency (ms) <input name="wa_to_agent_latency_ms" type="number" step="0.1" min="0" max="60000" value="145.0"></label>
        <label>Fallback PSTN DID <input name="fallback_pstn_did" value="+14155550199" maxlength="32"></label>
        <label><input type="checkbox" name="meta_policy_verified" checked> Meta policy verified (required)</label>
        <label><input type="checkbox" name="api_quota_exceeded"> API quota exceeded (forces PSTN fallback)</label>
        <button type="submit">Create Bridge</button>
      </form>
    </section>

    <section aria-labelledby="f77-update-heading">
      <h2 id="f77-update-heading">Update WhatsApp Voice Bridge (PATCH)</h2>
      <form id="f77-update-form">
        <label>Bridge ID <input name="bridge_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Name <input name="name" maxlength="160"></label>
        <label>WA Phone Number ID <input name="wa_phone_number_id" maxlength="128"></label>
        <label>Region <input name="region" maxlength="16"></label>
        <label>WA-to-Agent Latency (ms) <input name="wa_to_agent_latency_ms" type="number" step="0.1" min="0" max="60000"></label>
        <label>Fallback PSTN DID <input name="fallback_pstn_did" maxlength="32"></label>
        <label>API Quota Exceeded
          <select name="api_quota_exceeded">
            <option value="">(unchanged)</option>
            <option value="false">false</option>
            <option value="true">true</option>
          </select>
        </label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="paused">paused</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Bridge</button>
      </form>
    </section>

    <section aria-labelledby="f77-degraded-heading">
      <h2 id="f77-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f77-degraded-form">
        <label><input type="checkbox" name="enabled"> Switch to pstn_auto_fallback</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f77-list-heading">
      <h2 id="f77-list-heading">Active WhatsApp Voice Bridges</h2>
      <div id="f77-error" role="alert" aria-live="assertive" hidden></div>
      <p id="f77-empty" hidden>No WhatsApp voice bridges found.</p>
      <ul id="f77-bridge-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f77-state");
      const modeEl = document.getElementById("f77-mode");
      const errorEl = document.getElementById("f77-error");
      const emptyEl = document.getElementById("f77-empty");
      const listEl = document.getElementById("f77-bridge-list");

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
          const data = await apiFetch("/bridges");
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
            li.textContent = item.id + " — " + item.name + " (wa=" + item.wa_phone_number_id + ", region=" + item.region + ", mode=" + item.transport_mode + ", latency=" + item.wa_to_agent_latency_ms + "ms, sla_breached=" + item.sla_breached + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Bridge";
            delBtn.setAttribute("aria-label", "DELETE " + item.id);
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/bridges/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
              await refresh();
            }});
            li.appendChild(delBtn);
            listEl.appendChild(li);
          }}
          setState(data.degraded_mode ? "degraded" : "active");
        }} catch (_err) {{
          if (stateEl.textContent !== "error") {{
            setState("error", "Failed to load WhatsApp voice bridges.");
          }}
        }}
      }}

      document.getElementById("f77-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const payload = {{
          name: String(fd.get("name")),
          wa_phone_number_id: String(fd.get("wa_phone_number_id") || "wa-num-001"),
          region: String(fd.get("region") || "IN"),
          wa_to_agent_latency_ms: Number(fd.get("wa_to_agent_latency_ms") || 145.0),
          fallback_pstn_did: String(fd.get("fallback_pstn_did") || "+14155550199"),
          meta_policy_verified: fd.get("meta_policy_verified") === "on",
          api_quota_exceeded: fd.get("api_quota_exceeded") === "on",
        }};
        await apiFetch("/bridges", {{
          method: "POST",
          body: JSON.stringify(payload),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f77-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const bridgeId = String(fd.get("bridge_id"));
        const payload = {{
          expected_version: Number(fd.get("expected_version")),
          status: String(fd.get("status")),
        }};
        for (const key of ["name", "wa_phone_number_id", "region", "fallback_pstn_did"]) {{
          const val = String(fd.get(key) || "").trim();
          if (val) {{
            payload[key] = val;
          }}
        }}
        const latRaw = String(fd.get("wa_to_agent_latency_ms") || "").trim();
        if (latRaw) {{
          payload.wa_to_agent_latency_ms = Number(latRaw);
        }}
        const quotaRaw = String(fd.get("api_quota_exceeded") || "").trim();
        if (quotaRaw === "true" || quotaRaw === "false") {{
          payload.api_quota_exceeded = quotaRaw === "true";
        }}
        await apiFetch("/bridges/" + encodeURIComponent(bridgeId), {{
          method: "PATCH",
          body: JSON.stringify(payload),
        }});
        await refresh();
      }});

      document.getElementById("f77-degraded-form").addEventListener("submit", async (e) => {{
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
