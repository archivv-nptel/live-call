"""Interactive accessible HTML/JS CRUD console for R27-F78 P4 Pulse + Multi-Platform RTC Fabric."""

from __future__ import annotations

import html


def render_p4_pulse_fabric_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/PATCH/DELETE/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F78 — P4 Pulse + Multi-Platform RTC Fabric</title>
</head>
<body>
  <main aria-label="R27-F78 P4 Pulse and Multi-Platform RTC Fabric Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F78: P4 Pulse + Multi-Platform RTC Fabric</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f78-state" role="status" aria-live="polite" aria-busy="true">loading</span> | Mode: <span id="f78-mode" aria-live="polite">p4_pulse_unified_spine</span></p>
      <p>Unified multi-platform RTC spine across P1, P3, P4, P7, and P8 with mandatory HIPAA/E2EE enforcement and direct PSTN human-bridge fallback.</p>
    </header>

    <section aria-labelledby="f78-create-heading">
      <h2 id="f78-create-heading">Create P4 Pulse RTC Fabric</h2>
      <form id="f78-create-form">
        <label>Fabric Name <input name="name" required maxlength="160" placeholder="Global P4 Pulse Spine"></label>
        <label>Platform Targets (comma-separated) <input name="platform_targets" value="P1,P3,P4,P7,P8" placeholder="P1,P3,P4,P7,P8"></label>
        <label>SSO Provider <input name="sso_provider" value="r22_authzed" maxlength="128"></label>
        <label>Bound Services (comma-separated) <input name="bound_services" value="R02,R10,R21" placeholder="R02,R10,R21"></label>
        <label><input type="checkbox" name="hipaa_e2ee_enforced" checked> HIPAA/E2EE Enforced (required)</label>
        <label><input type="checkbox" name="ai_online" checked> AI Online (unchecked uses direct_pstn_human_bridge)</label>
        <button type="submit">Create Fabric</button>
      </form>
    </section>

    <section aria-labelledby="f78-update-heading">
      <h2 id="f78-update-heading">Update P4 Pulse RTC Fabric (PATCH)</h2>
      <form id="f78-update-form">
        <label>Fabric ID <input name="fabric_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Name <input name="name" maxlength="160"></label>
        <label>Platform Targets (comma-separated) <input name="platform_targets" placeholder="P1,P4,P8"></label>
        <label>SSO Provider <input name="sso_provider" maxlength="128"></label>
        <label>Bound Services (comma-separated) <input name="bound_services" placeholder="R02,R10,R21"></label>
        <label>AI Online
          <select name="ai_online">
            <option value="">(unchanged)</option>
            <option value="true">true</option>
            <option value="false">false</option>
          </select>
        </label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="paused">paused</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Fabric</button>
      </form>
    </section>

    <section aria-labelledby="f78-degraded-heading">
      <h2 id="f78-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f78-degraded-form">
        <label><input type="checkbox" name="enabled"> Switch to direct_pstn_human_bridge</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f78-list-heading">
      <h2 id="f78-list-heading">Active P4 Pulse RTC Fabrics</h2>
      <div id="f78-error" role="alert" aria-live="assertive" hidden></div>
      <p id="f78-empty" hidden>No P4 Pulse RTC fabrics found.</p>
      <ul id="f78-fabric-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f78-state");
      const modeEl = document.getElementById("f78-mode");
      const errorEl = document.getElementById("f78-error");
      const emptyEl = document.getElementById("f78-empty");
      const listEl = document.getElementById("f78-fabric-list");

      function parseCsvList(raw) {{
        return String(raw || "")
          .split(",")
          .map((item) => item.trim())
          .filter((item) => item.length > 0);
      }}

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
          const data = await apiFetch("/fabrics");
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
            const targets = Array.isArray(item.platform_targets) ? item.platform_targets.join(",") : "";
            const services = Array.isArray(item.bound_services) ? item.bound_services.join(",") : "";
            li.textContent = item.id + " — " + item.name + " (targets=" + targets + ", sso=" + item.sso_provider + ", services=" + services + ", bridge=" + item.bridge_mode + ", ai_online=" + item.ai_online + ", e2ee=" + item.hipaa_e2ee_enforced + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Fabric";
            delBtn.setAttribute("aria-label", "DELETE " + item.id);
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/fabrics/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
              await refresh();
            }});
            li.appendChild(delBtn);
            listEl.appendChild(li);
          }}
          setState(data.degraded_mode ? "degraded" : "active");
        }} catch (_err) {{
          if (stateEl.textContent !== "error") {{
            setState("error", "Failed to load P4 Pulse RTC fabrics.");
          }}
        }}
      }}

      document.getElementById("f78-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const payload = {{
          name: String(fd.get("name")),
          platform_targets: parseCsvList(fd.get("platform_targets")),
          sso_provider: String(fd.get("sso_provider") || "r22_authzed"),
          bound_services: parseCsvList(fd.get("bound_services")),
          hipaa_e2ee_enforced: fd.get("hipaa_e2ee_enforced") === "on",
          ai_online: fd.get("ai_online") === "on",
        }};
        await apiFetch("/fabrics", {{
          method: "POST",
          body: JSON.stringify(payload),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f78-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const fabricId = String(fd.get("fabric_id"));
        const payload = {{
          expected_version: Number(fd.get("expected_version")),
          status: String(fd.get("status")),
        }};
        for (const key of ["name", "sso_provider"]) {{
          const val = String(fd.get(key) || "").trim();
          if (val) {{
            payload[key] = val;
          }}
        }}
        const rawTargets = String(fd.get("platform_targets") || "").trim();
        if (rawTargets) {{
          payload.platform_targets = parseCsvList(rawTargets);
        }}
        const rawServices = String(fd.get("bound_services") || "").trim();
        if (rawServices) {{
          payload.bound_services = parseCsvList(rawServices);
        }}
        const aiOnlineRaw = String(fd.get("ai_online") || "").trim();
        if (aiOnlineRaw === "true" || aiOnlineRaw === "false") {{
          payload.ai_online = aiOnlineRaw === "true";
        }}
        await apiFetch("/fabrics/" + encodeURIComponent(fabricId), {{
          method: "PATCH",
          body: JSON.stringify(payload),
        }});
        await refresh();
      }});

      document.getElementById("f78-degraded-form").addEventListener("submit", async (e) => {{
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
