"""Interactive accessible HTML/JS CRUD console for R27-F56 Edge IoT & Embedded Rust-SDK (ESP32/ARM)."""

from __future__ import annotations

import html


def render_edge_iot_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/Update(PATCH)/Delete/Connect/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F56 — Edge IoT &amp; Embedded Rust-SDK (ESP32/ARM)</title>
</head>
<body>
  <main aria-label="R27-F56 Edge IoT &amp; Embedded Rust-SDK Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F56: Edge IoT &amp; Embedded Rust-SDK (ESP32/ARM)</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f56-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f56-create-heading">
      <h2 id="f56-create-heading">Register Edge IoT Device</h2>
      <form id="f56-create-form">
        <label>Device Name <input name="device_name" required maxlength="128" placeholder="esp32-lobby-kiosk-01"></label>
        <label>Target Architecture
          <select name="target_arch">
            <option value="esp32">esp32</option>
            <option value="arm64">arm64</option>
            <option value="armv7">armv7</option>
          </select>
        </label>
        <label>RAM Budget (KB) <input name="ram_budget_kb" type="number" value="2048" min="256" max="4096" required></label>
        <label>mTLS Cert Fingerprint <input name="mtls_cert_fingerprint" required placeholder="sha256:aa11bb22cc33"></label>
        <label><input type="checkbox" name="mtls_cert_verified" checked> mTLS Cert Verified</label>
        <button type="submit">Register Device</button>
      </form>
    </section>

    <section aria-labelledby="f56-update-heading">
      <h2 id="f56-update-heading">Update Edge IoT Device (PATCH)</h2>
      <form id="f56-update-form">
        <label>Device ID <input name="device_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>RAM Budget (KB) <input name="ram_budget_kb" type="number" min="256" max="4096"></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="offline">offline</option>
          </select>
        </label>
        <button type="submit">Update Device</button>
      </form>
    </section>

    <section aria-labelledby="f56-connect-heading">
      <h2 id="f56-connect-heading">Connect Edge IoT Device Session</h2>
      <form id="f56-connect-form">
        <label>Device ID <input name="device_id" required></label>
        <button type="submit">Connect Session</button>
      </form>
      <pre id="f56-connect-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f56-degraded-heading">
      <h2 id="f56-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f56-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable opus_16kbps_low_bw fallback</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f56-list-heading">
      <h2 id="f56-list-heading">Registered Edge IoT Devices</h2>
      <ul id="f56-device-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f56-state");
      const listEl = document.getElementById("f56-device-list");
      const resultEl = document.getElementById("f56-connect-result");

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
          const data = await apiFetch("/devices");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.device_name + " (" + item.target_arch + ", " + item.ram_budget_kb + "KB, " + item.status + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Device";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/devices/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f56-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/devices", {{
          method: "POST",
          body: JSON.stringify({{
            device_name: String(fd.get("device_name")),
            target_arch: String(fd.get("target_arch")),
            ram_budget_kb: Number(fd.get("ram_budget_kb")),
            mtls_cert_fingerprint: String(fd.get("mtls_cert_fingerprint")),
            mtls_cert_verified: fd.get("mtls_cert_verified") === "on",
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f56-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const deviceId = String(fd.get("device_id"));
        const payload = {{
          expected_version: Number(fd.get("expected_version")),
          status: String(fd.get("status")),
        }};
        const ramVal = fd.get("ram_budget_kb");
        if (ramVal !== null && String(ramVal).trim() !== "") {{
          payload.ram_budget_kb = Number(ramVal);
        }}
        await apiFetch("/devices/" + encodeURIComponent(deviceId), {{
          method: "PATCH",
          body: JSON.stringify(payload),
        }});
        await refresh();
      }});

      document.getElementById("f56-connect-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const deviceId = String(fd.get("device_id"));
        const out = await apiFetch("/devices/" + encodeURIComponent(deviceId) + "/connect", {{
          method: "POST",
          body: JSON.stringify({{}}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f56-degraded-form").addEventListener("submit", async (e) => {{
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
