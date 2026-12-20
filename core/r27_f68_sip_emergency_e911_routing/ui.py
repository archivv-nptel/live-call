"""Interactive accessible HTML/JS CRUD console for R27-F68 Dynamic SIP Emergency (E911/112) Routing."""

from __future__ import annotations

import html


def render_e911_routing_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/PATCH/DELETE/Dispatch/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F68 — Dynamic SIP Emergency (E911/112) Routing</title>
</head>
<body>
  <main aria-label="R27-F68 Dynamic SIP Emergency E911 112 Routing Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F68: Dynamic SIP Emergency (E911/112) Routing</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f68-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f68-create-heading">
      <h2 id="f68-create-heading">Create E911/112 Endpoint</h2>
      <form id="f68-create-form">
        <label>DID Number <input name="did_number" required maxlength="32" placeholder="+14155550199"></label>
        <label>Emergency Code
          <select name="emergency_code">
            <option value="911">911</option>
            <option value="112">112</option>
            <option value="999">999</option>
          </select>
        </label>
        <label>PSAP Trunk <input name="psap_trunk" required maxlength="128" placeholder="psap-us-west-01"></label>
        <label>Civic Address <input name="civic_address" required maxlength="256" placeholder="123 Market St, San Francisco, CA"></label>
        <label>Country Code <input name="country_code" value="US" required maxlength="8"></label>
        <label>Latitude <input name="latitude" type="number" step="any" min="-90" max="90" value="37.7749" required></label>
        <label>Longitude <input name="longitude" type="number" step="any" min="-180" max="180" value="-122.4194" required></label>
        <label>Floor <input name="floor_label" maxlength="64" placeholder="4"></label>
        <label>Room <input name="room_label" maxlength="64" placeholder="402B"></label>
        <label><input type="checkbox" name="address_verified"> Address Verified (Kari's Law / RAY BAUM's Act)</label>
        <label><input type="checkbox" name="direct_dial_enabled" checked> Direct Dial Enabled (No Prefix)</label>
        <label>Status
          <select name="status">
            <option value="pending">pending</option>
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Create Endpoint</button>
      </form>
    </section>

    <section aria-labelledby="f68-update-heading">
      <h2 id="f68-update-heading">Update E911 Endpoint (PATCH)</h2>
      <form id="f68-update-form">
        <label>Endpoint ID <input name="endpoint_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>PSAP Trunk <input name="psap_trunk" maxlength="128"></label>
        <label><input type="checkbox" name="address_verified"> Mark Address Verified</label>
        <label>Status
          <select name="status">
            <option value="pending">pending</option>
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Endpoint</button>
      </form>
    </section>

    <section aria-labelledby="f68-dispatch-heading">
      <h2 id="f68-dispatch-heading">Dispatch Emergency Call (PIDF-LO)</h2>
      <form id="f68-dispatch-form">
        <label>Endpoint ID <input name="endpoint_id" required></label>
        <label>Call ID <input name="call_id" required placeholder="emg-call-101"></label>
        <label>Caller URI <input name="caller_uri" value="sip:caller@sonora.local" required></label>
        <label>Emergency Code
          <select name="emergency_code">
            <option value="">endpoint default</option>
            <option value="911">911</option>
            <option value="112">112</option>
            <option value="999">999</option>
          </select>
        </label>
        <button type="submit">Dispatch Emergency</button>
      </form>
      <pre id="f68-dispatch-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f68-degraded-heading">
      <h2 id="f68-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f68-degraded-form">
        <label><input type="checkbox" name="enabled"> Route via national_emergency_relay_fallback PSAP trunk</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f68-list-heading">
      <h2 id="f68-list-heading">Configured E911/112 Endpoints</h2>
      <ul id="f68-endpoint-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f68-state");
      const listEl = document.getElementById("f68-endpoint-list");
      const resultEl = document.getElementById("f68-dispatch-result");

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
          const data = await apiFetch("/endpoints");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.did_number + " (" + item.emergency_code + ", " + item.status + ", verified=" + item.address_verified + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Endpoint";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/endpoints/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f68-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/endpoints", {{
          method: "POST",
          body: JSON.stringify({{
            did_number: String(fd.get("did_number")),
            emergency_code: String(fd.get("emergency_code")),
            psap_trunk: String(fd.get("psap_trunk")),
            civic_address: String(fd.get("civic_address")),
            country_code: String(fd.get("country_code")),
            latitude: Number(fd.get("latitude")),
            longitude: Number(fd.get("longitude")),
            floor_label: String(fd.get("floor_label") || ""),
            room_label: String(fd.get("room_label") || ""),
            address_verified: fd.get("address_verified") === "on",
            direct_dial_enabled: fd.get("direct_dial_enabled") === "on",
            status: String(fd.get("status")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f68-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const endpointId = String(fd.get("endpoint_id"));
        const payload = {{
          expected_version: Number(fd.get("expected_version")),
          address_verified: fd.get("address_verified") === "on",
          status: String(fd.get("status")),
        }};
        const psapTrunk = String(fd.get("psap_trunk") || "").trim();
        if (psapTrunk) {{
          payload.psap_trunk = psapTrunk;
        }}
        await apiFetch("/endpoints/" + encodeURIComponent(endpointId), {{
          method: "PATCH",
          body: JSON.stringify(payload),
        }});
        await refresh();
      }});

      document.getElementById("f68-dispatch-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const endpointId = String(fd.get("endpoint_id"));
        const payload = {{
          call_id: String(fd.get("call_id")),
          caller_uri: String(fd.get("caller_uri")),
        }};
        const emergencyCode = String(fd.get("emergency_code") || "").trim();
        if (emergencyCode) {{
          payload.emergency_code = emergencyCode;
        }}
        const out = await apiFetch("/endpoints/" + encodeURIComponent(endpointId) + "/dispatch", {{
          method: "POST",
          body: JSON.stringify(payload),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f68-degraded-form").addEventListener("submit", async (e) => {{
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
