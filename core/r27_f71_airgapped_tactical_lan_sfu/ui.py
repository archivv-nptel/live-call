"""Interactive accessible HTML/JS CRUD console for R27-F71 Offline Air-Gapped Tactical LAN SFU Mode."""

from __future__ import annotations

import html


def render_tactical_lan_sfu_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/PATCH/DELETE/Peer/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F71 — Offline Air-Gapped Tactical LAN SFU Mode</title>
</head>
<body>
  <main aria-label="R27-F71 Offline Air-Gapped Tactical LAN SFU Mode Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F71: Offline Air-Gapped Tactical LAN SFU Mode</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f71-state" role="status" aria-live="polite">loading</span></p>
      <p id="f71-error" role="alert" aria-live="assertive" hidden></p>
    </header>

    <section aria-labelledby="f71-create-heading">
      <h2 id="f71-create-heading">Create Air-Gapped LAN SFU Room</h2>
      <form id="f71-create-form">
        <label>Room Name <input name="name" required maxlength="128" placeholder="tactical-cmd-01"></label>
        <label>LAN Subnet CIDR <input name="lan_subnet_cidr" value="10.42.0.0/24" required maxlength="64"></label>
        <label>mDNS Service Name <input name="mdns_service_name" value="_livecall-sfu._udp.local" required maxlength="128"></label>
        <label>Local STT Endpoint <input name="local_stt_endpoint" value="http://10.42.0.10:8081" required maxlength="256"></label>
        <label>Local TTS Endpoint <input name="local_tts_endpoint" value="http://10.42.0.11:8082" required maxlength="256"></label>
        <label>Max LAN Peers <input name="max_lan_peers" type="number" min="1" max="512" value="32" required></label>
        <label><input type="checkbox" name="ntp_available"> LAN NTP Available (otherwise local_monotonic_clock_sync)</label>
        <label><input type="checkbox" name="external_egress_blocked" checked> Block External WAN Egress</label>
        <button type="submit">Create Room</button>
      </form>
    </section>

    <section aria-labelledby="f71-update-heading">
      <h2 id="f71-update-heading">Update LAN SFU Room (PATCH)</h2>
      <form id="f71-update-form">
        <label>Room ID <input name="room_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Room Name <input name="name" maxlength="128"></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="standby">standby</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <label><input type="checkbox" name="ntp_available"> LAN NTP Available</label>
        <button type="submit">Update Room</button>
      </form>
    </section>

    <section aria-labelledby="f71-peer-heading">
      <h2 id="f71-peer-heading">Register Tactical LAN Peer</h2>
      <form id="f71-peer-form">
        <label>Room ID <input name="room_id" required></label>
        <label>Callsign <input name="callsign" required placeholder="ALPHA-1" maxlength="64"></label>
        <label>Peer LAN IP <input name="peer_ip" required value="10.42.0.25" maxlength="64"></label>
        <button type="submit">Register Peer</button>
      </form>
      <pre id="f71-peer-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f71-degraded-heading">
      <h2 id="f71-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f71-degraded-form">
        <label><input type="checkbox" name="enabled"> Switch effective mode to lan_monotonic_clock_hold</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f71-list-heading">
      <h2 id="f71-list-heading">Active Air-Gapped LAN SFU Rooms</h2>
      <ul id="f71-room-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f71-state");
      const errorEl = document.getElementById("f71-error");
      const listEl = document.getElementById("f71-room-list");
      const resultEl = document.getElementById("f71-peer-result");

      function showError(msg) {{
        errorEl.textContent = msg;
        errorEl.hidden = !msg;
      }}

      async function apiFetch(path, options = {{}}) {{
        showError("");
        const res = await fetch(apiBase + path, {{
          credentials: "same-origin",
          headers: {{ "Content-Type": "application/json", ...(options.headers || {{}}) }},
          ...options,
        }});
        if (!res.ok) {{
          const txt = await res.text();
          stateEl.textContent = "error";
          showError(txt || ("HTTP " + res.status));
          throw new Error(txt || ("HTTP " + res.status));
        }}
        return res.json();
      }}

      async function refresh() {{
        stateEl.textContent = "loading";
        try {{
          const data = await apiFetch("/rooms");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = data.degraded_mode ? "degraded" : "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent =
              item.id + " — " + item.name +
              " (" + item.lan_subnet_cidr + ", " + item.clock_sync_mode +
              ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Room";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/rooms/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f71-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/rooms", {{
          method: "POST",
          body: JSON.stringify({{
            name: String(fd.get("name")),
            lan_subnet_cidr: String(fd.get("lan_subnet_cidr")),
            mdns_service_name: String(fd.get("mdns_service_name")),
            local_stt_endpoint: String(fd.get("local_stt_endpoint")),
            local_tts_endpoint: String(fd.get("local_tts_endpoint")),
            max_lan_peers: Number(fd.get("max_lan_peers")),
            ntp_available: fd.get("ntp_available") === "on",
            external_egress_blocked: fd.get("external_egress_blocked") === "on",
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f71-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const roomId = String(fd.get("room_id"));
        const payload = {{
          expected_version: Number(fd.get("expected_version")),
          status: String(fd.get("status")),
          ntp_available: fd.get("ntp_available") === "on",
        }};
        const name = String(fd.get("name") || "");
        if (name) {{
          payload.name = name;
        }}
        await apiFetch("/rooms/" + encodeURIComponent(roomId), {{
          method: "PATCH",
          body: JSON.stringify(payload),
        }});
        await refresh();
      }});

      document.getElementById("f71-peer-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const roomId = String(fd.get("room_id"));
        const out = await apiFetch("/rooms/" + encodeURIComponent(roomId) + "/peers", {{
          method: "POST",
          body: JSON.stringify({{
            callsign: String(fd.get("callsign")),
            peer_ip: String(fd.get("peer_ip")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f71-degraded-form").addEventListener("submit", async (e) => {{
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
