"""Interactive accessible HTML/JS CRUD console for R27-F69 Spatial 3D Audio Mixing."""

from __future__ import annotations

import html


def render_spatial_audio_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/Update(PATCH)/Delete/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F69 — Spatial 3D Audio Mixing for Virtual Rooms</title>
</head>
<body>
  <main aria-label="R27-F69 Spatial 3D Audio Mixing Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F69: Spatial 3D Audio Mixing for Virtual Rooms</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f69-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f69-create-heading">
      <h2 id="f69-create-heading">Create Spatial Audio Room</h2>
      <form id="f69-create-form">
        <label>Room Name <input name="room_name" required maxlength="128" placeholder="design-standup-3d"></label>
        <label>HRTF Profile
          <select name="hrtf_profile">
            <option value="kemar_binaural">kemar_binaural</option>
            <option value="cipic_wide">cipic_wide</option>
            <option value="studio_nearfield">studio_nearfield</option>
          </select>
        </label>
        <label>Max Mix Latency (ms) <input name="max_mix_latency_ms" type="number" step="0.5" min="1" max="50" value="10" required></label>
        <button type="submit">Create Room</button>
      </form>
    </section>

    <section aria-labelledby="f69-update-heading">
      <h2 id="f69-update-heading">Update Spatial Room (PATCH)</h2>
      <form id="f69-update-form">
        <label>Room ID <input name="room_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>HRTF Profile
          <select name="hrtf_profile">
            <option value="kemar_binaural">kemar_binaural</option>
            <option value="cipic_wide">cipic_wide</option>
            <option value="studio_nearfield">studio_nearfield</option>
          </select>
        </label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Room</button>
      </form>
    </section>

    <section aria-labelledby="f69-mix-heading">
      <h2 id="f69-mix-heading">Mix Spatial Speaker Position</h2>
      <form id="f69-mix-form">
        <label>Room ID <input name="room_id" required></label>
        <label>Speaker ID <input name="speaker_id" required placeholder="spk-alice"></label>
        <label>Azimuth (deg) <input name="azimuth_deg" type="number" min="-180" max="180" value="-35" required></label>
        <label>Distance (m) <input name="distance_m" type="number" step="0.1" min="0.2" max="50" value="1.5" required></label>
        <label><input type="checkbox" name="headphones_connected" checked> Headphones Connected</label>
        <button type="submit">Compute Pan</button>
      </form>
      <pre id="f69-mix-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f69-degraded-heading">
      <h2 id="f69-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f69-degraded-form">
        <label><input type="checkbox" name="enabled"> Collapse all rooms to stereo mix (bypass HRTF)</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f69-list-heading">
      <h2 id="f69-list-heading">Configured Spatial Rooms</h2>
      <ul id="f69-room-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f69-state");
      const listEl = document.getElementById("f69-room-list");
      const resultEl = document.getElementById("f69-mix-result");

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
          const data = await apiFetch("/rooms");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.room_name + " (" + item.hrtf_profile + ", v" + item.version + ") ";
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

      document.getElementById("f69-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/rooms", {{
          method: "POST",
          body: JSON.stringify({{
            room_name: String(fd.get("room_name")),
            hrtf_profile: String(fd.get("hrtf_profile")),
            max_mix_latency_ms: Number(fd.get("max_mix_latency_ms")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f69-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const roomId = String(fd.get("room_id"));
        await apiFetch("/rooms/" + encodeURIComponent(roomId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            hrtf_profile: String(fd.get("hrtf_profile")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f69-mix-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const roomId = String(fd.get("room_id"));
        const out = await apiFetch("/rooms/" + encodeURIComponent(roomId) + "/mix", {{
          method: "POST",
          body: JSON.stringify({{
            speaker_id: String(fd.get("speaker_id")),
            azimuth_deg: Number(fd.get("azimuth_deg")),
            elevation_deg: 0.0,
            distance_m: Number(fd.get("distance_m")),
            headphones_connected: fd.get("headphones_connected") === "on",
            mix_latency_ms: 4.5,
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f69-degraded-form").addEventListener("submit", async (e) => {{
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
