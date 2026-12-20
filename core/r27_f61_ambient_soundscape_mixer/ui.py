"""Interactive accessible HTML/JS CRUD console for R27-F61 Ambient Background-Soundscape Mixer."""

from __future__ import annotations

import html


def render_soundscape_mixer_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/Update(PATCH)/Delete/Mix/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F61 — Ambient Background-Soundscape Mixer</title>
</head>
<body>
  <main aria-label="R27-F61 Ambient Background-Soundscape Mixer Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F61: Ambient Background-Soundscape Mixer</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f61-state" role="status" aria-live="polite">loading</span> | Mode: <span id="f61-mode" aria-live="polite">normal</span></p>
    </header>

    <section aria-labelledby="f61-create-heading">
      <h2 id="f61-create-heading">Create Soundscape Profile</h2>
      <form id="f61-create-form">
        <label>Profile Name <input name="profile_name" required maxlength="128" placeholder="support-desk-ambience"></label>
        <label>Preset
          <select name="preset">
            <option value="office_ambience">office_ambience</option>
            <option value="soft_cafe">soft_cafe</option>
            <option value="comfort_noise_pink">comfort_noise_pink</option>
            <option value="call_center_subtle">call_center_subtle</option>
          </select>
        </label>
        <label>Floor dB (-60.0 to -20.0) <input name="floor_db" type="number" step="0.5" min="-60" max="-20" value="-42" required></label>
        <label>Min Ducking SNR dB <input name="min_ducking_snr_db" type="number" step="0.5" min="0" max="40" value="15" required></label>
        <button type="submit">Create Soundscape</button>
      </form>
    </section>

    <section aria-labelledby="f61-update-heading">
      <h2 id="f61-update-heading">Update Soundscape Profile (PATCH)</h2>
      <form id="f61-update-form">
        <label>Soundscape ID <input name="soundscape_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Floor dB (-60.0 to -20.0) <input name="floor_db" type="number" step="0.5" min="-60" max="-20"></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Soundscape</button>
      </form>
    </section>

    <section aria-labelledby="f61-mix-heading">
      <h2 id="f61-mix-heading">Mix Audio Frame (Dynamic SNR Ducking)</h2>
      <form id="f61-mix-form">
        <label>Soundscape ID <input name="soundscape_id" required></label>
        <label>Active Speech SNR dB <input name="active_speech_snr_db" type="number" step="0.5" value="18" required></label>
        <label>Override Floor dB (optional) <input name="floor_db" type="number" step="0.5" min="-60" max="-20"></label>
        <button type="submit">Mix Frame</button>
      </form>
      <pre id="f61-mix-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f61-degraded-heading">
      <h2 id="f61-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f61-degraded-form">
        <label><input type="checkbox" name="enabled"> Force comfort_noise_only_minus_42db fallback</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f61-list-heading">
      <h2 id="f61-list-heading">Configured Soundscape Profiles</h2>
      <ul id="f61-soundscape-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f61-state");
      const modeEl = document.getElementById("f61-mode");
      const listEl = document.getElementById("f61-soundscape-list");
      const resultEl = document.getElementById("f61-mix-result");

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
          const data = await apiFetch("/soundscapes");
          listEl.innerHTML = "";
          modeEl.textContent = data.degraded_mode ? "comfort_noise_only_minus_42db" : "normal";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.profile_name + " (" + item.preset + ", " + item.floor_db + " dB, v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Soundscape";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/soundscapes/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f61-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/soundscapes", {{
          method: "POST",
          body: JSON.stringify({{
            profile_name: String(fd.get("profile_name")),
            preset: String(fd.get("preset")),
            floor_db: Number(fd.get("floor_db")),
            min_ducking_snr_db: Number(fd.get("min_ducking_snr_db")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f61-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const itemId = String(fd.get("soundscape_id"));
        const payload = {{
          expected_version: Number(fd.get("expected_version")),
          status: String(fd.get("status")),
        }};
        const floorVal = fd.get("floor_db");
        if (floorVal !== null && String(floorVal).trim() !== "") {{
          payload.floor_db = Number(floorVal);
        }}
        await apiFetch("/soundscapes/" + encodeURIComponent(itemId), {{
          method: "PATCH",
          body: JSON.stringify(payload),
        }});
        await refresh();
      }});

      document.getElementById("f61-mix-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const itemId = String(fd.get("soundscape_id"));
        const payload = {{
          active_speech_snr_db: Number(fd.get("active_speech_snr_db")),
        }};
        const floorVal = fd.get("floor_db");
        if (floorVal !== null && String(floorVal).trim() !== "") {{
          payload.floor_db = Number(floorVal);
        }}
        const out = await apiFetch("/soundscapes/" + encodeURIComponent(itemId) + "/mix", {{
          method: "POST",
          body: JSON.stringify(payload),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f61-degraded-form").addEventListener("submit", async (e) => {{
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
