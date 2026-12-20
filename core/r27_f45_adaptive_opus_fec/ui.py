"""Interactive accessible HTML/JS CRUD console for R27-F45 Adaptive Opus DTX & FEC."""

from __future__ import annotations

import html


def render_adaptive_opus_fec_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F45 — Adaptive Opus DTX &amp; Packet-Loss FEC</title>
</head>
<body>
  <main aria-label="R27-F45 Adaptive Opus FEC Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F45: Adaptive Opus DTX &amp; Packet-Loss FEC</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f45-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f45-create-heading">
      <h2 id="f45-create-heading">Create Opus Codec FEC Profile</h2>
      <form id="f45-create-form">
        <label>Profile Name <input name="profile_name" required maxlength="128" placeholder="rural-3g-voice"></label>
        <label>Max Bitrate (kbps) <input name="max_bitrate_kbps" type="number" value="32" min="8" max="128"></label>
        <button type="submit">Create Profile</button>
      </form>
    </section>

    <section aria-labelledby="f45-update-heading">
      <h2 id="f45-update-heading">Update Opus Codec FEC Profile</h2>
      <form id="f45-update-form">
        <label>Profile ID <input name="profile_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Profile</button>
      </form>
    </section>

    <section aria-labelledby="f45-adapt-heading">
      <h2 id="f45-adapt-heading">Compute Dynamic RED/FEC Adaptation</h2>
      <form id="f45-adapt-form">
        <label>Profile ID <input name="profile_id" required></label>
        <label>Packet Loss (%) <input name="packet_loss_pct" type="number" step="0.5" value="15.0" min="0" max="50"></label>
        <button type="submit">Adapt Codec</button>
      </form>
      <pre id="f45-adapt-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f45-degraded-heading">
      <h2 id="f45-degraded-heading">Tenant Degraded Mode (Dynamic Bitrate Cap)</h2>
      <form id="f45-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable bandwidth-conserving narrowband bitrate cap</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f45-list-heading">
      <h2 id="f45-list-heading">Configured Opus FEC Profiles</h2>
      <ul id="f45-profile-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f45-state");
      const listEl = document.getElementById("f45-profile-list");
      const resultEl = document.getElementById("f45-adapt-result");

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
          const data = await apiFetch("/profiles");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.profile_name + " (cap=" + item.max_bitrate_kbps + "kbps, v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/profiles/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f45-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/profiles", {{
          method: "POST",
          body: JSON.stringify({{
            profile_name: String(fd.get("profile_name")),
            max_bitrate_kbps: Number(fd.get("max_bitrate_kbps")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f45-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const profileId = String(fd.get("profile_id"));
        await apiFetch("/profiles/" + encodeURIComponent(profileId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f45-adapt-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const profileId = String(fd.get("profile_id"));
        const out = await apiFetch("/profiles/" + encodeURIComponent(profileId) + "/adapt", {{
          method: "POST",
          body: JSON.stringify({{ packet_loss_pct: Number(fd.get("packet_loss_pct")) }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f45-degraded-form").addEventListener("submit", async (e) => {{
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
