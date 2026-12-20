"""Interactive accessible HTML/JS CRUD console for R27-F63 Client-Side Background Blur & Virtual Set."""

from __future__ import annotations

import html


def render_bg_blur_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/Update(PATCH)/Delete/Evaluate/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F63 — Client-Side Background Blur &amp; Virtual Set</title>
</head>
<body>
  <main aria-label="R27-F63 Client-Side Background Blur and Virtual Set Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F63: Client-Side Background Blur &amp; Virtual Set (On-Device Only)</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f63-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f63-create-heading">
      <h2 id="f63-create-heading">Create Background Blur / Virtual Set Profile</h2>
      <form id="f63-create-form">
        <label>Profile Name <input name="profile_name" required maxlength="128" placeholder="studio-default-30fps"></label>
        <label>Effect
          <select name="effect">
            <option value="blur_light">blur_light</option>
            <option value="blur_studio">blur_studio</option>
            <option value="virtual_set_office">virtual_set_office</option>
            <option value="virtual_set_brand">virtual_set_brand</option>
            <option value="none">none</option>
          </select>
        </label>
        <label>Processing Location
          <select name="processing_location">
            <option value="on_device" selected>on_device</option>
            <option value="cloud">cloud (blocked)</option>
          </select>
        </label>
        <label>Target FPS <input name="target_fps" type="number" min="15" max="60" value="30" required></label>
        <label>CPU Budget (%) <input name="cpu_budget_percent" type="number" step="0.5" min="0.5" max="25" value="8" required></label>
        <button type="submit">Create Profile</button>
      </form>
    </section>

    <section aria-labelledby="f63-update-heading">
      <h2 id="f63-update-heading">Update Video Profile (PATCH)</h2>
      <form id="f63-update-form">
        <label>Profile ID <input name="profile_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Effect
          <select name="effect">
            <option value="blur_light">blur_light</option>
            <option value="blur_studio">blur_studio</option>
            <option value="virtual_set_office">virtual_set_office</option>
            <option value="virtual_set_brand">virtual_set_brand</option>
            <option value="none">none</option>
          </select>
        </label>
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

    <section aria-labelledby="f63-eval-heading">
      <h2 id="f63-eval-heading">Evaluate Client GPU/CPU Telemetry</h2>
      <form id="f63-eval-form">
        <label>Profile ID <input name="profile_id" required></label>
        <label>GPU Tier
          <select name="gpu_tier">
            <option value="high_end">high_end</option>
            <option value="mid_range" selected>mid_range</option>
            <option value="low_end">low_end</option>
          </select>
        </label>
        <label>CPU Percent <input name="cpu_percent" type="number" step="0.5" min="0" max="100" value="6" required></label>
        <label>Target FPS <input name="target_fps" type="number" min="1" max="60" value="30" required></label>
        <label>Processing Location
          <select name="processing_location">
            <option value="on_device" selected>on_device</option>
            <option value="cloud">cloud (blocked)</option>
          </select>
        </label>
        <button type="submit">Evaluate Frame Budget</button>
      </form>
      <pre id="f63-eval-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f63-degraded-heading">
      <h2 id="f63-degraded-heading">Toggle Degraded Mode (passthrough_no_segmentation)</h2>
      <form id="f63-degraded-form">
        <label><input type="checkbox" name="enabled"> Force passthrough with no segmentation</label>
        <label>Reason <input name="reason" maxlength="256" placeholder="manual override"></label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f63-list-heading">
      <h2 id="f63-list-heading">Configured Video Profiles</h2>
      <ul id="f63-profile-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f63-state");
      const listEl = document.getElementById("f63-profile-list");
      const evalResultEl = document.getElementById("f63-eval-result");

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
            stateEl.textContent = data.degraded_mode ? "degraded" : "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent =
              item.id +
              " — " +
              item.profile_name +
              " (" +
              item.effect +
              ", " +
              item.target_fps +
              "fps, v" +
              item.version +
              ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Profile";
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

      document.getElementById("f63-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/profiles", {{
          method: "POST",
          body: JSON.stringify({{
            profile_name: String(fd.get("profile_name")),
            effect: String(fd.get("effect")),
            processing_location: String(fd.get("processing_location")),
            target_fps: Number(fd.get("target_fps")),
            cpu_budget_percent: Number(fd.get("cpu_budget_percent")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f63-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const profileId = String(fd.get("profile_id"));
        await apiFetch("/profiles/" + encodeURIComponent(profileId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            effect: String(fd.get("effect")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f63-eval-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const profileId = String(fd.get("profile_id"));
        const out = await apiFetch("/profiles/" + encodeURIComponent(profileId) + "/evaluate", {{
          method: "POST",
          body: JSON.stringify({{
            gpu_tier: String(fd.get("gpu_tier")),
            cpu_percent: Number(fd.get("cpu_percent")),
            target_fps: Number(fd.get("target_fps")),
            processing_location: String(fd.get("processing_location")),
          }}),
        }});
        evalResultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f63-degraded-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/degraded-mode", {{
          method: "POST",
          body: JSON.stringify({{
            enabled: fd.get("enabled") === "on",
            reason: String(fd.get("reason") || ""),
          }}),
        }});
        await refresh();
      }});

      refresh();
    }})();
  </script>
</body>
</html>
"""
