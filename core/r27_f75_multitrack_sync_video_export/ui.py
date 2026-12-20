"""Accessible interactive CRUD UI console for R27-F75 Multi-Track Synchronized Video-Clip Export."""

from __future__ import annotations

import html


def render_multitrack_export_console(
    *, tenant_id: str, api_base: str, degraded: bool
) -> str:
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    initial_state = "degraded" if degraded else "active"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F75 — Multi-Track Synchronized Video-Clip Export Console</title>
</head>
<body>
  <main aria-label="R27-F75 Multitrack Export Console" data-tenant="{safe_tenant}" data-api-base="{safe_api}">
    <header>
      <h1>R27-F75 — Multi-Track Synchronized Video-Clip Export</h1>
      <p>Tenant: <strong>{safe_tenant}</strong></p>
      <div id="status-banner" role="status" aria-live="polite" data-state="{initial_state}">
        <span data-aria-state="loading" hidden>Loading ISO export jobs...</span>
        <span data-aria-state="empty" hidden>No multi-track export jobs found.</span>
        <span data-aria-state="error" role="alert" hidden>Request failed.</span>
        <span data-aria-state="active" {"hidden" if degraded else ""}>Active — Studio ISO MP4/WAV (&lt;5ms A/V Drift)</span>
        <span data-aria-state="degraded" {"" if degraded else "hidden"}>Degraded — Audio-Only ISO Fallback</span>
      </div>
    </header>

    <section aria-label="Create Export Job">
      <h2>Create Synchronized ISO Export Job</h2>
      <form id="create-export-form">
        <label for="job-name">Export Name</label>
        <input id="job-name" name="name" type="text" required value="Podcast Episode 42 ISO">
        <label for="job-room">Room ID</label>
        <input id="job-room" name="room_id" type="text" required value="studio-room-01">
        <label for="job-format">Container Format</label>
        <select id="job-format" name="container_format">
          <option value="iso_mp4_wav">iso_mp4_wav</option>
          <option value="iso_mov_wav">iso_mov_wav</option>
          <option value="audio_wav_only">audio_wav_only</option>
        </select>
        <label for="job-drift">Measured A/V Drift (ms)</label>
        <input id="job-drift" name="av_drift_ms" type="number" step="0.1" value="1.8" required>
        <label><input id="job-acl" name="recording_acl_verified" type="checkbox" checked> R22 Recording ACL Verified</label>
        <button type="submit">Create Export Job</button>
      </form>
    </section>

    <section aria-label="Update Export Job">
      <h2>Update Export Job</h2>
      <form id="update-export-form">
        <label for="update-id">Job ID</label>
        <input id="update-id" name="id" type="text" required>
        <label for="update-version">Version</label>
        <input id="update-version" name="version" type="number" min="1" value="1" required>
        <label for="update-hook">R23/R09 Hook Status</label>
        <select id="update-hook" name="r23_r09_hook_status">
          <option value="queued">queued</option>
          <option value="aligned">aligned</option>
          <option value="exported_r2">exported_r2</option>
          <option value="hook_dispatched">hook_dispatched</option>
        </select>
        <button type="submit">Patch Export Job</button>
      </form>
    </section>

    <section aria-label="Delete Export Job">
      <h2>Delete Export Job</h2>
      <form id="delete-export-form">
        <label for="delete-id">Job ID</label>
        <input id="delete-id" name="id" type="text" required>
        <button type="submit">Delete Job</button>
      </form>
    </section>

    <section aria-label="Degraded Mode Control">
      <h2>Degraded Mode</h2>
      <form id="degraded-form">
        <label><input id="degraded-toggle" type="checkbox" {"checked" if degraded else ""}> Enable Audio-Only ISO Fallback</label>
        <button type="submit">Apply Mode</button>
      </form>
    </section>

    <section aria-label="Export Jobs List">
      <h2>Synchronized Export Jobs</h2>
      <button id="refresh-btn" type="button">Refresh Jobs</button>
      <ul id="jobs-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    const API_BASE = "{safe_api}";
    const authHeaders = () => {{
      const token = window.sessionStorage.getItem("live_call_token") || "";
      const apiKey = window.sessionStorage.getItem("live_call_api_key") || "";
      const headers = {{ "Content-Type": "application/json" }};
      if (token) headers["Authorization"] = "Bearer " + token;
      if (apiKey) headers["X-API-Key"] = apiKey;
      return headers;
    }};

    function setAriaState(state, message) {{
      const banner = document.getElementById("status-banner");
      banner.dataset.state = state;
      banner.querySelectorAll("[data-aria-state]").forEach((el) => {{
        el.hidden = el.dataset.ariaState !== state;
        if (!el.hidden && message) el.textContent = message;
      }});
    }}

    async function loadJobs() {{
      setAriaState("loading");
      try {{
        const res = await fetch(API_BASE + '/exports', {{ headers: authHeaders(), credentials: "same-origin" }});
        if (!res.ok) throw new Error("HTTP " + res.status);
        const data = await res.json();
        const list = document.getElementById("jobs-list");
        list.innerHTML = "";
        const items = data.items || [];
        if (items.length === 0) {{
          setAriaState(data.degraded_mode ? "degraded" : "empty");
          return;
        }}
        items.forEach((item) => {{
          const li = document.createElement("li");
          li.textContent = item.id + " | " + item.name + " | drift=" + item.av_drift_ms + "ms | " + item.r23_r09_hook_status + " (v" + item.version + ")";
          list.appendChild(li);
        }});
        setAriaState(data.degraded_mode ? "degraded" : "active");
      }} catch (err) {{
        setAriaState("error", "Failed to load export jobs: " + err.message);
      }}
    }}

    document.getElementById("create-export-form").addEventListener("submit", async (e) => {{
      e.preventDefault();
      const body = {{
        name: document.getElementById("job-name").value,
        room_id: document.getElementById("job-room").value,
        container_format: document.getElementById("job-format").value,
        av_drift_ms: parseFloat(document.getElementById("job-drift").value),
        recording_acl_verified: document.getElementById("job-acl").checked,
      }};
      const res = await fetch(API_BASE + '/exports', {{
        method: "POST",
        headers: authHeaders(),
        credentials: "same-origin",
        body: JSON.stringify(body),
      }});
      if (!res.ok) {{
        setAriaState("error", "Create failed: HTTP " + res.status);
        return;
      }}
      await loadJobs();
    }});

    document.getElementById("update-export-form").addEventListener("submit", async (e) => {{
      e.preventDefault();
      const id = document.getElementById("update-id").value;
      const version = parseInt(document.getElementById("update-version").value, 10);
      const r23_r09_hook_status = document.getElementById("update-hook").value;
      const res = await fetch(API_BASE + "/" + encodeURIComponent(id), {{
        method: "PATCH",
        headers: authHeaders(),
        credentials: "same-origin",
        body: JSON.stringify({{ version, r23_r09_hook_status }}),
      }});
      if (!res.ok) {{
        setAriaState("error", "Patch failed: HTTP " + res.status);
        return;
      }}
      await loadJobs();
    }});

    document.getElementById("delete-export-form").addEventListener("submit", async (e) => {{
      e.preventDefault();
      const id = document.getElementById("delete-id").value;
      const res = await fetch(API_BASE + "/" + encodeURIComponent(id), {{
        method: "DELETE",
        headers: authHeaders(),
        credentials: "same-origin",
      }});
      if (!res.ok) {{
        setAriaState("error", "Delete failed: HTTP " + res.status);
        return;
      }}
      await loadJobs();
    }});

    document.getElementById("degraded-form").addEventListener("submit", async (e) => {{
      e.preventDefault();
      const enabled = document.getElementById("degraded-toggle").checked;
      const res = await fetch(API_BASE + "/degraded-mode", {{
        method: "POST",
        headers: authHeaders(),
        credentials: "same-origin",
        body: JSON.stringify({{ enabled }}),
      }});
      if (!res.ok) {{
        setAriaState("error", "Degraded toggle failed: HTTP " + res.status);
        return;
      }}
      setAriaState(enabled ? "degraded" : "active");
    }});

    document.getElementById("refresh-btn").addEventListener("click", loadJobs);
  </script>
</body>
</html>
"""
