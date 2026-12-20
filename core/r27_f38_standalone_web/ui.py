"""Accessible WCAG 2.2 AA HTML/JS standalone web shell for R27-F38."""

from __future__ import annotations

import html


def render_standalone_web_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible standalone web console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>R27-F38 — Standalone Web Application</title>
</head>
<body>
  <a href="#f38-main-content">Skip to main content</a>
  <header>
    <h1>R27-F38: Standalone Web Application</h1>
    <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f38-state" role="status" aria-live="polite">loading</span></p>
    <div id="f38-degraded-banner" role="alert" aria-live="assertive" hidden>
      Degraded mode is active for this tenant. New workspaces will start in degraded state.
    </div>
    <nav aria-label="Standalone primary routes">
      <ul>
        <li><a href="#/rooms" data-route="/rooms">/rooms</a></li>
        <li><a href="#/sip" data-route="/sip">/sip</a></li>
        <li><a href="#/agents" data-route="/agents">/agents</a></li>
        <li><a href="#/recordings" data-route="/recordings">/recordings</a></li>
        <li><a href="#/telemetry" data-route="/telemetry">/telemetry</a></li>
        <li><a href="#/keys" data-route="/keys">/keys</a></li>
      </ul>
    </nav>
  </header>

  <main id="f38-main-content" aria-label="R27-F38 Standalone Web Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <section aria-labelledby="f38-palette-heading">
      <h2 id="f38-palette-heading">Command Palette (Cmd/Ctrl+K)</h2>
      <form id="f38-palette-form" role="search">
        <label for="f38-palette-input">Search routes and workspaces</label>
        <input id="f38-palette-input" name="q" type="search" placeholder="Type a route or workspace name (Cmd/Ctrl+K)" autocomplete="off">
        <button type="submit">Search</button>
      </form>
      <ul id="f38-palette-results" aria-live="polite"></ul>
    </section>

    <section aria-labelledby="f38-onboarding-heading">
      <h2 id="f38-onboarding-heading">Onboarding Checklist</h2>
      <ol id="f38-onboarding-list">
        <li>Create your first standalone workspace</li>
        <li>Enable required L1 routes (/rooms, /sip, /agents, /recordings, /telemetry, /keys)</li>
        <li>Verify command palette search and live event stream</li>
        <li>Mark workspace onboarding complete</li>
      </ol>
    </section>

    <section aria-labelledby="f38-create-heading">
      <h2 id="f38-create-heading">Create Workspace</h2>
      <form id="f38-create-form">
        <label>Workspace Name <input name="workspace_name" required maxlength="128" placeholder="Primary Operations"></label>
        <label>Theme Token <input name="theme_token" value="system" maxlength="64"></label>
        <label>Enabled Routes (comma-separated) <input name="enabled_routes" required value="/rooms,/sip,/agents,/recordings,/telemetry,/keys"></label>
        <label><input type="checkbox" name="onboarding_completed"> Onboarding completed</label>
        <button type="submit">Create Workspace</button>
      </form>
    </section>

    <section aria-labelledby="f38-update-heading">
      <h2 id="f38-update-heading">Update Workspace</h2>
      <form id="f38-update-form">
        <label>Workspace ID <input name="workspace_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>New Name <input name="workspace_name" maxlength="128"></label>
        <label>Theme Token <input name="theme_token" maxlength="64"></label>
        <label>Status
          <select name="status">
            <option value="">(unchanged)</option>
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Workspace</button>
      </form>
    </section>

    <section aria-labelledby="f38-degraded-heading">
      <h2 id="f38-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f38-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable per-tenant degraded mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f38-list-heading">
      <h2 id="f38-list-heading">Standalone Workspaces</h2>
      <ul id="f38-workspace-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f38-state");
      const bannerEl = document.getElementById("f38-degraded-banner");
      const listEl = document.getElementById("f38-workspace-list");
      const paletteInput = document.getElementById("f38-palette-input");
      const paletteResults = document.getElementById("f38-palette-results");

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
          const data = await apiFetch("/workspaces");
          const degraded = Boolean(data.degraded_mode);
          bannerEl.hidden = !degraded;
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = degraded ? "degraded" : "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            const routes = (item.enabled_routes || []).join(", ");
            li.textContent = item.id + " — " + item.workspace_name + " [theme=" + item.theme_token + ", routes=" + routes + ", status=" + item.status + ", v" + item.version + "] ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/workspaces/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
              await refresh();
            }});
            li.appendChild(delBtn);
            listEl.appendChild(li);
          }}
          stateEl.textContent = degraded ? "degraded" : "active";
        }} catch (_err) {{
          stateEl.textContent = "error";
        }}
      }}

      document.addEventListener("keydown", (e) => {{
        if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {{
          e.preventDefault();
          paletteInput.focus();
        }}
      }});

      document.getElementById("f38-palette-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const q = String(paletteInput.value || "").trim();
        const out = await apiFetch("/command-palette?q=" + encodeURIComponent(q));
        paletteResults.innerHTML = "";
        for (const entry of out.results || []) {{
          const li = document.createElement("li");
          li.textContent = entry.kind + ": " + entry.label + " (" + entry.target + ")";
          paletteResults.appendChild(li);
        }}
      }});

      document.getElementById("f38-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const routes = String(fd.get("enabled_routes") || "")
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        await apiFetch("/workspaces", {{
          method: "POST",
          body: JSON.stringify({{
            workspace_name: String(fd.get("workspace_name")),
            theme_token: String(fd.get("theme_token") || "system"),
            enabled_routes: routes,
            onboarding_completed: fd.get("onboarding_completed") === "on",
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f38-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const workspaceId = String(fd.get("workspace_id"));
        const body = {{ expected_version: Number(fd.get("expected_version")) }};
        const name = String(fd.get("workspace_name") || "").trim();
        const theme = String(fd.get("theme_token") || "").trim();
        const status = String(fd.get("status") || "").trim();
        if (name) body.workspace_name = name;
        if (theme) body.theme_token = theme;
        if (status) body.status = status;
        await apiFetch("/workspaces/" + encodeURIComponent(workspaceId), {{
          method: "PATCH",
          body: JSON.stringify(body),
        }});
        await refresh();
      }});

      document.getElementById("f38-degraded-form").addEventListener("submit", async (e) => {{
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
