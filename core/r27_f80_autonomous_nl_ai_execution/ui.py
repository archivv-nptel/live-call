"""Accessible Interactive HTML/JS CRUD UI Console for R27-F80."""

from __future__ import annotations

import html


def render_f80_ui(
    *,
    tenant_id: str,
    api_base: str,
    degraded: bool,
) -> str:
    """Render accessible CRUD UI console for R27-F80 Autonomous NL AI Execution."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    mode_label = "degraded" if degraded else "active"
    mode_banner = (
        "Degraded Mode Active (deterministic_human_transfer_only)"
        if degraded
        else "Active Mode (livekit-mcp Guarded Autonomous Execution)"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F80 — Autonomous Natural-Language AI Execution Console</title>
</head>
<body>
  <main aria-label="R27-F80 Autonomous NL AI Execution Console" data-tenant="{safe_tenant}" data-state="{mode_label}">
    <header>
      <h1>R27-F80: Autonomous Natural-Language AI Execution</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | State: <span id="state-badge" role="status" aria-live="polite">{mode_banner}</span></p>
    </header>

    <section aria-label="Status Banner">
      <div id="loading-state" role="status" aria-live="polite" hidden>Loading executions...</div>
      <div id="empty-state" role="status" aria-live="polite" hidden>No autonomous executions yet.</div>
      <div id="error-state" role="alert" aria-live="assertive" hidden></div>
    </section>

    <section aria-label="Create Autonomous Execution">
      <h2>Create Guarded NL Execution</h2>
      <form id="create-form">
        <label>Execution Name <input id="name-input" name="name" required value="Bilingual PSTN Booking Agent"></label>
        <label>NL Prompt <input id="prompt-input" name="nl_prompt" value="Deploy 24/7 EN/ES inbound PSTN booking agent with warm transfer"></label>
        <label>Max Call Duration (min, max 30) <input id="duration-input" name="max_call_duration_min" type="number" value="25" max="30"></label>
        <button type="submit">Create Execution</button>
      </form>
    </section>

    <section aria-label="Update Execution">
      <h2>Update / Rollback Worker (PATCH)</h2>
      <form id="update-form">
        <label>Execution ID <input id="patch-id" name="id" required></label>
        <label>Version <input id="patch-version" name="version" type="number" value="1" required></label>
        <label>Worker Version <input id="patch-worker" name="worker_version" value="v1.1.0"></label>
        <button type="submit">Patch Execution</button>
      </form>
    </section>

    <section aria-label="Degraded Mode Controls">
      <h2>Degraded Mode Toggle</h2>
      <button id="toggle-degraded" type="button">Toggle Degraded Mode</button>
      <button id="refresh-btn" type="button">Refresh Executions</button>
    </section>

    <section aria-label="Executions List">
      <h2>Active Autonomous Executions</h2>
      <ul id="items-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    const API_BASE = "{safe_api}";
    let isDegraded = {"true" if degraded else "false"};

    function setState(mode, msg) {{
      document.getElementById("loading-state").hidden = mode !== "loading";
      document.getElementById("empty-state").hidden = mode !== "empty";
      const err = document.getElementById("error-state");
      err.hidden = mode !== "error";
      err.textContent = msg || "";
    }}

    async function loadItems() {{
      setState("loading");
      try {{
        const res = await fetch(API_BASE + "/executions?limit=50", {{ credentials: "same-origin" }});
        if (!res.ok) throw new Error("Failed to load executions (" + res.status + ")");
        const data = await res.json();
        const list = document.getElementById("items-list");
        list.innerHTML = "";
        if (!data.items || data.items.length === 0) {{
          setState("empty");
          return;
        }}
        setState("active");
        for (const item of data.items) {{
          const li = document.createElement("li");
          li.textContent = item.id + " | " + item.name + " | " + item.worker_version + " | " + item.execution_mode + " | v" + item.version + " ";
          const del = document.createElement("button");
          del.textContent = "Delete";
          del.onclick = async () => {{
            await fetch(API_BASE + "/executions/" + encodeURIComponent(item.id), {{ method: "DELETE", credentials: "same-origin" }});
            await loadItems();
          }};
          li.appendChild(del);
          list.appendChild(li);
        }}
      }} catch (e) {{
        setState("error", e.message);
      }}
    }}

    document.getElementById("create-form").addEventListener("submit", async (ev) => {{
      ev.preventDefault();
      try {{
        const payload = {{
          name: document.getElementById("name-input").value,
          nl_prompt: document.getElementById("prompt-input").value,
          max_call_duration_min: parseInt(document.getElementById("duration-input").value, 10),
        }};
        const res = await fetch(API_BASE + "/executions", {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          credentials: "same-origin",
          body: JSON.stringify(payload),
        }});
        if (!res.ok) throw new Error("Create failed (" + res.status + ")");
        await loadItems();
      }} catch (e) {{
        setState("error", e.message);
      }}
    }});

    document.getElementById("update-form").addEventListener("submit", async (ev) => {{
      ev.preventDefault();
      try {{
        const id = document.getElementById("patch-id").value;
        const payload = {{
          version: parseInt(document.getElementById("patch-version").value, 10),
          worker_version: document.getElementById("patch-worker").value,
        }};
        const res = await fetch(API_BASE + "/executions/" + encodeURIComponent(id), {{
          method: "PATCH",
          headers: {{ "Content-Type": "application/json" }},
          credentials: "same-origin",
          body: JSON.stringify(payload),
        }});
        if (!res.ok) throw new Error("Patch failed (" + res.status + ")");
        await loadItems();
      }} catch (e) {{
        setState("error", e.message);
      }}
    }});

    document.getElementById("toggle-degraded").addEventListener("click", async () => {{
      try {{
        const res = await fetch(API_BASE + "/degraded-mode", {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          credentials: "same-origin",
          body: JSON.stringify({{ enabled: !isDegraded }}),
        }});
        if (!res.ok) throw new Error("Degraded toggle failed (" + res.status + ")");
        const data = await res.json();
        isDegraded = Boolean(data.degraded_mode);
        document.getElementById("state-badge").textContent = data.effective_mode;
      }} catch (e) {{
        setState("error", e.message);
      }}
    }});

    document.getElementById("refresh-btn").addEventListener("click", loadItems);
  </script>
</body>
</html>
"""
