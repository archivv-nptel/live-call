"""Accessible Interactive HTML/JS CRUD UI Console for R27-F79."""

from __future__ import annotations

import html


def render_f79_ui(
    *,
    tenant_id: str,
    api_base: str,
    degraded: bool,
) -> str:
    """Render accessible CRUD UI console for R27-F79 Open-Weight AI Model Voice Stacks."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    mode_label = "degraded" if degraded else "active"
    mode_banner = (
        "Degraded Mode Active (budget_l4_cpu_fallback)"
        if degraded
        else "Active Mode (Commercial-Safe Open-Weight Voice Stack)"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F79 — Open-Weight AI Model Research &amp; Voice Stack Console</title>
</head>
<body>
  <main aria-label="R27-F79 Open-Weight Voice Stack Console" data-tenant="{safe_tenant}" data-state="{mode_label}">
    <header>
      <h1>R27-F79: Open-Weight AI Model Research &amp; Voice Stack</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | State: <span id="state-badge" role="status" aria-live="polite">{mode_banner}</span></p>
    </header>

    <section aria-label="Status Banner">
      <div id="loading-state" role="status" aria-live="polite" hidden>Loading voice stacks...</div>
      <div id="empty-state" role="status" aria-live="polite" hidden>No voice stacks configured yet.</div>
      <div id="error-state" role="alert" aria-live="assertive" hidden></div>
    </section>

    <section aria-label="Create Voice Stack">
      <h2>Create Commercial-Safe Voice Stack</h2>
      <form id="create-form">
        <label>Stack Name <input id="name-input" name="name" required value="L40S Balanced Production Stack"></label>
        <label>Combo Tier
          <select id="tier-input" name="combo_tier">
            <option value="budget_l4">budget_l4 (L4 $0.69/hr)</option>
            <option value="balanced_l40s" selected>balanced_l40s (L40S $1.09/hr)</option>
            <option value="enterprise_h100">enterprise_h100 (H100 $2.89/hr)</option>
          </select>
        </label>
        <label>EOT Model <input id="eot-input" name="eot_model" value="pipecat-smart-turn-v3.2"></label>
        <label>P95 Turn Latency (ms) <input id="latency-input" name="p95_turn_latency_ms" type="number" step="0.1" value="520.0"></label>
        <button type="submit">Create Stack</button>
      </form>
    </section>

    <section aria-label="Update Voice Stack">
      <h2>Update Voice Stack (PATCH)</h2>
      <form id="update-form">
        <label>Stack ID <input id="patch-id" name="id" required></label>
        <label>Version <input id="patch-version" name="version" type="number" value="1" required></label>
        <label>P95 Turn Latency (ms) <input id="patch-latency" name="p95_turn_latency_ms" type="number" step="0.1" value="490.0"></label>
        <button type="submit">Patch Stack</button>
      </form>
    </section>

    <section aria-label="Degraded Mode Controls">
      <h2>Degraded Mode Toggle</h2>
      <button id="toggle-degraded" type="button">Toggle Degraded Mode</button>
      <button id="refresh-btn" type="button">Refresh Stacks</button>
    </section>

    <section aria-label="Voice Stacks List">
      <h2>Configured Voice Stacks</h2>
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
        const res = await fetch(API_BASE + "/stacks?limit=50", {{ credentials: "same-origin" }});
        if (!res.ok) throw new Error("Failed to load stacks (" + res.status + ")");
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
          li.textContent = item.id + " | " + item.name + " | " + item.combo_tier + " | $" + item.est_cost_per_voice_min_usd + "/min | v" + item.version + " ";
          const del = document.createElement("button");
          del.textContent = "Delete";
          del.onclick = async () => {{
            await fetch(API_BASE + "/stacks/" + encodeURIComponent(item.id), {{ method: "DELETE", credentials: "same-origin" }});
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
          combo_tier: document.getElementById("tier-input").value,
          eot_model: document.getElementById("eot-input").value,
          p95_turn_latency_ms: parseFloat(document.getElementById("latency-input").value),
        }};
        const res = await fetch(API_BASE + "/stacks", {{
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
          p95_turn_latency_ms: parseFloat(document.getElementById("patch-latency").value),
        }};
        const res = await fetch(API_BASE + "/stacks/" + encodeURIComponent(id), {{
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
