"""Interactive accessible HTML/JS CRUD console for R27-F76 Predictive Call-Queue Wait-Time & Callback."""

from __future__ import annotations

import html


def render_queue_callback_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/PATCH/DELETE/Callback/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F76 — Predictive Call-Queue Wait-Time &amp; Callback</title>
</head>
<body>
  <main aria-label="R27-F76 Predictive Call-Queue Wait-Time and Callback Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F76: Predictive Call-Queue Wait-Time &amp; Callback</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f76-state" role="status" aria-live="polite" aria-busy="true">loading</span> | Mode: <span id="f76-mode" aria-live="polite">predictive_callback_routing</span></p>
      <p>ETA error SLA &lt; 15%. Callbacks require explicit caller opt-in consent. Queue spikes automatically offer AI resolution.</p>
    </header>

    <section aria-labelledby="f76-create-heading">
      <h2 id="f76-create-heading">Create Call Queue</h2>
      <form id="f76-create-form">
        <label>Queue Name <input name="name" required maxlength="160" placeholder="Priority Support Queue"></label>
        <label>Queue Depth <input name="queue_depth" type="number" min="0" max="100000" value="12"></label>
        <label>Active Agents <input name="agents_active" type="number" min="0" max="10000" value="4"></label>
        <label>Avg Handle Time (sec) <input name="avg_handle_sec" type="number" step="0.1" min="0.1" max="86400" value="180.0"></label>
        <label>Actual Wait (sec, optional) <input name="actual_wait_sec" type="number" step="0.1" min="0" max="86400"></label>
        <label>Spike Threshold <input name="spike_threshold" type="number" min="1" max="100000" value="25"></label>
        <label><input type="checkbox" name="callback_opt_in" checked> Caller callback opt-in consent</label>
        <label><input type="checkbox" name="schedule_callback"> Schedule callback immediately</label>
        <button type="submit">Create Queue</button>
      </form>
    </section>

    <section aria-labelledby="f76-update-heading">
      <h2 id="f76-update-heading">Update Call Queue (PATCH)</h2>
      <form id="f76-update-form">
        <label>Queue ID <input name="queue_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Name <input name="name" maxlength="160"></label>
        <label>Queue Depth <input name="queue_depth" type="number" min="0" max="100000"></label>
        <label>Active Agents <input name="agents_active" type="number" min="0" max="10000"></label>
        <label>Avg Handle Time (sec) <input name="avg_handle_sec" type="number" step="0.1" min="0.1" max="86400"></label>
        <label>Actual Wait (sec) <input name="actual_wait_sec" type="number" step="0.1" min="0" max="86400"></label>
        <label>Spike Threshold <input name="spike_threshold" type="number" min="1" max="100000"></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="paused">paused</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Queue</button>
      </form>
    </section>

    <section aria-labelledby="f76-degraded-heading">
      <h2 id="f76-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f76-degraded-form">
        <label><input type="checkbox" name="enabled"> Switch to ai_resolution_first_fallback</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f76-list-heading">
      <h2 id="f76-list-heading">Active Call Queues</h2>
      <div id="f76-error" role="alert" aria-live="assertive" hidden></div>
      <p id="f76-empty" hidden>No call queues found.</p>
      <ul id="f76-queue-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f76-state");
      const modeEl = document.getElementById("f76-mode");
      const errorEl = document.getElementById("f76-error");
      const emptyEl = document.getElementById("f76-empty");
      const listEl = document.getElementById("f76-queue-list");

      function setState(state, message) {{
        stateEl.textContent = state;
        stateEl.setAttribute("aria-busy", state === "loading" ? "true" : "false");
        if (state === "error" && message) {{
          errorEl.textContent = message;
          errorEl.hidden = false;
        }} else {{
          errorEl.textContent = "";
          errorEl.hidden = true;
        }}
      }}

      async function apiFetch(path, options = {{}}) {{
        const res = await fetch(apiBase + path, {{
          credentials: "same-origin",
          headers: {{ "Content-Type": "application/json", ...(options.headers || {{}}) }},
          ...options,
        }});
        if (!res.ok) {{
          const txt = await res.text();
          setState("error", txt || ("HTTP " + res.status));
          throw new Error(txt || ("HTTP " + res.status));
        }}
        return res.json();
      }}

      async function refresh() {{
        setState("loading");
        try {{
          const data = await apiFetch("/queues");
          listEl.innerHTML = "";
          if (data.effective_mode) {{
            modeEl.textContent = data.effective_mode;
          }}
          if (!data.items || data.items.length === 0) {{
            emptyEl.hidden = false;
            setState(data.degraded_mode ? "degraded" : "empty");
            return;
          }}
          emptyEl.hidden = true;
          for (const item of data.items) {{
            const li = document.createElement("li");
            const errTxt = item.eta_error_pct === null || item.eta_error_pct === undefined ? "n/a" : (item.eta_error_pct + "%");
            li.textContent = item.id + " — " + item.name + " (depth=" + item.queue_depth + ", eta=" + item.estimated_wait_sec + "s, err=" + errTxt + ", sla_breached=" + item.eta_sla_breached + ", ai_offer=" + item.ai_resolution_offered + ", mode=" + item.effective_mode + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Queue";
            delBtn.setAttribute("aria-label", "DELETE " + item.id);
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/queues/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
              await refresh();
            }});
            li.appendChild(delBtn);
            listEl.appendChild(li);
          }}
          setState(data.degraded_mode ? "degraded" : "active");
        }} catch (_err) {{
          if (stateEl.textContent !== "error") {{
            setState("error", "Failed to load call queues.");
          }}
        }}
      }}

      document.getElementById("f76-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const payload = {{
          name: String(fd.get("name")),
          queue_depth: Number(fd.get("queue_depth") || 12),
          agents_active: Number(fd.get("agents_active") || 4),
          avg_handle_sec: Number(fd.get("avg_handle_sec") || 180.0),
          spike_threshold: Number(fd.get("spike_threshold") || 25),
          callback_opt_in: fd.get("callback_opt_in") === "on",
          schedule_callback: fd.get("schedule_callback") === "on",
        }};
        const actualRaw = String(fd.get("actual_wait_sec") || "").trim();
        if (actualRaw) {{
          payload.actual_wait_sec = Number(actualRaw);
        }}
        await apiFetch("/queues", {{
          method: "POST",
          body: JSON.stringify(payload),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f76-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const queueId = String(fd.get("queue_id"));
        const payload = {{
          expected_version: Number(fd.get("expected_version")),
          status: String(fd.get("status")),
        }};
        const nameVal = String(fd.get("name") || "").trim();
        if (nameVal) {{
          payload.name = nameVal;
        }}
        for (const key of ["queue_depth", "agents_active", "avg_handle_sec", "actual_wait_sec", "spike_threshold"]) {{
          const raw = String(fd.get(key) || "").trim();
          if (raw) {{
            payload[key] = Number(raw);
          }}
        }}
        await apiFetch("/queues/" + encodeURIComponent(queueId), {{
          method: "PATCH",
          body: JSON.stringify(payload),
        }});
        await refresh();
      }});

      document.getElementById("f76-degraded-form").addEventListener("submit", async (e) => {{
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
