"""Interactive accessible HTML/JS CRUD console for R27-F70 Voice-Agent Prompt & Latency Canary Roll."""

from __future__ import annotations

import html


def render_canary_rollout_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/Update(PATCH)/Delete/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F70 — Voice-Agent Prompt &amp; Latency Canary Roll</title>
</head>
<body>
  <main aria-label="R27-F70 Voice-Agent Prompt and Latency Canary Roll Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F70: Voice-Agent Prompt &amp; Latency Canary Roll</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f70-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f70-create-heading">
      <h2 id="f70-create-heading">Create Canary Rollout</h2>
      <form id="f70-create-form">
        <label>Rollout Name <input name="rollout_name" required maxlength="128" placeholder="prompt-v4-canary"></label>
        <label>Prompt Version <input name="prompt_version" required maxlength="64" value="v4.2.0"></label>
        <label>Traffic Percent <input name="traffic_percent" type="number" min="1" max="50" value="5" required></label>
        <label>Min Eval Calls <input name="min_eval_calls" type="number" min="10" max="5000" value="50" required></label>
        <button type="submit">Create Rollout</button>
      </form>
    </section>

    <section aria-labelledby="f70-update-heading">
      <h2 id="f70-update-heading">Update Canary Rollout (PATCH)</h2>
      <form id="f70-update-form">
        <label>Rollout ID <input name="rollout_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Traffic Percent <input name="traffic_percent" type="number" min="0" max="100" value="10"></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="rolled_back">rolled_back</option>
            <option value="promoted">promoted</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Rollout</button>
      </form>
    </section>

    <section aria-labelledby="f70-eval-heading">
      <h2 id="f70-eval-heading">Evaluate Canary Telemetry</h2>
      <form id="f70-eval-form">
        <label>Rollout ID <input name="rollout_id" required></label>
        <label>Sample Calls <input name="sample_calls" type="number" min="1" value="60" required></label>
        <label>Canary MOS <input name="canary_mos" type="number" step="0.1" min="1.0" max="5.0" value="4.1" required></label>
        <label>Canary P95 Latency (ms) <input name="canary_p95_latency_ms" type="number" step="1" min="10" max="5000" value="240" required></label>
        <button type="submit">Evaluate Canary</button>
      </form>
      <pre id="f70-eval-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f70-degraded-heading">
      <h2 id="f70-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f70-degraded-form">
        <label><input type="checkbox" name="enabled"> Freeze canary traffic at 0% (stable route only)</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f70-list-heading">
      <h2 id="f70-list-heading">Active &amp; Historical Canary Rollouts</h2>
      <ul id="f70-rollout-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f70-state");
      const listEl = document.getElementById("f70-rollout-list");
      const resultEl = document.getElementById("f70-eval-result");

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
          const data = await apiFetch("/rollouts");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.rollout_name + " (" + item.traffic_percent + "%, " + item.status + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Rollout";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/rollouts/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f70-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/rollouts", {{
          method: "POST",
          body: JSON.stringify({{
            rollout_name: String(fd.get("rollout_name")),
            prompt_version: String(fd.get("prompt_version")),
            traffic_percent: Number(fd.get("traffic_percent")),
            min_eval_calls: Number(fd.get("min_eval_calls")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f70-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const rolloutId = String(fd.get("rollout_id"));
        await apiFetch("/rollouts/" + encodeURIComponent(rolloutId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            traffic_percent: Number(fd.get("traffic_percent")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f70-eval-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const rolloutId = String(fd.get("rollout_id"));
        const out = await apiFetch("/rollouts/" + encodeURIComponent(rolloutId) + "/evaluate", {{
          method: "POST",
          body: JSON.stringify({{
            sample_calls: Number(fd.get("sample_calls")),
            canary_mos: Number(fd.get("canary_mos")),
            canary_p95_latency_ms: Number(fd.get("canary_p95_latency_ms")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f70-degraded-form").addEventListener("submit", async (e) => {{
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
