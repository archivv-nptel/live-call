"""Interactive accessible HTML/JS CRUD console for R27-F65 Automated Post-Call QA & MOS Anomaly."""

from __future__ import annotations

import html


def render_post_call_qa_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/Update(PATCH)/Delete/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F65 — Automated Post-Call QA &amp; MOS Anomaly</title>
</head>
<body>
  <main aria-label="R27-F65 Automated Post-Call QA and MOS Anomaly Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F65: Automated Post-Call QA &amp; MOS Anomaly</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f65-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f65-create-heading">
      <h2 id="f65-create-heading">Create QA &amp; MOS Monitor</h2>
      <form id="f65-create-form">
        <label>Monitor Name <input name="monitor_name" required maxlength="128" placeholder="prod-mos-guard"></label>
        <label>Min MOS Threshold <input name="min_mos_threshold" type="number" step="0.1" min="1.0" max="5.0" value="3.2" required></label>
        <label>Max Jitter (ms) <input name="max_jitter_ms" type="number" step="1" min="1" max="500" value="40" required></label>
        <label>Alert Channel
          <select name="alert_channel">
            <option value="r07_telemetry">r07_telemetry</option>
            <option value="r21_ticket">r21_ticket</option>
            <option value="webhook">webhook</option>
          </select>
        </label>
        <button type="submit">Create Monitor</button>
      </form>
    </section>

    <section aria-labelledby="f65-update-heading">
      <h2 id="f65-update-heading">Update Monitor (PATCH)</h2>
      <form id="f65-update-form">
        <label>Monitor ID <input name="monitor_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Min MOS Threshold <input name="min_mos_threshold" type="number" step="0.1" min="1.0" max="5.0" value="3.5"></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Monitor</button>
      </form>
    </section>

    <section aria-labelledby="f65-eval-heading">
      <h2 id="f65-eval-heading">Evaluate Post-Call Metrics (No Audio Retained)</h2>
      <form id="f65-eval-form">
        <label>Monitor ID <input name="monitor_id" required></label>
        <label>Call ID <input name="call_id" required placeholder="call-456"></label>
        <label>MOS Score <input name="mos_score" type="number" step="0.1" min="1.0" max="5.0" value="4.1" required></label>
        <label>Jitter (ms) <input name="jitter_ms" type="number" step="0.1" min="0" max="2000" value="12" required></label>
        <button type="submit">Evaluate Call</button>
      </form>
      <pre id="f65-eval-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f65-degraded-heading">
      <h2 id="f65-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f65-degraded-form">
        <label><input type="checkbox" name="enabled"> Metrics-only anomaly detection (disable LLM QA)</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f65-list-heading">
      <h2 id="f65-list-heading">Configured QA Monitors</h2>
      <ul id="f65-monitor-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f65-state");
      const listEl = document.getElementById("f65-monitor-list");
      const resultEl = document.getElementById("f65-eval-result");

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
          const data = await apiFetch("/monitors");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.monitor_name + " (MOS>=" + item.min_mos_threshold + ", jitter<=" + item.max_jitter_ms + "ms, v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Monitor";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/monitors/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f65-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/monitors", {{
          method: "POST",
          body: JSON.stringify({{
            monitor_name: String(fd.get("monitor_name")),
            min_mos_threshold: Number(fd.get("min_mos_threshold")),
            max_jitter_ms: Number(fd.get("max_jitter_ms")),
            alert_channel: String(fd.get("alert_channel")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f65-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const monitorId = String(fd.get("monitor_id"));
        await apiFetch("/monitors/" + encodeURIComponent(monitorId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            min_mos_threshold: Number(fd.get("min_mos_threshold")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f65-eval-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const monitorId = String(fd.get("monitor_id"));
        const out = await apiFetch("/monitors/" + encodeURIComponent(monitorId) + "/evaluate", {{
          method: "POST",
          body: JSON.stringify({{
            call_id: String(fd.get("call_id")),
            mos_score: Number(fd.get("mos_score")),
            jitter_ms: Number(fd.get("jitter_ms")),
            rx_packets: 1200,
            tx_packets: 1180,
            silence_ratio: 0.1,
            vad_energy_active: true,
            audio_retained: false,
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f65-degraded-form").addEventListener("submit", async (e) => {{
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
