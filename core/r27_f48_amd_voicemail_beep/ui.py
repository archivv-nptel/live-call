"""Interactive accessible HTML/JS CRUD console for R27-F48 Answering-Machine & Voicemail-Beep AMD."""

from __future__ import annotations

import html


def render_amd_voicemail_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F48 — Answering-Machine &amp; Voicemail-Beep AMD</title>
</head>
<body>
  <main aria-label="R27-F48 AMD Voicemail Beep Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F48: Answering-Machine &amp; Voicemail-Beep AMD</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f48-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f48-create-heading">
      <h2 id="f48-create-heading">Create AMD Detector</h2>
      <form id="f48-create-form">
        <label>Detector Name <input name="detector_name" required maxlength="128" placeholder="outbound-amd-1khz"></label>
        <label>Beep Frequency (Hz) <input name="beep_freq_hz" type="number" value="1000" min="300" max="3400"></label>
        <label>Max Detect (ms) <input name="max_detect_ms" type="number" value="1100" min="100" max="1199"></label>
        <label><input type="checkbox" name="tcpa_compliant" checked> TCPA Compliant</label>
        <button type="submit">Create Detector</button>
      </form>
    </section>

    <section aria-labelledby="f48-update-heading">
      <h2 id="f48-update-heading">Update AMD Detector</h2>
      <form id="f48-update-form">
        <label>Detector ID <input name="detector_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Detector</button>
      </form>
    </section>

    <section aria-labelledby="f48-classify-heading">
      <h2 id="f48-classify-heading">Classify Call Audio</h2>
      <form id="f48-classify-form">
        <label>Detector ID <input name="detector_id" required></label>
        <label>Call ID <input name="call_id" required placeholder="call-12345"></label>
        <label>Greeting Duration (ms) <input name="greeting_duration_ms" type="number" value="1200" min="0" max="30000"></label>
        <label><input type="checkbox" name="beep_detected"> Beep Detected</label>
        <label><input type="checkbox" name="live_human_speech_override"> Live Human Speech Override</label>
        <button type="submit">Classify Audio</button>
      </form>
      <pre id="f48-classify-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f48-degraded-heading">
      <h2 id="f48-degraded-heading">Tenant Degraded Mode (Human Passthrough)</h2>
      <form id="f48-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable human passthrough degraded mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f48-list-heading">
      <h2 id="f48-list-heading">Configured AMD Detectors</h2>
      <ul id="f48-detector-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f48-state");
      const listEl = document.getElementById("f48-detector-list");
      const resultEl = document.getElementById("f48-classify-result");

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
          const data = await apiFetch("/detectors");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.detector_name + " (beep=" + item.beep_freq_hz + "Hz, max=" + item.max_detect_ms + "ms, v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/detectors/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f48-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/detectors", {{
          method: "POST",
          body: JSON.stringify({{
            detector_name: String(fd.get("detector_name")),
            beep_freq_hz: Number(fd.get("beep_freq_hz")),
            max_detect_ms: Number(fd.get("max_detect_ms")),
            tcpa_compliant: fd.get("tcpa_compliant") === "on",
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f48-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const detectorId = String(fd.get("detector_id"));
        await apiFetch("/detectors/" + encodeURIComponent(detectorId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f48-classify-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const detectorId = String(fd.get("detector_id"));
        const out = await apiFetch("/detectors/" + encodeURIComponent(detectorId) + "/classify", {{
          method: "POST",
          body: JSON.stringify({{
            call_id: String(fd.get("call_id")),
            greeting_duration_ms: Number(fd.get("greeting_duration_ms")),
            beep_detected: fd.get("beep_detected") === "on",
            live_human_speech_override: fd.get("live_human_speech_override") === "on",
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f48-degraded-form").addEventListener("submit", async (e) => {{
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
