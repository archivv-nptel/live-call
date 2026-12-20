"""Interactive accessible HTML/JS CRUD console for R27-F58 Real-Time Audio Deepfake & Spoof Guard."""

from __future__ import annotations

import html


def render_deepfake_spoof_guard_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/Update(PATCH)/Delete/Score/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F58 — Real-Time Audio Deepfake &amp; Spoof Guard</title>
</head>
<body>
  <main aria-label="R27-F58 Real-Time Audio Deepfake and Spoof Guard Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F58: Real-Time Audio Deepfake &amp; Spoof Guard</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f58-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f58-create-heading">
      <h2 id="f58-create-heading">Create Spoof Guard Policy</h2>
      <form id="f58-create-form">
        <label>Policy Name <input name="policy_name" required maxlength="128" placeholder="prod-voice-guard-01"></label>
        <label>Spoof Threshold <input name="spoof_threshold" type="number" step="0.01" min="0" max="1" value="0.75" required></label>
        <label>ONNX Model ID <input name="onnx_model_id" required maxlength="128" value="aasist-onnx-int8"></label>
        <button type="submit">Create Policy</button>
      </form>
    </section>

    <section aria-labelledby="f58-update-heading">
      <h2 id="f58-update-heading">Update Spoof Guard Policy (PATCH)</h2>
      <form id="f58-update-form">
        <label>Policy ID <input name="policy_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Spoof Threshold <input name="spoof_threshold" type="number" step="0.01" min="0" max="1"></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="disabled">disabled</option>
          </select>
        </label>
        <button type="submit">Update Policy</button>
      </form>
    </section>

    <section aria-labelledby="f58-score-heading">
      <h2 id="f58-score-heading">Score Call Audio for Spoof Risk</h2>
      <form id="f58-score-form">
        <label>Policy ID <input name="policy_id" required></label>
        <label>Call ID <input name="call_id" required placeholder="call-9001"></label>
        <label>Spoof Score <input name="spoof_score" type="number" step="0.01" min="0" max="1" value="0.20" required></label>
        <button type="submit">Score Audio</button>
      </form>
      <pre id="f58-score-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f58-degraded-heading">
      <h2 id="f58-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f58-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable fail-safe step_up_otp_all mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f58-list-heading">
      <h2 id="f58-list-heading">Configured Spoof Guard Policies</h2>
      <ul id="f58-policy-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f58-state");
      const listEl = document.getElementById("f58-policy-list");
      const resultEl = document.getElementById("f58-score-result");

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
          const data = await apiFetch("/policies");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.policy_name + " (threshold=" + item.spoof_threshold + ", model=" + item.onnx_model_id + ", status=" + item.status + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Policy";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/policies/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f58-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/policies", {{
          method: "POST",
          body: JSON.stringify({{
            policy_name: String(fd.get("policy_name")),
            spoof_threshold: Number(fd.get("spoof_threshold")),
            onnx_model_id: String(fd.get("onnx_model_id")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f58-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const policyId = String(fd.get("policy_id"));
        const payload = {{
          expected_version: Number(fd.get("expected_version")),
          status: String(fd.get("status")),
        }};
        const thresholdRaw = fd.get("spoof_threshold");
        if (thresholdRaw !== null && String(thresholdRaw).trim() !== "") {{
          payload.spoof_threshold = Number(thresholdRaw);
        }}
        await apiFetch("/policies/" + encodeURIComponent(policyId), {{
          method: "PATCH",
          body: JSON.stringify(payload),
        }});
        await refresh();
      }});

      document.getElementById("f58-score-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const policyId = String(fd.get("policy_id"));
        const out = await apiFetch("/policies/" + encodeURIComponent(policyId) + "/score", {{
          method: "POST",
          body: JSON.stringify({{
            call_id: String(fd.get("call_id")),
            spoof_score: Number(fd.get("spoof_score")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f58-degraded-form").addEventListener("submit", async (e) => {{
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
