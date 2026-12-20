"""Interactive accessible HTML/JS CRUD console for R27-F43 Speculative Pre-Utterance LLM Warmup."""

from __future__ import annotations

import html


def render_speculative_warmup_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F43 — Speculative Pre-Utterance LLM Warmup</title>
</head>
<body>
  <main aria-label="R27-F43 Speculative LLM Warmup Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F43: Speculative Pre-Utterance LLM Warmup</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f43-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f43-create-heading">
      <h2 id="f43-create-heading">Create Warmup Policy</h2>
      <form id="f43-create-form">
        <label>Policy Name <input name="policy_name" required maxlength="128" placeholder="default-turn-warmup"></label>
        <label>Confidence Gate <input name="confidence_gate" type="number" step="0.01" min="0" max="1" value="0.75" required></label>
        <label>Max Prefetch Tokens <input name="max_prefetch_tokens" type="number" min="16" max="2048" value="128" required></label>
        <button type="submit">Create Policy</button>
      </form>
    </section>

    <section aria-labelledby="f43-update-heading">
      <h2 id="f43-update-heading">Update Warmup Policy</h2>
      <form id="f43-update-form">
        <label>Policy ID <input name="policy_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Policy</button>
      </form>
    </section>

    <section aria-labelledby="f43-prefetch-heading">
      <h2 id="f43-prefetch-heading">Trigger Speculative Prefetch</h2>
      <form id="f43-prefetch-form">
        <label>Policy ID <input name="policy_id" required></label>
        <label>Interim Transcript <input name="interim_transcript" required maxlength="1024" placeholder="I want to schedule a callback"></label>
        <label>Confidence <input name="confidence" type="number" step="0.01" min="0" max="1" value="0.82" required></label>
        <button type="submit">Trigger Prefetch</button>
      </form>
      <pre id="f43-prefetch-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f43-degraded-heading">
      <h2 id="f43-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f43-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded mode (bypass speculative prefetch)</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f43-list-heading">
      <h2 id="f43-list-heading">Active Warmup Policies</h2>
      <ul id="f43-policy-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f43-state");
      const listEl = document.getElementById("f43-policy-list");
      const resultEl = document.getElementById("f43-prefetch-result");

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
            li.textContent = item.id + " — " + item.policy_name + " (gate=" + item.confidence_gate + ", max_tokens=" + item.max_prefetch_tokens + ", " + item.status + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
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

      document.getElementById("f43-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/policies", {{
          method: "POST",
          body: JSON.stringify({{
            policy_name: String(fd.get("policy_name")),
            confidence_gate: Number(fd.get("confidence_gate")),
            max_prefetch_tokens: Number(fd.get("max_prefetch_tokens")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f43-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const policyId = String(fd.get("policy_id"));
        await apiFetch("/policies/" + encodeURIComponent(policyId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f43-prefetch-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const policyId = String(fd.get("policy_id"));
        const out = await apiFetch("/policies/" + encodeURIComponent(policyId) + "/prefetch", {{
          method: "POST",
          body: JSON.stringify({{
            interim_transcript: String(fd.get("interim_transcript")),
            confidence: Number(fd.get("confidence")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f43-degraded-form").addEventListener("submit", async (e) => {{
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
