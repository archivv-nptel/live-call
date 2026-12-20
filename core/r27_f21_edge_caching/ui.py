"""Interactive accessible HTML/JS CRUD console for R27-F21 Edge Caching."""

from __future__ import annotations

import html


def render_edge_caching_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F21 — Edge Caching, Streaming &amp; Latency Optimization</title>
</head>
<body>
  <main aria-label="R27-F21 Edge Caching Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F21: Edge Caching, Streaming &amp; Latency Optimization</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f21-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f21-create-heading">
      <h2 id="f21-create-heading">Create Cache Policy</h2>
      <form id="f21-create-form">
        <label>Policy Name <input name="policy_name" required maxlength="128" placeholder="voice-edge-v1"></label>
        <label>TTL (seconds) <input name="ttl_seconds" type="number" min="1" max="86400" value="60" required></label>
        <label>Baseline P95 (ms) <input name="baseline_p95_ms" type="number" min="1" step="0.1" value="250" required></label>
        <label>Target Reduction (%) <input name="target_reduction_pct" type="number" min="0" max="99" step="0.1" value="40" required></label>
        <button type="submit">Create Policy</button>
      </form>
    </section>

    <section aria-labelledby="f21-update-heading">
      <h2 id="f21-update-heading">Update Cache Policy</h2>
      <form id="f21-update-form">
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

    <section aria-labelledby="f21-coalesce-heading">
      <h2 id="f21-coalesce-heading">Coalesced Lookup / Store</h2>
      <form id="f21-coalesce-form">
        <label>Policy ID <input name="policy_id" required></label>
        <label>Cache Key <input name="cache_key" required maxlength="256" placeholder="greeting:en-US"></label>
        <label>Observed P95 (ms) <input name="observed_p95_ms" type="number" min="0" step="0.1" value="120" required></label>
        <label>Payload (JSON object) <textarea name="payload" required>{{"prompt":"hello"}}</textarea></label>
        <button type="submit">Coalesce Lookup/Store</button>
      </form>
      <pre id="f21-coalesce-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f21-degraded-heading">
      <h2 id="f21-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f21-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded cache-bypass mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f21-list-heading">
      <h2 id="f21-list-heading">Edge Cache Policies</h2>
      <ul id="f21-policy-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f21-state");
      const listEl = document.getElementById("f21-policy-list");
      const resultEl = document.getElementById("f21-coalesce-result");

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
            stateEl.textContent = data.degraded_mode ? "degraded" : "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.policy_name + " [" + item.status + "] ttl=" + item.ttl_seconds + "s (v" + item.version + ") ";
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

      document.getElementById("f21-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/policies", {{
          method: "POST",
          body: JSON.stringify({{
            policy_name: String(fd.get("policy_name")),
            ttl_seconds: Number(fd.get("ttl_seconds")),
            baseline_p95_ms: Number(fd.get("baseline_p95_ms")),
            target_reduction_pct: Number(fd.get("target_reduction_pct")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f21-update-form").addEventListener("submit", async (e) => {{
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
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f21-coalesce-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const policyId = String(fd.get("policy_id"));
        const parsedPayload = JSON.parse(String(fd.get("payload")));
        const out = await apiFetch("/policies/" + encodeURIComponent(policyId) + "/coalesce", {{
          method: "POST",
          body: JSON.stringify({{
            cache_key: String(fd.get("cache_key")),
            observed_p95_ms: Number(fd.get("observed_p95_ms")),
            payload: parsedPayload,
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f21-degraded-form").addEventListener("submit", async (e) => {{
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
