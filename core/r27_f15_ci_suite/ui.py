"""Interactive accessible HTML/JS CRUD console for R27-F15 CI Suite."""

from __future__ import annotations

import html


def render_ci_suite_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F15 — Automated Contract, Load &amp; Regression CI Console</title>
</head>
<body>
  <main aria-label="R27-F15 CI Suite Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F15: Automated Contract, Load &amp; Regression CI Suite</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f15-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f15-create-heading">
      <h2 id="f15-create-heading">Create CI Quality Suite</h2>
      <form id="f15-create-form">
        <label>Suite Name <input name="suite_name" required maxlength="128" placeholder="core-contract-gate"></label>
        <label>Runtime Budget (s) <input name="runtime_budget_sec" type="number" value="480" min="10" max="3600"></label>
        <label>P95 Latency Budget (ms) <input name="p95_latency_budget_ms" type="number" value="250" min="10" max="10000"></label>
        <label>Error Rate Budget (%) <input name="error_rate_budget_pct" type="number" step="0.1" value="0.5" min="0" max="100"></label>
        <button type="submit">Create Suite</button>
      </form>
    </section>

    <section aria-labelledby="f15-update-heading">
      <h2 id="f15-update-heading">Update CI Quality Suite</h2>
      <form id="f15-update-form">
        <label>Suite ID <input name="suite_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Suite</button>
      </form>
    </section>

    <section aria-labelledby="f15-run-heading">
      <h2 id="f15-run-heading">Record CI Snapshot Run</h2>
      <form id="f15-run-form">
        <label>Suite ID <input name="suite_id" required></label>
        <label>Commit SHA <input name="commit_sha" required minlength="7" maxlength="64"></label>
        <label>Total Tests <input name="total_tests" type="number" value="100" min="1"></label>
        <label>Failed Tests <input name="failed_tests" type="number" value="0" min="0"></label>
        <label>Skipped Tests <input name="skipped_tests" type="number" value="0" min="0"></label>
        <label>Runtime (s) <input name="runtime_sec" type="number" step="0.1" value="42.5" min="0"></label>
        <label>P95 Latency (ms) <input name="p95_latency_ms" type="number" step="0.1" value="120" min="0"></label>
        <button type="submit">Evaluate Run</button>
      </form>
      <pre id="f15-run-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f15-degraded-heading">
      <h2 id="f15-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f15-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded contract-only mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f15-list-heading">
      <h2 id="f15-list-heading">Configured CI Suites</h2>
      <ul id="f15-suite-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f15-state");
      const listEl = document.getElementById("f15-suite-list");
      const resultEl = document.getElementById("f15-run-result");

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
          const data = await apiFetch("/suites");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.suite_name + " (" + item.status + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/suites/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f15-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/suites", {{
          method: "POST",
          body: JSON.stringify({{
            suite_name: String(fd.get("suite_name")),
            runtime_budget_sec: Number(fd.get("runtime_budget_sec")),
            p95_latency_budget_ms: Number(fd.get("p95_latency_budget_ms")),
            error_rate_budget_pct: Number(fd.get("error_rate_budget_pct")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f15-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const suiteId = String(fd.get("suite_id"));
        await apiFetch("/suites/" + encodeURIComponent(suiteId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f15-run-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const suiteId = String(fd.get("suite_id"));
        const out = await apiFetch("/suites/" + encodeURIComponent(suiteId) + "/runs", {{
          method: "POST",
          body: JSON.stringify({{
            commit_sha: String(fd.get("commit_sha")),
            contract_passed: true,
            total_tests: Number(fd.get("total_tests")),
            failed_tests: Number(fd.get("failed_tests")),
            skipped_tests: Number(fd.get("skipped_tests")),
            runtime_sec: Number(fd.get("runtime_sec")),
            p95_latency_ms: Number(fd.get("p95_latency_ms")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f15-degraded-form").addEventListener("submit", async (e) => {{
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
