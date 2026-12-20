"""Interactive accessible HTML/JS CRUD console for R27-F35 Autonomous Domain Agent v2."""

from __future__ import annotations

import html


def render_autonomous_agent_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F35 — Self-Optimizing Autonomous Domain Agent v2</title>
</head>
<body>
  <main aria-label="R27-F35 Autonomous Agent Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F35: Self-Optimizing Autonomous Domain Agent v2</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f35-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f35-create-heading">
      <h2 id="f35-create-heading">Create Bounded ReAct State Graph</h2>
      <form id="f35-create-form">
        <label>Agent Name <input name="agent_name" required maxlength="128" placeholder="triage-agent-v2"></label>
        <label>Max Steps <input name="max_steps" type="number" value="6" min="1" max="32"></label>
        <button type="submit">Create Agent Graph</button>
      </form>
    </section>

    <section aria-labelledby="f35-update-heading">
      <h2 id="f35-update-heading">Update Autonomous Agent Graph</h2>
      <form id="f35-update-form">
        <label>Graph ID <input name="graph_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Agent Graph</button>
      </form>
    </section>

    <section aria-labelledby="f35-run-heading">
      <h2 id="f35-run-heading">Execute Bounded Plan-Execute Run</h2>
      <form id="f35-run-form">
        <label>Graph ID <input name="graph_id" required></label>
        <label>Goal Prompt <input name="goal_prompt" required maxlength="2000" value="resolve billing inquiry"></label>
        <button type="submit">Execute Run</button>
      </form>
      <pre id="f35-run-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f35-degraded-heading">
      <h2 id="f35-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f35-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded human-in-the-loop review mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f35-list-heading">
      <h2 id="f35-list-heading">Configured Autonomous Agent Graphs</h2>
      <ul id="f35-graph-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f35-state");
      const listEl = document.getElementById("f35-graph-list");
      const resultEl = document.getElementById("f35-run-result");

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
          const data = await apiFetch("/agents");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.agent_name + " (max_steps=" + item.max_steps + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/agents/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f35-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/agents", {{
          method: "POST",
          body: JSON.stringify({{
            agent_name: String(fd.get("agent_name")),
            max_steps: Number(fd.get("max_steps")),
            nodes: ["plan", "act", "verify"],
            edges: [["plan", "act"], ["act", "verify"]],
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f35-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const graphId = String(fd.get("graph_id"));
        await apiFetch("/agents/" + encodeURIComponent(graphId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f35-run-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const graphId = String(fd.get("graph_id"));
        const out = await apiFetch("/agents/" + encodeURIComponent(graphId) + "/run", {{
          method: "POST",
          body: JSON.stringify({{ goal_prompt: String(fd.get("goal_prompt")) }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f35-degraded-form").addEventListener("submit", async (e) => {{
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
