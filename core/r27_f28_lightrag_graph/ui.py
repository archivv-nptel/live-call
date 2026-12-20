"""Interactive accessible HTML/JS CRUD console for R27-F28 LightRAG Graph."""

from __future__ import annotations

import html


def render_lightrag_graph_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F28 — LightRAG Multi-Hop Context Enrichment</title>
</head>
<body>
  <main aria-label="R27-F28 LightRAG Graph Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F28: R42 LightRAG Multi-Hop Context Enrichment</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f28-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f28-create-heading">
      <h2 id="f28-create-heading">Create Knowledge Graph</h2>
      <form id="f28-create-form">
        <label>Graph Name <input name="graph_name" required maxlength="128" placeholder="support-kb-dag"></label>
        <label>Nodes (comma-separated) <input name="nodes" required placeholder="billing,refund,policy"></label>
        <label>Edges (JSON array) <textarea name="edges" required rows="3" placeholder='[{{"source":"billing","target":"refund","relation":"covers"}}]'></textarea></label>
        <button type="submit">Create Graph</button>
      </form>
    </section>

    <section aria-labelledby="f28-update-heading">
      <h2 id="f28-update-heading">Update Knowledge Graph</h2>
      <form id="f28-update-form">
        <label>Graph ID <input name="graph_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Graph</button>
      </form>
    </section>

    <section aria-labelledby="f28-query-heading">
      <h2 id="f28-query-heading">Run 2-Hop Context Query</h2>
      <form id="f28-query-form">
        <label>Graph ID <input name="graph_id" required></label>
        <label>Seed Node <input name="seed_node" required placeholder="billing"></label>
        <label>Max Hops <input name="max_hops" type="number" value="2" min="1" max="2"></label>
        <button type="submit">Run Query</button>
      </form>
      <pre id="f28-query-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f28-degraded-heading">
      <h2 id="f28-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f28-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded 1-hop fallback mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f28-list-heading">
      <h2 id="f28-list-heading">Knowledge Graphs</h2>
      <ul id="f28-graph-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f28-state");
      const listEl = document.getElementById("f28-graph-list");
      const resultEl = document.getElementById("f28-query-result");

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
          const data = await apiFetch("/graphs");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.graph_name + " (v" + item.version + ", " + item.status + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/graphs/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f28-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const nodes = String(fd.get("nodes")).split(",").map((s) => s.trim()).filter(Boolean);
        let edges = [];
        try {{
          edges = JSON.parse(String(fd.get("edges") || "[]"));
        }} catch (_err) {{
          stateEl.textContent = "error";
          resultEl.textContent = "Invalid edges JSON";
          return;
        }}
        await apiFetch("/graphs", {{
          method: "POST",
          body: JSON.stringify({{
            graph_name: String(fd.get("graph_name")),
            nodes: nodes,
            edges: edges,
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f28-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const graphId = String(fd.get("graph_id"));
        await apiFetch("/graphs/" + encodeURIComponent(graphId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f28-query-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const graphId = String(fd.get("graph_id"));
        const out = await apiFetch("/graphs/" + encodeURIComponent(graphId) + "/query", {{
          method: "POST",
          body: JSON.stringify({{
            seed_node: String(fd.get("seed_node")),
            max_hops: Number(fd.get("max_hops")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f28-degraded-form").addEventListener("submit", async (e) => {{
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
