"""Interactive accessible HTML/JS CRUD console for R27-F14 Hybrid Lexical-Vector Search."""

from __future__ import annotations

import html


def render_hybrid_search_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F14 — Hybrid Lexical-Vector Search Console</title>
</head>
<body>
  <main aria-label="R27-F14 Hybrid Search Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F14: R24 Hybrid Lexical-Vector Search Adapter</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f14-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f14-create-heading">
      <h2 id="f14-create-heading">Create Search Index</h2>
      <form id="f14-create-form">
        <label>Index Name <input name="index_name" required maxlength="128" placeholder="kb-primary"></label>
        <label>RRF k <input name="rrf_k" type="number" value="60" min="1" max="500"></label>
        <label>BM25 Weight <input name="bm25_weight" type="number" step="0.1" value="0.5" min="0" max="1"></label>
        <label>Vector Weight <input name="vector_weight" type="number" step="0.1" value="0.5" min="0" max="1"></label>
        <button type="submit">Create Index</button>
      </form>
    </section>

    <section aria-labelledby="f14-update-heading">
      <h2 id="f14-update-heading">Update Search Index</h2>
      <form id="f14-update-form">
        <label>Index ID <input name="index_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Index</button>
      </form>
    </section>

    <section aria-labelledby="f14-doc-heading">
      <h2 id="f14-doc-heading">Upsert Document &amp; Vector</h2>
      <form id="f14-doc-form">
        <label>Index ID <input name="index_id" required></label>
        <label>Title <input name="title" required maxlength="200"></label>
        <label>Content <textarea name="content" required></textarea></label>
        <label>Embedding (comma floats) <input name="embedding" value="0.1,0.8,0.3,0.5"></label>
        <button type="submit">Index Document</button>
      </form>
    </section>

    <section aria-labelledby="f14-query-heading">
      <h2 id="f14-query-heading">Hybrid RRF Search</h2>
      <form id="f14-query-form">
        <label>Index ID <input name="index_id" required></label>
        <label>Query Text <input name="query_text" required></label>
        <label>Query Vector <input name="query_vector" value="0.1,0.8,0.3,0.5"></label>
        <label>Top K <input name="top_k" type="number" value="5" min="1" max="50"></label>
        <button type="submit">Search</button>
      </form>
      <pre id="f14-results" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f14-degraded-heading">
      <h2 id="f14-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f14-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded lexical-only fallback</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f14-list-heading">
      <h2 id="f14-list-heading">Active Search Indexes</h2>
      <ul id="f14-index-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f14-state");
      const listEl = document.getElementById("f14-index-list");
      const resultsEl = document.getElementById("f14-results");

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
          const data = await apiFetch("/indexes");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.index_name + " (" + item.status + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/indexes/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f14-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/indexes", {{
          method: "POST",
          body: JSON.stringify({{
            index_name: String(fd.get("index_name")),
            rrf_k: Number(fd.get("rrf_k")),
            bm25_weight: Number(fd.get("bm25_weight")),
            vector_weight: Number(fd.get("vector_weight")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f14-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const idxId = String(fd.get("index_id"));
        await apiFetch("/indexes/" + encodeURIComponent(idxId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f14-doc-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const emb = String(fd.get("embedding")).split(",").map((x) => Number(x.trim())).filter((n) => !Number.isNaN(n));
        const idxId = String(fd.get("index_id"));
        await apiFetch("/indexes/" + encodeURIComponent(idxId) + "/documents", {{
          method: "POST",
          body: JSON.stringify({{
            title: String(fd.get("title")),
            content: String(fd.get("content")),
            embedding: emb,
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f14-query-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const qv = String(fd.get("query_vector")).split(",").map((x) => Number(x.trim())).filter((n) => !Number.isNaN(n));
        const idxId = String(fd.get("index_id"));
        const out = await apiFetch("/indexes/" + encodeURIComponent(idxId) + "/search", {{
          method: "POST",
          body: JSON.stringify({{
            query_text: String(fd.get("query_text")),
            query_vector: qv,
            top_k: Number(fd.get("top_k")),
          }}),
        }});
        resultsEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f14-degraded-form").addEventListener("submit", async (e) => {{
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
