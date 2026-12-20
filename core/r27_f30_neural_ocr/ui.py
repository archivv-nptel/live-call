"""Interactive accessible HTML/JS CRUD console for R27-F30 Neural OCR & Attachment Ingestion."""

from __future__ import annotations

import html


def render_neural_ocr_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F30 — Neural OCR &amp; Attachment Ingestion</title>
</head>
<body>
  <main aria-label="R27-F30 Neural OCR Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F30: R34 Neural OCR &amp; R43 Attachment Ingestion</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f30-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f30-create-heading">
      <h2 id="f30-create-heading">Create OCR Ingestion Pipeline</h2>
      <form id="f30-create-form">
        <label>Pipeline Name <input name="pipeline_name" required maxlength="128" placeholder="invoice-ocr"></label>
        <label>Confidence Threshold <input name="confidence_threshold" type="number" step="0.05" value="0.85" min="0.1" max="0.99"></label>
        <button type="submit">Create Pipeline</button>
      </form>
    </section>

    <section aria-labelledby="f30-update-heading">
      <h2 id="f30-update-heading">Update OCR Ingestion Pipeline</h2>
      <form id="f30-update-form">
        <label>Pipeline ID <input name="pipeline_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Pipeline</button>
      </form>
    </section>

    <section aria-labelledby="f30-extract-heading">
      <h2 id="f30-extract-heading">Ingest &amp; Extract Attachment</h2>
      <form id="f30-extract-form">
        <label>Pipeline ID <input name="pipeline_id" required></label>
        <label>Filename <input name="filename" required value="receipt.png"></label>
        <label>Raw Text Payload <textarea name="raw_text" required>Item,Qty,Total&#10;Voice Minutes,120,12.00</textarea></label>
        <label>Observed Confidence <input name="observed_confidence" type="number" step="0.05" value="0.92" min="0.0" max="1.0"></label>
        <button type="submit">Run OCR</button>
      </form>
      <pre id="f30-extract-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f30-degraded-heading">
      <h2 id="f30-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f30-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded CPU-fast-path only mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f30-list-heading">
      <h2 id="f30-list-heading">Configured OCR Pipelines</h2>
      <ul id="f30-pipe-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f30-state");
      const listEl = document.getElementById("f30-pipe-list");
      const resultEl = document.getElementById("f30-extract-result");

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
          const data = await apiFetch("/pipelines");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.pipeline_name + " (thr=" + item.confidence_threshold + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/pipelines/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f30-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/pipelines", {{
          method: "POST",
          body: JSON.stringify({{
            pipeline_name: String(fd.get("pipeline_name")),
            confidence_threshold: Number(fd.get("confidence_threshold")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f30-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const pipeId = String(fd.get("pipeline_id"));
        await apiFetch("/pipelines/" + encodeURIComponent(pipeId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f30-extract-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const pipeId = String(fd.get("pipeline_id"));
        const out = await apiFetch("/pipelines/" + encodeURIComponent(pipeId) + "/extract", {{
          method: "POST",
          body: JSON.stringify({{
            filename: String(fd.get("filename")),
            raw_text: String(fd.get("raw_text")),
            observed_confidence: Number(fd.get("observed_confidence")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f30-degraded-form").addEventListener("submit", async (e) => {{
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
