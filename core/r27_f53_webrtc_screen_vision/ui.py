"""Interactive accessible HTML/JS CRUD console for R27-F53 WebRTC Screen-Vision."""

from __future__ import annotations

import html


def render_screen_vision_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F53 — Hardware-Accelerated WebRTC Screen-Vision</title>
</head>
<body>
  <main aria-label="R27-F53 WebRTC Screen-Vision Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F53: Hardware-Accelerated WebRTC Screen-Vision</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f53-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f53-create-heading">
      <h2 id="f53-create-heading">Create Screen-Vision Pipeline</h2>
      <form id="f53-create-form">
        <label>Pipeline Name <input name="pipeline_name" required maxlength="128" placeholder="screen-vlm-prod"></label>
        <label>Resolution
          <select name="resolution">
            <option value="1080p">1080p</option>
            <option value="1440p">1440p</option>
            <option value="720p">720p</option>
          </select>
        </label>
        <label>Frame Diff Threshold (%) <input name="frame_diff_threshold_pct" type="number" step="0.1" value="5.0" min="0" max="100"></label>
        <label>VLM Target <input name="vlm_target" value="r38_vlm" maxlength="64"></label>
        <button type="submit">Create Pipeline</button>
      </form>
    </section>

    <section aria-labelledby="f53-update-heading">
      <h2 id="f53-update-heading">Update Screen-Vision Pipeline</h2>
      <form id="f53-update-form">
        <label>Pipeline ID <input name="pipeline_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Resolution
          <select name="resolution">
            <option value="1080p">1080p</option>
            <option value="1440p">1440p</option>
            <option value="720p">720p</option>
          </select>
        </label>
        <label>Frame Diff Threshold (%) <input name="frame_diff_threshold_pct" type="number" step="0.1" value="5.0" min="0" max="100"></label>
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

    <section aria-labelledby="f53-analyze-heading">
      <h2 id="f53-analyze-heading">Analyze Screen Frame</h2>
      <form id="f53-analyze-form">
        <label>Pipeline ID <input name="pipeline_id" required></label>
        <label>Frame Diff (%) <input name="frame_diff_pct" type="number" step="0.1" value="12.5" min="0" max="100" required></label>
        <label><input type="checkbox" name="pii_blur_applied" checked> PII Blur Applied</label>
        <button type="submit">Analyze Frame</button>
      </form>
      <pre id="f53-analyze-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f53-degraded-heading">
      <h2 id="f53-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f53-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable 720p coarse-diff fallback</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f53-list-heading">
      <h2 id="f53-list-heading">Configured Screen-Vision Pipelines</h2>
      <ul id="f53-pipeline-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f53-state");
      const listEl = document.getElementById("f53-pipeline-list");
      const resultEl = document.getElementById("f53-analyze-result");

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
            li.textContent = item.id + " — " + item.pipeline_name + " (" + item.resolution + ", threshold=" + item.frame_diff_threshold_pct + "%, v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Pipeline";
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

      document.getElementById("f53-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/pipelines", {{
          method: "POST",
          body: JSON.stringify({{
            pipeline_name: String(fd.get("pipeline_name")),
            resolution: String(fd.get("resolution")),
            frame_diff_threshold_pct: Number(fd.get("frame_diff_threshold_pct")),
            vlm_target: String(fd.get("vlm_target")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f53-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const pipelineId = String(fd.get("pipeline_id"));
        await apiFetch("/pipelines/" + encodeURIComponent(pipelineId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            resolution: String(fd.get("resolution")),
            frame_diff_threshold_pct: Number(fd.get("frame_diff_threshold_pct")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f53-analyze-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const pipelineId = String(fd.get("pipeline_id"));
        const out = await apiFetch("/pipelines/" + encodeURIComponent(pipelineId) + "/analyze-frame", {{
          method: "POST",
          body: JSON.stringify({{
            frame_diff_pct: Number(fd.get("frame_diff_pct")),
            pii_blur_applied: fd.get("pii_blur_applied") === "on",
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f53-degraded-form").addEventListener("submit", async (e) => {{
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
