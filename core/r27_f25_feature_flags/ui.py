"""Interactive accessible HTML/JS CRUD console for R27-F25 Feature Flags SDK."""

from __future__ import annotations

import html


def render_feature_flags_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F25 — Feature Flags &amp; Controlled Rollout SDK</title>
</head>
<body>
  <main aria-label="R27-F25 Feature Flags Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F25: R16 Feature Flags &amp; Controlled Rollout SDK</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f25-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f25-create-heading">
      <h2 id="f25-create-heading">Create Feature Flag</h2>
      <form id="f25-create-form">
        <label>Flag Key <input name="flag_key" required maxlength="128" placeholder="barge-in-v2"></label>
        <label>Rollout % <input name="rollout_pct" type="number" value="25" min="0" max="100"></label>
        <label>Default Variant <input name="default_variant" value="control" required></label>
        <label>Treatment Variant <input name="treatment_variant" value="treatment" required></label>
        <button type="submit">Create Flag</button>
      </form>
    </section>

    <section aria-labelledby="f25-update-heading">
      <h2 id="f25-update-heading">Update Feature Flag</h2>
      <form id="f25-update-form">
        <label>Flag ID <input name="flag_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Flag</button>
      </form>
    </section>

    <section aria-labelledby="f25-eval-heading">
      <h2 id="f25-eval-heading">Evaluate Deterministic Sticky Bucket</h2>
      <form id="f25-eval-form">
        <label>Flag ID <input name="flag_id" required></label>
        <label>Subject Key <input name="subject_key" required placeholder="caller-12345"></label>
        <button type="submit">Evaluate</button>
      </form>
      <pre id="f25-eval-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f25-degraded-heading">
      <h2 id="f25-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f25-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded fail-safe default variant mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f25-list-heading">
      <h2 id="f25-list-heading">Active Feature Flags</h2>
      <ul id="f25-flag-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f25-state");
      const listEl = document.getElementById("f25-flag-list");
      const resultEl = document.getElementById("f25-eval-result");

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
          const data = await apiFetch("/flags");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.flag_key + " (" + item.rollout_pct + "%, v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/flags/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f25-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/flags", {{
          method: "POST",
          body: JSON.stringify({{
            flag_key: String(fd.get("flag_key")),
            rollout_pct: Number(fd.get("rollout_pct")),
            default_variant: String(fd.get("default_variant")),
            treatment_variant: String(fd.get("treatment_variant")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f25-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const flagId = String(fd.get("flag_id"));
        await apiFetch("/flags/" + encodeURIComponent(flagId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f25-eval-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const flagId = String(fd.get("flag_id"));
        const out = await apiFetch("/flags/" + encodeURIComponent(flagId) + "/evaluate", {{
          method: "POST",
          body: JSON.stringify({{ subject_key: String(fd.get("subject_key")) }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f25-degraded-form").addEventListener("submit", async (e) => {{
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
