"""Interactive accessible HTML/JS CRUD console for R27-F42 Semantic Turn-End Prediction Model."""

from __future__ import annotations

import html


def render_semantic_turn_end_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F42 — Semantic Turn-End Prediction Model</title>
</head>
<body>
  <main aria-label="R27-F42 Semantic Turn-End Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F42: Semantic Turn-End Prediction Model</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f42-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f42-create-heading">
      <h2 id="f42-create-heading">Create EOU Profile</h2>
      <form id="f42-create-form">
        <label>Profile Name <input name="profile_name" required maxlength="128" placeholder="default-english-eou"></label>
        <label>Locale <input name="locale" required value="en-US" maxlength="32"></label>
        <label>EOU Threshold <input name="eou_threshold" type="number" step="0.01" min="0.05" max="0.99" value="0.65"></label>
        <label>Silence Fallback (ms) <input name="silence_fallback_ms" type="number" min="50" max="10000" value="750"></label>
        <button type="submit">Create EOU Profile</button>
      </form>
    </section>

    <section aria-labelledby="f42-update-heading">
      <h2 id="f42-update-heading">Update EOU Profile</h2>
      <form id="f42-update-form">
        <label>Profile ID <input name="profile_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update EOU Profile</button>
      </form>
    </section>

    <section aria-labelledby="f42-predict-heading">
      <h2 id="f42-predict-heading">Predict Turn End</h2>
      <form id="f42-predict-form">
        <label>Profile ID <input name="profile_id" required></label>
        <label>Transcript Tail <input name="transcript_tail" required maxlength="2000" placeholder="Sure, let us book that for Tuesday."></label>
        <label>Silence Duration (ms) <input name="silence_ms" type="number" min="0" max="30000" value="320"></label>
        <button type="submit">Predict Turn End</button>
      </form>
      <pre id="f42-predict-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f42-degraded-heading">
      <h2 id="f42-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f42-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable silence_vad_fallback degraded mode</label>
        <button type="submit">Toggle Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f42-list-heading">
      <h2 id="f42-list-heading">Configured EOU Profiles</h2>
      <ul id="f42-profile-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f42-state");
      const listEl = document.getElementById("f42-profile-list");
      const resultEl = document.getElementById("f42-predict-result");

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
          const data = await apiFetch("/profiles");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.profile_name + " (" + item.locale + ", thr=" + item.eou_threshold + ", fb=" + item.silence_fallback_ms + "ms, v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Profile";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/profiles/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f42-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/profiles", {{
          method: "POST",
          body: JSON.stringify({{
            profile_name: String(fd.get("profile_name")),
            locale: String(fd.get("locale")),
            eou_threshold: Number(fd.get("eou_threshold")),
            silence_fallback_ms: Number(fd.get("silence_fallback_ms")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f42-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const profileId = String(fd.get("profile_id"));
        await apiFetch("/profiles/" + encodeURIComponent(profileId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f42-predict-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const profileId = String(fd.get("profile_id"));
        const out = await apiFetch("/profiles/" + encodeURIComponent(profileId) + "/predict", {{
          method: "POST",
          body: JSON.stringify({{
            transcript_tail: String(fd.get("transcript_tail")),
            silence_ms: Number(fd.get("silence_ms")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f42-degraded-form").addEventListener("submit", async (e) => {{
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
