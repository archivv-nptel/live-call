"""Interactive accessible HTML/JS CRUD console for R27-F51 Call-Session Replay & Diff."""

from __future__ import annotations

import html


def render_call_session_replay_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F51 — Deterministic Call-Session Replay &amp; Diff</title>
</head>
<body>
  <main aria-label="R27-F51 Deterministic Call-Session Replay &amp; Diff Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F51: Deterministic Call-Session Replay &amp; Diff</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f51-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f51-create-heading">
      <h2 id="f51-create-heading">Create Replay Session</h2>
      <form id="f51-create-form">
        <label>Session Name <input name="session_name" required maxlength="128" placeholder="prod-regression-replay-01"></label>
        <label>Call ID <input name="call_id" required maxlength="128" placeholder="call-2026-0001"></label>
        <label>Format Mode
          <select name="format_mode">
            <option value="opus_event_json">opus_event_json</option>
            <option value="event_json_only_fallback">event_json_only_fallback</option>
          </select>
        </label>
        <label><input type="checkbox" name="pii_masked" checked> PII Masked</label>
        <button type="submit">Create Session</button>
      </form>
    </section>

    <section aria-labelledby="f51-update-heading">
      <h2 id="f51-update-heading">Update Replay Session</h2>
      <form id="f51-update-form">
        <label>Session ID <input name="session_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Session</button>
      </form>
    </section>

    <section aria-labelledby="f51-diff-heading">
      <h2 id="f51-diff-heading">Run Replay Diff</h2>
      <form id="f51-diff-form">
        <label>Session ID <input name="session_id" required></label>
        <label>Baseline Turn (ms) <input name="baseline_turn_ms" type="number" min="0" value="320" required></label>
        <label>Candidate Turn (ms) <input name="candidate_turn_ms" type="number" min="0" value="285" required></label>
        <button type="submit">Run Replay Diff</button>
      </form>
      <pre id="f51-diff-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f51-delete-heading">
      <h2 id="f51-delete-heading">Delete Replay Session</h2>
      <form id="f51-delete-form">
        <label>Session ID <input name="session_id" required></label>
        <button type="submit">Delete Session</button>
      </form>
    </section>

    <section aria-labelledby="f51-degraded-heading">
      <h2 id="f51-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f51-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable event_json_only_fallback mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f51-list-heading">
      <h2 id="f51-list-heading">Replay Sessions</h2>
      <ul id="f51-session-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f51-state");
      const listEl = document.getElementById("f51-session-list");
      const diffResultEl = document.getElementById("f51-diff-result");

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
          const data = await apiFetch("/sessions");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.session_name + " (call=" + item.call_id + ", " + item.format_mode + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Session";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/sessions/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f51-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/sessions", {{
          method: "POST",
          body: JSON.stringify({{
            session_name: String(fd.get("session_name")),
            call_id: String(fd.get("call_id")),
            format_mode: String(fd.get("format_mode")),
            pii_masked: fd.get("pii_masked") === "on",
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f51-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const sessionId = String(fd.get("session_id"));
        await apiFetch("/sessions/" + encodeURIComponent(sessionId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f51-diff-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const sessionId = String(fd.get("session_id"));
        const out = await apiFetch("/sessions/" + encodeURIComponent(sessionId) + "/replay-diff", {{
          method: "POST",
          body: JSON.stringify({{
            baseline_turn_ms: Number(fd.get("baseline_turn_ms")),
            candidate_turn_ms: Number(fd.get("candidate_turn_ms")),
          }}),
        }});
        diffResultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f51-delete-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const sessionId = String(fd.get("session_id"));
        await apiFetch("/sessions/" + encodeURIComponent(sessionId), {{ method: "DELETE" }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f51-degraded-form").addEventListener("submit", async (e) => {{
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
