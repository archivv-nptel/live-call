"""Accessible interactive ARIA CRUD HTML console for R27-F01 Sub-300ms Full-Duplex Voice Turn-Taking."""

from __future__ import annotations

import html
from typing import Any

ALLOWED_STATES: frozenset[str] = frozenset(
    {"loading", "empty", "error", "active", "degraded"}
)


def render_r27_f01_console(
    *,
    tenant_id: str,
    state: str,
    records: list[dict[str, Any]],
    error_message: str | None = None,
) -> str:
    """Render an accessible interactive CRUD HTML console for R27-F01 with all 5 UI states."""
    ui_state = state if state in ALLOWED_STATES else "error"
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_error = html.escape(error_message or "", quote=True)

    banners = {
        "loading": (
            '<div role="status" aria-live="polite" data-ui-state="loading">'
            "Loading sub-300ms full-duplex voice turn-taking checkpoints..."
            "</div>"
        ),
        "empty": (
            '<div role="status" aria-live="polite" data-ui-state="empty">'
            "No turn-taking DAG checkpoints found for this tenant."
            "</div>"
        ),
        "error": (
            '<div role="alert" aria-live="assertive" data-ui-state="error">'
            f"Turn-taking engine error: {safe_error or 'Unable to load turn-taking state.'}"
            "</div>"
        ),
        "degraded": (
            '<div role="status" aria-live="polite" data-ui-state="degraded">'
            "Degraded mode active: deterministic local VAD fallback engaged (<500ms SLA)."
            "</div>"
        ),
        "active": (
            '<div role="status" aria-live="polite" data-ui-state="active">'
            "Sub-300ms full-duplex voice turn-taking engine healthy (HMAC-SHA256 audit chain active)."
            "</div>"
        ),
    }

    rows: list[str] = []
    for rec in records:
        rec_id = html.escape(str(rec.get("id", "")), quote=True)
        status = html.escape(str(rec.get("status", "")), quote=True)
        ver = html.escape(str(rec.get("version", 1)), quote=True)
        checksum = html.escape(str(rec.get("audit_checksum", ""))[:16], quote=True)
        rows.append(
            "<tr>"
            f"<td><code>{rec_id}</code></td>"
            f"<td>{status}</td>"
            f"<td>v{ver}</td>"
            f"<td><code>{checksum}</code></td>"
            f'<td><button type="button" data-action="delete" data-id="{rec_id}">Delete</button></td>'
            "</tr>"
        )

    tbody = (
        "".join(rows)
        if rows
        else '<tr><td colspan="5">No checkpoints recorded.</td></tr>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Live Call R27-F01 — Sub-300ms Full-Duplex Voice Turn-Taking</title>
</head>
<body>
  <main role="main" aria-label="Sub-300ms Full-Duplex Voice Turn-Taking Console" data-tenant="{safe_tenant}" data-ui-state="{ui_state}">
    <header>
      <nav aria-label="Platform Navigation"><a href="/ui">Live Call Platform Console</a></nav>
      <h1>Sub-300ms Full-Duplex Voice Turn-Taking (R27-F01)</h1>
      <p>Tenant: <strong>{safe_tenant}</strong></p>
    </header>
    <section aria-label="Engine Status">
      {banners[ui_state]}
      <div id="f01-feedback" role="status" aria-live="polite"></div>
    </section>
    <section aria-label="Authentication Credentials">
      <label for="f01-api-key">API Key or Bearer Token</label>
      <input id="f01-api-key" name="api_key" type="password" autocomplete="off" placeholder="Enter X-API-Key or Bearer token">
      <button type="button" id="f01-toggle-degraded">Toggle Degraded Mode</button>
    </section>
    <section aria-label="Execute Turn-Taking DAG">
      <form id="f01-create-form" method="post" action="/api/v2/live_call/sub-300ms-full-duplex-voice-turn-taking">
        <label for="f01-idem">Idempotency Key</label>
        <input id="f01-idem" name="idempotency_key" type="text" required>
        <label for="f01-room">Room ID</label>
        <input id="f01-room" name="room_id" type="text" value="room-duplex-01" required>
        <label for="f01-profile">Latency Profile</label>
        <select id="f01-profile" name="latency_profile">
          <option value="min_latency">min_latency (&lt;300ms)</option>
          <option value="balanced">balanced</option>
          <option value="max_accuracy">max_accuracy</option>
        </select>
        <button type="submit">Compile &amp; Execute Turn-Taking DAG</button>
      </form>
    </section>
    <section aria-label="Update Checkpoint">
      <form id="f01-update-form" method="post">
        <label for="f01-upd-id">Checkpoint ID</label>
        <input id="f01-upd-id" name="record_id" type="text" required>
        <label for="f01-upd-ver">Expected Version</label>
        <input id="f01-upd-ver" name="expected_version" type="number" min="1" value="1" required>
        <label for="f01-upd-status">Target Status</label>
        <input id="f01-upd-status" name="status" type="text" value="COMPLETED" required>
        <button type="submit">Update Checkpoint</button>
      </form>
    </section>
    <section aria-label="Turn-Taking Checkpoints">
      <table>
        <caption>Deterministic Turn-Taking Checkpoints &amp; HMAC Audit Chain</caption>
        <thead>
          <tr>
            <th scope="col">Checkpoint ID</th>
            <th scope="col">Status</th>
            <th scope="col">Version</th>
            <th scope="col">Audit Checksum</th>
            <th scope="col">Actions</th>
          </tr>
        </thead>
        <tbody>
          {tbody}
        </tbody>
      </table>
    </section>
    <section data-state-panel="degraded" aria-label="Degraded Fallback Panel" hidden>Degraded fallback active</section>
  </main>
  <script>
    (function() {{
      const base = "/api/v2/live_call/sub-300ms-full-duplex-voice-turn-taking";
      const feedback = document.getElementById("f01-feedback");
      function authHeaders(extra) {{
        const raw = (document.getElementById("f01-api-key") || {{value: ""}}).value.trim();
        const hdrs = Object.assign({{"Content-Type": "application/json"}}, extra || {{}});
        if (raw.startsWith("Bearer ")) hdrs["Authorization"] = raw;
        else if (raw) hdrs["X-API-Key"] = raw;
        return hdrs;
      }}
      const createForm = document.getElementById("f01-create-form");
      if (createForm) {{
        createForm.addEventListener("submit", async (e) => {{
          e.preventDefault();
          const fd = new FormData(createForm);
          const res = await fetch(base, {{
            method: "POST",
            headers: authHeaders({{"Idempotency-Key": String(fd.get("idempotency_key") || "")}}),
            body: JSON.stringify({{
              room_id: fd.get("room_id"),
              latency_profile: fd.get("latency_profile"),
              dag: {{
                entry_node: "n1",
                nodes: [
                  {{node_id: "n1", kind: "VAD_ACTIVE", budget_ms: 40, action: "vad"}},
                  {{node_id: "n2", kind: "ENDPOINTING", budget_ms: 60, action: "endpoint"}}
                ],
                edges: [{{source: "n1", target: "n2", condition: "speech_end"}}]
              }}
            }})
          }});
          feedback.textContent = res.ok ? "Turn-taking DAG executed." : "Error: " + res.status;
        }});
      }}
      const updateForm = document.getElementById("f01-update-form");
      if (updateForm) {{
        updateForm.addEventListener("submit", async (e) => {{
          e.preventDefault();
          const fd = new FormData(updateForm);
          const id = encodeURIComponent(String(fd.get("record_id") || ""));
          const res = await fetch(base + "/" + id, {{
            method: "PATCH",
            headers: authHeaders(),
            body: JSON.stringify({{
              expected_version: Number(fd.get("expected_version") || 1),
              status: fd.get("status")
            }})
          }});
          feedback.textContent = res.ok ? "Checkpoint updated." : "Update failed: " + res.status;
        }});
      }}
      document.querySelectorAll('button[data-action="delete"]').forEach((btn) => {{
        btn.addEventListener("click", async () => {{
          const id = encodeURIComponent(btn.getAttribute("data-id") || "");
          const res = await fetch(base + "/" + id, {{
            method: "DELETE",
            headers: authHeaders()
          }});
          feedback.textContent = res.ok ? "Checkpoint deleted." : "Delete failed: " + res.status;
        }});
      }});
      const degBtn = document.getElementById("f01-toggle-degraded");
      if (degBtn) {{
        degBtn.addEventListener("click", async () => {{
          const res = await fetch(base + "/degraded-mode?enabled=true", {{
            method: "POST",
            headers: authHeaders()
          }});
          feedback.textContent = res.ok ? "Degraded mode updated." : "Toggle failed: " + res.status;
        }});
      }}
    }})();
  </script>
</body>
</html>
"""
