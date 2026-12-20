"""Accessible ARIA HTML console renderer for R27-F06 Warm Human-Agent SIP Transfer & Whisper."""

from __future__ import annotations

import html
import json
from typing import Any

ALLOWED_UI_STATES: frozenset[str] = frozenset(
    {"loading", "empty", "error", "active", "degraded"}
)
DEFAULT_API_BASE_PATH = "/api/v2/live_call/warm-human-agent-sip-transfer-whisper"


def render_warm_transfer_console(
    *,
    tenant_id: str,
    state: str,
    transfers: list[dict[str, Any]],
    error_message: str = "",
    api_base_path: str = DEFAULT_API_BASE_PATH,
) -> str:
    """Render an accessible server-side HTML console for R27-F06 with all 5 UI states and interactive CRUD controls."""
    normalized_state = state if state in ALLOWED_UI_STATES else "error"
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_error = html.escape(error_message, quote=True)
    safe_api_base = html.escape(api_base_path, quote=True)
    js_api_base = json.dumps(api_base_path)

    status_banners: dict[str, str] = {
        "loading": (
            '<div role="status" aria-live="polite" data-ui-state="loading">'
            "Loading active warm SIP transfers and agent whisper briefs..."
            "</div>"
        ),
        "empty": (
            '<div role="status" aria-live="polite" data-ui-state="empty">'
            "No warm SIP transfers found for this tenant. Initiate a warm transfer to brief a human agent."
            "</div>"
        ),
        "error": (
            '<div role="alert" aria-live="assertive" data-ui-state="error">'
            f"Unable to load warm SIP transfers: {safe_error or 'Unexpected SIP signaling fault.'}"
            "</div>"
        ),
        "degraded": (
            '<div role="status" aria-live="polite" data-ui-state="degraded">'
            "Degraded mode active: deterministic wait-time queue fallback enabled while neural RRF router recovers."
            "</div>"
        ),
        "active": (
            '<div role="status" aria-live="polite" data-ui-state="active">'
            "Warm SIP REFER transfer and whisper console healthy (RRF scoring and HMAC-SHA256 sealing active)."
            "</div>"
        ),
    }

    rows_html: list[str] = []
    for item in transfers:
        transfer_id = html.escape(str(item.get("id", "")), quote=True)
        call_session_id = html.escape(str(item.get("call_session_id", "")), quote=True)
        target_sip_uri = html.escape(str(item.get("target_sip_uri", "")), quote=True)
        agent_queue = html.escape(str(item.get("agent_queue", "")), quote=True)
        status = html.escape(str(item.get("status", "")), quote=True)
        version = html.escape(str(item.get("version", 1)), quote=True)
        rrf_score = html.escape(
            f"{float(item.get('rrf_rank_score', 0.0)):.6f}", quote=True
        )
        seal_short = html.escape(
            str(item.get("transfer_seal_sha256", ""))[:16], quote=True
        )
        rows_html.append(
            "<tr>"
            f"<td><code>{transfer_id}</code></td>"
            f"<td><code>{call_session_id}</code></td>"
            f"<td><code>{target_sip_uri}</code></td>"
            f"<td>{agent_queue}</td>"
            f"<td>{status}</td>"
            f"<td>v{version}</td>"
            f"<td>{rrf_score}</td>"
            f"<td><code>{seal_short}</code></td>"
            "</tr>"
        )

    table_body = (
        "".join(rows_html)
        if rows_html
        else '<tr><td colspan="8">No warm transfer records displayed.</td></tr>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Live Call R27-F06 — Warm Human-Agent SIP Transfer &amp; Whisper</title>
</head>
<body>
  <main role="main" aria-label="Warm Human-Agent SIP Transfer and Whisper Console" data-tenant="{safe_tenant}" data-ui-state="{normalized_state}" data-api-base="{safe_api_base}">
    <header>
      <h1>Warm Human-Agent SIP Transfer &amp; Whisper Console (R27-F06)</h1>
      <p>Tenant: <strong>{safe_tenant}</strong></p>
    </header>
    <section aria-label="Transfer Console Status">
      {status_banners[normalized_state]}
      <div id="f06-action-feedback" role="status" aria-live="polite"></div>
    </section>
    <section aria-label="Console Authentication">
      <label for="f06-auth-token">Bearer Token (optional if session cookie active)</label>
      <input id="f06-auth-token" name="auth_token" type="password" autocomplete="off" placeholder="Optional Bearer token">
    </section>
    <section aria-label="Create Warm SIP Transfer">
      <h2>Initiate Warm Transfer</h2>
      <form id="f06-create-form" method="post" action="{safe_api_base}/transfers">
        <label for="f06-call-session-id">Call Session ID</label>
        <input id="f06-call-session-id" name="call_session_id" type="text" required minlength="3">
        <label for="f06-target-sip-uri">Target SIP URI</label>
        <input id="f06-target-sip-uri" name="target_sip_uri" type="text" required placeholder="sips:agent@sip.example.com:5061">
        <label for="f06-agent-queue">Agent Queue</label>
        <input id="f06-agent-queue" name="agent_queue" type="text" value="tier2-escalation" required minlength="2">
        <label for="f06-whisper-brief">Whisper Brief</label>
        <textarea id="f06-whisper-brief" name="whisper_brief" required minlength="4"></textarea>
        <label for="f06-idempotency-key">Idempotency Key (optional)</label>
        <input id="f06-idempotency-key" name="idempotency_key" type="text">
        <button type="submit">Create Transfer</button>
      </form>
    </section>
    <section aria-label="Update Warm SIP Transfer">
      <h2>Advance or Update Transfer</h2>
      <form id="f06-update-form" method="post" action="{safe_api_base}/transfers">
        <label for="f06-update-id">Transfer ID</label>
        <input id="f06-update-id" name="transfer_id" type="text" required>
        <label for="f06-expected-version">Expected Version</label>
        <input id="f06-expected-version" name="expected_version" type="number" min="1" value="1" required>
        <label for="f06-update-status">Next Status</label>
        <select id="f06-update-status" name="status">
          <option value="whisper_briefing">whisper_briefing</option>
          <option value="bridged">bridged</option>
          <option value="completed">completed</option>
          <option value="aborted">aborted</option>
        </select>
        <label for="f06-update-brief">Updated Whisper Brief (optional)</label>
        <input id="f06-update-brief" name="whisper_brief" type="text">
        <button type="submit">Update Transfer</button>
      </form>
    </section>
    <section aria-label="Delete Warm SIP Transfer">
      <h2>Delete Transfer (Admin)</h2>
      <form id="f06-delete-form" method="post" action="{safe_api_base}/transfers">
        <label for="f06-delete-id">Transfer ID</label>
        <input id="f06-delete-id" name="transfer_id" type="text" required>
        <button type="submit">Delete Transfer</button>
      </form>
    </section>
    <section aria-label="Degraded Mode Control">
      <h2>Degraded Mode Toggle (Admin)</h2>
      <form id="f06-degraded-form" method="post" action="{safe_api_base}/degraded-mode">
        <label for="f06-degraded-enabled">Fallback Router Mode</label>
        <select id="f06-degraded-enabled" name="enabled">
          <option value="true">Enable Degraded Fallback</option>
          <option value="false">Restore Healthy RRF</option>
        </select>
        <button type="submit">Apply Degraded Mode</button>
      </form>
    </section>
    <section aria-label="Warm SIP Transfers">
      <table>
        <caption>Active Warm SIP REFER Transfers, RRF Scores, and HMAC Seals</caption>
        <thead>
          <tr>
            <th scope="col">Transfer ID</th>
            <th scope="col">Call Session</th>
            <th scope="col">Target SIP URI</th>
            <th scope="col">Agent Queue</th>
            <th scope="col">Status</th>
            <th scope="col">Version</th>
            <th scope="col">RRF Score</th>
            <th scope="col">HMAC Seal</th>
          </tr>
        </thead>
        <tbody>
          {table_body}
        </tbody>
      </table>
    </section>
  </main>
  <script>
    (function () {{
      const API_BASE = {js_api_base};
      const feedback = document.getElementById("f06-action-feedback");
      const tokenInput = document.getElementById("f06-auth-token");

      function authHeaders(extra) {{
        const headers = Object.assign({{"Content-Type": "application/json"}}, extra || {{}});
        const token = tokenInput && tokenInput.value ? tokenInput.value.trim() : "";
        if (token) {{
          headers["Authorization"] = "Bearer " + token;
        }}
        return headers;
      }}

      function setFeedback(msg) {{
        if (feedback) {{
          feedback.textContent = msg;
        }}
      }}

      const createForm = document.getElementById("f06-create-form");
      if (createForm) {{
        createForm.addEventListener("submit", async function (ev) {{
          ev.preventDefault();
          const data = new FormData(createForm);
          const body = {{
            call_session_id: String(data.get("call_session_id") || ""),
            target_sip_uri: String(data.get("target_sip_uri") || ""),
            agent_queue: String(data.get("agent_queue") || "tier2-escalation"),
            whisper_brief: String(data.get("whisper_brief") || "")
          }};
          const extra = {{}};
          const idem = String(data.get("idempotency_key") || "").trim();
          if (idem) {{
            extra["Idempotency-Key"] = idem;
          }}
          const resp = await fetch(API_BASE + "/transfers", {{
            method: "POST",
            credentials: "same-origin",
            headers: authHeaders(extra),
            body: JSON.stringify(body)
          }});
          const result = await resp.json();
          setFeedback("Create status " + resp.status + ": " + JSON.stringify(result));
        }});
      }}

      const updateForm = document.getElementById("f06-update-form");
      if (updateForm) {{
        updateForm.addEventListener("submit", async function (ev) {{
          ev.preventDefault();
          const data = new FormData(updateForm);
          const transferId = encodeURIComponent(String(data.get("transfer_id") || "").trim());
          const body = {{
            expected_version: Number(data.get("expected_version") || 1),
            status: String(data.get("status") || "whisper_briefing")
          }};
          const brief = String(data.get("whisper_brief") || "").trim();
          if (brief) {{
            body.whisper_brief = brief;
          }}
          const resp = await fetch(API_BASE + "/transfers/" + transferId, {{
            method: "PATCH",
            credentials: "same-origin",
            headers: authHeaders(),
            body: JSON.stringify(body)
          }});
          const result = await resp.json();
          setFeedback("Update status " + resp.status + ": " + JSON.stringify(result));
        }});
      }}

      const deleteForm = document.getElementById("f06-delete-form");
      if (deleteForm) {{
        deleteForm.addEventListener("submit", async function (ev) {{
          ev.preventDefault();
          const data = new FormData(deleteForm);
          const transferId = encodeURIComponent(String(data.get("transfer_id") || "").trim());
          const resp = await fetch(API_BASE + "/transfers/" + transferId, {{
            method: "DELETE",
            credentials: "same-origin",
            headers: authHeaders()
          }});
          const result = await resp.json();
          setFeedback("Delete status " + resp.status + ": " + JSON.stringify(result));
        }});
      }}

      const degradedForm = document.getElementById("f06-degraded-form");
      if (degradedForm) {{
        degradedForm.addEventListener("submit", async function (ev) {{
          ev.preventDefault();
          const data = new FormData(degradedForm);
          const enabled = encodeURIComponent(String(data.get("enabled") || "false"));
          const resp = await fetch(API_BASE + "/degraded-mode?enabled=" + enabled, {{
            method: "POST",
            credentials: "same-origin",
            headers: authHeaders()
          }});
          const result = await resp.json();
          setFeedback("Degraded-mode status " + resp.status + ": " + JSON.stringify(result));
        }});
      }}
    }})();
  </script>
</body>
</html>
"""
