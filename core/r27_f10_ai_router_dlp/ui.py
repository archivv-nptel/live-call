"""Accessible ARIA HTML console renderer for R27-F10 R38 Unified AI Router & DLP Guardrails."""

from __future__ import annotations

import html
from typing import Any

ALLOWED_UI_STATES: frozenset[str] = frozenset(
    {"loading", "empty", "error", "active", "degraded"}
)


def render_ai_router_console(
    *,
    tenant_id: str,
    state: str,
    policies: list[dict[str, Any]],
    error_message: str = "",
) -> str:
    """Render an accessible server-side HTML console for R27-F10 with all 5 UI states."""
    normalized_state = state if state in ALLOWED_UI_STATES else "error"
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_error = html.escape(error_message, quote=True)

    banners = {
        "loading": (
            '<div role="status" aria-live="polite" data-ui-state="loading">'
            "Loading R38 Pareto AI model routing policies and DLP guardrail telemetry..."
            "</div>"
        ),
        "empty": (
            '<div role="status" aria-live="polite" data-ui-state="empty">'
            "No AI routing & DLP guardrail policies configured for this tenant."
            "</div>"
        ),
        "error": (
            '<div role="alert" aria-live="assertive" data-ui-state="error">'
            f"AI router policy error: {safe_error or 'Unable to evaluate routing table.'}"
            "</div>"
        ),
        "degraded": (
            '<div role="status" aria-live="polite" data-ui-state="degraded">'
            "Degraded mode active: deterministic local-edge model fallback engaged with strict DLP scrubbing."
            "</div>"
        ),
        "active": (
            '<div role="status" aria-live="polite" data-ui-state="active">'
            "R38 Unified AI Router & DLP Guardrails healthy (Pareto routing & HMAC-SHA256 trace sealing active)."
            "</div>"
        ),
    }

    rows: list[str] = []
    for item in policies:
        pid = html.escape(str(item.get("id", "")), quote=True)
        name = html.escape(str(item.get("name", "")), quote=True)
        mode = html.escape(str(item.get("optimization_mode", "")), quote=True)
        dlp = html.escape(str(item.get("dlp_action", "")), quote=True)
        status = html.escape(str(item.get("status", "")), quote=True)
        ver = html.escape(str(item.get("version", 1)), quote=True)
        seal = html.escape(str(item.get("policy_seal_sha256", ""))[:16], quote=True)
        rows.append(
            "<tr>"
            f"<td><code>{pid}</code></td>"
            f"<td>{name}</td>"
            f"<td>{mode}</td>"
            f"<td>{dlp}</td>"
            f"<td>{status}</td>"
            f"<td>v{ver}</td>"
            f"<td><code>{seal}</code></td>"
            "</tr>"
        )

    tbody = (
        "".join(rows)
        if rows
        else '<tr><td colspan="7">No routing policies registered.</td></tr>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Live Call R27-F10 — R38 Unified AI Router &amp; DLP Guardrails</title>
</head>
<body>
  <main aria-label="R38 Unified AI Router and DLP Guardrails Console" data-tenant="{safe_tenant}" data-ui-state="{normalized_state}">
    <header>
      <h1>R38 Unified AI Router &amp; DLP Guardrails (R27-F10)</h1>
      <p>Tenant: <strong>{safe_tenant}</strong></p>
    </header>
    <section aria-label="Router Status">
      {banners[normalized_state]}
    </section>
    <section aria-label="Routing Policies">
      <table>
        <caption>Pareto AI Model Routing Policies &amp; DLP Guardrails</caption>
        <thead>
          <tr>
            <th scope="col">Policy ID</th>
            <th scope="col">Name</th>
            <th scope="col">Mode</th>
            <th scope="col">DLP Action</th>
            <th scope="col">Status</th>
            <th scope="col">Version</th>
            <th scope="col">HMAC Seal</th>
          </tr>
        </thead>
        <tbody>
          {tbody}
        </tbody>
      </table>
    </section>
    <section aria-label="Interactive AI Router Controls">
      <form id="f10-create-form" method="post" action="/api/v2/live_call/r38-unified-ai-router-dlp-guardrails/policies">
        <label for="f10-name">Policy Name</label>
        <input id="f10-name" name="name" type="text" required value="pareto-default-router">
        <button type="submit">Create Routing Policy</button>
      </form>
      <form id="f10-degraded-form" method="post" action="/api/v2/live_call/r38-unified-ai-router-dlp-guardrails/degraded-mode">
        <label><input id="f10-degraded" name="degraded" type="checkbox"> Degraded Local-Edge Mode</label>
        <button type="submit">Toggle Degraded Mode</button>
      </form>
      <output id="f10-status" aria-live="polite"></output>
    </section>
    <section aria-labelledby="f10-update-heading">
      <h2 id="f10-update-heading">Update Routing Policy</h2>
      <form id="f10-update-form" method="post" action="/api/v2/live_call/r38-unified-ai-router-dlp-guardrails/policies">
        <label for="f10-update-policy-id">Policy ID</label>
        <input id="f10-update-policy-id" name="policy_id" type="text" required placeholder="pol-...">
        <label for="f10-update-version">Expected Version</label>
        <input id="f10-update-version" name="expected_version" type="number" min="1" value="1" required>
        <label for="f10-update-status">Status</label>
        <select id="f10-update-status" name="status">
          <option value="active">active</option>
          <option value="degraded">degraded</option>
          <option value="archived">archived</option>
        </select>
        <button type="submit">Update Routing Policy</button>
      </form>
    </section>
  </main>
  <script>
    (function () {{
      var base = "/api/v2/live_call/r38-unified-ai-router-dlp-guardrails";
      var out = document.getElementById("f10-status");
      async function refresh() {{
        await fetch(base + "/policies", {{ credentials: "same-origin" }});
      }}
      var cf = document.getElementById("f10-create-form");
      if (cf) {{
        cf.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var res = await fetch(base + "/policies", {{
            method: "POST",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{
              name: document.getElementById("f10-name").value,
              optimization_mode: "balanced",
              dlp_action: "redact",
              candidates: [{{ model_id: "local-edge-mini", provider: "edge", p95_latency_ms: 85, cost_per_1k_usd: 0.001, quality_score: 0.85, local_capable: true }}]
            }})
          }});
          out.textContent = res.ok ? "Routing policy created." : "Create failed: " + res.status;
        }});
      }}
      var uf = document.getElementById("f10-update-form");
      if (uf) {{
        uf.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var policyId = encodeURIComponent(document.getElementById("f10-update-policy-id").value.trim());
          var res = await fetch(base + "/policies/" + policyId, {{
            method: "PATCH",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{
              expected_version: Number(document.getElementById("f10-update-version").value),
              status: document.getElementById("f10-update-status").value
            }})
          }});
          out.textContent = res.ok ? "Routing policy updated." : "Update failed: " + res.status;
          if (res.ok) {{
            await refresh();
          }}
        }});
      }}
      var df = document.getElementById("f10-degraded-form");
      if (df) {{
        df.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var res = await fetch(base + "/degraded-mode", {{
            method: "POST",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{ degraded: document.getElementById("f10-degraded").checked }})
          }});
          out.textContent = res.ok ? "Degraded mode updated." : "Toggle failed: " + res.status;
        }});
      }}
    }})();
  </script>
</body>
</html>
"""
