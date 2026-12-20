"""Accessible ARIA HTML console renderer for R27-F09 R22 Authzed ReBAC & Tenant Isolation."""

from __future__ import annotations

import html
from typing import Any

ALLOWED_UI_STATES: frozenset[str] = frozenset(
    {"loading", "empty", "error", "active", "degraded"}
)


def render_rebac_console(
    *,
    tenant_id: str,
    state: str,
    policies: list[dict[str, Any]],
    error_message: str = "",
) -> str:
    """Render an accessible server-side HTML console for R27-F09 with all 5 UI states."""
    normalized_state = state if state in ALLOWED_UI_STATES else "error"
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_error = html.escape(error_message, quote=True)

    banners = {
        "loading": (
            '<div role="status" aria-live="polite" data-ui-state="loading">'
            "Loading R22 Authzed ReBAC relationship graph and ZedToken checkpoints..."
            "</div>"
        ),
        "empty": (
            '<div role="status" aria-live="polite" data-ui-state="empty">'
            "No ReBAC tenant isolation policies configured yet."
            "</div>"
        ),
        "error": (
            '<div role="alert" aria-live="assertive" data-ui-state="error">'
            f"ReBAC policy engine error: {safe_error or 'Unable to evaluate tenant graph.'}"
            "</div>"
        ),
        "degraded": (
            '<div role="status" aria-live="polite" data-ui-state="degraded">'
            "Degraded mode active: fail-closed local RBAC snapshot engaged while Authzed cluster recovers."
            "</div>"
        ),
        "active": (
            '<div role="status" aria-live="polite" data-ui-state="active">'
            "R22 Authzed ReBAC engine healthy (ZedToken consistency & HMAC-SHA256 policy sealing active)."
            "</div>"
        ),
    }

    rows: list[str] = []
    for item in policies:
        pid = html.escape(str(item.get("id", "")), quote=True)
        name = html.escape(str(item.get("name", "")), quote=True)
        zed = html.escape(str(item.get("zed_token", "")), quote=True)
        status = html.escape(str(item.get("status", "")), quote=True)
        ver = html.escape(str(item.get("version", 1)), quote=True)
        seal = html.escape(str(item.get("policy_seal_sha256", ""))[:16], quote=True)
        rows.append(
            "<tr>"
            f"<td><code>{pid}</code></td>"
            f"<td>{name}</td>"
            f"<td><code>{zed}</code></td>"
            f"<td>{status}</td>"
            f"<td>v{ver}</td>"
            f"<td><code>{seal}</code></td>"
            "</tr>"
        )

    tbody = (
        "".join(rows)
        if rows
        else '<tr><td colspan="6">No ReBAC policies registered.</td></tr>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Live Call R27-F09 — R22 Authzed ReBAC &amp; Tenant Isolation</title>
</head>
<body>
  <main aria-label="R22 Authzed ReBAC and Tenant Isolation Console" data-tenant="{safe_tenant}" data-ui-state="{normalized_state}">
    <header>
      <h1>R22 Authzed ReBAC &amp; Tenant Isolation (R27-F09)</h1>
      <p>Tenant: <strong>{safe_tenant}</strong></p>
    </header>
    <section aria-label="Engine Status">
      {banners[normalized_state]}
    </section>
    <section aria-label="ReBAC Policies">
      <table>
        <caption>Tenant ReBAC Policies &amp; ZedToken Checkpoints</caption>
        <thead>
          <tr>
            <th scope="col">Policy ID</th>
            <th scope="col">Name</th>
            <th scope="col">ZedToken</th>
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
    <section aria-label="Interactive ReBAC Policy Controls">
      <form id="f09-create-form" method="post" action="/api/v2/live_call/r22-authzed-rebac-tenant-isolation/policies">
        <label for="f09-name">Policy Name</label>
        <input id="f09-name" name="name" type="text" required value="default-rebac-policy">
        <button type="submit">Create Policy</button>
      </form>
      <form id="f09-degraded-form" method="post" action="/api/v2/live_call/r22-authzed-rebac-tenant-isolation/degraded-mode">
        <label><input id="f09-degraded" name="degraded" type="checkbox"> Degraded Local Snapshot</label>
        <button type="submit">Toggle Degraded Mode</button>
      </form>
      <output id="f09-status" aria-live="polite"></output>
    </section>
    <section aria-labelledby="f09-update-heading">
      <h2 id="f09-update-heading">Update ReBAC Policy</h2>
      <form id="f09-update-form" method="post" action="/api/v2/live_call/r22-authzed-rebac-tenant-isolation/policies">
        <label for="f09-update-policy-id">Policy ID</label>
        <input id="f09-update-policy-id" name="policy_id" type="text" required placeholder="pol-...">
        <label for="f09-update-version">Expected Version</label>
        <input id="f09-update-version" name="expected_version" type="number" min="1" value="1" required>
        <label for="f09-update-status">Status</label>
        <select id="f09-update-status" name="status">
          <option value="active">active</option>
          <option value="degraded">degraded</option>
          <option value="archived">archived</option>
        </select>
        <button type="submit">Update Policy</button>
      </form>
    </section>
  </main>
  <script>
    (function () {{
      var base = "/api/v2/live_call/r22-authzed-rebac-tenant-isolation";
      var out = document.getElementById("f09-status");
      async function refresh() {{
        await fetch(base + "/policies", {{ credentials: "same-origin" }});
      }}
      var cf = document.getElementById("f09-create-form");
      if (cf) {{
        cf.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var res = await fetch(base + "/policies", {{
            method: "POST",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{
              name: document.getElementById("f09-name").value,
              dag_nodes: ["admin", "viewer"],
              dag_edges: [["admin", "viewer"]],
              tuples: [{{ resource_type: "call", resource_id: "c1", relation: "viewer", subject_id: "u1" }}]
            }})
          }});
          out.textContent = res.ok ? "Policy created." : "Create failed: " + res.status;
        }});
      }}
      var uf = document.getElementById("f09-update-form");
      if (uf) {{
        uf.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var policyId = encodeURIComponent(document.getElementById("f09-update-policy-id").value.trim());
          var res = await fetch(base + "/policies/" + policyId, {{
            method: "PATCH",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{
              expected_version: Number(document.getElementById("f09-update-version").value),
              status: document.getElementById("f09-update-status").value
            }})
          }});
          out.textContent = res.ok ? "Policy updated." : "Update failed: " + res.status;
          if (res.ok) {{
            await refresh();
          }}
        }});
      }}
      var df = document.getElementById("f09-degraded-form");
      if (df) {{
        df.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var res = await fetch(base + "/degraded-mode", {{
            method: "POST",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{ degraded: document.getElementById("f09-degraded").checked }})
          }});
          out.textContent = res.ok ? "Degraded mode updated." : "Toggle failed: " + res.status;
        }});
      }}
    }})();
  </script>
</body>
</html>
"""
