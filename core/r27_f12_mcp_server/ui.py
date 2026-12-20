"""Accessible ARIA HTML/JS CRUD console for R27-F12 Typed MCP Server & Tool-Schema Contract."""

from __future__ import annotations

import html
import json
from typing import Any

ALLOWED_UI_STATES: frozenset[str] = frozenset(
    {"loading", "empty", "error", "active", "degraded"}
)


def render_mcp_server_console(
    tenant_id: str,
    api_base: str,
    *,
    state: str = "active",
    tools: list[dict[str, Any]] | None = None,
    executions: list[dict[str, Any]] | None = None,
    error_message: str = "",
) -> str:
    """Render an accessible server-side HTML/JS CRUD console for R27-F12."""
    normalized_state = state if state in ALLOWED_UI_STATES else "error"
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base.rstrip("/"), quote=True)
    safe_error = html.escape(error_message, quote=True)
    js_api_base = json.dumps(api_base.rstrip("/"))

    banners = {
        "loading": (
            '<div role="status" aria-live="polite" data-ui-state="loading">'
            "Loading Typed MCP Server tool contracts and HITL execution queue..."
            "</div>"
        ),
        "empty": (
            '<div role="status" aria-live="polite" data-ui-state="empty">'
            "No MCP tool schemas registered for this tenant yet."
            "</div>"
        ),
        "error": (
            '<div role="alert" aria-live="assertive" data-ui-state="error">'
            f"MCP Server contract error: {safe_error or 'Unable to evaluate tool schemas.'}"
            "</div>"
        ),
        "degraded": (
            '<div role="status" aria-live="polite" data-ui-state="degraded">'
            "Degraded mode active: tenant MCP invocations isolated in fail-closed fallback mode."
            "</div>"
        ),
        "active": (
            '<div role="status" aria-live="polite" data-ui-state="active">'
            "Typed MCP Server healthy (JSON-Schema validation, capability verification &amp; HITL active)."
            "</div>"
        ),
    }

    tool_rows: list[str] = []
    for item in tools or []:
        tid = html.escape(str(item.get("id", "")), quote=True)
        name = html.escape(str(item.get("tool_name", "")), quote=True)
        ver = html.escape(str(item.get("version", 1)), quote=True)
        status = html.escape(str(item.get("status", "")), quote=True)
        cap = html.escape(
            str(item.get("required_capability", "")) or "none", quote=True
        )
        hitl = "required" if item.get("requires_approval") else "auto"
        seal = html.escape(str(item.get("hmac_seal", ""))[:16], quote=True)
        tool_rows.append(
            "<tr>"
            f"<td><code>{tid}</code></td>"
            f"<td>{name}</td>"
            f"<td>v{ver}</td>"
            f"<td>{status}</td>"
            f"<td><code>{cap}</code></td>"
            f"<td>{hitl}</td>"
            f"<td><code>{seal}</code></td>"
            "</tr>"
        )

    tool_tbody = (
        "".join(tool_rows)
        if tool_rows
        else '<tr><td colspan="7">No MCP tool contracts registered.</td></tr>'
    )

    exec_rows: list[str] = []
    for ex in executions or []:
        eid = html.escape(str(ex.get("id", "")), quote=True)
        tid = html.escape(str(ex.get("tool_id", "")), quote=True)
        astatus = html.escape(str(ex.get("approval_status", "")), quote=True)
        approved_by = html.escape(str(ex.get("approved_by", "")) or "-", quote=True)
        seal = html.escape(str(ex.get("hmac_seal", ""))[:16], quote=True)
        exec_rows.append(
            "<tr>"
            f"<td><code>{eid}</code></td>"
            f"<td><code>{tid}</code></td>"
            f"<td>{astatus}</td>"
            f"<td>{approved_by}</td>"
            f"<td><code>{seal}</code></td>"
            "</tr>"
        )

    exec_tbody = (
        "".join(exec_rows)
        if exec_rows
        else '<tr><td colspan="5">No MCP tool executions recorded.</td></tr>'
    )

    default_schema = html.escape(
        json.dumps(
            {
                "type": "object",
                "properties": {"call_id": {"type": "string"}},
                "required": ["call_id"],
                "additionalProperties": False,
            }
        ),
        quote=True,
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Live Call R27-F12 — Typed MCP Server &amp; Tool-Schema Contract</title>
</head>
<body>
  <main aria-label="Typed MCP Server and Tool-Schema Contract Console" data-tenant="{safe_tenant}" data-ui-state="{normalized_state}">
    <header>
      <h1>Typed MCP Server &amp; Tool-Schema Contract (R27-F12)</h1>
      <p>Tenant: <strong>{safe_tenant}</strong></p>
    </header>
    <section aria-label="Engine Status">
      {banners[normalized_state]}
    </section>
    <section aria-label="Registered MCP Tools">
      <table>
        <caption>Registered MCP Tool Schemas</caption>
        <thead>
          <tr>
            <th scope="col">Tool ID</th>
            <th scope="col">Tool Name</th>
            <th scope="col">Version</th>
            <th scope="col">Status</th>
            <th scope="col">Capability</th>
            <th scope="col">HITL</th>
            <th scope="col">HMAC Seal</th>
          </tr>
        </thead>
        <tbody>
          {tool_tbody}
        </tbody>
      </table>
    </section>
    <section aria-label="Recent MCP Executions">
      <table>
        <caption>HITL Approval &amp; Execution Queue</caption>
        <thead>
          <tr>
            <th scope="col">Execution ID</th>
            <th scope="col">Tool ID</th>
            <th scope="col">Approval Status</th>
            <th scope="col">Approved By</th>
            <th scope="col">HMAC Seal</th>
          </tr>
        </thead>
        <tbody>
          {exec_tbody}
        </tbody>
      </table>
    </section>
    <section aria-label="Interactive MCP Server Controls">
      <form id="f12-register-form" method="post" action="{safe_api}/tools">
        <h2>Register MCP Tool Schema</h2>
        <label for="f12-tool-name">Tool Name</label>
        <input id="f12-tool-name" name="tool_name" type="text" required value="lookup_call_summary">
        <label for="f12-tool-capability">Required Capability</label>
        <input id="f12-tool-capability" name="required_capability" type="text" value="mcp:invoke">
        <label for="f12-tool-schema">JSON Schema</label>
        <textarea id="f12-tool-schema" name="schema_json" required>{default_schema}</textarea>
        <label><input id="f12-requires-approval" name="requires_approval" type="checkbox"> Require HITL Approval</label>
        <button type="submit">Register MCP Tool</button>
      </form>
      <form id="f12-invoke-form" method="post" action="{safe_api}/tools">
        <h2>Invoke MCP Tool</h2>
        <label for="f12-invoke-tool-id">Tool ID</label>
        <input id="f12-invoke-tool-id" name="tool_id" type="text" required>
        <label for="f12-invoke-args">Arguments JSON</label>
        <textarea id="f12-invoke-args" name="arguments_json" required>{{}}</textarea>
        <label for="f12-invoke-cap-token">Capability Token</label>
        <input id="f12-invoke-cap-token" name="capability_token" type="password" autocomplete="off">
        <button type="submit">Invoke Tool</button>
      </form>
      <form id="f12-decision-form" method="post" action="{safe_api}/executions">
        <h2>HITL Approval Decision</h2>
        <label for="f12-exec-id">Execution ID</label>
        <input id="f12-exec-id" name="exec_id" type="text" required>
        <label for="f12-decision-select">Decision</label>
        <select id="f12-decision-select" name="decision">
          <option value="approved">Approve &amp; Execute</option>
          <option value="rejected">Reject</option>
        </select>
        <button type="submit">Submit HITL Decision</button>
      </form>
      <form id="f12-degraded-form" method="post" action="{safe_api}/degraded-mode">
        <h2>Per-Tenant Degraded Mode</h2>
        <label><input id="f12-degraded" name="degraded" type="checkbox"> Enable Degraded Mode</label>
        <button type="submit">Toggle Degraded Mode</button>
      </form>
      <form id="f12-delete-form" method="post" action="{safe_api}/tools">
        <h2>Delete MCP Tool</h2>
        <label for="f12-delete-tool-id">Tool ID</label>
        <input id="f12-delete-tool-id" name="tool_id" type="text" required>
        <button type="submit">Delete Tool</button>
      </form>
      <output id="f12-status" role="status" aria-live="polite"></output>
    </section>
    <section aria-labelledby="f12-update-heading">
      <h2 id="f12-update-heading">Update MCP Tool</h2>
      <form id="f12-update-form" method="post" action="{safe_api}/tools">
        <label for="f12-update-tool-id">Tool ID</label>
        <input id="f12-update-tool-id" name="tool_id" type="text" required>
        <label for="f12-update-version">Expected Version</label>
        <input id="f12-update-version" name="expected_version" type="number" min="1" value="1" required>
        <label for="f12-update-status">Status</label>
        <select id="f12-update-status" name="status">
          <option value="active">active</option>
          <option value="degraded">degraded</option>
          <option value="archived">archived</option>
        </select>
        <button type="submit">Update Tool</button>
      </form>
    </section>
  </main>
  <script>
    (function () {{
      var base = {js_api_base};
      var out = document.getElementById("f12-status");
      async function refresh() {{
        await fetch(base + "/tools", {{ credentials: "same-origin" }});
      }}

      var rf = document.getElementById("f12-register-form");
      if (rf) {{
        rf.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var schemaObj = JSON.parse(document.getElementById("f12-tool-schema").value);
          var res = await fetch(base + "/tools", {{
            method: "POST",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{
              tool_name: document.getElementById("f12-tool-name").value,
              schema: schemaObj,
              required_capability: document.getElementById("f12-tool-capability").value,
              requires_approval: document.getElementById("f12-requires-approval").checked
            }})
          }});
          out.textContent = res.ok ? "MCP tool registered." : "Register failed: " + res.status;
        }});
      }}

      var uf = document.getElementById("f12-update-form");
      if (uf) {{
        uf.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var toolId = encodeURIComponent(document.getElementById("f12-update-tool-id").value.trim());
          var res = await fetch(base + "/tools/" + toolId, {{
            method: "PATCH",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{
              expected_version: Number(document.getElementById("f12-update-version").value),
              status: document.getElementById("f12-update-status").value
            }})
          }});
          out.textContent = res.ok ? "MCP tool updated." : "Update failed: " + res.status;
          if (res.ok) {{
            await refresh();
          }}
        }});
      }}

      var invf = document.getElementById("f12-invoke-form");
      if (invf) {{
        invf.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var toolId = encodeURIComponent(document.getElementById("f12-invoke-tool-id").value.trim());
          var argsObj = JSON.parse(document.getElementById("f12-invoke-args").value);
          var res = await fetch(base + "/tools/" + toolId + "/invoke", {{
            method: "POST",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{
              arguments: argsObj,
              capability_token: document.getElementById("f12-invoke-cap-token").value || null
            }})
          }});
          out.textContent = res.ok ? "Tool invocation submitted." : "Invoke failed: " + res.status;
        }});
      }}

      var decf = document.getElementById("f12-decision-form");
      if (decf) {{
        decf.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var execId = encodeURIComponent(document.getElementById("f12-exec-id").value.trim());
          var res = await fetch(base + "/executions/" + execId + "/decision", {{
            method: "POST",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{
              decision: document.getElementById("f12-decision-select").value
            }})
          }});
          out.textContent = res.ok ? "HITL decision recorded." : "Decision failed: " + res.status;
        }});
      }}

      var df = document.getElementById("f12-degraded-form");
      if (df) {{
        df.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var res = await fetch(base + "/degraded-mode", {{
            method: "POST",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{
              enabled: document.getElementById("f12-degraded").checked
            }})
          }});
          out.textContent = res.ok ? "Degraded mode updated." : "Toggle failed: " + res.status;
        }});
      }}

      var delf = document.getElementById("f12-delete-form");
      if (delf) {{
        delf.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var toolId = encodeURIComponent(document.getElementById("f12-delete-tool-id").value.trim());
          var res = await fetch(base + "/tools/" + toolId, {{
            method: "DELETE",
            credentials: "same-origin"
          }});
          out.textContent = res.ok ? "Tool deleted." : "Delete failed: " + res.status;
        }});
      }}
    }})();
  </script>
</body>
</html>
"""
