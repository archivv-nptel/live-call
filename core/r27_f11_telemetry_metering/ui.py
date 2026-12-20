"""Accessible ARIA HTML/JS CRUD console for R27-F11 Telemetry, Error & Usage Metering Hook."""

from __future__ import annotations

import html
import json
from typing import Any

ALLOWED_UI_STATES: frozenset[str] = frozenset(
    {"loading", "empty", "error", "active", "degraded"}
)


def render_telemetry_metering_console(
    tenant_id: str,
    api_base: str,
    *,
    state: str = "active",
    windows: list[dict[str, Any]] | None = None,
    error_message: str = "",
) -> str:
    """Render an accessible server-side HTML/JS CRUD console for R27-F11."""
    normalized_state = state if state in ALLOWED_UI_STATES else "error"
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api_base = html.escape(api_base, quote=True)
    safe_error = html.escape(error_message, quote=True)
    js_api_base = json.dumps(api_base)
    window_list = windows or []

    banners = {
        "loading": (
            '<div role="status" aria-live="polite" data-ui-state="loading">'
            "Loading R07 Telemetry SLO windows, adaptive sampling ratios, and usage ledger..."
            "</div>"
        ),
        "empty": (
            '<div role="status" aria-live="polite" data-ui-state="empty">'
            "No telemetry SLO windows configured yet for this tenant."
            "</div>"
        ),
        "error": (
            '<div role="alert" aria-live="assertive" data-ui-state="error">'
            f"Telemetry metering error: {safe_error or 'Unable to evaluate telemetry SLO state.'}"
            "</div>"
        ),
        "degraded": (
            '<div role="status" aria-live="polite" data-ui-state="degraded">'
            "Degraded mode active: head sampling throttled while 100% error, high-latency, and cost-anomaly tail preservation remains enforced."
            "</div>"
        ),
        "active": (
            '<div role="status" aria-live="polite" data-ui-state="active">'
            "R07 Telemetry, Error &amp; Usage Metering Hook healthy (adaptive head+tail sampling &amp; HMAC-SHA256 ledger sealing active)."
            "</div>"
        ),
    }

    rows: list[str] = []
    for item in window_list:
        wid = html.escape(str(item.get("id", "")), quote=True)
        name = html.escape(str(item.get("name", "")), quote=True)
        status = html.escape(str(item.get("status", "")), quote=True)
        ver = html.escape(str(item.get("version", 1)), quote=True)
        sample_pct = html.escape(str(item.get("sample_rate_pct", 10.0)), quote=True)
        latency_ms = html.escape(
            str(item.get("latency_threshold_ms", 500.0)), quote=True
        )
        head_cnt = html.escape(str(item.get("head_sample_count", 0)), quote=True)
        tail_cnt = html.escape(str(item.get("tail_preserved_count", 0)), quote=True)
        seal = html.escape(str(item.get("hmac_seal", ""))[:16], quote=True)
        rows.append(
            "<tr>"
            f"<td><code>{wid}</code></td>"
            f"<td>{name}</td>"
            f"<td>{status}</td>"
            f"<td>v{ver}</td>"
            f"<td>{sample_pct}%</td>"
            f"<td>{latency_ms} ms</td>"
            f"<td>{head_cnt} / {tail_cnt}</td>"
            f"<td><code>{seal}</code></td>"
            "</tr>"
        )

    tbody = (
        "".join(rows)
        if rows
        else '<tr><td colspan="8">No telemetry SLO windows registered.</td></tr>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Live Call R27-F11 — R07 Telemetry, Error &amp; Usage Metering Hook</title>
</head>
<body>
  <main aria-label="R07 Telemetry Error and Usage Metering Console" data-tenant="{safe_tenant}" data-ui-state="{normalized_state}">
    <header>
      <h1>R07 Telemetry, Error &amp; Usage Metering Hook (R27-F11)</h1>
      <p>Tenant: <strong>{safe_tenant}</strong></p>
    </header>
    <section aria-label="Metering Status">
      {banners[normalized_state]}
    </section>
    <section aria-label="Telemetry SLO Windows">
      <table>
        <caption>Tenant Telemetry SLO Windows &amp; Adaptive Sampling Counters</caption>
        <thead>
          <tr>
            <th scope="col">Window ID</th>
            <th scope="col">Name</th>
            <th scope="col">Status</th>
            <th scope="col">Version</th>
            <th scope="col">Head Sample %</th>
            <th scope="col">Latency SLO</th>
            <th scope="col">Head / Tail Preserved</th>
            <th scope="col">HMAC Seal</th>
          </tr>
        </thead>
        <tbody>
          {tbody}
        </tbody>
      </table>
    </section>
    <section aria-label="Interactive Telemetry CRUD Controls">
      <form id="f11-create-form" method="post" action="{safe_api_base}/windows">
        <h2>Create SLO Window</h2>
        <label for="f11-name">Window Name</label>
        <input id="f11-name" name="name" type="text" required value="live-call-p99-slo">
        <label for="f11-sample-rate">Head Sample Rate (%)</label>
        <input id="f11-sample-rate" name="sample_rate_pct" type="number" step="0.1" min="0" max="100" value="10">
        <label for="f11-latency-ms">Latency Threshold (ms)</label>
        <input id="f11-latency-ms" name="latency_threshold_ms" type="number" step="1" min="1" value="500">
        <label for="f11-cost-mult">Cost Anomaly Multiplier</label>
        <input id="f11-cost-mult" name="cost_anomaly_multiplier" type="number" step="0.1" min="1" value="3.0">
        <button type="submit">Create SLO Window</button>
      </form>
      <form id="f11-span-form" method="post" action="{safe_api_base}/windows">
        <h2>Record Span / Error (Head + Tail Sampling)</h2>
        <label for="f11-span-window-id">Window ID</label>
        <input id="f11-span-window-id" name="window_id" type="text" required placeholder="slo-...">
        <label for="f11-trace-id">Trace ID</label>
        <input id="f11-trace-id" name="trace_id" type="text" required value="trace-001">
        <label for="f11-span-name">Span Name</label>
        <input id="f11-span-name" name="span_name" type="text" required value="sip.invite">
        <label for="f11-duration-ms">Duration (ms)</label>
        <input id="f11-duration-ms" name="duration_ms" type="number" step="0.1" min="0" value="120">
        <label for="f11-cost-microusd">Cost (microUSD)</label>
        <input id="f11-cost-microusd" name="cost_microusd" type="number" step="1" min="0" value="500">
        <label><input id="f11-is-error" name="is_error" type="checkbox"> Error Trace (100% Tail Preserved)</label>
        <button type="submit">Record Span</button>
      </form>
      <form id="f11-degraded-form" method="post" action="{safe_api_base}/degraded-mode">
        <h2>Per-Tenant Degraded Mode</h2>
        <label><input id="f11-degraded" name="enabled" type="checkbox"> Enable Degraded Mode</label>
        <button type="submit">Toggle Degraded Mode</button>
      </form>
      <form id="f11-delete-form" method="post" action="{safe_api_base}/windows">
        <h2>Delete SLO Window</h2>
        <label for="f11-delete-window-id">Window ID</label>
        <input id="f11-delete-window-id" name="window_id" type="text" required placeholder="slo-...">
        <button type="submit">Delete Window</button>
      </form>
      <output id="f11-status" role="status" aria-live="polite"></output>
    </section>
    <section aria-labelledby="f11-update-heading">
      <h2 id="f11-update-heading">Update SLO Window</h2>
      <form id="f11-update-form" method="post" action="{safe_api_base}/windows">
        <label for="f11-update-window-id">Window ID</label>
        <input id="f11-update-window-id" name="window_id" type="text" required placeholder="slo-...">
        <label for="f11-update-version">Expected Version</label>
        <input id="f11-update-version" name="expected_version" type="number" min="1" value="1" required>
        <label for="f11-update-status">Status</label>
        <select id="f11-update-status" name="status">
          <option value="active">active</option>
          <option value="degraded">degraded</option>
          <option value="archived">archived</option>
        </select>
        <button type="submit">Update Window</button>
      </form>
    </section>
  </main>
  <script>
    (function () {{
      var base = {js_api_base};
      var out = document.getElementById("f11-status");
      async function refresh() {{
        await fetch(base + "/windows", {{ credentials: "same-origin" }});
      }}
      var cf = document.getElementById("f11-create-form");
      if (cf) {{
        cf.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var res = await fetch(base + "/windows", {{
            method: "POST",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{
              name: document.getElementById("f11-name").value,
              sample_rate_pct: Number(document.getElementById("f11-sample-rate").value),
              latency_threshold_ms: Number(document.getElementById("f11-latency-ms").value),
              cost_anomaly_multiplier: Number(document.getElementById("f11-cost-mult").value)
            }})
          }});
          out.textContent = res.ok ? "SLO window created." : "Create failed: " + res.status;
        }});
      }}
      var uf = document.getElementById("f11-update-form");
      if (uf) {{
        uf.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var wid = encodeURIComponent(document.getElementById("f11-update-window-id").value.trim());
          var res = await fetch(base + "/windows/" + wid, {{
            method: "PATCH",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{
              expected_version: Number(document.getElementById("f11-update-version").value),
              status: document.getElementById("f11-update-status").value
            }})
          }});
          out.textContent = res.ok ? "SLO window updated." : "Update failed: " + res.status;
          if (res.ok) {{
            await refresh();
          }}
        }});
      }}
      var sf = document.getElementById("f11-span-form");
      if (sf) {{
        sf.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var wid = encodeURIComponent(document.getElementById("f11-span-window-id").value);
          var res = await fetch(base + "/windows/" + wid + "/spans", {{
            method: "POST",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{
              trace_id: document.getElementById("f11-trace-id").value,
              span_name: document.getElementById("f11-span-name").value,
              duration_ms: Number(document.getElementById("f11-duration-ms").value),
              cost_microusd: Number(document.getElementById("f11-cost-microusd").value),
              is_error: document.getElementById("f11-is-error").checked
            }})
          }});
          out.textContent = res.ok ? "Span recorded." : "Record span failed: " + res.status;
        }});
      }}
      var df = document.getElementById("f11-degraded-form");
      if (df) {{
        df.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var res = await fetch(base + "/degraded-mode", {{
            method: "POST",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify({{ enabled: document.getElementById("f11-degraded").checked }})
          }});
          out.textContent = res.ok ? "Degraded mode updated." : "Toggle failed: " + res.status;
        }});
      }}
      var delf = document.getElementById("f11-delete-form");
      if (delf) {{
        delf.addEventListener("submit", async function (e) {{
          e.preventDefault();
          var wid = encodeURIComponent(document.getElementById("f11-delete-window-id").value);
          var res = await fetch(base + "/windows/" + wid, {{
            method: "DELETE",
            credentials: "same-origin"
          }});
          out.textContent = res.ok ? "SLO window deleted." : "Delete failed: " + res.status;
        }});
      }}
    }})();
  </script>
</body>
</html>
"""
