"""Accessible interactive CRUD UI console for R27-F74 Automated SIP Trunk Number-Porting API."""

from __future__ import annotations

import html


def render_number_porting_console(
    *, tenant_id: str, api_base: str, degraded: bool
) -> str:
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    initial_state = "degraded" if degraded else "active"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F74 — Automated SIP Trunk Number-Porting Console</title>
</head>
<body>
  <main aria-label="R27-F74 Number Porting Console" data-tenant="{safe_tenant}" data-api-base="{safe_api}">
    <header>
      <h1>R27-F74 — Automated SIP Trunk Number-Porting API</h1>
      <p>Tenant: <strong>{safe_tenant}</strong></p>
      <div id="status-banner" role="status" aria-live="polite" data-state="{initial_state}">
        <span data-aria-state="loading" hidden>Loading port orders...</span>
        <span data-aria-state="empty" hidden>No SIP number port orders found.</span>
        <span data-aria-state="error" role="alert" hidden>Request failed.</span>
        <span data-aria-state="active" {"hidden" if degraded else ""}>Active — Telnyx/Bandwidth Porting + R33 LOA E-Sign</span>
        <span data-aria-state="degraded" {"" if degraded else "hidden"}>Degraded — Manual LOA Queue Fallback</span>
      </div>
    </header>

    <section aria-label="Create Port Order">
      <h2>Create SIP Port Order</h2>
      <form id="create-port-form">
        <label for="port-name">Order Name</label>
        <input id="port-name" name="name" type="text" required value="Main DID Port">
        <label for="port-did">E.164 DID</label>
        <input id="port-did" name="did_e164" type="text" required value="+14155550199">
        <label for="port-carrier">Target Carrier</label>
        <select id="port-carrier" name="target_carrier">
          <option value="telnyx">Telnyx</option>
          <option value="bandwidth">Bandwidth</option>
        </select>
        <label for="port-losing">Losing Carrier</label>
        <input id="port-losing" name="losing_carrier" type="text" required value="LegacyTelco">
        <label for="port-acct">Account Number</label>
        <input id="port-acct" name="account_number" type="text" required value="ACCT-994821">
        <label for="port-zip">Billing ZIP</label>
        <input id="port-zip" name="billing_zip" type="text" required value="94107">
        <label><input id="port-loa" name="loa_signed" type="checkbox" checked> R33 LOA E-Signed</label>
        <button type="submit">Create Port Order</button>
      </form>
    </section>

    <section aria-label="Update Port Order">
      <h2>Update Port Order</h2>
      <form id="update-port-form">
        <label for="update-id">Order ID</label>
        <input id="update-id" name="id" type="text" required>
        <label for="update-version">Version</label>
        <input id="update-version" name="version" type="number" min="1" value="1" required>
        <label for="update-status">Port Status</label>
        <select id="update-status" name="port_status">
          <option value="csr_validated">csr_validated</option>
          <option value="submitted">submitted</option>
          <option value="foc_confirmed">foc_confirmed</option>
          <option value="ported">ported</option>
        </select>
        <button type="submit">Patch Order</button>
      </form>
    </section>

    <section aria-label="Delete Port Order">
      <h2>Delete Port Order</h2>
      <form id="delete-port-form">
        <label for="delete-id">Order ID</label>
        <input id="delete-id" name="id" type="text" required>
        <button type="submit">Delete Order</button>
      </form>
    </section>

    <section aria-label="Degraded Mode Control">
      <h2>Degraded Mode</h2>
      <form id="degraded-form">
        <label><input id="degraded-toggle" type="checkbox" {"checked" if degraded else ""}> Enable Manual LOA Queue Fallback</label>
        <button type="submit">Apply Mode</button>
      </form>
    </section>

    <section aria-label="Port Orders Table">
      <h2>Active Port Orders</h2>
      <button id="refresh-btn" type="button">Refresh Orders</button>
      <ul id="orders-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    const API_BASE = "{safe_api}";
    const authHeaders = () => {{
      const token = window.sessionStorage.getItem("live_call_token") || "";
      const apiKey = window.sessionStorage.getItem("live_call_api_key") || "";
      const headers = {{ "Content-Type": "application/json" }};
      if (token) headers["Authorization"] = "Bearer " + token;
      if (apiKey) headers["X-API-Key"] = apiKey;
      return headers;
    }};

    function setAriaState(state, message) {{
      const banner = document.getElementById("status-banner");
      banner.dataset.state = state;
      banner.querySelectorAll("[data-aria-state]").forEach((el) => {{
        el.hidden = el.dataset.ariaState !== state;
        if (!el.hidden && message) el.textContent = message;
      }});
    }}

    async function loadOrders() {{
      setAriaState("loading");
      try {{
        const res = await fetch(API_BASE + '/orders', {{ headers: authHeaders(), credentials: "same-origin" }});
        if (!res.ok) throw new Error("HTTP " + res.status);
        const data = await res.json();
        const list = document.getElementById("orders-list");
        list.innerHTML = "";
        const items = data.items || [];
        if (items.length === 0) {{
          setAriaState(data.degraded_mode ? "degraded" : "empty");
          return;
        }}
        items.forEach((item) => {{
          const li = document.createElement("li");
          li.textContent = item.id + " | " + item.name + " | " + item.did_e164 + " | " + item.port_status + " (v" + item.version + ")";
          list.appendChild(li);
        }});
        setAriaState(data.degraded_mode ? "degraded" : "active");
      }} catch (err) {{
        setAriaState("error", "Failed to load port orders: " + err.message);
      }}
    }}

    document.getElementById("create-port-form").addEventListener("submit", async (e) => {{
      e.preventDefault();
      const body = {{
        name: document.getElementById("port-name").value,
        did_e164: document.getElementById("port-did").value,
        target_carrier: document.getElementById("port-carrier").value,
        losing_carrier: document.getElementById("port-losing").value,
        account_number: document.getElementById("port-acct").value,
        billing_zip: document.getElementById("port-zip").value,
        loa_signed: document.getElementById("port-loa").checked,
      }};
      const res = await fetch(API_BASE + '/orders', {{
        method: "POST",
        headers: authHeaders(),
        credentials: "same-origin",
        body: JSON.stringify(body),
      }});
      if (!res.ok) {{
        setAriaState("error", "Create failed: HTTP " + res.status);
        return;
      }}
      await loadOrders();
    }});

    document.getElementById("update-port-form").addEventListener("submit", async (e) => {{
      e.preventDefault();
      const id = document.getElementById("update-id").value;
      const version = parseInt(document.getElementById("update-version").value, 10);
      const port_status = document.getElementById("update-status").value;
      const res = await fetch(API_BASE + "/" + encodeURIComponent(id), {{
        method: "PATCH",
        headers: authHeaders(),
        credentials: "same-origin",
        body: JSON.stringify({{ version, port_status }}),
      }});
      if (!res.ok) {{
        setAriaState("error", "Patch failed: HTTP " + res.status);
        return;
      }}
      await loadOrders();
    }});

    document.getElementById("delete-port-form").addEventListener("submit", async (e) => {{
      e.preventDefault();
      const id = document.getElementById("delete-id").value;
      const res = await fetch(API_BASE + "/" + encodeURIComponent(id), {{
        method: "DELETE",
        headers: authHeaders(),
        credentials: "same-origin",
      }});
      if (!res.ok) {{
        setAriaState("error", "Delete failed: HTTP " + res.status);
        return;
      }}
      await loadOrders();
    }});

    document.getElementById("degraded-form").addEventListener("submit", async (e) => {{
      e.preventDefault();
      const enabled = document.getElementById("degraded-toggle").checked;
      const res = await fetch(API_BASE + "/degraded-mode", {{
        method: "POST",
        headers: authHeaders(),
        credentials: "same-origin",
        body: JSON.stringify({{ enabled }}),
      }});
      if (!res.ok) {{
        setAriaState("error", "Degraded toggle failed: HTTP " + res.status);
        return;
      }}
      setAriaState(enabled ? "degraded" : "active");
    }});

    document.getElementById("refresh-btn").addEventListener("click", loadOrders);
  </script>
</body>
</html>
"""
