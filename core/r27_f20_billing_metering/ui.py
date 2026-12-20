"""Interactive accessible HTML/JS CRUD console for R27-F20 Billing & Metering."""

from __future__ import annotations

import html


def render_billing_metering_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F20 — Stripe/Usage Metering &amp; Self-Serve Billing</title>
</head>
<body>
  <main aria-label="R27-F20 Billing & Metering Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F20: Stripe/Usage Metering &amp; Self-Serve Billing</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f20-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f20-create-heading">
      <h2 id="f20-create-heading">Create Billing Entitlement</h2>
      <form id="f20-create-form">
        <label>Plan
          <select name="plan_code">
            <option value="free">free</option>
            <option value="pro" selected>pro</option>
            <option value="team">team</option>
            <option value="enterprise">enterprise</option>
          </select>
        </label>
        <label>Monthly Quota (min) <input name="monthly_minute_quota" type="number" value="1000" min="1"></label>
        <label>Overage (cents/min) <input name="overage_cents_per_min" type="number" value="5" min="0"></label>
        <label>Stripe Customer Ref <input name="stripe_customer_ref" required value="cus_live_demo"></label>
        <button type="submit">Create Entitlement</button>
      </form>
    </section>

    <section aria-labelledby="f20-update-heading">
      <h2 id="f20-update-heading">Update Billing Entitlement</h2>
      <form id="f20-update-form">
        <label>Entitlement ID <input name="entitlement_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Entitlement</button>
      </form>
    </section>

    <section aria-labelledby="f20-meter-heading">
      <h2 id="f20-meter-heading">Record Metered Call Usage</h2>
      <form id="f20-meter-form">
        <label>Entitlement ID <input name="entitlement_id" required></label>
        <label>Call ID <input name="call_id" required placeholder="call-001"></label>
        <label>Minutes <input name="minutes_billed" type="number" value="15" min="1"></label>
        <button type="submit">Meter Usage</button>
      </form>
      <pre id="f20-meter-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f20-degraded-heading">
      <h2 id="f20-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f20-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded grace-window billing mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f20-list-heading">
      <h2 id="f20-list-heading">Active Billing Entitlements</h2>
      <ul id="f20-ent-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f20-state");
      const listEl = document.getElementById("f20-ent-list");
      const resultEl = document.getElementById("f20-meter-result");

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
          const data = await apiFetch("/entitlements");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.plan_code + " (" + item.used_minutes + "/" + item.monthly_minute_quota + "m, v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/entitlements/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f20-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/entitlements", {{
          method: "POST",
          body: JSON.stringify({{
            plan_code: String(fd.get("plan_code")),
            monthly_minute_quota: Number(fd.get("monthly_minute_quota")),
            overage_cents_per_min: Number(fd.get("overage_cents_per_min")),
            stripe_customer_ref: String(fd.get("stripe_customer_ref")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f20-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const entId = String(fd.get("entitlement_id"));
        await apiFetch("/entitlements/" + encodeURIComponent(entId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f20-meter-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const entId = String(fd.get("entitlement_id"));
        const out = await apiFetch("/entitlements/" + encodeURIComponent(entId) + "/usage", {{
          method: "POST",
          body: JSON.stringify({{
            call_id: String(fd.get("call_id")),
            minutes_billed: Number(fd.get("minutes_billed")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f20-degraded-form").addEventListener("submit", async (e) => {{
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
