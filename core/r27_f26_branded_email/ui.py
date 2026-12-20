"""Interactive accessible HTML/JS CRUD console for R27-F26 Branded Email Edge."""

from __future__ import annotations

import html


def render_branded_email_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F26 — Branded Email Edge &amp; Inbound Reply Pipe</title>
</head>
<body>
  <main aria-label="R27-F26 Branded Email Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F26: R25 Branded Email Edge &amp; Inbound Reply Pipe</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f26-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f26-create-heading">
      <h2 id="f26-create-heading">Create Sender Domain</h2>
      <form id="f26-create-form">
        <label>Sender Domain <input name="sender_domain" required maxlength="253" placeholder="mail.example.com"></label>
        <label>DKIM Selector <input name="dkim_selector" value="sonora1" required maxlength="64"></label>
        <label>MTA-STS Mode
          <select name="mta_sts_mode">
            <option value="enforce">enforce</option>
            <option value="testing">testing</option>
            <option value="none">none</option>
          </select>
        </label>
        <button type="submit">Create Domain</button>
      </form>
    </section>

    <section aria-labelledby="f26-dispatch-heading">
      <h2 id="f26-dispatch-heading">Dispatch Signed DKIM Email / Inbound Reply</h2>
      <form id="f26-dispatch-form">
        <label>Domain ID <input name="domain_id" required></label>
        <label>Direction
          <select name="direction">
            <option value="outbound">outbound</option>
            <option value="inbound">inbound</option>
          </select>
        </label>
        <label>Recipient Email <input name="recipient_email" type="email" required placeholder="reply@example.com"></label>
        <label>Subject <input name="subject" required maxlength="256" placeholder="Follow-up Summary"></label>
        <label>Body <input name="body" required maxlength="8192" placeholder="Thank you for your call."></label>
        <button type="submit">Dispatch Email</button>
      </form>
      <pre id="f26-dispatch-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f26-degraded-heading">
      <h2 id="f26-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f26-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded mode (queue outbound mail as queued_degraded)</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f26-list-heading">
      <h2 id="f26-list-heading">Configured Sender Domains</h2>
      <ul id="f26-domain-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f26-state");
      const listEl = document.getElementById("f26-domain-list");
      const resultEl = document.getElementById("f26-dispatch-result");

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
          const data = await apiFetch("/domains");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = data.degraded_mode ? "degraded" : "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent = item.id + " — " + item.sender_domain + " (selector=" + item.dkim_selector + ", mta-sts=" + item.mta_sts_mode + ", v" + item.version + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete Domain";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/domains/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f26-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/domains", {{
          method: "POST",
          body: JSON.stringify({{
            sender_domain: String(fd.get("sender_domain")),
            dkim_selector: String(fd.get("dkim_selector")),
            mta_sts_mode: String(fd.get("mta_sts_mode")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f26-dispatch-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const domainId = String(fd.get("domain_id"));
        const out = await apiFetch("/domains/" + encodeURIComponent(domainId) + "/dispatch", {{
          method: "POST",
          body: JSON.stringify({{
            direction: String(fd.get("direction")),
            recipient_email: String(fd.get("recipient_email")),
            subject: String(fd.get("subject")),
            body: String(fd.get("body")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f26-degraded-form").addEventListener("submit", async (e) => {{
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
