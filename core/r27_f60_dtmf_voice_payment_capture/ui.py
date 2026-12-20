"""Interactive accessible HTML/JS CRUD console for R27-F60 Interactive DTMF & Voice Payment Capture."""

from __future__ import annotations

import html


def render_pci_payment_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/Update(PATCH)/Delete/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F60 — Interactive DTMF &amp; Voice Payment Capture</title>
</head>
<body>
  <main aria-label="R27-F60 Interactive DTMF and Voice Payment Capture Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F60: Interactive DTMF &amp; Voice Payment Capture (PCI-DSS Level 1)</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f60-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f60-create-heading">
      <h2 id="f60-create-heading">Create PCI Payment Capture Session</h2>
      <form id="f60-create-form">
        <label>Session Name <input name="session_name" required maxlength="128" placeholder="checkout-ivr-01"></label>
        <label>Vault Provider
          <select name="vault_provider">
            <option value="stripe_pci_vault">stripe_pci_vault</option>
            <option value="adyen_pci_vault">adyen_pci_vault</option>
            <option value="r20_vault">r20_vault</option>
          </select>
        </label>
        <label><input type="checkbox" name="asr_pause_enforced" checked> Enforce RTP ASR-Pause</label>
        <button type="submit">Create Session</button>
      </form>
    </section>

    <section aria-labelledby="f60-update-heading">
      <h2 id="f60-update-heading">Update PCI Session (PATCH)</h2>
      <form id="f60-update-form">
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

    <section aria-labelledby="f60-tokenize-heading">
      <h2 id="f60-tokenize-heading">Tokenize Payment Input (0 PAN Digits Logged)</h2>
      <form id="f60-tokenize-form">
        <label>Session ID <input name="session_id" required></label>
        <label>Capture Mode
          <select name="capture_mode">
            <option value="dtmf">dtmf</option>
            <option value="voice">voice</option>
          </select>
        </label>
        <label>Digit Payload (Tokenized Only) <input name="digit_payload" required autocomplete="off"></label>
        <label><input type="checkbox" name="asr_paused" checked> ASR Paused</label>
        <button type="submit">Tokenize Payment</button>
      </form>
      <pre id="f60-tokenize-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f60-degraded-heading">
      <h2 id="f60-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f60-degraded-form">
        <label><input type="checkbox" name="enabled"> Force DTMF-only PCI capture fallback</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f60-list-heading">
      <h2 id="f60-list-heading">Configured PCI Capture Sessions</h2>
      <ul id="f60-session-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f60-state");
      const listEl = document.getElementById("f60-session-list");
      const resultEl = document.getElementById("f60-tokenize-result");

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
            li.textContent = item.id + " — " + item.session_name + " (" + item.vault_provider + ", v" + item.version + ") ";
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

      document.getElementById("f60-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/sessions", {{
          method: "POST",
          body: JSON.stringify({{
            session_name: String(fd.get("session_name")),
            vault_provider: String(fd.get("vault_provider")),
            asr_pause_enforced: fd.get("asr_pause_enforced") === "on",
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f60-update-form").addEventListener("submit", async (e) => {{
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

      document.getElementById("f60-tokenize-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const sessionId = String(fd.get("session_id"));
        const out = await apiFetch("/sessions/" + encodeURIComponent(sessionId) + "/tokenize", {{
          method: "POST",
          body: JSON.stringify({{
            capture_mode: String(fd.get("capture_mode")),
            digit_payload: String(fd.get("digit_payload")),
            asr_paused: fd.get("asr_paused") === "on",
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
      }});

      document.getElementById("f60-degraded-form").addEventListener("submit", async (e) => {{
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
