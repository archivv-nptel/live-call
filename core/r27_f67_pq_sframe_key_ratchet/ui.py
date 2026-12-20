"""Interactive accessible HTML/JS CRUD console for R27-F67 R08 Post-Quantum SFrame Key Ratchet."""

from __future__ import annotations

import html


def render_pq_sframe_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible Create/Read/Update(PATCH)/Delete/Ratchet/Degraded-Mode console."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F67 — R08 Post-Quantum SFrame Key Ratchet</title>
</head>
<body>
  <main aria-label="R27-F67 Post-Quantum SFrame Key Ratchet Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F67: R08 Post-Quantum SFrame Key Ratchet</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f67-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f67-create-heading">
      <h2 id="f67-create-heading">Create Ratchet Session</h2>
      <form id="f67-create-form">
        <label>Call ID <input name="call_id" required maxlength="128" placeholder="call-pq-1"></label>
        <label>Cipher Suite
          <select name="cipher_suite">
            <option value="ml_kem_768_aes_256_gcm">ml_kem_768_aes_256_gcm</option>
            <option value="hybrid_ml_kem_768_x25519_aes_256_gcm">hybrid_ml_kem_768_x25519_aes_256_gcm</option>
          </select>
        </label>
        <label>Client KEM Pubkey SHA-256 <input name="client_kem_pubkey_sha256" required minlength="64" maxlength="64"></label>
        <label>Rotation Interval (s) <input name="rotation_interval_seconds" type="number" min="10" max="300" value="60" required></label>
        <label><input type="checkbox" name="supports_ml_kem" checked> Supports ML-KEM-768</label>
        <label><input type="checkbox" name="allow_hybrid_x25519_fallback"> Allow Hybrid X25519 Fallback</label>
        <label>Frame Crypto Latency (ms) <input name="frame_crypto_ms" type="number" step="0.1" min="0" value="1.2"></label>
        <button type="submit">Create Session</button>
      </form>
    </section>

    <section aria-labelledby="f67-update-heading">
      <h2 id="f67-update-heading">Update Ratchet Session (PATCH)</h2>
      <form id="f67-update-form">
        <label>Session ID <input name="session_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Rotation Interval (s) <input name="rotation_interval_seconds" type="number" min="10" max="300" value="60"></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="rotated">rotated</option>
            <option value="closed">closed</option>
          </select>
        </label>
        <button type="submit">Update Session</button>
      </form>
    </section>

    <section aria-labelledby="f67-ratchet-heading">
      <h2 id="f67-ratchet-heading">Ratchet Session Epoch</h2>
      <form id="f67-ratchet-form">
        <label>Session ID <input name="session_id" required></label>
        <label>Next Client KEM Pubkey SHA-256 <input name="client_kem_pubkey_sha256" required minlength="64" maxlength="64"></label>
        <label>Frame Crypto Latency (ms) <input name="frame_crypto_ms" type="number" step="0.1" min="0" value="1.5"></label>
        <button type="submit">Ratchet Key Epoch</button>
      </form>
      <pre id="f67-ratchet-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f67-degraded-heading">
      <h2 id="f67-degraded-heading">Toggle Degraded Mode</h2>
      <form id="f67-degraded-form">
        <label><input type="checkbox" name="enabled"> Force hybrid_x25519_aes_256_gcm compatibility mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f67-list-heading">
      <h2 id="f67-list-heading">Active Ratchet Sessions</h2>
      <ul id="f67-session-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f67-state");
      const listEl = document.getElementById("f67-session-list");
      const resultEl = document.getElementById("f67-ratchet-result");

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
            stateEl.textContent = data.degraded_mode ? "degraded" : "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent =
              item.id +
              " — " +
              item.call_id +
              " (" +
              item.effective_suite +
              ", epoch " +
              item.epoch +
              ", fp " +
              item.key_fingerprint.slice(0, 12) +
              "..., v" +
              item.version +
              ") ";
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

      document.getElementById("f67-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/sessions", {{
          method: "POST",
          body: JSON.stringify({{
            call_id: String(fd.get("call_id")),
            cipher_suite: String(fd.get("cipher_suite")),
            client_kem_pubkey_sha256: String(fd.get("client_kem_pubkey_sha256")),
            rotation_interval_seconds: Number(fd.get("rotation_interval_seconds")),
            supports_ml_kem: fd.get("supports_ml_kem") === "on",
            allow_hybrid_x25519_fallback: fd.get("allow_hybrid_x25519_fallback") === "on",
            frame_crypto_ms: Number(fd.get("frame_crypto_ms")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f67-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const sessionId = String(fd.get("session_id"));
        await apiFetch("/sessions/" + encodeURIComponent(sessionId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            rotation_interval_seconds: Number(fd.get("rotation_interval_seconds")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f67-ratchet-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const sessionId = String(fd.get("session_id"));
        const out = await apiFetch("/sessions/" + encodeURIComponent(sessionId) + "/ratchet", {{
          method: "POST",
          body: JSON.stringify({{
            client_kem_pubkey_sha256: String(fd.get("client_kem_pubkey_sha256")),
            frame_crypto_ms: Number(fd.get("frame_crypto_ms")),
          }}),
        }});
        resultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f67-degraded-form").addEventListener("submit", async (e) => {{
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
