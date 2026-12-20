"""Interactive accessible HTML/JS CRUD console for R27-F18 E2EE Sensitive Vault Mode."""

from __future__ import annotations

import html


def render_e2ee_vault_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F18 — Zero-Knowledge E2EE Sensitive Vault Console</title>
</head>
<body>
  <main aria-label="R27-F18 E2EE Vault Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F18: R08 Zero-Knowledge E2EE Sensitive Vault Mode</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f18-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f18-create-heading">
      <h2 id="f18-create-heading">Create E2EE Vault</h2>
      <form id="f18-create-form">
        <label>Vault Name <input name="vault_name" required maxlength="128" placeholder="pii-recordings-vault"></label>
        <label>AAD Context <input name="aad_context" maxlength="512" placeholder="tenant-scope-v1"></label>
        <button type="submit">Create Vault</button>
      </form>
    </section>

    <section aria-labelledby="f18-blob-heading">
      <h2 id="f18-blob-heading">Store Zero-Knowledge Encrypted Blob</h2>
      <form id="f18-blob-form">
        <label>Vault ID <input name="vault_id" required></label>
        <label>Blob Label <input name="blob_label" required maxlength="256" placeholder="call-recording-001"></label>
        <label>Ciphertext (Base64) <textarea name="ciphertext_b64" required></textarea></label>
        <label>96-bit Nonce (Base64, &gt;= 12 bytes) <input name="nonce_b64" required></label>
        <button type="submit">Store Encrypted Blob</button>
      </form>
      <pre id="f18-blob-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f18-rotate-heading">
      <h2 id="f18-rotate-heading">Rotate Vault Key Version</h2>
      <form id="f18-rotate-form">
        <label>Vault ID <input name="vault_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" value="1" min="1" required></label>
        <label>AAD Context (optional) <input name="aad_context" maxlength="512"></label>
        <button type="submit">Rotate Key Version</button>
      </form>
    </section>

    <section aria-labelledby="f18-degraded-heading">
      <h2 id="f18-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f18-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded vault mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f18-delete-heading">
      <h2 id="f18-delete-heading">Delete Vault</h2>
      <form id="f18-delete-form">
        <label>Vault ID <input name="vault_id" required></label>
        <button type="submit">Delete Vault</button>
      </form>
    </section>

    <section aria-labelledby="f18-list-heading">
      <h2 id="f18-list-heading">Active E2EE Vaults</h2>
      <ul id="f18-vault-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f18-state");
      const listEl = document.getElementById("f18-vault-list");
      const blobResultEl = document.getElementById("f18-blob-result");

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
          const data = await apiFetch("/vaults");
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
              item.vault_name +
              " (" +
              item.status +
              ", v" +
              item.version +
              ", key v" +
              item.key_version +
              ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/vaults/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f18-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const aad = String(fd.get("aad_context") || "").trim();
        const body = {{ vault_name: String(fd.get("vault_name")) }};
        if (aad) {{
          body.aad_context = aad;
        }}
        await apiFetch("/vaults", {{
          method: "POST",
          body: JSON.stringify(body),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f18-blob-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const vaultId = String(fd.get("vault_id"));
        const out = await apiFetch("/vaults/" + encodeURIComponent(vaultId) + "/blobs", {{
          method: "POST",
          body: JSON.stringify({{
            blob_label: String(fd.get("blob_label")),
            ciphertext_b64: String(fd.get("ciphertext_b64")),
            nonce_b64: String(fd.get("nonce_b64")),
          }}),
        }});
        blobResultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f18-rotate-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const vaultId = String(fd.get("vault_id"));
        const aad = String(fd.get("aad_context") || "").trim();
        const payload = {{
          expected_version: Number(fd.get("expected_version")),
          rotate_key: true,
        }};
        if (aad) {{
          payload.aad_context = aad;
        }}
        await apiFetch("/vaults/" + encodeURIComponent(vaultId), {{
          method: "PATCH",
          body: JSON.stringify(payload),
        }});
        await refresh();
      }});

      document.getElementById("f18-degraded-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/degraded-mode", {{
          method: "POST",
          body: JSON.stringify({{ enabled: fd.get("enabled") === "on" }}),
        }});
        await refresh();
      }});

      document.getElementById("f18-delete-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const vaultId = String(fd.get("vault_id"));
        await apiFetch("/vaults/" + encodeURIComponent(vaultId), {{ method: "DELETE" }});
        e.target.reset();
        await refresh();
      }});

      refresh();
    }})();
  </script>
</body>
</html>
"""
