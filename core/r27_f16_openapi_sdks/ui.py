"""Interactive accessible HTML/JS CRUD console for R27-F16 OpenAPI/gRPC & Typed Client SDKs."""

from __future__ import annotations

import html


def render_openapi_sdks_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F16 — Frozen v1.0 OpenAPI/gRPC &amp; Typed Client SDKs Console</title>
</head>
<body>
  <main aria-label="R27-F16 OpenAPI and Typed SDKs Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F16: Frozen v1.0 OpenAPI/gRPC &amp; Typed Client SDKs</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f16-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f16-create-heading">
      <h2 id="f16-create-heading">Create Frozen Contract</h2>
      <form id="f16-create-form">
        <label>Contract Name <input name="contract_name" required maxlength="128" placeholder="live-call-core"></label>
        <label>SemVer <input name="semver" required maxlength="32" value="1.0.0"></label>
        <label>OpenAPI Spec JSON <textarea name="openapi_spec" required>{{"openapi":"3.1.0","info":{{"title":"Live Call","version":"1.0.0"}},"paths":{{"/v1/calls":{{"get":{{"operationId":"listCalls"}}}}}}}}</textarea></label>
        <label>gRPC Proto IDL <textarea name="grpc_proto_idl" required>syntax = "proto3"; service LiveCallService {{ rpc GetCall (CallReq) returns (CallRes); }}</textarea></label>
        <label>Scopes (comma-separated) <input name="scopes" value="calls:read,calls:write"></label>
        <button type="submit">Freeze Contract</button>
      </form>
    </section>

    <section aria-labelledby="f16-update-heading">
      <h2 id="f16-update-heading">Update Frozen Contract</h2>
      <form id="f16-update-form">
        <label>Contract ID <input name="contract_id" required></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Contract</button>
      </form>
    </section>

    <section aria-labelledby="f16-sdk-heading">
      <h2 id="f16-sdk-heading">Generate Typed SDK Stub</h2>
      <form id="f16-sdk-form">
        <label>Contract ID <input name="contract_id" required></label>
        <label>Target Language
          <select name="target_lang">
            <option value="python">python</option>
            <option value="typescript">typescript</option>
            <option value="go">go</option>
          </select>
        </label>
        <button type="submit">Generate SDK</button>
      </form>
      <pre id="f16-sdk-output" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f16-degraded-heading">
      <h2 id="f16-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f16-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable per-tenant degraded mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f16-list-heading">
      <h2 id="f16-list-heading">Frozen Contracts</h2>
      <ul id="f16-contract-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f16-state");
      const listEl = document.getElementById("f16-contract-list");
      const sdkOutEl = document.getElementById("f16-sdk-output");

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
          const data = await apiFetch("/contracts");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = data.degraded_mode ? "degraded" : "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent =
              item.id + " — " + item.contract_name + "@" + item.semver +
              " (" + item.status + ", v" + item.version + ", sha256:" +
              item.frozen_sha256.slice(0, 12) + ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/contracts/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f16-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const scopes = String(fd.get("scopes") || "")
          .split(",")
          .map((s) => s.trim())
          .filter((s) => s.length > 0);
        await apiFetch("/contracts", {{
          method: "POST",
          body: JSON.stringify({{
            contract_name: String(fd.get("contract_name")),
            semver: String(fd.get("semver")),
            openapi_spec: JSON.parse(String(fd.get("openapi_spec"))),
            grpc_proto_idl: String(fd.get("grpc_proto_idl")),
            scopes: scopes,
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f16-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const contractId = String(fd.get("contract_id"));
        await apiFetch("/contracts/" + encodeURIComponent(contractId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f16-sdk-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const contractId = String(fd.get("contract_id"));
        const out = await apiFetch("/contracts/" + encodeURIComponent(contractId) + "/sdks", {{
          method: "POST",
          body: JSON.stringify({{
            target_lang: String(fd.get("target_lang")),
          }}),
        }});
        sdkOutEl.textContent = out.sdk ? out.sdk.generated_code : JSON.stringify(out, null, 2);
      }});

      document.getElementById("f16-degraded-form").addEventListener("submit", async (e) => {{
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
