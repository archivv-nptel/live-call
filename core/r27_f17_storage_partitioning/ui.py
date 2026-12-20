"""Interactive accessible HTML/JS CRUD console for R27-F17 Storage Partitioning & Backup."""

from __future__ import annotations

import html


def render_storage_partitioning_console(tenant_id: str, api_base: str) -> str:
    """Render an accessible CRUD console wired via authenticated fetch()."""
    safe_tenant = html.escape(tenant_id, quote=True)
    safe_api = html.escape(api_base, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>R27-F17 — Postgres/Object-Store Partitioning &amp; Backup Console</title>
</head>
<body>
  <main aria-label="R27-F17 Storage Partitioning Console" data-tenant="{safe_tenant}" data-api="{safe_api}">
    <header>
      <h1>R27-F17: Postgres/Object-Store Partitioning &amp; Backup</h1>
      <p>Tenant: <strong>{safe_tenant}</strong> | Status: <span id="f17-state" role="status" aria-live="polite">loading</span></p>
    </header>

    <section aria-labelledby="f17-create-heading">
      <h2 id="f17-create-heading">Create Partition Catalog</h2>
      <form id="f17-create-form">
        <label>Table Name <input name="table_name" required maxlength="128" placeholder="call_transcripts"></label>
        <label>Hash Buckets <input name="hash_buckets" type="number" value="16" min="1" max="4096"></label>
        <label>Range Granularity
          <select name="range_granularity">
            <option value="daily">daily</option>
            <option value="weekly">weekly</option>
            <option value="monthly" selected>monthly</option>
          </select>
        </label>
        <label>Retention Days <input name="retention_days" type="number" value="90" min="1" max="3650"></label>
        <label>Object Store Bucket <input name="object_store_bucket" required maxlength="128" placeholder="s3://sonora-backups"></label>
        <button type="submit">Create Catalog</button>
      </form>
    </section>

    <section aria-labelledby="f17-update-heading">
      <h2 id="f17-update-heading">Update Partition Catalog</h2>
      <form id="f17-update-form">
        <label>Catalog ID <input name="catalog_id" required maxlength="64" placeholder="cat-..."></label>
        <label>Expected Version <input name="expected_version" type="number" min="1" value="1" required></label>
        <label>Status
          <select name="status">
            <option value="active">active</option>
            <option value="degraded">degraded</option>
            <option value="archived">archived</option>
          </select>
        </label>
        <button type="submit">Update Catalog</button>
      </form>
    </section>

    <section aria-labelledby="f17-backup-heading">
      <h2 id="f17-backup-heading">Compute Partition Key &amp; Record Backup Snapshot</h2>
      <form id="f17-backup-form">
        <label>Catalog ID <input name="catalog_id" required maxlength="64" placeholder="cat-..."></label>
        <label>Partition Date (YYYY-MM-DD) <input name="partition_date" placeholder="2026-12-19"></label>
        <label>Snapshot Payload <textarea name="snapshot_payload" placeholder="snapshot manifest or content"></textarea></label>
        <label>Expected SHA-256 (optional 64-hex) <input name="expected_sha256" maxlength="64"></label>
        <button type="submit">Record Backup Snapshot</button>
      </form>
      <pre id="f17-backup-result" aria-live="polite"></pre>
    </section>

    <section aria-labelledby="f17-degraded-heading">
      <h2 id="f17-degraded-heading">Tenant Degraded Mode</h2>
      <form id="f17-degraded-form">
        <label><input type="checkbox" name="enabled"> Enable degraded local-only backup mode</label>
        <button type="submit">Update Degraded Mode</button>
      </form>
    </section>

    <section aria-labelledby="f17-delete-heading">
      <h2 id="f17-delete-heading">Delete Partition Catalog</h2>
      <form id="f17-delete-form">
        <label>Catalog ID <input name="catalog_id" required maxlength="64" placeholder="cat-..."></label>
        <button type="submit">Delete Catalog</button>
      </form>
    </section>

    <section aria-labelledby="f17-list-heading">
      <h2 id="f17-list-heading">Active Partition Catalogs</h2>
      <ul id="f17-catalog-list" aria-live="polite"></ul>
    </section>
  </main>

  <script>
    (function () {{
      const main = document.querySelector("main");
      const apiBase = main.dataset.api;
      const stateEl = document.getElementById("f17-state");
      const listEl = document.getElementById("f17-catalog-list");
      const backupResultEl = document.getElementById("f17-backup-result");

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
          const data = await apiFetch("/catalogs");
          listEl.innerHTML = "";
          if (!data.items || data.items.length === 0) {{
            stateEl.textContent = "empty";
            return;
          }}
          for (const item of data.items) {{
            const li = document.createElement("li");
            li.textContent =
              item.id +
              " — " +
              item.table_name +
              " (" +
              item.hash_buckets +
              " buckets, " +
              item.range_granularity +
              ", " +
              item.status +
              ", v" +
              item.version +
              ") ";
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {{
              await apiFetch("/catalogs/" + encodeURIComponent(item.id), {{ method: "DELETE" }});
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

      document.getElementById("f17-create-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/catalogs", {{
          method: "POST",
          body: JSON.stringify({{
            table_name: String(fd.get("table_name")),
            hash_buckets: Number(fd.get("hash_buckets")),
            range_granularity: String(fd.get("range_granularity")),
            retention_days: Number(fd.get("retention_days")),
            object_store_bucket: String(fd.get("object_store_bucket")),
          }}),
        }});
        e.target.reset();
        await refresh();
      }});

      document.getElementById("f17-update-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const catalogId = String(fd.get("catalog_id"));
        await apiFetch("/catalogs/" + encodeURIComponent(catalogId), {{
          method: "PATCH",
          body: JSON.stringify({{
            expected_version: Number(fd.get("expected_version")),
            status: String(fd.get("status")),
          }}),
        }});
        await refresh();
      }});

      document.getElementById("f17-backup-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const catalogId = String(fd.get("catalog_id"));
        const payload = {{}};
        const partitionDate = String(fd.get("partition_date") || "").trim();
        const snapshotPayload = String(fd.get("snapshot_payload") || "");
        const expectedSha = String(fd.get("expected_sha256") || "").trim();
        if (partitionDate) payload.partition_date = partitionDate;
        if (snapshotPayload) payload.snapshot_payload = snapshotPayload;
        if (expectedSha) payload.expected_sha256 = expectedSha;
        const out = await apiFetch("/catalogs/" + encodeURIComponent(catalogId) + "/backups", {{
          method: "POST",
          body: JSON.stringify(payload),
        }});
        backupResultEl.textContent = JSON.stringify(out, null, 2);
        await refresh();
      }});

      document.getElementById("f17-degraded-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        await apiFetch("/degraded-mode", {{
          method: "POST",
          body: JSON.stringify({{ enabled: fd.get("enabled") === "on" }}),
        }});
        await refresh();
      }});

      document.getElementById("f17-delete-form").addEventListener("submit", async (e) => {{
        e.preventDefault();
        const fd = new FormData(e.target);
        const catalogId = String(fd.get("catalog_id"));
        await apiFetch("/catalogs/" + encodeURIComponent(catalogId), {{ method: "DELETE" }});
        e.target.reset();
        await refresh();
      }});

      refresh();
    }})();
  </script>
</body>
</html>
"""
