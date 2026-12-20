"""Accessible interactive CRUD HTML/ARIA console for R27-F03 TTS/STT Plugin Bus."""

from __future__ import annotations

import html
import json

VALID_UI_STATES: frozenset[str] = frozenset(
    {"loading", "empty", "error", "active", "degraded"}
)

_DEFAULT_API_BASE_PATH: str = "/api/v2/live_call/r02-tts-r10-whisper-stt-plugin-bus"

_CONSOLE_TEMPLATE: str = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>R27-F03 R02 TTS &amp; R10/Whisper STT Plugin Bus Console</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #0f172a;
      --panel: #1e293b;
      --fg: #f8fafc;
      --muted: #cbd5e1;
      --accent: #38bdf8;
      --warn: #f59e0b;
      --err: #ef4444;
      --ok: #22c55e;
      --border: #334155;
    }
    body {
      font-family: system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--fg);
      margin: 0;
      padding: 1.5rem;
      line-height: 1.5;
    }
    .skip-link {
      position: absolute;
      left: -9999px;
      top: 0;
      background: var(--accent);
      color: #0f172a;
      padding: 0.5rem 1rem;
      font-weight: 600;
    }
    .skip-link:focus {
      left: 1rem;
      top: 1rem;
    }
    .panel {
      background: var(--panel);
      border-radius: 0.5rem;
      padding: 1rem 1.25rem;
      margin-bottom: 1rem;
      border: 1px solid var(--border);
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
      gap: 1rem;
    }
    .badge {
      display: inline-block;
      padding: 0.2rem 0.6rem;
      border-radius: 9999px;
      font-size: 0.85rem;
      font-weight: 600;
      border: 1px solid var(--accent);
    }
    label {
      display: block;
      font-size: 0.9rem;
      margin-top: 0.5rem;
      color: var(--muted);
    }
    input, select, textarea, button {
      font: inherit;
      margin-top: 0.25rem;
      padding: 0.45rem 0.6rem;
      border-radius: 0.35rem;
      border: 1px solid var(--border);
      background: #0f172a;
      color: var(--fg);
      width: 100%;
      box-sizing: border-box;
    }
    button {
      background: var(--accent);
      color: #0f172a;
      font-weight: 600;
      cursor: pointer;
      margin-top: 0.75rem;
    }
    button.danger {
      background: var(--err);
      color: #ffffff;
    }
    button.secondary {
      background: #334155;
      color: var(--fg);
    }
    .toolbar {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      align-items: flex-end;
    }
    .toolbar > div {
      flex: 1 1 240px;
    }
    .toolbar > button {
      width: auto;
    }
    table {
      width: 100%;
      border-collapse: collapse;
    }
    th, td {
      text-align: left;
      padding: 0.5rem;
      border-bottom: 1px solid var(--border);
    }
    pre {
      background: #020617;
      border: 1px solid var(--border);
      border-radius: 0.35rem;
      padding: 0.75rem;
      overflow-x: auto;
      max-height: 260px;
      font-size: 0.85rem;
    }
  </style>
</head>
<body data-console-state="__SAFE_STATE__">
  <a class="skip-link" href="#main-content">Skip to main content</a>
  <header role="banner" class="panel">
    <h1>R27-F03 — R02 TTS &amp; R10/Whisper STT Plugin Bus</h1>
    <nav aria-label="Console state views">
      <a href="?state=active">Active</a> |
      <a href="?state=degraded">Degraded</a> |
      <a href="?state=loading">Loading</a> |
      <a href="?state=empty">Empty</a> |
      <a href="?state=error">Error</a>
    </nav>
  </header>

  <main id="main-content" role="main" aria-busy="__ARIA_BUSY__">
    <section
      id="status-banner"
      aria-labelledby="status-heading"
      class="panel"
      role="status"
      aria-live="__LIVE_POLITENESS__"
      data-state="__SAFE_STATE__"
    >
      <h2 id="status-heading">Operational State</h2>
      <p>
        <span id="status-badge" class="badge">__SAFE_STATE_UPPER__</span>
        <span id="status-message">__SAFE_BANNER__</span>
      </p>
    </section>

    <section aria-labelledby="auth-heading" class="panel">
      <h2 id="auth-heading">Authenticated Session Controls</h2>
      <div class="toolbar">
        <div>
          <label for="bearer-token">Bearer Token (Authorization)</label>
          <input
            id="bearer-token"
            name="bearer_token"
            type="password"
            autocomplete="off"
            placeholder="Paste HMAC-SHA256 Bearer token"
          >
        </div>
        <div>
          <label for="api-key">API Key (X-API-Key, optional)</label>
          <input
            id="api-key"
            name="api_key"
            type="password"
            autocomplete="off"
            placeholder="Optional registered API key"
          >
        </div>
        <button id="btn-refresh" type="button">Refresh Pipelines (GET)</button>
        <button id="btn-stream" type="button" class="secondary">Stream CloudEvents (SSE)</button>
      </div>
    </section>

    <section aria-labelledby="crud-heading" class="panel">
      <h2 id="crud-heading">Interactive Plugin Bus CRUD Operations</h2>
      <div class="grid">
        <form id="form-register-plugin" class="panel" aria-label="Register Plugin">
          <h3>Register Plugin (POST)</h3>
          <label for="reg-name">Plugin Name</label>
          <input id="reg-name" name="plugin_name" type="text" required value="r02-neural-tts">
          <label for="reg-kind">Kind</label>
          <select id="reg-kind" name="kind">
            <option value="tts">tts</option>
            <option value="stt">stt</option>
          </select>
          <label for="reg-model">Provider Model</label>
          <input id="reg-model" name="provider_model" type="text" required value="r02-tts-v2">
          <label for="reg-nodes">DAG Nodes (comma-separated)</label>
          <input id="reg-nodes" name="dag_nodes" type="text" required value="normalize,phonemize,vocoder">
          <label for="reg-edges">DAG Edges (JSON pairs)</label>
          <input id="reg-edges" name="dag_edges" type="text" value='[["normalize","phonemize"],["phonemize","vocoder"]]'>
          <label for="reg-text">Sample Text</label>
          <input id="reg-text" name="sample_text" type="text" value="Hello live call">
          <label for="reg-frames">Audio Frame Count</label>
          <input id="reg-frames" name="audio_frame_count" type="number" min="0" value="0">
          <label for="reg-idem">Idempotency Key (optional)</label>
          <input id="reg-idem" name="idempotency_key" type="text" placeholder="idem-key-001">
          <button type="submit">Register &amp; Execute Plugin</button>
        </form>

        <form id="form-update-plugin" class="panel" aria-label="Update Plugin">
          <h3>Update Plugin (PATCH)</h3>
          <label for="upd-id">Plugin ID</label>
          <input id="upd-id" name="plugin_id" type="text" required placeholder="plg_...">
          <label for="upd-version">Expected Version</label>
          <input id="upd-version" name="expected_version" type="number" min="1" required value="1">
          <label for="upd-name">Plugin Name</label>
          <input id="upd-name" name="plugin_name" type="text" required value="r02-neural-tts-v2">
          <label for="upd-kind">Kind</label>
          <select id="upd-kind" name="kind">
            <option value="tts">tts</option>
            <option value="stt">stt</option>
          </select>
          <label for="upd-model">Provider Model</label>
          <input id="upd-model" name="provider_model" type="text" required value="r02-tts-v3">
          <label for="upd-nodes">DAG Nodes (comma-separated)</label>
          <input id="upd-nodes" name="dag_nodes" type="text" required value="normalize,vocoder">
          <label for="upd-edges">DAG Edges (JSON pairs)</label>
          <input id="upd-edges" name="dag_edges" type="text" value='[["normalize","vocoder"]]'>
          <label for="upd-text">Sample Text</label>
          <input id="upd-text" name="sample_text" type="text" value="Updated live call text">
          <label for="upd-frames">Audio Frame Count</label>
          <input id="upd-frames" name="audio_frame_count" type="number" min="0" value="0">
          <button type="submit">Update Plugin (PATCH)</button>
        </form>

        <form id="form-execute-plugin" class="panel" aria-label="Execute Pipeline">
          <h3>Execute Pipeline (POST)</h3>
          <label for="exec-id">Plugin ID</label>
          <input id="exec-id" name="plugin_id" type="text" required placeholder="plg_...">
          <label for="exec-text">Sample Text Override</label>
          <input id="exec-text" name="sample_text" type="text" placeholder="Optional TTS text">
          <label for="exec-frames">Audio Frame Count Override</label>
          <input id="exec-frames" name="audio_frame_count" type="number" min="0" placeholder="0">
          <button type="submit">Execute Pipeline</button>
        </form>

        <form id="form-toggle-degraded" class="panel" aria-label="Toggle Degraded Mode">
          <h3>Toggle Degraded Mode (POST)</h3>
          <label for="deg-mode">Tenant Degraded Mode</label>
          <select id="deg-mode" name="degraded">
            <option value="true">Enable Degraded Fallback (__SAFE_CODE__)</option>
            <option value="false">Disable Degraded Fallback (Active)</option>
          </select>
          <button type="submit">Apply Degraded Mode</button>
        </form>

        <form id="form-delete-plugin" class="panel" aria-label="Delete Plugin">
          <h3>Delete Plugin (DELETE)</h3>
          <label for="del-id">Plugin ID</label>
          <input id="del-id" name="plugin_id" type="text" required placeholder="plg_...">
          <button type="submit" class="danger">Delete Plugin</button>
        </form>
      </div>
    </section>

    <section aria-labelledby="states-heading" class="panel">
      <h2 id="states-heading">Supported Console States</h2>
      <ul>
        <li data-state-option="loading">loading — awaiting plugin bus snapshot</li>
        <li data-state-option="empty">empty — zero registered pipelines for tenant</li>
        <li data-state-option="error">error — fail-closed auth or validation failure</li>
        <li data-state-option="active">active — R02 TTS and R10/Whisper STT pools healthy</li>
        <li data-state-option="degraded">degraded — per-tenant fallback (__SAFE_CODE__)</li>
      </ul>
    </section>

    <section aria-labelledby="pipelines-heading" class="panel">
      <h2 id="pipelines-heading">Registered Plugin Pipelines</h2>
      <table aria-label="Plugin bus pipelines">
        <thead>
          <tr>
            <th scope="col">Pipeline ID</th>
            <th scope="col">Kind</th>
            <th scope="col">Provider Model</th>
            <th scope="col">Status</th>
            <th scope="col">Version</th>
          </tr>
        </thead>
        <tbody id="pipelines-tbody">
          <tr>
            <td colspan="5">Registered count: __SAFE_COUNT__</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section aria-labelledby="output-heading" class="panel">
      <h2 id="output-heading">CloudEvents &amp; API Response Log</h2>
      <pre id="console-output" aria-live="polite">Ready.</pre>
    </section>
  </main>

  <script>
    (function () {
      const API_BASE = __API_BASE_JSON__;
      const mainEl = document.getElementById("main-content");
      const statusBanner = document.getElementById("status-banner");
      const statusBadge = document.getElementById("status-badge");
      const statusMessage = document.getElementById("status-message");
      const tbody = document.getElementById("pipelines-tbody");
      const outputEl = document.getElementById("console-output");

      function setConsoleState(nextState, message) {
        const normalized = String(nextState || "error").toLowerCase();
        document.body.setAttribute("data-console-state", normalized);
        statusBanner.setAttribute("data-state", normalized);
        statusBanner.setAttribute(
          "aria-live",
          normalized === "error" || normalized === "degraded" ? "assertive" : "polite"
        );
        mainEl.setAttribute("aria-busy", normalized === "loading" ? "true" : "false");
        statusBadge.textContent = normalized.toUpperCase();
        statusMessage.textContent = message;
      }

      function buildAuthHeaders(withJson) {
        const headers = {};
        if (withJson) {
          headers["Content-Type"] = "application/json";
        }
        const token = document.getElementById("bearer-token").value.trim();
        const apiKey = document.getElementById("api-key").value.trim();
        if (token) {
          headers["Authorization"] = "Bearer " + token;
        }
        if (apiKey) {
          headers["X-API-Key"] = apiKey;
        }
        return headers;
      }

      function logOutput(label, payload) {
        const text = typeof payload === "string" ? payload : JSON.stringify(payload, null, 2);
        outputEl.textContent = label + "\\n" + text;
      }

      function renderRows(items) {
        tbody.textContent = "";
        if (!items || items.length === 0) {
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 5;
          td.textContent = "No registered pipelines.";
          tr.appendChild(td);
          tbody.appendChild(tr);
          return;
        }
        for (const item of items) {
          const tr = document.createElement("tr");
          const values = [
            item.id,
            item.kind,
            item.provider_model,
            item.status,
            String(item.version),
          ];
          for (const val of values) {
            const td = document.createElement("td");
            td.textContent = val;
            tr.appendChild(td);
          }
          tbody.appendChild(tr);
        }
      }

      async function refreshPipelines() {
        setConsoleState("loading", "Loading plugin bus pipelines...");
        try {
          const resp = await fetch(API_BASE, {
            method: "GET",
            headers: buildAuthHeaders(false),
          });
          const data = await resp.json();
          logOutput("GET " + API_BASE + " (" + resp.status + ")", data);
          if (!resp.ok) {
            setConsoleState("error", data.message || "Failed to load pipelines.");
            return;
          }
          const items = Array.isArray(data.items) ? data.items : [];
          renderRows(items);
          if (data.degraded_mode) {
            setConsoleState("degraded", "Tenant degraded mode active.");
          } else if (items.length === 0) {
            setConsoleState("empty", "No R02 TTS or R10/Whisper STT plugin pipelines registered.");
          } else {
            setConsoleState("active", "Plugin bus active with " + items.length + " pipeline(s).");
          }
        } catch (err) {
          setConsoleState("error", "Network error loading pipelines.");
          logOutput("GET error", String(err));
        }
      }

      async function readSseStream() {
        setConsoleState("loading", "Connecting to CloudEvents SSE stream...");
        try {
          const resp = await fetch(API_BASE + "/stream", {
            method: "GET",
            headers: buildAuthHeaders(false),
          });
          const bodyText = await resp.text();
          logOutput("GET " + API_BASE + "/stream (" + resp.status + ")", bodyText);
          if (!resp.ok) {
            setConsoleState("error", "SSE stream authentication or connection failed.");
            return;
          }
          setConsoleState("active", "Received CloudEvents 1.0 SSE frames.");
        } catch (err) {
          setConsoleState("error", "SSE stream connection failed.");
          logOutput("SSE error", String(err));
        }
      }

      document.getElementById("btn-refresh").addEventListener("click", refreshPipelines);
      document.getElementById("btn-stream").addEventListener("click", readSseStream);

      document.getElementById("form-register-plugin").addEventListener("submit", async function (evt) {
        evt.preventDefault();
        const form = evt.currentTarget;
        const nodes = form.dag_nodes.value.split(",").map(function (s) { return s.trim(); }).filter(Boolean);
        let edges = [];
        try {
          edges = form.dag_edges.value.trim() ? JSON.parse(form.dag_edges.value) : [];
        } catch (_parseErr) {
          setConsoleState("error", "Invalid DAG edges JSON.");
          return;
        }
        const body = {
          plugin_name: form.plugin_name.value.trim(),
          kind: form.kind.value,
          provider_model: form.provider_model.value.trim(),
          dag_nodes: nodes,
          dag_edges: edges,
          sample_text: form.sample_text.value,
          audio_frame_count: Number(form.audio_frame_count.value || 0),
        };
        if (form.idempotency_key.value.trim()) {
          body.idempotency_key = form.idempotency_key.value.trim();
        }
        const resp = await fetch(API_BASE, {
          method: "POST",
          headers: buildAuthHeaders(true),
          body: JSON.stringify(body),
        });
        const data = await resp.json();
        logOutput("POST " + API_BASE + " (" + resp.status + ")", data);
        if (resp.ok) {
          await refreshPipelines();
        } else {
          setConsoleState("error", data.message || "Plugin registration failed.");
        }
      });

      document.getElementById("form-update-plugin").addEventListener("submit", async function (evt) {
        evt.preventDefault();
        const form = evt.currentTarget;
        const pluginId = encodeURIComponent(form.plugin_id.value.trim());
        const nodes = form.dag_nodes.value.split(",").map(function (s) { return s.trim(); }).filter(Boolean);
        let edges = [];
        try {
          edges = form.dag_edges.value.trim() ? JSON.parse(form.dag_edges.value) : [];
        } catch (_parseErr) {
          setConsoleState("error", "Invalid DAG edges JSON.");
          return;
        }
        const body = {
          expected_version: Number(form.expected_version.value),
          plugin_name: form.plugin_name.value.trim(),
          kind: form.kind.value,
          provider_model: form.provider_model.value.trim(),
          dag_nodes: nodes,
          dag_edges: edges,
          sample_text: form.sample_text.value,
          audio_frame_count: Number(form.audio_frame_count.value || 0),
        };
        const resp = await fetch(API_BASE + "/" + pluginId, {
          method: "PATCH",
          headers: buildAuthHeaders(true),
          body: JSON.stringify(body),
        });
        const data = await resp.json();
        logOutput("PATCH " + API_BASE + "/" + pluginId + " (" + resp.status + ")", data);
        if (resp.ok) {
          await refreshPipelines();
        } else {
          setConsoleState("error", data.message || "Plugin update failed.");
        }
      });

      document.getElementById("form-execute-plugin").addEventListener("submit", async function (evt) {
        evt.preventDefault();
        const form = evt.currentTarget;
        const pluginId = encodeURIComponent(form.plugin_id.value.trim());
        const body = {};
        if (form.sample_text.value.trim()) {
          body.sample_text = form.sample_text.value;
        }
        if (form.audio_frame_count.value !== "") {
          body.audio_frame_count = Number(form.audio_frame_count.value);
        }
        const resp = await fetch(API_BASE + "/" + pluginId + "/execute", {
          method: "POST",
          headers: buildAuthHeaders(true),
          body: JSON.stringify(body),
        });
        const data = await resp.json();
        logOutput("POST " + API_BASE + "/" + pluginId + "/execute (" + resp.status + ")", data);
        if (!resp.ok) {
          setConsoleState("error", data.message || "Pipeline execution failed.");
        }
      });

      document.getElementById("form-toggle-degraded").addEventListener("submit", async function (evt) {
        evt.preventDefault();
        const form = evt.currentTarget;
        const degraded = form.degraded.value === "true";
        const resp = await fetch(API_BASE + "/degraded", {
          method: "POST",
          headers: buildAuthHeaders(true),
          body: JSON.stringify({ degraded: degraded }),
        });
        const data = await resp.json();
        logOutput("POST " + API_BASE + "/degraded (" + resp.status + ")", data);
        if (resp.ok) {
          setConsoleState(
            degraded ? "degraded" : "active",
            degraded ? "Tenant degraded mode enabled." : "Tenant degraded mode disabled."
          );
        } else {
          setConsoleState("error", data.message || "Degraded mode toggle failed.");
        }
      });

      document.getElementById("form-delete-plugin").addEventListener("submit", async function (evt) {
        evt.preventDefault();
        const form = evt.currentTarget;
        const pluginId = encodeURIComponent(form.plugin_id.value.trim());
        const resp = await fetch(API_BASE + "/" + pluginId, {
          method: "DELETE",
          headers: buildAuthHeaders(false),
        });
        const data = await resp.json();
        logOutput("DELETE " + API_BASE + "/" + pluginId + " (" + resp.status + ")", data);
        if (resp.ok) {
          await refreshPipelines();
        } else {
          setConsoleState("error", data.message || "Plugin deletion failed.");
        }
      });
    })();
  </script>
</body>
</html>
"""


def render_console_html(
    *,
    state: str = "active",
    plugin_count: int = 0,
    degraded_fallback_code: str = "OWN10_PROVIDER_UNAVAILABLE",
    api_base_path: str = _DEFAULT_API_BASE_PATH,
) -> str:
    """Render an accessible interactive CRUD HTML/ARIA console for all five states."""
    normalized_state = state.strip().lower()
    if normalized_state not in VALID_UI_STATES:
        normalized_state = "error"

    safe_state = html.escape(normalized_state, quote=True)
    safe_code = html.escape(degraded_fallback_code, quote=True)
    safe_count = max(0, int(plugin_count))
    aria_busy = "true" if normalized_state == "loading" else "false"

    state_messages: dict[str, tuple[str, str]] = {
        "loading": (
            "Loading plugin bus pipelines...",
            "polite",
        ),
        "empty": (
            "No R02 TTS or R10/Whisper STT plugin pipelines registered for this tenant.",
            "polite",
        ),
        "error": (
            "Unable to load plugin bus state. Check authentication and retry.",
            "assertive",
        ),
        "active": (
            f"Plugin bus active with {safe_count} registered pipeline(s).",
            "polite",
        ),
        "degraded": (
            (
                f"Tenant degraded mode active ({safe_code}): "
                "deterministic <500ms local fallback engaged."
            ),
            "assertive",
        ),
    }
    banner_text, live_politeness = state_messages[normalized_state]
    safe_banner = html.escape(banner_text, quote=True)
    api_base_json = json.dumps(api_base_path)

    return (
        _CONSOLE_TEMPLATE.replace("__SAFE_STATE__", safe_state)
        .replace("__SAFE_STATE_UPPER__", safe_state.upper())
        .replace("__ARIA_BUSY__", aria_busy)
        .replace("__LIVE_POLITENESS__", live_politeness)
        .replace("__SAFE_BANNER__", safe_banner)
        .replace("__SAFE_CODE__", safe_code)
        .replace("__SAFE_COUNT__", str(safe_count))
        .replace("__API_BASE_JSON__", api_base_json)
    )
