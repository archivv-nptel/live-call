# Agent Operating Guide (`archivv-nptel/live-call`)

This file defines mandatory operating rules for AI coding agents and automated contributors working in `archivv-nptel/live-call`.

## 1. Required Reading Before Making Changes

Read these three governance documents before planning or editing code:
1. `docs/engineering/verification.md` — Canonical local/CI commands, 4-layer vertical completion standard, tracker safety, and testing proof rules.
2. `docs/engineering/incidents.md` — Historical defects (`INC-001` through `INC-005`) that must never be reintroduced.
3. `docs/engineering/controls.md` — Automated CI gates, auth boundary, `CODEOWNERS`, and host-side activation scripts.

## 2. Non-Negotiable Engineering Rules

1. **4-Layer Vertical Completion**:
   - **Layer 1**: Real SQLite WAL (`PRAGMA journal_mode=WAL`, `PRAGMA foreign_keys=ON`) + PostgreSQL DDL parity with optimistic locking (`version` compare-and-swap) and irreversible soft-delete tombstones. Never ship volatile in-memory-only persistence.
   - **Layer 2**: Real cryptography (`HMAC-SHA256` with constant-time compare, `AES-256-GCM`) and strict per-tenant isolation. Never use `FNV-1a` or `MD5` on security/integrity boundaries, and never create global cross-tenant degraded-mode singletons.
   - **Layer 3**: Fail-closed authentication and RBAC via `core/auth/live_call_auth.py`. Never trust raw identity/role headers (`x-tenant-id`, `x-actor-id`, `x-actor-roles`, `x-actor-permissions`), never permit empty-role bypasses, and keep OpenAPI v2 definitions strictly aligned with live Pydantic v2 schemas.
   - **Layer 4**: Accessible UI module paired with positive and negative automated regression tests.

2. **Shared-File Conflict Avoidance (`INC-001`)**:
   - Do not modify `.dockerignore`, `.env.example`, `.gitignore`, `README.md`, `deploy/Dockerfile.agent`, `deploy/starter_agent.py`, or `docker-compose.local.yml` unless your task is explicitly scoped to those files.

3. **Zero Silent CI Masking (`INC-002`)**:
   - Never add `continue-on-error: true` to verification, test, lint, type-check, or publish steps.

4. **Repository Tree Hygiene**:
   - Keep `python3 deploy/verify_tree.py` passing at all times.
   - Never hardcode ephemeral container root paths in code, scripts, docs, comments, or examples; write local test reports to relative paths such as `artifacts/pytest-report.json`.

5. **Master Tracker Safety**:
   - Always link work to master trackers `#1`, `#7`, and `#8` using `Part of #<tracker> (<FEATURE_IDs>)` (for example, `Part of #1 (R27-F01)`).
   - Never use GitHub auto-closing keywords (`Closes`, `Fixes`, `Resolves`) with `#1`, `#7`, or `#8` in PR descriptions, commit messages, or comments.

## 3. Mandatory Verification Before Marking PR Ready

Run the full baseline locally and paste exact commands and observed outputs into `.github/pull_request_template.md`:

```bash
ruff format --check .
ruff check .
mypy .
python3 deploy/verify_tree.py
node --test scripts/ci/verify-pr-evidence.test.mjs
python3 scripts/ci/run_pytest_json.py --output artifacts/pytest-report.json
node scripts/ci/verify-pr-evidence.mjs --test-report artifacts/pytest-report.json
```

Keep any incomplete or unverified PR in **Draft** until every check passes on the latest commit SHA.
