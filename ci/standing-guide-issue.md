# Standing Engineering & Verification Guide (`archivv-nptel/live-call`)

This pinned issue serves as the standing governance reference for all contributors and automated agents working on `archivv-nptel/live-call`.

## 1. Mandatory 4-Layer Vertical Completion Standard

Every feature or fix PR must be complete across all four layers:
1. **Layer 1 — Persistence**: Real SQLite WAL (`PRAGMA journal_mode=WAL`, `PRAGMA foreign_keys=ON`) + PostgreSQL DDL parity, optimistic locking (`version` compare-and-swap), and irreversible soft-delete tombstones (no deleted-record resurrection, no volatile in-memory-only state).
2. **Layer 2 — Cryptography & Tenant Isolation**: Real `HMAC-SHA256` / `AES-256-GCM` cryptography and strict per-tenant isolation (no `FNV-1a` or `MD5`, no global cross-tenant degraded-mode singletons).
3. **Layer 3 — Fail-Closed API & RBAC**: Centralized auth via `core/auth/live_call_auth.py` rejecting raw spoofable headers (`x-tenant-id`, `x-actor-id`, `x-actor-roles`, `x-actor-permissions`) and empty role sets, plus strict OpenAPI v2 / Pydantic v2 contract parity.
4. **Layer 4 — Accessible UI & Tests**: Accessible UI module accompanied by positive and negative automated regression tests.

## 2. Canonical Verification Commands

Run all commands locally before marking a PR Ready for Review:

```bash
ruff format --check .
ruff check .
mypy .
python3 deploy/verify_tree.py
node --test scripts/ci/verify-pr-evidence.test.mjs
python3 scripts/ci/run_pytest_json.py --output artifacts/pytest-report.json
node scripts/ci/verify-pr-evidence.mjs --test-report artifacts/pytest-report.json
```

## 3. Master Tracker Safety Rules

- Always link pull requests to master trackers `#1`, `#7`, and `#8` using:
  ```text
  Part of #<tracker> (<FEATURE_IDs>)
  ```
- **Never** use GitHub auto-closing keywords (`Closes`, `Fixes`, `Resolves`) against `#1`, `#7`, or `#8`.
- Keep incomplete or unverified pull requests in **Draft** until both `"Live-Call Policy"` and `"Live-Call Verification Gate"` pass on the latest commit SHA.

## 4. Incident Guardrails (`INC-001`–`INC-005`)

- **INC-001**: Do not touch shared bootstrap/container files (`.dockerignore`, `.env.example`, `.gitignore`, `README.md`, `deploy/Dockerfile.agent`, `deploy/starter_agent.py`, `docker-compose.local.yml`) in unrelated feature PRs.
- **INC-002**: Never add `continue-on-error: true` to verification or publish workflow steps.
- **INC-003**: Never trust raw identity/role headers or allow empty-role RBAC bypasses.
- **INC-004**: Keep OpenAPI v2 specs synchronized with live Pydantic v2 schemas.
- **INC-005**: Reject volatile state, global cross-tenant degraded-mode singletons, `FNV-1a`/`MD5`, and deleted-record resurrection.

## 5. Canonical Documentation

- `docs/engineering/verification.md`
- `docs/engineering/incidents.md`
- `docs/engineering/controls.md`
- `AGENTS.md`
- `CONTRIBUTING.md`
- `.github/pull_request_template.md`
