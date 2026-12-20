# Contributing to `archivv-nptel/live-call`

Thank you for contributing to `archivv-nptel/live-call`. Every contribution—whether authored by a human developer or an AI coding agent—must follow the repository's verification, security, and governance standards.

## 1. Before You Start

Review our engineering governance docs:
- [`docs/engineering/verification.md`](docs/engineering/verification.md) — Canonical baseline commands, 4-layer vertical completion standard, and testing proof requirements.
- [`docs/engineering/incidents.md`](docs/engineering/incidents.md) — Known defect patterns (`INC-001`–`INC-005`) and how we prevent them.
- [`docs/engineering/controls.md`](docs/engineering/controls.md) — CI gates, `CODEOWNERS`, and branch protection controls.

## 2. Branching & PR Scoping

- Create one focused branch per feature ID or bug fix (for example, `feat/r27-f01-governance` or `fix/auth-empty-role`).
- Avoid unnecessary edits to shared bootstrap/container files (`.dockerignore`, `.env.example`, `.gitignore`, `README.md`, `deploy/Dockerfile.agent`, `deploy/starter_agent.py`, `docker-compose.local.yml`) to prevent merge-conflict clusters (`INC-001`).
- Keep your pull request in **Draft** while work or verification is in progress. Only mark it **Ready for Review** once all local checks pass and the PR template is completely filled out.

## 3. 4-Layer Vertical Completion Standard

Feature PRs must be complete across all four layers:
1. **Persistence**: SQLite WAL + PostgreSQL DDL parity, optimistic locking (`version` compare-and-swap), and irreversible soft-delete tombstones.
2. **Security & Isolation**: `HMAC-SHA256` / `AES-256-GCM` cryptography and strict per-tenant isolation (no `FNV-1a`/`MD5`, no cross-tenant global degraded-mode singletons).
3. **Fail-Closed API & RBAC**: Centralized auth through `core/auth/live_call_auth.py`, rejecting raw spoofable headers (`x-tenant-id`, `x-actor-id`, `x-actor-roles`, `x-actor-permissions`) and empty role sets, with OpenAPI v2 / Pydantic v2 schema parity.
4. **Accessible UI & Tests**: Accessible UI components plus both positive and negative regression tests.

## 4. Local Verification Checklist

Run all canonical commands before pushing and before requesting review:

```bash
ruff format --check .
ruff check .
mypy .
python3 deploy/verify_tree.py
node --test scripts/ci/verify-pr-evidence.test.mjs
python3 scripts/ci/run_pytest_json.py --output artifacts/pytest-report.json
node scripts/ci/verify-pr-evidence.mjs --test-report artifacts/pytest-report.json
```

## 5. Pull Request Requirements

- Use `.github/pull_request_template.md` in full: include the **Acceptance Evidence** table, **Before-Fix / Negative-Case Proof**, **Exact Commands and Observed Outputs**, and complete the 8-item verification checklist.
- Reference master tracking issues (`#1`, `#7`, `#8`) strictly with:
  ```text
  Part of #<tracker> (<FEATURE_IDs>)
  ```
  Never use GitHub auto-closing keywords (`Closes`, `Fixes`, `Resolves`) against `#1`, `#7`, or `#8`.
- Protected paths listed in `CODEOWNERS` require owner approval, and `main` requires both `"Live-Call Policy"` and `"Live-Call Verification Gate"` to pass on the latest commit SHA.
