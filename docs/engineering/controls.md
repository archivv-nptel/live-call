# Engineering Controls & Governance Inventory (`archivv-nptel/live-call`)

This document inventories all automated in-repo verification controls and host-side GitHub governance activation scripts for `archivv-nptel/live-call`.

## 1. Automated In-Repo Controls

| Control | Path | Purpose & Enforcement |
| :--- | :--- | :--- |
| **CI Verification Gate Workflow** | `.github/workflows/live-call-verification-gate.yml` | Runs formatting, linting, static typing, tree hygiene, pytest JSON generation, and PR evidence validation. Emits the required `"Live-Call Policy"` and `"Live-Call Verification Gate"` status checks with fail-closed behavior (no `continue-on-error: true`). |
| **PR Evidence Verifier** | `scripts/ci/verify-pr-evidence.mjs` | Validates that PR metadata, tracker references (`Part of #<tracker>`), acceptance evidence, and the generated pytest JSON report meet repository policy. Covered by `scripts/ci/verify-pr-evidence.test.mjs`. |
| **Structured Pytest Runner** | `scripts/ci/run_pytest_json.py` | Executes pytest and emits a deterministic JSON test report consumed by `scripts/ci/verify-pr-evidence.mjs --test-report <path>`. |
| **Fail-Closed Auth & RBAC Module** | `core/auth/live_call_auth.py` | Single authoritative boundary for token verification, tenant extraction, and RBAC permission checks. Rejects spoofable raw headers (`x-tenant-id`, `x-actor-id`, `x-actor-roles`, `x-actor-permissions`) and denies empty role sets by default. |
| **Code Ownership Rules** | `CODEOWNERS` | Requires owner review on `.github/workflows/`, `scripts/ci/`, `ci/`, `docs/engineering/`, `core/auth/`, `AGENTS.md`, `CONTRIBUTING.md`, `.github/pull_request_template.md`, and `CODEOWNERS`. |
| **Pull Request Template** | `.github/pull_request_template.md` | Enforces structured Acceptance Evidence, before-fix/negative-case proof, exact commands with observed outputs, the 8-item verification checklist, and master tracker safety (`Part of #<tracker>`). |
| **Repository Tree Hygiene Guard** | `deploy/verify_tree.py` | Fails CI if disallowed container path literals or stray temporary artifacts appear in tracked files. |

## 2. Host-Side Governance Activation Scripts

GitHub repository rulesets and pinned standing guide issues live in GitHub host settings and must be activated by a repository administrator with an authenticated `gh` CLI session (`gh auth status`).

### 2.1 Activate `main` Branch Ruleset
Applies `ci/main-rules.json` to `archivv-nptel/live-call`, enforcing:
- Required status checks `"Live-Call Policy"` and `"Live-Call Verification Gate"` on the latest commit SHA (`strict_required_status_checks_policy: true`).
- Pull request review requirement with stale-review dismissal, CODEOWNERS review, and review thread resolution.
- Hard blocks on force-pushes (`non_fast_forward`) and branch deletion (`deletion`).

```bash
bash ci/protect-main.sh
# Or target an explicit owner/repo:
bash ci/protect-main.sh archivv-nptel/live-call
```

### 2.2 Install & Pin the Standing Engineering Guide Issue
Creates (or idempotently updates) the pinned `"Standing Engineering & Verification Guide"` issue from `ci/standing-guide-issue.md` so every contributor and automated agent sees the live rules immediately in the issue tracker.

```bash
bash ci/install-standing-guide.sh
# Or target an explicit owner/repo:
bash ci/install-standing-guide.sh archivv-nptel/live-call
```

## 3. Verification of Controls

To verify local control scripts before opening or updating a PR:

```bash
ruff format --check .
ruff check .
mypy .
python3 deploy/verify_tree.py
node --test scripts/ci/verify-pr-evidence.test.mjs
python3 scripts/ci/run_pytest_json.py --output artifacts/pytest-report.json
node scripts/ci/verify-pr-evidence.mjs --test-report artifacts/pytest-report.json
```
