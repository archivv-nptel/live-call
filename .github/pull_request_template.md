## Tracker Reference

<!--
MANDATORY: Reference master trackers (#1, #7, #8) strictly as:
  Part of #<tracker> (<FEATURE_IDs>)
NEVER use GitHub auto-closing keywords (Closes, Fixes, Resolves) against #1, #7, or #8.
Keep this PR in Draft until all baseline checks pass and every section below is complete.
-->

Part of #<tracker> (<FEATURE_IDs>)

## Summary

- What changed and why:
- Vertical slice scope (Layers 1–4):

## Acceptance Evidence

| Layer / Requirement | Verification Method | Evidence / Test ID | Status |
| :--- | :--- | :--- | :--- |
| Layer 1: SQLite WAL + Postgres DDL & Optimistic Locking | | | |
| Layer 2: HMAC-SHA256 / AES-256-GCM & Tenant Isolation | | | |
| Layer 3: Fail-Closed `core/auth/live_call_auth.py` & OpenAPI/Pydantic Parity | | | |
| Layer 4: Accessible UI Module & Regression Tests | | | |

## Before-Fix / Negative-Case Proof

<!--
Document the failing before-fix reproduction (for bug fixes) and concrete negative test cases proving:
- Unauthenticated, tampered, empty-role, or spoofed-header requests (x-tenant-id, x-actor-id, x-actor-roles, x-actor-permissions) fail closed.
- Cross-tenant access, stale-version optimistic lock writes, and deleted-record resurrection attempts are rejected.
-->

- **Before-Fix Reproduction / Threat Scenario**:
- **Negative-Case Assertions**:

## Exact Commands and Observed Outputs

```bash
ruff format --check .
ruff check .
mypy .
python3 deploy/verify_tree.py
node --test scripts/ci/verify-pr-evidence.test.mjs
python3 scripts/ci/run_pytest_json.py --output artifacts/pytest-report.json
node scripts/ci/verify-pr-evidence.mjs --test-report artifacts/pytest-report.json
```

```text
<Paste exact observed command outputs and summary counts here>
```

## Verification Checklist

- [ ] `ruff format --check .` and `ruff check .` pass with zero errors
- [ ] `mypy .` passes with zero type errors
- [ ] `node --test scripts/ci/verify-pr-evidence.test.mjs` passes
- [ ] `python3 scripts/ci/run_pytest_json.py` and `node scripts/ci/verify-pr-evidence.mjs --test-report ...` pass
- [ ] 4-layer vertical completion satisfied (SQLite WAL + Postgres DDL with optimistic locking, real HMAC-SHA256/AES-256-GCM & tenant isolation, fail-closed `core/auth/live_call_auth.py`, accessible UI)
- [ ] OpenAPI v2 contract parity verified against live Pydantic v2 schemas
- [ ] Positive and negative test cases (including spoofed-header rejection, empty-role denial, cross-tenant isolation, and stale-version conflict) pass
- [ ] Master tracker safety verified (`Part of #<tracker> (<FEATURE_IDs>)` used, no auto-closing keywords on `#1`/`#7`/`#8`, and PR kept in Draft until all checks are green)
