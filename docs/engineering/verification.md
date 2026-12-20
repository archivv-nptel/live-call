# Engineering Verification Standard (`archivv-nptel/live-call`)

This document defines the canonical local and CI verification baseline, the mandatory 4-layer vertical completion standard, master tracker safety rules, and positive/negative testing proof requirements for every change in `archivv-nptel/live-call`.

## 1. Canonical Local & CI Baseline Commands

Every pull request must run and pass the full verification baseline locally before leaving Draft status. CI executes the same commands inside `.github/workflows/live-call-verification-gate.yml`.

```bash
# 1. Python formatting and lint checks
ruff format --check .
ruff check .

# 2. Static type checking
mypy .

# 3. Repository tree hygiene check
python3 deploy/verify_tree.py

# 4. PR evidence verifier unit tests
node --test scripts/ci/verify-pr-evidence.test.mjs

# 5. Structured pytest execution (writes JSON test report)
python3 scripts/ci/run_pytest_json.py --output artifacts/pytest-report.json

# 6. PR evidence gate verification against the generated report
node scripts/ci/verify-pr-evidence.mjs --test-report artifacts/pytest-report.json
```

All commands must exit with status `0`. Never suppress failures with `continue-on-error: true`, `|| true`, or skipped assertions.

## 2. Mandatory 4-Layer Vertical Completion Standard

No feature, fix, or vertical slice is considered complete unless all four layers are implemented end-to-end without placeholders, stubs, or volatile fallbacks:

### Layer 1: Durable Persistence & Schema Parity
- **SQLite WAL + PostgreSQL DDL**: Every stateful domain must persist to real SQLite configured with `PRAGMA journal_mode=WAL` and `PRAGMA foreign_keys=ON`, alongside matching PostgreSQL DDL definitions.
- **Optimistic Locking**: Mutable records must enforce versioned compare-and-swap updates (`version` column checked in `WHERE id = ? AND version = ?`) and surface deterministic conflict errors on stale writes.
- **Tombstone Integrity**: Soft-deleted records must remain permanently excluded from active queries and must never be resurrected by subsequent upserts or cache replays.
- **No Volatile-Only State**: Process-local dictionaries or in-memory lists are prohibited as primary storage for tenant data, audit trails, or operational state.

### Layer 2: Real Cryptography & Strict Tenant Isolation
- **Authenticated Cryptography**: Use `HMAC-SHA256` (with constant-time comparison via `hmac.compare_digest`) for integrity, signatures, and token verification, and `AES-256-GCM` for authenticated encryption at rest.
- **Forbidden Weak Hashes**: Non-cryptographic or broken hashes (`FNV-1a`, `MD5`, `SHA-1`) are strictly forbidden on any security, token, integrity, or deduplication boundary.
- **Per-Tenant Isolation**: Every query, key derivation, rate limiter, cache entry, and degraded-mode circuit breaker must be strictly scoped to a verified `tenant_id`. Global cross-tenant singletons and shared mutable degraded-mode flags are prohibited.

### Layer 3: Fail-Closed API & RBAC
- **Centralized Auth Enforcement**: All protected routes and service entrypoints must authenticate and authorize through `core/auth/live_call_auth.py`.
- **No Spoofable Identity Headers**: Raw caller-supplied headers (`x-tenant-id`, `x-actor-id`, `x-actor-roles`, `x-actor-permissions`) must never be trusted as authoritative identity or authorization inputs.
- **Deny-by-Default RBAC**: Missing tokens, invalid signatures, expired credentials, empty role sets, or missing required permissions must fail closed (`401`/`403`) with zero implicit fallback.
- **Contract Parity**: Live Pydantic v2 request/response models must stay strictly synchronized with OpenAPI v2 contracts; schema drift fails verification.

### Layer 4: Accessible UI Module & Regression Proof
- **Accessible UI**: User-facing UI modules must provide semantic landmarks, keyboard navigation, explicit ARIA states/labels, and clear loading, empty, and error states.
- **Regression Coverage**: Every UI and API vertical slice must ship with automated positive and negative regression tests that run under the canonical baseline commands.

## 3. Master Tracker Safety Rules

Master tracking issues `#1`, `#7`, and `#8` coordinate multi-PR milestones and must **never** be auto-closed by individual pull requests.

- **Required Format**: Always reference trackers using:
  ```text
  Part of #<tracker> (<FEATURE_IDs>)
  ```
  Examples:
  - `Part of #1 (R27-F01)`
  - `Part of #7 (R27-F02, R27-F03)`
  - `Part of #8 (R27-F04)`
- **Forbidden Keywords**: Never pair GitHub auto-closing keywords (`Closes`, `Fixes`, `Resolves`, or their variants) with master tracker numbers `#1`, `#7`, or `#8` in PR titles, PR bodies, commit messages, or comments.

## 4. Mandatory Positive + Negative Testing Proof

Every pull request must include verifiable automated evidence for both sides of the contract:

1. **Positive Proof (Expected Behavior)**:
   - Valid authenticated requests with the required tenant and role succeed and persist across restarts/re-reads.
   - Optimistic lock version increments on valid updates.
   - Schema validation accepts conforming payloads and matches OpenAPI v2 definitions.
2. **Negative Proof (Rejection & Failure Modes)**:
   - Unauthenticated requests, tampered signatures, spoofed identity/role headers (`x-tenant-id`, `x-actor-id`, `x-actor-roles`, `x-actor-permissions`), and empty role sets are rejected fail-closed.
   - Cross-tenant read/write attempts are denied and never leak data across tenant boundaries.
   - Stale-version concurrent writes fail with an optimistic locking conflict rather than silently overwriting.
   - Soft-deleted records cannot be resurrected or mutated via stale identifiers.
   - Bug fixes include a before-fix reproduction or explicit regression test demonstrating the failure mode would be caught if reintroduced.

## 5. Draft-Until-Verified Policy

Keep pull requests in **Draft** until:
- All canonical baseline commands pass on the latest commit SHA.
- Every section of `.github/pull_request_template.md` is populated with exact commands and observed outputs.
- All automated checks (`Live-Call Policy` and `Live-Call Verification Gate`) are green.
