# Engineering Incident & Root-Cause Catalog (`archivv-nptel/live-call`)

This catalog records concrete defects, architectural anti-patterns, and governance gaps identified during the `archivv-nptel/live-call` repository audit, along with the permanent controls enacted to prevent recurrence.

---

## INC-001: Shared-File Merge-Conflict Cluster Across Open PRs

- **Status**: Mitigated via governance and scoping controls
- **Affected Scope**: Open PRs `#3`, `#4`, `#5`, and `#6`
- **Conflicting Shared Files**:
  - `.dockerignore`
  - `.env.example`
  - `.gitignore`
  - `README.md`
  - `deploy/Dockerfile.agent`
  - `deploy/starter_agent.py`
  - `docker-compose.local.yml`
- **Root Cause**: Multiple parallel feature PRs modified the same repository-wide bootstrap, container, and documentation files rather than isolating feature modules in dedicated paths.
- **Impact**: Cascading merge conflicts across all four PRs, blocked reviews, accidental overwrites of environment configuration, and high rebase churn.
- **Permanent Controls**:
  - Require strict vertical-slice file isolation in `AGENTS.md` and `CONTRIBUTING.md`.
  - Prohibit incidental edits to shared bootstrap/container files (`deploy/Dockerfile.agent`, `deploy/starter_agent.py`, `docker-compose.local.yml`, `.env.example`, `.gitignore`, `.dockerignore`, `README.md`) unless the PR is explicitly scoped to infrastructure/bootstrap changes.
  - Enforce `CODEOWNERS` review on governance, CI, and core infrastructure surfaces.

---

## INC-002: Silent CI Failure Masking in `agents-publish.yml`

- **Status**: Remediated via fail-closed CI gating
- **Affected Location**: `.github/workflows/agents-publish.yml:80`
- **Defect**: `continue-on-error: true` was set on a critical workflow step, allowing failing publish/verification steps to report a green workflow status.
- **Root Cause**: Permissive error handling was introduced to unblock a broken pipeline step instead of fixing the underlying failure.
- **Impact**: Broken builds and unverified artifacts could appear healthy in PR status checks, eroding trust in CI signals.
- **Permanent Controls**:
  - Enforce a strict fail-closed verification workflow in `.github/workflows/live-call-verification-gate.yml`.
  - Prohibit `continue-on-error: true` on any verification, lint, type-check, test, or policy step.
  - Require both `"Live-Call Policy"` and `"Live-Call Verification Gate"` status checks on the latest commit SHA via `ci/main-rules.json`.

---

## INC-003: Spoofable Identity/Role Headers and Empty-Role RBAC Bypass Risk

- **Status**: Remediated via centralized fail-closed auth module
- **Affected Headers**: `x-tenant-id`, `x-actor-id`, `x-actor-roles`, `x-actor-permissions`
- **Defect**: Request handlers accepted raw caller-supplied identity and authorization headers without cryptographic verification, and role checks risked permitting access when the required or supplied role list evaluated to empty.
- **Root Cause**: Ad-hoc header parsing in route handlers instead of a single cryptographically verified authentication and authorization boundary.
- **Impact**: Any external caller could forge arbitrary tenant IDs, actor identities, or admin roles by setting HTTP headers, and empty role sets could bypass authorization checks.
- **Permanent Controls**:
  - Centralize all authentication and RBAC enforcement in `core/auth/live_call_auth.py` (protected by `CODEOWNERS`).
  - Explicitly reject raw spoofable headers (`x-tenant-id`, `x-actor-id`, `x-actor-roles`, `x-actor-permissions`) as authorization sources.
  - Enforce deny-by-default semantics whenever credentials are missing, signatures fail verification, or effective roles/permissions are empty.
  - Require negative auth/RBAC regression tests on every API PR (enforced via `docs/engineering/verification.md` and `.github/pull_request_template.md`).

---

## INC-004: OpenAPI v2 Contract Drift vs. Live Pydantic v2 Schemas

- **Status**: Caught during `R27-F01` review; controlled by contract parity checks
- **Affected Scope**: API contract specifications vs. runtime Pydantic v2 models
- **Defect**: Static OpenAPI v2 definitions diverged from the actual field names, types, optionality, and validation constraints defined in live Pydantic v2 schemas.
- **Root Cause**: Schema changes were made in Python models without an automated contract parity gate comparing the published OpenAPI surface against live model definitions.
- **Impact**: Client integrations and generated SDKs could fail at runtime on mismatched payloads, missing required fields, or undocumented enum/status values.
- **Permanent Controls**:
  - Include OpenAPI v2 vs. Pydantic v2 contract parity verification in the mandatory 4-layer completion standard (`docs/engineering/verification.md`).
  - Add an explicit contract-parity checklist item to `.github/pull_request_template.md`.
  - Run automated schema parity tests in pytest and verify report evidence via `scripts/ci/verify-pr-evidence.mjs`.

---

## INC-005: Persistence, Isolation, and Cryptography Anti-Patterns

- **Status**: Controlled by the 4-layer vertical completion standard
- **Affected Areas**: State storage, degraded-mode handling, hashing utilities, and soft-delete lifecycles
- **Defects Identified**:
  1. **Volatile In-Memory State**: Storing authoritative operational records in process memory, causing silent data loss on restart and divergence across workers.
  2. **Global Cross-Tenant Degraded-Mode Singletons**: Sharing a single mutable degraded-mode flag or circuit breaker across all tenants, allowing one tenant's fault to degrade or leak state into unrelated tenants.
  3. **Non-Cryptographic Hashes (`FNV-1a` / `MD5`)**: Using fast non-cryptographic or broken hash algorithms on integrity, token, or security-adjacent paths.
  4. **Deleted-Record Resurrection**: Allowing upsert or replay paths to overwrite tombstones and silently revive previously soft-deleted records.
- **Root Cause**: Rapid prototyping shortcuts carried forward without a durable persistence, cryptography, and tenant-isolation baseline.
- **Impact**: Data loss, cross-tenant blast radius, collision/forgery vulnerabilities, and audit-trail corruption.
- **Permanent Controls**:
  - Mandate SQLite WAL + PostgreSQL DDL parity with optimistic locking (`version` compare-and-swap) and irreversible soft-delete tombstones (Layer 1).
  - Mandate `HMAC-SHA256` and `AES-256-GCM` with strict per-tenant isolation (Layer 2).
  - Require negative tests proving cross-tenant isolation, stale-version rejection, and non-resurrection of deleted records.
