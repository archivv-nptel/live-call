#!/usr/bin/env bash
set -euo pipefail

REPO="${1:-archivv-nptel/live-call}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RULESET_FILE="${SCRIPT_DIR}/main-rules.json"
RULESET_NAME="Protect main"

if ! command -v gh >/dev/null 2>&1; then
  echo "Error: GitHub CLI (gh) is required to apply branch rulesets." >&2
  exit 1
fi

if [[ ! -f "${RULESET_FILE}" ]]; then
  echo "Error: Ruleset file not found at ${RULESET_FILE}" >&2
  exit 1
fi

echo "Validating JSON syntax for ${RULESET_FILE}..."
python3 -c 'import json, sys; json.load(open(sys.argv[1], encoding="utf-8"))' "${RULESET_FILE}"

echo "Checking existing rulesets on ${REPO}..."
EXISTING_ID="$(
  gh api "repos/${REPO}/rulesets" --jq ".[] | select(.name == \"${RULESET_NAME}\") | .id" | head -n 1 || true
)"

if [[ -n "${EXISTING_ID}" ]]; then
  echo "Updating existing ruleset '${RULESET_NAME}' (ID: ${EXISTING_ID}) on ${REPO}..."
  gh api \
    --method PUT \
    -H "Accept: application/vnd.github+json" \
    "repos/${REPO}/rulesets/${EXISTING_ID}" \
    --input "${RULESET_FILE}" >/dev/null
  echo "Updated ruleset '${RULESET_NAME}' (ID: ${EXISTING_ID}) successfully."
else
  echo "Creating ruleset '${RULESET_NAME}' on ${REPO}..."
  CREATED_ID="$(
    gh api \
      --method POST \
      -H "Accept: application/vnd.github+json" \
      "repos/${REPO}/rulesets" \
      --input "${RULESET_FILE}" \
      --jq '.id'
  )"
  echo "Created ruleset '${RULESET_NAME}' (ID: ${CREATED_ID}) successfully."
fi
