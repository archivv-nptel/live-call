#!/usr/bin/env bash
set -euo pipefail

REPO="${1:-archivv-nptel/live-call}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GUIDE_FILE="${SCRIPT_DIR}/standing-guide-issue.md"
ISSUE_TITLE="Standing Engineering & Verification Guide"

if ! command -v gh >/dev/null 2>&1; then
  echo "Error: GitHub CLI (gh) is required to install the standing guide issue." >&2
  exit 1
fi

if [[ ! -f "${GUIDE_FILE}" ]]; then
  echo "Error: Standing guide markdown file not found at ${GUIDE_FILE}" >&2
  exit 1
fi

echo "Checking for existing '${ISSUE_TITLE}' issue in ${REPO}..."
EXISTING_NUMBER="$(
  gh issue list \
    --repo "${REPO}" \
    --state open \
    --search "\"${ISSUE_TITLE}\" in:title" \
    --json number,title \
    --jq ".[] | select(.title == \"${ISSUE_TITLE}\") | .number" | head -n 1 || true
)"

if [[ -n "${EXISTING_NUMBER}" ]]; then
  echo "Updating existing issue #${EXISTING_NUMBER} in ${REPO}..."
  gh issue edit "${EXISTING_NUMBER}" \
    --repo "${REPO}" \
    --body-file "${GUIDE_FILE}" >/dev/null
  ISSUE_NUMBER="${EXISTING_NUMBER}"
else
  echo "Creating '${ISSUE_TITLE}' issue in ${REPO}..."
  ISSUE_URL="$(
    gh issue create \
      --repo "${REPO}" \
      --title "${ISSUE_TITLE}" \
      --body-file "${GUIDE_FILE}"
  )"
  ISSUE_NUMBER="${ISSUE_URL##*/}"
  echo "Created issue #${ISSUE_NUMBER}: ${ISSUE_URL}"
fi

echo "Pinning issue #${ISSUE_NUMBER} in ${REPO}..."
gh issue pin "${ISSUE_NUMBER}" --repo "${REPO}"
echo "Standing guide issue #${ISSUE_NUMBER} is installed and pinned."
