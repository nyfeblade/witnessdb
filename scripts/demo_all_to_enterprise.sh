#!/usr/bin/env bash
# Clean 20-second terminal demo of WitnessDB's "All -> Enterprise" Causal Ripple.
# Uses a temporary database directory and cleans it up automatically on exit.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if command -v witness >/dev/null 2>&1; then
  WITNESS_BIN="$(command -v witness)"
elif [[ -x "${REPO_ROOT}/target/release/witness" ]]; then
  WITNESS_BIN="${REPO_ROOT}/target/release/witness"
else
  echo "error: 'witness' not found on PATH and ${REPO_ROOT}/target/release/witness not built" >&2
  exit 1
fi

TMP_DB="$(mktemp -d "${TMPDIR:-/tmp}/witness_demo_XXXXXX")"
trap 'rm -rf "${TMP_DB}"' EXIT

run_step() {
  local title="$1"
  local sql="$2"
  printf '\n=== %s ===\n' "${title}"
  "${WITNESS_BIN}" --db "${TMP_DB}" sql "${sql}"
}

printf 'WitnessDB Demo — "All -> Enterprise" Causal Ripple\n'
printf 'Binary: %s\n' "${WITNESS_BIN}"
printf 'Temp DB: %s (auto-cleaned on exit)\n' "${TMP_DB}"

run_step \
  "1. Register Source v1 & Commit Dependent Belief Chain (A-0001 -> A-0002)" \
  "REGISTER SOURCE 'adr:refund-v1' NAME 'Refund Policy v1' BODY 'All customers are eligible for a refund within 30 days.';
   PROPOSE policy.refund_scope = 'all_customers' SOURCE 'adr:refund-v1' QUOTE 'eligible for a refund within 30 days' LANE 1;
   PROPOSE customer_x.qualifies_30d_refund = true DERIVED_FROM 'A-0001' LANE 0;"

run_step \
  "2. Supersede Source with v2 ('All' -> 'Enterprise', quote substring STILL matches!)" \
  "SUPERSEDE SOURCE 'adr:refund-v1' WITH 'adr:refund-v2' BODY 'Enterprise customers are eligible for a refund within 30 days.';"

run_step \
  "3. World Health BEFORE Resolution (A-0001 needs_recheck, A-0002 premise_tainted)" \
  "WORLD HEALTH;"

run_step \
  "4. Resolve Recheck with Explanation & Check Updated World Health" \
  "RESOLVE RECHECK A-0001 AS refuted REASON 'Policy narrowed from All to Enterprise; Customer X is on Free tier.';
   WORLD HEALTH;"

printf '\nDone. Cleaning up temp DB: %s\n' "${TMP_DB}"
