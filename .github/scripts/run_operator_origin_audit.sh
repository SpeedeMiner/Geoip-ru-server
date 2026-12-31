#!/usr/bin/env bash
set -euo pipefail

# The entire acquisition and analysis share one wall-clock budget.
if [[ "${1:-}" == "--run" ]]; then
  ctl="$2"
  output="$3"
  research_state="${4:-}"
  dir="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/operator-bgp.XXXXXX")"
  trap 'rm -rf -- "$dir"' EXIT
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-filesize 134217728 --connect-timeout 10 --max-time 150 \
    https://codeload.github.com/ipverse/as-ip-blocks/tar.gz/refs/heads/master -o "$dir/ipverse.tar.gz"
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-filesize 134217728 --connect-timeout 10 --max-time 150 \
    https://www.ris.ripe.net/dumps/riswhoisdump.IPv4.gz -o "$dir/riswhoisdump.IPv4.gz"
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-filesize 134217728 --connect-timeout 10 --max-time 150 \
    https://www.ris.ripe.net/dumps/riswhoisdump.IPv6.gz -o "$dir/riswhoisdump.IPv6.gz"
  args=(maint operator-origin-audit --archive "$dir/ipverse.tar.gz" --ris-dir "$dir" --output "$output")
  if [[ -n "$research_state" ]]; then
    args+=(--enqueue-research-state "$research_state" --data-dir .github/data)
  fi
  "$ctl" "${args[@]}"
  exit
fi

ctl="${1:?geoip-ctl path required}"
output="${2:?report path required}"
research_state="${3:-}"
budget="${OPERATOR_AUDIT_SECONDS:-180}"
if timeout --signal=TERM --kill-after=2s "${budget}s" bash "$0" --run "$ctl" "$output" "$research_state"; then
  exit 0
else
  rc=$?
fi
if [[ "$rc" == 124 || "$rc" == 137 ]]; then
  status=TIME_BUDGET_EXCEEDED
else
  status=SOURCE_UNAVAILABLE
fi
printf '{"schema":"operator-origin-audit-v1","status":"%s","advisory_only":true}\n' "$status" > "$output"
echo "::warning::Operator origin audit: $status"
