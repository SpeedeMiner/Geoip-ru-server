#!/usr/bin/env bash
set -euo pipefail

[[ "$GITHUB_REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]
source "$(dirname "${BASH_SOURCE[0]}")/v41_cdn_files.sh"

# CDN cache refresh is best effort. Stop immediately when jsDelivr throttles.
purge_jsdelivr() {
  local path="$1"
  local key="/gh/${GITHUB_REPOSITORY:?set GITHUB_REPOSITORY (owner/repo)}@cdn/${path}"
  local response code attempt
  for attempt in 1 2 3; do
    if response="$(curl --fail --location --silent --show-error \
      --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 25 \
      "https://purge.jsdelivr.net${key}")"; then
      if jq -e --arg key "$key" '
        .status == "finished" and
        .paths[$key].throttled == false and
        (.paths[$key].providers | type == "object" and length > 0 and all(.[]; . == true))
      ' >/dev/null <<< "$response"; then
        break
      fi
      if jq -e --arg key "$key" '.paths[$key].throttled == true' >/dev/null <<< "$response"; then
        printf '::warning::jsDelivr purge throttled for %s; stopping purge requests for this run\n' "$path"
        return 3
      fi
      printf '::warning::jsDelivr did not confirm purge for %s (attempt %s)\n' "$path" "$attempt"
    else
      code=$?
      printf '::warning::jsDelivr purge request failed for %s (curl %s, attempt %s)\n' "$path" "$code" "$attempt"
    fi
    if (( attempt == 3 )); then return 1; fi
    "${V41_CDN_SLEEP_CMD:-sleep}" 4
  done
  printf 'jsDelivr purge confirmed: %s\n' "$path"
}


report() {
  local line="$1"
  printf '%s\n' "$line"
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    printf '%s\n' "$line" >> "$GITHUB_STEP_SUMMARY"
  fi
}

# No arguments preserves the explicit operator full-refresh command.
# Validate the entire selected set before sending any request.
selected=("${V41_CDN_FILES[@]}")
if (( $# )); then
  [[ "$1" == --selected && $# -gt 1 ]] || exit 2
  shift
  selected=()
  for path in "$@"; do
    allowed=0
    for file in "${V41_CDN_FILES[@]}"; do
      if [[ "$path" == "$file" ]]; then allowed=1; fi
    done
    [[ "$allowed" == 1 ]] || exit 2
    for file in "${selected[@]}"; do
      [[ "$path" != "$file" ]] || exit 2
    done
    selected+=("$path")
  done
fi
failed=()
success=0
for path in "${selected[@]}"; do
  if purge_jsdelivr "$path"; then
    success=$((success + 1))
  else
    code=$?
    failed+=("$path")
    if (( code == 3 )); then
      for remaining in "${selected[@]}"; do
        [[ "$remaining" == "$path" ]] && seen=1
        if [[ "${seen:-0}" == 1 && "$remaining" != "$path" ]]; then failed+=("$remaining"); fi
      done
      break
    fi
  fi
done

report ""
report "### jsDelivr cache refresh"
report ""
report "Confirmed: $success/${#selected[@]}. Failed: ${#failed[@]}."
if (( ${#failed[@]} )); then
  report ""
  for path in "${failed[@]}"; do
    report "- Unconfirmed: $path"
  done
  report ""
  report "Use the run-specific GitHub Release and its SHA-256 sidecars if a rolling CDN URL is stale."
  [[ "${code:-1}" != 3 ]] || exit 3
  exit 1
fi
