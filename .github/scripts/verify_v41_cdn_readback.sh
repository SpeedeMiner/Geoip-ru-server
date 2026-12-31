#!/usr/bin/env bash
set -euo pipefail

[[ "$GITHUB_REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]
[[ "$CDN_SHA" =~ ^[0-9a-f]{40}$ ]]
source "$(dirname "${BASH_SOURCE[0]}")/v41_cdn_files.sh"

mode="${1:-all}"
changed=()
case "$mode" in
  all|pinned|public) [[ $# -le 1 ]] || exit 2 ;;
  public-targeted)
    [[ $# -ge 3 && ( "$3" == 0 || "$3" == 1 ) ]] || exit 2
    purge_status="$2"
    repair_unchanged="$3"
    shift 3
    changed=("$@")
    printf 'skipped\n' > "$purge_status"
    ;;
  *) echo "Expected all, pinned, public or public-targeted read-back mode" >&2; exit 2 ;;
esac

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
raw="https://raw.githubusercontent.com/$GITHUB_REPOSITORY/$CDN_SHA"
cdn="https://cdn.jsdelivr.net/gh/$GITHUB_REPOSITORY@cdn"
probe() {
  local url="$1" file="$2" out="$3" code expected actual
  probe_kind=transport
  rm -f -- "$out" "$out.headers"
  if code="$(curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
      --connect-timeout 8 --max-time 20 --max-filesize 8388608 --dump-header "$out.headers" \
      --write-out '%{http_code}' --output "$out" "$url")" && cmp -s "$file" "$out"; then
    probe_kind=match
    return 0
  fi
  expected="$(sha256sum "$file" | cut -d' ' -f1)"
  actual=unavailable
  if [[ -f "$out" ]]; then actual="$(sha256sum "$out" | cut -d' ' -f1)"; fi
  printf '::warning::Read-back mismatch: %s HTTP=%s expected_sha256=%s actual_sha256=%s\n' \
    "$url" "${code:-000}" "$expected" "$actual"
  if [[ "${code:-000}" == 200 ]]; then probe_kind=mismatch; else probe_kind=http; fi
  if [[ -f "$out.headers" ]]; then
    awk 'tolower($0) ~ /^(age|etag|cf-cache-status|x-served-by):/ { sub(/\r$/, ""); print }' "$out.headers"
  fi
  return 1
}
sleep_for() {
  "${V41_CDN_SLEEP_CMD:-sleep}" "$1"
}

purge_rounds=0
purge_stopped=0
record_purge_status() {
  local status="$1"
  if (( status == 0 )); then printf 'confirmed\n' > "$purge_status"
  elif (( status == 3 )); then printf 'throttled\n' > "$purge_status"
  else printf 'not confirmed\n' > "$purge_status"; fi
}
purge_targets() {
  local status=0
  (( purge_stopped )) && return 3
  (( purge_rounds < 2 )) || return 1
  purge_rounds=$((purge_rounds + 1))
  if bash "$(dirname "${BASH_SOURCE[0]}")/purge_v41_jsdelivr.sh" --selected "${targets[@]}"; then
    return 0
  else
    status=$?
  fi
  if (( status == 3 )); then purge_stopped=1; fi
  return "$status"
}

# One shared retry schedule per phase. Successfully verified files leave the
# pending queue immediately. Targeted delivery uses the first failure set.
verify_pending() {
  local base="$1" phase="$2" delay file retry=0
  shift 2
  local next=() should_purge status
  for delay in "$@"; do
    # A stale HTTP 200 can poison the public edge cache. Purge only the files
    # that returned mismatched bytes before asking the alias again.
    should_purge=0
    # retry==0 always performs a read-back first. This avoids acting on a
    # mismatch recorded before the caller's just-completed purge.
    if (( retry )) && (( ! purge_stopped )) && (( purge_rounds < 2 )); then should_purge=1; fi
    if (( should_purge )); then
      targets=()
      for file in "${pending[@]}"; do
        [[ "${last_kind[$file]:-}" == mismatch ]] && targets+=("$file")
      done
      if (( ${#targets[@]} )); then
        if purge_targets; then
          status=0
        else
          status=$?
          (( status == 3 )) && purge_stopped=1
          echo "::warning::jsDelivr mismatch re-purge not confirmed"
        fi
        if [[ "$mode" == public-targeted ]]; then record_purge_status "$status"; fi
      fi
    fi
    if (( delay )); then sleep_for "$delay"; fi
    next=()
    for file in "${pending[@]}"; do
      if probe "$base/$file" "$file" "$tmp/$phase-$file"; then
        if [[ "$phase" == public ]]; then echo "jsDelivr serving verified bytes: $file"; fi
      else
        last_kind[$file]="$probe_kind"
        [[ "$probe_kind" == mismatch ]] || hard_error[$file]=1
        next+=("$file")
      fi
    done
    pending=("${next[@]}")
    if (( ${#pending[@]} == 0 )); then return 0; fi
    retry=$((retry + 1))
  done
  return 1
}

if [[ "$mode" == all || "$mode" == pinned ]]; then
  # The immutable raw origin retains its short, strict per-file retry.
  for file in "${V41_CDN_FILES[@]}"; do
    confirmed=0
    for delay in 0 5 12; do
      if (( delay )); then sleep_for "$delay"; fi
      if probe "$raw/$file" "$file" "$tmp/pinned-$file"; then
        confirmed=1
        break
      fi
    done
    if (( ! confirmed )); then
      echo "::error::Pinned CDN branch commit bytes not confirmed after retries: $file"
      exit 1
    fi
  done
  echo "GitHub Raw serving pinned CDN commit $CDN_SHA"
  [[ "$mode" != pinned ]] || exit 0
fi

pending=("${V41_CDN_FILES[@]}")
declare -A last_kind=() hard_error=()
if [[ "$mode" == public-targeted ]]; then
  if verify_pending "$cdn" public 0; then
    exit 0
  fi
  targets=()
  for file in "${pending[@]}"; do
    if [[ "$repair_unchanged" == 1 ]]; then
      targets+=("$file")
    else
      for changed_file in "${changed[@]}"; do
        if [[ "$file" == "$changed_file" ]]; then
          targets+=("$file")
          break
        fi
      done
    fi
  done
  do_targeted_purge() {
    if purge_targets; then
      record_purge_status 0
    else
      local status=$?
      record_purge_status "$status"
      echo "::warning::jsDelivr targeted purge not confirmed"
    fi
  }
  if (( ${#targets[@]} )); then do_targeted_purge; fi
  if verify_pending "$cdn" public 5 15; then exit 0; fi
  for _ in 1 2; do
    targets=()
    for file in "${pending[@]}"; do
      if [[ "$repair_unchanged" == 1 ]]; then
        targets+=("$file")
      else
        for changed_file in "${changed[@]}"; do
          if [[ "$file" == "$changed_file" ]]; then targets+=("$file"); break; fi
        done
      fi
    done
    if (( ${#targets[@]} == 0 )); then break; fi
    (( purge_rounds < 2 )) && (( ! purge_stopped )) || break
    do_targeted_purge
    if verify_pending "$cdn" public 5 15; then exit 0; fi
  done
  delays=(30 60 120)
else
  delays=(0 5 15 30 60 120)
fi
if ! verify_pending "$cdn" public "${delays[@]}"; then
  # A branch alias can lag even while the immutable package version is sound.
  # Treat only all-HTTP-200 stale aliases as this soft, recoverable case.
  immutable_ok=1
  for file in "${pending[@]}"; do
    if [[ "${last_kind[$file]:-}" != mismatch || "${hard_error[$file]:-}" == 1 ]]; then
      immutable_ok=0
      break
    fi
    confirmed=0
    for delay in 0 5 15; do
      if (( delay )); then sleep_for "$delay"; fi
      if probe "https://cdn.jsdelivr.net/gh/$GITHUB_REPOSITORY@$CDN_SHA/$file" \
          "$file" "$tmp/immutable-$file"; then
        confirmed=1
        break
      fi
    done
    if (( ! confirmed )); then immutable_ok=0; fi
  done
  if (( immutable_ok )); then
    echo "::warning::jsDelivr @cdn alias is stale; immutable CDN commit $CDN_SHA serves the expected bytes."
    if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
      printf 'Warning: jsDelivr @cdn alias is lagging; immutable commit `%s` serves the expected bytes for: %s.\n' \
        "$CDN_SHA" "${pending[*]}" >> "$GITHUB_STEP_SUMMARY"
    fi
    exit 0
  fi
  for file in "${pending[@]}"; do
    echo "::warning::jsDelivr bytes not confirmed: $file. Use GitHub Release."
  done
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    printf 'jsDelivr read-back not confirmed: %s\n' "${pending[*]}" >> "$GITHUB_STEP_SUMMARY"
  fi
  exit 1
fi
