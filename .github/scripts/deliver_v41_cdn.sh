#!/usr/bin/env bash
set -euo pipefail

fallback_tag="${V41_CDN_FALLBACK_TAG:-latest-geoip-client-v41}"
if [[ ! "$fallback_tag" =~ ^(latest-geoip-client-v41|v41\.(0|[1-9][0-9]{0,5})|geoip-v41-snapshot-[0-9]{1,20}\.[0-9]{1,10})$ ]]; then
  echo "::error::Unexpected GitHub Release fallback tag"
  exit 1
fi
scripts="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/binaries"
[[ "$GITHUB_REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]
snapshot="${SNAPSHOT_SHA:?pass the expected release commit}"
output="$tmp/binaries"
[[ "$snapshot" =~ ^[0-9a-f]{40}$ ]]
source "$scripts/v41_cdn_files.sh"
export GIT_TERMINAL_PROMPT=0
release_ref=refs/heads/release
origin="https://github.com/$GITHUB_REPOSITORY.git"
git -C "$tmp" init -q repo
git -C "$tmp/repo" fetch --quiet --no-tags --depth=1 "$origin" "$release_ref"
if [[ "$(git -C "$tmp/repo" rev-parse FETCH_HEAD)" != "$snapshot" ]]; then
  echo "::error::Current release ref is not the expected $snapshot. CDN was not updated."
  exit 1
fi

base="https://github.com/$GITHUB_REPOSITORY/releases/download"
rolling="$base/latest-geoip-client-v41"
versioned=""
tag_ref=""
fetch_versioned_tag() {
  git -C "$tmp/repo" fetch --quiet --no-tags --depth=1 "$origin" "+$tag_ref:$tag_ref" &&
    [[ "$(git -C "$tmp/repo" rev-parse "$tag_ref^{commit}")" == "$snapshot" ]]
}
if [[ "$fallback_tag" != latest-geoip-client-v41 ]]; then
  tag_ref="refs/tags/$fallback_tag"
  if ! git -C "$tmp/repo" show "$snapshot:geoip_RU_ipverse_snapshot_tag.txt" > "$tmp/tag-marker" ||
     ! printf '%s\n' "$fallback_tag" | cmp -s - "$tmp/tag-marker" ||
     ! fetch_versioned_tag; then
    echo "::error::GitHub versioned snapshot tag or marker does not match $snapshot. CDN was not updated."
    exit 1
  fi
  versioned="$base/$fallback_tag"
fi
download() {
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 10 --max-time 25 --retry 1 --retry-all-errors --retry-max-time 35 \
    --max-filesize "$3" --output "$2" "$1"
}
for file in "${V41_CLIENT_BINARIES[@]}"; do
  git -C "$tmp/repo" show "$snapshot:$file" > "$tmp/$file"
  [[ -s "$tmp/$file" ]]
  git -C "$tmp/repo" show "$snapshot:$file.sha256sum" > "$tmp/$file.sha256sum"
  digest="$(sha256sum "$tmp/$file" | cut -d' ' -f1)"
  printf '%s  %s\n' "$digest" "$file" | cmp - "$tmp/$file.sha256sum"
  if ! download "$rolling/$file" "$output/$file" 8388608 ||
     ! download "$rolling/$file.sha256sum" "$output/$file.sha256sum" 512 ||
     ! cmp -s "$tmp/$file" "$output/$file" ||
     ! cmp -s "$tmp/$file.sha256sum" "$output/$file.sha256sum"; then
    echo "::error::GitHub rolling release does not match $snapshot for $file. CDN was not updated."
    exit 1
  fi
  if [[ -n "$versioned" ]]; then
    if ! download "$versioned/$file" "$tmp/fallback" 8388608 ||
       ! cmp -s "$tmp/$file" "$tmp/fallback" ||
       ! download "$versioned/$file.sha256sum" "$tmp/fallback-checksum" 512 ||
       ! cmp -s "$tmp/$file.sha256sum" "$tmp/fallback-checksum"; then
      echo "::error::GitHub versioned snapshot $fallback_tag does not match $snapshot for $file. CDN was not updated."
      exit 1
    fi
  fi
done
if [[ -n "$versioned" ]] && ! fetch_versioned_tag; then
  echo "::error::GitHub versioned snapshot tag moved during client readback. CDN was not updated."
  exit 1
fi
echo "GitHub rolling client binaries and checksums match $snapshot"
if [[ -n "$versioned" ]]; then
  echo "GitHub versioned client binaries and checksums match $snapshot ($fallback_tag)"
fi
output="$tmp/output"
changed_file="$tmp/changed"
# A verified origin can still have stale public caches on an unchanged ref.
repair_unchanged="${V41_CDN_REPAIR_UNCHANGED:-1}"
[[ "$repair_unchanged" == 0 || "$repair_unchanged" == 1 ]]
# Publishing the branch is a required Git update; changed paths come from its
# CAS-checked prior tree, not a second moving-ref lookup.
GITHUB_OUTPUT="$output" V41_CDN_CHANGED_FILE="$changed_file" bash "$scripts/publish_v41_cdn_branch.sh"
mapfile -t changed < "$changed_file"
IFS= read -r result < "$output"
[[ "$result" =~ ^cdn_sha=([0-9a-f]{40})$ ]]
export CDN_SHA="${BASH_REMATCH[1]}"
# Confirm the pushed commit reached GitHub's download edge before asking the
# cache to repopulate. The public read-back still checks the branch alias.
readback() {
  (cd "$tmp/binaries" && bash "$scripts/verify_v41_cdn_readback.sh" "$@")
}
strict="${V41_REQUIRE_CDN_READBACK:-0}"
purge="skipped"
status="origin_unconfirmed"
if readback pinned; then
  if readback public-targeted "$tmp/purge-status" "$repair_unchanged" "${changed[@]}"; then
    status="verified"
  else
    status="public_unconfirmed"
  fi
  IFS= read -r purge < "$tmp/purge-status"
  case "$purge" in skipped|confirmed|'not confirmed'|throttled) ;; *) exit 1 ;; esac
fi

case "$status" in
  verified) description="all client files verified on jsDelivr" ;;
  origin_unconfirmed) description="GitHub Raw not confirmed" ;;
  public_unconfirmed) description="public bytes not confirmed" ;;
esac
fallback="https://github.com/$GITHUB_REPOSITORY/releases/tag/$fallback_tag"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    printf '\n### jsDelivr delivery\n\n'
    printf '%s — %s, cache purge %s.\n\n' "\`$CDN_SHA\`" "$description" "$purge"
    printf '[GitHub Release fallback](%s)\n' "$fallback"
  } >> "$GITHUB_STEP_SUMMARY"
fi
if [[ "$status" != verified ]]; then
  severity=warning
  [[ "$strict" != 1 ]] || severity=error
  if [[ "$status" == origin_unconfirmed ]]; then
    echo "::$severity::CDN ref $CDN_SHA is set, but GitHub Raw did not confirm it. Use GitHub Release, skipping jsDelivr purge."
  else
    echo "::$severity::CDN ref $CDN_SHA is set, but public CDN bytes were not confirmed. Use GitHub Release."
  fi
  [[ "$strict" != 1 ]] || exit 1
fi
printf 'cdn_sha=%s\ncdn_status=%s\n' "$CDN_SHA" "$status" >> "$GITHUB_OUTPUT"
