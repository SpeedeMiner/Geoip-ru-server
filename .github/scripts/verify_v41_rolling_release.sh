#!/usr/bin/env bash
set -euo pipefail
[[ "$GITHUB_REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]
[[ "$SNAPSHOT_SHA" =~ ^[0-9a-f]{40}$ ]]
file=geoip_RU_v41_release_manifest.json
scripts="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$scripts/v41_cdn_files.sh"
dest="$(mktemp -d)"
trap 'rm -rf -- "$dest"' EXIT
geoip_ctl="${GEOIP_CTL:-$dest/geoip-ctl}"
if [[ ! -x "$geoip_ctl" ]]; then
  geoip_ctl="$dest/geoip-ctl"
  (cd "$scripts/../.." && GOTOOLCHAIN=local go build -mod=readonly -buildvcs=false -o "$geoip_ctl" ./cmd/geoip-ctl)
fi

readback() {
  local url="$1" dir="$2" name
  mkdir -p "$dir" || return
  # Check the generation manifest first: a stale redirect is not evidence
  # that any of the client files need to be uploaded again.
  download() {
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
      --retry 3 --retry-delay 2 --retry-all-errors --connect-timeout 15 --max-time 45 --max-filesize 8388608 \
      --output "$dir/$1" "$url/$1"
  }
  download "$file" || return
  cmp "$file" "$dir/$file" || return
  for name in "${V41_CLIENT_ASSETS[@]}"; do
    download "$name" || return
  done
  "$geoip_ctl" release-manifest verify "$dir" --manifest "$file" --core-only
}

branch_uri="https://raw.githubusercontent.com/$GITHUB_REPOSITORY/$SNAPSHOT_SHA"
rolling_uri="https://github.com/$GITHUB_REPOSITORY/releases/download/latest-geoip-client-v41"
if [[ "$(git ls-remote --exit-code "https://github.com/$GITHUB_REPOSITORY.git" refs/heads/release | cut -f1)" != "$SNAPSHOT_SHA" ]]; then
  echo "::error::Cannot verify v41 publication: release branch differs from $SNAPSHOT_SHA"
  exit 1
fi
branch_verified=0
for delay in 0 5 15 30 60; do
  if (( delay )); then sleep "$delay"; fi
  rm -rf -- "$dest/raw"
  if readback "$branch_uri" "$dest/raw"; then
    branch_verified=1
    break
  fi
done
if (( ! branch_verified )); then
  echo "::error::v41 release commit files differ from the staged candidate: $SNAPSHOT_SHA"
  exit 1
fi
# Rolling asset redirects may outlive a successful API update. Keep checking
# the exact public URL (no cache-busting query) for a bounded visibility window.
# Sleep budget: 350 seconds, plus bounded HTTP requests. Fail closed afterwards.
for delay in 0 5 15 30 60 120 120; do
  if (( delay )); then sleep "$delay"; fi
  if readback "$rolling_uri" "$dest/rolling" &&
     { [[ "${V41_VERIFY_ALL_ROLLING_ASSETS:-0}" != 1 ]] ||
       "$geoip_ctl" pubgen verify-rolling-inventory \
         "$GITHUB_REPOSITORY" . "${V42_PIPELINE_MODE:-v42}"; }; then
    [[ "$(git ls-remote --exit-code "https://github.com/$GITHUB_REPOSITORY.git" refs/heads/release | cut -f1)" == "$SNAPSHOT_SHA" ]]
    echo "Public rolling client files and checksums match release commit $SNAPSHOT_SHA"
    if [[ "${V41_VERIFY_ALL_ROLLING_ASSETS:-0}" == 1 && -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
      printf 'PUBLICATION_GENERATION: ROLLING_VERIFIED %s\n' "$SNAPSHOT_SHA" >> "$GITHUB_STEP_SUMMARY"
    fi
    exit 0
  fi
done
echo "::error::v41 partial publication: release branch is $SNAPSHOT_SHA but rolling files do not match"
exit 1
