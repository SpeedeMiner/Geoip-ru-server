#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/v41_cdn_files.sh"

source_dir="$(pwd -P)"
dest="$(mktemp -d)"
trap 'rm -rf -- "$dest"' EXIT
stage_files() {
  local profile
  local -a historical_block_files=() historical_upstream_files=()
  # The caller verifies the policy against the candidate release manifest.
  profile="$(jq -er 'if type != "object" then error("invalid policy")
    elif has("core_blocks") then
      if .core_blocks == true then "core" elif .core_blocks == false then "historical" else error("invalid core_blocks") end
    else "historical" end' "$source_dir/$V41_MANIFEST")"
  case "$profile" in
    core) [[ "${V42_PIPELINE_MODE:-v42}" == v42 ]] ;;
    historical) historical_block_files=("$BLOCKED_BASELINE_INPUT" "$BLOCKED_IPSUM_INPUT") ;;
    *) return 1 ;;
  esac
  # The caller authenticates the original generation policy before staging.
  # A historical normalized generation may already use Core blocks.
  case "$(jq -er '
    if type != "object" then error("invalid policy")
    elif (has("pipeline_contract") | not) and (has("source_profile") | not) then "historical"
    elif .pipeline_contract == "v42-normalized-v1" and .source_profile == "v42-authoritative-core" then "historical"
    elif .pipeline_contract == "v42-core-v1" and .source_profile == "v42-authoritative-core" and .core_blocks == true then "core"
    else error("unsupported upstream generation profile") end
  ' "$source_dir/$V41_MANIFEST")" in
    historical) historical_upstream_files=("$W1ZARDZ_INPUT") ;;
    core) [[ "${V42_PIPELINE_MODE:-v42}" == v42 ]] ;;
    *) return 1 ;;
  esac
  for file in \
    "$V41_OUTPUT_FILE" "$OUTPUT_SHA_FILE" "$CATEGORY_FILE" "$SOURCE_FILE" \
    "$SOURCE_COUNTS" "$CATEGORY_AUDIT" "$V41_QUALITY_REPORT" "$QUALITY_REPORT" "$V41_METRICS" "$V41_PREFIX_PROVENANCE" "$V41_BLOCKED_PROVENANCE" "$V41_BLOCKED_FILE" "$V41_BLOCKED_SHA" "$V41_MANIFEST" "$ASN_MANIFEST" "$COMPANY_ASN_MANIFEST" "$COMPANY_ASN_PREFIXES" "$CORE_COMPANY_PREFIXES" "$SHARED_INFRASTRUCTURE_PREFIXES" "$COMPANY_ASN_POLICY" "$REGIONAL_ORIGIN_PREFIXES" "$COMPANY_ASN_REGISTRY" "geoip_RU_company_asn_registry.sha256sum" "$BLOCKED_IP_EXACT_INPUT" "$BLOCKED_IPRESOLVE_ONLY_INPUT" "$ASN_STATS" \
    "$RU_PREFIX_INPUT" "$RU_ASN_REGISTRY" "$BY_KZ_ASN_REGISTRY" "$RIR_PREFIX_INPUT" "$RIR_STATS" "$RIR_RUKZBY_PREFIX_INPUT" "$RIR_RUKZBY_STATS" "$GLOBAL_BGP_PREFIX_INPUT" \
    "$BLOCKED_IP_INPUT" "$BLOCKED_IP_SHA_FILE" "$BLOCKED_REVIEW_INPUT" "$BLOCKED_STATS_INPUT" "$BLOCKED_CHECKSUMS_INPUT" "$INPUT_PROVENANCE" "$INPUT_PROVENANCE_SHA" "${historical_upstream_files[@]}" "${historical_block_files[@]}" "$REGISTRY_INPUTS_SHA" "$UPSTREAM_INPUTS_SHA" "$BLOCK_INPUTS_SHA" "$RELEASE_MANIFEST"; do
    cp "$source_dir/$file" "$dest/$(basename "$file")"
  done
  # Copy the remaining client assets (the DAT pair was copied above).
  for file in "${V41_CLIENT_ASSETS[@]:2}"; do
    cp "$source_dir/$file" "$dest/$file"
  done
  case "${V42_PIPELINE_MODE:-v42}" in
    legacy)
      for file in "$PROVENANCE_FILE" "$KY_STANDARD_V4_INPUT" "$KY_STANDARD_V6_INPUT" "$KY_SERVICES_INPUT" "$HXEHEX_IP_INPUT" "$ESCAPINGWORM_OPERATOR_INPUT"; do
        cp "$source_dir/$file" "$dest/$(basename "$file")"
      done
      ;;
    v42)
      mkdir -p "$dest/normalized"
      cp "$source_dir/normalized/manifest.json" "$dest/normalized/manifest.json"
      ;;
    *) echo "::error::Invalid V42_PIPELINE_MODE"; return 1 ;;
  esac
}

# Exercise the actual staging copy without Git access, tags or release writes.
if [[ "${1:-}" == --check-only ]]; then
  stage_files
  echo "PUBLICATION_STAGING_PREFLIGHT: PASS (${V42_PIPELINE_MODE:-v42})"
  exit 0
fi
[[ "$GITHUB_REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]
git -C "$dest" init -q
git -C "$dest" remote add origin "https://github.com/$GITHUB_REPOSITORY.git"
AUTH_B64="$(printf 'x-access-token:%s' "$GITHUB_TOKEN" | base64 -w0)"
echo "::add-mask::$AUTH_B64"
auth=(-c "http.https://github.com/.extraheader=AUTHORIZATION: basic $AUTH_B64")
remote_git() { git -C "$dest" "${auth[@]}" "$@"; }
remote_sha() { remote_git ls-remote --refs origin "$1" | cut -f1; }
pending_ref=refs/heads/v41-publication-pending
release_ref=refs/heads/release
summary() {
  printf '%s\n' "$*"
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    printf '%s\n' "$*" >> "$GITHUB_STEP_SUMMARY"
  fi
}

if [[ "${1:-}" == --complete ]]; then
  [[ $# == 1 && "${V41_CDN_STATUS:-}" == verified && "$SNAPSHOT_SHA" =~ ^[0-9a-f]{40}$ ]]
  [[ "$(remote_sha "$release_ref")" == "$SNAPSHOT_SHA" ]]
  [[ "$(remote_sha "refs/tags/$SNAPSHOT_TAG")" == "$SNAPSHOT_SHA" ]]
  pending="$(remote_sha "$pending_ref")"
  if [[ -n "$pending" ]]; then
    [[ "$pending" == "$SNAPSHOT_SHA" ]]
    if ! remote_git push --force-with-lease="$pending_ref:$SNAPSHOT_SHA" origin ":$pending_ref"; then
      echo "::warning::Pending ref removal response not confirmed; checking remote"
    fi
    [[ -z "$(remote_sha "$pending_ref")" ]]
  fi
  [[ "$(remote_sha "$release_ref")" == "$SNAPSHOT_SHA" ]]
  summary "PUBLICATION_GENERATION: VERIFIED $SNAPSHOT_TAG $SNAPSHOT_SHA"
  exit 0
fi

[[ $# == 0 && "$V41_CANDIDATE_ARTIFACT_ID" =~ ^[1-9][0-9]{0,19}$ ]]
scripts="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
geoip_ctl="${GEOIP_CTL:-$dest/geoip-ctl}"
if [[ ! -x "$geoip_ctl" ]]; then
  geoip_ctl="$dest/geoip-ctl"
  (cd "$scripts/../.." && GOTOOLCHAIN=local go build -mod=readonly -buildvcs=false -o "$geoip_ctl" ./cmd/geoip-ctl)
fi
pending="$(remote_sha "$pending_ref")"
current="$(remote_sha "$release_ref")"
[[ "$current" =~ ^[0-9a-f]{40}$ ]]
requested="${SNAPSHOT_VERSION:-}"
if [[ -n "$pending" ]]; then
  [[ "$pending" =~ ^[0-9a-f]{40}$ ]]
  remote_git fetch --depth=2 --no-tags origin "$pending_ref:refs/published/pending"
  [[ "$(git -C "$dest" rev-parse refs/published/pending)" == "$pending" ]]
  pending_tag="$(git -C "$dest" show "$pending:geoip_RU_ipverse_snapshot_tag.txt")"
  if [[ -n "$requested" && "$requested" != "$pending_tag" ]]; then
    echo "::error::A different snapshot is already pending; resume it first"
    exit 1
  fi
  requested="$pending_tag"
elif [[ -n "$requested" ]]; then
  [[ "$GITHUB_EVENT_NAME" == workflow_dispatch && "$requested" =~ ^v41\.(0|[1-9][0-9]{0,5})$ ]]
fi
identity="$("$geoip_ctl" pubgen candidate-tag "$GITHUB_REPOSITORY" "$RELEASE_MANIFEST" "$requested")"
IFS=: read -r snapshot run_id attempt source_sha manifest_digest <<< "$identity"
[[ "$run_id" == "${V41_CANDIDATE_RUN_ID:-$GITHUB_RUN_ID}" ]]
tag_ref="refs/tags/$snapshot"
existing="$(remote_sha "$tag_ref")"
if [[ -n "$pending" && "$existing" != "$pending" ]]; then
  echo "::error::Pending generation snapshot tag is absent or moved"
  exit 1
fi
parent="$PREVIOUS_RELEASE_SHA"
if [[ -n "$existing" ]]; then
  [[ "$existing" =~ ^[0-9a-f]{40}$ ]]
  remote_git fetch --depth=2 --no-tags origin "$tag_ref:$tag_ref"
  [[ "$(git -C "$dest" rev-parse "$tag_ref")" == "$existing" ]]
  parent="$(git -C "$dest" rev-parse "$existing^")"
  [[ "$(git -C "$dest" rev-list --parents -n 1 "$existing")" == "$existing $parent" ]]
  [[ "$PREVIOUS_RELEASE_SHA" == "$parent" || ( "$PREVIOUS_RELEASE_SHA" == "$existing" && "$current" == "$existing" ) ]]
  if [[ "$current" != "$parent" && "$current" != "$existing" ]]; then
    echo "::error::Existing snapshot has a stale CAS parent"
    exit 1
  fi
  message="$(git -C "$dest" show -s --format=%B "$existing")"
  if ! grep -Fxq "V41-Candidate-Artifact: $V41_CANDIDATE_ARTIFACT_ID" <<< "$message" ||
     ! grep -Fxq "V41-Manifest-SHA256: $manifest_digest" <<< "$message"; then
    echo "::error::Snapshot tag already exists with a different artifact or manifest"
    exit 1
  fi
else
  [[ -z "$pending" && "$current" == "$PREVIOUS_RELEASE_SHA" ]]
  [[ "$source_sha" == "$GITHUB_SHA" && "$run_id" == "$GITHUB_RUN_ID" ]]
  [[ "$attempt" -le "$GITHUB_RUN_ATTEMPT" ]]
  remote_git fetch --depth=1 --no-tags origin "$release_ref"
  [[ "$(git -C "$dest" rev-parse FETCH_HEAD)" == "$parent" ]]
fi
git -C "$dest" checkout -q -b release "$parent"
git -C "$dest" rm -r --ignore-unmatch -- . >/dev/null
stage_files
printf '%s\n' "$snapshot" > "$dest/geoip_RU_ipverse_snapshot_tag.txt"
git -C "$dest" config user.name "github-actions[bot]"
git -C "$dest" config user.email "41898282+github-actions[bot]@users.noreply.github.com"
git -C "$dest" add --all
tree="$(git -C "$dest" write-tree)"
if [[ -n "$existing" ]]; then
  if [[ "$tree" != "$(git -C "$dest" rev-parse "$existing^{tree}")" ]]; then
    echo "::error::Snapshot tag already exists with a different candidate tree"
    exit 1
  fi
  target="$existing"
else
  git -C "$dest" commit -qm "Publish GeoIP DIRECT RU+BY+KZ CLIENT v41" \
    -m "V41-Candidate-Artifact: $V41_CANDIDATE_ARTIFACT_ID" \
    -m "V41-Manifest-SHA256: $manifest_digest"
  target="$(git -C "$dest" rev-parse HEAD)"
fi

# One atomic create of the immutable snapshot and durable pending ref.
# Never force a tag or overwrite a pending transaction.
if [[ -z "$pending" ]]; then
  refspecs=("$target:$pending_ref")
  leases=(--force-with-lease="$pending_ref:")
  if [[ -z "$existing" ]]; then
    refspecs+=("$target:$tag_ref")
    # Ordinary tag creation rejects an existing different target, even if
    # another writer creates the tag after the initial remote read.
  fi
  if ! remote_git push --atomic "${leases[@]}" origin "${refspecs[@]}"; then
    echo "::warning::Snapshot staging response not confirmed; checking exact remote refs"
  fi
fi
[[ "$(remote_sha "$pending_ref")" == "$target" ]]
[[ "$(remote_sha "$tag_ref")" == "$target" ]]
printf 'snapshot=%s\nsnapshot_sha=%s\n' "$snapshot" "$target" >> "$GITHUB_OUTPUT"
if [[ -n "${GITHUB_ENV:-}" ]]; then
  printf 'PREVIOUS_RELEASE_SHA=%s\nSNAPSHOT_SHA=%s\n' "$parent" "$target" >> "$GITHUB_ENV"
fi
summary "PUBLICATION_GENERATION: CANDIDATE_VERIFIED $snapshot $target $manifest_digest"
