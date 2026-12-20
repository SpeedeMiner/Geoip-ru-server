#!/usr/bin/env bash
set -euo pipefail

# Reconcile only missing draft assets. Published snapshots are read-only,
# including when an expected asset is missing. Never repair one in place.
[[ "$SNAPSHOT_TAG" =~ ^(v41\.(0|[1-9][0-9]{0,5})|geoip-v41-snapshot-[0-9]+\.[0-9]+)$ ]]
scripts="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$scripts/v41_cdn_files.sh"
ctl_tmp=""
geoip_ctl="${GEOIP_CTL:-}"
if [[ -z "$geoip_ctl" || ! -x "$geoip_ctl" ]]; then
  ctl_tmp="$(mktemp -d)"
  trap 'rm -rf -- "$ctl_tmp"' EXIT
  geoip_ctl="$ctl_tmp/geoip-ctl"
  (cd "$scripts/../.." && GOTOOLCHAIN=local go build -mod=readonly -buildvcs=false -o "$geoip_ctl" ./cmd/geoip-ctl)
fi
ris_assets=()
if jq -e '.schema == 3' "$RELEASE_MANIFEST" >/dev/null; then
  ris_assets=(v41-riswhois-inputs.tar.gz)
fi
for asset in "$V41_OUTPUT_FILE" "$OUTPUT_SHA_FILE" "$V41_MANIFEST" "$V41_QUALITY_REPORT" "$IPVERSE_BGP_ARCHIVE" "$REGISTRY_INPUTS_ARCHIVE" "$UPSTREAM_INPUTS_ARCHIVE" "$BLOCK_INPUTS_ARCHIVE" "${ris_assets[@]}" "$RELEASE_MANIFEST" "$INPUT_PROVENANCE" "${V41_CLIENT_ASSETS[@]:2}"; do
  if [[ ! -f "$asset" || ! -r "$asset" || ! -s "$asset" ]]; then
    printf 'Missing, unreadable or empty snapshot asset: %s\n' "$asset" >&2
    exit 1
  fi
done
# Recheck the extra input again at the API boundary. The provenance sidecar
# belongs to the exact release tree and was already verified at preflight.
"$geoip_ctl" ipverse-verify \
  --provenance "$INPUT_PROVENANCE" --archive "$IPVERSE_BGP_ARCHIVE"
sha256sum -c "$REGISTRY_INPUTS_SHA"
"$geoip_ctl" bundle verify \
  "$INPUT_PROVENANCE" "$REGISTRY_INPUTS_ARCHIVE"
"$geoip_ctl" release-manifest verify . --manifest "$RELEASE_MANIFEST"
# Select profiles only after authenticating the release manifest.
upstream_scope="$("$geoip_ctl" release-manifest upstream-scope . --manifest "$RELEASE_MANIFEST")"
case "$upstream_scope" in
  native-upstream) upstream_args=(--native-upstream) ;;
  *) echo "::error::Unknown upstream scope: $upstream_scope" >&2; exit 1 ;;
esac
sha256sum -c "$UPSTREAM_INPUTS_SHA"
"$geoip_ctl" bundle "${upstream_args[@]}" verify \
  "$INPUT_PROVENANCE" "$UPSTREAM_INPUTS_ARCHIVE"
jq -e 'type == "object" and .core_blocks == true' "$V41_MANIFEST" >/dev/null
bundle_profile=(--core-block-inputs)
sha256sum -c "$BLOCK_INPUTS_SHA"
"$geoip_ctl" bundle "${bundle_profile[@]}" verify \
  "$INPUT_PROVENANCE" "$BLOCK_INPUTS_ARCHIVE"
[[ "${SNAPSHOT_SHA:-}" =~ ^[0-9a-f]{40}$ ]] || { echo "::error::Missing staged snapshot SHA" >&2; exit 1; }
# Keep Wave 2 reconciliation, with a read-only published-release boundary.
# SNAPSHOT_SHA comes from the staging step, not the mutable release metadata.
"$geoip_ctl" pubgen reconcile-snapshot --sha "$SNAPSHOT_SHA" --manifest "$RELEASE_MANIFEST" \
  "$GITHUB_REPOSITORY" "$SNAPSHOT_TAG" \
  "$V41_OUTPUT_FILE" "$OUTPUT_SHA_FILE" "$V41_MANIFEST" "$V41_QUALITY_REPORT" "$IPVERSE_BGP_ARCHIVE" "$REGISTRY_INPUTS_ARCHIVE" "$UPSTREAM_INPUTS_ARCHIVE" "$BLOCK_INPUTS_ARCHIVE" "${ris_assets[@]}" "$RELEASE_MANIFEST" "$INPUT_PROVENANCE" "${V41_CLIENT_ASSETS[@]:2}"
