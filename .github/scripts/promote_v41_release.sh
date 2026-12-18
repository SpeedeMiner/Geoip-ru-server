#!/usr/bin/env bash
set -euo pipefail

[[ "$GITHUB_REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]
[[ "$SNAPSHOT_TAG" =~ ^(v41\.(0|[1-9][0-9]{0,5})|geoip-v41-snapshot-[0-9]{1,20}\.[0-9]{1,10})$ ]]
[[ "$SNAPSHOT_SHA" =~ ^[0-9a-f]{40}$ && "$PREVIOUS_RELEASE_SHA" =~ ^[0-9a-f]{40}$ ]]
scripts="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$scripts/v41_cdn_files.sh"
dest="$(mktemp -d)"
trap 'rm -rf -- "$dest"' EXIT
geoip_ctl="${GEOIP_CTL:-$dest/geoip-ctl}"
if [[ ! -x "$geoip_ctl" ]]; then
  geoip_ctl="$dest/geoip-ctl"
  (cd "$scripts/../.." && GOTOOLCHAIN=local go build -mod=readonly -buildvcs=false -o "$geoip_ctl" ./cmd/geoip-ctl)
fi
AUTH_B64="$(printf 'x-access-token:%s' "$GITHUB_TOKEN" | base64 -w0)"
echo "::add-mask::$AUTH_B64"
auth=(-c "http.https://github.com/.extraheader=AUTHORIZATION: basic ${AUTH_B64}")

git -C "$dest" init -q
git -C "$dest" remote add origin "https://github.com/${GITHUB_REPOSITORY}.git"
tag_ref="refs/tags/$SNAPSHOT_TAG"
git -C "$dest" "${auth[@]}" fetch --depth=2 --no-tags origin \
  "refs/heads/release:refs/remotes/origin/release" "$tag_ref:$tag_ref"
current="$(git -C "$dest" rev-parse refs/remotes/origin/release)"
[[ "$current" == "$PREVIOUS_RELEASE_SHA" || "$current" == "$SNAPSHOT_SHA" ]]
[[ "$(git -C "$dest" rev-parse "$tag_ref")" == "$SNAPSHOT_SHA" ]]
# The candidate must be a single direct child of the independently checked tip.
[[ "$(git -C "$dest" rev-list --parents -n 1 "$SNAPSHOT_SHA")" == "$SNAPSHOT_SHA $PREVIOUS_RELEASE_SHA" ]]

git -C "$dest" show "$SNAPSHOT_SHA:geoip_RU_ipverse_snapshot_tag.txt" > "$dest/marker"
git -C "$dest" show "$SNAPSHOT_SHA:geoip_RU_input_provenance.tsv" > "$dest/provenance.tsv"
[[ "$("$geoip_ctl" ipverse-verify --provenance "$dest/provenance.tsv" --snapshot-tag-file "$dest/marker")" == "$SNAPSHOT_TAG" ]]

# Check the actual published download, not the local candidate or the upstream URL.
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --retry 3 --retry-all-errors --connect-timeout 15 --max-time 90 --max-filesize 67108864 \
  --output "$dest/as-ip-blocks.tar.gz" \
  "https://github.com/$GITHUB_REPOSITORY/releases/download/$SNAPSHOT_TAG/as-ip-blocks.tar.gz"
"$geoip_ctl" ipverse-verify --provenance "$dest/provenance.tsv" --archive "$dest/as-ip-blocks.tar.gz"

git -C "$dest" show "$SNAPSHOT_SHA:geoip_RU_v41_registry_inputs.sha256sum" > "$dest/registry.sha256"
IFS= read -r registry_checksum < "$dest/registry.sha256"
[[ "$registry_checksum" =~ ^([0-9a-f]{64})\ \ v41-registry-inputs\.tar\.gz$ ]]
registry_sha="${BASH_REMATCH[1]}"
# Verify the published compressed bytes and then every original member.
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --retry 3 --retry-all-errors --connect-timeout 15 --max-time 90 --max-filesize 134217728 \
  --output "$dest/v41-registry-inputs.tar.gz" \
  "https://github.com/$GITHUB_REPOSITORY/releases/download/$SNAPSHOT_TAG/v41-registry-inputs.tar.gz"
printf '%s  %s\n' "$registry_sha" "$dest/v41-registry-inputs.tar.gz" | sha256sum -c -
"$geoip_ctl" bundle verify \
  "$dest/provenance.tsv" "$dest/v41-registry-inputs.tar.gz"

git -C "$dest" show "$SNAPSHOT_SHA:geoip_RU_v41_upstream_inputs.sha256sum" > "$dest/upstream.sha256"
IFS= read -r upstream_checksum < "$dest/upstream.sha256"
[[ "$upstream_checksum" =~ ^([0-9a-f]{64})\ \ v41-upstream-inputs\.tar\.gz$ ]]
upstream_sha="${BASH_REMATCH[1]}"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --retry 3 --retry-all-errors --connect-timeout 15 --max-time 120 --max-filesize 134217728 \
  --output "$dest/v41-upstream-inputs.tar.gz" \
  "https://github.com/$GITHUB_REPOSITORY/releases/download/$SNAPSHOT_TAG/v41-upstream-inputs.tar.gz"
printf '%s  %s\n' "$upstream_sha" "$dest/v41-upstream-inputs.tar.gz" | sha256sum -c -

git -C "$dest" show "$SNAPSHOT_SHA:geoip_RU_v41_block_inputs.sha256sum" > "$dest/block.sha256"
IFS= read -r block_checksum < "$dest/block.sha256"
[[ "$block_checksum" =~ ^([0-9a-f]{64})\ \ v41-block-inputs\.tar\.gz$ ]]
block_sha="${BASH_REMATCH[1]}"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --retry 3 --retry-all-errors --connect-timeout 15 --max-time 120 --max-filesize 134217728 \
  --output "$dest/v41-block-inputs.tar.gz" \
  "https://github.com/$GITHUB_REPOSITORY/releases/download/$SNAPSHOT_TAG/v41-block-inputs.tar.gz"
printf '%s  %s\n' "$block_sha" "$dest/v41-block-inputs.tar.gz" | sha256sum -c -

# Compare the actual public release files against the manifest in the staged Git tree.
git -C "$dest" show "$SNAPSHOT_SHA:geoip_RU_v41_release_manifest.json" > "$dest/staged-manifest.json"
if jq -e '.schema == 3' "$dest/staged-manifest.json" >/dev/null; then
# The RIS dump bundle is a snapshot asset only, never a Git tree member.
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --retry 3 --retry-all-errors --connect-timeout 15 --max-time 120 --max-filesize 134217728 \
  --output "$dest/v41-riswhois-inputs.tar.gz" \
  "https://github.com/$GITHUB_REPOSITORY/releases/download/$SNAPSHOT_TAG/v41-riswhois-inputs.tar.gz"
fi
for name in "${V41_CLIENT_ASSETS[@]}" geoip_RU_v41_manifest.json \
            geoip_RU_quality_report.txt geoip_RU_input_provenance.tsv geoip_RU_v41_release_manifest.json; do
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --retry 3 --retry-all-errors --connect-timeout 15 --max-time 60 --max-filesize 8388608 \
    --output "$dest/$name" \
    "https://github.com/$GITHUB_REPOSITORY/releases/download/$SNAPSHOT_TAG/$name"
done
cmp "$dest/staged-manifest.json" "$dest/geoip_RU_v41_release_manifest.json"
"$geoip_ctl" release-manifest verify "$dest" --manifest "$dest/staged-manifest.json"
# Select the archive inventory only after authenticating the released policy.
upstream_scope="$("$geoip_ctl" release-manifest upstream-scope "$dest" --manifest "$dest/staged-manifest.json")"
upstream_args=(--upstream-catalog "$scripts/../data/v41-upstream-sources.json")
case "$upstream_scope" in
  upstream) ;;
  core-upstream)
    # Pending/resumed generations use their own source catalog, never main's.
    source_sha="$(jq -er '.source_commit | select(test("^[0-9a-f]{40}$"))' "$dest/staged-manifest.json")"
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
      --retry 3 --retry-all-errors --connect-timeout 15 --max-time 60 --max-filesize 65536 \
      --output "$dest/source-catalog.json" \
      "https://raw.githubusercontent.com/$GITHUB_REPOSITORY/$source_sha/.github/data/v41-upstream-sources.json"
    upstream_args=(--core-upstream-catalog "$dest/source-catalog.json")
    ;;
  *) exit 1 ;;
esac
"$geoip_ctl" bundle "${upstream_args[@]}" verify \
  "$dest/geoip_RU_input_provenance.tsv" "$dest/v41-upstream-inputs.tar.gz"
block_profile="$(jq -er 'if type != "object" then error("invalid policy")
    elif has("core_blocks") then
      if .core_blocks == true then "core" elif .core_blocks == false then "historical" else error("invalid core_blocks") end
    else "historical" end' "$dest/geoip_RU_v41_manifest.json")"
bundle_profile=(--block-inputs)
if [[ "$block_profile" == core ]]; then bundle_profile=(--core-block-inputs); fi
"$geoip_ctl" bundle "${bundle_profile[@]}" verify \
  "$dest/provenance.tsv" "$dest/v41-block-inputs.tar.gz"

# Require the exact checked parent to still be current when the server updates
# the ref. The direct-parent check above guarantees this is a fast-forward.
current_release() {
  git -C "$dest" "${auth[@]}" ls-remote --refs origin refs/heads/release | cut -f1
}
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  printf 'PUBLICATION_GENERATION: SNAPSHOT_VERIFIED %s %s\n' "$SNAPSHOT_TAG" "$SNAPSHOT_SHA" >> "$GITHUB_STEP_SUMMARY"
fi
current="$(current_release)"
if [[ "$current" != "$SNAPSHOT_SHA" ]]; then
  [[ "$current" == "$PREVIOUS_RELEASE_SHA" ]] || { echo "::error::stale info: release CAS parent changed" >&2; exit 1; }
  if ! GIT_TERMINAL_PROMPT=0 git -C "$dest" "${auth[@]}" push \
    --force-with-lease="refs/heads/release:$PREVIOUS_RELEASE_SHA" \
    origin "$SNAPSHOT_SHA:refs/heads/release"; then
    echo "::warning::CAS response not confirmed; checking remote"
  fi
fi
[[ "$(current_release)" == "$SNAPSHOT_SHA" ]]
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  printf 'PUBLICATION_GENERATION: RELEASE_PROMOTED %s %s\n' "$SNAPSHOT_TAG" "$SNAPSHOT_SHA" >> "$GITHUB_STEP_SUMMARY"
fi
