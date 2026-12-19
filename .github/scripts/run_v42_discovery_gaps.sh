#!/usr/bin/env bash
set -euo pipefail

# Review only: bind the published generation; for a Core release acquire
# advisory observations independently. Never use rolling, CAS or production state.
ctl="$1"
work="$(mktemp -d "$RUNNER_TEMP/v42-discovery.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/release" "$work/data"
rel="$work/release"
data="$work/data"
manifest="$rel/geoip_RU_v41_release_manifest.json"

status() {
  printf '### Positive Discovery (review-only)\n\nStatus: **%s**. %s\n\n' "$1" "$2" >> "$GITHUB_STEP_SUMMARY"
  exit 0
}

api() {
  timeout 20s gh api "$1" 2>/dev/null
}

fetch() {
  curl --fail --silent --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 10 --max-time 45 --retry 1 --retry-max-time 50 \
    --max-filesize "$3" --output "$2" "$1" 2>/dev/null
}

digest() {
  sha256sum "$1" | cut -d ' ' -f 1
}

verify_asset() {
  local name="$1" expected size
  expected="$(jq -er --arg n "$name" '.assets[$n].sha256 | select(test("^[0-9a-f]{64}$"))' "$manifest" 2>/dev/null)" || return 1
  size="$(jq -er --arg n "$name" '.assets[$n].bytes | select(type == "number" and . > 0 and . <= 134217728 and floor == .)' "$manifest" 2>/dev/null)" || return 1
  [[ "$(wc -c < "$rel/$name")" == "$size" && "$(digest "$rel/$name")" == "$expected" ]]
}

ref="$(api "repos/$GITHUB_REPOSITORY/git/ref/heads/release")" || status UNAVAILABLE "Published release reference unavailable."
revision="$(jq -er '.object.sha | select(test("^[0-9a-f]{40}$"))' <<< "$ref" 2>/dev/null)" || status CORRUPT "Invalid release reference."
commit="$(api "repos/$GITHUB_REPOSITORY/git/commits/$revision")" || status UNAVAILABLE "Release identity unavailable."
[[ "$(jq -r '.sha' <<< "$commit")" == "$revision" ]] || status CORRUPT "Release identity mismatch."
pin="$(jq -er '.message | split("\n") | map(select(startswith("V41-Manifest-SHA256: "))) | select(length == 1) | .[0] | ltrimstr("V41-Manifest-SHA256: ") | select(test("^[0-9a-f]{64}$"))' <<< "$commit" 2>/dev/null)" || status CORRUPT "Missing unique manifest pin."
observed="$(jq -er '.committer.date | select(test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"))' <<< "$commit" 2>/dev/null)" || status CORRUPT "Invalid snapshot time."
epoch="$(date -u -d "$observed" +%s 2>/dev/null)" || status CORRUPT "Invalid snapshot time."
now="$(date -u +%s)"
(( epoch <= now )) || status CORRUPT "Snapshot time in the future."
# This is a weekly snapshot freshness bound, not a source freshness proof or HOLD.
(( now - epoch <= 604800 )) || status STALE "Published snapshot is older than seven days."

raw="https://raw.githubusercontent.com/$GITHUB_REPOSITORY/$revision"
fetch "$raw/geoip_RU_v41_release_manifest.json" "$manifest" 16384 || status UNAVAILABLE "Pinned manifest unavailable."
[[ "$(digest "$manifest")" == "$pin" ]] || status CORRUPT "Pinned manifest digest mismatch."
source="$(jq -er '.source_commit | select(test("^[0-9a-f]{40}$"))' "$manifest" 2>/dev/null)" || status CORRUPT "Invalid source identity."
run_url="$(jq -er '.workflow_run' "$manifest" 2>/dev/null)" || status CORRUPT "Missing run identity."
run_prefix="https://github.com/$GITHUB_REPOSITORY/actions/runs/"
run_id="${run_url#"$run_prefix"}"
attempt="$(jq -er '.run_attempt | select(type == "number" and floor == . and . > 0) | tostring' "$manifest" 2>/dev/null)" || status CORRUPT "Invalid run attempt."
[[ "$run_url" == "$run_prefix$run_id" && "$run_id" =~ ^[1-9][0-9]{0,19}$ && "$attempt" =~ ^[1-9][0-9]{0,9}$ ]] || status CORRUPT "Invalid generation identity."

# Resolve the standard immutable snapshot, or a manually versioned snapshot
# whose published manifest has the same independent pin. Never use rolling.
tag="geoip-v41-snapshot-$run_id.$attempt"
if ! snapshot="$(api "repos/$GITHUB_REPOSITORY/releases/tags/$tag")"; then
  releases="$(api "repos/$GITHUB_REPOSITORY/releases?per_page=30")" || status UNAVAILABLE "Snapshot release unavailable."
  snapshot="$(jq -ce --arg digest "sha256:$pin" '[.[] | select(.draft == false and (.tag_name | test("^v41\\.(0|[1-9][0-9]{0,5})$"))) | select(any(.assets[]; .name == "geoip_RU_v41_release_manifest.json" and .digest == $digest))] | select(length == 1) | .[0]' <<< "$releases" 2>/dev/null)" || status UNAVAILABLE "No matching immutable snapshot found."
  tag="$(jq -er '.tag_name' <<< "$snapshot")"
fi
jq -e --arg tag "$tag" --arg digest "sha256:$pin" \
  '.draft == false and .tag_name == $tag and ([.assets[] | select(.name == "geoip_RU_v41_release_manifest.json" and .digest == $digest)] | length == 1)' \
  <<< "$snapshot" >/dev/null 2>&1 || status CORRUPT "Snapshot manifest identity mismatch."
tag_ref="$(api "repos/$GITHUB_REPOSITORY/git/ref/tags/$tag")" || status UNAVAILABLE "Immutable snapshot tag unavailable."
[[ "$(jq -r '.object.type' <<< "$tag_ref")" == commit && "$(jq -r '.object.sha' <<< "$tag_ref")" == "$revision" ]] || status CORRUPT "Snapshot tag does not bind the published release."
unset GH_TOKEN

for name in geoip_RU.dat geoip_RU_v41_manifest.json geoip_RU_input_provenance.tsv; do
  fetch "$raw/$name" "$rel/$name" 134217728 || status UNAVAILABLE "Pinned release input unavailable."
  verify_asset "$name" || status CORRUPT "Pinned release asset mismatch."
done
hard_name="geoip_RU_blocked_ip_exact_and_legacy_hard.txt"
if ! fetch "$raw/$hard_name" "$rel/$hard_name" 134217728; then
  hard_status="$(curl --silent --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 10 --max-time 45 --max-filesize 134217728 \
    --output "$rel/$hard_name" --write-out '%{http_code}' "$raw/$hard_name" 2>/dev/null)" || status UNAVAILABLE "Pinned hard mask unavailable."
  case "$hard_status" in
    200) ;;
    404) rm -f "$rel/$hard_name" ;;
    *) status UNAVAILABLE "Pinned hard mask unavailable (HTTP $hard_status)." ;;
  esac
fi
for name in v41-upstream-sources.json v41-regional-admission-exclusions.tsv v41-reviewed-ipv6-admission-exclusions.tsv; do
  fetch "https://raw.githubusercontent.com/$GITHUB_REPOSITORY/$source/.github/data/$name" "$data/$name" 4194304 || status UNAVAILABLE "Release-bound policy input unavailable."
done
archive="v41-upstream-inputs.tar.gz"
fetch "https://github.com/$GITHUB_REPOSITORY/releases/download/$tag/$archive" "$rel/$archive" 134217728 || status UNAVAILABLE "Pinned positive-source bundle unavailable."
verify_asset "$archive" || status CORRUPT "Positive-source bundle digest mismatch."

# Select the inventory from the digest-bound release policy, never from missing files.
scope="$("$ctl" release-manifest upstream-scope "$rel" --manifest "$manifest" 2>/dev/null)" || status CORRUPT "Invalid release-bound upstream profile."
case "$scope" in
  upstream) bundle_scope=--upstream-catalog ;;
  core-upstream) bundle_scope=--core-upstream-catalog ;;
  *) status CORRUPT "Unknown release-bound upstream profile." ;;
esac
# Keep native strict restore (including mandatory PRIVATE and Telegram) for both profiles.
prov="$rel/geoip_RU_input_provenance.tsv"
"$ctl" bundle "$bundle_scope" "$data/v41-upstream-sources.json" restore "$prov" "$rel/$archive" "$work/raw" >/dev/null 2>&1 || status CORRUPT "Release-bound upstream bundle verification failed."
cp "$work/raw/telegram-official-cidrs.txt" "$data/v41-telegram-official-cidrs.txt" 2>/dev/null || status CORRUPT "Release-bound Telegram input missing."
raw_dir="$work/raw"
observation_time="$observed"
observation_kind="Archived observations only"
if [[ "$scope" == core-upstream ]]; then
  # The Core archive intentionally contains no positive feeds. Use the accepted
  # isolated allowlisted acquisition profile with a fresh directory/provenance.
  # Never mix these observations into the generation's provenance or restore.
  raw_dir="$work/discovery"
  mkdir "$raw_dir"
  prov="$work/discovery-provenance.tsv"
  if timeout --kill-after=5s 180s env -u V41_HTTP_CACHE_DIR "$ctl" fetch upstream \
    --profile discovery-v42 --catalog "$data/v41-upstream-sources.json" \
    --root "$raw_dir" --provenance "$prov" >/dev/null 2>&1; then
    observation_time="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    observation_kind="Independent positive-source acquisition; release archive has no advisory inputs"
  else
    # Discard unverifiable legacy provenance, not the independently pinned
    # release or the separate country sources. No failed feed becomes evidence.
    observation_time="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf 'SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n' > "$prov"
    observation_kind="Legacy positive acquisition unavailable; supplementary country acquisition separate"
  fi
fi
# Optional country feeds are isolated from the release and each other. Failed
# acquisitions leave their pin absent, so the report says UNAVAILABLE.
geo="$work/geoip"
mkdir "$geo"
printf '%s\n' '{}' > "$geo/geoip-inputs.json"
record_geoip() {
  local name="$1" file="$2" asof="$3" rev="$4" started="$5" hash
  hash="$(digest "$geo/$file")" || return 1
  jq --arg name "$name" --arg file "$file" --arg asof "$asof" \
    --arg observed "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg rev "$rev" \
    --arg hash "$hash" --argjson ms "$(( $(date +%s%3N) - started ))" \
    '.[$name] = {as_of:$asof, observed_at:$observed, revision:$rev, acquisition_millis:$ms, files:{($file):$hash}}' \
    "$geo/geoip-inputs.json" > "$geo/pin.tmp" && mv "$geo/pin.tmp" "$geo/geoip-inputs.json"
}
month="$(date -u +%Y-%m)"
started="$(date +%s%3N)"
if fetch "https://download.db-ip.com/free/dbip-country-lite-$month.csv.gz" "$geo/dbip-country-lite.csv.gz" 134217728; then
  record_geoip dbip dbip-country-lite.csv.gz "$month-01" "$month" "$started" || true
fi

# Official IPLocate mirror stores the CSV ZIP as Git LFS. Resolve the last
# change of that file, then verify the actual bytes against the pinned pointer.
iplocate() {
  local started rev asof expected size
  started="$(date +%s%3N)"
  fetch "https://api.github.com/repos/iplocate/ip-address-databases/commits?path=ip-to-country/ip-to-country.csv.zip&per_page=1" "$geo/commit.json" 1048576 || return 1
  rev="$(jq -er '.[0].sha | select(test("^[0-9a-f]{40}$"))' "$geo/commit.json")" || return 1
  asof="$(jq -er '.[0].commit.committer.date | select(test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T")) | .[0:10]' "$geo/commit.json")" || return 1
  # Use the Contents API's base64 Git blob, not a raw URL that may resolve
  # LFS content instead of the pointer.
  fetch "https://api.github.com/repos/iplocate/ip-address-databases/contents/ip-to-country/ip-to-country.csv.zip?ref=$rev" "$geo/pointer.json" 16384 || return 1
  jq -er 'select(.type == "file" and .encoding == "base64" and .size > 0 and .size <= 1024) | .content' "$geo/pointer.json" | base64 --decode > "$geo/pointer" || return 1
  grep -Fqx 'version https://git-lfs.github.com/spec/v1' "$geo/pointer" || return 1
  expected="$(sed -n 's/^oid sha256:\([0-9a-f]\{64\}\)$/\1/p' "$geo/pointer")"
  size="$(sed -n 's/^size \([1-9][0-9]\{0,8\}\)$/\1/p' "$geo/pointer")"
  [[ "$expected" =~ ^[0-9a-f]{64}$ && "$size" =~ ^[1-9][0-9]{0,8}$ ]] || return 1
  (( size <= 134217728 )) || return 1
  fetch "https://media.githubusercontent.com/media/iplocate/ip-address-databases/$rev/ip-to-country/ip-to-country.csv.zip" "$geo/ip-to-country.csv.zip" "$size" || return 1
  [[ "$(wc -c < "$geo/ip-to-country.csv.zip")" == "$size" && "$(digest "$geo/ip-to-country.csv.zip")" == "$expected" ]] || return 1
  record_geoip iplocate ip-to-country.csv.zip "$asof" "$rev" "$started"
}
iplocate 2>/dev/null || true

# Restore the release-bound RIS bundle for advisory route attribution.
for name in v41-riswhois-inputs.tar.gz as-ip-blocks.tar.gz; do
  fetch "https://github.com/$GITHUB_REPOSITORY/releases/download/$tag/$name" "$rel/$name" 134217728 || status UNAVAILABLE "Pinned routing bundle unavailable."
  verify_asset "$name" || status CORRUPT "Pinned routing bundle digest mismatch."
done
ris_sha="$(jq -er '.assets["v41-riswhois-inputs.tar.gz"].sha256' "$manifest")"
"$ctl" restore-ris --bundle "$rel/v41-riswhois-inputs.tar.gz" --sha256 "$ris_sha" --out-dir "$work/ris" >/dev/null 2>&1 || status CORRUPT "RIS restore failed."
"$ctl" ris index --archive "$rel/as-ip-blocks.tar.gz" --ris-dir "$work/ris" --output-dir "$work/index" >/dev/null 2>&1 || status CORRUPT "RIS index failed."
ris_at="$(jq -er '[.sources[].fetched_at] | select(length > 0 and all(.[]; type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?Z$"))) | min' "$work/ris/riswhois-manifest.json")" || status CORRUPT "Invalid RIS manifest timestamp."
if [[ -n "${V42_SHADOW_OUTPUT:-}" ]]; then
  run_known_shadow() {
    local name
    for name in geoip_RU_v41_blocked_ip_exclusions.txt geoip_RU_v41_blocked_ip_exclusions.txt.sha256sum; do
      fetch "$raw/$name" "$rel/$name" 134217728 || return 1
    done
    cp -a .github/data "$work/shadow-data" || return 1
    for name in v41-telegram-official-cidrs.txt v41-regional-admission-exclusions.tsv v41-reviewed-ipv6-admission-exclusions.tsv; do
      cp "$data/$name" "$work/shadow-data/$name" || return 1
    done
    "$ctl" maint asn-audit --incremental-known --data-dir "$work/shadow-data" \
      --dat "$rel/geoip_RU.dat" --incremental-ris-dir "$work/ris" \
      --incremental-ipverse "$rel/as-ip-blocks.tar.gz" > "$work/known.json" || return 1
    cp "$work/known.json" "$V42_SHADOW_OUTPUT"
  }
  if ! run_known_shadow; then
    echo "::warning::Known ASN shadow inputs unavailable"
  fi
fi

# Capture time does not prove source freshness, origin or locality.
"$ctl" audit discovery-gaps --release-dir "$rel" --release-manifest-sha256 "$pin" \
  --data-dir "$data" --raw-dir "$raw_dir" --provenance "$prov" \
  --provenance-sha256 "$(digest "$prov")" --observed-at "$observation_time" \
  --ris-dir "$work/index" --ris-ipv4-sha256 "$(digest "$work/index/ris_routes_v4.tsv")" \
  --ris-ipv6-sha256 "$(digest "$work/index/ris_routes_v6.tsv")" --ris-observed-at "$ris_at" \
  --geoip-input-dir "$geo" --geoip-input-sha256 "$(digest "$geo/geoip-inputs.json")" \
  > "$work/report.json" 2>/dev/null || status CORRUPT "Pinned Discovery input verification failed."
jq -e '.schema == "v42-positive-discovery-v1" and .review_only == true and (.source_set_complete | type == "boolean") and (.available_sources | type == "number" and . >= 0 and . <= 8 and floor == .)' "$work/report.json" >/dev/null 2>&1 || status CORRUPT "Invalid aggregate report."
result=UNKNOWN
if jq -e '.source_set_complete == true' "$work/report.json" >/dev/null; then
  result=AVAILABLE
elif [[ "$scope" == core-upstream ]] && jq -e '.available_sources == 0 and ([.additional_geoip.inputs // {} | .[] | select(.availability == "AVAILABLE")] | length == 0)' "$work/report.json" >/dev/null; then
  result=UNAVAILABLE
fi
{
  printf '### Positive Discovery (review-only)\n\nStatus: **%s**. Pinned release: %s. Snapshot time: %s.\n\n' "$result" "$revision" "$observed"
  printf 'Upstream profile: %s. Observation time: %s. %s; source freshness, origin, locality, guard value and production gain are not established.\n\n' "$scope" "$observation_time" "$observation_kind"
  printf '%s\n' '~~~json'
  cat "$work/report.json"
  printf '%s\n' '~~~'
} >> "$GITHUB_STEP_SUMMARY"
