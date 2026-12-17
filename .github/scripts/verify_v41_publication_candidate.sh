#!/usr/bin/env bash
set -euo pipefail
scripts="$(cd "$(dirname "$0")" && pwd)"
stage="${1:-publish}"
case "$stage" in
  --bind-health|--check-health|publish) ;;
  *) exit 2 ;;
esac
if [[ "${GITHUB_EVENT_NAME:-}" == pull_request && -n "${REVIEWED_SEMANTIC_DRIFT_SHA:-}" ]]; then
  echo "::error::Reviewed semantic drift recovery is not allowed on pull_request events" >&2
  exit 1
fi
# A PR can overlap an ordinary production promotion. Retry the complete bind
# once, from the unbound candidate, only after an explicit predecessor race.
# Publish and check-health must never rebind a previously authenticated policy.
if [[ "$stage" == --bind-health && "${GITHUB_EVENT_NAME:-}" == pull_request &&
      "${V41_BIND_HEALTH_ATTEMPT:-}" != 1 ]]; then
  retry_dir="$(mktemp -d)"
  trap 'rm -rf -- "$retry_dir"' EXIT
  cp -- "$V41_MANIFEST" "$retry_dir/policy"
  for attempt in 1 2; do
    rm -f -- "$retry_dir/changed"
    if V41_BIND_HEALTH_ATTEMPT=1 V41_BIND_HEALTH_RETRY_MARKER="$retry_dir/changed" \
        bash "$0" "$stage"; then
      exit 0
    else
      status=$?
    fi
    if [[ "$status" != 75 || ! -f "$retry_dir/changed" ]]; then
      exit "$status"
    fi
    cp -- "$retry_dir/policy" "$V41_MANIFEST"
    if [[ "$attempt" == 2 ]]; then
      echo "::error::Release predecessor changed again during strict source health" >&2
      exit 75
    fi
    echo "::warning::Release predecessor changed; repeating complete strict source health bind"
  done
  exit 1
fi
compiler_dir="$(mktemp -d)"
trap 'rm -rf -- "$compiler_dir"' EXIT
geoip_ctl="${GEOIP_CTL:-$compiler_dir/geoip-ctl}"
if [[ ! -x "$geoip_ctl" ]]; then
  geoip_ctl="$compiler_dir/geoip-ctl"
  (cd "$scripts/../.." && GOTOOLCHAIN=local go build -mod=readonly -buildvcs=false -o "$geoip_ctl" ./cmd/geoip-ctl)
fi
block_profile() {
  jq -er 'if type != "object" then error("invalid policy")
    elif has("core_blocks") then
      if .core_blocks == true then "core" elif .core_blocks == false then "historical" else error("invalid core_blocks") end
    else "historical" end' "$1"
}
upstream_profile() {
  jq -er 'if .pipeline_contract == "v42-core-v1" then
    if .source_profile == "v42-authoritative-core" and .core_blocks == true then "core"
    else error("invalid Core generation") end
    else "historical" end' "$1"
}
candidate_block_profile="$(block_profile "$V41_MANIFEST")"
candidate_upstream_profile="$(upstream_profile "$V41_MANIFEST")"
upstream_scope=--upstream-catalog
if [[ "$candidate_upstream_profile" == core ]]; then upstream_scope=--core-upstream-catalog; fi
bundle_profile=(--block-inputs)
count_profile=(--feeds "$BLOCKED_IP_RAW_INPUT" "$BLOCKED_IPRESOLVE_INPUT" "$BLOCKED_SUBNET_INPUT")
if [[ "$candidate_block_profile" == core ]]; then
  [[ "$V42_PIPELINE_MODE" == v42 ]]
  bundle_profile=(--core-block-inputs)
  count_profile=(--core-blocks --subnet "$BLOCKED_SUBNET_INPUT")
fi
if [[ "$stage" == --check-health ]]; then
  "$geoip_ctl" release-manifest verify . --manifest "$RELEASE_MANIFEST"
elif [[ "$stage" == publish ]]; then
sha256sum -c "$OUTPUT_SHA_FILE"
sha256sum -c geoip_RU.srs.sha256sum geoip_PRIVATE.srs.sha256sum
"$geoip_ctl" rulesets verify-dat --full "$V41_OUTPUT_FILE" --manifest "$V41_MANIFEST"
sha256sum -c "$V41_BLOCKED_SHA"
sha256sum -c "$BLOCK_INPUTS_SHA"
"$geoip_ctl" bundle "${bundle_profile[@]}" verify \
  "$INPUT_PROVENANCE" "$BLOCK_INPUTS_ARCHIVE"
"$geoip_ctl" release-manifest verify . --manifest "$RELEASE_MANIFEST"
source ../.github/scripts/install_v41_rule_compilers.sh
install_v41_sing_box "$compiler_dir"
install_v41_mihomo "$compiler_dir"
"$geoip_ctl" rulesets verify-mrs --verify-only \
  --full "$V41_OUTPUT_FILE" --manifest "$V41_MANIFEST" --output . \
  --sing-box "$compiler_dir/sing-box" --mihomo "$compiler_dir/mihomo"
sha256sum -c "$REGISTRY_INPUTS_SHA"
"$geoip_ctl" bundle verify \
  "$INPUT_PROVENANCE" "$REGISTRY_INPUTS_ARCHIVE"
"$geoip_ctl" ipverse-verify \
  --provenance "$INPUT_PROVENANCE" --archive "$IPVERSE_BGP_ARCHIVE"
sha256sum -c "$UPSTREAM_INPUTS_SHA"
"$geoip_ctl" bundle \
  "$upstream_scope" "$scripts/../data/v41-upstream-sources.json" verify \
  "$INPUT_PROVENANCE" "$UPSTREAM_INPUTS_ARCHIVE"
"$geoip_ctl" validate telegram --geoip "$V41_OUTPUT_FILE" --official-feed "$TELEGRAM_OFFICIAL_INPUT"
grep -q '^PRE_PUBLICATION_V41_HARD_POLICY_GATE$' "$V41_QUALITY_REPORT"
grep -q '^GLOBAL_INFRASTRUCTURE_GUARD_GATE: PASS$' "$V41_QUALITY_REPORT"
jq -e '.schema == 3' "$RELEASE_MANIFEST" >/dev/null || {
  echo "::error::production publication requires the RIS-bound schema 3" >&2
  exit 1
}
fi
remote=origin
if [[ "$stage" != publish ]]; then remote="https://github.com/${GITHUB_REPOSITORY}.git"; fi
ref="$(git ls-remote --exit-code "$remote" refs/heads/release | cut -f1)"
[[ "$ref" =~ ^[0-9a-f]{40}$ ]]
tip="$ref"
# Passive PR staging must verify the exact predecessor bound by its candidate
# job. Production publication and resume still require the live release tip.
pr_preflight=false
if [[ "$stage" == --check-health && "${GITHUB_EVENT_NAME:-}" == pull_request ]]; then
  if [[ -n "${PENDING_SHA:-}" || ! "${V41_PREFLIGHT_PREDECESSOR_SHA:-}" =~ ^[0-9a-f]{40}$ ]]; then
    echo "::error::Missing or invalid PR candidate predecessor" >&2
    exit 1
  fi
  ref="$V41_PREFLIGHT_PREDECESSOR_SHA"
  pr_preflight=true
  echo "PR staging predecessor=$ref live_release=$tip"
# Resume may already have promoted this exact authenticated generation.
elif [[ "$stage" == --check-health && -n "${PENDING_SHA:-}" ]]; then
  [[ "$PENDING_PARENT" =~ ^[0-9a-f]{40}$ && ( "$tip" == "$PENDING_PARENT" || "$tip" == "$PENDING_SHA" ) ]]
  ref="$PENDING_PARENT"
fi
if [[ "$stage" == publish ]]; then
previous_block_stats="$RUNNER_TEMP/previous-block-feed-stats.tsv"
curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
  --connect-timeout 15 --max-time 90 --max-filesize 65536 \
  "https://raw.githubusercontent.com/${GITHUB_REPOSITORY}/${ref}/geoip_RU_blocked_source_stats.txt" -o "$previous_block_stats"
fi
previous_provenance="$RUNNER_TEMP/previous-block-feed-provenance.tsv"
feed_provenance=()
if curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
  --connect-timeout 15 --max-time 30 --max-filesize 1048576 \
  "https://raw.githubusercontent.com/${GITHUB_REPOSITORY}/${ref}/geoip_RU_input_provenance.tsv" -o "$previous_provenance"; then
  feed_provenance=(--provenance "$previous_provenance" "$INPUT_PROVENANCE")
else
  echo "::warning::Previous release input provenance unavailable; required-source health check will fail closed."
fi
curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
  --connect-timeout 15 --max-time 90 --max-filesize 8388608 \
  "https://raw.githubusercontent.com/${GITHUB_REPOSITORY}/${ref}/geoip_RU.dat" -o "$RUNNER_TEMP/previous-geoip.dat"
curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
  --connect-timeout 15 --max-time 90 --max-filesize 256 \
  "https://raw.githubusercontent.com/${GITHUB_REPOSITORY}/${ref}/geoip_RU.dat.sha256sum" -o "$RUNNER_TEMP/previous-geoip.sha"
expected="$(awk 'NR==1 {print $1}' "$RUNNER_TEMP/previous-geoip.sha")"
[[ "$expected" =~ ^[0-9a-f]{64}$ ]]
printf '%s  %s\n' "$expected" "$RUNNER_TEMP/previous-geoip.dat" | sha256sum -c -
if [[ "$stage" == publish ]]; then
"$geoip_ctl" validate publication-bounds \
  --candidate "$V41_OUTPUT_FILE" --reference "$RUNNER_TEMP/previous-geoip.dat" \
  --reviewed-sha256 "$REVIEWED_SHA" | tee -a "$GITHUB_STEP_SUMMARY"
fi
for name in "$RU_PREFIX_INPUT" "$RIR_RUKZBY_PREFIX_INPUT" "$REGIONAL_ORIGIN_PREFIXES"; do
  curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --max-time 90 --max-filesize 67108864 \
    "https://raw.githubusercontent.com/${GITHUB_REPOSITORY}/${ref}/${name}" -o "$RUNNER_TEMP/previous-${name}"
done
if [[ "$stage" == publish ]]; then
"$geoip_ctl" validate priority-loss \
  --candidate-dat "$V41_OUTPUT_FILE" --priority-asns ../.github/data/v41-priority-asns.txt \
  --manifest "$V41_MANIFEST" --company-prefixes "$COMPANY_ASN_PREFIXES" \
  --previous-origins "$RUNNER_TEMP/previous-${RU_PREFIX_INPUT}" --candidate-origins "$RU_PREFIX_INPUT" \
  --previous-rir "$RUNNER_TEMP/previous-${RIR_RUKZBY_PREFIX_INPUT}" --candidate-rir "$RIR_RUKZBY_PREFIX_INPUT" \
  --reviewed-sha256 "$REVIEWED_SHA" --auto-covered-asn-loss | tee -a "$GITHUB_STEP_SUMMARY"
fi
previous_manifest="$RUNNER_TEMP/previous-source-health-manifest.json"
previous_release_manifest="$RUNNER_TEMP/previous-source-health-release-manifest.json"
curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
  --connect-timeout 15 --max-time 90 --max-filesize 8388608 \
  "https://raw.githubusercontent.com/${GITHUB_REPOSITORY}/${ref}/geoip_RU_v41_manifest.json" -o "$previous_manifest"
curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
  --connect-timeout 15 --max-time 90 --max-filesize 1048576 \
  "https://raw.githubusercontent.com/${GITHUB_REPOSITORY}/${ref}/geoip_RU_v41_release_manifest.json" -o "$previous_release_manifest"
# Archives are immutable snapshot release assets, not files in the release Git tree.
previous_snapshot_marker="$RUNNER_TEMP/previous-snapshot-tag.txt"
curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
  --connect-timeout 15 --max-time 30 --max-filesize 256 \
  "https://raw.githubusercontent.com/${GITHUB_REPOSITORY}/${ref}/geoip_RU_ipverse_snapshot_tag.txt" -o "$previous_snapshot_marker"
previous_tag="$(cat "$previous_snapshot_marker")"
if [[ ! "$previous_tag" =~ ^(geoip-v41-snapshot-[1-9][0-9]{0,19}\.[1-9][0-9]{0,9}|v41\.(0|[1-9][0-9]{0,5}))$ ]]; then
  echo "::error::Invalid previous release snapshot tag" >&2
  exit 1
fi
if ! previous_tag_sha="$(git ls-remote --exit-code --refs "$remote" "refs/tags/${previous_tag}" | cut -f1)" ||
   [[ "$previous_tag_sha" != "$ref" ]]; then
  echo "::error::Previous snapshot tag does not point to the exact release commit" >&2
  exit 1
fi
archive_args=()
if [[ "$V42_PIPELINE_MODE" == v42 ]]; then archive_args+=(--reduced); fi
previous_policy_sha="$(jq -er '.assets["geoip_RU_v41_manifest.json"].sha256 | select(test("^[0-9a-f]{64}$"))' "$previous_release_manifest")"
previous_policy_bytes="$(jq -er '.assets["geoip_RU_v41_manifest.json"].bytes | select(type == "number" and . > 0)' "$previous_release_manifest")"
[[ "$(wc -c < "$previous_manifest")" -eq "$previous_policy_bytes" ]]
printf '%s  %s\n' "$previous_policy_sha" "$previous_manifest" | sha256sum -c -
# Only generations with a HOLD decision need the immutable restore. In a
# pending resume the candidate's original source commit, not today's default,
# supplies the policy and retention table.
if jq -e 'has("temporary_hold")' "$V41_MANIFEST" >/dev/null; then
  hold_data="$scripts/../data"
  if [[ "$stage" != --bind-health ]]; then
    hold_source_sha="$(jq -er '.source_commit | select(test("^[0-9a-f]{40}$"))' "$RELEASE_MANIFEST")"
    if [[ "$hold_source_sha" != "$(git -C "$scripts/../.." rev-parse HEAD)" ]]; then
      hold_data="$compiler_dir"
      for name in v42-temporary-hold-policy.json v41-temporary-release-retention.tsv; do
        curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
          --connect-timeout 15 --max-time 90 --max-filesize 1048576 \
          "https://raw.githubusercontent.com/${GITHUB_REPOSITORY}/${hold_source_sha}/.github/data/$name" -o "$hold_data/$name"
      done
    fi
  fi
  "$geoip_ctl" hold verify-staging --repository "$GITHUB_REPOSITORY" --manifest "$V41_MANIFEST" \
    --policy "$hold_data/v42-temporary-hold-policy.json" --retention "$hold_data/v41-temporary-release-retention.tsv" \
    --predecessor "$ref" --previous-manifest "$previous_release_manifest" --previous-dat "$RUNNER_TEMP/previous-geoip.dat"
fi
previous_block_profile="$(block_profile "$previous_manifest")"
previous_upstream_profile="$(upstream_profile "$previous_manifest")"
if [[ "$previous_upstream_profile" == core ]]; then
  previous_source_sha="$(jq -er '.source_commit | select(test("^[0-9a-f]{40}$"))' "$previous_release_manifest")"
  curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --max-time 90 --max-filesize 1048576 \
    "https://raw.githubusercontent.com/${GITHUB_REPOSITORY}/${previous_source_sha}/.github/data/v41-upstream-sources.json" \
    -o "$compiler_dir/previous-upstream-catalog.json"
  archive_args+=(--previous-core-upstream --previous-catalog "$compiler_dir/previous-upstream-catalog.json")
fi
if [[ "$candidate_upstream_profile" == core ]]; then archive_args+=(--candidate-core-upstream); fi
historical_args=()
baseline_policy="$previous_manifest"
if [[ "$previous_block_profile" == core && "$candidate_block_profile" == historical ]]; then
  historical_ref="$(jq -er '.block_diagnostic_state.historical_release_sha | select(test("^[0-9a-f]{40}$"))' "$previous_manifest")"
  historical_tag="$(jq -er '.block_diagnostic_state.historical_snapshot | select(test("^(geoip-v41-snapshot-[1-9][0-9]{0,19}\\.[1-9][0-9]{0,9}|v41\\.(0|[1-9][0-9]{0,5}))$"))' "$previous_manifest")"
  historical_sha="$(jq -er '.block_diagnostic_state.historical_policy_sha256 | select(test("^[0-9a-f]{64}$"))' "$previous_manifest")"
  [[ "$(git ls-remote --exit-code --refs "$remote" "refs/tags/$historical_tag" | cut -f1)" == "$historical_ref" ]]
  for name in geoip_RU_v41_manifest.json geoip_RU_v41_release_manifest.json geoip_RU_input_provenance.tsv; do
    curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
      --connect-timeout 15 --max-time 90 --max-filesize 8388608 \
      "https://raw.githubusercontent.com/${GITHUB_REPOSITORY}/${historical_ref}/${name}" -o "$compiler_dir/historical-$name"
  done
  baseline_policy="$compiler_dir/historical-geoip_RU_v41_manifest.json"
  printf '%s  %s\n' "$historical_sha" "$baseline_policy" | sha256sum -c -
  curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --max-time 90 --max-filesize 134217728 \
    "https://github.com/${GITHUB_REPOSITORY}/releases/download/${historical_tag}/v41-block-inputs.tar.gz" \
    -o "$compiler_dir/historical-block.tar.gz"
  historical_args=(--historical-policy "$baseline_policy"
    --historical-release-manifest "$compiler_dir/historical-geoip_RU_v41_release_manifest.json"
    --historical-provenance "$compiler_dir/historical-geoip_RU_input_provenance.tsv"
    --historical-block-archive "$compiler_dir/historical-block.tar.gz")
  if [[ "$stage" == publish ]]; then
    curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
      --connect-timeout 15 --max-time 90 --max-filesize 65536 \
      "https://raw.githubusercontent.com/${GITHUB_REPOSITORY}/${historical_ref}/geoip_RU_blocked_source_stats.txt" \
      -o "$compiler_dir/historical-block-stats.tsv"
    # Keep the actual predecessor subnet count; only omitted host/resolver
    # counts come from the historical comparison generation.
    awk -F '\t' 'FNR==1 { if (NR==1) { header=$0; print } else if ($0!=header) exit 1; next }
      NR==FNR { if ($1=="antifilter-subnet.lst") print; next }
      $1!="antifilter-subnet.lst" { print }' "$previous_block_stats" "$compiler_dir/historical-block-stats.tsv" > "$compiler_dir/comparison-block-stats.tsv"
    previous_block_stats="$compiler_dir/comparison-block-stats.tsv"
  fi
fi
if [[ "$stage" == publish ]]; then
  "$geoip_ctl" validate block-feed-counts \
    --previous "$previous_block_stats" --candidate "$BLOCKED_STATS_INPUT" \
    "${count_profile[@]}" \
    "${feed_provenance[@]}" --reviewed-sha256 "${REVIEWED_BLOCK_FEEDS_SHA:-}" | tee -a "$GITHUB_STEP_SUMMARY"
fi
if [[ "$previous_block_profile" == core ]]; then archive_args+=(--previous-core-blocks); fi
if [[ "$candidate_block_profile" == core ]]; then archive_args+=(--candidate-core-blocks); fi
if [[ -n "${V41_ARCHIVE_CACHE_DIR:-}" ]]; then
  archive_args+=(--store "$V41_ARCHIVE_CACHE_DIR")
  if [[ "$GITHUB_REPOSITORY" == SpeedeMiner/Geoip-ru-server && "$candidate_upstream_profile" == historical && "$previous_upstream_profile" == historical ]]; then archive_args+=(--cas); fi
fi
"$geoip_ctl" cas restore-archives "${archive_args[@]}" \
  --catalog "$scripts/../data/v41-upstream-sources.json" \
  --url "https://github.com/${GITHUB_REPOSITORY}/releases/download/${previous_tag}" \
  --manifest "$previous_release_manifest" \
  --output "$compiler_dir" \
  --previous-provenance "$previous_provenance" \
  --candidate-provenance "$INPUT_PROVENANCE" \
  --candidate-upstream "$UPSTREAM_INPUTS_ARCHIVE" \
  --candidate-block "$BLOCK_INPUTS_ARCHIVE" \
  --candidate-registry "$REGISTRY_INPUTS_ARCHIVE"
raw_args=()
if [[ "$V42_PIPELINE_MODE" == v42 ]]; then
  raw_args=(--previous-registry-root "$compiler_dir/previous-registry"
            --candidate-registry-root "$compiler_dir/candidate-registry"
            --previous-ipverse "$compiler_dir/as-ip-blocks.tar.gz"
            --candidate-ipverse "$IPVERSE_BGP_ARCHIVE"
            --previous-ris-bundle "$compiler_dir/v41-riswhois-inputs.tar.gz"
            --candidate-ris-bundle v41-riswhois-inputs.tar.gz)
fi
raw_args+=(--previous-block-root "$compiler_dir/previous-block" --candidate-block-root "$compiler_dir/candidate-block")
builder="$compiler_dir/geoip-direct-ru-by-kz-v37-builder"
(cd "$scripts/geoip-v37-builder" && GOTOOLCHAIN=local go build -mod=readonly -buildvcs=false -o "$builder" .)
healthy_tag=""
if [[ "$candidate_block_profile" != core ]]; then
  healthy_tag="$("$geoip_ctl" source-health --print-healthy-tag --previous-manifest "$baseline_policy")"
fi
if [[ -n "$healthy_tag" ]]; then
  [[ "$healthy_tag" =~ ^(geoip-v41-snapshot-[1-9][0-9]{0,19}\.[1-9][0-9]{0,9}|v41\.(0|[1-9][0-9]{0,5}))$ ]]
  curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --max-time 90 --max-filesize 134217728 \
    "https://github.com/${GITHUB_REPOSITORY}/releases/download/${healthy_tag}/v41-block-inputs.tar.gz" \
    -o "$compiler_dir/healthy.tar.gz"
  raw_args+=(--healthy-archive "$compiler_dir/healthy.tar.gz")
fi
if [[ "$stage" == --bind-health ]]; then
  raw_args+=(--bind-health)
  candidate_tag="${SNAPSHOT_VERSION:-geoip-v41-snapshot-${GITHUB_RUN_ID}.${GITHUB_RUN_ATTEMPT}}"
else
  raw_args+=(--check-health --release-manifest "$RELEASE_MANIFEST")
  candidate_tag="${SNAPSHOT_VERSION:-}"
fi
raw_args+=("${historical_args[@]}" --candidate-tag "$candidate_tag" --previous-tag "$previous_tag" --predecessor-release-sha "$ref")
if [[ -n "${REVIEWED_SEMANTIC_DRIFT_SHA:-}" ]]; then
  raw_args+=(--reviewed-semantic-drift-sha256 "$REVIEWED_SEMANTIC_DRIFT_SHA")
fi
/usr/bin/time -f "Source Health $stage wall=%e s peak=%M KiB" "$geoip_ctl" source-health \
  --builder "$builder" --data-dir "$scripts/../data" --normalized "$(dirname "$V41_MANIFEST")/$NORMALIZED_DIR" \
  --base-origins "$RU_PREFIX_INPUT" --base-rir "$RIR_PREFIX_INPUT" --base-blocked "$BLOCKED_IP_INPUT" \
  --previous "$previous_provenance" --candidate "$INPUT_PROVENANCE" --manifest "$V41_MANIFEST" \
  --dat "$V41_OUTPUT_FILE" --previous-dat "$RUNNER_TEMP/previous-geoip.dat" --previous-manifest "$previous_manifest" \
  --previous-release-manifest "$previous_release_manifest" \
  --previous-upstream-root "$compiler_dir/previous-upstream" \
  --candidate-upstream-root "$compiler_dir/candidate-upstream" \
  --previous-origins "$RUNNER_TEMP/previous-${REGIONAL_ORIGIN_PREFIXES}" --candidate-origins "$REGIONAL_ORIGIN_PREFIXES" \
  --previous-rir "$RUNNER_TEMP/previous-${RIR_RUKZBY_PREFIX_INPUT}" --candidate-rir "$RIR_RUKZBY_PREFIX_INPUT" \
  --previous-telegram "$compiler_dir/previous-upstream/telegram-official-cidrs.txt" \
  --candidate-telegram "$TELEGRAM_OFFICIAL_INPUT" "${raw_args[@]}" | tee -a "$GITHUB_STEP_SUMMARY"
current_tip="$(git ls-remote --exit-code "$remote" refs/heads/release | cut -f1)"
[[ "$current_tip" =~ ^[0-9a-f]{40}$ ]]
if [[ "$pr_preflight" == true ]]; then
  if ! previous_tag_sha="$(git ls-remote --exit-code --refs "$remote" "refs/tags/${previous_tag}" | cut -f1)" ||
     [[ "$previous_tag_sha" != "$ref" ]]; then
    echo "::error::PR predecessor snapshot tag changed during strict source health" >&2
    exit 1
  fi
  if [[ "$current_tip" != "$ref" ]]; then
    echo "::notice::PR staging verified bound predecessor $ref; live release is $current_tip"
  fi
elif [[ "$current_tip" != "$tip" ]]; then
  if [[ "$stage" == --bind-health && "${GITHUB_EVENT_NAME:-}" == pull_request &&
        "${V41_BIND_HEALTH_ATTEMPT:-}" == 1 && -n "${V41_BIND_HEALTH_RETRY_MARKER:-}" ]]; then
    echo "::warning::Release predecessor changed during strict source health: $tip -> $current_tip" >&2
    touch -- "$V41_BIND_HEALTH_RETRY_MARKER"
    exit 75
  fi
  echo "::error::Release predecessor changed during strict source health: $tip -> $current_tip" >&2
  exit 1
fi
# The fresh publication and its passive staging preflight use the same
# reviewed-admission verifier. The verified policy selects historical Hydra
# binding or the digest-bound Core normalized manifest, never file presence.
if [[ "$stage" == publish || "$pr_preflight" == true ]]; then
  "$geoip_ctl" validate reviewed-ipv6 \
    --table "$scripts/../data/v41-reviewed-ipv6-admission-exclusions.tsv" \
    --regional-table "$scripts/../data/v41-regional-admission-exclusions.tsv" \
    --core "$CORE_COMPANY_PREFIXES" \
    --hydra "$HYDRA_INPUT" \
    --normalized "${NORMALIZED_DIR:-normalized}" \
    --manifest "$V41_MANIFEST" --geoip "$V41_OUTPUT_FILE"
fi
if [[ "$stage" == publish ]]; then
  printf 'PREVIOUS_RELEASE_SHA=%s\n' "$ref" >> "$GITHUB_ENV"
elif [[ "$stage" == --bind-health ]]; then
  printf 'predecessor_release_sha=%s\n' "$ref" >> "$GITHUB_OUTPUT"
  printf 'policy_sha256=%s\n' "$(sha256sum "$V41_MANIFEST" | cut -d' ' -f1)" >> "$GITHUB_OUTPUT"
fi
echo "F-043-v2 $stage PASS predecessor=$ref"
