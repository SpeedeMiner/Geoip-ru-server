#!/usr/bin/env bash
set -euo pipefail
scripts="$(cd "$(dirname "$0")" && pwd)"
stage="${1:-publish}"
case "$stage" in
  --bind-health|--check-health|publish) ;;
  *) exit 2 ;;
esac
compiler_dir="$(mktemp -d)"
trap 'rm -rf -- "$compiler_dir"' EXIT
if [[ "$stage" == --check-health ]]; then
  python3 "$scripts/v41_release_manifest.py" verify . --manifest "$RELEASE_MANIFEST"
elif [[ "$stage" == publish ]]; then
sha256sum -c "$OUTPUT_SHA_FILE"
sha256sum -c geoip_RU.srs.sha256sum geoip_PRIVATE.srs.sha256sum
python3 ../.github/scripts/build_v41_srs.py
sha256sum -c "$V41_BLOCKED_SHA"
sha256sum -c "$BLOCK_INPUTS_SHA"
python3 ../.github/scripts/bundle_v41_registry_inputs.py --block-inputs verify \
  "$INPUT_PROVENANCE" "$BLOCK_INPUTS_ARCHIVE"
python3 ../.github/scripts/v41_release_manifest.py verify . --manifest "$RELEASE_MANIFEST"
source ../.github/scripts/install_v41_rule_compilers.sh
install_v41_sing_box "$compiler_dir"
install_v41_mihomo "$compiler_dir"
python3 ../.github/scripts/build_v41_mrs.py --verify-only \
  --full "$V41_OUTPUT_FILE" --manifest "$V41_MANIFEST" --output . \
  --sing-box "$compiler_dir/sing-box" --mihomo "$compiler_dir/mihomo"
sha256sum -c "$REGISTRY_INPUTS_SHA"
python3 ../.github/scripts/bundle_v41_registry_inputs.py verify \
  "$INPUT_PROVENANCE" "$REGISTRY_INPUTS_ARCHIVE"
python3 ../.github/scripts/verify_v41_ipverse_archive.py \
  --provenance "$INPUT_PROVENANCE" --archive "$IPVERSE_BGP_ARCHIVE"
sha256sum -c "$UPSTREAM_INPUTS_SHA"
python3 ../.github/scripts/bundle_v41_registry_inputs.py \
  --upstream-catalog ../.github/data/v41-upstream-sources.json verify \
  "$INPUT_PROVENANCE" "$UPSTREAM_INPUTS_ARCHIVE"
python3 ../.github/scripts/validate_v41_telegram.py --geoip "$V41_OUTPUT_FILE" --official-feed "$TELEGRAM_OFFICIAL_INPUT"
grep -q '^PRE_PUBLICATION_V41_HARD_POLICY_GATE$' "$V41_QUALITY_REPORT"
grep -q '^GLOBAL_INFRASTRUCTURE_GUARD_GATE: PASS$' "$V41_QUALITY_REPORT"
python3 - "$RELEASE_MANIFEST" <<'PY'
import json, sys
if json.load(open(sys.argv[1]))["schema"] != 3:
    raise SystemExit("production publication requires the RIS-bound schema 3")
PY
fi
remote=origin
if [[ "$stage" != publish ]]; then remote="https://github.com/${GITHUB_REPOSITORY}.git"; fi
ref="$(git ls-remote --exit-code "$remote" refs/heads/release | cut -f1)"
[[ "$ref" =~ ^[0-9a-f]{40}$ ]]
tip="$ref"
# Resume may already have promoted this exact authenticated generation.
if [[ "$stage" == --check-health && -n "${PENDING_SHA:-}" ]]; then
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
if [[ "$stage" == publish ]]; then
python3 ../.github/scripts/validate_v41_block_feed_counts.py \
  --previous "$previous_block_stats" --candidate "$BLOCKED_STATS_INPUT" \
  --feeds "$BLOCKED_IP_RAW_INPUT" "$BLOCKED_IPRESOLVE_INPUT" "$BLOCKED_SUBNET_INPUT" \
  "${feed_provenance[@]}" --reviewed-sha256 "${REVIEWED_BLOCK_FEEDS_SHA:-}" | tee -a "$GITHUB_STEP_SUMMARY"
curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
  --connect-timeout 15 --max-time 90 --max-filesize 8388608 \
  "https://raw.githubusercontent.com/${GITHUB_REPOSITORY}/${ref}/geoip_RU.dat" -o "$RUNNER_TEMP/previous-geoip.dat"
curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
  --connect-timeout 15 --max-time 90 --max-filesize 256 \
  "https://raw.githubusercontent.com/${GITHUB_REPOSITORY}/${ref}/geoip_RU.dat.sha256sum" -o "$RUNNER_TEMP/previous-geoip.sha"
expected="$(awk 'NR==1 {print $1}' "$RUNNER_TEMP/previous-geoip.sha")"
[[ "$expected" =~ ^[0-9a-f]{64}$ ]]
printf '%s  %s\n' "$expected" "$RUNNER_TEMP/previous-geoip.dat" | sha256sum -c -
python3 ../.github/scripts/validate_v41_publication_bounds.py \
  --candidate "$V41_OUTPUT_FILE" --reference "$RUNNER_TEMP/previous-geoip.dat" \
  --reviewed-sha256 "$REVIEWED_SHA" | tee -a "$GITHUB_STEP_SUMMARY"
fi
for name in "$RU_PREFIX_INPUT" "$RIR_RUKZBY_PREFIX_INPUT" "$REGIONAL_ORIGIN_PREFIXES"; do
  curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --max-time 90 --max-filesize 67108864 \
    "https://raw.githubusercontent.com/${GITHUB_REPOSITORY}/${ref}/${name}" -o "$RUNNER_TEMP/previous-${name}"
done
if [[ "$stage" == publish ]]; then
python3 ../.github/scripts/validate_v41_priority_loss.py \
  --candidate-dat "$V41_OUTPUT_FILE" --priority-asns ../.github/data/v41-priority-asns.txt \
  --manifest "$V41_MANIFEST" --company-prefixes "$COMPANY_ASN_PREFIXES" \
  --previous-origins "$RUNNER_TEMP/previous-${RU_PREFIX_INPUT}" --candidate-origins "$RU_PREFIX_INPUT" \
  --previous-rir "$RUNNER_TEMP/previous-${RIR_RUKZBY_PREFIX_INPUT}" --candidate-rir "$RIR_RUKZBY_PREFIX_INPUT" \
  --reviewed-sha256 "$REVIEWED_SHA" --auto-covered-asn-loss | tee -a "$GITHUB_STEP_SUMMARY"
fi
previous_manifest="$RUNNER_TEMP/previous-source-health-manifest.json"
previous_release_manifest="$RUNNER_TEMP/previous-source-health-release-manifest.json"
previous_upstream="$RUNNER_TEMP/previous-source-health-upstream.tar.gz"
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
curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
  --connect-timeout 15 --max-time 90 --max-filesize 134217728 \
  "https://github.com/${GITHUB_REPOSITORY}/releases/download/${previous_tag}/v41-upstream-inputs.tar.gz" -o "$previous_upstream"
python3 - "$previous_release_manifest" "$previous_upstream" <<'PY'
import hashlib
import json
import sys
from pathlib import Path
spec = json.loads(Path(sys.argv[1]).read_bytes())["assets"]["v41-upstream-inputs.tar.gz"]
raw = Path(sys.argv[2]).read_bytes()
if len(raw) != spec["bytes"] or hashlib.sha256(raw).hexdigest() != spec["sha256"]:
    raise SystemExit("previous upstream archive does not match release manifest")
PY
python3 "$scripts"/bundle_v41_registry_inputs.py \
  --upstream-catalog "$scripts"/../data/v41-upstream-sources.json restore \
  "$previous_provenance" "$previous_upstream" "$compiler_dir/previous-upstream"
python3 "$scripts"/bundle_v41_registry_inputs.py \
  --upstream-catalog "$scripts"/../data/v41-upstream-sources.json restore \
  "$INPUT_PROVENANCE" "$UPSTREAM_INPUTS_ARCHIVE" "$compiler_dir/candidate-upstream"
raw_args=()
archives=(v41-block-inputs.tar.gz)
if [[ "$V42_PIPELINE_MODE" == v42 ]]; then
  archives+=(v41-registry-inputs.tar.gz as-ip-blocks.tar.gz v41-riswhois-inputs.tar.gz)
fi
for archive in "${archives[@]}"; do
    curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
      --connect-timeout 15 --max-time 90 --max-filesize 134217728 \
      "https://github.com/${GITHUB_REPOSITORY}/releases/download/${previous_tag}/${archive}" \
      -o "$compiler_dir/$archive"
done
python3 - "$previous_release_manifest" "$compiler_dir" "${archives[@]}" <<'PY'
import hashlib
import json
import sys
from pathlib import Path
assets = json.loads(Path(sys.argv[1]).read_bytes())["assets"]
for name in sys.argv[3:]:
    path = Path(sys.argv[2]) / name
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if path.stat().st_size != assets[name]["bytes"] or digest != assets[name]["sha256"]:
        raise SystemExit("previous mandatory source archive does not match release manifest")
PY
if [[ "$V42_PIPELINE_MODE" == v42 ]]; then
  python3 "$scripts"/bundle_v41_registry_inputs.py restore \
    "$previous_provenance" "$compiler_dir/v41-registry-inputs.tar.gz" "$compiler_dir/previous-registry"
  python3 "$scripts"/bundle_v41_registry_inputs.py restore \
    "$INPUT_PROVENANCE" "$REGISTRY_INPUTS_ARCHIVE" "$compiler_dir/candidate-registry"
  raw_args=(--previous-registry-root "$compiler_dir/previous-registry"
            --candidate-registry-root "$compiler_dir/candidate-registry"
            --previous-ipverse "$compiler_dir/as-ip-blocks.tar.gz"
            --candidate-ipverse "$IPVERSE_BGP_ARCHIVE"
            --previous-ris-bundle "$compiler_dir/v41-riswhois-inputs.tar.gz"
            --candidate-ris-bundle v41-riswhois-inputs.tar.gz)
fi
python3 "$scripts"/bundle_v41_registry_inputs.py --block-inputs restore \
    "$previous_provenance" "$compiler_dir/v41-block-inputs.tar.gz" "$compiler_dir/previous-block"
python3 "$scripts"/bundle_v41_registry_inputs.py --block-inputs restore \
    "$INPUT_PROVENANCE" "$BLOCK_INPUTS_ARCHIVE" "$compiler_dir/candidate-block"
raw_args+=(--previous-block-root "$compiler_dir/previous-block" --candidate-block-root "$compiler_dir/candidate-block")
if [[ "$stage" == --bind-health && "${GITHUB_EVENT_NAME:-}" == pull_request &&
      "${GITHUB_HEAD_REF:-}" == fix/v42-f043-role-aware-source-health && "$V42_PIPELINE_MODE" == v42 ]]; then
  PYTHONPATH="$scripts" python3 - "$compiler_dir" <<'PY'
import sys
from pathlib import Path
from test_v41_publication_candidate import live_inputs
live_inputs(Path(sys.argv[1]))
PY
fi
healthy_tag="$(python3 - "$previous_manifest" <<'PY'
import json, sys
from pathlib import Path
prior = json.loads(Path(sys.argv[1]).read_bytes()).get("source_health", {})
if prior.get("advisory_status") == "DEGRADED":
    print(prior["advisory_baselines"]["antifilter-ip.lst"]["last_healthy_snapshot"])
PY
)"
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
  raw_args+=(--check-health)
  candidate_tag="$(python3 - "$RELEASE_MANIFEST" "${SNAPSHOT_VERSION:-}" <<'PY'
import json, sys
from pathlib import Path
release = json.loads(Path(sys.argv[1]).read_bytes())
print(sys.argv[2] or "geoip-v41-snapshot-{}.{}".format(release["workflow_run"].split("/")[-1], release["run_attempt"]))
PY
)"
fi
raw_args+=(--candidate-tag "$candidate_tag" --previous-tag "$previous_tag" --predecessor-release-sha "$ref")
health_command=(python3)
if [[ "$V42_PIPELINE_MODE" == v42 && "${V42_SOURCE_HEALTH_ENGINE:-}" == go ]]; then
  builder="$compiler_dir/geoip-direct-ru-by-kz-v37-builder"
  (cd "$scripts/geoip-v37-builder" && GOTOOLCHAIN=local go build -mod=readonly -buildvcs=false -o "$builder" .)
  raw_args+=(--builder "$builder")
  health_command=(/usr/bin/time -f "Source Health $stage wall=%e s peak=%M KiB" python3)
fi
"${health_command[@]}" "$scripts"/validate_v41_source_health.py \
  --previous "$previous_provenance" --candidate "$INPUT_PROVENANCE" --manifest "$V41_MANIFEST" \
  --dat "$V41_OUTPUT_FILE" --previous-manifest "$previous_manifest" \
  --previous-release-manifest "$previous_release_manifest" \
  --previous-upstream-root "$compiler_dir/previous-upstream" \
  --candidate-upstream-root "$compiler_dir/candidate-upstream" \
  --previous-origins "$RUNNER_TEMP/previous-${REGIONAL_ORIGIN_PREFIXES}" --candidate-origins "$REGIONAL_ORIGIN_PREFIXES" \
  --previous-rir "$RUNNER_TEMP/previous-${RIR_RUKZBY_PREFIX_INPUT}" --candidate-rir "$RIR_RUKZBY_PREFIX_INPUT" \
  --previous-telegram "$compiler_dir/previous-upstream/telegram-official-cidrs.txt" \
  --candidate-telegram "$TELEGRAM_OFFICIAL_INPUT" "${raw_args[@]}" | tee -a "$GITHUB_STEP_SUMMARY"
[[ "$(git ls-remote --exit-code "$remote" refs/heads/release | cut -f1)" == "$tip" ]]
if [[ "$stage" == publish ]]; then
  printf 'PREVIOUS_RELEASE_SHA=%s\n' "$ref" >> "$GITHUB_ENV"
elif [[ "$stage" == --bind-health ]]; then
  printf 'policy_sha256=%s\n' "$(sha256sum "$V41_MANIFEST" | cut -d' ' -f1)" >> "$GITHUB_OUTPUT"
fi
echo "F-043-v2 $stage PASS predecessor=$ref"
