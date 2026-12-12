#!/usr/bin/env bash
# Common offline replay gate: historical modes are manual audit or the isolated PR 156 acceptance.
set -euo pipefail
audit_case="${1:-}"
candidate="${2:-}"
case "$audit_case:${GITHUB_EVENT_NAME:-}" in
  current:pull_request) ;;
  post70:workflow_dispatch|post72:workflow_dispatch|publication607:workflow_dispatch|retired-feeds:workflow_dispatch|go-extractor:workflow_dispatch|shadow-parity:workflow_dispatch|core-loo:workflow_dispatch|shared-infra:workflow_dispatch) ;;
  post70:pull_request|post72:pull_request|publication607:pull_request|retired-feeds:pull_request|go-extractor:pull_request|shadow-parity:pull_request|core-loo:pull_request|shared-infra:pull_request)
    if [[ "${GITHUB_REPOSITORY:-}" != SpeedeMiner/Geoip-ru-server ]] ||
      ! jq -e '.number == 156 and .pull_request.head.ref == "fix/v42-f013-f018-overrides-checks-cleanup" and .pull_request.base.ref == "main"' "${GITHUB_EVENT_PATH:-/dev/null}" >/dev/null 2>&1; then
      echo "::error::invalid replay case or trigger" >&2; exit 2
    fi
    ;;
  *) echo "::error::invalid replay case or trigger" >&2; exit 2 ;;
esac
if [[ ! -d "$candidate" ]]; then
  echo "::error::missing replay candidate directory" >&2
  exit 2
fi
mkdir -p "$RUNNER_TEMP/evidence" "$RUNNER_TEMP/v42-reports"
# Frozen comparisons must use the policy/code that actually produced the
# historical assertion. A modern registry cannot be evaluated at an earlier
# review_as_of, and a modern RIS bundle cannot authenticate an old ASN policy.
# Keep the mandatory current replay on the checked-out source, independently.
frozen_source=
frozen_mode=v42
case "$audit_case" in
  post70) frozen_source=8fd8c0eeaaa287e9b36748e9fb16271792eb5885; frozen_mode=legacy ;; # PR71
  post72) frozen_source=3787e83d14be02b07e1003b21b404fc7997c9f1e; frozen_mode=legacy ;; # PR73
  go-extractor) frozen_source=83f3edf9c896391a0027578ff62606c2cc031502; frozen_mode=legacy ;; # PR74
  shadow-parity) frozen_source=2f92932495c9d3b49b1a03d626f76b9b1bc82ffa; frozen_mode=legacy ;; # PR75
  core-loo) frozen_source=eca7cca7e70b1610dd6ec7e3e046e1c67e528cff ;; # PR76
  retired-feeds) frozen_source=f06aecd713690712bf020f1eb46ae1007d942a12 ;; # PR77
  shared-infra) frozen_source=c29676a825c0307c4c48436f3c3a483df50fa9e3 ;; # PR80
esac
current_mode="$V42_PIPELINE_MODE"
current_retention="$RETENTION_TABLE"
historical_root="$RUNNER_TEMP/f018-historical-source"
historical_tools="$RUNNER_TEMP/f018-historical-tools"
if [[ -n "$frozen_source" ]]; then
  git fetch --no-tags origin "$frozen_source"
  [[ "$(git --no-replace-objects rev-parse --verify "$frozen_source^{commit}")" == "$frozen_source" ]]
  mkdir "$historical_root" "$historical_tools"
  git --no-replace-objects archive "$frozen_source" .github | tar -x -C "$historical_root"
  # The historical and current compiler versions/checksums agree. Reuse only
  # those independently checked executables, never a modern Go builder.
  (cd "$RUNNER_TEMP/v41-offline-tools" && sha256sum -c SHA256SUMS)
  cp -- "$RUNNER_TEMP/v41-offline-tools/sing-box" "$RUNNER_TEMP/v41-offline-tools/mihomo" "$historical_tools/"
  (cd "$historical_root/.github/scripts/geoip-v37-builder" &&
    GOTOOLCHAIN=local go build -mod=readonly -buildvcs=false -o "$historical_tools/geoip-direct-ru-by-kz-v37-builder" .)
  (cd "$historical_tools" && sha256sum sing-box mihomo geoip-direct-ru-by-kz-v37-builder > SHA256SUMS)
  echo "HISTORICAL_POLICY_SOURCE: $audit_case $frozen_source mode=$frozen_mode"
fi
snapshots=(current)
if [[ "$audit_case" == publication607 ]]; then snapshots+=(publication607); fi
if [[ ( "$audit_case" == retired-feeds || "$audit_case" == shadow-parity || "$audit_case" == core-loo ) ]]; then
  "$RUNNER_TEMP/f018-pytest/bin/python" -m pytest .github/scripts/test_v42_*.py -p no:cacheprovider -q
  (cd "$historical_root/.github/scripts" && python3 -m unittest discover -v -p 'test_v42_*.py')
  (cd "$historical_root/.github/scripts/geoip-v37-builder" && GOTOOLCHAIN=local go test -c -mod=readonly -o "$RUNNER_TEMP/v42-reference" .)
  snapshots+=(post72)
fi
if [[ "$audit_case" == post70 || "$audit_case" == shadow-parity || "$audit_case" == core-loo ]]; then snapshots+=(post70); fi
if [[ "$audit_case" == post72 || "$audit_case" == go-extractor ]]; then snapshots+=(post72); fi
if [[ "$audit_case" == retired-feeds ]]; then snapshots+=(retired77); fi
if [[ "$audit_case" == shared-infra ]]; then snapshots+=(shared80); fi
for snapshot in "${snapshots[@]}"; do
inputs="$candidate"
restore="$RUNNER_TEMP/v41-full-offline"
if [[ "$snapshot" == post70 ]]; then
  git fetch --no-tags origin 00dc297fd065d48895c3e0bdf17c7c1fb1eb6434
  inputs="$RUNNER_TEMP/post70"
  restore="$RUNNER_TEMP/post70-replay"
  printf '%s  %s\n' c9ff9d5157b608afc9e05708e990deb0149787baec3223b847ad2139cf437e65 "$inputs/$RELEASE_MANIFEST" | sha256sum -c -
  [[ "$(jq -er .source_commit "$inputs/$RELEASE_MANIFEST")" == 00dc297fd065d48895c3e0bdf17c7c1fb1eb6434 ]]
fi
if [[ "$snapshot" == post72 ]]; then
  git fetch --no-tags origin ea06295e860da45735b3811ada6445478cf97fbb
  inputs="$RUNNER_TEMP/post72"
  restore="$RUNNER_TEMP/post72-replay"
  printf '%s  %s\n' 03870f3bf57da1387d8ae838e73cd83f6429944338fc4029bb53c81f92a2c6e3 "$inputs/$RELEASE_MANIFEST" | sha256sum -c -
fi
if [[ "$snapshot" == publication607 ]]; then
  git fetch --no-tags origin a7b5fd06868b6b9b391d9cf7318e743240df7211
  inputs="$RUNNER_TEMP/publication607"
  restore="$RUNNER_TEMP/publication607-replay"
  printf '%s  %s\n' 0d26d47d9f0ae23378bb34c71b3ec54d740fd63db8acc82e5849be05bb097a17 "$inputs/$RELEASE_MANIFEST" | sha256sum -c -
fi
if [[ "$snapshot" == retired77 || "$snapshot" == shared80 ]]; then
  inputs="$RUNNER_TEMP/$snapshot"
  restore="$RUNNER_TEMP/$snapshot-replay"
  case "$snapshot" in
    retired77) expected_manifest=b366d5153699a4d6e9288814fcc71e50d1c191b2630334d780d0751baecb31f9; expected_run=47696808314 ;;
    shared80) expected_manifest=61f13fad39965974cfe4e8ff35d408285212e3239cc440b7a77b8a2a39144122; expected_run=47815371800 ;;
  esac
  printf '%s  %s\n' "$expected_manifest" "$inputs/$RELEASE_MANIFEST" | sha256sum -c -
  [[ "$(jq -er .workflow_run "$inputs/$RELEASE_MANIFEST")" == "https://github.com/$GITHUB_REPOSITORY/actions/runs/$expected_run" ]]
  source_sha="$(jq -er .source_commit "$inputs/$RELEASE_MANIFEST")"
  [[ "$source_sha" =~ ^[0-9a-f]{40}$ ]]
  git fetch --no-tags origin "$source_sha"
  [[ "$(git --no-replace-objects rev-parse --verify "$source_sha^{commit}")" == "$source_sha" ]]
  [[ "$(git --no-replace-objects rev-parse "$source_sha^{tree}")" == "$(git --no-replace-objects rev-parse "$frozen_source^{tree}")" ]]
fi
manifest="$inputs/$RELEASE_MANIFEST"
manifest_sha="$(sha256sum "$manifest" | cut -d' ' -f1)"
python3 .github/scripts/verify_v41_snapshot_replay.py \
  --manifest "$manifest" --manifest-sha256 "$manifest_sha" \
  restore-inputs --inputs "$inputs" --source-repo . --output "$restore"
if [[ "$snapshot" == current || "$snapshot" == publication607 ]]; then
  cp -a .github "$restore/"
  export V42_PIPELINE_MODE="$current_mode" RETENTION_TABLE="$current_retention"
  export OFFLINE_TOOLS="$RUNNER_TEMP/v41-offline-tools"
else
  cp -a "$historical_root/.github" "$restore/"
  export V42_PIPELINE_MODE="$frozen_mode" RETENTION_TABLE=.github/data/v41-temporary-release-retention.tsv
  export OFFLINE_TOOLS="$historical_tools"
fi
python3 - "$restore" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, ".github/scripts")
from v41_riswhois import verify_bundle
p = Path(sys.argv[1])
verify_bundle(p / "v41-riswhois-inputs.tar.gz", p / "ris")
PY
export OFFLINE_RIS="$restore/ris"
V41_REVIEW_AS_OF="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["review_as_of"])' "$inputs/$V41_MANIFEST")"
export V41_REVIEW_AS_OF
(cd "$OFFLINE_TOOLS" && sha256sum -c SHA256SUMS)
# Pass only build inputs, not the runner's complete environment.
# NUL-delimited name=value records are data, never sourced as shell code.
replay_env="$(mktemp "$RUNNER_TEMP/v41-replay-env.XXXXXX")"
trap 'rm -f -- "$replay_env"' EXIT
replay_vars=(
  V42_PIPELINE_MODE NORMALIZED_DIR RETENTION_TABLE
  V41_ADVISORY_DUPES AFRINIC_STATS APNIC_STATS ARIN_STATS ASN_MANIFEST ASN_STATS BLOCKED_BASELINE_INPUT
  BLOCKED_CHECKSUMS_INPUT BLOCKED_COMMUNITY_INPUT BLOCKED_IPRESOLVE_INPUT
  BLOCKED_IPRESOLVE_ONLY_INPUT BLOCKED_IPSUM_INPUT BLOCKED_IP_EXACT_INPUT
  BLOCKED_IP_INPUT BLOCKED_IP_RAW_INPUT BLOCKED_IP_SHA_FILE BLOCKED_REFILTER_INPUT
  BLOCKED_REVIEW_INPUT BLOCKED_STATS_INPUT BLOCKED_SUBNET_INPUT BY_KZ_ASN_REGISTRY
  CATEGORY_AUDIT CATEGORY_FILE COMPANY_ASN_MANIFEST COMPANY_ASN_POLICY
  COMPANY_ASN_PREFIXES COMPANY_ASN_REGISTRY CORE_COMPANY_PREFIXES DAVOYAN_INPUT
  DIGNE_INPUT ESCAPINGWORM_OPERATOR_INPUT GLOBAL_BGP_PREFIX_INPUT GOLUKON_INPUT
  GRIMBIRD_INPUT HXEHEX_INPUT HXEHEX_IP_INPUT HYDRA_INPUT IANA_PRIVATE_PREFIX_INPUT
  IANA_REACHABLE_PREFIX_INPUT IANA_V4_CSV IANA_V6_CSV INPUT_PROVENANCE
  INPUT_PROVENANCE_SHA IPVERSE_BGP_ARCHIVE KIRILL_INPUT KY_SERVICES_INPUT
  KY_STANDARD_V4_INPUT KY_STANDARD_V6_INPUT LACNIC_STATS LOYALSOLDIER_BY_INPUT
  LOYALSOLDIER_PRIVATE_INPUT LOYALSOLDIER_RU_INPUT OFFLINE_RIS OFFLINE_TOOLS OUTPUT_FILE
  OUTPUT_SHA_FILE PROVENANCE_FILE QUALITY_REPORT REGIONAL_ORIGIN_PREFIXES RIPENCC_STATS
  RIR_PREFIX_INPUT RIR_RUKZBY_PREFIX_INPUT RIR_RUKZBY_STATS RIR_STATS RU_ASN_REGISTRY
  RU_PREFIX_INPUT SHARED_INFRASTRUCTURE_PREFIXES SOURCE_COUNTS SOURCE_FILE
  TELEGRAM_OFFICIAL_INPUT V2FLY_INPUT V38_PINNED_IPRESOLVE_INPUT V38_PINNED_IP_INPUT
  V38_PINNED_SUBNET_INPUT V41_BLOCKED_FILE V41_BLOCKED_PROVENANCE V41_BLOCKED_SHA
  V41_MANIFEST V41_METRICS V41_OUTPUT_FILE V41_PREFIX_PROVENANCE V41_QUALITY_REPORT
  V41_REVIEW_AS_OF W1ZARDZ_INPUT
  PATH
)
if [[ "$snapshot" == current && -n "${V42_HOLD_INPUTS:-}" ]]; then
  replay_vars+=(V42_HOLD_INPUTS)
fi
for name in "${replay_vars[@]}"; do
  printf '%s=%s\0' "$name" "${!name:?missing offline replay variable}" >> "$replay_env"
done
# sudo receives only command arguments; no SETENV permission needed.
# Root creates the namespace, then setpriv drops UID/GID before the
# environment file is read or any build code runs.
runner_uid="$(id -u)"
runner_gid="$(id -g)"
parent_netns="$(readlink /proc/self/ns/net)"
(
  cd "$restore"
  sudo unshare --net -- setpriv --reuid="$runner_uid" --regid="$runner_gid" --init-groups --no-new-privs -- \
    /usr/bin/env -i PATH=/usr/bin:/bin /bin/bash .github/scripts/replay_v41_offline.sh \
      "$replay_env" "$runner_uid" "$parent_netns"
)
if [[ "$snapshot" == post70 && ( "$audit_case" == shadow-parity || "$audit_case" == core-loo ) ]]; then
  # Additional cross-policy fixture. Check BOTH the historical release
  # and the v41 replay observed before v42 was invoked (run 47650062181).
  echo "::notice::post70 historical RU differs from current v41. Testing A/B on identical post70 inputs."
  (cd "$inputs" && sha256sum -c - <<'EOF'
b9ea6381ea61e286298aea76c10cb85a252ff0d20c49d6de3527be1353c107c4  geoip_PRIVATE.srs
17ca2e8246a3609d825cd5f611e76c9c039f75573f4d19238c83759fc96fd915  geoip_PRIVATE.srs.sha256sum
a1c07c703860cfd61a3c508938b3a454185f8743f4c747e03b966607f82db075  geoip_RU.dat
10d1b6d99864e49524c13dd0f596c6f6ccb59f076efbc2b4dfeab1a9fa463e57  geoip_RU.dat.sha256sum
0cc4bdc4b869b43200a304d151c6bbb3346dfa5ad365ee32e049c1c8248c8232  geoip_RU.mrs
9564c5aa3a0e779d04ba8ec25f95dcfacf8dd70d0044eafe17b3fcc2a2173c58  geoip_RU.mrs.sha256sum
378273b9afa825b335bb289b0425ddada63ed238d915af50d1b8f1d9ee70bfc9  geoip_RU.srs
bcff42b153de5e08e65b25e4a2244139148e55856f53c130cd2ecd224fdc6fe3  geoip_RU.srs.sha256sum
EOF
  )
  (cd "$restore" && sha256sum -c - <<'EOF'
b9ea6381ea61e286298aea76c10cb85a252ff0d20c49d6de3527be1353c107c4  geoip_PRIVATE.srs
17ca2e8246a3609d825cd5f611e76c9c039f75573f4d19238c83759fc96fd915  geoip_PRIVATE.srs.sha256sum
b13896b39fba830af4999e68a1a11eabe300c56abb52e433bb8630718c23dd77  geoip_RU.dat
44d75bc1a07276177835b46f99336a083c2070cec1aa75a8a75cb74c4271dea6  geoip_RU.dat.sha256sum
19376255b2307a38b02cbbac369db502d516a49353eb1fcf2b7b62fe0cc1688d  geoip_RU.mrs
4e049e07e24e6c64d2c135dcd9f03f3da8c71772e242ddbbcc80a7761a2bd459  geoip_RU.mrs.sha256sum
2c0bc0385f46c0c0b353ea824283b83fa8135a4791bfcc3ded40408e229a5a2e  geoip_RU.srs
b52e7bbbb99108f1a524506a8dd463bcd96e461ace198b360e8e1587f60435c6  geoip_RU.srs.sha256sum
EOF
  )
else
python3 .github/scripts/verify_v41_snapshot_replay.py \
  --manifest "$manifest" --manifest-sha256 "$manifest_sha" \
  compare-client --replay "$restore" | tee "$RUNNER_TEMP/v41-offline-replay-result.json"
if [[ "$snapshot" == post70 ]]; then
  cmp "$inputs/geoip_RU.dat" "$restore/geoip_RU.dat"
  (cd "$restore" && sha256sum geoip_RU.dat geoip_RU.srs geoip_PRIVATE.srs geoip_RU.mrs)
  python3 "$historical_root/.github/scripts/v41_ipv6_evidence.py" "$restore" "$restore/ris/riswhoisdump.IPv6.gz" "$RUNNER_TEMP/evidence/post70"
elif [[ "$snapshot" == post72 ]]; then
  for file in geoip_RU.dat geoip_RU.srs geoip_PRIVATE.srs geoip_RU.mrs; do
    cmp "$inputs/$file" "$restore/$file"
    cmp "$inputs/$file.sha256sum" "$restore/$file.sha256sum"
  done
  if [[ "$audit_case" == go-extractor ]]; then
    (cd "$historical_root/.github/scripts" && python3 -m unittest test_v42_normalized_inputs)
    (cd "$historical_root/.github/scripts/geoip-v37-builder" && GOTOOLCHAIN=local V42_FROZEN_DIR="$restore" go test -v -count=1 -run '^TestFrozenNormalized
  fi
  cp "$RUNNER_TEMP/v41-offline-replay-result.json" "$RUNNER_TEMP/evidence/post72-replay.json"
  echo "PINNED_PRODUCTION_458_ZERO_DIFF: PASS (4/4 client binaries, 8/8 hashes)" | tee -a "$GITHUB_STEP_SUMMARY"
elif [[ "$snapshot" == publication607 ]]; then
  for file in geoip_RU.dat geoip_RU.srs geoip_PRIVATE.srs geoip_RU.mrs; do
    cmp "$inputs/$file" "$restore/$file"
    cmp "$inputs/$file.sha256sum" "$restore/$file.sha256sum"
  done
  cp "$RUNNER_TEMP/v41-offline-replay-result.json" "$RUNNER_TEMP/evidence/publication607-replay.json"
  echo "PINNED_PRODUCTION_607_ZERO_DIFF: PASS (4/4 client binaries, 8/8 files)" | tee -a "$GITHUB_STEP_SUMMARY"
elif [[ "$snapshot" == current ]]; then
  cp "$RUNNER_TEMP/v41-offline-replay-result.json" "$RUNNER_TEMP/evidence/current-replay.json"
elif [[ "$snapshot" == retired77 ]]; then
  cp "$RUNNER_TEMP/v41-offline-replay-result.json" "$RUNNER_TEMP/evidence/retired77-replay.json"
elif [[ "$snapshot" == shared80 ]]; then
  cp "$RUNNER_TEMP/v41-offline-replay-result.json" "$RUNNER_TEMP/evidence/shared80-replay.json"
  {
    # Replay the exact prior production policy on the original PR80 retained inputs.
    old_source=95b6b8428019bfc306b0bd86ed070e7ef4abee1d
    old_restore="$RUNNER_TEMP/v42-shared-before"
    git fetch --no-tags origin "$old_source"
    python3 .github/scripts/verify_v41_snapshot_replay.py \
      --manifest "$manifest" --manifest-sha256 "$manifest_sha" \
      restore-inputs --inputs "$inputs" --source-repo . --output "$old_restore"
    [[ "$(git --no-replace-objects rev-parse --verify "$old_source^{commit}")" == "$old_source" ]]
    [[ "$(git --no-replace-objects rev-parse "$old_source:.github/scripts/geoip-v37-builder")" == "$(git --no-replace-objects rev-parse "$frozen_source:.github/scripts/geoip-v37-builder")" ]]
    git --no-replace-objects archive "$old_source" .github | tar -x -C "$old_restore"
    python3 - "$old_restore" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, ".github/scripts")
from v41_riswhois import verify_bundle
p = Path(sys.argv[1])
verify_bundle(p / "v41-riswhois-inputs.tar.gz", p / "ris")
PY
    old_env="$(mktemp "$RUNNER_TEMP/v41-replay-old-env.XXXXXX")"
    for name in "${replay_vars[@]}"; do
      value="${!name:?missing offline replay variable}"
      if [[ "$name" == OFFLINE_RIS ]]; then value="$old_restore/ris"; fi
      printf '%s=%s\0' "$name" "$value" >> "$old_env"
    done
    (
      cd "$old_restore"
      sudo unshare --net -- setpriv --reuid="$runner_uid" --regid="$runner_gid" --init-groups --no-new-privs -- \
        /usr/bin/env -i PATH=/usr/bin:/bin /bin/bash .github/scripts/replay_v41_offline.sh \
          "$old_env" "$runner_uid" "$parent_netns"
    )
    rm -f -- "$old_env"
    python3 "$historical_root/.github/scripts/audit_v42_shared_infra.py" "$old_restore" "$restore" "$RUNNER_TEMP/evidence/shared-infra-ab"
    cat "$RUNNER_TEMP/evidence/shared-infra-ab/summary.json" >> "$GITHUB_STEP_SUMMARY"
  }
fi
fi
if [[ ( "$audit_case" == retired-feeds || "$audit_case" == shadow-parity || "$audit_case" == core-loo ) && ( "$snapshot" == post70 || "$snapshot" == post72 || "$snapshot" == retired77 ) ]]; then
  (
    cd "$restore"
    if [[ "$snapshot" == retired77 ]]; then
      cp "$RUNNER_TEMP/legacy-only/"* .
      cat reference.tsv >> "$INPUT_PROVENANCE"
    fi
    shadow_snapshot="$snapshot"
    if [[ "$snapshot" == retired77 ]]; then shadow_snapshot=current; fi
    sudo unshare --net -- setpriv --reuid="$runner_uid" --regid="$runner_gid" --init-groups --no-new-privs -- \
      /usr/bin/env -i PATH=/usr/bin:/bin python3 -u .github/scripts/v42_shadow_parity.py \
      "$replay_env" "$parent_netns" "$RUNNER_TEMP/v42-reports/$shadow_snapshot" "$RUNNER_TEMP/v42-reference" "$shadow_snapshot"
  )
fi
rm -f -- "$replay_env"
done
cp "$RUNNER_TEMP/evidence/current-replay.json" "$RUNNER_TEMP/v41-offline-replay-result.json"
echo 'FULL_OFFLINE_SNAPSHOT_REPLAY: PASS' >> "$GITHUB_STEP_SUMMARY"
 .)
  fi
  cp "$RUNNER_TEMP/v41-offline-replay-result.json" "$RUNNER_TEMP/evidence/post72-replay.json"
  echo "PINNED_PRODUCTION_458_ZERO_DIFF: PASS (4/4 client binaries, 8/8 hashes)" | tee -a "$GITHUB_STEP_SUMMARY"
elif [[ "$snapshot" == publication607 ]]; then
  for file in geoip_RU.dat geoip_RU.srs geoip_PRIVATE.srs geoip_RU.mrs; do
    cmp "$inputs/$file" "$restore/$file"
    cmp "$inputs/$file.sha256sum" "$restore/$file.sha256sum"
  done
  cp "$RUNNER_TEMP/v41-offline-replay-result.json" "$RUNNER_TEMP/evidence/publication607-replay.json"
  echo "PINNED_PRODUCTION_607_ZERO_DIFF: PASS (4/4 client binaries, 8/8 files)" | tee -a "$GITHUB_STEP_SUMMARY"
else
  cp "$RUNNER_TEMP/v41-offline-replay-result.json" "$RUNNER_TEMP/evidence/current-replay.json"
  if [[ "$audit_case" == shared-infra ]]; then
    # Replay the exact prior production policy on the original PR80 retained inputs.
    old_source=95b6b8428019bfc306b0bd86ed070e7ef4abee1d
    old_restore="$RUNNER_TEMP/v42-shared-before"
    git fetch --no-tags origin "$old_source"
    python3 .github/scripts/verify_v41_snapshot_replay.py \
      --manifest "$manifest" --manifest-sha256 "$manifest_sha" \
      restore-inputs --inputs "$inputs" --source-repo . --output "$old_restore"
    git archive "$old_source" .github | tar -x -C "$old_restore"
    (
      cd "$old_restore"
      sudo unshare --net -- setpriv --reuid="$runner_uid" --regid="$runner_gid" --init-groups --no-new-privs -- \
        /usr/bin/env -i PATH=/usr/bin:/bin /bin/bash .github/scripts/replay_v41_offline.sh \
          "$replay_env" "$runner_uid" "$parent_netns"
    )
    python3 .github/scripts/audit_v42_shared_infra.py "$old_restore" "$restore" "$RUNNER_TEMP/evidence/shared-infra-ab"
    cat "$RUNNER_TEMP/evidence/shared-infra-ab/summary.json" >> "$GITHUB_STEP_SUMMARY"
  fi
fi
fi
if [[ ( "$audit_case" == retired-feeds || "$audit_case" == shadow-parity || "$audit_case" == core-loo ) && ( "$snapshot" != current || "$audit_case" == retired-feeds ) ]]; then
  (
    cd "$restore"
    if [[ "$snapshot" == current ]]; then
      cp "$RUNNER_TEMP/legacy-only/"* .
      cat reference.tsv >> "$INPUT_PROVENANCE"
    fi
    sudo unshare --net -- setpriv --reuid="$runner_uid" --regid="$runner_gid" --init-groups --no-new-privs -- \
      /usr/bin/env -i PATH=/usr/bin:/bin python3 -u .github/scripts/v42_shadow_parity.py \
      "$replay_env" "$parent_netns" "$RUNNER_TEMP/v42-reports/$snapshot" "$RUNNER_TEMP/v42-reference" "$snapshot"
  )
fi
rm -f -- "$replay_env"
done
cp "$RUNNER_TEMP/evidence/current-replay.json" "$RUNNER_TEMP/v41-offline-replay-result.json"
echo 'FULL_OFFLINE_SNAPSHOT_REPLAY: PASS' >> "$GITHUB_STEP_SUMMARY"
