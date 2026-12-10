#!/usr/bin/env bash
# Executed in a network namespace on the Actions runner. All raw inputs were
# restored and verified before invoking this script. No download or Git calls.
set -euo pipefail
# The caller passes an explicit data file, not sudo-preserved environment.
if [[ $# -ne 3 || ! -f "$1" || ! -r "$1" ]]; then
  echo "Usage: replay_v41_offline.sh ENV_FILE RUNNER_UID PARENT_NETNS" >&2
  exit 2
fi
env_file="$1"
expected_uid="$2"
parent_netns="$3"
actual_uid="$(id -u)"
actual_netns="$(readlink /proc/self/ns/net)"
if [[ "$actual_uid" == 0 || "$actual_uid" != "$expected_uid" || -z "$parent_netns" || "$actual_netns" == "$parent_netns" ]]; then
  echo "ERROR: offline replay requires the original non-root UID and a separate network namespace" >&2
  exit 1
fi
while IFS= read -r -d '' entry; do
  if [[ ! "$entry" =~ ^[A-Z][A-Z0-9_]*= ]]; then
    echo "ERROR: malformed replay environment record" >&2
    exit 2
  fi
  export "${entry?}"
done < "$env_file"
unset entry env_file
: "${OFFLINE_TOOLS:?}" "${OFFLINE_RIS:?}" "${V41_REVIEW_AS_OF:?}"
echo "OFFLINE_REPLAY_ISOLATION: PASS uid=$actual_uid netns=$actual_netns"
V41_REVIEW_AS_OF="$(python3 -c 'from datetime import date; import sys; d = date.fromisoformat(sys.argv[1]); sys.exit("expected YYYY-MM-DD") if d.isoformat() != sys.argv[1] else print(d.isoformat())' "$V41_REVIEW_AS_OF")"
export V41_REVIEW_AS_OF
rir_reference_utc="$V41_REVIEW_AS_OF"
cp .github/data/geoip_RU_company_asns.tsv "$COMPANY_ASN_REGISTRY"
cp .github/data/geoip_RU_company_asn_policy.tsv "$COMPANY_ASN_POLICY"
sha256sum "$COMPANY_ASN_REGISTRY" "$COMPANY_ASN_POLICY" > geoip_RU_company_asn_registry.sha256sum
sha256sum "$INPUT_PROVENANCE" > "$INPUT_PROVENANCE_SHA"

python3 .github/scripts/build_v41_rir_legacy_inventory.py "$AFRINIC_STATS" "$APNIC_STATS" "$ARIN_STATS" \
  "$LACNIC_STATS" "$RIPENCC_STATS" "$RU_ASN_REGISTRY" \
  "$RIR_PREFIX_INPUT" "$RIR_STATS" "$BY_KZ_ASN_REGISTRY" --as-of "$rir_reference_utc"

# v41 separately inventories the full RU+BY+KZ public address-resource
# set. Registration is DIRECT evidence here, not a physical-geolocation claim.
python3 .github/scripts/build_rir_rukzby_prefixes.py \
  --afrinic "$AFRINIC_STATS" --apnic "$APNIC_STATS" --arin "$ARIN_STATS" \
  --lacnic "$LACNIC_STATS" --ripencc "$RIPENCC_STATS" \
  --output "$RIR_RUKZBY_PREFIX_INPUT" --stats "$RIR_RUKZBY_STATS" --as-of "$rir_reference_utc"

# Convert the official IANA registries into exact non-globally-reachable
# prefixes and explicit globally-reachable exceptions.
python3 .github/scripts/build_v41_iana_special_prefixes.py "$IANA_V4_CSV" "$IANA_V6_CSV" \
  "$IANA_PRIVATE_PREFIX_INPUT" "$IANA_REACHABLE_PREFIX_INPUT"
set -euo pipefail


python3 .github/scripts/extract_ru_asn_prefixes_v41.py --self-test "$COMPANY_ASN_REGISTRY" "$BY_KZ_ASN_REGISTRY"
python3 .github/scripts/extract_ru_asn_prefixes_v41.py "$IPVERSE_BGP_ARCHIVE" "$RU_ASN_REGISTRY" "$BY_KZ_ASN_REGISTRY" \
  "$COMPANY_ASN_REGISTRY" "$RU_PREFIX_INPUT" "$GLOBAL_BGP_PREFIX_INPUT" \
  "$ASN_MANIFEST" "$COMPANY_ASN_MANIFEST" "$ASN_STATS"
python3 .github/scripts/build_company_asn_prefix_classes_v41.py \
  --selected-prefixes "$RU_PREFIX_INPUT" \
  --company-asns "$COMPANY_ASN_REGISTRY" \
  --policy "$COMPANY_ASN_POLICY" \
  --output "$COMPANY_ASN_PREFIXES" \
  --core-output "$CORE_COMPANY_PREFIXES" \
  --shared-output "$SHARED_INFRASTRUCTURE_PREFIXES"
# Preserve the published sidecar filename while adding BY/KZ RIR origins.
python3 .github/scripts/build_company_asn_prefixes.py \
  --selected-prefixes "$RU_PREFIX_INPUT" \
  --company-asns "$COMPANY_ASN_REGISTRY" \
  --rir-ru-asns "$RU_ASN_REGISTRY" \
  --rir-by-kz-asns "$BY_KZ_ASN_REGISTRY" \
  --output "$REGIONAL_ORIGIN_PREFIXES"
for file in "$RU_PREFIX_INPUT" "$GLOBAL_BGP_PREFIX_INPUT" "$ASN_MANIFEST" "$COMPANY_ASN_MANIFEST" "$COMPANY_ASN_PREFIXES" "$CORE_COMPANY_PREFIXES" "$SHARED_INFRASTRUCTURE_PREFIXES" "$COMPANY_ASN_POLICY" "$REGIONAL_ORIGIN_PREFIXES" "$ASN_STATS" "$BY_KZ_ASN_REGISTRY"; do
  test -s "$file" || { echo "::error::Missing BGP artifact: $file"; exit 1; }
done
set -euo pipefail
python3 .github/scripts/prepare_blocked_sources_v41.py \
  --ip-list "$BLOCKED_IP_RAW_INPUT" \
  --confirmed-ip-records .github/data/v41-reviewed-rkn-ip-records.tsv \
  --ipresolve "$BLOCKED_IPRESOLVE_INPUT" \
  --baseline "$BLOCKED_BASELINE_INPUT" \
  --historical-ip-list "$V38_PINNED_IP_INPUT" \
  --historical-ipresolve "$V38_PINNED_IPRESOLVE_INPUT" \
  --historical-subnet "$V38_PINNED_SUBNET_INPUT" \
  --subnet "$BLOCKED_SUBNET_INPUT" \
  --community "$BLOCKED_COMMUNITY_INPUT" \
  --refilter "$BLOCKED_REFILTER_INPUT" \
  --approved "$BLOCKED_IP_INPUT" \
  --exact-approved "$BLOCKED_IP_EXACT_INPUT" \
  --resolved-approved "$BLOCKED_IPRESOLVE_ONLY_INPUT" \
  --review "$BLOCKED_REVIEW_INPUT" \
  --stats "$BLOCKED_STATS_INPUT" \
  --checksums "$BLOCKED_CHECKSUMS_INPUT"
legacy_files=()
case "$V42_PIPELINE_MODE" in
v42)
  "$OFFLINE_TOOLS/geoip-direct-ru-by-kz-v37-builder" extract . "$NORMALIZED_DIR"
  python3 .github/scripts/v42_reports.py
  printf 'Normalized v42 input audit\n' > "$QUALITY_REPORT"
  ;;
legacy)
  legacy_files=("$OUTPUT_FILE" "$PROVENANCE_FILE" "$KY_STANDARD_V4_INPUT" "$KY_STANDARD_V6_INPUT" "$KY_SERVICES_INPUT" "$HXEHEX_IP_INPUT" "$ESCAPINGWORM_OPERATOR_INPUT")
"$OFFLINE_TOOLS/geoip-direct-ru-by-kz-v37-builder" \
  "$HYDRA_INPUT" \
  "$GRIMBIRD_INPUT" \
  "$DIGNE_INPUT" \
  "$DAVOYAN_INPUT" \
  "$KIRILL_INPUT" \
  "$GOLUKON_INPUT" \
  "$V2FLY_INPUT" \
  "$LOYALSOLDIER_RU_INPUT" \
  "$LOYALSOLDIER_PRIVATE_INPUT" \
  "$HXEHEX_INPUT" \
  "$W1ZARDZ_INPUT" \
  "$RU_PREFIX_INPUT" \
  "$RIR_PREFIX_INPUT" \
  "$GLOBAL_BGP_PREFIX_INPUT" \
  "$IANA_PRIVATE_PREFIX_INPUT" \
  "$IANA_REACHABLE_PREFIX_INPUT" \
  "$OUTPUT_FILE" \
  "$CATEGORY_FILE" \
  "$SOURCE_FILE" \
  "$SOURCE_COUNTS" \
  "$CATEGORY_AUDIT" \
  "$QUALITY_REPORT" \
  "$PROVENANCE_FILE" \
  "$LOYALSOLDIER_BY_INPUT" \
  "$BLOCKED_IP_INPUT"
  ;;
*) exit 2 ;;
esac

# The ASN extractor produces the measured allowlist statistics and per-countryCode
# audit. Include them in the quality report itself (not only as a separate artifact),
# so the quality gate and the published report describe the same company-ASN policy.
{
  printf '\n=== CURATED RUSSIAN-COMPANY ASN ALLOWLIST ===\n'
  printf 'Selection source: curated Russian-company ASN allowlist from %s.\n' "$COMPANY_ASN_REGISTRY"
  if [[ "$V42_PIPELINE_MODE" == v42 ]]; then
    printf 'Inclusion policy: CORE_CORPORATE and LOCAL_CLOUD retain admission; ordinary SHARED_INFRA is classification-only.\n'
  else
    printf 'Inclusion policy: prefixes originated by allowlisted company ASNs are included regardless of ipverse countryCode.\n'
  fi
  printf 'Country metadata policy: ipverse countryCode is audit-only and is never an inclusion filter for allowlisted company-ASN origins.\n'
  printf 'Per-ASN evidence and prefix counts: %s\n\n' "$COMPANY_ASN_MANIFEST"
  cat "$ASN_STATS"
  printf '\n=== BLOCKED SOURCE INGESTION AUDIT ===\n'
  printf 'Approved exclusions: %s\n' "$BLOCKED_IP_INPUT"
  printf 'Review-only candidates (never carved): %s\n' "$BLOCKED_REVIEW_INPUT"
  printf 'Source counters: %s\n' "$BLOCKED_STATS_INPUT"
  cat "$BLOCKED_STATS_INPUT"
  printf '\nSource snapshots and normalized checksum manifest: %s\n' "$BLOCKED_CHECKSUMS_INPUT"
  cat "$BLOCKED_CHECKSUMS_INPUT"
  printf '\nApproved blocked-prefix SHA256: '
  sha256sum "$BLOCKED_IP_INPUT" | awk '{print $1}'
} >> "$QUALITY_REPORT"
sha256sum "$BLOCKED_IP_INPUT" > "$BLOCKED_IP_SHA_FILE"

# Assemble v41 from the v37 trusted base plus regional RIR resources and
# named service-direct routes, then apply only the already approved exact/bounded RKN set.
python3 .github/scripts/build_v42_policy.py \
  --global-guard-root . --ris-dir "$OFFLINE_RIS" \
  --base "$OUTPUT_FILE" \
  --input-provenance "$INPUT_PROVENANCE" \
  --hydra "$HYDRA_INPUT" \
  --telegram-feed "$TELEGRAM_OFFICIAL_INPUT" \
  --rir "$RIR_RUKZBY_PREFIX_INPUT" \
  --kyoresuas-v4 "$KY_STANDARD_V4_INPUT" \
  --kyoresuas-v6 "$KY_STANDARD_V6_INPUT" \
  --kyoresuas-services "$KY_SERVICES_INPUT" \
  --w1zardz "$W1ZARDZ_INPUT" \
  --hxehex-ip "$HXEHEX_IP_INPUT" \
  --escapingworm "$ESCAPINGWORM_OPERATOR_INPUT" \
  --blocked-base "$BLOCKED_IP_INPUT" \
  --blocked-exact "$BLOCKED_IP_EXACT_INPUT" \
  --blocked-resolved "$BLOCKED_IPRESOLVE_ONLY_INPUT" \
  --company-prefixes "$COMPANY_ASN_PREFIXES" \
  --core-company-prefixes "$CORE_COMPANY_PREFIXES" \
  --shared-infrastructure-prefixes "$SHARED_INFRASTRUCTURE_PREFIXES" \
  --regional-origin-prefixes "$REGIONAL_ORIGIN_PREFIXES" \
  --regional-admission-exclusions .github/data/v41-regional-admission-exclusions.tsv \
  --reviewed-ipv6-admission-exclusions .github/data/v41-reviewed-ipv6-admission-exclusions.tsv \
  --reviewed-operator-prefixes .github/data/v41-reviewed-operator-prefixes.tsv \
  --temporary-retention "$RETENTION_TABLE" \
  --ipsum "$BLOCKED_IPSUM_INPUT" \
  --output "$V41_OUTPUT_FILE" \
  --categories "$CATEGORY_FILE" \
  --quality "$V41_QUALITY_REPORT" \
  --metrics "$V41_METRICS" \
  --prefix-provenance "$V41_PREFIX_PROVENANCE" \
  --blocked-provenance "$V41_BLOCKED_PROVENANCE" \
  --blocked-output "$V41_BLOCKED_FILE" \
  --manifest "$V41_MANIFEST"

test -s "$V41_OUTPUT_FILE" || { echo "::error::v41 GeoIP protobuf was not created: $V41_OUTPUT_FILE"; exit 1; }
rm -f "$OUTPUT_SHA_FILE" "$V41_BLOCKED_SHA"
sha256sum "$V41_OUTPUT_FILE" > "$OUTPUT_SHA_FILE"
sha256sum "$V41_BLOCKED_FILE" > "$V41_BLOCKED_SHA"
sha256sum -c "$OUTPUT_SHA_FILE"
sha256sum -c "$V41_BLOCKED_SHA"

for file in "${legacy_files[@]}" "$V41_OUTPUT_FILE" "$OUTPUT_SHA_FILE" "$V41_BLOCKED_SHA" "$BLOCKED_IP_SHA_FILE" "$CATEGORY_FILE" "$SOURCE_FILE" "$SOURCE_COUNTS" "$CATEGORY_AUDIT" "$QUALITY_REPORT" "$V41_QUALITY_REPORT" "$V41_METRICS" "$V41_PREFIX_PROVENANCE" "$V41_BLOCKED_PROVENANCE" "$V41_BLOCKED_FILE" "$V41_MANIFEST" "$ASN_MANIFEST" "$COMPANY_ASN_MANIFEST" "$COMPANY_ASN_PREFIXES" "$CORE_COMPANY_PREFIXES" "$SHARED_INFRASTRUCTURE_PREFIXES" "$COMPANY_ASN_POLICY" "$ASN_STATS" "$BY_KZ_ASN_REGISTRY" "$BLOCKED_IP_INPUT" "$BLOCKED_IP_EXACT_INPUT" "$BLOCKED_IPRESOLVE_ONLY_INPUT" "$BLOCKED_IPSUM_INPUT" "$BLOCKED_REVIEW_INPUT" "$BLOCKED_STATS_INPUT" "$BLOCKED_CHECKSUMS_INPUT" "$BLOCKED_IP_RAW_INPUT" "$BLOCKED_IPRESOLVE_INPUT" "$BLOCKED_SUBNET_INPUT" "$INPUT_PROVENANCE" "$INPUT_PROVENANCE_SHA" "$HYDRA_INPUT" "$RIR_RUKZBY_PREFIX_INPUT" "$RIR_RUKZBY_STATS"; do
  test -s "$file" || { echo "::error::Missing or empty v41 build artifact: $file"; exit 1; }
done
python3 .github/scripts/build_v41_srs.py --sing-box "$OFFLINE_TOOLS/sing-box"
python3 .github/scripts/build_v41_mrs.py --mihomo "$OFFLINE_TOOLS/mihomo" \
  --sing-box "$OFFLINE_TOOLS/sing-box" --output .
sha256sum -c "$OUTPUT_SHA_FILE" geoip_RU.srs.sha256sum geoip_PRIVATE.srs.sha256sum geoip_RU.mrs.sha256sum
