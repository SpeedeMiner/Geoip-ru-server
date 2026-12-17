#!/usr/bin/env bash
set -euo pipefail

# Select the block acquisition contract independently of the DAT catalog.
# Historical generations retain their original fetch and provenance order.
block_source_profile="${V42_BLOCK_SOURCE_PROFILE:-historical}"
case "$block_source_profile" in
  historical|core) ;;
  *) echo "::error::Unknown block source profile: $block_source_profile"; exit 1 ;;
esac

upstream_source_profile="${V42_UPSTREAM_SOURCE_PROFILE:-historical}"
case "$upstream_source_profile" in
  historical) ;;
  core)
    [[ "${V42_PIPELINE_MODE:-legacy}" == v42 && "$block_source_profile" == core ]] || {
      echo "::error::Core upstream requires v42 and Core blocks"; exit 1;
    } ;;
  *) echo "::error::Unknown upstream source profile: $upstream_source_profile"; exit 1 ;;
esac

scripts_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
geoip_ctl="${GEOIP_CTL:-}"
ctl_tmp=""
if [[ -z "$geoip_ctl" || ! -x "$geoip_ctl" ]]; then
  ctl_tmp="$(mktemp -d)"
  trap 'rm -rf -- "$ctl_tmp"' EXIT
  geoip_ctl="$ctl_tmp/geoip-ctl"
  (cd "$scripts_dir/../.." && GOTOOLCHAIN=local go build -mod=readonly -buildvcs=false -o "$geoip_ctl" ./cmd/geoip-ctl)
fi

# Versioned source data is reviewed in Git rather than duplicated inside YAML.
cp .github/data/geoip_RU_company_asns.tsv "$COMPANY_ASN_REGISTRY"
cp .github/data/geoip_RU_company_asn_policy.tsv "$COMPANY_ASN_POLICY"
test -s "$COMPANY_ASN_REGISTRY"
test -s "$COMPANY_ASN_POLICY"
echo "Company ASN registry entries: $(grep -c '^AS' "$COMPANY_ASN_REGISTRY")"
echo "CORE/SHARED policy rows: $(grep -c '^AS' "$COMPANY_ASN_POLICY")"
sha256sum "$COMPANY_ASN_REGISTRY" "$COMPANY_ASN_POLICY" > geoip_RU_company_asn_registry.sha256sum

# Record the exact mirror selected by the build and the bytes consumed.
# This is per-run provenance, not a claim that mutable upstream refs are immutable.
printf 'SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n' > "$INPUT_PROVENANCE"

record_source_download() {
  local label="$1" output="$2" url="$3" status="$4"
  local digest="-" bytes="0"
  if [[ "$status" == "downloaded" ]]; then
    digest="$(sha256sum "$output" | awk '{print $1}')" || return 1
    bytes="$(wc -c < "$output" | tr -d ' ')" || return 1
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$label" "$(basename "$output")" "$url" "$digest" "$bytes" "$status" >> "$INPUT_PROVENANCE"
}

download_file() {
  local label="$1"
  local output="$2"
  shift 2
  local tmp="${output}.part"
  local url
  local -a check_args=()
  case "$label" in
    "AFRINIC DELEGATED STATS") check_args=(--registry afrinic) ;;
    "APNIC DELEGATED STATS") check_args=(--registry apnic) ;;
    "ARIN DELEGATED STATS") check_args=(--registry arin) ;;
    "LACNIC DELEGATED STATS") check_args=(--registry lacnic) ;;
    "RIPE NCC DELEGATED STATS") check_args=(--registry ripencc) ;;
    "ANTIFILTER EXACT BLOCKED IP LIST") check_args=(--antifilter ip) ;;
    "ANTIFILTER SUBNET LIST") check_args=(--antifilter subnet) ;;
    "IANA IPV4 SPECIAL REGISTRY") check_args=(--iana 4) ;;
    "IANA IPV6 SPECIAL REGISTRY") check_args=(--iana 6) ;;
    "TELEGRAM OFFICIAL CIDRS") check_args=(--telegram) ;;
    "IPVERSE ASN/BGP ARCHIVE") check_args=(--ipverse) ;;
    "PINNED V38 APPROVED BLOCKED BASELINE") check_args=(--sha256 df909b12b985b23080075821cedc5e2f73b7b1f89abcd9950293b400ce1e4a5d) ;;
    "PINNED V38 EXACT IP SOURCE") check_args=(--sha256 c9c0656d0188f4afa740d71332b618d42b5606ab27e7561790f47b588781d1cb) ;;
    "PINNED V38 RESOLVER SOURCE") check_args=(--sha256 8d8d11605a299da96006df6303a90b08b4ae25d35c1d1a199708cb83f84cdf44) ;;
    "PINNED V38 SUBNET SOURCE") check_args=(--sha256 2554552742bc0da516a321db66b36fa6cece28c4b3c64b66ff6d12320b33bdb6) ;;
  esac
  rm -f "$tmp"

  for url in "$@"; do
    echo "::group::${label}"
    echo "Trying: ${url}"
    if curl --fail --location --silent --show-error \
      --proto "=https" --proto-redir "=https" --max-filesize 67108864 \
      --connect-timeout 20 --max-time 180 \
      --retry 4 --retry-all-errors --retry-delay 3 --retry-max-time 240 \
      --output "$tmp" "$url"; then
      if [[ -s "$tmp" ]] && "$geoip_ctl" validate download "$tmp" "${check_args[@]}" --as-of "$rir_reference_utc"; then
        if ! mv -T -- "$tmp" "$output" || ! record_source_download "$label" "$output" "$url" "downloaded"; then
          rm -f -- "$tmp"
          echo "::endgroup::"
          return 1
        fi
        echo "Downloaded ${label}: $(wc -c < "$output") bytes"
        echo "::endgroup::"
        return 0
      fi
      echo "Empty or invalid response from ${url}"
    else
      echo "Download failed from ${url}"
    fi
    rm -f "$tmp"
    echo "Trying next mirror..."
    echo "::endgroup::"
  done

  echo "::error::Unable to download required source: ${label}"
  return 1
}

download_optional_file() {
  local label="$1" output="$2" url="$3" tmp="${2}.part" status="${4:-unavailable}"
  rm -f "$tmp"
  if curl --fail --location --silent --show-error --proto "=https" --proto-redir "=https" --max-filesize 67108864 --connect-timeout 20 --max-time 180 \
       --retry 2 --retry-all-errors --retry-delay 2 --output "$tmp" "$url" && [[ -s "$tmp" ]]; then
    mv "$tmp" "$output"
    record_source_download "$label" "$output" "$url" "downloaded"
    echo "Downloaded optional ${label}: $(wc -c < "$output") bytes"
  else
    rm -f "$tmp"
    printf '# Optional source unavailable during this build: %s\n' "$url" > "$output"
    record_source_download "$label" "$output" "$url" "$status"
    echo "::warning::Optional source unavailable: ${label}; input provenance status=${status}."
  fi
}

# Pin one UTC date for mirrors and both registry inventories.
rir_reference_utc="$(date -u +%F)"
if [[ -n "${GITHUB_ENV:-}" ]]; then
  printf 'V41_REVIEW_AS_OF=%s\n' "$rir_reference_utc" >> "$GITHUB_ENV"
fi

# Resolve each publisher once per run, verify the fetched bytes and record the exact refs.
#
# Independent downloads run concurrently (at most V41_DOWNLOAD_WORKERS, default 8).
# Every job keeps the exact retry/timeout/mirror/validation behaviour of the
# sequential helpers above. Each job writes provenance rows to its own file, and the
# rows are merged into INPUT_PROVENANCE strictly in the original queue order only
# after all jobs have finished, so the provenance file is byte-for-byte what the
# sequential implementation produced. Any failed required download fails the script.
V41_JOB_CMDS=()
V41_JOB_PHASE=()

v41_queue() {
  V41_JOB_CMDS+=("$(printf '%q ' "$@")")
  V41_JOB_PHASE+=(1)
}

# Jobs that depend on the result of a phase-1 job. They keep their queue slot.
v41_queue_late() {
  V41_JOB_CMDS+=("$(printf '%q ' "$@")")
  V41_JOB_PHASE+=(2)
}

v41_run_phase() {
  local phase="$1" stage="$2" limit="${V41_DOWNLOAD_WORKERS:-8}" i
  if [[ ! "$limit" =~ ^[1-9][0-9]*$ || limit -le 0 ]]; then
    echo "::error::V41_DOWNLOAD_WORKERS must be a positive integer"
    return 1
  fi
  for i in "${!V41_JOB_CMDS[@]}"; do
    [[ "${V41_JOB_PHASE[$i]}" == "$phase" ]] || continue
    while (( $(jobs -rp | wc -l) >= limit )); do wait -n || true; done
    (
      # set -e stays active here; the EXIT trap records the real exit status.
      trap 'echo "$?" > "$stage/$i.rc"' EXIT
      INPUT_PROVENANCE="$stage/$i.tsv"
      : > "$INPUT_PROVENANCE"
      eval "${V41_JOB_CMDS[$i]}"
    ) > "$stage/$i.log" 2>&1 &
  done
  wait
  local failed=0 rc
  for i in "${!V41_JOB_CMDS[@]}"; do
    [[ "${V41_JOB_PHASE[$i]}" == "$phase" ]] || continue
    cat "$stage/$i.log"
    rc="$(cat "$stage/$i.rc" 2>/dev/null || echo 1)"
    if [[ "$rc" != 0 ]]; then
      echo "::error::Download job #$i failed (exit $rc): ${V41_JOB_CMDS[$i]}"
      failed=1
    fi
  done
  return "$failed"
}

v41_fetch_upstream() {
  local profile="${V42_PIPELINE_MODE:-legacy}"
  if [[ "$upstream_source_profile" == core ]]; then
    profile=core-v42
    # The worker owns this empty per-job provenance file; Core fetch requires
    # a fresh inventory and creates the file itself.
    test ! -s "$INPUT_PROVENANCE"
    rm -- "$INPUT_PROVENANCE"
  fi
  "$geoip_ctl" fetch upstream \
    --profile "$profile" --catalog .github/data/v41-upstream-sources.json --provenance "$INPUT_PROVENANCE"
  if [[ "$upstream_source_profile" == core ]]; then
    # Standalone Core fetch owns its header; the downloader owns the single
    # combined provenance header. Validate the former before appending rows.
    local header
    IFS= read -r header < "$INPUT_PROVENANCE"
    [[ "$header" == 

# Only alias a cryptographically pinned match. A changed or unavailable live list
# must still fetch the independent historical evidence.
v41_fetch_v38_resolver() {
  if [[ "${V42_PIPELINE_MODE:-legacy}" == v42 && "$(sha256sum "$BLOCKED_IPRESOLVE_INPUT" | cut -d' ' -f1)" == 8d8d11605a299da96006df6303a90b08b4ae25d35c1d1a199708cb83f84cdf44 ]]; then
    ln "$BLOCKED_IPRESOLVE_INPUT" "$V38_PINNED_IPRESOLVE_INPUT"
    record_source_download "PINNED V38 RESOLVER SOURCE (alias)" "$V38_PINNED_IPRESOLVE_INPUT" \
      "https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v38/antifilter-ipresolve.lst" downloaded
  else
    download_file "PINNED V38 RESOLVER SOURCE" "$V38_PINNED_IPRESOLVE_INPUT" \
      "https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v38/antifilter-ipresolve.lst"
  fi
}

v41_queue v41_fetch_upstream
v41_queue download_file "TELEGRAM OFFICIAL CIDRS" "$TELEGRAM_OFFICIAL_INPUT" \
  "https://core.telegram.org/resources/cidr.txt"

# RIPEstat's Country Resource List is itself derived from RIR delegated
# statistics. Avoid making the RIPEstat API a single point of failure:
# fetch each RIR's authoritative daily file, with cross-RIR mirrors.
v41_queue download_file "AFRINIC DELEGATED STATS" "$AFRINIC_STATS" \
  "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-latest" \
  "https://ftp.apnic.net/pub/stats/afrinic/delegated-afrinic-latest" \
  "https://ftp.ripe.net/pub/stats/afrinic/delegated-afrinic-latest"

v41_queue download_file "APNIC DELEGATED STATS" "$APNIC_STATS" \
  "https://ftp.apnic.net/pub/stats/apnic/delegated-apnic-latest" \
  "https://ftp.ripe.net/pub/stats/apnic/delegated-apnic-latest" \
  "https://ftp.afrinic.net/pub/stats/apnic/delegated-apnic-latest"

v41_queue download_file "ARIN DELEGATED STATS" "$ARIN_STATS" \
  "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest" \
  "https://ftp.arin.net/pub/stats/arin/delegated-arin-latest" \
  "https://ftp.ripe.net/pub/stats/arin/delegated-arin-extended-latest" \
  "https://ftp.apnic.net/pub/stats/arin/delegated-arin-extended-latest"

v41_queue download_file "LACNIC DELEGATED STATS" "$LACNIC_STATS" \
  "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-latest" \
  "https://ftp.ripe.net/pub/stats/lacnic/delegated-lacnic-latest" \
  "https://ftp.apnic.net/pub/stats/lacnic/delegated-lacnic-latest" \
  "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest" \
  "https://ftp.ripe.net/pub/stats/lacnic/delegated-lacnic-extended-latest" \
  "https://ftp.apnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest"

v41_queue download_file "RIPE NCC DELEGATED STATS" "$RIPENCC_STATS" \
  "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest" \
  "https://ftp.apnic.net/pub/stats/ripencc/delegated-ripencc-latest" \
  "https://ftp.afrinic.net/pub/stats/ripencc/delegated-ripencc-latest"

# Official IANA Special-Purpose registries. IANA currently publishes the CSV
# download under the numbered filename *-1.csv (not the registry-name.csv URL).
# Non-globally-reachable entries
# are included in PRIVATE; globally-reachable exceptions are subtracted back
# out so broad special-purpose blocks do not swallow explicit exceptions.
v41_queue download_file "IANA IPV4 SPECIAL REGISTRY" "$IANA_V4_CSV" \
  "https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv"
v41_queue download_file "IANA IPV6 SPECIAL REGISTRY" "$IANA_V6_CSV" \
  "https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv"

v41_queue download_file "IPVERSE ASN/BGP ARCHIVE" "$IPVERSE_BGP_ARCHIVE" \
  "https://codeload.github.com/ipverse/as-ip-blocks/tar.gz/refs/heads/master" \
  "https://github.com/ipverse/as-ip-blocks/releases/latest/download/as-ip-blocks.tar.gz"

# Core block acquisition does not request DNS-derived or historical feeds.
if [[ "$block_source_profile" == historical ]]; then
  # Import RunetFreedom's source categories as separate feeds; do NOT use
  # geoip-ru-only.dat because it also contains PRIVATE and ru-whitelist.
  # ip.lst and ipresolve.lst are host-IP lists; subnet.lst is explicit RKN-derived CIDR.
  v41_queue download_file "ANTIFILTER EXACT BLOCKED IP LIST" "$BLOCKED_IP_RAW_INPUT" \
    "https://antifilter.download/list/ip.lst"
  v41_queue download_optional_file "ANTIFILTER IPRESOLVE LIST" "$BLOCKED_IPRESOLVE_INPUT" \
    "https://antifilter.download/list/ipresolve.lst"

  # Always union the immutable v38 approved baseline with current approved inputs.
  # The baseline is pinned to the exact v38 release commit and SHA-256.
  v41_queue download_file "PINNED V38 APPROVED BLOCKED BASELINE" "$BLOCKED_BASELINE_INPUT" \
    "https://raw.githubusercontent.com/SpeedeMiner/Geoip-ru-server/3033248ea54cb298bafded25ddcd2805d5f0e7ac/geoip_RU_v38_blocked_ip_exclusions.txt"
  # Historical v38 raw feed snapshots are immutable release assets.
  # Reclassify historical evidence using the pinned raw sources: unverified
  # historical rows are external/resolver-only in v41; reviewed IP and Telegram stay mandatory.
  v41_queue download_file "PINNED V38 EXACT IP SOURCE" "$V38_PINNED_IP_INPUT" \
    "https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v38/antifilter-ip.lst"
  # Depends on the live ipresolve.lst download; runs in the second phase but keeps its slot.
  v41_queue_late v41_fetch_v38_resolver
  v41_queue download_file "PINNED V38 SUBNET SOURCE" "$V38_PINNED_SUBNET_INPUT" \
    "https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v38/antifilter-subnet.lst"
fi
v41_queue download_file "ANTIFILTER SUBNET LIST" "$BLOCKED_SUBNET_INPUT" \
  "https://antifilter.download/list/subnet.lst"
if [[ "$block_source_profile" == historical ]]; then
  # Officially described by the aggregator as /24 summarization of individual
  # RKN-derived IPs. The v41 builder applies it separately and reports its
  # wider shared-hosting/CDN collateral risk instead of hiding it in subnet.lst.
  v41_queue download_optional_file "ANTIFILTER IPSUM IPV4 /24 SUMMARY" "$BLOCKED_IPSUM_INPUT" \
    "https://antifilter.download/list/ipsum.lst" "diagnostic-unavailable"

  # Community and Re-filter are intentionally review-only. They must never
  # be silently promoted into automatic DIRECT exclusions.
  v41_queue download_optional_file "ANTIFILTER COMMUNITY CANDIDATES" "$BLOCKED_COMMUNITY_INPUT" \
    "https://community.antifilter.download/list/community.lst"
  v41_queue download_optional_file "RE-FILTER CANDIDATES" "$BLOCKED_REFILTER_INPUT" \
    "https://raw.githubusercontent.com/1andrevich/Re-filter-lists/refs/heads/main/ipsum.lst"
fi

stage_dir="$(mktemp -d)"
trap 'rm -rf -- "$stage_dir" ${ctl_tmp:+"$ctl_tmp"}' EXIT
echo "Running ${#V41_JOB_CMDS[@]} source downloads with up to ${V41_DOWNLOAD_WORKERS:-8} workers"
v41_run_phase 1 "$stage_dir" || { echo "::error::At least one required source download failed"; exit 1; }
v41_run_phase 2 "$stage_dir" || { echo "::error::At least one required source download failed"; exit 1; }
# Deterministic provenance: original sequential order, regardless of completion order.
for i in "${!V41_JOB_CMDS[@]}"; do
  cat "$stage_dir/$i.tsv" >> "$INPUT_PROVENANCE"
done

# Fail early on a structurally invalid required catalog.
if [[ "${V42_PIPELINE_MODE:-legacy}" == legacy ]]; then
  "$geoip_ctl" validate services-input "$KY_SERVICES_INPUT"
fi
"$geoip_ctl" validate telegram --official-feed "$TELEGRAM_OFFICIAL_INPUT"

echo "==============================================="
echo "Raw inputs verified (derived RIR/IANA generated by geoip-ctl replay)"
echo "==============================================="

sha256sum "$INPUT_PROVENANCE" > "$INPUT_PROVENANCE_SHA"
sha256sum -c "$INPUT_PROVENANCE_SHA"

legacy_dat=()
legacy_feeds=()
if [[ "${V42_PIPELINE_MODE:-legacy}" == legacy ]]; then
  legacy_dat=("$GRIMBIRD_INPUT" "$DAVOYAN_INPUT")
  legacy_feeds=("$DIGNE_INPUT" "$KIRILL_INPUT" "$GOLUKON_INPUT" "$HXEHEX_INPUT" "$KY_STANDARD_V4_INPUT" "$KY_STANDARD_V6_INPUT" "$KY_SERVICES_INPUT" "$HXEHEX_IP_INPUT" "$ESCAPINGWORM_OPERATOR_INPUT")
fi
block_required=()
block_listing=()
if [[ "$block_source_profile" == historical ]]; then
  block_required=("$BLOCKED_IP_RAW_INPUT" "$BLOCKED_BASELINE_INPUT" "$BLOCKED_IPRESOLVE_INPUT" "$BLOCKED_IPSUM_INPUT")
  block_listing=("$BLOCKED_IP_RAW_INPUT" "$BLOCKED_IPRESOLVE_INPUT" "$BLOCKED_COMMUNITY_INPUT" "$BLOCKED_REFILTER_INPUT")
fi
upstream_dat=("$LOYALSOLDIER_PRIVATE_INPUT")
upstream_extra=()
if [[ "$upstream_source_profile" == historical ]]; then
  upstream_dat=("$HYDRA_INPUT" "${legacy_dat[@]}" "$V2FLY_INPUT" "$LOYALSOLDIER_RU_INPUT" "$LOYALSOLDIER_BY_INPUT" "$LOYALSOLDIER_PRIVATE_INPUT")
  upstream_extra=("$V2FLY_SHA_INPUT" "${legacy_feeds[@]}" "$W1ZARDZ_INPUT")
fi
# Validate every required downloaded raw source before replay.
for file in "${upstream_dat[@]}" "${upstream_extra[@]}" \
            "${block_required[@]}" "$BLOCKED_SUBNET_INPUT" \
            "$AFRINIC_STATS" "$APNIC_STATS" \
            "$ARIN_STATS" "$LACNIC_STATS" "$RIPENCC_STATS" \
            "$IPVERSE_BGP_ARCHIVE" "$IANA_V4_CSV" "$IANA_V6_CSV"; do
  test -s "$file" || { echo "::error::Missing or empty required input: $file"; exit 1; }
done
test "$(wc -c < "$IPVERSE_BGP_ARCHIVE")" -gt 5000000
gzip -t "$IPVERSE_BGP_ARCHIVE"
for file in "${upstream_dat[@]}"; do
  test "$(wc -c < "$file")" -gt 100 || { echo "::error::Unexpectedly small GeoIP source: $file"; exit 1; }
done
ls -lh "${upstream_dat[@]}" "${upstream_extra[@]}" "$AFRINIC_STATS" "$APNIC_STATS" \
       "$ARIN_STATS" "$LACNIC_STATS" "$RIPENCC_STATS" "$IPVERSE_BGP_ARCHIVE" \
       "$IANA_V4_CSV" "$IANA_V6_CSV" "$BLOCKED_SUBNET_INPUT" "${block_listing[@]}"
SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS' ]]
    sed '1d' "$INPUT_PROVENANCE" > "$INPUT_PROVENANCE.rows"
    mv -- "$INPUT_PROVENANCE.rows" "$INPUT_PROVENANCE"
  fi
}

# Only alias a cryptographically pinned match. A changed or unavailable live list
# must still fetch the independent historical evidence.
v41_fetch_v38_resolver() {
  if [[ "${V42_PIPELINE_MODE:-legacy}" == v42 && "$(sha256sum "$BLOCKED_IPRESOLVE_INPUT" | cut -d' ' -f1)" == 8d8d11605a299da96006df6303a90b08b4ae25d35c1d1a199708cb83f84cdf44 ]]; then
    ln "$BLOCKED_IPRESOLVE_INPUT" "$V38_PINNED_IPRESOLVE_INPUT"
    record_source_download "PINNED V38 RESOLVER SOURCE (alias)" "$V38_PINNED_IPRESOLVE_INPUT" \
      "https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v38/antifilter-ipresolve.lst" downloaded
  else
    download_file "PINNED V38 RESOLVER SOURCE" "$V38_PINNED_IPRESOLVE_INPUT" \
      "https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v38/antifilter-ipresolve.lst"
  fi
}

v41_queue v41_fetch_upstream
v41_queue download_file "TELEGRAM OFFICIAL CIDRS" "$TELEGRAM_OFFICIAL_INPUT" \
  "https://core.telegram.org/resources/cidr.txt"

# RIPEstat's Country Resource List is itself derived from RIR delegated
# statistics. Avoid making the RIPEstat API a single point of failure:
# fetch each RIR's authoritative daily file, with cross-RIR mirrors.
v41_queue download_file "AFRINIC DELEGATED STATS" "$AFRINIC_STATS" \
  "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-latest" \
  "https://ftp.apnic.net/pub/stats/afrinic/delegated-afrinic-latest" \
  "https://ftp.ripe.net/pub/stats/afrinic/delegated-afrinic-latest"

v41_queue download_file "APNIC DELEGATED STATS" "$APNIC_STATS" \
  "https://ftp.apnic.net/pub/stats/apnic/delegated-apnic-latest" \
  "https://ftp.ripe.net/pub/stats/apnic/delegated-apnic-latest" \
  "https://ftp.afrinic.net/pub/stats/apnic/delegated-apnic-latest"

v41_queue download_file "ARIN DELEGATED STATS" "$ARIN_STATS" \
  "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest" \
  "https://ftp.arin.net/pub/stats/arin/delegated-arin-latest" \
  "https://ftp.ripe.net/pub/stats/arin/delegated-arin-extended-latest" \
  "https://ftp.apnic.net/pub/stats/arin/delegated-arin-extended-latest"

v41_queue download_file "LACNIC DELEGATED STATS" "$LACNIC_STATS" \
  "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-latest" \
  "https://ftp.ripe.net/pub/stats/lacnic/delegated-lacnic-latest" \
  "https://ftp.apnic.net/pub/stats/lacnic/delegated-lacnic-latest" \
  "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest" \
  "https://ftp.ripe.net/pub/stats/lacnic/delegated-lacnic-extended-latest" \
  "https://ftp.apnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest"

v41_queue download_file "RIPE NCC DELEGATED STATS" "$RIPENCC_STATS" \
  "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest" \
  "https://ftp.apnic.net/pub/stats/ripencc/delegated-ripencc-latest" \
  "https://ftp.afrinic.net/pub/stats/ripencc/delegated-ripencc-latest"

# Official IANA Special-Purpose registries. IANA currently publishes the CSV
# download under the numbered filename *-1.csv (not the registry-name.csv URL).
# Non-globally-reachable entries
# are included in PRIVATE; globally-reachable exceptions are subtracted back
# out so broad special-purpose blocks do not swallow explicit exceptions.
v41_queue download_file "IANA IPV4 SPECIAL REGISTRY" "$IANA_V4_CSV" \
  "https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv"
v41_queue download_file "IANA IPV6 SPECIAL REGISTRY" "$IANA_V6_CSV" \
  "https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv"

v41_queue download_file "IPVERSE ASN/BGP ARCHIVE" "$IPVERSE_BGP_ARCHIVE" \
  "https://codeload.github.com/ipverse/as-ip-blocks/tar.gz/refs/heads/master" \
  "https://github.com/ipverse/as-ip-blocks/releases/latest/download/as-ip-blocks.tar.gz"

# Core block acquisition does not request DNS-derived or historical feeds.
if [[ "$block_source_profile" == historical ]]; then
  # Import RunetFreedom's source categories as separate feeds; do NOT use
  # geoip-ru-only.dat because it also contains PRIVATE and ru-whitelist.
  # ip.lst and ipresolve.lst are host-IP lists; subnet.lst is explicit RKN-derived CIDR.
  v41_queue download_file "ANTIFILTER EXACT BLOCKED IP LIST" "$BLOCKED_IP_RAW_INPUT" \
    "https://antifilter.download/list/ip.lst"
  v41_queue download_optional_file "ANTIFILTER IPRESOLVE LIST" "$BLOCKED_IPRESOLVE_INPUT" \
    "https://antifilter.download/list/ipresolve.lst"

  # Always union the immutable v38 approved baseline with current approved inputs.
  # The baseline is pinned to the exact v38 release commit and SHA-256.
  v41_queue download_file "PINNED V38 APPROVED BLOCKED BASELINE" "$BLOCKED_BASELINE_INPUT" \
    "https://raw.githubusercontent.com/SpeedeMiner/Geoip-ru-server/3033248ea54cb298bafded25ddcd2805d5f0e7ac/geoip_RU_v38_blocked_ip_exclusions.txt"
  # Historical v38 raw feed snapshots are immutable release assets.
  # Reclassify historical evidence using the pinned raw sources: unverified
  # historical rows are external/resolver-only in v41; reviewed IP and Telegram stay mandatory.
  v41_queue download_file "PINNED V38 EXACT IP SOURCE" "$V38_PINNED_IP_INPUT" \
    "https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v38/antifilter-ip.lst"
  # Depends on the live ipresolve.lst download; runs in the second phase but keeps its slot.
  v41_queue_late v41_fetch_v38_resolver
  v41_queue download_file "PINNED V38 SUBNET SOURCE" "$V38_PINNED_SUBNET_INPUT" \
    "https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v38/antifilter-subnet.lst"
fi
v41_queue download_file "ANTIFILTER SUBNET LIST" "$BLOCKED_SUBNET_INPUT" \
  "https://antifilter.download/list/subnet.lst"
if [[ "$block_source_profile" == historical ]]; then
  # Officially described by the aggregator as /24 summarization of individual
  # RKN-derived IPs. The v41 builder applies it separately and reports its
  # wider shared-hosting/CDN collateral risk instead of hiding it in subnet.lst.
  v41_queue download_optional_file "ANTIFILTER IPSUM IPV4 /24 SUMMARY" "$BLOCKED_IPSUM_INPUT" \
    "https://antifilter.download/list/ipsum.lst" "diagnostic-unavailable"

  # Community and Re-filter are intentionally review-only. They must never
  # be silently promoted into automatic DIRECT exclusions.
  v41_queue download_optional_file "ANTIFILTER COMMUNITY CANDIDATES" "$BLOCKED_COMMUNITY_INPUT" \
    "https://community.antifilter.download/list/community.lst"
  v41_queue download_optional_file "RE-FILTER CANDIDATES" "$BLOCKED_REFILTER_INPUT" \
    "https://raw.githubusercontent.com/1andrevich/Re-filter-lists/refs/heads/main/ipsum.lst"
fi

stage_dir="$(mktemp -d)"
trap 'rm -rf -- "$stage_dir" ${ctl_tmp:+"$ctl_tmp"}' EXIT
echo "Running ${#V41_JOB_CMDS[@]} source downloads with up to ${V41_DOWNLOAD_WORKERS:-8} workers"
v41_run_phase 1 "$stage_dir" || { echo "::error::At least one required source download failed"; exit 1; }
v41_run_phase 2 "$stage_dir" || { echo "::error::At least one required source download failed"; exit 1; }
# Deterministic provenance: original sequential order, regardless of completion order.
for i in "${!V41_JOB_CMDS[@]}"; do
  cat "$stage_dir/$i.tsv" >> "$INPUT_PROVENANCE"
done

# Fail early on a structurally invalid required catalog.
if [[ "${V42_PIPELINE_MODE:-legacy}" == legacy ]]; then
  "$geoip_ctl" validate services-input "$KY_SERVICES_INPUT"
fi
"$geoip_ctl" validate telegram --official-feed "$TELEGRAM_OFFICIAL_INPUT"

echo "==============================================="
echo "Raw inputs verified (derived RIR/IANA generated by geoip-ctl replay)"
echo "==============================================="

sha256sum "$INPUT_PROVENANCE" > "$INPUT_PROVENANCE_SHA"
sha256sum -c "$INPUT_PROVENANCE_SHA"

legacy_dat=()
legacy_feeds=()
if [[ "${V42_PIPELINE_MODE:-legacy}" == legacy ]]; then
  legacy_dat=("$GRIMBIRD_INPUT" "$DAVOYAN_INPUT")
  legacy_feeds=("$DIGNE_INPUT" "$KIRILL_INPUT" "$GOLUKON_INPUT" "$HXEHEX_INPUT" "$KY_STANDARD_V4_INPUT" "$KY_STANDARD_V6_INPUT" "$KY_SERVICES_INPUT" "$HXEHEX_IP_INPUT" "$ESCAPINGWORM_OPERATOR_INPUT")
fi
block_required=()
block_listing=()
if [[ "$block_source_profile" == historical ]]; then
  block_required=("$BLOCKED_IP_RAW_INPUT" "$BLOCKED_BASELINE_INPUT" "$BLOCKED_IPRESOLVE_INPUT" "$BLOCKED_IPSUM_INPUT")
  block_listing=("$BLOCKED_IP_RAW_INPUT" "$BLOCKED_IPRESOLVE_INPUT" "$BLOCKED_COMMUNITY_INPUT" "$BLOCKED_REFILTER_INPUT")
fi
upstream_dat=("$LOYALSOLDIER_PRIVATE_INPUT")
upstream_extra=()
if [[ "$upstream_source_profile" == historical ]]; then
  upstream_dat=("$HYDRA_INPUT" "${legacy_dat[@]}" "$V2FLY_INPUT" "$LOYALSOLDIER_RU_INPUT" "$LOYALSOLDIER_BY_INPUT" "$LOYALSOLDIER_PRIVATE_INPUT")
  upstream_extra=("$V2FLY_SHA_INPUT" "${legacy_feeds[@]}" "$W1ZARDZ_INPUT")
fi
# Validate every required downloaded raw source before replay.
for file in "${upstream_dat[@]}" "${upstream_extra[@]}" \
            "${block_required[@]}" "$BLOCKED_SUBNET_INPUT" \
            "$AFRINIC_STATS" "$APNIC_STATS" \
            "$ARIN_STATS" "$LACNIC_STATS" "$RIPENCC_STATS" \
            "$IPVERSE_BGP_ARCHIVE" "$IANA_V4_CSV" "$IANA_V6_CSV"; do
  test -s "$file" || { echo "::error::Missing or empty required input: $file"; exit 1; }
done
test "$(wc -c < "$IPVERSE_BGP_ARCHIVE")" -gt 5000000
gzip -t "$IPVERSE_BGP_ARCHIVE"
for file in "${upstream_dat[@]}"; do
  test "$(wc -c < "$file")" -gt 100 || { echo "::error::Unexpectedly small GeoIP source: $file"; exit 1; }
done
ls -lh "${upstream_dat[@]}" "${upstream_extra[@]}" "$AFRINIC_STATS" "$APNIC_STATS" \
       "$ARIN_STATS" "$LACNIC_STATS" "$RIPENCC_STATS" "$IPVERSE_BGP_ARCHIVE" \
       "$IANA_V4_CSV" "$IANA_V6_CSV" "$BLOCKED_SUBNET_INPUT" "${block_listing[@]}"
