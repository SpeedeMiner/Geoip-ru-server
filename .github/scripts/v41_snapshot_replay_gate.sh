#!/usr/bin/env bash
set -euo pipefail

if [[ "${1:-}:${GITHUB_EVENT_NAME:-}" != current:pull_request ]]; then
  echo '::error::invalid replay case or trigger' >&2
  exit 2
fi
candidate="${2:-}"
if [[ ! -d "$candidate" ]]; then
  echo '::error::missing replay candidate directory' >&2
  exit 2
fi
candidate="$(realpath -- "$candidate")"
tools="$RUNNER_TEMP/v41-offline-tools"
restored="$RUNNER_TEMP/v41-full-offline"
replay="$RUNNER_TEMP/v41-native-replay"
artifacts="$RUNNER_TEMP/v41-native-artifacts"
manifest="$candidate/geoip_RU_v41_release_manifest.json"
manifest_sha="$(sha256sum "$manifest" | cut -d' ' -f1)"
[[ "$(jq -er .source_commit "$manifest")" == "$(git rev-parse HEAD)" ]]
as_of="$(jq -er '.review_as_of | select(test("^[0-9]{4}-[0-9]{2}-[0-9]{2}$"))' "$candidate/geoip_RU_v41_manifest.json")"
(cd "$tools"; sha256sum --check --strict SHA256SUMS)

"$tools/geoip-ctl" restore-snapshot --inputs-dir "$candidate" --out-dir "$restored" \
  --release-manifest "$manifest" --release-manifest-sha256 "$manifest_sha" --source-sha "$(git rev-parse HEAD)" \
  --upstream-catalog "$PWD/.github/data/v41-upstream-sources.json"
# RestoreSnapshot has already verified the policy marker against the pinned release manifest.
block_profile="$(jq -er 'if type != "object" then error("invalid policy")
    elif has("core_blocks") then
      if .core_blocks == true then "core" elif .core_blocks == false then "historical" else error("invalid core_blocks") end
    else "historical" end' "$candidate/geoip_RU_v41_manifest.json")"
block_args=()
if [[ "$block_profile" == core ]]; then block_args=(--core-blocks); fi
upstream_scope="$("$tools/geoip-ctl" release-manifest upstream-scope "$candidate" --manifest "$manifest")"
case "$upstream_scope" in
  core-upstream) block_args+=(--core-upstream) ;;
  upstream) ;;
  *) echo "::error::Unknown upstream scope: $upstream_scope"; exit 2 ;;
esac
mkdir "$replay" "$artifacts"
uid="$(id -u)"
gid="$(id -g)"
parent_netns="$(readlink /proc/self/ns/net)"

offline() {
  sudo unshare --mount --net --propagation private -- /bin/bash -c '
    set -euo pipefail
    uid="$1"; gid="$2"; parent="$3"; count="$4"; shift 4
    for ((i=0; i<count; i++)); do
      mount --bind "$1" "$1"
      mount -o remount,bind,ro "$1"
      shift
    done
    exec setpriv --reuid="$uid" --regid="$gid" --init-groups --no-new-privs -- \
      /usr/bin/env -i PATH=/usr/bin:/bin TZ=UTC LC_ALL=C /bin/bash -c '"'"'
        set -euo pipefail
        [[ "$(id -u)" != 0 && "$(id -u)" == "$1" && "$(readlink /proc/self/ns/net)" != "$2" ]]
        shift 2
        exec "$@"
      '"'"' isolated "$uid" "$parent" "$@"
  ' offline "$uid" "$gid" "$parent_netns" "$@"
}
offline 4 "$candidate" "$restored" "$tools" "$PWD" "$tools/geoip-ctl" replay \
  --inputs-dir "$restored" --data-dir "$PWD/.github/data" --out-dir "$replay" \
  --as-of "$as_of" --strict-sha256 --build-index --extract-normalized "${block_args[@]}" --json-summary
hold_args=()
if [[ -f "$tools/v42-hold-inputs/context.json" ]]; then
  hold_args=(--hold-inputs-dir "$tools/v42-hold-inputs")
fi
offline 5 "$candidate" "$restored" "$tools" "$PWD" "$replay" "$tools/geoip-ctl" build \
  --inputs-dir "$restored" --replay-dir "$replay" --data-dir "$PWD/.github/data" \
  --ris-dir "$restored/ris" --out-dir "$artifacts" --as-of "$as_of" --strict-sha256 --emit-compat-reports "${block_args[@]}" \
  --sing-box "$tools/sing-box" --mihomo "$tools/mihomo" \
  --mihomo-sha256 ca4825ba317d5c3bdc0822e64216c0f103fa58e4d80e1b2ee38f4e6f073526d4 "${hold_args[@]}" --json-summary
offline 6 "$candidate" "$restored" "$tools" "$PWD" "$replay" "$artifacts" "$tools/geoip-ctl" drift-gate \
  --candidate "$artifacts" --same-input-reference "$candidate" --release-manifest "$manifest" \
  --release-manifest-sha256 "$manifest_sha" > "$RUNNER_TEMP/v41-offline-replay-result.json"
echo 'OFFLINE_REPLAY_ISOLATION: PASS'

# Separate fixed historical fixture A/B: never part of Core source acquisition.
# Both profiles use the same release-bound inputs and checkout's registries.
# This fixed published-output regression is acceptance for Wave 15B.3 only;
# it must not freeze future unrelated policy changes against an old snapshot.
if [[ "$block_profile" == core && "${GITHUB_HEAD_REF:-}" == codex/wave15b-block-health ]]; then
  fixture="$RUNNER_TEMP/v42-block-ab-snapshot"
  mkdir "$fixture"
  tag=geoip-v41-snapshot-49875319340.1
  source_sha=ca264d5c053e0f0eae85c352c7ec29b954ad8062
  fixture_sha=d85566c3e15ab92efca739aed02054b35a33462e4bf87eed5afd30c98951e00e
  base="https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/$tag"
  curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --max-time 90 --max-filesize 16384 \
    "$base/geoip_RU_v41_release_manifest.json" -o "$fixture/geoip_RU_v41_release_manifest.json"
  printf '%s  %s\n' "$fixture_sha" "$fixture/geoip_RU_v41_release_manifest.json" | sha256sum -c -
  for name in geoip_RU_v41_manifest.json geoip_RU_input_provenance.tsv \
      as-ip-blocks.tar.gz v41-registry-inputs.tar.gz v41-upstream-inputs.tar.gz v41-block-inputs.tar.gz v41-riswhois-inputs.tar.gz \
      geoip_RU.dat geoip_RU.dat.sha256sum geoip_RU.srs geoip_RU.srs.sha256sum \
      geoip_PRIVATE.srs geoip_PRIVATE.srs.sha256sum geoip_RU.mrs geoip_RU.mrs.sha256sum; do
    curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
      --connect-timeout 15 --max-time 90 --max-filesize 134217728 "$base/$name" -o "$fixture/$name"
  done
  healthy="$fixture/last-healthy-block.tar.gz"
  curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --max-time 90 --max-filesize 134217728 \
    "https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/geoip-v41-snapshot-48969993891.1/v41-block-inputs.tar.gz" -o "$healthy"
  printf '%s  %s\n' 2d24459afb2342748dba0af5674f730c6d343c5f7804e22c691396bf4c184b49 "$healthy" | sha256sum -c -
  offline 3 "$fixture" "$tools" "$PWD" "$tools/geoip-ctl" audit core-block-ab \
    --snapshot-dir "$fixture" --release-manifest-sha256 "$fixture_sha" --source-sha "$source_sha" \
    --data-dir "$PWD/.github/data" --tool-path "$tools/geoip-ctl" \
    --sing-box "$tools/sing-box" --mihomo "$tools/mihomo" \
    --source-health-worker "$tools/source-health-worker" --historical-release-sha 904db23435ac12d5033bde463babdd5ca4a16427 \
    --historical-tag "$tag" --healthy-archive "$healthy" > "$RUNNER_TEMP/v42-block-ab-result.json"
  echo 'CORE_BLOCK_PROFILE_AB: ZERO DIFF'
fi
