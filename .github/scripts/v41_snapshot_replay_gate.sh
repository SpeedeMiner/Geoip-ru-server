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

upstream_scope="$("$tools/geoip-ctl" release-manifest upstream-scope "$candidate" --manifest "$manifest")"
restore_args=()
if [[ "$upstream_scope" == core-upstream ]]; then restore_args=(--upstream-catalog "$PWD/.github/data/v41-upstream-sources.json"); fi
"$tools/geoip-ctl" restore-snapshot --inputs-dir "$candidate" --out-dir "$restored" \
  --release-manifest "$manifest" --release-manifest-sha256 "$manifest_sha" --source-sha "$(git rev-parse HEAD)" "${restore_args[@]}"
# RestoreSnapshot has already verified the policy marker against the pinned release manifest.
jq -e 'type == "object" and .core_blocks == true' "$candidate/geoip_RU_v41_manifest.json" >/dev/null
block_args=(--core-blocks)
case "$upstream_scope" in
  core-upstream) block_args+=(--core-upstream) ;;
  native-upstream) block_args+=(--native-upstream) ;;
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
