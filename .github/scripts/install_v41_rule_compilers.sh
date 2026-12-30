#!/usr/bin/env bash
# Source from CI jobs. Downloads are locked to official release asset digests.
# V41_COMPILER_CACHE_DIR is optional; cache hits are verified before any use.

v41_verify_compiler() {
  local archive="$1" digest="${2:-}"
  if [[ ! "$digest" =~ ^[0-9a-f]{64}$ ]] || [[ ! -f "$archive" || -L "$archive" ]] ||
    ! printf '%s  %s\n' "$digest" "$archive" | sha256sum -c -; then
    rm -f -- "$archive"
    echo "ERROR: invalid or mismatched SHA-256 for $archive" >&2
    return 1
  fi
}

v41_fetch_compiler() {
  local url="$1" archive="$2" digest="${3:-}" cache="${V41_COMPILER_CACHE_DIR:-}" cached="" tmp
  if [[ ! "$digest" =~ ^[0-9a-f]{64}$ ]]; then
    rm -f -- "$archive"
    echo "ERROR: missing or invalid pinned SHA-256 for $archive" >&2
    return 1
  fi
  if [[ -n "$cache" ]]; then
    cached="$cache/$(basename "$archive")"
    if [[ -e "$cached" || -L "$cached" ]]; then
      if ! v41_verify_compiler "$cached" "$digest" || ! cp -- "$cached" "$archive" || ! v41_verify_compiler "$archive" "$digest"; then
        rm -f -- "$archive"
        return 1
      fi
      echo "Using SHA-256-verified cached archive: $(basename "$archive")"
      return 0
    fi
  fi
  tmp="$(mktemp "$archive.part.XXXXXX")" || return
  if ! curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
    --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 100663296 \
    --output "$tmp" "$url" || ! v41_verify_compiler "$tmp" "$digest" || ! mv -f -- "$tmp" "$archive"; then
    rm -f -- "$tmp" "$archive"
    return 1
  fi
  if [[ -n "$cache" ]]; then
    # Cache availability is optional; a bad cache hit above is a fatal integrity failure.
    mkdir -p -- "$cache" && cp -- "$archive" "$cached.part" && mv -f -- "$cached.part" "$cached" || true
  fi
}

# Registry: tool, exact Linux x86_64 release URL and official asset SHA-256.
# Unknown tools/platforms cannot fall back to another download.
v41_fetch_pinned_tool() {
  local tool="$1" archive="$2"
  if [[ "$(uname -s)" != Linux || "$(uname -m)" != x86_64 ]]; then
    rm -f -- "$archive"
    echo "ERROR: no pinned tool for this platform" >&2
    return 1
  fi
  case "$tool" in
    sing-box) v41_fetch_compiler 'https://github.com/SagerNet/sing-box/releases/download/v1.14.9/sing-box-1.14.9-linux-amd64.tar.gz' "$archive" '24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33' ;;
    mihomo) v41_fetch_compiler 'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-linux-amd64-compatible-v1.19.35.gz' "$archive" '798912cbd19709af3851cfa774870c60750f6475d78dbf3379b56c68cd81ed6f' ;;
    xray) v41_fetch_compiler 'https://github.com/XTLS/Xray-core/releases/download/v26.7.28/Xray-linux-64.zip' "$archive" '8195d909f1109b8f3d99eefe401a3c451d7bf4af71f24d3815420f77e5dd2a40' ;;
    go-sdk) v41_fetch_compiler 'https://github.com/actions/go-versions/releases/download/1.26.12-48338781608/go-1.26.12-linux-x64.tar.gz' "$archive" 'b3cbd93ba8afb94dbbfe6dbccb531b8c222e787b966d951aa8f74a2eaeb17a08' ;;
    *) rm -f -- "$archive"; echo "ERROR: no pinned tool: $tool" >&2; return 1 ;;
  esac
}

install_v41_sing_box() {
  local dest="$1" archive version
  archive="$(sed -nE "s/.*sing-box\) v41_fetch_compiler '([^']+)'.*/\1/p" "${BASH_SOURCE[0]}")"
  archive="$(basename "$archive")"
  version="${archive#sing-box-}"
  version="${version%-linux-amd64.tar.gz}"
  [[ -n "$version" ]] || return 1
  v41_fetch_pinned_tool sing-box "$dest/$archive" || return
  tar -xOzf "$dest/$archive" "sing-box-$version-linux-amd64/sing-box" > "$dest/sing-box" || return
  chmod 0755 "$dest/sing-box"
}

install_v41_xray() {
  local dest="$1" archive
  archive="$(sed -nE "s/.*xray\) v41_fetch_compiler '([^']+)'.*/\1/p" "${BASH_SOURCE[0]}")"
  archive="$(basename "$archive")"
  [[ "$archive" == Xray-linux-64.zip ]] || return 1
  v41_fetch_pinned_tool xray "$dest/$archive" || return
  unzip -p "$dest/$archive" xray > "$dest/xray" || return
  chmod 0755 "$dest/xray"
}

v41_mihomo_bin_sha256() {
  printf '%s\n' 'ca4825ba317d5c3bdc0822e64216c0f103fa58e4d80e1b2ee38f4e6f073526d4'
}

install_v41_mihomo() {
  local dest="$1" archive
  archive="$(sed -nE "s/.*mihomo\) v41_fetch_compiler '([^']+)'.*/\1/p" "${BASH_SOURCE[0]}")"
  archive="$(basename "$archive")"
  [[ "$archive" == mihomo-linux-amd64-compatible-v*.gz ]] || return 1
  v41_fetch_pinned_tool mihomo "$dest/$archive" || return
  gzip -dc "$dest/$archive" > "$dest/mihomo" || return
  v41_verify_compiler "$dest/mihomo" "$(v41_mihomo_bin_sha256)" || return
  chmod 0755 "$dest/mihomo"
}

# The official actions/go-versions archive is independently digest-locked.
# Do not execute the bundled setup script or use the runner toolcache.
install_v41_go_sdk() {
  local dest="$1" version archive root
  version="$(awk '$1 == "go" { print $2; exit }' go.mod)"
  archive="$dest/go-$version-linux-x64.tar.gz"
  mkdir -p -- "$dest" || return
  v41_fetch_pinned_tool go-sdk "$archive" || return
  version="$(basename "$archive" | sed -E 's/^go-(1\.26\.[0-9]+)-linux-x64\.tar\.gz$/\1/')"
  if [[ ! "$version" =~ ^1\.26\.[0-9]+$ ]]; then
    echo "ERROR: pinned Go SDK archive is outside the Go 1.26 patch line" >&2
    return 1
  fi
  root="$(mktemp -d "$dest/sdk.XXXXXX")" || return
  if ! tar -xzf "$archive" -C "$root"; then
    rm -rf -- "$root"
    return 1
  fi
  if [[ -x "$root/bin/go" && ! -x "$root/go/bin/go" ]]; then
    :
  elif [[ -x "$root/go/bin/go" && ! -x "$root/bin/go" ]]; then
    root="$root/go"
  else
    echo "ERROR: unexpected Go SDK archive layout" >&2
    return 1
  fi
  if [[ "$(GOROOT="$root" GOTOOLCHAIN=local "$root/bin/go" version)" != "go version go${version} linux/amd64" ]]; then
    echo "ERROR: unexpected Go SDK version" >&2
    return 1
  fi
  export PATH="$root/bin:$PATH" GOROOT="$root" GOTOOLCHAIN=local
  if [[ -n "${GITHUB_PATH:-}" ]]; then printf '%s\n' "$root/bin" >> "$GITHUB_PATH"; fi
  if [[ -n "${GITHUB_ENV:-}" ]]; then printf 'GOROOT=%s\nGOTOOLCHAIN=local\n' "$root" >> "$GITHUB_ENV"; fi
}

# Discovery only: report the latest stable official asset without changing pins.
# Usage: bash .github/scripts/install_v41_rule_compilers.sh --latest
v41_latest_compiler() {
  local tool="$1" repo release endpoint go_minor
  local -a auth_header=()
  if [[ -n "${GH_TOKEN:-}" ]]; then
    auth_header=(--header "Authorization: Bearer $GH_TOKEN")
  fi
  case "$tool" in
    sing-box) repo=SagerNet/sing-box ;;
    mihomo) repo=MetaCubeX/mihomo ;;
    xray) repo=XTLS/Xray-core ;;
    go-sdk)
      go_minor="$(awk '$1 == "go" { split($2, v, "."); print v[1] "." v[2]; exit }' go.mod)"
      [[ "$go_minor" =~ ^1\.26$ ]] || { echo "ERROR: go.mod must pin the Go 1.26 line" >&2; return 1; }
      endpoint='https://api.github.com/repos/actions/go-versions/releases?per_page=100'
      release="$(curl --fail --silent --show-error --proto '=https' \
        --connect-timeout 10 --max-time 30 --max-filesize 16777216 \
        --header 'Accept: application/vnd.github+json' "${auth_header[@]}" "$endpoint")" || return
      jq -er --arg minor "$go_minor" '
        [ .[] | select(.draft == false and .prerelease == false)
          | .tag_name as $tag
          | select($tag | type == "string" and test("^[0-9]+\\.[0-9]+\\.[0-9]+-[0-9]+$"))
          | ($tag | capture("^(?<version>[0-9]+\\.[0-9]+\\.[0-9]+)-(?<build>[0-9]+)$")) as $v
          | ($v.version | split(".")) as $parts
          | ("go-" + $v.version + "-linux-x64.tar.gz") as $name
          | [ .assets[] | select(.name == $name)
              | select(.digest | type == "string" and test("^sha256:[0-9a-f]{64}$"))
              | select(.browser_download_url == ("https://github.com/actions/go-versions/releases/download/" + $tag + "/" + $name)) ] as $assets
          | select(($assets | length) == 1)
          | {version: $v.version, parts: ($parts | map(tonumber)), asset: $assets[0]} ]
        | sort_by(.parts) as $versions
        | ($minor | split(".") | map(tonumber)) as $current
        | ([ $versions[] | select(.parts[:2] == $current) ] | last),
          ([ $versions[] | select(.parts[:2] > $current) ] | last)
        | select(. != null)
        | ["go-sdk", .version, .asset.digest, .asset.browser_download_url] | @tsv
      ' <<< "$release"
      return
      ;;
    *) return 1 ;;
  esac
  endpoint="https://api.github.com/repos/$repo/releases/latest"
  release="$(curl --fail --silent --show-error --proto '=https' \
    --connect-timeout 10 --max-time 30 --max-filesize 4194304 \
    --header 'Accept: application/vnd.github+json' "${auth_header[@]}" \
    "$endpoint")" || return
  jq -er --arg tool "$tool" --arg repo "$repo" '
    select(.draft == false and .prerelease == false)
    | .tag_name as $tag
    | select($tag | type == "string" and test("^v[0-9]+\\.[0-9]+\\.[0-9]+$"))
    | (if $tool == "sing-box" then "sing-box-" + ($tag | ltrimstr("v")) + "-linux-amd64.tar.gz"
       elif $tool == "mihomo" then "mihomo-linux-amd64-compatible-" + $tag + ".gz"
       else "Xray-linux-64.zip" end) as $name
    | .assets | map(select(.name == $name)) | select(length == 1) | .[0]
    | select(.digest | type == "string" and test("^sha256:[0-9a-f]{64}$"))
    | select(.browser_download_url == ("https://github.com/" + $repo + "/releases/download/" + $tag + "/" + $name))
    | [$tool, $tag, .digest, .browser_download_url] | @tsv
  ' <<< "$release"
}

if [[ "${BASH_SOURCE[0]}" == "$0" && "${1:-}" == --latest ]]; then
  v41_latest_compiler sing-box && v41_latest_compiler mihomo &&
    v41_latest_compiler xray && v41_latest_compiler go-sdk
fi
