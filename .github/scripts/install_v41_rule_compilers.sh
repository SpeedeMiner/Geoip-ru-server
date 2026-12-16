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
    sing-box) v41_fetch_compiler 'https://github.com/SagerNet/sing-box/releases/download/v1.13.12/sing-box-1.13.12-linux-amd64.tar.gz' "$archive" '1540533adb3df24f5ad5f14b5c7ca3dbc2401b10a1c1eb278fcadcada47ec6c4' ;;
    mihomo) v41_fetch_compiler 'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-linux-amd64-compatible-v1.19.34.gz' "$archive" '2763f5b414527f7baf6dc57e3f82f3ab561eedf34bfd7c2f2cde1f7e592efe06' ;;
    xray) v41_fetch_compiler 'https://github.com/XTLS/Xray-core/releases/download/v26.7.28/Xray-linux-64.zip' "$archive" '8195d909f1109b8f3d99eefe401a3c451d7bf4af71f24d3815420f77e5dd2a40' ;;
    ruff) v41_fetch_compiler 'https://github.com/astral-sh/ruff/releases/download/0.17.6/ruff-x86_64-unknown-linux-gnu.tar.gz' "$archive" '94b33791f48cd54ab35ad673a443a5c001d3e6d87effeaba9899070b700d45f3' ;;
    go-sdk) v41_fetch_compiler 'https://github.com/actions/go-versions/releases/download/1.26.10-39437851726/go-1.26.10-linux-x64.tar.gz' "$archive" 'e671dcb75494e54486d2d0f25923432f74eaa5f6cbe6d916d4a7a3b6c4f6bfd9' ;;
    *) rm -f -- "$archive"; echo "ERROR: no pinned tool: $tool" >&2; return 1 ;;
  esac
}

install_v41_sing_box() {
  local dest="$1" archive=sing-box-1.13.12-linux-amd64.tar.gz
  v41_fetch_pinned_tool sing-box "$dest/$archive" || return
  tar -xOzf "$dest/$archive" sing-box-1.13.12-linux-amd64/sing-box > "$dest/sing-box" || return
  chmod 0755 "$dest/sing-box"
}

install_v41_mihomo() {
  local dest="$1" archive=mihomo-linux-amd64-compatible-v1.19.34.gz
  v41_fetch_pinned_tool mihomo "$dest/$archive" || return
  gzip -dc "$dest/$archive" > "$dest/mihomo" || return
  chmod 0755 "$dest/mihomo"
}

install_v41_ruff() {
  local dest="$1" archive=ruff-x86_64-unknown-linux-gnu.tar.gz
  v41_fetch_pinned_tool ruff "$dest/$archive" || return
  tar -xOzf "$dest/$archive" ruff-x86_64-unknown-linux-gnu/ruff > "$dest/ruff" || return
  chmod 0755 "$dest/ruff"
}

# The official actions/go-versions archive is independently digest-locked.
# Do not execute the bundled setup script or use the runner toolcache.
install_v41_go_sdk() {
  local dest="$1" archive="$1/go-1.26.10-linux-x64.tar.gz" root
  mkdir -p -- "$dest" || return
  v41_fetch_pinned_tool go-sdk "$archive" || return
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
  if [[ "$(GOROOT="$root" GOTOOLCHAIN=local "$root/bin/go" version)" != "go version go1.26.10 linux/amd64" ]]; then
    echo "ERROR: unexpected Go SDK version" >&2
    return 1
  fi
  export PATH="$root/bin:$PATH" GOROOT="$root" GOTOOLCHAIN=local
  printf '%s\n' "$root/bin" >> "$GITHUB_PATH"
  printf 'GOROOT=%s\nGOTOOLCHAIN=local\n' "$root" >> "$GITHUB_ENV"
}

# Discovery only: report the latest stable official asset without changing pins.
# Usage: bash .github/scripts/install_v41_rule_compilers.sh --latest
v41_latest_compiler() {
  local tool="$1" repo release
  case "$tool" in
    sing-box) repo=SagerNet/sing-box ;;
    mihomo) repo=MetaCubeX/mihomo ;;
    *) return 1 ;;
  esac
  release="$(curl --fail --silent --show-error --proto '=https' \
    --connect-timeout 10 --max-time 30 --max-filesize 4194304 \
    --header 'Accept: application/vnd.github+json' \
    "https://api.github.com/repos/$repo/releases/latest")" || return
  jq -er --arg tool "$tool" --arg repo "$repo" '
    select(.draft == false and .prerelease == false)
    | .tag_name as $tag
    | select($tag | type == "string" and test("^v[0-9]+\\.[0-9]+\\.[0-9]+$"))
    | (if $tool == "sing-box" then "sing-box-" + ($tag | ltrimstr("v")) + "-linux-amd64.tar.gz"
       else "mihomo-linux-amd64-compatible-" + $tag + ".gz" end) as $name
    | .assets | map(select(.name == $name)) | select(length == 1) | .[0]
    | select(.digest | type == "string" and test("^sha256:[0-9a-f]{64}$"))
    | select(.browser_download_url == ("https://github.com/" + $repo + "/releases/download/" + $tag + "/" + $name))
    | [$tool, $tag, .digest, .browser_download_url] | @tsv
  ' <<< "$release"
}

if [[ "${BASH_SOURCE[0]}" == "$0" && "${1:-}" == --latest ]]; then
  v41_latest_compiler sing-box && v41_latest_compiler mihomo
fi
