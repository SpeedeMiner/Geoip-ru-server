#!/usr/bin/env bash
# Fetch a file from an exact repository commit, falling back to an isolated
# shallow bare Git cache when raw.githubusercontent.com is unavailable.
#
# Function/CLI arguments: repo commit path output max_time max_filesize
# optional [git_remote] [git_cache_dir]. Set optional to true or false. A
# missing optional file succeeds without creating output; required files fail.
fetch_v41_repo_file() {
  local repo="$1"
  local commit="$2"
  local path="$3"
  local output="$4"
  local max_time="$5"
  local max_filesize="${6:-}"
  local optional="${7:-false}"
  local git_remote="${8:-https://github.com/${repo}.git}"
  local git_cache_dir="${9:-${RUNNER_TEMP:-/tmp}/v41-release-git-fallback}"
  local url http_status curl_status transient=false blob_size output_dir tmp fetched=false attempt

  if [[ -z "$repo" || ! "$commit" =~ ^[0-9a-f]{40}$ || -z "$path" ||
        "$path" == /* || "$path" == *..* || -z "$output" ||
        ! "$max_time" =~ ^[1-9][0-9]*$ ||
        ( -n "$max_filesize" && ! "$max_filesize" =~ ^[1-9][0-9]*$ ) ||
        ( "$optional" != true && "$optional" != false ) ]]; then
    echo "::error::Invalid arguments to fetch_v41_repo_file" >&2
    return 2
  fi

  url="https://raw.githubusercontent.com/${repo}/${commit}/${path}"
  local -a curl_args=(
    --location --silent --show-error --proto '=https' --proto-redir '=https'
    --connect-timeout 15 --max-time "$max_time" --retry 4 --retry-delay 2
    --retry-connrefused
  )
  if [[ -n "$max_filesize" ]]; then
    curl_args+=(--max-filesize "$max_filesize")
  fi

  if http_status="$(curl "${curl_args[@]}" --output "$output" --write-out '%{http_code}' "$url")"; then
    curl_status=0
  else
    curl_status=$?
  fi

  if (( curl_status == 0 )) && [[ "$http_status" == 200 ]]; then
    return 0
  fi
  if [[ "$http_status" == 404 ]]; then
    rm -f -- "$output"
    if [[ "$optional" == true ]]; then
      return 0
    fi
    echo "::error::Required release file not found: $path" >&2
    return 1
  fi
  case "$http_status" in
    408|429|5??) transient=true ;;
  esac
  case "$curl_status" in
    5|6|7|16|18|28|52|55|56|92|97) transient=true ;;
  esac
  if [[ "$transient" != true ]]; then
    rm -f -- "$output"
    echo "::error::Failed to fetch release file $path (HTTP $http_status, curl $curl_status)" >&2
    return 1
  fi

  echo "::warning::raw.githubusercontent.com unavailable for $path (HTTP $http_status, curl $curl_status); falling back to git" >&2
  rm -f -- "$output"
  if ! git --git-dir="$git_cache_dir" rev-parse --is-bare-repository >/dev/null 2>&1; then
    mkdir -p -- "$(dirname -- "$git_cache_dir")"
    if ! git init --bare --quiet "$git_cache_dir"; then
      echo "::error::Could not initialize isolated release fallback cache" >&2
      return 1
    fi
  fi

  if ! git --git-dir="$git_cache_dir" cat-file -e "${commit}^{commit}" 2>/dev/null; then
    for attempt in 1 2; do
      if git --git-dir="$git_cache_dir" fetch --no-tags --depth=1 --quiet "$git_remote" "$commit"; then
        fetched=true
        break
      fi
      if [[ "$attempt" == 1 ]]; then
        sleep 2
      fi
    done
    if [[ "$fetched" != true ]] && ! git --git-dir="$git_cache_dir" cat-file -e "${commit}^{commit}" 2>/dev/null; then
      echo "::error::Could not fetch release commit $commit from git" >&2
      return 1
    fi
  fi

  if ! git --git-dir="$git_cache_dir" cat-file -e "${commit}:${path}" 2>/dev/null; then
    rm -f -- "$output"
    if [[ "$optional" == true ]]; then
      return 0
    fi
    echo "::error::Required release file not found in commit: $path" >&2
    return 1
  fi
  blob_size="$(git --git-dir="$git_cache_dir" cat-file -s "${commit}:${path}")" || {
    echo "::error::Could not inspect release file size: $path" >&2
    return 1
  }
  if [[ -n "$max_filesize" ]] && (( 10#$blob_size > 10#$max_filesize )); then
    echo "::error::Release file exceeds max-filesize ($blob_size > $max_filesize): $path" >&2
    return 1
  fi

  output_dir="$(dirname -- "$output")"
  mkdir -p -- "$output_dir"
  tmp="$(mktemp "$output_dir/.fetch-v41-release.XXXXXX")" || return 1
  if ! git --git-dir="$git_cache_dir" cat-file blob "${commit}:${path}" > "$tmp"; then
    rm -f -- "$tmp"
    return 1
  fi
  if ! mv -f -- "$tmp" "$output"; then
    rm -f -- "$tmp"
    return 1
  fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  if (( $# < 6 || $# > 9 )); then
    echo "Usage: $0 repo commit path output max_time max_filesize [optional] [git_remote] [git_cache_dir]" >&2
    exit 2
  fi
  fetch_v41_repo_file "$@"
fi
