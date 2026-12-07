#!/usr/bin/env bash
# Source from a workflow step (after `set -euo pipefail`).
#
# v41_run_pair LABEL_A FUNC_A LABEL_B FUNC_B
#   Runs two independent shell functions concurrently. Each function's stdout and
#   stderr go to its own temporary log, each PID is awaited separately, logs are
#   printed one after the other (A, then B) and the call fails if either function
#   returned a non-zero status. Functions must only write files the other one does
#   not read or write; the caller is responsible for that.
v41_run_pair() {
  local label_a="$1" func_a="$2" label_b="$3" func_b="$4"
  local tmp pid_a pid_b status_a=0 status_b=0
  tmp="$(mktemp -d)"
  # set -e stays active inside each background subshell.
  "$func_a" > "$tmp/a.log" 2>&1 &
  pid_a=$!
  "$func_b" > "$tmp/b.log" 2>&1 &
  pid_b=$!
  wait "$pid_a" || status_a=$?
  wait "$pid_b" || status_b=$?
  v41_pair_report "$label_a" "$status_a" "$tmp/a.log"
  v41_pair_report "$label_b" "$status_b" "$tmp/b.log"
  rm -rf -- "$tmp"
  if (( status_a != 0 || status_b != 0 )); then
    echo "::error::Parallel step failed: ${label_a} exit=${status_a}; ${label_b} exit=${status_b}"
    return 1
  fi
}

v41_pair_report() {
  local label="$1" status="$2" log="$3"
  if (( status == 0 )); then
    echo "::group::${label} (exit 0)"
    cat "$log"
    echo "::endgroup::"
  else
    echo "===== ${label} (exit ${status}) ====="
    cat "$log"
    echo "===== end ${label} ====="
  fi
}
