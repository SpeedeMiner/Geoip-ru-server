#!/usr/bin/env bash
set -euo pipefail

# Artifact downloads do not preserve executable permissions.
tools="$RUNNER_TEMP/v41-geoip-ctl"
(cd "$tools" && sha256sum --check geoip-ctl-linux-amd64.sha256sum)
install -m 0755 "$tools/geoip-ctl-linux-amd64" /tmp/geoip-ctl
echo "GEOIP_CTL=/tmp/geoip-ctl" >> "$GITHUB_ENV"
