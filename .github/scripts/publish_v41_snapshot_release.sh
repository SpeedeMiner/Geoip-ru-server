#!/usr/bin/env bash
set -euo pipefail

# Reconcile only missing draft assets. Published snapshots are read-only,
# including when an expected asset is missing. Never repair one in place.
[[ "$SNAPSHOT_TAG" =~ ^(v41\.(0|[1-9][0-9]{0,5})|geoip-v41-snapshot-[0-9]+\.[0-9]+)$ ]]
source "$(dirname "${BASH_SOURCE[0]}")/v41_cdn_files.sh"
ris_assets=()
if python3 -c 'import json,sys;sys.exit(json.load(open(sys.argv[1]))["schema"] != 3)' "$RELEASE_MANIFEST"; then
  ris_assets=(v41-riswhois-inputs.tar.gz)
fi
for asset in "$V41_OUTPUT_FILE" "$OUTPUT_SHA_FILE" "$V41_MANIFEST" "$V41_QUALITY_REPORT" "$IPVERSE_BGP_ARCHIVE" "$REGISTRY_INPUTS_ARCHIVE" "$UPSTREAM_INPUTS_ARCHIVE" "$BLOCK_INPUTS_ARCHIVE" "${ris_assets[@]}" "$RELEASE_MANIFEST" "$INPUT_PROVENANCE" "${V41_CLIENT_ASSETS[@]:2}"; do
  if [[ ! -f "$asset" || ! -r "$asset" || ! -s "$asset" ]]; then
    printf 'Missing, unreadable or empty snapshot asset: %s\n' "$asset" >&2
    exit 1
  fi
done
# Recheck the extra input again at the API boundary. The provenance sidecar
# belongs to the exact release tree and was already verified at preflight.
python3 "$(dirname "${BASH_SOURCE[0]}")/verify_v41_ipverse_archive.py" \
  --provenance "$INPUT_PROVENANCE" --archive "$IPVERSE_BGP_ARCHIVE"
sha256sum -c "$REGISTRY_INPUTS_SHA"
python3 "$(dirname "${BASH_SOURCE[0]}")/bundle_v41_registry_inputs.py" verify \
  "$INPUT_PROVENANCE" "$REGISTRY_INPUTS_ARCHIVE"
sha256sum -c "$UPSTREAM_INPUTS_SHA"
python3 "$(dirname "${BASH_SOURCE[0]}")/bundle_v41_registry_inputs.py" \
  --upstream-catalog "$(dirname "${BASH_SOURCE[0]}")/../data/v41-upstream-sources.json" verify \
  "$INPUT_PROVENANCE" "$UPSTREAM_INPUTS_ARCHIVE"
sha256sum -c "$BLOCK_INPUTS_SHA"
python3 "$(dirname "${BASH_SOURCE[0]}")/bundle_v41_registry_inputs.py" --block-inputs verify \
  "$INPUT_PROVENANCE" "$BLOCK_INPUTS_ARCHIVE"
python3 "$(dirname "${BASH_SOURCE[0]}")/v41_release_manifest.py" verify . --manifest "$RELEASE_MANIFEST"
[[ "${SNAPSHOT_SHA:-}" =~ ^[0-9a-f]{40}$ ]] || { echo "::error::Missing staged snapshot SHA" >&2; exit 1; }
# Keep Wave 2 reconciliation, with a read-only published-release boundary.
# SNAPSHOT_SHA comes from the staging step, not the mutable release metadata.
python3 - "$(dirname "${BASH_SOURCE[0]}")" "$GITHUB_REPOSITORY" "$SNAPSHOT_TAG" "$SNAPSHOT_SHA" "$RELEASE_MANIFEST" \
  "$V41_OUTPUT_FILE" "$OUTPUT_SHA_FILE" "$V41_MANIFEST" "$V41_QUALITY_REPORT" "$IPVERSE_BGP_ARCHIVE" "$REGISTRY_INPUTS_ARCHIVE" "$UPSTREAM_INPUTS_ARCHIVE" "$BLOCK_INPUTS_ARCHIVE" "${ris_assets[@]}" "$RELEASE_MANIFEST" "$INPUT_PROVENANCE" "${V41_CLIENT_ASSETS[@]:2}" <<'PY'
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from v41_publication_generation import manifest_generation, reconcile_snapshot_live

repo, tag, sha, manifest = sys.argv[2:6]
paths = [Path(name) for name in sys.argv[6:]]
ref = f"refs/tags/{tag}"


def check_ref():
    actual = subprocess.check_output(
        ["git", "ls-remote", "--exit-code", "--refs",
         f"https://github.com/{repo}.git", ref], text=True, timeout=45,
    ).strip()
    if actual != f"{sha}\t{ref}":
        raise ValueError("snapshot tag differs from the staged commit")


try:
    raw = Path(manifest).read_bytes()
    generation = manifest_generation(repo, sha, tag, raw)
    expected = dict(json.loads(raw)["assets"])
    expected[Path(manifest).name] = {"bytes": len(raw), "sha256": generation.digest}
    reconcile_snapshot_live(repo, tag, paths, check_ref=check_ref, expected_assets=expected)
except (ValueError, OSError, subprocess.SubprocessError) as exc:
    raise SystemExit(f"::error::Snapshot publication rejected: {exc}") from None
PY
