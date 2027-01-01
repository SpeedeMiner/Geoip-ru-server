# Verify the inputs and client output of an offline v41 replay

Use `geoip-ctl restore-snapshot` (Go) with a local Git installation. It does not fetch files, build a release, or
publish anything. It verifies **local** snapshot inputs and the six local
client files. It does not approve the routes contained in those files or
validate a fresh report against the text of a historical audit.

## Source LOO regression checks

The [source LOO workflow](../.github/workflows/v42-audit-source-loo.yml) runs `audit ground-truth` against the candidate and baseline, then `audit localize-regression` when a regression is found. If a previous localization report is available, `audit verify-fix` compares it with the new result. For a manual run, `localization_artifact_run_id` supplies `LOCALIZATION_RUN_ID`; for a PR without that input, the workflow searches recent failed runs on the PR branch for a matching localization artifact. Missing prior evidence leaves fix verification unavailable.

## Policy reference date

The replay environment must contain the pinned snapshot `review_as_of` as
`V41_REVIEW_AS_OF` in canonical `YYYY-MM-DD` UTC form. The replay runner
validates and exports this value before extraction or policy building. The
builder resolves one date and explicitly passes it to dated CDN,
reviewed-unreachable, overlay and retention policy checks. Validators run
inside the same explicit replay environment use the same date. Without an
explicit replay reference, live admission validation uses the current UTC
date; an old candidate manifest alone must never exempt stale evidence.
Report generation timestamps can differ; the deterministic contract concerns
RU and PRIVATE routing intervals and client binaries.

## Publication pointers are not interchangeable

- GitHub Release downloads at `releases/download/latest-geoip-client-v41/<asset>`
  are rolling client assets. The Git tag of the same name can still point to
  an older commit; its Git tree is not the current release manifest.
- The `release` branch points to the promoted generation. Pin its full commit
  SHA before reading the manifest; do not use a moving branch as replay identity.
- A versioned snapshot (`geoip-v41-snapshot-<run_id>.<attempt>` or explicitly
  requested `v41.N`) identifies a specific release commit and its assets.
  Verify the tag target, independent manifest SHA-256 and asset hashes.
- The `cdn` branch and jsDelivr `@cdn` deliver the stable client filenames;
  verify delivered bytes against the same promoted manifest, not the rolling
  Git tag. CDN/rolling readback can lag promotion. They are not replay inputs.

Historical Hydra policy manifests remain historical records: the old safety
flag could be true in v42 even when both sources were advisory-only. New
manifests retain the flag name but set it false for v42 and true for legacy;
raw counters remain raw, and the added eligible/admitted counters describe
policy coverage, not independent marginal contribution.

## Verify and restore the build inputs

1. Resolve the versioned snapshot tag to the independently trusted release
   commit. Get the release manifest from that pinned Git commit and verify
   that its SHA-256 matches the manifest in the versioned release download.
   A hash supplied only by the same download is not an independent pin.
2. Download the four archives and provenance TSV to a local directory
   (`$INPUTS`). Use the exact file names below. Do not use rolling aliases
   such as `latest` or `release` as input identities.

   - `as-ip-blocks.tar.gz`
   - `v41-registry-inputs.tar.gz`
   - `v41-upstream-inputs.tar.gz`
   - `v41-block-inputs.tar.gz`
   - `geoip_RU_input_provenance.tsv`

3. Run from a checkout containing the tool. Supply a local repository
   (`$SOURCE_REPO`) holding the original source commit listed in the pinned
   manifest. Supply a **new** destination outside both input and source
   directories, with an existing parent.

```bash
geoip-ctl restore-snapshot \
  --manifest "$MANIFEST" --manifest-sha256 "$MANIFEST_SHA256" \
  restore-inputs --inputs "$INPUTS" --source-repo "$SOURCE_REPO" --output "$WORK"
```

The tool checks the current v41 manifest schema, verifies all five input
sizes and digests, and reuses the existing archive/provenance validators. It
gets the upstream catalog from the exact local Git object even if the working
tree differs. It refuses Git transports, existing destinations and duplicate
output names across archives. On success, stdout is JSON with the exact
source and restored file names. The public production snapshot
`geoip-v41-snapshot-43747743430.1` restores 38 files. Its pinned release
commit is `e20cf733a13d92040134895ebd580b7c9060fa3b`, source commit is
`c0d2a01ba1fb5f5c0e48965d614945348083a900` and exact manifest SHA-256 is
`628a40ddce0118c47dce1b1e9a1b2028868caeb88a69946e837e6d4cac2c6d19`.

## Compare a local replay against the pinned client files

Build using the historical source commit, its pinned toolchain, and the
original UTC date for the RIR reference checks. This tool does not run the
historical source or binaries itself. For the published example the date
was 2026-11-15. See the
[historical build workflow](https://github.com/SpeedeMiner/Geoip-ru-server/blob/c0d2a01ba1fb5f5c0e48965d614945348083a900/.github/workflows/geoip-v41.yml)
and follow the input restoration and local replay procedure described in this document.

```bash
geoip-ctl restore-snapshot \
  --manifest "$MANIFEST" --manifest-sha256 "$MANIFEST_SHA256" \
  compare-client --replay "$WORK"
```

The comparison prints one JSON row per file with expected and observed
size and SHA-256, or a read error. Schema 1 covers the historical DAT and two
SRS files with their checksums. Schema 2 also requires the RU MRS and its
checksum and rejects PRIVATE MRS. To regenerate MRS when replaying a schema 2
snapshot, use the pinned compilers and CLI in the [MRS compatibility guide](V41_MIHOMO_MRS_COMPATIBILITY.md).
Exit 0 means all required files match. Exit 1 means at least one client file did
not match or could not be read. Exit 2 means invalid manifest, malformed
invocation, or unsuccessful restore. Failure does not replace existing
files. A fresh quality report and policy manifest can have different
generation timestamps even when all client files match.

## Schema 3: RISwhois and complete offline CI rebuild

Schema 3 retains the same client file inventory, and additionally binds
v41-riswhois-inputs.tar.gz. Download that asset with the other snapshot
archives. The raw RIS gzip files are not Git or CDN files. The verifier
validates the compressed bundle and its per-family URL, byte count and hash.
An unavailable family is explicitly recorded and has no RIS evidence.

The pull-request workflow verifies all input assets, restores them into a
fresh directory, copies the pinned tool binaries and invokes
replay_v41_offline.sh without network access. The source date is pinned to
the original policy review date. The DAT, RU and PRIVATE SRS and RU MRS
plus four checksum sidecars must match byte-for-byte.

### Optional verified HOLD inputs (v42)

A nonempty reviewed HOLD policy uses `temporary_hold.context` in the policy manifest to pin the exact UTC `effective_as_of`, prior release and initial release manifest hashes, and review-state commit/hash. Before entering the network namespace, restore the matching source revision and run:

```bash
geoip-ctl hold prepare --repository SpeedeMiner/Geoip-ru-server \
  --replay-policy-manifest /verified/geoip_RU_v41_manifest.json \
  --output /absolute/new/hold-inputs
```

This pre-isolation retrieval reads only the pinned immutable commits, never the moving release/state refs. Supply the absolute restored directory as `V42_HOLD_INPUTS` in the NUL-delimited replay environment if the manifest has a non-null context. Keep `V41_REVIEW_AS_OF` from the verified policy manifest. Missing context in the original manifest reproduces denied HOLD, and an empty ledger needs no additional inputs. Never use an old context for a live build. The existing release manifest and client asset inventory are unchanged.
