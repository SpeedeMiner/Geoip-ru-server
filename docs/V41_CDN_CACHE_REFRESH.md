# v41 client-only jsDelivr delivery

The supported CDN alias is the `cdn` branch. It contains four client binaries, the plaintext CIDR list, and the RU MRS and text sidecars.

| Client | Rolling URL |
| --- | --- |
| Xray | [geoip_RU.dat](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.dat) |
| sing-box RU | [geoip_RU.srs](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.srs) |
| sing-box PRIVATE | [geoip_PRIVATE.srs](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_PRIVATE.srs) |
| mihomo RU | [geoip_RU.mrs](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.mrs) |
| mihomo RU checksum | [geoip_RU.mrs.sha256sum](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.mrs.sha256sum) |
| Router/firewall CIDRs | [geoip_RU.txt](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.txt) |
| Router/firewall CIDR checksum | [geoip_RU.txt.sha256sum](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.txt.sha256sum) |

The RU MRS and plaintext CIDR sidecars are mirrored. Other checksums, source DATs, manifests,
archives and audit reports stay on GitHub. PRIVATE MRS is not part of any release.
Old `@release` CDN links are not refreshed or supported. This design
does not revoke previously cached URLs or stop someone from requesting a
different public GitHub ref through a third-party cache.

The production v41 job publishes the CDN branch after publishing and
verifying the release. The manual repair path reuses an existing release.
Both compare the public rolling GitHub assets with the promoted release
commit before writing to CDN. A production run also checks the fallback tag,
the snapshot marker and the versioned downloads before updating `cdn`.
The separate repair workflow reuses the verified rolling release. Both
derive a fresh tree from the allowlisted, checked
GitHub blobs, never from an unrestricted copy of `release`. The branch
starts from a root commit and subsequent updates are fast-forward and
compare-and-swap protected. Unchanged bytes do not create another commit.
GitHub checksum sidecars are checked before the branch moves. The first
RU MRS publication can upgrade the exact legacy three-file CDN tree in place.

After the Git update, both paths wait for GitHub Raw to serve all seven files
from the exact CDN commit. If that check fails, they skip the cache purge.
All five rolling URLs are then read back before any purge. Normal publication
purges only initially mismatching files whose blobs changed relative to the
CAS-checked previous CDN tree. A resumed pending generation or explicit repair
may purge an initially mismatching unchanged file, since the CDN ref may already
contain the target bytes. Matching files are never purged by delivery.
Each selected URL is purged at most once; responses must confirm the exact path
and providers. Regardless of purge confirmation, only failed read-backs are
retried after 5, 15, 30, 60 and 120 seconds (230 seconds total waiting).
All five downloads must match before strict delivery succeeds; no pending
generation is completed on a remaining mismatch.
The Actions summary reports whether the origin or public CDN was unconfirmed
and points to the GitHub Release fallback. Production links to the exact
versioned snapshot published by that run. The standalone repair links to
the current rolling GitHub Release it just verified. The production job only prints
jsDelivr download URLs as verified when all five public downloads match.
A GitHub release may still be edited unless the repository enforces immutable
releases.

## Move clients from `@release` to `@cdn`

- For this repository's Xray DAT or sing-box rule-set URL, replace only
  `@release` with `@cdn`. Keep the filename and client rule configuration.
- RU MRS and plaintext CIDR checksums use jsDelivr URLs. Leave other checksum
  and audit URLs on GitHub Release or GitHub Raw.
- For a reproducible deployment, choose a versioned GitHub snapshot and
  verify the downloaded file using the checksum from that same snapshot.
  Do not mix a rolling binary with a checksum from another release.
- Removing the published legacy links and purge calls does not remove
  previously cached URLs. Other public GitHub refs are outside the
  scope of the client-only `@cdn` branch.

## Repair CDN from the current GitHub release

In GitHub Actions, run **Repair GeoIP v41 client CDN** on `main`. GitHub
offers this action once the workflow is present on the default branch.
It does not build GeoIP, retag anything, update `release`, or upload
GitHub assets. It waits in the same bounded queue as production v41,
so neither workflow replaces another queued production run.

Before touching `cdn`, repair checks the four client binaries and plaintext
CIDR file, plus their GitHub checksum sidecars, against the promoted `release` commit.
If the GitHub rolling release is missing or out of sync, repair stops
without moving `cdn`. If the public CDN fails read-back after the branch
is updated, repair reports failure. Once GitHub is correct, running
repair again is safe and does not create an extra commit for the same bytes.

For a manual retry of the cache refresh only, first confirm the intended
`cdn` commit, then run the script from the source checkout.

```sh
GITHUB_REPOSITORY=SpeedeMiner/Geoip-ru-server bash .github/scripts/purge_v41_jsdelivr.sh
```

## Audit the public channel without publishing

```sh
geoip-ctl audit cdn-public --edges --verify-git-tree --verify-snapshot
```

This read-only command uses git to resolve the current `cdn` commit and
requires the jsDelivr tree and flat inventories to contain exactly the
seven CDN files. It compares their hashes and sizes with pinned GitHub
Raw and the actual CDN downloads. With `--edges` it also checks Fastly and
Gcore. With `--compare-release` it also reads all five client files and sidecars
from both the current pinned release commit and the rolling GitHub Release
asset URLs. It fails if either branch moves during the check. Without this flag it checks internal CDN consistency only.
When verifying a specific publication, pass both `--cdn-sha` and
`--release-sha` from its publish log. The latter also enables release
comparison without requiring `--compare-release`. The `--verify-snapshot`
flag also verifies the exact versioned fallback and its checksums using the
tag recorded in the promoted release. To check a specific run, pass its
`--snapshot-tag` explicitly. Use `--fallback-only` to check the versioned
GitHub assets and promoted Git commit while skipping the CDN and rolling
GitHub downloads, for example during a CDN outage. The optional
`--verify-git-tree` also reads the GitHub root tree for the pinned CDN commit
so an old jsDelivr index cannot hide an extra entry in a new commit. This flag
uses the public, unauthenticated GitHub API and does not require a token.
A mismatch exits nonzero. During normal cache propagation, retry or use
GitHub Release directly. This command neither purges nor changes a ref.

When the CDN index and actual downloads disagree, run the optional
plane-by-plane diagnostic:

```sh
geoip-ctl audit cdn-public --diagnose-planes --edges --verify-snapshot
```

The reference is the exact five-file Git tree and its pinned Raw blobs,
verified against their Git object IDs and then hashed with SHA-256. The
report compares rolling and SHA-pinned tree/flat catalogs, checks every
expected download from the selected endpoints, and verifies the promoted
and rolling GitHub Release. Here `--verify-snapshot` adds the versioned
fallback. An outdated catalog is reported separately from outdated
download bytes. Either still fails the command. This flag only adds
read-only diagnostics and is not used by the publishing workflows.

## Automated Production Health monitoring and bounded CDN repair

The daily [Production Health Monitor](../.github/workflows/v42-production-health.yml) (`30 4 * * *` UTC, `geoip-ctl maint health` / [`internal/maint/health/health.go`](../internal/maint/health/health.go)) verifies SHA-256 parity of the client files (`geoip_RU.dat`, `geoip_RU.srs`, `geoip_PRIVATE.srs`, `geoip_RU.mrs`, `geoip_RU.mrs.sha256sum`, `geoip_RU.txt`, `geoip_RU.txt.sha256sum`) across the promoted `release` manifest, `release` and `cdn` branches, GitHub Rolling and versioned Snapshot Releases, and `cdn.jsdelivr.net/@cdn`.

- If origin (`release`, GitHub Release, and rolling assets) is healthy and within the 30-hour age window, but `cdn` or `cdn.jsdelivr.net/@cdn` is stale (`CDN_STALE`), the monitor dispatches at most **one** bounded run of `geoip-v41.yml` per incident through its `repair-generation` job, passing `repair_identity` and `repair_nonce` (`cdn_repair_count < 1`, skipped if a build is already in progress), followed by `--readback` verification. `geoip-v41-cdn-repair.yml` is a manual emergency fallback available only through `workflow_dispatch`.
- If the repair budget is exhausted, or if origin/manifest/hashes disagree (`DELIVERY_MISMATCH`, `SOURCE_UNAVAILABLE`, `POLICY_VIOLATION`), automated repair stops and opens or updates a single deduplicated issue labeled `production-health` (automatically closed once health returns to `HEALTHY`).

[Cutover runbook](archive/v41/cdn/V41_CDN_CUTOVER_RUNBOOK.md) · [Publication journal](archive/v41/cdn/V41_CDN_PUBLICATION_JOURNAL_20261115.md).
