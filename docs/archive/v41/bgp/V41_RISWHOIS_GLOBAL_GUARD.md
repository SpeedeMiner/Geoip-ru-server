# v41 RISwhois and global infrastructure guard

Approved rollout: a single draft PR, two phases. Phase 1 is advisory only:
RISwhois snapshot and origin registry, shadow audit, CI evidence. Phase 2 may
activate (G intersect B) minus A only after the phase 1 CI evidence is reviewed.
No automatic merge or mark-ready. The two categories and four client files
remain unchanged.

Raw gzip files and v41-riswhois-inputs.tar.gz must never be committed to main,
release, cdn, or any other branch. Store only as Actions artifacts and, when
snapshot publication integration is complete, immutable snapshot assets.
A failed or incomplete RIS source must be explicit UNKNOWN, not proof of
absence; the existing release remains fail-open.

Hydra, independent service sources and ambiguous MOAS are not automatically
removed. Their intersections must be visible in the global infrastructure
audit. Preserve CORE_CORPORATE, BYOIP, LOCAL_CLOUD, exact /32 and /128
admissions and all existing mandatory PRIVATE/Telegram precedence.

The global registry starts as SHADOW_ONLY. RDAP evidence URLs are review
targets, not proof of verification. No ASN may be promoted to an active
policy until ownership and conflicting origin evidence are reviewed.

Phase 1 must report the 75 corporate ASNs (including the five absent in
ipverse), actual RIS-only intervals, the pinned release baseline
geoip-v41-snapshot-47520703620.1, and the AWS / global GeoIP-only intersection.
Do not enable the mask based on a partial audit. Offline replay and all
required CI checks must pass before asking for final approval.

## Phase 2 (draft; no publication authorization)

The guard uses the legacy final DIRECT output as its upper bound, and
requires exact raw geographic input evidence. Independent admissions
(including literal static overrides, regional resources, reviewed company
origins and measured CDN hosts) are protected. RIS origin evidence requires
five peers on both sides. The ipverse snapshot is a separate aggregated
inventory with no peer count; explicitly low-visibility matching RIS
conflicts cannot be promoted by it. Equal/more-specific non-global
origins protect only the part on which they are at least as specific.
Less-specific covers and weak routes are diagnostic only. The release
gate independently recomputes exact coverage from pinned inputs.

Schema 3 binds the RIS archive in the versioned snapshot release asset.
The archive is never copied into a Git tree or CDN branch. The old daily
RIPEstat corporate sweep is removed. The draft must remain unmerged until
CI, golden routing tests and the full network-isolated replay are reviewed.


### Unobserved non-regional GeoIP-only IPv6 guard

After the existing Global Infrastructure Guard, remove only complete canonical IPv6 CIDRs with no interval intersection in frozen ipverse or RISwhois at any positive visibility (ignore RIS routes shorter than /12), no intersection with any RU/BY/KZ record from all five delegated RIR snapshots, and no intersection with independent admissions, corporate/core/shared/local-cloud/BYOIP, overrides, reviewed operators, service protection, Hydra DIRECT/WHITELIST, or golden fixtures. Partial intersection preserves the entire CIDR. No additions, no IPv4 or PRIVATE changes, no client format changes. Missing, unbound or malformed evidence skips this guard and records zero removals in quality and manifest; existing mandatory source-integrity checks elsewhere are not weakened. Absence from these snapshots is not proof of global unroutability. The same guard is recomputed at the build validation and release gates, and on frozen offline replay. RIR group counts and exact address-space delta are recorded in the manifest. Publication bounds remain 1% for IPv6; if exceeded, review the exact candidate and use the existing workflow_dispatch reviewed_geoip_sha256 input only for that exact DAT SHA-256. A new build with different inputs must be reviewed again. No automatic override.
