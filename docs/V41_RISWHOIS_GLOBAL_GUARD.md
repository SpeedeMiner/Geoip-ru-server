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
