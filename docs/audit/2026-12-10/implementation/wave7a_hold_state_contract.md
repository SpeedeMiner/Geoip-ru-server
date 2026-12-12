# Wave 7A — HOLD failure clock and public evidence freshness

Status: **BLOCKED / partial implementation; not ready to merge**.
Addresses F-036, F-049. Base `6c2f48dc03cfc25310119a72573f792812eec5df` (P7 #151 squash).
Automatic production push 48952641490 completed successfully (build and
publish). Reference release 1ad4dbdaac3fe3b67ce97d0f1b9e46e518c9bda6,
snapshot geoip-v41-snapshot-48952641490.1 (tag binding still to be verified).
No production registry or workflow edits.

## Live audit and scope blockers

F-036 originally concerns temporary-retention expiry and hard carve
precedence; F-049 originally resolves competing grace recommendations.
Wave 1 #119 made date-only retention review-only and the due-date
review window exclusive at 48h; Wave 4 #127 enforces exact scope and
typed evidence. The subsequent actual production HOLD evaluator is
`.github/scripts/v42_hold.py`, not a reviewed-unreachable/admission
reader. It verifies immutable approval/state anchors, prior and current
published DAT membership, mandatory evidence, and inclusive age <=48h.
The builder applies ordinary PRIVATE/hard/admission masks to held routes.
Its approved policy has zero entries on this base. Neither the evaluator
nor `v42_state_sync.py` (persistent concurrent state merge) is in the
authorized file scope. The latter deliberately retains the earliest anchor
or null if either side is unknown; it cannot safely reset a recovered
epoch without a separately approved recovery/merge protocol. The
evaluator also restricts which transient statuses authorize existing HOLD.
Do not bypass these checks or claim the complete production lifecycle.

P6 #150/P7 #151 already enforced 48h inclusive, no future timestamps and
no production consumer. Freshness now has source-specific declarative
policy, separate stale/invalid counters and normalized reasons; no new
vantage, authority, or equivalence-class deduplication (F-023). Previously
the scheduler could replace a future anchor with null and only reported
the due-date window, not the failure age. It now preserves the recorded
anchor locally and diagnoses anomalous state without proposing removal.

## Failure-clock diagnostic transitions (not production authorization)

| Previous failure clock | Input | Diagnostic result |
| --- | --- | --- |
| None | Existing transient failure | first_failed_at = explicit UTC effective_as_of |
| None | Unknown, incomplete without a qualifying transient failure | NO_FAILURE; no new anchor |
| Valid | Repeated failed, incomplete, unknown, stale or deferred review | Preserve first_failed_at; age from reference clock |
| Valid | Age 47:59:59 or exactly 48:00:00 | FAILURE_WINDOW_OPEN (production eligibility independently gated) |
| Valid | Age >48h | FAILURE_WINDOW_EXPIRED; remaining 0 |
| Missing/malformed existing HOLD | Any | INVALID_HOLD_STATE; no automatic action |
| Future anchor | Any | CLOCK_SKEW_FUTURE_TIMESTAMP; preserve anchor; no automatic action |
| Valid | Independent fixed-input proof / guard conflict | Existing review decision remains; anchor not reset by this partial PR |

The historical date-only DUE/EXPIRED window is a separate review grace
and remains exclusive at exactly 48h, never authorization. The approved
production failure window is inclusive at 48h. Public evidence cannot
open, extend or recover production HOLD, even when fresh. Recovery/reset
across state merge and continued authorization under new transient labels
remain BLOCKED pending explicit scope extension. Hard exclusions and
PRIVATE keep their existing absolute priority; HOST does not transfer
state to PREFIX. No automatic registry removal on anomaly.

## P1–P7 freshness matrix

| Normalized source / protocol | TTL hours | Future skew | Eligibility |
| --- | ---: | ---: | --- |
| Globalping TCP_PING | 48 | 0 | public diagnostics |
| Globalping DNS A/AAAA | 48 | 0 | DOMAIN_LEVEL |
| Globalping HTTPS_HEAD | 48 | 0 | exact target only |
| VPN Gate / VPN Obratno TCP/DNS/TLS/HTTPS | 48 | 0 | shared volunteer lineage |
| OONI WEB_CONNECTIVITY | 48 | 0 | DOMAIN_LEVEL metadata |
| Cheburcheck | disabled | 0 | auxiliary, no verified measurement time |
| RKN Test | disabled | 0 | auxiliary, unverified timezone |
| Red Atlas / RIPE Atlas | disabled | 0 | research_required, no admitted adapter |
| P6/P7 aggregation/history | source TTL | 0 | no new freshness authority |

Both endpoints of the normalized interval must be valid, aware, ordered
and at or before effective_as_of. Age > TTL is STALE_EVIDENCE, missing,
malformed, reversed, timezone-free or future interval INVALID_TIMESTAMP.
No new votes from those observations. Existing independent identity
conflict checks remain conservative. Freshness counts normalized rows
before deduplication and do not imply verified access networks or quorum.
P7 exposes aggregate counts and per-row freshness status, without raw
exit identity. No signed RF or registry consumer is introduced.

## Acceptance

Offline unit regressions added; syntax, Ruff, full tests, passive CI,
candidate invariants and actual coverage delta still BLOCKED until
verified. No external requests in new tests. Production build-affecting
scope must use variant A (all feed hashes including decompressed RIS) or,
if drift, independent double offline replay C; never variant B for a
production-relevant change. Expected no new routing basis, not a measured
zero delta. Roll back via git revert of the eventual squash in a separate
branch/PR; do not edit main/release/cdn or manually run production jobs.
