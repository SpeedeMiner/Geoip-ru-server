# Wave 7A — HOLD failure clock and public evidence freshness

Status: **Draft; expanded HOLD epoch implementation, acceptance pending**.
Addresses F-036, F-049. Base `6c2f48dc03cfc25310119a72573f792812eec5df` (P7 #151 squash).
Automatic production push 48952641490 completed successfully (build and
publish). Reference release 1ad4dbdaac3fe3b67ce97d0f1b9e46e518c9bda6,
snapshot geoip-v41-snapshot-48952641490.1 (tag binding verified through GitHub refs API).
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
Its approved policy has zero entries on this base. The initial scope excluded both the evaluator and persistent state merge.
The maintainer explicitly expanded scope in PR #152. The follow-up
implements exact PREFIX recovery and failure epoch merging without
changing the approval registry or importing public measurements.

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
| Valid | Fresh exact PREFIX fixed-input proof, newer than first failure | Clear anchor; persist recovery watermark |
| Valid | Guard conflict | REVOKED; no authorization; no automatic recovery |

The historical date-only DUE/EXPIRED window is a separate review grace
and remains exclusive at exactly 48h, never authorization. The approved
production failure window is inclusive at 48h. Public evidence cannot
open, extend or recover production HOLD, even when fresh. Recovery/reset across merge uses a durable exact-scope watermark.
UNKNOWN, NEEDS_RECHECK and STALE_EVIDENCE can preserve existing approved
HOLD only inside the original window and all mandatory evidence bounds. Hard exclusions and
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

## Durable recovery and concurrent merge

The existing trusted Python fixed-input evidence interface must supply
`fixed_input_without_retention_covered=true`, `scope_kind=PREFIX`,
the exact `scope`, and explicit UTC `verified_at`. The claim must be
at most 48 hours old, not future, and newer than the active failure
anchor. Public observations, cached BGP/RIR metadata, bare boolean
claims and ordinary previous DAT coverage cannot clear the failure clock.
The investigator's existing guard checks must pass before recovery is
recorded. No new CLI input or workflow producer is introduced.

A successful transition removes `first_failed_at` and persists
`hold_recovery` (scope, scope kind, evidence instant, confirmation
instant, fixed-input basis). The evidence instant is the watermark;
reading or merging never refreshes it. A recovery eclipses older or
equal anchors, but not a genuinely later failure. Unknown newer legacy
history or invalid markers fail closed. An expired active epoch remains
expired until independently confirmed recovery. The next qualifying
failure after recovery uses its explicit effective_as_of; a new
maintainer approval is required for that exact new anchor before
production routing HOLD may occur. Existing previous DAT bindings,
mandatory evidence TTLs, hard masks and PRIVATE precedence remain intact.

The recovery marker is a durable state tombstone, not a new DIRECT
authorization. It is retained even after the next failure and merged
before historical entries can resurrect an old anchor. An old worker
with a later checked_at cannot restore a superseded anchor. HOST or
different PREFIX proofs cannot reset a PREFIX epoch.

## Acceptance

Initial HEAD passed full passive CI (998 tests, 1322 subtests, 6 skipped),
including self-replay and staging preflight. Variant A detected 3/28
changed input hashes (AFRINIC and decompressed RIS v4/v6). The new HEAD
must independently pass syntax, Ruff, full tests, passive CI, candidate
invariants and variant A/C; the previous HEAD's checks are not transferable.
No local checkout is available in the sandbox; the GitHub API archive
endpoint is rejected and DNS fails. A fixture replay, if possible,
will be documented separately and cannot substitute for production C. No external requests in new tests. Production build-affecting
scope must use variant A (all feed hashes including decompressed RIS) or,
if drift, independent double offline replay C; never variant B for a
production-relevant change. Expected no new routing basis, not a measured
zero delta. Roll back via git revert of the eventual squash in a separate
branch/PR; do not edit main/release/cdn or manually run production jobs.
