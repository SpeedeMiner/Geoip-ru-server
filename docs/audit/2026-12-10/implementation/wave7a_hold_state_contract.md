# Wave 7A — HOLD failure clock and recovery CLI

**Implementation status (2026-12-14):** [#152](https://github.com/SpeedeMiner/Geoip-ru-server/pull/152). Merged 2026-12-12; final exact-HEAD CI and fixed-input replay acceptance are recorded in the PR. The Draft/acceptance notes below are historical.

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

P6 #150/P7 #151 remain unchanged. The proposed public correlator/review
changes are outside the final whole-PR scope and are restored to the
exact base blobs, together with dependent tests and documentation. Previously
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

## Durable recovery and concurrent merge

The existing trusted Python fixed-input evidence interface must supply
`fixed_input_without_retention_covered=true`, `scope_kind=PREFIX`,
the exact `scope`, and explicit UTC `verified_at`. The claim must be
at most 48 hours old, not future, and newer than the active failure
anchor. Public observations, cached BGP/RIR metadata, bare boolean
claims and ordinary previous DAT coverage cannot clear the failure clock.
The investigator's existing guard checks must pass before recovery is
recorded.

### Explicit CLI contract

Supply all three arguments: `--fixed-input-evidence PATH`,
`--fixed-input-evidence-sha256 DIGEST` (independently obtained trusted
pin), and `--fixed-input-without-retention-dat PATH`.
Missing arguments, bad pins, malformed claims or invalid DAT bytes
supply no evidence to ordinary fail-closed review. The JSON schema is
`v42-fixed-input-recovery-v1`, with exactly schema, provenance, entries.
Provenance fields: repository (canonical SpeedeMiner/Geoip-ru-server),
method (INDEPENDENT_OFFLINE_REPLAY_WITHOUT_RETENTION), source_commit,
snapshot_tag, snapshot_manifest_sha256, input_set_sha256 and
without_retention_dat_sha256. Entries are keyed by exact canonical
public IPv4 /24, with scope_kind, scope, verified_at, and the affirmative
fixed_input_without_retention_covered flag. Duplicate keys, HOST,
partial coverage, digest mismatch and RU/PRIVATE overlap are rejected.
The verified DAT bytes are parsed; the dispatcher checks freshness
relative to effective_as_of and the transition requires evidence
postdating the failure anchor. No static override proof is imported.

The pin must be obtained from a trusted independent replay producer,
not calculated from arbitrary received JSON. The producer is responsible
for verifying frozen input, source and manifest bindings, hard exclusions
and no-retention replay. The CLI validates the pin, schema and actual DAT
coverage; it does not itself execute or authenticate the producer.
Code and CLI recovery contract implemented with offline integration
regressions; exact-head test results are pending passive CI.
Automatic workflow delivery is deliberately deferred to the workflow
package F-018/F-045/F-046. No operational recovery is claimed.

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
