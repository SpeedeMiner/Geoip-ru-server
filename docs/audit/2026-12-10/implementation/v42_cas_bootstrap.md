# CAS bootstrap — draft export review before #160

Status: BLOCKED pending exact HEAD CI and final technical acceptance. Addresses F-027 historical transport and F-050 metrics; F-003 server-side mutability remains. No live conditional cache or F-044 change.

## Exact proposed pin (not yet authorized)

- Source main: `f3bf76a41a0a99d9ebce2bdb090b00d56dffe65e`
- Versioned snapshot: `geoip-v41-snapshot-49141398004.1`
- Release commit: `a98546dfc097dbbc289a2a5f60dcda0709000e08`
- Independent manifest SHA-256: `acc130a23d194b1d19d4a99f11a947342d35e0d951e98352cb947e1f3e5d6556`
- Production run 49141398004: SUCCESS, PUBLICATION_GENERATION VERIFIED.
- 17 assets, 35,253,242 bytes, schema 3, review_as_of 2026-12-13.
- API metadata and source/run/tag identities matched; provenance inventory 26 rows, no explicit IPinfo/IPLocate/Discovery marker in those rows. Historical snapshot already publicly distributed; exact pinned bytes and provenance must be verified.

Owner explicitly requested removal of the custom content/secret scanner after repeated false positives in legitimate ASN metadata and MRS. Record LICENSE_REVIEW=NOT_RUN and SECRET_SCAN=NOT_RUN (owner-requested exceptions), not PASS, legal clearance, or proof of absence of secrets or restricted derived data. This supersedes the earlier bootstrap scanning plan for this exact already-published snapshot only; it does not authorize future arbitrary snapshots. Exact pin, public provenance inventory, cryptographic integrity and existing replay validators remain mandatory. The seed allowlist remains empty pending technical acceptance. No deployment yet.

## Scope and acceptance

Read-only bootstrap audit uses the independently pinned original public release fixture, verifies every asset size and SHA-256, exact source labels and URLs, and calls existing bounded format-aware replay and ipverse validators. No heuristic scanning of arbitrary binary/text contents or credential provider queries. Existing PR-only A/C job is repinned to this exact source and branch; writer and public reader unchanged. Historical acceptance #167 is not current evidence. No production code/data/workflow changes.

Expected coverage zero, current NOT_MEASURED. Required: exact HEAD Full Build, lint, regression, export-audit, A first (raw and unpacked RIS hashes), C if drift/incomplete A, all invariants and staging. B not used. If main moves, synchronize, review/repin baseline and repeat; preserve candidate identity if still intended, never bypass BASE check.

## Continue in same draft PR

1. Inspect export-audit, regression, A/C, Full Build and required exact HEAD checks. Diagnose any failure without raw logs/dumps, report aggregate findings and limitations. If audit fails or uncertainty remains, keep Draft/BLOCKED; no active pin.
2. Only after exact public provenance/integrity validation and recorded owner license/secret-scan exceptions, propose exactly the tuple above in APPROVED_SEED_PINS (append-only); add positive/negative/boundary tests covering exact pin, tamper and rejection before writes. Do not approve any other pin. Re-run exact HEAD CI and A/C. Record actual statuses; no inherited PASS. Mark Ready only after mandatory checks. Merge only with separate explicit authorization and exact expected SHA, per project rules.
3. After merge and automatic push acceptance, service-only dispatch is authorized by the owner's request to deploy, but the connected GitHub API has no workflow_dispatch operation. If still unavailable, owner runs Actions > GeoIP locked inputs CAS > Run workflow > main with snapshot_tag, release_commit, manifest_sha256 above. Never manually dispatch production. No direct release asset creation, no release/cdn branch writes.
4. Verify seed and independent public readback jobs PASS, exact service release identity, object/index counts/digests/bytes, no client changes. Repeat same service dispatch to verify idempotency, count uploads/dedup and cold/warm transfer, requests, wall/runner time and storage separately; unavailable metrics NOT_MEASURED. First snapshot cannot establish cross-snapshot dedup. Leave #160 and other PRs untouched.

Rollback via a separate revert PR (git revert <squash SHA>); no manual release/cdn mutation or deletion of approved referenced objects. Deployment requires independently retained pins; never silently fall back to production or use CAS in production/Discovery/Admission/HOLD.
