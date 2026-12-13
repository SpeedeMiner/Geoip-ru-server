# CAS bootstrap — draft export review before #160

Status: BLOCKED pending actual CI, export review and explicit merge authorization. Addresses F-027 historical transport and F-050 metrics; F-003 server-side mutability remains. No live conditional cache or F-044 change.

## Exact proposed pin (not yet authorized)

- Source main: `f3bf76a41a0a99d9ebce2bdb090b00d56dffe65e`
- Versioned snapshot: `geoip-v41-snapshot-49141398004.1`
- Release commit: `a98546dfc097dbbc289a2a5f60dcda0709000e08`
- Independent manifest SHA-256: `acc130a23d194b1d19d4a99f11a947342d35e0d951e98352cb947e1f3e5d6556`
- Production run 49141398004: SUCCESS, PUBLICATION_GENERATION VERIFIED.
- 17 assets, 35,253,242 bytes, schema 3, review_as_of 2026-12-13.
- API metadata and source/run/tag identities matched; provenance inventory 26 rows, no explicit IPinfo/IPLocate/Discovery marker in those rows. Full contents not yet checked.

Owner requested no separate license review. Record LICENSE_REVIEW=NOT_RUN, owner-requested exception, not PASS or proof of redistribution rights. This exception covers only license review, not content/secret/lineage/integrity gates. Do not add any restricted/unknown lineage, secrets or unreviewed pins. Heuristic scanning cannot certify absence of all secrets or reconstructable restricted data. Review exact candidate and scan findings before approval; do not weaken on failure. Existing writer allowlist deliberately stays empty in this initial draft. No deployment yet.

## Scope and acceptance

Read-only bootstrap audit uses independently pinned original release fixture, existing replay verifier and exact source catalog, scans every asset, tar member and RIS inner gzip with bounds, rejects unknown nested containers, unsafe paths, unexpected provenance and credential/provider signatures. Only aggregate metrics or generic errors are logged; no raw IP tables, binary or credentials in logs. No artifact publication. Existing PR-only A/C job is repinned to this exact source and branch; writer and public reader unchanged. Historical acceptance #167 remains recorded there, not reused as current evidence. No production code/data/workflow changes.

Expected coverage zero, current NOT_MEASURED. Required: exact HEAD Full Build, lint, regression, export-audit, A first (raw and unpacked RIS hashes), C if drift/incomplete A, all invariants and staging. B not used. If main moves, synchronize, review/repin baseline and repeat; preserve candidate identity if still intended, never bypass BASE check.

## Continue in same draft PR

1. Inspect export-audit, regression, A/C, Full Build and required exact HEAD checks. Diagnose any failure without raw logs/dumps, report aggregate findings and limitations. If audit fails or uncertainty remains, keep Draft/BLOCKED; no active pin.
2. Only after content/lineage/secret review and explicit recorded owner license-review exception, propose exactly the tuple above in APPROVED_SEED_PINS (append-only); add positive/negative/boundary tests covering exact pin, tamper and rejection before writes. Do not approve any other pin. Re-run exact HEAD CI and A/C. Record actual statuses; no inherited PASS. Mark Ready only after mandatory checks. Merge only with separate explicit authorization and exact expected SHA, per project rules.
3. After merge and automatic push acceptance, service-only dispatch is authorized by the owner's request to deploy, but the connected GitHub API has no workflow_dispatch operation. If still unavailable, owner runs Actions > GeoIP locked inputs CAS > Run workflow > main with snapshot_tag, release_commit, manifest_sha256 above. Never manually dispatch production. No direct release asset creation, no release/cdn branch writes.
4. Verify seed and independent public readback jobs PASS, exact service release identity, object/index counts/digests/bytes, no client changes. Repeat same service dispatch to verify idempotency, count uploads/dedup and cold/warm transfer, requests, wall/runner time and storage separately; unavailable metrics NOT_MEASURED. First snapshot cannot establish cross-snapshot dedup. Leave #160 and other PRs untouched.

Rollback via a separate revert PR (git revert <squash SHA>); no manual release/cdn mutation or deletion of approved referenced objects. Deployment requires independently retained pins; never silently fall back to production or use CAS in production/Discovery/Admission/HOLD.
