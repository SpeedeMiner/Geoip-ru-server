# Wave 7C — raw-source LOO isolation and F-017 disposition

Date: 2026-12-11. Addresses F-022 and F-017; diagnostic only, no production pruning.

## Reproducible evidence

- Base main: `736cd5d88ef5f87aabfa9f2e595a30c0bbc477bf`; measured branch HEAD: `0a65c4935f8caa4314a00856821b6da03adde1a1`; GitHub PR merge-test commit `76c57ee106f0d322118ea0f727122fe4dfbea9dc` has exactly the same tree and parents base + measured HEAD.
- PR [#132](https://github.com/SpeedeMiner/Geoip-ru-server/pull/132), [read-only LOO run 48729950156](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48729950156), [compact JSON artifact 16495225761](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48729950156/artifacts/16495225761); downloaded ZIP SHA-256 verified: `afad3b4ae1b1ef33078cfe1f17480be3952335fa0c94d5d34475f140c0b379c5`.
- Pinned snapshot `geoip-v41-snapshot-48506923416.1`, review date 2026-12-10, release `f312207b18909b7de300fb54932c6278b71be80b`; manifest SHA-256 `76d91832df1117e7415e6ca2ff6635d35f53c512358e14050958bd984158e31e`; DAT SHA-256 `4bdcff183610795e0399238bf6412db1dc520fa3c1b21e30eee8c1a9f2aa9e22`. Exit 0, offline namespace required, client parity true, Go engine, read-only links, four workers, 300s per scenario, 519.541872s total.
- Wave 0: 26 measured / 13 not_isolated / 11 retired. Wave 7C: **34 measured / 5 requires_builder_hook / 11 retired / 0 not_isolated / 0 errors or timeouts**. All 13 formerly unisolated boundaries have concrete outcomes; eight measured, five explicitly blocked. F-022 diagnostic gate addressed; full raw isolation remains false, not a claim that all sources can be removed.

## Raw scenarios

Address deltas below are gain/loss relative to fixed baseline, not net counts. Zero means exact interval equality; mask equality covers P08/P09/P10/P11/mandatory. RSS is KiB per worker, not concurrent aggregate. Bytes are attributable input size, not realized transfer savings. Baseline: 34.445538s, 1056836 KiB.

| Raw source | Status | Input bytes | Wall s | Peak KiB | RU v4/v6 gain/loss | PRIVATE v4 gain/loss | PRIVATE v6 gain/loss | Guard / mask result |
|---|---|---:|---:|---:|---|---|---|---|
| antifilter-ipresolve-raw | measured | 2622450 | 63.162172 | 1036988 | 0/0 both | 0/0 | 0/0 | both applied; equal |
| iana-v4 | measured | 2478 | 69.102466 | 1038352 | 0/0 both | 514/0 | 0/0 | both applied; equal masks |
| iana-v6 | measured | 2300 | 69.047097 | 1040484 | 0/0 both | 0/0 | 2614531780822362369849594740739/18446744078004518912 | both applied; equal masks |
| ris-raw | measured | 6924208 | 47.849674 | 1040132 | 0/0 both | 0/0 | 0/0 | global applied; IPv6 guard skipped; equal masks |
| raw:delegated-afrinic-latest | measured | 495954 | 52.722138 | 1029552 | 0/0 both | 0/0 | 0/0 | global applied; IPv6 guard skipped; equal masks |
| raw:delegated-apnic-latest | measured | 4370631 | 54.131806 | 1029468 | 0/0 both | 0/0 | 0/0 | global applied; IPv6 guard skipped; equal masks |
| raw:delegated-arin-extended-latest | measured | 12953181 | 52.743364 | 1029600 | 0/0 both | 0/0 | 0/0 | global applied; IPv6 guard skipped; equal masks |
| raw:delegated-lacnic-latest | measured | 4597371 | 54.324442 | 1042976 | 0/0 both | 0/0 | 0/0 | global applied; IPv6 guard skipped; equal masks |
| raw:delegated-ripencc-latest | requires_builder_hook | N/A | N/A | N/A | N/A | N/A | N/A | production RIR ASN registry sanity gate |
| ipverse-raw | requires_builder_hook | N/A | N/A | N/A | N/A | N/A | N/A | required nonempty archive; bound provenance/RIS/overlay/index |
| loyalsoldier-private | requires_builder_hook | N/A | N/A | N/A | N/A | N/A | N/A | extraction and reports require nonempty PRIVATE |
| antifilter-ip-raw | requires_builder_hook | N/A | N/A | N/A | N/A | N/A | N/A | blocked preparer requires >=1000 current hosts; no empty fallback |
| v38-legacy-advisory | requires_builder_hook | N/A | N/A | N/A | N/A | N/A | N/A | blocked preparer requires >=1000 baseline records and historical feeds |

For blocked rows performance/delta N/A, not zero (artifact still contains input metadata). IANA re-extracts from the retained family, rather than subtracting private intervals. RIS uses a verified UNKNOWN bundle and separate index; four RIR omissions use explicit unavailable provenance, not fictitious downloaded registries. No measured RIR omission changed the selected ASN registries. ipresolve uses the production EMPTY_FALLBACK_V38_PINNED_BASELINE. No active RU/private or hard overlap in any of the 34 measured rows; baseline mandatory overlap remains zero for all eight raw measured rows. Existing reviewed-rkn materialized omission violates fixed baseline mandatory exclusions, while telegram/other guard omissions may change masks. Such counterfactuals are not admissible production changes.

## F-017 — B: CLOSE F-017 AS WONTFIX / NO-OP

No production pruning PR. Eight advisory scenarios (seven previously measured materialized + raw ipresolve) preserve exact RU/PRIVATE, all five masks and both guard statuses. The raw ipresolve omission costs 63.162172s / 1036988 KiB versus 34.445538s / 1056836 KiB baseline; no demonstrated production transfer or wall-time saving. Materialized advisory omissions still use original readers, and timings compare parallel workers against the full baseline path; even resolver-only (41.924176s / 396844 KiB) is not proof of production-path savings. No combined omissions, multi-snapshot diagnostic parity or actual production unavailable-feed savings established. Remaining five gates require production hooks or redesign; do not weaken them. Preserve PRIVATE, all guard/decision inputs and advisory discovery/reporting. This is a scoped no-op disposition, not proof that future redesign cannot yield savings.

## Acceptance and rollback

- PASS: current main base and exact pinned baseline; isolated branch, only audit scripts, diagnostic workflow and these two audit documents. The measured merge-test tree matches branch HEAD.
- PASS: lint/syntax [48729950236](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48729950236), LOO unit tests, snapshot replay, shared Go index and scenario run; corporate evidence [48729950407](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48729950407). One extra corrective commit was needed for Ruff PLW1510 before successful measurement.
- PASS: fixed baseline exact RU/PRIVATE deltas zero (RU 51978428 v4 / 931513695203560218139836557557760 v6; PRIVATE 592708862 v4 / 4325545831231176725068219651071148031 v6); active and baseline mandatory invariants true, both guards applied. [Regression 48729950208](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48729950208) passed policy gates, compilation/client parity, full offline replay and publication preflight (no writes). Independently downloaded [replay artifact 16495321300](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48729950208/artifacts/16495321300): all four client files and four checksums byte-identical to its own pinned snapshot, source commit matches measured merge-test commit.
- Live-source PR candidate is not the frozen LOO replay: [delta artifact 16495775122](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48729950208/artifacts/16495775122) reports IPv4 +4352/-1024, IPv6 +79229371440083952222718656512/-0 relative to its then-published release; PRIVATE unchanged; no foreign IPv6 overlaps or listed CDN delta overlaps. Addition/removal trace steps and policy gates passed. These are observed rolling-input changes, not a zero-live-delta claim; no production logic/data changed. Zero code-induced delta demonstrated on fixed replay. HOLD logic and v41 client names untouched (N/A for behavioral change).
- No manual production workflow dispatch, no release/cdn modifications. At evidence recording, passive checks for the measured HEAD were complete; docs-only commit checks are assessed separately before merge. Rollback via a new PR using git revert (git revert -m 1 for a merge commit); never manually edit release/cdn.
