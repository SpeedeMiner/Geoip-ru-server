# F-043 Hotfix — RIS overbroad semantic gate

## Execution State

| Field | Value |
| --- | --- |
| Target ID | F-043 |
| Base main SHA | `0bcf9c08c508c218c97b2d9fce875f84afe911cb` |
| Branch | `fix/v42-ris-overbroad-semantic-gate` |
| Failed run/job | [48782430079 / 149977440352](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48782430079/job/149977440352) |
| Failed source SHA | `2bb0321f8438a7745305304b7e41caaf4765a09a` |
| Candidate artifact | `16522173149` |
| Prior release snapshot ID/tag | `478108366` / [geoip-v41-snapshot-48776567458.1](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-48776567458.1) |
| Prior candidate artifact | `16518188330` |
| Stage A | DONE |
| Stage B+C | PARTIAL (Deferred to PR CI: full pytest + Ruff; full-file syntax/import checks also pending) |
| Stage B+C code/test commit | `b835c42fc9ff4f4e9b34c4e507ad8807e2510dd8` (NO-GO regression fix; initial implementation `092064ab1ffb16acdd027ea27fe215c7f3a88efa`) |
| Pre-Stage-D Gate (3/3) | PASS (3d accepted: Git-pinned TSV + independent Global Guard registry_sha256) |
| Stage D | DONE |
| Full original semantic CLI / policy rebuild | NOT RUN in this environment; real frozen RIS A/B and independent interval audit completed; not a full production replay PASS |
| Scope Check (3 files) | PASS |
| Report Frozen | YES |

## 1. Stage A — Root Cause & Safety Proof

### 1.1 Evidence and chain of custody

2026-12-11 UTC. GitHub API only for repository access; no clone, no run/retry, no publication changes. Frozen artifacts downloaded through Actions API and processed locally without emitting bulk CIDR/BGP data. The main ref was read before analysis and rechecked immediately before branch creation. F-043 in FINDINGS.tsv describes source-semantic health, not a mandate to waive legitimate policy drift.

* Failed artifact ZIP SHA-256 `7d91157d8c188a377cb33c7a6e033ff8fbca4374765437ca0fe84e1a31c448c4`, 44,059,070 bytes; matches API digest. Failed candidate release manifest SHA-256 `b571325ebbe46713cb7eac67b444720cfe5ed42429bbd8a5a605045629eaff0c`.
* Prior artifact ZIP SHA-256 `ed757adade33f71340adfb7d45048c5bf60e587b75a404884a70b38566a0d01d`, matches API digest. Prior run 48776567458, source SHA `2f43fdd4ebd7e91a96bd6ae890d634af83f8113f`. Immutable snapshot published 12:01:49 UTC, before failed job. Prior artifact release manifest SHA-256 `865dee0091dcda069dad52e9eb2c8112885605d6c154ffcba661232dd4447961` and policy manifest SHA-256 `4787278bc6a29c2858cebae98f65b2598f34f5810f8a5400d0e7608deb3b659e` exactly match snapshot asset metadata (IDs 865207050, 865203731). Prior RIS archive matches immutable asset 865206616. Prior DAT matches immutable asset 865202963. This verifies that the prior artifact bytes used for the comparison represent the published snapshot rather than a mutable rolling release.

| Input | Prior | Candidate |
| --- | --- | --- |
| RIS bundle SHA-256 | e9a16b18f7ab2eecad586051fa7b5f0fc838abdd12d80028be25a582ad617f7f | 14777646f5e427cbb909266dcf943c23a047248d8d2678c341cfa1cd2e0e4572 |
| IPv6 gzip SHA-256 | fcd4daeaf64694383ae25a3ff6552423a1d7d7ca602c303b2f7593eff03c04d1 | 436a806e73d0e3f7594233cdd3106344893cc0027d58a2793acd9f39fa126953 |
| IPv6 dump generated UTC (header, agrees with Last-Modified) | 2026-12-11 11:46:47 | 2026-12-11 12:28:24 |
| IPv6 fetched UTC | 11:51:22.139427 | 12:29:20.437976 |
| IPv6 parsed raw rows (manifest) | 323154 | 323192 |
| Broad distinct IPv6 prefixes after default/mapped exclusion | 1 | 2 |

Both families' gzip hashes verified against each bundle manifest. ipverse archive is byte-identical in both snapshots: SHA-256 `8ba1dae584835838c27ea8e66b237e071b211d832dd9466216b01ffc710a0da8`.

### 1.2 Exact anomaly and failure

New raw route: `24785\t2000::/3\t1` (one origin AS24785, one observing peer; no AS_SET or MOAS for this prefix). Prior broad inventory consists of one distinct /6; candidate retains it and adds the /3 which contains it. Default routes do not enter the inventory (v41_riswhois.py:49–51). The new row is valid structurally and is classified as broad because /3 < MIN_RIS_PREFIXLEN=12, before visibility bucketing (validate_v41_source_health.py:620,639–651). It is not a strong observation (MIN_PEERS=5). Exact added interval size = 2^125 − 2^122 = 37218383881977644441306597687849648128; removed=0. This exactly matches the job's RIS:broad IPv6 row.

On pinned main, validate_v41_source_health.py:661–695 compare_ris_inventory adds NEW_OVERBROAD_RIS_PREFIX for any newly seen broad CIDR and sets semantic_status=FAIL and needs_review=True. main():768–783 escalates this into MANDATORY_SEMANTIC_DRIFT. Job records only one review among 714 checks (user context; exact broad failure independently confirmed). Strong/weak IPv6 rows both CHECKED. Failure is at independent publication bounds, not in the builder.

### 1.3 Exact intersections (IPv6 address counts)

Programmatic protobuf DAT decoding and union of canonical intersected CIDR intervals from frozen candidate files/TSV. No double counting within a row; rows can overlap. Prior DAT identical. These are intersections with the new /3, not changes caused by it.

| Layer | Addresses |
| --- | ---: |
| DAT RU | 931592924575000302092059276214272 |
| DAT PRIVATE | 362548070456347789213427942031357 |
| Mandatory (reviewed-rkn-ip-record, runetfreedom-static-telegram plus official Telegram; read_mandatory semantics) | 79232998217542796110242775040 |
| Hard exact/legacy input | 79232998217542796110242775040 |
| Effective blocked exclusions | 79232998217542796110242775040 |
| CORE_CORPORATE raw origin layer | 3322790643650149788880310632448 |
| LOCAL_CLOUD (14 selected ASNs, local_cloud_prefixes semantics) | 2630647970923644991373307805696 |
| Regional selected-origin protected (provenance source) | 213468658864003843371660199591936 |
| Regional RIR RU | 853842307570673058687879980515328 |
| Regional RIR BY | 12597285093322947365148536340480 |
| Regional RIR KZ | 43971637448971625052191940673536 |
| Verified service overlay | 158480503544920967770582024192 |
| Verified service resolver protection | 158480503544920967770582024192 |
| Shared infrastructure raw origin inventory (not all admitted) | 28447567124878052747663246360576 |
| Ordinary shared classification surviving DIRECT | 25817228638964229101358663335936 |
| Static override | 1208925819614629174706176 |
| Reviewed operator prefixes | 18446744073709551616 |
| Reviewed corporate BYOIP (no IPv6 entries) | 0 |
| Temporary retention / HOLD (no records) | 0 |

Source files: geoip_RU.dat; geoip_RU_blocked_ip_exact_and_legacy_hard.txt; geoip_RU_v41_blocked_ip_exclusions.txt; telegram-official-cidrs.txt; geoip_RU_company_asn_core_bgp_prefixes.txt; geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt; geoip_RU_shared_infrastructure_bgp_prefixes.txt; geoip_RU_v41_prefix_provenance.tsv. Corporate policy, BYOIP, global ASN registry and service overlay registry have identical Git blob SHAs at failed source and current main (a3e13f034cbb2a0112818fc4295a203cab043878, a9f81c001c37f137158c9cc58a9b31c483ffc69c, 4de3603426a5eb0b627c19dd29e3924ebdefadde, 4bc77616152ce19a90673aa188f67f0b06721d12 respectively).

### 1.4 Production consumer matrix (pinned main)

All code references below relative to .github/scripts/ at Base main SHA. The workflow captures RIS, builds optional Go indexes, invokes overlay and independent replay/release gate; publication shell supplies both frozen RIS bundles and both ipverse archives to semantic validator. No dependency on a live new RIS fetch for this proof.

| Consumer / mechanism | Route handling and effect for the exact anomaly |
| --- | --- |
| v41_riswhois.py:32–71,167–209 | Parses and retains valid weak broad rows (not universal filtering); corporate shadow report separates strong/weak, restricted to selected CORE ASNs. AS24785 absent from corporate policy. Report is not admission. |
| v41_ipv6_evidence.py:15,31–60 | Deletes all IPv6 prefixes shorter than /12 before both strong and weak interval indexes; anomaly cannot change observed-space classification. Ignored count increases only. |
| v41_unobserved_ipv6_guard.py:184–216,244–293 | Python calls ris_indexes; Go reads bound strong/weak indexes and checks thresholds; neither sees the anomaly in coverage. Changes to counters/provenance are diagnostic. |
| geoip-v37-builder/bgp_index.go:641–673,691–731,1216–1233,1367–1368 | Raw retained rows can include broad prefixes. Separate IPv6 strong/weak tries explicitly filter <12 before insertion. Do not mistake this for a filter on ris_routes_v6.tsv. |
| v41_global_infrastructure_guard.py:102–170 and v41_global_infrastructure_shadow.py:166–210,225–350,353–425 | Both Python and Go provider insertion requires registered active global ASN and peers >=5. Conflict path returns before any ambiguity insertion when peers <5; weak exact RIS can demote matching ipverse evidence, see proof below. |
| v42_service_overlay.py:38–42,153–192 | Requires selected ASN, visibility >=5, IPv6 >=12 then _valid_route >=24 and global address. Exact anomaly cannot be added, removed or promoted to verified overlay. |
| extract_ru_asn_prefixes_v41.py:303–395, geoip-v37-builder/bgp_index.go ipverse ingestion; build_company_asn_prefix_classes_v41.py; v42_shared_infra.py:17–72 | Regional/CORE/LOCAL_CLOUD use exact selected ipverse origin labels and pinned RIR/corporate/static registries; raw RIS TSV is not used for regional/CORE admission. Ordinary SHARED_INFRA is classification-only. |
| build_v41_overlay.py:953–1021,1122–1171; v41_corporate_priority.py:15–86 | Independent admission comes from RIR, regional origins, CORE, LOCAL_CLOUD, verified overlay, reviewed layers. PRIVATE and mandatory masks precede guards. Global and unobserved masks subtract; no general RIS direct union. |
| v42_hold.py:228–242,257–315; build_v41_overlay.py:1122–1125 | HOLD evaluates approvals, pinned prior release and state, not RIS. HOLD excluded from independent guard protection. No HOLD records in both frozen manifests. No change to timing or expiry contract. |
| v41_reviewed_unreachable.py, v41_reviewed_ipv6_admission.py, v41_vpn_gate.py, v41_vpn_exact_probe.py, v42_public_globalping.py, v42_rf_evidence_inbox.py, v42_state_sync.py, v42_asn_admission.py | No raw RIS bundle/index dependency in inspected code. Reviewed reachability and admission depend on explicit evidence/registries, not an arbitrary observed RIS row. No new admission from this row. |
| check_v41_bgp_observations.py, v41_corporate_ris_audit.py, v42_asn_audit.py, v42_asn_research.py | Advisory BGP comparisons/research; no automatic DIRECT change from the frozen raw RIS row. |
| validate_v41_release_gate.py:292,338,363–389; audit_v41_direct_provenance.py:246–297,677–699; replay_v41_offline.sh; verify_v41_snapshot_replay.py:156–175 | Recompute/verify same guards, overlay and HOLD from bound inputs; audit/replay are not independent route-admission engines. |
| validate_v41_source_health.py:617–695,710–783; verify_v41_publication_candidate.sh:121–168 | Semantic health is the actual blocking consumer, independent of DAT delta. Existing command already receives both ipverse and RIS archives. |

### 1.5 Critical safety distinction: exact weak anomaly vs arbitrary broad class

**The assumption that every broad RIS announcement is already filtered from all production consumers is FALSE.** Global Guard reads unfiltered scoped raw RIS routes (both engines), with no /12 rule in provider/conflict paths. A high-visibility broad provider route could alter the deny mask; a sufficiently specific strong conflict can protect coverage. Weak RIS observations may suppress matching ipverse-origin protection. Do not downgrade the whole broad class or use prefix length alone.

For the exact new route, the following sufficient conditions are independently established:
1. It has one peer (<5), one concrete origin, AS24785. It cannot enter the provider set; AS24785 also absent from the active global registry, corporate and service overlay registries at both source SHAs.
2. _finalize_origin_evidence add_conflict at v41_global_infrastructure_shadow.py:176–188 returns for peers < MIN_PEERS before conflict_parts and ambiguity.update. Therefore it cannot protect any region by itself, even if overlapping every RU IPv6 prefix.
3. The only remaining weak-row policy path is exact ipverse matching: ris_family.get(n, {}).get(asn) at lines 199–204. Parsed the pinned ipverse aggregated record for AS24785 in both snapshots; exactly one matching ASN record, one IPv6 prefix, zero canonical exact (2000::/3, AS24785) pairs. Go conflicts are generated from those ipverse aggregates; a covering/subnet match is not an exact dictionary key. Thus the new row cannot suppress existing ipverse protection in either engine. No other origin for this newly added prefix exists in RIS.
4. Both strong and weak IPv6 coverage indexes exclude it before interval creation. Verified overlay rejects it on prefix length and visibility and registry membership. Independent protected origins and reachability/HOLD do not consume this weak raw row.
5. Consequently deleting only this row from the frozen input changes diagnostics, RIS input hashes and broad counts, not admission, Global Guard masks, observed-space classifications, verified overlay, HOLD or protected DIRECT coverage. This is a code-path proof conditional on the verified inputs and thresholds, not a claim that all future broad routes are harmless. No counterfactual production build was run at Stage A.

Observed corroboration: prior and candidate manifest Global Guard fields equal except RIS digest/metadata, both zero masks (SHA-256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855); unobserved guard record differs only ignored_overbroad_ris_routes 1→2, both zero removals. Verified service overlay differs only RIS digest/metadata, identical per-ASN output and coverage. Corporate core, regional origins, corporate priority conflicts, reviewed reachable/unreachable and temporary retention manifest objects equal. All four client files byte-identical across snapshots (DAT 56c51c6839e792e07a71f27ff13f29f377b6a76d479b458f533e038485c5bc62; RU SRS 59cae32e5092bf0da14f8c2a1bf63a242a349a4470ef037fcadd94bec1176c1a; PRIVATE SRS b9ea6381ea61e286298aea76c10cb85a252ff0d20c49d6de3527be1353c107c4; RU MRS bfeb84895bf43ab44fbc7b213b07bba749289f886531c03ff9e7a67f5bd0ee9e). Byte equality is corroboration, not a substitute for code proof or fresh cross-format interval validation.

### 1.6 Scope verdict and constraints for next stage

**PASS for a narrowly proved policy-inert IPv6 broad observation; FAIL for an unconditional broad exemption.** The permitted three-file scope is sufficient for the narrow approach: the validator already receives both ipverse archives (main:719,754–769; publication shell:150–157), and full_raw_inventory verifies raw corpus/bindings. Keep per-origin peer evidence for broad entries and use verified ipverse exact canonical origin pairs from the already supplied archives. No need to touch workflow, guard, Go engine, builder, production registries, client artifacts or publication-generation state.

Stage B+C must keep the existing mandatory block for any broad addition unless all origins of that newly added IPv6 prefix are concrete, positive weak peers below MIN_PEERS and there is no exact ipverse pair for any such origin in either bound archive; fail closed when proof unavailable or ambiguous (AS_SET/MOAS, strong/zero peers, bad/missing binding, incomplete evidence). Do not hard-code 2000::/3 or AS24785. Preserve IPv4 broad behavior, strong/weak drift checks, structural/digest/count/source checks, UNKNOWN semantics, and report broad count/interval delta plus distinct diagnostic reason. Do not silently waive changes in existing broad origins/visibility with the new exception; retain or add appropriate fail-closed checks rather than broadening the exemption. A diagnostic-only broad warning is permissible only after proving the conditions. This restriction is an explicit Stage A design decision, not a change implemented here. If B+C cannot meet it inside scope, stop rather than weakening the gate.

Positive test: frozen anomaly shape, one weak new IPv6 /3 with no exact ipverse pair, warning only. Negative tests: >=5 peers, AS_SET, multiple origins, exact ipverse collision, unavailable or mismatched binding, malformed archive/metadata, IPv4 broad, strong/weak drift. Boundary: /11 vs /12, peers 4 vs 5, duplicates/max peers, existing broad visibility changes, interval overlap accounting. Preserve candidate/output hashes and all independent checks. Stage B+C must run syntax and relevant unit tests; Stage D must independently replay frozen snapshots and verify exact interval parity and all protected invariants before any PR/merge or publication action. No authorization to retry failed run or alter pending generation in this stage.

### 1.7 Acceptance checklist — Stage A only

| Item | Status |
| --- | --- |
| Target F-043 verified on pinned main; immutable snapshot and candidate bound | PASS |
| Separate branch from verified main; only this report allowed | PASS (report-only scope; verify commit diff after write) |
| New tests and syntax checks for changed production code | N/A (no production code changed; Stage B+C pending) |
| Regression and RU/PRIVATE/hard exclusions, DAT/SRS/MRS parity | Requires CI or local replay; Stage A verified byte identity and route-specific logic, not fresh cross-format interval proof |
| PR description, F-ID, delta, tests, revert plan | N/A (no PR authorized; this report is documentation-only; revert its commit if needed) |
| Passive PR CI | N/A (no PR authorized) |

For future checks use repository's PR test commands and offline replay with the exact immutable inputs; at minimum `python3 -m py_compile .github/scripts/validate_v41_source_health.py .github/scripts/test_validate_v41_source_health.py`, `python3 -m unittest discover -s .github/scripts -p 'test_validate_v41_source_health.py'`; full regression and interval parity remain pending. Do not run production workflows. Stage A has not modified .py files or release/cdn, has not created a PR, and has not run/retried production jobs.


## 2. Stage B — Semantic Gate Fix

Initial implementation (historical; corrected by the NO-GO regression fix below) committed as `092064ab1ffb16acdd027ea27fe215c7f3a88efa` (parent Stage A report commit `b9ba8da50d77208150d905d9b1962b5d8b710c5f`). Diff limited to the two permitted Python scripts. No production builder, admission policy, thresholds, guards, registries, client names, artifacts, workflow or publication generation changed. No PR or workflow dispatch. Production coverage is unchanged by this branch-only validator change; full frozen-input parity remains a Stage D prerequisite, not a measured new production release.

* `ris_inventory` retains per-prefix origin/peer evidence in `broad_origins` from the existing digest-, metadata- and count-verified RIS parser. Existing default/mapped exclusions, strong/weak buckets, thresholds and invalid archive handling remain intact.
* `main` first completes the existing mandatory raw corpus/provenance validation and comparisons. From both validated ipverse assignment sets it retains only IPv6 exact pairs shorter than the existing `MIN_RIS_PREFIXLEN`; the full raw inventory objects are released before RIS parsing. No additional archive download or production registry is introduced; the follow-up below now reads the existing canonical active Global Guard registry.
* IPv6 addition/removal warning is permitted only for a single concrete positive origin ASN, with 1–4 peers (strictly below the existing MIN_PEERS), complete old/new broad origin maps, no exact canonical (ASN, CIDR) pair in either bound ipverse inventory, and absence of the origin ASN from a valid nonempty active Global Guard registry (third condition restored in the follow-up below). No hard-coded route or ASN in production logic. Missing proof, AS_SET sentinel, MOAS, zero/strong peers, exact match in either archive or changed origin/visibility of a retained broad route stays fail-closed. As a conservative scope decision, removals of broad IPv6 routes also require the same proof, rather than silently allowing potential protection changes. IPv4 addition/removal behavior is unchanged.
* Rows retain `previous_records`, `current_records`, exact union interval `added` / `removed` as decimal strings, `family` and `reasons`. Safe additions preserve `NEW_OVERBROAD_RIS_PREFIX`; safe removals use `REMOVED_OVERBROAD_RIS_PREFIX`. IPv6 broad rows add `warnings` (reason_code plus number of safely proved changed distinct records) and `blocking_reasons`. A row with warnings only has `semantic_status=WARNING`, `needs_review=false`; mixed safe/unsafe rows retain warning counts but have FAIL and needs_review=true. No new changes yields CHECKED. Incomplete origin evidence and existing origin/visibility changes are explicitly blocking.
* Aggregate status is CHECKED_WITH_WARNINGS, or CHECKED_WITH_WARNINGS_AND_UNKNOWN if optional unavailable evidence is also present. Without warnings, the existing CHECKED / CHECKED_WITH_UNKNOWN status is preserved. FAIL wins over all warnings and UNKNOWN. RIS_EVIDENCE_UNAVAILABLE remains UNKNOWN, never inferred route absence. Existing enforcement and CLI exit behavior is untouched: actual mandatory drift raises SourceHealthError and CLI returns 1; warning-only returns 0, with the warning in the JSON.
* All existing mandatory source, raw corpus, manifest binding, record assignment, pinned baseline, protected segment/sentinel, address-family, expansion/loss/collapse, PRIVATE, Telegram and hard exclusion checks remain in place. No report-only bypass was added.

Expected fixture result for run 48782430079 shape (prior /6 contained by new /3; 1 peer, no exact ipverse pair, AS24785 absent from the valid active Global Guard registry):

```json
{
  "source": "RIS:broad",
  "family": 6,
  "semantic_status": "WARNING",
  "previous_records": 1,
  "current_records": 2,
  "added": "37218383881977644441306597687849648128",
  "removed": "0",
  "reasons": ["NEW_OVERBROAD_RIS_PREFIX"],
  "blocking_reasons": [],
  "warnings": [{"reason_code": "NEW_OVERBROAD_RIS_PREFIX", "records": 1}],
  "needs_review": false
}
```

This is the RIS raw inventory union delta, **not** a DIRECT delta. Stage A independently established byte-identical prior/candidate client files and the narrow code-path proof. Full Stage D frozen-input policy replay is still pending.

## 3. Stage C — Regression Tests & Ruff

17 new unit/integration test methods (16 requested scenarios plus an explicit ipverse collision through CLI). Existing tests were not removed or edited. The new tests build small real RIS gzip/tar bundles, run the actual comparator, validator enforcement and CLI with bound policy/RIS manifests; unrelated large source corpora are mocked. The replay fixture exercises existing IPv6 evidence index, Global Guard conflict and mask functions on bounded synthetic intervals, not a full production snapshot.

| # | Scenario | Test method(s), RISBroadHotfixTests | Focused result |
| --- | --- | --- | --- |
| 1 | Safe new broad IPv6 warning JSON / CLI 0 | test_safe_new_ipv6_cli_warning | PASS |
| 2 | /12 boundary remains admissible | test_exact_prefixlen_12_is_not_broad | PASS |
| 3 | /11 broad, peers=4 | test_prefixlen_11_is_broad | PASS |
| 4 | Disappearance / replacement and union deltas | test_disappearance_and_replacement; unsafe removal in visibility test | PASS |
| 5 | Repeat unchanged; retained origin/visibility drift blocks | test_repeat_and_existing_origin_or_visibility_change | PASS |
| 6 | Multiple broad routes, overlap and mixed warning/block | test_multiple_broad_prefixes_and_exact_union_delta | PASS |
| 7 | Strong, weak, zero, AS_SET, MOAS, duplicates/max peers, collision in either ipverse archive and missing proof | test_visibility_ambiguous_origins_and_exact_ipverse_collision; test_exact_ipverse_collision_reaches_cli | PASS |
| 8 | Admissible RIS excessive expansion blocks | test_admissible_expansion_still_blocks | PASS |
| 9 | Admissible RIS excessive loss blocks | test_admissible_loss_still_blocks | PASS |
| 10 | Protected Telegram segment loss reaches CLI | test_protected_segment_still_blocks_cli | PASS |
| 11 | Corrupt RIS archive / digest binding fail closed | test_corrupt_bundle_and_binding_fail_closed | PASS |
| 12 | UNKNOWN is not absence; warning + UNKNOWN visible | test_unknown_is_not_route_absence | PASS |
| 13 | Safe warning plus real blocker, overall FAIL/CLI 1 | test_warning_plus_blocking_error_cli | PASS |
| 14 | IPv4 broad addition blocks, removal unchanged | test_ipv4_broad_behavior_unchanged | PASS |
| 15 | Exact interval equality in bounded policy consumer fixture, protected independent interval preserved | test_policy_replay_fixture_exact_intervals | PASS (fixture only; full frozen replay Stage D pending) |
| 16 | Run 48782430079 regression shape, 1→2, exact raw interval delta, CLI 0 | test_production_regression_shape_48782430079 | PASS (synthetic shape; frozen run replay pending) |

### Actual local checks (2026-12-11 UTC)

GitHub API via the connector was available; direct container DNS resolution of api.github.com failed (gaierror -3). No clone or workflow run was attempted. To make concrete progress, source excerpts were transcribed into a temporary local harness under `/tmp/f043-hotfix-check`: all 16 exercised validator functions (including every modified function and main/cli), the entire new 344-line RISBroadHotfixTests class, and 19 dependency functions matched their pinned GitHub API source excerpts by FNV-1a-64 over the exact trimmed text. The unrelated large corpus reader calls were mocked by the committed integration test class. The harness includes no production archives and is not a full checkout.

```sh
cd /tmp/f043-hotfix-check
python -m py_compile *.py
python -m pytest -q test_validate_v41_source_health.py
```

Actual final focused result (Python 3.13.5, pytest 9.0.2): `17 passed, 7 subtests passed in 0.16s`. Syntax PASS for the extracted functions/new test class and harness. This does **not** claim the whole original test file, full repository import graph, or full original files were executed/compiled. The changed code and complete new class were source-matched against the committed blobs (`1429b9d5792b73b52906ff6fccac5ed25e2366f3`, `acc18b271e3ae1235592cc70692ba580a5c7f9c7`).

`python -m ruff check validate_v41_source_health.py test_validate_v41_source_health.py` in the harness failed to start: `No module named ruff`. An offline install attempt (`python -m pip install --no-index ruff`) returned `No matching distribution found for ruff`. No Ruff PASS is claimed.

### Remaining acceptance before Stage B+C DONE

Run the following commands on the exact branch files with their real dependency graph and installed pytest/Ruff, then update this report with actual output and status. Do not create a PR or dispatch production jobs simply to obtain results.

```sh
python3 -m py_compile .github/scripts/validate_v41_source_health.py .github/scripts/test_validate_v41_source_health.py
python3 -m pytest -q .github/scripts/test_validate_v41_source_health.py
python3 -m ruff check .github/scripts/validate_v41_source_health.py .github/scripts/test_validate_v41_source_health.py
```

| Acceptance item | Status |
| --- | --- |
| F-043 verified on main and Stage A proof; main SHA 0bcf9c08c508c218c97b2d9fce875f84afe911cb | PASS |
| Existing hotfix branch, code/test commit changes only two allowed scripts; this report is third allowed file | PASS |
| 17 new tests / all 16 scenarios; exact extracted code syntax and focused execution | PASS (focused only); full-file syntax, full pytest and Ruff require execution |
| Existing regression suite, production RU/PRIVATE/hard exclusion invariants, DAT/SRS/MRS parity and full frozen snapshot replay | Requires local full checkout / Stage D |
| F-ID, coverage assessment, results, revert plan | Code/test commit revert via git revert 092064ab1ffb16acdd027ea27fe215c7f3a88efa; report commit separately; no release/cdn intervention; no PR authorized |
| Passive PR CI | N/A (no PR authorized or created) |

Stage B+C remains PARTIAL until full changed-file pytest/Ruff and syntax checks are verified; Stage D remains PENDING. No merge, no production dispatch/retry and no release/cdn writes.

The preceding Stage C results document the initial implementation, not the corrected code. The current results and remaining acceptance are recorded below.


### Stage B+C follow-up — NO-GO regression correction (2026-12-11 UTC)

#### Follow-up 1. Pinned scope and implementation

* Base main SHA independently rechecked: `0bcf9c08c508c218c97b2d9fce875f84afe911cb`. Initial hotfix branch HEAD independently verified: `2e654e98b6f40e1b41b000993113abde454b8e4a` (ahead 3, behind 0 versus base). The live branch code confirmed the omitted third Stage A condition.
* Corrected code/test commit: [b835c42fc9ff4f4e9b34c4e507ad8807e2510dd8](https://github.com/SpeedeMiner/Geoip-ru-server/commit/b835c42fc9ff4f4e9b34c4e507ad8807e2510dd8). API compare against initial HEAD: exactly two files, `validate_v41_source_health.py` +43/-6, `test_validate_v41_source_health.py` +80/-3. Existing branch updated using expected-parent lease, no force. This report is the third permitted file, in a separate documentation commit.
* Canonical source: `v41_global_infrastructure_guard.REGISTRY` resolves to `.github/data/v41-global-infrastructure-asns.tsv`. Production `compute()` passes the registry to `v41_global_infrastructure_shadow.origin_evidence(..., active=True)`, which selects `POLICY == "DENY_GEOIP_ONLY"`. The pinned TSV blob is `4de3603426a5eb0b627c19dd29e3924ebdefadde` (17 rows, all active; AS24785 absent). No copied list or registry edit.
* `load_global_guard_asns(path)` reads UTF-8 TSV with strict CSV parsing, validates the six-column canonical schema, nonempty row fields, positive uint32 ASN, no duplicate ASN, and recognized policies; retains only DENY_GEOIP_ONLY in a frozenset. SHADOW_ONLY is not active. Missing/unreadable file, None path, bad encoding, invalid header/row, duplicate, bad ASN/policy, and no active entries return None; no partial set is returned after a bad row. Structural validation is not a separate registry-content attestation; a syntactically valid intentional registry edit is governed by the existing production registry policy and independent guard verification.
* The v42 semantic CLI imports the canonical REGISTRY and passes its loaded set to `compare_ris_inventory(..., global_guard_asns=...)` and `ipv6_broad_diagnostics()`. The default comparator input is None. For changed broad IPv6 observations, `safe()` returns False if the set is unavailable or empty, or if the origin ASN belongs to the active set. Both exact bound ipverse checks, single-origin/visibility checks, and retained-evidence checks remain mandatory. Thus all three Stage A conditions are now implemented. Both additions and removals preserve existing blocking codes; WARNING-only produces CLI 0; blocking rows have needs_review=true, FAIL and MANDATORY_SEMANTIC_DRIFT/CLI 1. Unchanged broad evidence, IPv4 behavior, UNKNOWN semantics, thresholds, DIRECT/admission and artifact contracts are untouched.

#### Follow-up 2. Exhaustive semantic_status consumer audit

GitHub API recursive tree `f437342edd766bb4c675c7eaea5e72940898c483` at initial branch HEAD (not truncated): 239 blobs under .github/scripts/ and 16 under .github/workflows/. All 255 files fetched at the pinned SHA, each returned blob SHA matched the tree. Searched each complete text programmatically for semantic_status, CHECKED_WITH_WARNINGS and source.health (case-insensitive); no fetch failures. Two modified scripts reviewed again at corrected code commit.

| Consumer / producer | Compatibility |
| --- | --- |
| validate_v41_source_health.py | Produces row WARNING and aggregate CHECKED_WITH_WARNINGS / CHECKED_WITH_WARNINGS_AND_UNKNOWN; enforcement still follows needs_review; FAIL wins. |
| test_validate_v41_source_health.py | Tests all aggregate variants and block codes; updated registry fixtures, four new tests. |
| verify_v41_publication_candidate.sh:2,159–168 | set -euo pipefail; executes validator and tees JSON to summary. Uses exit status, not a whitelist of status strings. |
| .github/workflows/geoip-v41.yml:859–862 | Report-only invocation tees JSON to summary; no status-string comparison. Other 15 workflow files have no direct matches. |
| v42_production_health.py:165–166 | Failure classifier looks specifically for nested source_health.semantic_status equal to FAIL in failed log excerpts. Warning-only aggregate does not match. |
| test_v42_stage_d_health.py:271–273 | Fixture for explicit FAIL classification, not a restrictive success-status consumer. |
| validate_v41_release_gate.py:284–290,410–412 | Imports raw inventory / SourceHealthError, emits independent STRUCTURE_CHECKED and typed FAIL; does not parse aggregate status. |
| test_v41_publication_candidate.py:38,147 | CLI argument/exit test stub; no aggregate-status whitelist. |
| test_v42_pruning.py:9 | Imports required_sources only. |

Result: no incompatible consumer of CHECKED_WITH_WARNINGS (including CHECKED_WITH_WARNINGS_AND_UNKNOWN) found in either directory. No out-of-scope changes necessary. This is a full text/consumer audit, not a claim that all workflow executions were run.

#### Follow-up 3. Current focused regression and limits

Existing RISSourceHealthTests (2) and RISBroadHotfixTests (17 previous + 4 new methods) were exercised. Existing CLI tests now write a valid small TSV and patch the canonical REGISTRY path, not the loader; comparator-only cases explicitly supply a nonempty active set. New tests:

| Test | Focused result |
| --- | --- |
| test_active_global_origin_blocks_comparator_and_cli | PASS: AS13335 at 4 peers, no exact ipverse pair, needs_review, SourceHealthError, CLI 1, unchanged reason code |
| test_missing_or_empty_global_guard_set_blocks | PASS: omitted/None/empty active set, with both ipverse sets available |
| test_invalid_global_guard_registry_blocks_cli | PASS: 11 subcases including missing, empty, header-only, bad header/ASN/zero, shadow-only, duplicate, invalid policy, truncated row, invalid UTF-8; all CLI 1 |
| test_global_guard_loader_excludes_shadow_only | PASS: SHADOW_ONLY not active, valid active registry, CLI 0, CHECKED_WITH_WARNINGS / row WARNING |
| All prior 19 RIS methods | PASS, including 1–4 vs 5 peers, MOAS/AS_SET, exact collisions, IPv4, protected loss, corruption, UNKNOWN, mixed warning/block and synthetic production-shape interval parity |

Actual local command (Python 3.13.5, pytest 9.0.2):

```sh
cd /tmp/f043-regression-check
python -m py_compile *.py
python -m pytest -q test_validate_v41_source_health.py
```

`23 passed, 18 subtests passed in 0.32s`. Extracted syntax PASS. All 40 transcribed source blocks (18 validator definitions, both complete RIS test classes, 20 dependency functions) matched the pinned API source by FNV-1a-64 over trimmed text. The harness contains the actual modified loader/comparator/main/cli, bound small real RIS gzip/tar fixtures and interval/mask functions. Unrelated raw corpus/provenance readers were mocked as in the committed tests, module shells/constants were reduced for the harness; this is not the complete original test file, full import graph or a full checkout. Direct container DNS for api.github.com failed (gaierror -3), direct API file transfer was unavailable; Ruff is not installed (No module named ruff). Full-file syntax, full test file and repository suite and actual Ruff must still run in a complete environment. No production runs/retries were dispatched.

#### Follow-up 4. Current acceptance / rollback

| Acceptance item | Status |
| --- | --- |
| F-043 regression verified, original branch HEAD and current base main SHA confirmed | PASS |
| Existing hotfix branch from pinned main; two code/test files only, report separately; no unrelated edits | PASS |
| Positive, negative and boundary tests; extracted syntax and focused pytest | PASS (23 tests, 18 subtests); full-file syntax, full pytest, Ruff require local/CI |
| Full RU/PRIVATE/hard exclusions, DAT/SRS/MRS parity, protected coverage and HOLD invariants | Requires Stage D frozen-input replay / local full regression; no new production artifact generated. No admission/coverage change intended or measured by this branch-only validation fix. |
| F-ID, coverage assessment, tests, rollback | PASS (report; PR not authorized). Revert the regression code/test commit with `git revert b835c42fc9ff4f4e9b34c4e507ad8807e2510dd8` on this branch only if needed; this reopens the NO-GO defect and is not authorization to publish. Revert the report separately. |
| Passive PR CI | N/A (no PR requested or created; no merge) |

Full local acceptance commands remain:

```sh
python3 -m py_compile .github/scripts/validate_v41_source_health.py .github/scripts/test_validate_v41_source_health.py
python3 -m pytest -q .github/scripts/test_validate_v41_source_health.py
python3 -m pytest -q .github/scripts
python3 -m ruff check --select E722,F401,F541,B008,B023,B904,SIM115,PLW1510 .github/scripts/validate_v41_source_health.py .github/scripts/test_validate_v41_source_health.py
```

Stage A: DONE. **Stage B+C: PARTIAL — all three Stage A safety conditions implemented; focused pytest PASS, full checkout acceptance pending. Stage D: PENDING. Report Frozen: NO.** No PR, merge, main/release/cdn writes, production dispatch or retry. PR #138 not reverted.


## 4. Stage D — Frozen-Input A/B Replay

2026-12-11 UTC. Final report for F-043, audited pre-freeze HEAD `0c7f2e1a8c629163eb8892aa899f8c7184198649`, base `0bcf9c08c508c218c97b2d9fce875f84afe911cb`. GitHub API only for repository access; local temporary computation on downloaded frozen bytes. No clone, no rolling input, no Python repository edits, no PR, no workflow dispatch/retry, no main/release/cdn writes.

### 4.1 Pre-Stage-D gate and owner risk acceptance

PASS (3/3) on the exact audited HEAD. Condition 1: exact ipverse lookup `ris_family.get(n, {}).get(asn)` remains unchanged (shadow lines 198–204). Condition 2: prior exhaustive 255-file consumer audit plus Compare verification of subsequent changed files; no incompatible status whitelist. Condition 3: 1–4 peers, single concrete ASN (no MOAS/AS_SET), canonical active Global Guard exclusion, no exact pair in either ipverse input; missing, empty or structurally invalid registry blocks. The owner explicitly accepts the residual risk of structurally valid content corruption in 3d: the TSV is Git-pinned in the same commit as the validator, the independent Global Guard verifies registry_sha256 and compares its recomputed manifest with the pinned manifest, and no CLI/workflow scope expansion or hard-coded digest is authorized. This is an explicit engineering acceptance, not a new loader integrity guarantee. No new code-quality NO-GO is opened. Registry blob 4de3603426a5eb0b627c19dd29e3924ebdefadde; reconstructed exact bytes verified against blob SHA and both frozen manifests' SHA-256 a3841a83e17020001e883f1f9da51b7bbfa73133b15b554e06078d2b67b2b3a6; 17 active ASNs, AS24785 absent.

### 4.2 Chain of custody and execution limits

| Input | API size (bytes) | SHA-256 verified locally |
| --- | ---: | --- |
| Candidate artifact 16522173149, run 48782430079 | 44059070 | 7d91157d8c188a377cb33c7a6e033ff8fbca4374765437ca0fe84e1a31c448c4 |
| Prior candidate artifact 16518188330, run 48776567458 | 44048917 | ed757adade33f71340adfb7d45048c5bf60e587b75a404884a70b38566a0d01d |

Both Actions artifacts non-expired; 16/16 manifest-listed assets' size and digest verified in each ZIP, including provenance binding and DAT digest. Prior release ID 478108366, tag geoip-v41-snapshot-48776567458.1, published 12:01:49 UTC; prior release manifest SHA-256 865dee0091dcda069dad52e9eb2c8112885605d6c154ffcba661232dd4447961 matches release asset metadata. GitHub API returns immutable=false for that release: frozen identity here relies on the pinned artifact IDs and verified digests, not an asserted GitHub immutable-release flag. Prior quality report SHA-256 94c7c6463a3256c072ee3ac92935f24595dfaa27426fa80a8bec4069b89173cc also matches release metadata. Both ipverse archives hash-bound to provenance and guard manifest, 97693 aggregated.json members each, zero IPv6 broad exact pairs (< /12), one IPv6 prefix for AS24785 each, no collision. Both full RIS families parsed for both A/B versions, with production minimum row thresholds, bundle/gzip digest, source metadata and parsed count verification. No bulk rows emitted.

Direct container DNS for api.github.com returned gaierror(-3, Temporary failure in name resolution); connector supplied exact code excerpts and both ZIPs but no complete checkout/import graph. Executed real frozen RIS subsystem, not synthetic input: transcribed API-pinned source excerpts, checked trimmed-text FNV-1a-64 (old ris_inventory 84484a770979a29f; old compare 32b31e55705b00e7; new ris_inventory 1de07e119c0a8a78; new loader/diagnostics/broad filter/compare 598f75b193f8a31e; parse_dump ed65f93d9aa5f5ed; verify_bundle/digest d6da603a3c6e6f3; interval functions 9b3e8d34c63da265). Local module shells and orchestration are not the original full CLI; ipverse broad pair sets extracted from both bound archives independently, not a fresh full strict_ipverse_inventory validation. Full raw corpus, source/provenance comparisons, full policy rebuild and full original CLI not rerun. No production candidate regenerated. CLI harness uses actual replay rows and the semantic aggregation/enforcement/CLI logic, not the full source pipeline. Stage D DONE means this audit execution is closed with the disclosed environment limitation, not a full end-to-end replay PASS. Full frozen original CLI A/B and full regression must still be verified in a complete environment before merge; passive PR CI for pytest/Ruff is also required. Do not substitute fresh rolling inputs.

Historical failed source SHA 2bb0321f8438a7745305304b7e41caaf4765a09a has the same validator blob as base (2094855434dc22dff8a62ee47510384f4c72d244); Compare to base adds only three Wave 12 diagnostic/test/report files, no changed dependency. Historical publish job 149977440352 logged 22 mandatory source rows (0 required review), 714 semantic rows (708 non-RIS, none requiring review; six RIS, one FAIL; zero UNKNOWN). Fresh old RIS rows exactly reproduce historical rows. New comparator's other five RIS rows exactly equal old. All non-RIS comparison code unchanged by hotfix; those 708 rows are historical corroboration, not a newly executed full comparison.

### 4.3 Actual A/B result

| Item | A: base | B: hotfix | Evidence |
| --- | --- | --- | --- |
| NEW_OVERBROAD_RIS_PREFIX | FAIL, needs_review=true; MANDATORY_SEMANTIC_DRIFT | WARNING, needs_review=false; same reason, warnings records=1, blocking_reasons=[] | actual full frozen RIS subsystem |
| Aggregate / exit code | FAIL / 1 | CHECKED_WITH_WARNINGS / 0 | executed limited RIS CLI harness; A historical original CLI also exit 1, B full original CLI not run |
| Other semantic checks | 5/5 other RIS CHECKED; 708 other rows historically nonblocking | 5/5 other RIS exactly equal; 708 not rerun, unchanged code | actual RIS + historical log/diff |
| DIRECT IPv4 | 51982268 addresses | added=0, removed=0 | exact decoded frozen DAT snapshot comparison |
| DIRECT IPv6 | 931592924575000302092059276214272 addresses | added=0, removed=0 | exact decoded frozen DAT snapshot comparison |
| PRIVATE | IPv4 592708862; IPv6 4325545831231176725068219651071148031 | exact equality, both deltas zero | exact decoded DAT |
| DAT / SRS / MRS | exact RU parity and DAT/SRS PRIVATE parity | same, four client files byte-identical | independent decoding of both snapshots (SRS zlib; MRS libzstd; canonical merged intervals) |
| Protected layers | 8/8 layer/family checks zero missing | same 8/8 zero missing | frozen SHA-bound quality reports and successful original independent policy build steps; no fresh policy rebuild |

The only changed broad origin in the raw RIS inventory is 2000::/3, AS24785, 1 peer. No other origin for this prefix. Raw RIS broad address union delta is not DIRECT coverage. Exact row JSON, A:
```json
{"source":"RIS:broad","family":6,"semantic_status":"FAIL","previous_records":1,"current_records":2,"added":"37218383881977644441306597687849648128","removed":"0","reasons":["NEW_OVERBROAD_RIS_PREFIX"],"needs_review":true}
```
Exact row JSON, B:
```json
{"source":"RIS:broad","family":6,"semantic_status":"WARNING","previous_records":1,"current_records":2,"added":"37218383881977644441306597687849648128","removed":"0","reasons":["NEW_OVERBROAD_RIS_PREFIX"],"needs_review":false,"blocking_reasons":[],"warnings":[{"reason_code":"NEW_OVERBROAD_RIS_PREFIX","records":1}]}
```
Actual limited CLI harness JSON summary and exit:
```text
A: {"scope":"RIS subset only","semantic_status":"FAIL","needs_review":true}
{"source_health":{"needs_review":true,"reason_code":"MANDATORY_SEMANTIC_DRIFT","required":true,"semantic_status":"FAIL","source":"comparison"}}
exit 1
B: {"scope":"RIS subset only","semantic_status":"CHECKED_WITH_WARNINGS","needs_review":false}
exit 0 (no source_health error)
```
For the original failed production CLI, identical A row/error, process exit 1, see [job log](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48782430079/job/149977440352). B original full CLI outcome is not measured; expected CHECKED_WITH_WARNINGS / 0 given unchanged other checks, not an actual full CLI transcript.

Other RIS rows, exact A=B:

| Family / class | Previous records | Candidate records | Added | Removed | Status |
| --- | ---: | ---: | ---: | ---: | --- |
| 4 strong | 1161051 | 1161271 | 46336 | 0 | CHECKED |
| 4 weak | 103549 | 103462 | 149722 | 60775 | CHECKED |
| 4 broad | 0 | 0 | 0 | 0 | CHECKED |
| 6 strong | 279879 | 280059 | 158650962085486630484215595008 | 3626777458843887524118528 | CHECKED |
| 6 weak | 37525 | 37397 | 475395572339061262941165715457 | 336936088720929102647896571904 | CHECKED |

## 5. Mandatory Invariants Verification

All conclusions refer to these frozen output bytes and/or pinned code scope; none asserts a newly rebuilt production release. Independently merged binary intervals: RU 9759 IPv4 and 2527 IPv6 in DAT, SRS, MRS; PRIVATE 15 IPv4 and 15 IPv6 in DAT/SRS, exact lists equal in each family. Original build jobs 149974115305 and 149953921601 independently verified hard policy and exact cross-format parity; both successful. Frozen artifact quality reports have PRE_PUBLICATION_V41_HARD_POLICY_GATE Status: PASS and all eight protected layer/family rows report missing_addresses=0, missing_cidrs=0. Evidence for invariants 8–9 is original verified policy report / frozen manifest and unchanged code, not a fresh policy-engine run.

| # | Invariant | Status / evidence |
| --- | --- | --- |
| 1 | RU intersect PRIVATE = 0 | PASS, independently decoded DAT: IPv4=0, IPv6=0, both snapshots |
| 2 | RU intersect mandatory hard exclusions = 0 | PASS, exact hard sidecar and official Telegram intervals: IPv4=0, IPv6=0, both; even intersection with all sidecar hard rows zero |
| 3 | DAT RU = SRS RU = MRS RU | PASS, fresh binary interval decoding, exact equality in both families and snapshots |
| 4 | DAT PRIVATE = SRS PRIVATE | PASS, fresh binary interval decoding, exact equality in both families and snapshots |
| 5 | IPv4 DIRECT added=0 removed=0 | PASS, exact interval subtraction both ways on frozen DATs |
| 6 | IPv6 DIRECT added=0 removed=0 | PASS, exact interval subtraction both ways on frozen DATs |
| 7 | PRIVATE unchanged | PASS, exact interval subtraction zero both ways and both families |
| 8 | Zero protected loss after policy exclusions | PASS on frozen output evidence: independent original policy check reports 0 missing addresses/CIDRs for all 8 rows below; no fresh rebuild |
| 9 | HOLD maximum <=48h | PASS by unchanged v42_hold.py first_failed_at <=48h check and both manifests empty temporary retention records; no active HOLD in these inputs; runtime boundary tests not rerun |
| 10 | v41 client names/contract unchanged | PASS by Compare, manifest and identical four client bytes |
| 11 | Admission/P1–P7/Wave 11 unchanged | PASS by Compare: no builder, admission or registry files modified |
| 12 | No new automatic admission exclusions/manual publication bypass | PASS by scope and code: only narrow diagnostic downgrade when all conditions hold; independent guard and fail-on-other-drift retained; owner accepts 3d as above; not a full workflow rerun |

| Protected layer | Eligible IPv4 | Eligible IPv6 | Missing addresses IPv4 / IPv6 |
| --- | ---: | ---: | --- |
| CORE_CORPORATE | 594432 | 3322790643650149788880310632448 | 0 / 0 |
| LOCAL_CLOUD | 1088768 | 2630647970923644991373307805696 | 0 / 0 |
| BYOIP | 0 | 0 | 0 / 0 |
| VERIFIED_SERVICE_OVERLAY | 17920 | 158480503544920967770582024192 | 0 / 0 |

Compare API base...pre-freeze HEAD: ahead 5, behind 0, merge base exact base, only .github/scripts/validate_v41_source_health.py (+125/-17), .github/scripts/test_validate_v41_source_health.py (+424/-0), and this report (+292/-0 before freeze). Scope PASS. No changes to production registries, source policy, artifacts or workflow. Zero measured frozen output delta; no claim of new production build.

## 6. Rollback Procedure

No manual changes to release/cdn, no production retry. If the hotfix is merged and a regression requires rollback, branch from then-current main and revert the merged hotfix commit (for a merge commit use `git revert -m 1 <merge_sha>`; for squash use `git revert <squash_sha>`; for separate commits revert correction b835c42fc9ff4f4e9b34c4e507ad8807e2510dd8 then original code/test commit 092064ab1ffb16acdd027ea27fe215c7f3a88efa, with documentation commits reverted as appropriate). Submit a separate rollback PR, run passive checks and obtain owner approval. Reverting only the correction reopens the original NO-GO defect; not authorization to publish. No PR or merge in this stage.

Acceptance before merge: full-file syntax `python3 -m py_compile .github/scripts/validate_v41_source_health.py .github/scripts/test_validate_v41_source_health.py`; focused and full `python3 -m pytest -q .github/scripts`; Ruff per Stage C; full original semantic CLI A/B on these exact frozen input IDs with all source archives restored as in verify_v41_publication_candidate.sh, and independent policy gate if required. Record actual full CLI stdout/exit codes and passive CI results in the PR evidence, not as a fabricated result here. This is the final documentation-only freeze commit; the prior Stage A/B/C state entries below their historical sections remain historical. Report Frozen YES; Stage D DONE within stated environment limits; full original CLI replay NOT RUN.
