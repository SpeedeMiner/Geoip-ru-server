# Wave 0 — production snapshot source LOO (F-022)

## Evidence and acceptance boundary

- PR [#120](https://github.com/SpeedeMiner/Geoip-ru-server/pull/120), base main `232c16929fe35fa210c6ee525a38b4ac0e3f28ff`, measured diagnostic head `4e27760297b9de73cca4a0a59221b03e96e20aa4`; PR merge-preview SHA `632734209cbd6898b7b7845d9afbaed10b021244` (not a merge into main).
- Immutable snapshot `geoip-v41-snapshot-48506923416.1`, release `f312207b18909b7de300fb54932c6278b71be80b`, review date 2026-12-10, release manifest SHA-256 `76d91832df1117e7415e6ca2ff6635d35f53c512358e14050958bd984158e31e`.
- [Diagnostic run 48530147077](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48530147077), job 149095138760; [artifact 16400030017](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48530147077/artifacts/16400030017) downloaded via Actions API and parsed programmatically. ZIP SHA-256 verified against API: `b594cc19246f2844f419abfdb333d228610e41cfb6ed29a90121f3ea0ed7fe57`; contains one aggregate JSON, schema v42-source-loo-v1. Artifact retention 14 days.
- Python offline replay matched all eight client/checksum assets. Go-index LOO full run reproduced pinned DAT SHA-256 `4bdcff183610795e0399238bf6412db1dc520fa3c1b21e30eee8c1a9f2aa9e22` before any omission. RU baseline: 12018 IPv4 CIDRs / 51978428 addresses; 2564 IPv6 CIDRs / 931513695203560218139836557557760 addresses. PRIVATE: 21 IPv4 CIDRs / 592708862 addresses; 130 IPv6 CIDRs / 4325545831231176725068219651071148031 addresses. Baseline active and fixed overlaps (PRIVATE, mandatory/effective hard, P09/P10/P11) all zero; both guards applied.
- 50 inventory entries: 26 measured (10 decision, 7 advisory, 9 guard), 13 not_isolated, 11 retired. Exit 0; no error or timeout. This completes the pinned **materialized-input** production measurement. It does not close the separate raw-feed re-extraction limitation: `raw_source_isolation_complete=false`. No missing measurement is a zero.
- [Lint 48530147130](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48530147130), [regression build 48530147463](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48530147463) and [corporate evidence 48530147032](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48530147032) succeeded. 10 targeted unit tests passed (0.767 s); build 647 passed, 6 skipped, 782 subtests passed; coverage check 1435 tests, 6 skipped, 0 failures/errors, 611 unittest discovered. Python/YAML syntax, ShellCheck, Ruff, Go tests and routing/validation gates passed. Publish skipped. [PR delta artifact 16398605839](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48530147463/artifacts/16398605839) downloaded and checked: live baseline release e18a77d444c3bc3591a015c5531e01a90b39ebfd and candidate DAT have the same pinned digest; IPv4/IPv6 added/removed addresses and CIDRs zero, PRIVATE unchanged. Pinned DAT/SRS/MRS byte parity plus prior independent exact interval validation in PR #118 establish client equivalence. No new production policy or client naming change; HOLD logic unchanged.

## Runtime

Old run [48524641612](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48524641612) cancelled during LOO after ~1439 s (23:59), without scenario results; this is a censored duration, not a completed benchmark. New report wall time 419.144708 s (6:59.14), including baseline, scenario scheduling and aggregate processing, excluding snapshot replay and Go index preparation. New full diagnostic measurement completed in less than 30% of the old interrupted duration (over 3.4x relative to time already spent, not an exact speedup). Baseline 36.835527 s, RSS 1056652 KiB. Four workers, 300 s per-scenario deadline, shared Go index and read-only links in separate mount/network namespaces. RSS is Linux wait4 ru_maxrss per child, not aggregate concurrent memory or total native allocations; timing is diagnostic cost, not source download savings. Local writable inputs use private copies.

## Measured scenario results

Loss = baseline RU minus omitted-source RU; Gain = omitted-source RU minus baseline RU. Each pair is exact address count IPv4 / IPv6, not CIDR count. Status ok maps to JSON measured (not approval for removal). Guard column is active/fixed overlap invariant followed by global/unobserved guard execution. Fixed includes baseline P09/P10/P11, effective/mandatory hard and PRIVATE. Omitted intentionally means a counterfactual, not an applied guard. PRIVATE parity is separate. All supported scenarios have no missing listed input. Mask changes below are also relevant even when RU does not change.

| Source | Plane | Isolation | Loss v4 / v6 | Gain v4 / v6 | PRIVATE parity | Active/fixed; global/IPv6 | Seconds | RSS KiB |
|---|---|---|---|---|---|---|---:|---:|
| antifilter-subnet | guard | ok | 0 / 0 | 0 / 0 | PASS | PASS/PASS; applied/applied | 57.46 | 724096 |
| core-origin | decision | ok | 9984 / 32640997129594987717066752 | 0 / 0 | PASS | PASS/PASS; applied/applied | 57.93 | 1040484 |
| corporate-byoip | decision | ok | 0 / 0 | 0 / 0 | PASS | PASS/PASS; applied/applied | 58.64 | 1042384 |
| global-guard | guard | ok | 0 / 0 | 0 / 0 | PASS | PASS/PASS; omitted/applied | 49.07 | 1037668 |
| hydra | advisory | ok | 0 / 0 | 0 / 0 | PASS | PASS/PASS; applied/applied | 55.96 | 1023632 |
| ipsum | advisory | ok | 0 / 0 | 0 / 0 | PASS | PASS/PASS; applied/applied | 57.66 | 1024936 |
| ipv6-exclusions | guard | ok | 0 / 0 | 0 / 4835703278458516698824704 | PASS | PASS/FAIL; applied/applied | 57.08 | 1042400 |
| local-cloud | decision | ok | 0 / 0 | 0 / 0 | PASS | PASS/PASS; applied/applied | 57.18 | 1040332 |
| loyalsoldier | advisory | ok | 0 / 0 | 0 / 0 | PASS | PASS/PASS; applied/applied | 58.07 | 1042640 |
| loyalsoldier-by | advisory | ok | 0 / 0 | 0 / 0 | PASS | PASS/PASS; applied/applied | 58.85 | 1042548 |
| private-normalized | guard | ok | 0 / 0 | 0 / 0 | FAIL | PASS/PASS; applied/applied | 59.13 | 1042576 |
| regional-exclusions | guard | ok | 0 / 0 | 44701 / 0 | PASS | PASS/FAIL; applied/applied | 58.32 | 1042552 |
| regional-origin | decision | ok | 1378559 / 20785493203151921823338654072832 | 0 / 0 | PASS | PASS/PASS; applied/applied | 55.99 | 1000300 |
| resolver-only | advisory | ok | 0 / 0 | 0 / 0 | PASS | PASS/PASS; applied/applied | 46.71 | 395440 |
| retention | decision | ok | 0 / 0 | 0 / 0 | PASS | PASS/PASS; applied/applied | 57.89 | 1042192 |
| reviewed-cdn | decision | ok | 0 / 0 | 0 / 0 | PASS | PASS/PASS; applied/applied | 58.18 | 1042432 |
| reviewed-operator | decision | ok | 33535 / 18446744073709551616 | 0 / 0 | PASS | PASS/PASS; applied/applied | 57.70 | 1042208 |
| reviewed-rkn | guard | ok | 0 / 0 | 644 / 0 | PASS | PASS/FAIL; applied/applied | 56.57 | 725124 |
| reviewed-unreachable | guard | ok | 0 / 0 | 0 / 0 | PASS | PASS/PASS; applied/applied | 58.03 | 1042516 |
| rir-decision | decision | ok | 2679493 / 717965757402139239872083766804480 | 0 / 0 | PASS | PASS/PASS; applied/applied | 56.71 | 1019868 |
| static-origin | decision | ok | 0 / 0 | 0 / 0 | PASS | PASS/PASS; applied/applied | 56.59 | 1041976 |
| telegram | guard | ok | 0 / 0 | 0 / 0 | PASS | PASS/PASS; applied/applied | 56.74 | 724668 |
| unobserved-ipv6-guard | guard | ok | 0 / 0 | 0 / 0 | PASS | PASS/PASS; applied/omitted | 54.77 | 1028812 |
| v2fly | advisory | ok | 0 / 0 | 0 / 0 | PASS | PASS/PASS; applied/applied | 57.88 | 1042364 |
| verified-service-overlay | decision | ok | 16128 / 158480503544920967770582024192 | 0 / 0 | PASS | PASS/PASS; applied/applied | 40.71 | 1042188 |
| w1zardz-ru | advisory | ok | 0 / 0 | 0 / 0 | PASS | PASS/PASS; applied/applied | 41.49 | 1042564 |

Counterfactual safety findings:
- Removing private-normalized loses the entire PRIVATE category (592708862 IPv4 and 4325545831231176725068219651071148031 IPv6). Zero RU delta cannot justify removing it.
- Removing reviewed-rkn loses 746 IPv4 addresses from mandatory and P08 masks, exposing 644 in RU (overlap with both fixed masks). Regional exclusions lose 44800 IPv4 from P09 and expose 44701; IPv6 exclusions lose and expose 4835703278458516698824704 IPv6 in P09.
- Telegram omission loses 15104 IPv4 / 79232998217542796110242775040 IPv6 from mandatory/P08; antifilter-subnet omission loses 372896 IPv4 from P08. Both have zero RU change on this snapshot; keep their protective function. Neither guard omission with zero mask on this snapshot authorizes deleting future guard checks.
- Decision loss: RIR decision, regional origin, core origin, reviewed operator and verified service overlay are nonzero marginal contributors. Do not sum LOO loss as a partition. Keep zero-marginal decision layers too: overlap or empty registry on one snapshot does not prove future redundancy.

## Unmeasured inventory

No loss/gain, PRIVATE parity, guard result, time or memory is available for these rows (all N/A).

| Source | Plane | Isolation |
|---|---|---|
| antifilter-ip-raw | advisory | not_isolated |
| antifilter-ipresolve-raw | advisory | not_isolated |
| iana-v4 | guard | not_isolated |
| iana-v6 | guard | not_isolated |
| ipverse-raw | decision+guard | not_isolated |
| loyalsoldier-private | guard | not_isolated |
| raw:delegated-afrinic-latest | decision+guard | not_isolated |
| raw:delegated-apnic-latest | decision+guard | not_isolated |
| raw:delegated-arin-extended-latest | decision+guard | not_isolated |
| raw:delegated-lacnic-latest | decision+guard | not_isolated |
| raw:delegated-ripencc-latest | decision+guard | not_isolated |
| ris-raw | decision+guard | not_isolated |
| v38-legacy-advisory | advisory | not_isolated |
| retired:davoyan-geoip.dat | retired | retired |
| retired:digne-geoip.dat | retired | retired |
| retired:escapingworm-operator-cidr.txt | retired | retired |
| retired:golukon-geoip.dat | retired | retired |
| retired:grimbird-geoip.dat | retired | retired |
| retired:hxehex-cidrwhitelist.txt | retired | retired |
| retired:hxehex-ipwhitelist.txt | retired | retired |
| retired:kirill-geoip.dat | retired | retired |
| retired:kyoresuas-ru-standard-ipv4.txt | retired | retired |
| retired:kyoresuas-ru-standard-ipv6.txt | retired | retired |
| retired:kyoresuas-services.json | retired | retired |

## F-017 / Wave 3 recommendation

All seven measured advisory omissions have zero RU loss/gain, identical PRIVATE, unchanged P08/P09/P10/P11/mandatory masks and both guards applied. This supports testing separation of advisory/report plane from critical routing path, not blanket deletion. Normalized discovery yield below excludes RU and the other four normalized advisory groups. Byte totals are attributable materialized inputs, not incremental savings; shared inputs are not additive.

| Advisory source | Input bytes | Unique outside RU v4 | Unique outside RU v6 | Recommendation |
|---|---:|---:|---:|---|
| v2fly | 23429101 | 115204 | 249433851883833672045844710293504 | First isolation candidate; preserve discovery/report |
| loyalsoldier | 401150 | 23555 | 2307579026635320327273749413888 | RU only; never remove PRIVATE |
| loyalsoldier-by | 11347 | 242 | 938668936317415963775467520 | BY only; preserve discovery |
| hydra | 436152 | 424099 | 237938281684681876123351515136 | Candidate for guarded diagnostic separation/cache; preserve Hydra guard audit and prove unavailable-feed behavior |
| w1zardz-ru | 17156 | 21008 | 0 | Candidate; preserve advisory service reporting |
| resolver-only | 16379398 | N/A | N/A | Materialized omission only; separate fault-injection and resolver provenance/guard analysis before isolation |
| ipsum | 228799 | N/A | N/A | Candidate for report-plane isolation; retain candidate evidence |

Do not remove decision sources, mandatory hard, PRIVATE (including Loyalsoldier PRIVATE/IANA), raw shared ipverse/RIS/RIR, exclusion or guard inputs. Raw source isolation, combined omissions, feed-unavailable fault injection, independent replay and diagnostics parity across multiple snapshots remain gates for production isolation. Never translate zero marginal DIRECT into source deletion. F-022 measured-boundary gate satisfied; broader raw-source isolation remains open. This diagnostic PR can be accepted after final documentation-only passive checks; no production pruning is authorized.

Rollback: close unmerged PR or, after maintainer squash/merge, revert the commit via a new PR (git revert -m 1 for merge commits); no manual release/cdn edits. No manual production workflow dispatch or merge.

Wave 7C follow-up: [raw-source isolation and F-017 no-op disposition](wave7c_loo_raw_isolation.md); eight additional measured scenarios, five explicit builder gates, no production pruning.
