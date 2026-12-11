# Wave 12, step 1 — F-009 / F-037: read-only diagnostics

**Status: partial baseline; NO-GO for policy changes.** Addresses F-009 and F-037
as a diagnostic step, not as closure of either finding. No production code,
workflow, registry, panel, publication name, P1–P7 or Wave 11 change.

## Pinned baseline and live verification

- main: `2f43fdd4ebd7e91a96bd6ae890d634af83f8113f`
- release: `e70296d59f57adf59c30ca64f4d05c8bd430883c`
- cdn: `38dfc6c69ebba85be72bab662a47099c57d18d90`
- Snapshot: [geoip-v41-snapshot-48776567458.1](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-48776567458.1)
- Production run: [48776567458](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48776567458);
  manifest source_commit matches main, generated 2026-12-11T11:53:46.046078Z.
- ipverse archive SHA-256: `8ba1dae584835838c27ea8e66b237e071b211d832dd9466216b01ffc710a0da8`
- DAT SHA-256 in release manifest: `56c51c6839e792e07a71f27ff13f29f377b6a76d479b458f533e038485c5bc62`.
- F-024 module blob `fef3a0788214d5f6be1d8de509a2df620dc9611c` and F-048 panel exist on pinned main.

FINDINGS, SOURCES_AND_COVERAGE, EVIDENCE, Wave 8A and Wave 9 were inspected.
F-009 confirmed in extract_ru_asn_prefixes_v41.py and v42_shared_infra.py:
the selected map retains only selected ASNs, and one eligible origin can admit
a prefix; global BGP prefix union does not preserve all origin ASNs. Static
pins are not fresh observations. F-037 confirmed in build_v41_overlay.py:
the IPv4 registry and reviewed IPv6 registry are CIDR masks; stored origin
and checked_on do not gate application against current BGP. Independent
Hydra/CDN/core/BYOIP exceptions and hard/PRIVATE priorities must be preserved.
F-048 is a policy sentinel panel, not measured national reachability.

## Measured selected-origin baseline (GitHub API aggregation)

Only scoped aggregates were emitted. The selected prefix file and production
DAT were processed programmatically through GitHub API; the DAT protobuf
address intervals were unioned and intersected, and category totals agree
with the published category summary. This is an independent API-side
measurement, not a claimed execution of the new Python CLI on full inputs.
The full pinned ipverse archive, validated VRP export and independent full
RIB histories were not available as local bytes in this environment. The
selected origin population is therefore a lower-bound/partial inventory.

| Metric | IPv4 | IPv6 |
|---|---:|---:|
| Selected MOAS prefixes (including possible static label) | 94 | 9 |
| Unique MOAS addresses | 491520 | 37476700408053504415891456 |
| MOAS addresses in production RU | 491518 | 37476700408053504415891456 |
| MOAS ∩ effective blocks | 2 | 0 |
| MOAS ∩ F-048 panel entries | 0 | 0 |
| Published RU addresses | 51982268 | 931592924575000302092059276214272 |
| Published PRIVATE addresses | 592708862 | 4325545831231176725068219651071148031 |
| RU ∩ PRIVATE | 0 | 0 |
| RU ∩ published effective blocks | 0 | 0 |

103 selected-MOAS prefixes versus 102 in the audit snapshot. Full-origin
MOAS count is **unknown**; nonselected origins and MOAS with a single selected
origin are not recoverable from selected labels or the global union.

Exploratory classification of selected labels alone: 88 IPv4 / 2 IPv6
all RIR-RU or same CORE group; 6 IPv4 / 7 IPv6 unresolved. No positive
CDN/foreign/shared prefix evidence from this limited aggregation. This is
not an authoritative PURE_RU classification, and broad ASN-level roles
do not establish actual prefix geography or anycast use. Fail-closed table:

| MOAS category | IPv4 | IPv6 |
|---|---:|---:|
| PURE_RU_MOAS (confirmed complete origin set) | 0 | 0 |
| RU_PLUS_GLOBAL_CDN | 0 | 0 |
| ANYCAST_OR_SHARED_INFRA | 0 | 0 |
| MIXED_RU_FOREIGN_ORIGIN | 0 | 0 |
| UNCLASSIFIED_OR_UNKNOWN | 94 | 9 |

| RPKI aggregate (VRP unavailable; fail closed) | IPv4 | IPv6 |
|---|---:|---:|
| ALL_VALID | 0 | 0 |
| MIXED_VALID_INVALID | 0 | 0 |
| ALL_INVALID | 0 | 0 |
| NO_ROA | 0 | 0 |
| UNKNOWN | 94 | 9 |

Zero in other classes means not established, not absence. No individual
ROV status has been measured on this baseline. Effective blocks are not a
substitute for independently reconstructing the mandatory-hard set.
Published quality report reports hard_direct=0 for both AF; independent
mandatory reconstruction and DAT/SRS/MRS parity require replay/CI.

## F-037 inventory and historical evidence

Registries: .github/data/v41-regional-admission-exclusions.tsv (16 IPv4)
and .github/data/v41-reviewed-ipv6-admission-exclusions.tsv (4 IPv6).
Current manifest contains the same records. Exact union: 44,800 IPv4 and
4,835,703,278,458,516,698,824,704 IPv6 addresses; none are in production RU
on this snapshot. One F-048 intersection: observe-ws4 (OBSERVE, not a label
for removal); no other panel intersection.

Four different published ipverse archive hashes were inspected at dates
2026-11-13, 2026-11-23, 2026-12-03, 2026-12-11. Snapshot tags and archive
SHA-256:

| Snapshot run | Archive SHA-256 |
|---|---|
| 43421774698.1 | 961df8a56a05f60379088288b281d757001d55eb6f0d0819b7d85865c462d665 |
| 45186148669.1 | 20f33bfed8f8e056f419fca15676cf557a73dfc10bfab1ed04f4d65b0929b2dc |
| 47025315325.1 | c0dfbfff937e4c13c02d2735056c28df5af58b6a8ee9fc90e8845f9b1b9ec3ee |
| 48776567458.1 | 8ba1dae584835838c27ea8e66b237e071b211d832dd9466216b01ffc710a0da8 |

Calendar dates span 28 days (publication timestamps span just under 28 days).
All are rolling up-to-90-day selected origin exports: overlapping windows,
not independent complete RIB samples. Actual independent windows: zero.
Registry checked_on is a review date, not an independent route observation.
The sole exact selected-origin match across all four exports was
2a0b:4e07:6310::/48 AS218750. Other rows' exact origin is unobserved in
these selected files; this is not evidence of global absence.

| Exclusion | Stored ASN | Selected exact observations (4 exports) |
|---|---|---|
| 31.204.8.0/21 | AS209372 | unknown |
| 31.204.16.0/21 | AS213541 | unknown |
| 31.204.32.0/20 | AS213541 | unknown |
| 31.204.56.0/21 | AS213541 | unknown |
| 31.223.200.0/21 | AS16509 | unknown |
| 80.87.206.0/24 | AS16276 | unknown |
| 109.238.168.0/21 | AS26548 | unknown |
| 145.249.0.0/18 | AS29256 | unknown |
| 145.249.64.0/19 | AS29256 | unknown |
| 145.249.96.0/21 | AS211095 | unknown |
| 185.17.120.0/22 | AS28753 | unknown |
| 185.49.68.0/22 | AS28753 | unknown |
| 185.162.233.0/24 | AS16276 | unknown |
| 194.76.36.0/23 | AS16276 | unknown |
| 195.54.32.0/23 | AS28753 | unknown |
| 212.124.106.0/24 | AS47328 | unknown |
| 2a0b:4e07:6300::/48 | AS218750 | unknown |
| 2a0b:4e07:6310::/48 | AS218750 | AS218750 in 4/4 |
| 2a0b:4e07:63f0::/48 | AS218750 | unknown |
| 2a0b:4e07:63f1::/48 | AS218750 | unknown |

| Drift class | IPv4 | IPv6 |
|---|---:|---:|
| STABLE_ORIGIN | 0 | 0 |
| ORIGIN_DRIFT_SAME_GROUP | 0 | 0 |
| ORIGIN_DRIFT_CROSS_BOUNDARY | 0 | 0 |
| TEMPORARILY_ABSENT_OR_FLAPPING | 0 | 0 |
| PERSISTENTLY_ABSENT_IN_BGP | 0 | 0 |
| INSUFFICIENT_HISTORY | 16 | 4 |

All records retain KEEP_EXCLUSION. The observed AS218750 pair is
RPKI UNKNOWN without VRPs, not NOT_FOUND. No RPKI result is inferred
from a stored registry origin. No exclusion removal candidate confirmed.

## Offline invocation and input contracts

New tool explicitly accepts the selected prefix file, both exclusion TSVs,
published DAT (or RU CIDR list plus PRIVATE list), complete mandatory hard
CIDR lists, and F-048 panel. Optional effective blocks list is a separate
measurement. All inputs are read only. Output files must not exist.

For full-origin analysis use the exact archive and SHA-256 from the
pinned release; the tool streams only target prefix origins and verifies
the digest, or accepts a caller-provided JSON object
`{"scope":"FULL_ORIGIN","source":"pinned source identity","as_of":"2026-12-11T11:53:46Z","routes":[{"prefix":"192.0.2.0/24","origins":[1,2]}]}`.
The latter declaration requires external evidence of completeness, and must
include all selected observed pairs; it is not proof of complete global
visibility. Without either, selected-only results remain unclassified.
Static pins are conservatively omitted from observed origin sets unless the
full archive establishes them. Archive rolling observations are not live RIB.
Supply reviewed metadata TSV columns `asn,country,group,kind,evidence`
(tab-delimited); kind NETWORK, GLOBAL_CDN, SHARED or UNKNOWN. Missing
metadata remains unknown; a shared-prefix TSV (`prefix,evidence`) can mark
reviewed exact anycast/shared infrastructure. The selected RIR-RU label
alone does not establish NETWORK role, and country is ASN affiliation, not
prefix location. Prefix-level evidence is preferable to ASN-wide shared role.

History JSON per independent full RIB snapshot/window:
`{"start":"2026-11-01T00:00:00Z","end":"2026-11-01T00:00:00Z","source":"collector and coverage identity","source_sha256":"<64 hex>","scope":"COMPLETE_RIB","complete_af":[4,6],"routes":[{"prefix":"192.0.2.0/24","origins":[1]}]}`.
Caller must provide a complete validated RIB per declared AF, not a filtered
subset. SELECTED_ONLY and ROLLING_AGGREGATE are valid advisory inputs but
cannot establish absence or independent windows. Exact absence with an
overlapping less/more-specific route is NON_EXACT, not unroutability.
Nonoverlapping time bounds and unique source hashes are required; caller
must validate collector coverage, timestamp and source hash against the
original source. ROV evaluates observed pairs using the supplied as-of
VRP, not a reconstructed historical RPKI state.

Example (from checkout of pinned main with these three added files, input
files obtained from the verified snapshot and explicit external evidence;
placeholder paths must be supplied, no downloader is invoked):
```sh
python3 .github/scripts/audit_v42_wave12_moas_origin_drift.py \
  --as-of 2026-12-11T12:00:00Z \
  --selected /snapshot/geoip_RU_BY_KZ_asn_bgp_prefixes.txt \
  --ipverse-archive /snapshot/as-ip-blocks.tar.gz \
  --ipverse-sha256 8ba1dae584835838c27ea8e66b237e071d832dd9466216b01ffc710a0da8 \
  --asn-metadata /evidence/reviewed-asns.tsv \
  --exclusions .github/data/v41-regional-admission-exclusions.tsv \
  --exclusions .github/data/v41-reviewed-ipv6-admission-exclusions.tsv \
  --direct /snapshot/geoip_RU.dat \
  --hard /evidence/complete-mandatory-hard.txt \
  --effective-blocks /snapshot/geoip_RU_v41_blocked_ip_exclusions.txt \
  --panel .github/eval/v42-ground-truth-panel.tsv \
  --json-out /tmp/wave12.json --md-out /tmp/wave12.md
```
Optional repeatable --history, --vrp, --vrp-min-ipv4/ipv6,
--vrp-ttl-seconds. Supply production-appropriate VRP family minima and
fresh validated source; defaults match the existing advisory module.
Missing/stale VRP is UNKNOWN. Output has no admission or removal capability.

## Step 2 Go / No-Go (after P7 and Wave 7A)

- GO to collect evidence only: reconstruct all origin sets from the pinned
  full archive, check full current RIB / independent collector evidence,
  obtain validated dual-stack VRP and explicit role/group/assignment
  evidence; rank MIXED_VALID_INVALID for manual review, not geography.
- GO to review a confirmed same-group or cross-boundary change only with
  at least three distinct nonoverlapping complete RIB windows, including
  two confirming the replacement, plus independent collector and
  registration/assignment/geofeed/service evidence. Stable means at least
  two observed independent windows, not stable across unobserved time.
- Persistent exact absence needs at least three windows spanning at least
  30 days, no overlapping route, verified collector health, and independent
  cross-check; manual review only. One missing/failed feed or one ASN change
  can never remove an exclusion; flapping, unknown, overlap, incomplete
  origin sets and unverified assignments remain unchanged.
- NO-GO for any change of DIRECT, automatic exclusion/removal, broad MOAS
  carve, interpreting RPKI VALID as geography, or Step 2 before full evidence
  and P7/Wave 7A completion. Any subsequent change needs separate PR,
  exact interval A/B replay, protected coverage and hard/PRIVATE parity.

## Acceptance and rollback

Only three new files are intended. No production hook imports this tool.
Expected policy delta zero by isolation; measured candidate A/B replay and
full invariants remain required, not inferred from scope alone. Baseline
RU/PRIVATE and effective-block disjointness independently measured above.
No production workflow dispatch or merge. Rollback via git revert of this
diagnostic commit in a separate PR; no release/cdn edits.

Local checkout, full source archives and Ruff unavailable in the API-only
environment; py_compile, Ruff, full unit suite and replay pending passive PR
CI or equivalent local run. Suggested commands:
```sh
python3 -m py_compile .github/scripts/audit_v42_wave12_moas_origin_drift.py .github/scripts/test_audit_v42_wave12_moas_origin_drift.py
ruff check .github/scripts/audit_v42_wave12_moas_origin_drift.py .github/scripts/test_audit_v42_wave12_moas_origin_drift.py
python3 -m unittest discover -s .github/scripts -p 'test_audit_v42_wave12_moas_origin_drift.py' -v
python3 -m unittest discover -s .github/scripts -p 'test_*.py'
```
The frozen snapshot replay and DAT/SRS/MRS parity must use the existing
repository replay/validators; no production workflow should be triggered.
