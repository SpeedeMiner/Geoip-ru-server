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
ROV status has been measured on this baseline. Effective blocks are not a substitute for the mandatory-hard set.
The published quality report reports hard_direct=0 for both AF. A separate
API-side reconstruction below verifies the mandatory set; DAT/SRS/MRS
parity and candidate A/B replay remain pending.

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

## Independent mandatory-hard reconstruction

The live v41_corporate_priority.read_mandatory selects reviewed-rkn-ip-record
and runetfreedom-static-telegram tags from the pinned release hard input,
plus the official Telegram feed. The main-pinned Telegram list is 227 bytes;
its independently computed SHA-256 3ecd072cedf72eceee6961b18a51e37f905d5ce4a656a5d24cf5fea63e6ec651
matches the production manifest's downloaded feed. 758 tagged records and 14
Telegram CIDRs were unioned (deduplicated addresses).

| Metric | IPv4 | IPv6 |
|---|---:|---:|
| Mandatory hard union addresses | 15850 | 79232998217542796110242775040 |
| Published RU ∩ mandatory hard | 0 | 0 |
| Selected MOAS ∩ mandatory hard | 2 | 0 |

The exact observed selected count is 103 even after omitting both
STATIC-DIRECT annotations. All 23,838 selected rows passed label syntax
validation. No full-origin or VRP claims follow from this reconstruction.

## Appendix: complete selected-MOAS inventory (not full-origin inventory)

All 103 observed selected MOAS rows; two static-only pins excluded. The
label signal is exploratory only; final category is UNCLASSIFIED_OR_UNKNOWN
and RPKI aggregate UNKNOWN for every row. No F-048 overlap. Address counts
per row may overlap each other; summary above uses interval union.

| Prefix | Selected origins | Exploratory label signal | DIRECT addresses | Mandatory hard addresses | Effective block addresses |
|---|---|---|---:|---:|---:|
| 31.131.80.0/21 | AS42498, AS56889 | all selected RIR-RU | 2048 | 0 | 0 |
| 31.132.240.0/20 | AS15774, AS20485 | all selected RIR-RU | 4096 | 0 | 0 |
| 31.172.192.0/19 | AS12389, AS15468 | all selected RIR-RU | 8192 | 0 | 0 |
| 37.19.32.0/20 | AS12389, AS34267 | all selected RIR-RU | 4096 | 0 | 0 |
| 45.139.41.0/24 | AS50241, AS208401 | all selected RIR-RU | 256 | 0 | 0 |
| 62.64.0.0/19 | AS25159, AS31133 | all selected RIR-RU | 8192 | 0 | 0 |
| 62.76.74.0/23 | AS49199, AS51408 | all selected RIR-RU | 510 | 2 | 2 |
| 62.233.47.0/24 | AS20698, AS29226 | all selected RIR-RU | 256 | 0 | 0 |
| 77.43.128.0/17 | AS8359, AS15640 | all selected RIR-RU | 32768 | 0 | 0 |
| 77.45.128.0/17 | AS12389, AS21017 | all selected RIR-RU | 32768 | 0 | 0 |
| 77.234.0.0/19 | AS12389, AS13118 | all selected RIR-RU | 8192 | 0 | 0 |
| 77.243.0.0/20 | AS42516, AS44266, AS47465 | all selected RIR-RU | 4096 | 0 | 0 |
| 80.242.48.0/22 | AS35564, AS44627 | all selected RIR-RU | 1024 | 0 | 0 |
| 81.4.192.0/18 | AS15774, AS24626 | all selected RIR-RU | 16384 | 0 | 0 |
| 85.117.96.0/19 | AS29555, AS48503 | unresolved | 8192 | 0 | 0 |
| 89.22.164.0/23 | AS60490, AS209024 | all selected RIR-RU | 512 | 0 | 0 |
| 89.37.220.0/22 | AS197556, AS206026 | unresolved | 1024 | 0 | 0 |
| 89.40.192.0/22 | AS197556, AS206026 | unresolved | 1024 | 0 | 0 |
| 89.223.96.0/24 | AS209667, AS218516 | all selected RIR-RU | 256 | 0 | 0 |
| 90.156.247.0/24 | AS57073, AS201512 | all selected RIR-RU | 256 | 0 | 0 |
| 91.199.26.0/24 | AS2854, AS12668 | all selected RIR-RU | 256 | 0 | 0 |
| 91.202.216.0/22 | AS44773, AS196936 | all selected RIR-RU | 1024 | 0 | 0 |
| 91.204.144.0/22 | AS42516, AS44266, AS47465 | all selected RIR-RU | 1024 | 0 | 0 |
| 91.205.144.0/22 | AS47923, AS197147 | all selected RIR-RU | 1024 | 0 | 0 |
| 91.217.194.0/24 | AS35237, AS47457 | all selected RIR-RU | 256 | 0 | 0 |
| 91.223.108.0/24 | AS2854, AS12389 | all selected RIR-RU | 256 | 0 | 0 |
| 91.229.48.0/24 | AS52163, AS56954 | all selected RIR-RU | 256 | 0 | 0 |
| 91.229.117.0/24 | AS29226, AS48347 | all selected RIR-RU | 256 | 0 | 0 |
| 91.231.134.0/24 | AS28709, AS47541 | all selected RIR-RU | 256 | 0 | 0 |
| 91.232.188.0/24 | AS57531, AS208720 | all selected RIR-RU | 256 | 0 | 0 |
| 91.237.144.0/24 | AS41616, AS58006 | all selected RIR-RU | 256 | 0 | 0 |
| 91.240.219.0/24 | AS30936, AS206850 | all selected RIR-RU | 256 | 0 | 0 |
| 92.37.128.0/17 | AS12389, AS34584 | all selected RIR-RU | 32768 | 0 | 0 |
| 92.39.208.0/20 | AS8359, AS39001 | all selected RIR-RU | 4096 | 0 | 0 |
| 93.88.176.0/20 | AS5468, AS44868 | all selected RIR-RU | 4096 | 0 | 0 |
| 93.181.240.0/20 | AS12389, AS13118 | all selected RIR-RU | 4096 | 0 | 0 |
| 94.75.128.0/18 | AS12389, AS34267 | all selected RIR-RU | 16384 | 0 | 0 |
| 94.131.190.0/23 | AS215013, AS219109 | unresolved | 512 | 0 | 0 |
| 94.247.240.0/21 | AS41733, AS48532 | all selected RIR-RU | 2048 | 0 | 0 |
| 95.32.0.0/16 | AS12389, AS21017 | all selected RIR-RU | 65536 | 0 | 0 |
| 95.158.192.0/18 | AS12389, AS35125 | all selected RIR-RU | 16384 | 0 | 0 |
| 95.179.0.0/17 | AS8570, AS12389 | all selected RIR-RU | 32768 | 0 | 0 |
| 95.215.0.0/22 | AS34665, AS44050 | all selected RIR-RU | 1024 | 0 | 0 |
| 109.61.128.0/17 | AS12389, AS41134 | all selected RIR-RU | 32768 | 0 | 0 |
| 109.196.96.0/24 | AS29226, AS196695 | all selected RIR-RU | 256 | 0 | 0 |
| 128.65.136.0/21 | AS42516, AS44266, AS47465 | all selected RIR-RU | 2048 | 0 | 0 |
| 128.71.0.0/16 | AS3216, AS16345 | all selected RIR-RU | 65536 | 0 | 0 |
| 176.52.52.0/22 | AS8359, AS29194 | all selected RIR-RU | 1024 | 0 | 0 |
| 176.101.90.0/24 | AS57073, AS201513 | all selected RIR-RU | 256 | 0 | 0 |
| 176.104.160.0/21 | AS15774, AS20485 | all selected RIR-RU | 2048 | 0 | 0 |
| 176.122.206.0/23 | AS41616, AS58006 | all selected RIR-RU | 512 | 0 | 0 |
| 178.34.77.0/24 | AS51668, AS201851 | all selected RIR-RU | 256 | 0 | 0 |
| 178.75.64.0/18 | AS12389, AS13056 | all selected RIR-RU | 16384 | 0 | 0 |
| 178.130.130.0/24 | AS49505, AS50340 | all selected RIR-RU | 256 | 0 | 0 |
| 179.254.81.0/24 | AS219123, AS219297 | all selected RIR-RU | 256 | 0 | 0 |
| 185.3.32.0/22 | AS31133, AS31163 | all selected RIR-RU | 1024 | 0 | 0 |
| 185.5.16.0/22 | AS42516, AS44266, AS47465 | all selected RIR-RU | 1024 | 0 | 0 |
| 185.46.153.0/24 | AS49505, AS50340 | all selected RIR-RU | 256 | 0 | 0 |
| 185.57.72.0/22 | AS29555, AS48503 | unresolved | 1024 | 0 | 0 |
| 185.160.36.0/22 | AS57531, AS208720 | all selected RIR-RU | 1024 | 0 | 0 |
| 185.169.100.0/22 | AS12389, AS28812 | all selected RIR-RU | 1024 | 0 | 0 |
| 185.231.56.0/24 | AS29226, AS35598 | all selected RIR-RU | 256 | 0 | 0 |
| 185.243.84.0/22 | AS60283, AS213075 | all selected RIR-RU | 1024 | 0 | 0 |
| 192.162.194.0/24 | AS41616, AS58006 | all selected RIR-RU | 256 | 0 | 0 |
| 193.105.40.0/24 | AS2854, AS196695 | all selected RIR-RU | 256 | 0 | 0 |
| 193.160.142.0/24 | AS216334, AS218261 | all selected RIR-RU | 256 | 0 | 0 |
| 193.200.250.0/24 | AS60283, AS213075 | all selected RIR-RU | 256 | 0 | 0 |
| 193.232.39.0/24 | AS35021, AS48009 | all selected RIR-RU | 256 | 0 | 0 |
| 193.232.74.0/24 | AS42139, AS42385 | all selected RIR-RU | 256 | 0 | 0 |
| 194.1.168.0/24 | AS42498, AS56889 | all selected RIR-RU | 256 | 0 | 0 |
| 194.1.170.0/23 | AS42498, AS56889 | all selected RIR-RU | 512 | 0 | 0 |
| 194.28.206.0/24 | AS49505, AS50340 | all selected RIR-RU | 256 | 0 | 0 |
| 194.87.174.0/23 | AS28890, AS41082 | all selected RIR-RU | 512 | 0 | 0 |
| 194.99.116.0/24 | AS2854, AS12389 | all selected RIR-RU | 256 | 0 | 0 |
| 194.149.64.0/24 | AS3267, AS8732 | all selected RIR-RU | 256 | 0 | 0 |
| 194.149.70.0/23 | AS3267, AS12389 | all selected RIR-RU | 512 | 0 | 0 |
| 194.190.32.0/22 | AS50003, AS57452 | all selected RIR-RU | 1024 | 0 | 0 |
| 194.190.143.0/24 | AS3267, AS41465 | all selected RIR-RU | 256 | 0 | 0 |
| 194.226.136.0/24 | AS3267, AS41465 | all selected RIR-RU | 256 | 0 | 0 |
| 195.2.240.0/23 | AS34665, AS44050 | all selected RIR-RU | 512 | 0 | 0 |
| 195.8.36.0/23 | AS48257, AS215031 | all selected RIR-RU | 512 | 0 | 0 |
| 195.19.21.0/24 | AS50003, AS57452 | all selected RIR-RU | 256 | 0 | 0 |
| 195.49.184.0/22 | AS42516, AS44266, AS47465 | all selected RIR-RU | 1024 | 0 | 0 |
| 195.64.192.0/19 | AS5563, AS51604 | all selected RIR-RU | 8192 | 0 | 0 |
| 195.80.136.0/24 | AS49505, AS50340 | all selected RIR-RU | 256 | 0 | 0 |
| 195.93.164.0/23 | AS42516, AS44266, AS47465 | all selected RIR-RU | 512 | 0 | 0 |
| 195.191.192.0/23 | AS41460, AS212395 | all selected RIR-RU | 512 | 0 | 0 |
| 195.208.80.0/20 | AS8595, AS29226 | all selected RIR-RU | 4096 | 0 | 0 |
| 195.209.208.0/20 | AS29226, AS35598 | all selected RIR-RU | 4096 | 0 | 0 |
| 195.225.160.0/22 | AS12714, AS31195 | all selected RIR-RU | 1024 | 0 | 0 |
| 212.96.86.0/23 | AS29555, AS48503 | unresolved | 512 | 0 | 0 |
| 212.106.32.0/19 | AS12389, AS15468 | all selected RIR-RU | 8192 | 0 | 0 |
| 213.154.160.0/19 | AS20632, AS31133 | all selected RIR-RU | 8192 | 0 | 0 |
| 217.198.14.0/23 | AS201757, AS216322 | all selected RIR-RU | 512 | 0 | 0 |
| 2001:678:143c::/48 | AS34411, AS218215 | all selected RIR-RU | 1208925819614629174706176 | 0 | 0 |
| 2a02:2090::/47 | AS39494, AS48287 | all selected RIR-RU | 2417851639229258349412352 | 0 | 0 |
| 2a03:32c0::/45 | AS29555, AS48503 | unresolved | 9671406556917033397649408 | 0 | 0 |
| 2a03:32c0:c::/47 | AS29555, AS48503 | unresolved | 2417851639229258349412352 | 0 | 0 |
| 2a03:32c0:16::/47 | AS29555, AS48503 | unresolved | 2417851639229258349412352 | 0 | 0 |
| 2a03:32c0:28::/45 | AS29555, AS48503 | unresolved | 9671406556917033397649408 | 0 | 0 |
| 2a03:32c0:30::/46 | AS29555, AS48503 | unresolved | 4835703278458516698824704 | 0 | 0 |
| 2a03:32c0:34::/47 | AS29555, AS48503 | unresolved | 2417851639229258349412352 | 0 | 0 |
| 2a03:32c0:3010::/47 | AS29555, AS48503 | unresolved | 2417851639229258349412352 | 0 | 0 |
