# Wave 11, step 1 — ipverse freshness and IPv6 residual diagnostics

**Addresses F-026 and F-014 (diagnostic only; both remain open for policy work). NO-GO for production coverage changes.** No production code, input registry, workflow, HOLD policy, reachability/P1–P7 component or client contract is changed. Only three new audit files. No manual publication; original task was diagnostic-only. See the follow-up for conditional merge authorization.

**Acceptance update:** the later verified-artifact section below supersedes initial UNKNOWN measurements. Retain the initial proxy as historical evidence only.

## Frozen baseline and evidence

- Main at task start: `a8b7dad059d48ff2e2545de5ddb0e778f6e3d125`. Published release: `0d4fd0788d9ae8daf0eccd7bd5b6419cba894691`; cdn: `38dfc6c69ebba85be72bab662a47099c57d18d90`.
- Explicit evaluation time: `2026-12-11T11:11:00Z`. Immutable snapshot [geoip-v41-snapshot-48757420290.1](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-48757420290.1), publication source commit `187ff89c772bc455f26ecf5c0cea55f975f99b27` (different from current code HEAD). Manifest [release manifest](https://github.com/SpeedeMiner/Geoip-ru-server/blob/0d4fd0788d9ae8daf0eccd7bd5b6419cba894691/geoip_RU_v41_release_manifest.json); DAT SHA-256 per manifest `56c51c6839e792e07a71f27ff13f29f377b6a76d479b458f533e038485c5bc62`. DAT blob `239e6a7c74ea73ac0fa7a5553e63a127f3895cfe`.
- Rechecked FINDINGS.tsv F-026/F-014, SOURCES_AND_COVERAGE.md, Wave 0 LOO, 7C raw isolation, 8A F-048, 9 ROV; inspected downloader, extract_ru_asn_prefixes_v41.py, build_v41_overlay.py, v42_sources.py, v41_unobserved_ipv6_guard.py, v41_ipv6_evidence.py, v42_asn_audit.py and ROV/panel readers at the pinned main.
- F-026: ipverse aggregated observations span up to 90 days; downloader uses rolling master archive or release fallback. RU origins selected using RIR registered ASNs, not ipverse countryCode. Independent RIS already contributes guard evidence; RouteViews is not established as a production source. Registration, visibility, origin authorization, physical geography and RF reachability are different claims.
- F-014: select() intentionally keeps an entire final CIDR if any evidence intersects it; regional RIR/protected evidence also preserves unobserved whole CIDRs. The current policy is deliberately conservative, not a proven routing defect. Pinned quality report has 1,194 regional-unobserved retained CIDRs and zero removals. This is not residual interval size.

### Measurement method and reproducibility limitation

The GitHub connector fetched the pinned release DAT (base64), selected and global ipverse-derived text exports, normalized RIR TSV, effective hard mask, provenance and F-048 panel. These were processed **inside API-side JavaScript**, not printed to model context: protobuf decode, per-family half-open integer intervals, BigInt union/intersection/subtraction, canonical CIDR decomposition. No raw prefix lists or binary bytes are in this report. Cross-checked the decoded totals against published categories; exact RU/PRIVATE and effective hard overlaps independently measured zero. The new Python tool implements the same interval operations and was run on synthetic fixtures, **not on these production bytes**: the Python sandbox cannot resolve api.github.com; connector release asset responses expose metadata, not binary archive transfer to Python. Thus the following real baseline measurements are independent API-side aggregates, not a claim of a completed Python production run.

Pinned file blobs:
- Selected BGP export `71760550539a277118d4fde5472818e92da7ecc8`; global BGP export `ef544765e2b4bae63d5f188c30f42f70a4d2e253`; RIR TSV `1d47d77c18f54e4e98cf23bf2f7c353af09537da`; prefix provenance `09077424b64253b126d1ae79efd0e52482860eb8`; effective hard file `3909e220cefc728c83f04d8febb6fb3964231194`.
- Source manifest reports ipverse archive 16,325,983 bytes, SHA-256 `8ba1dae584835838c27ea8e66b237e071b211d832dd9466216b01ffc710a0da8`. RIS bundle asset 864760929 (6,925,624 bytes, SHA-256 `99515a0f8918b2de88e5a37220d19847a6e01e300ddcc2142833a6465fa52f79`), registry bundle asset 864759978. Archive content and observation timestamps not accessible in the execution sandbox. No independent live RIS/RouteViews/VRP result; no invented zeros.

## F-026 — freshness and contribution

Upstream GitHub commits API with until=2026-12-11T09:48:34Z reports candidate ipverse master commit `8fad88a8146e16371c38578d400701a99b393381` at 2026-12-11T02:30:47Z (8h40m13s before as-of). This is the latest commit returned before generation of the published ASN stats, **not cryptographically bound to the downloaded archive**; actual archive data timestamp/age remains UNKNOWN. Even a verified recent commit would not turn a 90-day observation window into a live RIB. Diagnostic default 24h thresholds for archive timestamp and collector observation age are explicitly chosen, not production policy.

| Metric | IPv4 | IPv6 |
|---|---:|---:|
| Global ipverse exact prefixes | 423953 | 98240 |
| Selected non-static exact prefixes | 21645 | 2191 |
| RU-origin exact prefixes (RIR RU ASN membership) | 19695 | 1926 |
| RU-origin union canonical CIDRs | 12412 | 1686 |
| RU-origin union addresses | 44062464 | 199054025809199714333905236525056 |
| Selected-origin DIRECT intersection addresses | 49261304 | 213468693922852612195906266071040 |
| Selected-origin DIRECT outside all regional RIR addresses (raw set upper bound only) | 1494015 | 21023220003098401348140400640000 |
| Same upper bound canonical CIDRs | 2475 | 256 |
| Unique raw coverage after all other admitted sources | NOT MEASURED | NOT MEASURED |
| Policy marginal contribution of removing raw ipverse | NOT MEASURED | NOT MEASURED |
| ipverse absent in independent BGP / RU BGP absent in ipverse (exact routes and intervals) | UNKNOWN | UNKNOWN |
| ROV of exclusive candidate space | UNKNOWN (no VRP) | UNKNOWN (no VRP) |

IPv6 selected intersection = 176,577,165 /48 equivalents; raw upper bound = 17,390,000 /48 equivalents (1,139,671,040,000 /64). The upper bound is only for raw overlap outside all RU/BY/KZ RIR, **not** an upper bound on counterfactual policy loss: ipverse also participates in guards and other shared decisions. Wave 0/7C do not demonstrate removal of shared raw ipverse. Do not sum overlapping source metrics or substitute their marginal rows. F-048 overlap of this raw upper bound: IPv4 0 rows for every label; IPv6 one DIRECT and one OBSERVE row (one /48 each), no PROXY/PRIVATE. This is a strong reason not to remove the upper bound wholesale. Panel is a policy sentinel, not an RF population sample. Static pin rows excluded from ipverse evidence; every other selected prefix matched the global ipverse export; 5,785 RU ASNs and 103 selected multi-origin prefixes per published statistics.

## F-014 — exact IPv6 residual proxy, independent partition pending

Production DAT: RU 12,023 IPv4 CIDRs / 51,982,268 addresses; 2,566 IPv6 CIDRs / 931592924575000302092059276214272 addresses. PRIVATE 21 IPv4 CIDRs / 592708862; 130 IPv6 CIDRs / 4325545831231176725068219651071148031 addresses.

With **global archived ipverse, not independent current BGP**, take D = final DIRECT, I = global ipverse union, R = RU RIR union. Disjoint proxy partition: D intersect I; (D minus I) intersect R; D minus union(first two). Count canonical CIDRs *after* interval operations, not input records. Exact IPv6 volumes:

| Proxy segment | CIDRs | Addresses | /48 equivalents | /64 equivalents | Share of address space |
|---|---:|---:|---:|---:|---:|
| IPVERSE_GLOBAL_OVERLAP | 2212 | 277800497875286147750007094116352 | 229791186 + 1/65536 | 15059595165697 | 29.82% |
| RIR_RU_OUTSIDE_IPVERSE | 5891 | 612826176420452858188921445548032 | 506917932 | 33221373591552 | 65.78% |
| OTHER_OUTSIDE_IPVERSE | 800 | 40966250279261296153130736549888 | 33886488 | 2220784877568 | 4.40% |

Sum exactly equals D. OTHER is the complement, not an attribution to overlay: on this snapshot its entire interval volume is within BY/KZ RIR (all regional residual = 653792426699714154342052182097920 addresses). IPv4 corresponding proxy sizes: 49,832,182 / 1,872,187 / 277,899 addresses, exactly 51,982,268 total. Address-space shares are not shares of networks, users, reachable services or routing errors.

| RU RIR residual breakdown (original allocation length/status) | Canonical residual CIDRs | Addresses | /48 eq | /64 eq |
|---|---:|---:|---:|---:|
| allocated /29–/36 | 5706 | 612825951560250409867894950199296 | 506917746 | 33221361401856 |
| assigned /37–/48 | 185 | 224860202448321026495348736 | 186 | 12189696 |
| narrower or other lengths | 0 | 0 | 0 | 0 |

1,545 distinct RU RIR records have residual DIRECT; 349 also have ipverse observation within their DIRECT interval (349/1545 = 22.59%). Registry inventory: RU IPv6 rows 1,859 allocated and 320 assigned, all RIPE NCC. Raw dates and opaque holder identifiers unavailable in normalized TSV, therefore holder names and allocation-age breakdown UNKNOWN. The tool can join supplied raw delegated rows on exact registry/country/prefix/status, group by age and hashed opaque registry holder identifiers, never infer legal identity. Group overlaps can occur if RIR records overlap; union within each group, do not sum overlapping groups.

F-048 (13 IPv4/9 IPv6 rows): zero residual-proxy intersections with DIRECT, PROXY, OBSERVE or PRIVATE. CORE corporate and VERIFIED_SERVICE_OVERLAY provenance residual intersections: zero; reviewed operator and static override residual intersections: zero. LOCAL_CLOUD: 14 ASNs selected by the live policy SHARED_INFRA+LOCAL_CLOUD; 884 IPv4 and 22 IPv6 selected-origin prefix rows, all found in the global ipverse export, so their intersection with RIR RU outside ipverse is zero. These are proxy results only, not a guarantee that an independent live collector or RF panel would yield the same conclusion.

The **actual independent** partition is NOT MEASURED: BGP_OBSERVED_RU, RIR_RESIDUAL_UNANNOUNCED and OVERLAY_AND_OTHER require a current, healthy global independent collector input with explicit observation time and origin evidence. RIR residual excludes any observed global route, including foreign/ambiguous origins. OTHER can include BY/KZ, non-RU origins and overlays; an origin observation does not prove geography or actual availability. Collector union includes positive observations; no claim of exhaustive visibility or peer independence. Distinguish exact missing route keys, fully uncovered routes, and interval difference. A /32 with only /40 observed has 1/256 observed and 255/256 remaining, not an entirely observed /32.

## Step 2 decision (after P7 and Wave 7A)

| Option | False-PROXY risk | False-DIRECT risk | Decision |
|---|---|---|---|
| Keep ipverse batch, add timestamp/digest binding and targeted fresh independent RIS/RouteViews conflict checks in advisory/shadow mode | Low (no removal) | Existing uncertainty retained; better conflict detection | GO only for diagnostics after dependencies; no admission |
| Time-series origin/withdrawal checks with visibility health, multiple collector/peer families, ROV, explicit grace on partial outage | Low if no automatic removal; high if single-source absence treated as withdrawal | Reduced uncertainty, not quantified RF accuracy | GO for shadow evidence only |
| Pre-collapse evidence-bound split in offline replay, retain RIR reserves and protected layers; compare against current policy and F-048/RF | Potentially high until actual protected and residual evidence available | Potential benefit unknown | NO-GO for production pending full measurement |
| Remove ipverse or mechanically carve IPv6 by observed BGP alone | High: archived non-observed space alone is 70.18% of IPv6 address volume, and raw upper bound intersects DIRECT sentinel | Does not establish location or reachable service | REJECTED |

Do not change RIR admission, protection, hard masks, HOLD or client names. Before any production decision: verify exact archive identity and timestamps; collect synchronized independent RIB snapshots for both AF with origin/peer diversity and coverage checks; replay withdrawals/new origins/MOAS/collector outage over multiple pinned windows; join raw RIR allocation age/opaque-holder data and authorized service evidence; verify current VRP snapshot with realistic AF floors, protected intersections, F-048 and P7 RF evidence. ROV proves authorization, not location. Compare fixed-input full decision replay with and without changes; require no unexplained protected loss or DIRECT expansion, exact parity, hard/PRIVATE zero, max HOLD <=48h. Neither finding is closed by this PR.

## Offline tool and commands

No network calls in library functions or CLI. The production DAT reader, F-048 reader, LOCAL_CLOUD policy reader and ROV module are reused read-only when requested. All input paths explicit; outputs are two new files, not existing files. Addresses are decimal strings and IPv6 equivalents exact rational strings. JSON contains SHA-256 inputs, independent collector health and aggregates. A normalized independent global collector TSV has header `prefix\torigin_asn\tpeers` and is supplied as `--collector NAME UTC PATH` (repeat per source). Use actual observation timestamps and complete global feeds, not a selected-origin-only list. Default sanity floors 100,000 v4 and 10,000 v6 distinct visible prefixes do not prove completeness; caller must establish dataset scope, lineage, health and acceptable peer diversity. Low visibility positive evidence is retained; default and overbroad IPv6 (< /12) routes excluded consistent with guard. RIR metadata and protected/other-source paths optional; incomplete other-source coverage stays UNKNOWN, conditional raw exclusivity requires `--other-decision-complete` plus exhaustive independent decision inventories. Policy marginal always unmeasured by this tool.

From a separate temporary directory containing the exact pinned release exports (retrieved through GitHub API) and an already restored snapshot, run from repo root:

```sh
OUT=$(mktemp -d)
ROOT=/path/to/pinned-release
python3 .github/scripts/audit_v42_wave11_ipverse_ipv6.py \
  --as-of 2026-12-11T11:11:00Z \
  --snapshot geoip-v41-snapshot-48757420290.1 \
  --dat "$ROOT/geoip_RU.dat" \
  --ipverse-selected "$ROOT/geoip_RU_BY_KZ_asn_bgp_prefixes.txt" \
  --ipverse-global "$ROOT/geoip_RU_global_bgp_prefixes.txt" \
  --ru-asns "$ROOT/geoip_RU_registered_asns.txt" \
  --rir-tsv "$ROOT/geoip_RU_BY_KZ_rir_registered_prefixes.tsv" \
  --hard "$ROOT/geoip_RU_v41_blocked_ip_exclusions.txt" \
  --prefix-provenance "$ROOT/geoip_RU_v41_prefix_provenance.tsv" \
  --classified-origins "$ROOT/geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt" \
  --panel .github/eval/v42-ground-truth-panel.tsv \
  --json-out "$OUT/wave11.json" --md-out "$OUT/wave11.md"
```

Add `--ipverse-updated-at` only after binding archive content to actual upstream timestamp; `--ris-v4` and `--ris-v4-observed-at` (likewise v6) for extracted verified RIS dumps; `--delegated` for each raw delegated snapshot; `--vrp` with verified VRP file and conservative `--min-vrp-v4/--min-vrp-v6`. No hidden downloads. Full decision replay is a separate read-only gate using existing offline replay instructions, not a modification to the replay script.

```sh
python3 -m py_compile .github/scripts/audit_v42_wave11_ipverse_ipv6.py .github/scripts/test_audit_v42_wave11_ipverse_ipv6.py
ruff check .github/scripts/audit_v42_wave11_ipverse_ipv6.py .github/scripts/test_audit_v42_wave11_ipverse_ipv6.py
python3 -m unittest discover -s .github/scripts -p test_audit_v42_wave11_ipverse_ipv6.py -v
python3 -m unittest discover -s .github/scripts -p 'test_*.py'
```

## Acceptance at report creation

- PASS: both findings rechecked at pinned main; immutable production snapshot fixed. PASS: branch created from the pinned main. Compare must confirm only three additions before PR.
- PASS: local Python 3.13.5 py_compile and 11 synthetic offline unit tests (positive, negative, freshness boundary, partial supernet, MOAS, panel, missing evidence, metadata, deterministic CLI). Local tested blobs match GitHub file SHAs `36b5e99d102e593282fec3e0a15d27474ef1f3ad` and `0293abe4effe0c6d223606d55a151734c395a770`. Ruff not installed locally; full repo suite and production Python execution require CI/local checkout. No YAML or shell changes (N/A).
- PASS (published baseline only): exact API-side RU intersection PRIVATE = 0 and RU intersection effective hard = 0 in both families; published [build job](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48757420290/job/149888402706) succeeded in compile/verify step, logs explicitly confirm exact IPv4/IPv6 RU MRS against DAT and SRS. New candidate fixed-input parity and invariant regression require passive CI. Rolling source delta is not code-induced delta.
- Zero intended production-code/registry/workflow change; zero code-induced coverage delta is a structural expectation, not yet a measured replay of this PR. No changes to client names or HOLD logic. No manual production workflow, no merge.
- Requires passive PR checks; update PR description with actual results, fixed snapshot parity and any live rolling-input delta (never equate the latter with code-induced delta). Rollback via git revert of the three audit commits (or eventual squash commit) in separate PR, no writes to release/cdn.

**NO-GO remains for Step 2 coverage changes even if PR CI is green.** Independent BGP, full raw-source contribution, VRP and real residual RIR enrichment are outstanding measurement gates.


## Acceptance follow-up — verified frozen production artifact (2026-12-11)

**This section supersedes the initial acquisition limitations and UNKNOWN values above for archive freshness, RIPE RIS comparison, fixed-inventory raw exclusivity, independent partition and allocation age.** The earlier proxy tables are retained as historical evidence, not as substitutes for the independent partition. Policy-counterfactual LOO, independent RouteViews, VRP, holder identities and RF reachability remain unmeasured. User authorized merging this diagnostic PR only after readiness and fresh passive CI. Step 2 coverage change remains NO-GO.

### Input identity and actual execution

Downloaded [production candidate artifact 16507518105](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48757420290/artifacts/16507518105) via GitHub Actions API, not a new rolling download. Its DAT SHA-256 is the pinned manifest value `56c51c6839e792e07a71f27ff13f29f377b6a76d479b458f533e038485c5bc62`. Archive hashes: ipverse `8ba1dae584835838c27ea8e66b237e071b211d832dd9466216b01ffc710a0da8`; RIS bundle `99515a0f8918b2de88e5a37220d19847a6e01e300ddcc2142833a6465fa52f79`; RIR bundle `5cf92531b41cfecb820677c1cd16a63ab8715fb9c30e9f58f23974d230e20217`. The actual tar PAX comment binds ipverse to commit `8fad88a8146e16371c38578d400701a99b393381`; all 390,777 tar members have mtime 2026-12-11T02:30:47Z. At the original as-of 11:11:00Z the archive commit age is **31,213 seconds (8h40m13s), FRESH** under the diagnostic 24h threshold. This verifies the archived revision, not the ages of individual BGP observations aggregated over up to 90 days.

RIS manifest, gzip content hashes and generated-at headers agree: IPv4 2026-12-11T09:31:15Z (age 1h39m45s), SHA-256 `a9d6f499b6966c1745e1e1f62f720e78460eb9ecabbc8691a67dd9202a711ca7`; IPv6 2026-12-11T09:43:05Z (age 1h27m55s), SHA-256 `aaa5595b2b2e61c55a4e636898fdf94bd9fd7962c0d17e091e6b9ea1e14c8552`. Both FRESH; 1,251,749 / 312,255 distinct visible prefixes after filtering; 47,346 / 3,482 RU-origin prefixes. RIS is independently acquired from ipverse, not necessarily independent peer lineage. Keep positive observations with peers > 0; exclude default, mapped IPv6, invalid numeric origins and IPv6 shorter than /12; ambiguous origins retain sentinel 0. Normalized 1,271,384 / 323,071 rows before the visibility filter.

**Actual Python CLI production-snapshot execution PASS for both families.** Local diagnostic script bytes verified against Git blob `36b5e99d102e593282fec3e0a15d27474ef1f3ad`; py_compile PASS. Two sequential CLI invocations limited peak memory: `--as-of 2026-12-11T11:11:00Z --ipverse-updated-at 2026-12-11T02:30:47Z --snapshot geoip-v41-snapshot-48757420290.1`, `--direct-cidrs` from verified DAT RU decoded exactly, selected/global/RU-ASN/RIR/hard/provenance paths from artifact, `--collector RIPE_RIS_ipv4 2026-12-11T09:31:15Z ris4.tsv` or corresponding IPv6/09:43:05Z, all five `--delegated` raw files, `--protected LOCAL_CLOUD local_cloud.cidr`, `--other-decision other.cidr --other-decision-complete` and unique JSON/MD output paths. Normalized collector TSV header prefix/origin_asn/peers, source order retained; parse per v41_riswhois.parse_dump (ambiguous AS_SET to 0, omit default/mapped/invalid numeric ASN). Hashes of normalized RIS TSVs: v4 `17b743c2f7fa4da088814331b2edb9a2ddb8008fd11eda1ce8cd7313aa65b678`, v6 `3011ebfc7a5c36013aec8c1d2c45280363cc1137ba49b65c7744adf777261c30`; sorted canonical fixed-other prefix input SHA-256 `167335f219b85b03b557da1198c63d3bfbe51ed7ac66fe60131aaeaa8fe84f56`. Results JSON SHA-256 v4 `0e2867f799fc807774d01c660cc23538a0f68344c3e46b76839d5a078780adea`, v6 `b8f8eea0fde355549af36f9cd4770224f2d2a4fd29fae9f894cc5fa7c41f916b`; Markdown v4 `32b43ee6c4dc91a50beb69ecbf6eb6ff641ee4fc3619a77842dc9b6c73282318`, v6 `45d9a8a42e64be62b471cc09d3aac4b06e2a3792f632978473618cdad1f13a21`. These local outputs are not committed; aggregate values below are preserved for reproducibility. Independent second interval implementation matched the CLI's key figures, verified DAT PRIVATE and effective hard intersections zero, and evaluated the exact pinned 22-row F-048 panel. CLI used direct CIDRs rather than DAT import, so its PRIVATE result is null; independent DAT decoding establishes PRIVATE zero. Panel was cross-checked separately rather than via the CLI panel import.

### F-026: independent RIS comparison (exact keys / fully uncovered input prefixes / interval volume)

| Difference | IPv4 keys / fully uncovered / addresses | IPv6 keys / fully uncovered / exact addresses |
|---|---:|---:|
| Global ipverse minus global RIS | 85,942 / 41 / 19,968 | 17,538 / 399 / 169256868300965772233912877056 |
| RU-origin ipverse minus global RIS | 3,015 / 0 / 0 | 194 / 0 / 0 |
| RU-origin ipverse minus RU-origin RIS | 3,022 / 4 / 2,048 | 196 / 2 / 316913858982876965003350507520 |
| RU-origin RIS minus RU-origin ipverse | 30,673 / 105 / 37,255 | 1,752 / 92 / 5200101179504248235414254677655554 |
| RU-origin RIS minus global ipverse | 30,664 / 88 / 30,081 | 1,750 / 89 / 7804318551568967654499999023106 |

Canonical interval-difference CIDRs respectively: IPv4 44, 0, 6, 79, 64; IPv6 436, 0, 2, 109, 106. IPv6 /48 and /64 equivalents are exact address integers divided by 2^80 and 2^64 respectively (do not round before calculation). First IPv6 row = 140,006 /48 and 9,175,433,216 /64; third = 262,145 /48 and 17,179,934,720 /64. RU-origin RIS minus RU-origin ipverse appears exceptionally large (~4,301,422,879 /48): one RU-origin /16 is observed by fewer than five peers. Sensitivity using >=5 peers: 1,336 exact missing keys / 19 fully uncovered / 623921779836725146696577712128 addresses (11 canonical CIDRs, 16911433729/32768 /48 and 33822867458 /64). Against global ipverse at >=5 peers: 1,335 keys, 19 fully uncovered, same interval volume. This is a visibility anomaly, NOT a proposal to admit those ranges. Exact matching keys with changed RU-origin sets: v4 88, v6 4; mixed RU/non-RU or ambiguous origins: v4 126, v6 21. No selected RU-origin ipverse interval is wholly outside the global RIS union in either family; that does not prove current RU origin, withdrawal status or RF availability.

### F-026: unique fixed-inventory coverage

Rechecked reduced admission in `v42_geoip_admission.py`, `v42_legacy_compat.py`, `v42_shared_infra.py`, `build_v41_overlay.py`. All conventional GeoIP and Hydra/W1ZARDZ sources are advisory in this profile. Reconstructed admitted ipverse non-static origin set using RU/BY/KZ registered ASNs + CORE_CORPORATE and LOCAL_CLOUD policy (21,636 v4 / 2,185 v6 exact keys). Fixed other admitted prefix inventory O = regional RIR RU/BY/KZ + reviewed operator + reviewed static + verified service overlay + reviewed reachable CDN (empty), BYOIP (header-only registry), HOLD (empty in pinned manifest). O was assembled from RIR TSV and admitted source IDs in pinned provenance, not advisory or exclusion rows. Verified D minus union(admitted ipverse, O) is empty for both AF; subtracting O from D intersect admitted ipverse gives exactly the same result as the broader selected export after subtracting O.

| Fixed-inventory exclusive | IPv4 | IPv6 |
|---|---:|---:|
| All admitted ipverse-origin DIRECT outside O | 1,489,407 addresses / 2,471 CIDRs | 21023212749543483660365352402944 addresses / 250 CIDRs |
| Same IPv6 equivalents | N/A | 17,389,994 /48; 1,139,670,646,784 /64 |
| RU-origin-only subset outside O | 1,261,311 addresses / 2,237 CIDRs | 20943584432582926880514980708352 addresses / 216 CIDRs |
| Same RU-origin IPv6 equivalents | N/A | 17,324,127 /48; 1,135,353,987,072 /64 |

Exact fixed-inventory uniqueness, NOT policy-counterfactual delta: fixed overlay can itself depend on ipverse and independent observation; ipverse also participates in guards, protection and classification. Do not remove all origin routes or substitute fixed-inventory subtraction for raw-source LOO. F-048 intersection of exclusive scope: v4 none; v6 one DIRECT and one OBSERVE sentinel, zero PROXY/PRIVATE, likewise for RU-origin-only subset. VRP/RouteViews snapshots not present in the artifact: no ROV classification or second independent collector comparison claimed.

### F-014: actual independent RIS interval partition

| Segment | IPv4 addresses / canonical CIDRs | IPv6 exact addresses / canonical CIDRs | IPv6 share |
|---|---:|---:|---:|
| BGP_OBSERVED_RU | 44,084,845 / 12,606 | 201946188613477736140572112977922 / 1,703 | 21.67751% |
| RIR_RESIDUAL_UNANNOUNCED | 1,837,755 / 2,161 | 588381159584707360404714159079422 / 6,021 | 63.15861% |
| OVERLAY_AND_OTHER | 6,059,668 / 2,368 | 141265576376815205546773004156928 / 655 | 15.16387% |

All segments pairwise disjoint and sum exactly to D in both families. The exact IPv6 equivalent denominators are 2^80 (/48) and 2^64 (/64); approximate /48 values for readability: 167,045,972.000046 / 486,697,487.999939 / 116,852,146.000031. Other includes foreign/ambiguous observed RIR and BY/KZ, not exclusively service overlay. Observed non-RU RIR DIRECT: IPv4 613,118 addresses; IPv6 85092371523036642953115390181376 addresses (4612866703361 /64). No pruning by BGP visibility.

RIR enrichment: 2,179 RU IPv6 records intersect DIRECT; 1,499 have residual, 351 are partially observed within DIRECT (351/1499, 23.42%). All residuals join a dated RIPE NCC delegated record; holder identifiers absent in these delegated inputs, so real holder names/categories and top holders UNKNOWN, not inferred. The allocation length/status split and age volumes are exact:

| Residual group | IPv6 addresses | Canonical CIDRs |
|---|---:|---:|
| allocated /29–/36 | 588380938351300817671648897400830 | 5,824 |
| assigned /37–/48 | 221233406542733065261678592 | 197 |
| narrower or other | 0 | 0 |
| age 0–365 days | 15439590587818902017800226734080 | 107 |
| age 366–1825 days | 90539013926881256319634664062976 | 761 |
| age >1825 days | 482402555070007202067279268282366 | 5,153 |
| date unknown | 0 | 0 |

Each breakdown conserves the residual interval volume in this snapshot. RIR status and age do not establish inactivity. Independent residual intersections with F-048 labels DIRECT/PROXY/OBSERVE/PRIVATE, CORE, LOCAL_CLOUD (14 ASNs), VERIFIED_SERVICE_OVERLAY are all zero. These checks do not establish absence of unpanelled protected services. NO-GO remains for automatic admission, ipverse removal or IPv6 carving; after P7 and Wave 7A only independent collector/VRP and frozen raw-source decision replay in shadow mode.

### Final merge readiness checkpoint

The partial /32 minus /40 test explicitly asserts 2^88 observed addresses, 2^96−2^88 residual, eight canonical residual CIDRs, zero overlap and exact reconstruction. Previous head `44cef33073de761dd4f6c80d0a036161a470953e` passed all three passive CI runs (796 passed, 6 skipped, 1,143 subtests; exact RU delta +0/−0 both AF; PRIVATE unchanged; 8/8 current-input offline replay assets/checksums; parity and publish-preflight PASS; publish skipped). Main advanced independently to `2f43fdd4ebd7e91a96bd6ae890d634af83f8113f` in reachability scope. This follow-up updates only the new report; synchronize the branch by a merge commit with main, then require new head-specific passive checks and exact zero delta/invariants before squash merge. No manual production workflow or direct main/release/cdn writes. Rollback eventual squash via git revert in a separate PR.
