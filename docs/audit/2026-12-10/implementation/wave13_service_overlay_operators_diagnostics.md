# Wave 13 — F-010 / F-011 / F-012: service overlay, renewal and operator diagnostics

## Scope, evidence and reproducibility

Diagnostic Step 1 only; **Addresses F-010, F-011, F-012; does not close their production fixes.** No changes to production code, input registries, eval panel, workflows, P1–P7, Waves 11/12/14A or client v41 contract. No admission, deletion, auto-renewal, live RF probing or publication is authorized.

- Fixed main: `877fede6a15457cb30c3b96abe90171d0ac01eac`; F-048 and F-024 modules and implementation reports present.
- Fixed release: `36150d98e0575e2527dda436c950968aa1eae189`. Its `geoip_RU_v41_release_manifest.json` source_commit equals the fixed main; [workflow 48843185586](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48843185586), attempt 1, build and publish succeeded.
- Deterministic reference: `2026-12-11T18:08:49.238090Z` (release manifest generated_at; review_as_of 2026-12-11).
- [FINDINGS.tsv](../FINDINGS.tsv), [SOURCES_AND_COVERAGE.md](../SOURCES_AND_COVERAGE.md), [REACHABILITY_AND_VALIDATION.md](../REACHABILITY_AND_VALIDATION.md), [Wave 8A](wave8a_ground_truth_panel.md), [Wave 9](wave9_rpki_rov_ipv4_ipv6.md).
- Overlay registry blob 4bc77616152ce19a90673aa188f67f0b06721d12; operator registry blob 7c495f96b8019384a484cbf63b5c5754a13d7625. Release DAT blob 239e6a7c74ea73ac0fa7a5553e63a127f3895cfe (179773 bytes); prefix provenance blob 09077424b64253b126d1ae79efd0e52482860eb8; effective mask blob 3909e220cefc728c83f04d8febb6fb3964231194. Release manifest and registry SHA-256 values are recorded upstream; this audit did not recompute their cryptographic digests.
- Measured baseline below: GitHub API data processed inside the connector execution using exact BigInt half-open IPv4/IPv6 intervals, protobuf category/CIDR parsing and interval union/intersection/subtraction. No raw full input dumps were emitted. Manifest and DAT totals agree. Positive provenance union covers every published RU address; resolver-protected duplicate, ordinary SHARED_INFRA, global/diagnostic/advisory entries and exclusions are **not** independent positive sources. Other sources: RIR RU/BY/KZ, selected regional origins, CORE, static, operator, overlay, applicable local-cloud/explicit admission entries. No HOLD/reachable CDN/BYOIP contribution was present in the represented release provenance. Exclusive = (own set intersect published RU) minus other represented positive sets. This is exact for those sets, **not** a leave-one-out policy rebuild; guards and protection masks may change if a source is removed.
- Verification limitation: independent API baseline computation completed; the new Python CLI has **not** been executed on the full retained snapshot in this API-only session. Direct local API download failed DNS; no clone attempted. Offline unit tests and syntax/Ruff require actual runtime/PR CI, not inferred PASS. ROV has no pinned usable VRP input in the inspected release assets; all diagnostic route statuses UNKNOWN, no authorization claim. No independent external service or RF evidence fetched. No fake evidence/timestamps.

## F-010: broad ASN admission

Confirmed at main `v42_service_overlay.py:67–107,127–189`: registry validates ASN, country, review date, URL and exclusions. ipverse and retained RIS (visibility floor) are merged, then per-ASN exceptions subtracted; each remaining observed network is admitted without a prefix-specific service binding. BGP presence/ASN RDAP and RPKI origin authorization do not establish service purpose. `build_v41_overlay.py:978–1009,1100–1178` includes overlay both as positive route source and in protection masks. Do not treat protection as another independent source.

| ASN | Service | Registry country | IPv4 CIDRs | IPv6 CIDRs | Included IPv4 | Included IPv6 /48 eq | IPv6 /64 eq | Exclusive IPv4 | Exclusive IPv6 /48 eq | Shared-inventory intersecting CIDRs |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| AS59692 | DDoS-Guard | AE | 15 | 0 | 7424 | 0 | 0 | 6912 | 0 | 2 |
| AS59796 | StormWall | SK | 9 | 6 | 4608 | 6 | 393216 | 3840 | 6 | 15 |
| AS200449 | Qrator Labs | CZ | 2 | 14 | 2560 | 14 | 917504 | 2560 | 14 | 0 |
| AS202614 | Kinescope | NL | 1 | 0 | 256 | 0 | 0 | 256 | 0 | 0 |
| AS209671 | Qrator Labs | CZ | 4 | 1 | 1792 | 65536 | 4294967296 | 1792 | 65536 | 0 |
| AS211112 | Qrator Labs | AE | 3 | 1 | 1280 | 65536 | 4294967296 | 1280 | 65536 | 0 |
| Total | 4 services | | 34 | 22 | 17920 | 131092 | 8591245312 | 16640 | 131092 | 17 |

Per-ASN CIDRs are post-own-exclusion collapsed policy ranges, not exact raw BGP routes. The combined union is 55 CIDRs; all 17920 IPv4 and 158480503544920967770582024192 IPv6 addresses are in DAT RU and in the duplicate verified-service-resolver-protected provenance. No F-048 panel intersections, no effective hard mask overlap, no PRIVATE overlap. Mandatory hard is a subset of the effective mask by `compute_masks` / builder union, thus zero on this baseline. AS59692 has six explicit /24 exceptions (1536 address capacity, not an independently measured pre-exclusion delta). Source metric new_after_policy relative to v37 = 17152 IPv4; **not** exclusive. Per-ASN exclusive sum = aggregate 16640; all IPv6 exclusive. 1280 IPv4 overlap other represented positive inputs. The two /32 cover 99.985% of overlay IPv6 address volume, not a count of live services. No deletion based on volume or country.

Target table below is the bounded scope (56 per-ASN entries; no full database dump). For all targets: RF status `NEEDS_P1_P7_RF_VERIFICATION`, ROV `UNKNOWN` (no usable VRP; no exact route proof from collapsed ranges), proves_geolocation false, allows_auto_admission false. Shared overlap is observed in the classification inventory, **not** proof of multi-tenant operation at every address. PARTIALLY_BOUND means an ASN-level declared service purpose exists, not verified prefix ownership. SERVICE_BOUND_PROVEN = 0 because no independent typed prefix/host evidence supplied. Prefix ranges are candidate investigation scope, not permission to scan; P1–P7 requires authorized exact endpoint + DNS/SNI/service identity, AF, independent RF vantage points and fresh controls. Do not fabricate endpoints.

| ASN | Service | AF | Candidate target CIDR | Diagnostic binding status |
|---|---|---|---|---|
| AS200449 | Qrator Labs | IPv4 | 192.34.200.0/21 | PARTIALLY_BOUND_BROAD_ASN |
| AS200449 | Qrator Labs | IPv6 | 2a06:3341:239f::/48 | PARTIALLY_BOUND_BROAD_ASN |
| AS200449 | Qrator Labs | IPv6 | 2a06:3341:3e21::/48 | PARTIALLY_BOUND_BROAD_ASN |
| AS200449 | Qrator Labs | IPv6 | 2a06:3341:404f::/48 | PARTIALLY_BOUND_BROAD_ASN |
| AS200449 | Qrator Labs | IPv6 | 2a06:3341:55fd::/48 | PARTIALLY_BOUND_BROAD_ASN |
| AS200449 | Qrator Labs | IPv6 | 2a06:3341:5af5::/48 | PARTIALLY_BOUND_BROAD_ASN |
| AS200449 | Qrator Labs | IPv6 | 2a06:3341:6968::/48 | PARTIALLY_BOUND_BROAD_ASN |
| AS200449 | Qrator Labs | IPv6 | 2a06:3341:715c::/48 | PARTIALLY_BOUND_BROAD_ASN |
| AS200449 | Qrator Labs | IPv6 | 2a06:3341:a227::/48 | PARTIALLY_BOUND_BROAD_ASN |
| AS200449 | Qrator Labs | IPv6 | 2a06:3341:a3af::/48 | PARTIALLY_BOUND_BROAD_ASN |
| AS200449 | Qrator Labs | IPv6 | 2a06:3341:ae63::/48 | PARTIALLY_BOUND_BROAD_ASN |
| AS200449 | Qrator Labs | IPv6 | 2a06:3341:c3fd::/48 | PARTIALLY_BOUND_BROAD_ASN |
| AS200449 | Qrator Labs | IPv6 | 2a06:3341:de36::/48 | PARTIALLY_BOUND_BROAD_ASN |
| AS200449 | Qrator Labs | IPv6 | 2a06:3341:f33f::/48 | PARTIALLY_BOUND_BROAD_ASN |
| AS200449 | Qrator Labs | IPv6 | 2a06:3341:f88a::/48 | PARTIALLY_BOUND_BROAD_ASN |
| AS200449 | Qrator Labs | IPv4 | 46.174.140.0/23 | PARTIALLY_BOUND_BROAD_ASN |
| AS202614 | Kinescope | IPv4 | 46.102.104.0/24 | UNPROVEN_SERVICE_LINK |
| AS209671 | Qrator Labs | IPv4 | 151.244.91.0/24 | PARTIALLY_BOUND_BROAD_ASN |
| AS209671 | Qrator Labs | IPv4 | 163.5.133.0/24 | PARTIALLY_BOUND_BROAD_ASN |
| AS209671 | Qrator Labs | IPv4 | 185.104.208.0/22 | PARTIALLY_BOUND_BROAD_ASN |
| AS209671 | Qrator Labs | IPv6 | 2a06:3340::/32 | PARTIALLY_BOUND_BROAD_ASN |
| AS209671 | Qrator Labs | IPv4 | 83.147.21.0/24 | PARTIALLY_BOUND_BROAD_ASN |
| AS211112 | Qrator Labs | IPv4 | 109.248.238.0/24 | PARTIALLY_BOUND_BROAD_ASN |
| AS211112 | Qrator Labs | IPv4 | 199.104.34.0/23 | PARTIALLY_BOUND_BROAD_ASN |
| AS211112 | Qrator Labs | IPv6 | 2a14:d580::/32 | PARTIALLY_BOUND_BROAD_ASN |
| AS211112 | Qrator Labs | IPv4 | 46.174.142.0/23 | PARTIALLY_BOUND_BROAD_ASN |
| AS59692 | DDoS-Guard | IPv4 | 185.9.185.0/24 | OVERLAPS_CDN_OR_SHARED_INFRA |
| AS59692 | DDoS-Guard | IPv4 | 186.2.160.0/22 | PARTIALLY_BOUND_BROAD_ASN |
| AS59692 | DDoS-Guard | IPv4 | 186.2.165.0/24 | PARTIALLY_BOUND_BROAD_ASN |
| AS59692 | DDoS-Guard | IPv4 | 186.2.166.0/23 | PARTIALLY_BOUND_BROAD_ASN |
| AS59692 | DDoS-Guard | IPv4 | 186.2.168.0/24 | PARTIALLY_BOUND_BROAD_ASN |
| AS59692 | DDoS-Guard | IPv4 | 186.2.170.0/23 | PARTIALLY_BOUND_BROAD_ASN |
| AS59692 | DDoS-Guard | IPv4 | 186.2.172.0/24 | PARTIALLY_BOUND_BROAD_ASN |
| AS59692 | DDoS-Guard | IPv4 | 186.2.174.0/23 | PARTIALLY_BOUND_BROAD_ASN |
| AS59692 | DDoS-Guard | IPv4 | 190.115.16.0/22 | PARTIALLY_BOUND_BROAD_ASN |
| AS59692 | DDoS-Guard | IPv4 | 190.115.20.0/23 | PARTIALLY_BOUND_BROAD_ASN |
| AS59692 | DDoS-Guard | IPv4 | 190.115.22.0/24 | PARTIALLY_BOUND_BROAD_ASN |
| AS59692 | DDoS-Guard | IPv4 | 190.115.24.0/22 | PARTIALLY_BOUND_BROAD_ASN |
| AS59692 | DDoS-Guard | IPv4 | 190.115.28.0/24 | PARTIALLY_BOUND_BROAD_ASN |
| AS59692 | DDoS-Guard | IPv4 | 190.115.30.0/23 | PARTIALLY_BOUND_BROAD_ASN |
| AS59692 | DDoS-Guard | IPv4 | 45.132.16.0/24 | OVERLAPS_CDN_OR_SHARED_INFRA |
| AS59796 | StormWall | IPv4 | 103.134.155.0/24 | OVERLAPS_CDN_OR_SHARED_INFRA |
| AS59796 | StormWall | IPv4 | 143.246.36.0/22 | OVERLAPS_CDN_OR_SHARED_INFRA |
| AS59796 | StormWall | IPv4 | 160.25.253.0/24 | OVERLAPS_CDN_OR_SHARED_INFRA |
| AS59796 | StormWall | IPv4 | 160.79.120.0/24 | OVERLAPS_CDN_OR_SHARED_INFRA |
| AS59796 | StormWall | IPv4 | 185.121.240.0/22 | OVERLAPS_CDN_OR_SHARED_INFRA |
| AS59796 | StormWall | IPv4 | 193.104.120.0/24 | OVERLAPS_CDN_OR_SHARED_INFRA |
| AS59796 | StormWall | IPv4 | 193.84.85.0/24 | OVERLAPS_CDN_OR_SHARED_INFRA |
| AS59796 | StormWall | IPv4 | 193.84.88.0/24 | OVERLAPS_CDN_OR_SHARED_INFRA |
| AS59796 | StormWall | IPv6 | 2a06:a180:10::/48 | OVERLAPS_CDN_OR_SHARED_INFRA |
| AS59796 | StormWall | IPv6 | 2a06:a180:1f::/48 | OVERLAPS_CDN_OR_SHARED_INFRA |
| AS59796 | StormWall | IPv6 | 2a06:a180:40::/48 | OVERLAPS_CDN_OR_SHARED_INFRA |
| AS59796 | StormWall | IPv6 | 2a06:a180:50::/48 | OVERLAPS_CDN_OR_SHARED_INFRA |
| AS59796 | StormWall | IPv6 | 2a06:a180:60::/48 | OVERLAPS_CDN_OR_SHARED_INFRA |
| AS59796 | StormWall | IPv6 | 2a06:a180:a0::/48 | OVERLAPS_CDN_OR_SHARED_INFRA |
| AS59796 | StormWall | IPv4 | 5.252.32.0/22 | OVERLAPS_CDN_OR_SHARED_INFRA |

## F-011: renewal contract

Confirmed `v42_review_schedule.py:185–194,1181–1288,1431–1451`: declared dedicated service and DNS/BGP audit requirement is not enforced by service overlay investigation. With valid ASN, no global guard conflict, available mandatory sources and BGP activity, return RETAIN_AND_RENEW / CONFIRMED unless ISP/NSP lacks exclusions. Corrective action emits RENEW_REVIEW_DATE. No typed service binding is required. Reachable CDN and reviewed unreachable actions already gate on typed endpoint/scope evidence. `v41_direct_admission.py` restricts CDN admission to a literal public host, distinct provider/RF evidence and date bounds. Do not replace these contracts.

| Renewal scope | Count | Status / age |
|---|---:|---|
| Overlay ASN rows | 6 | ACTIVITY_ONLY_INSUFFICIENT; reviewed Dec 6–8, nominal 90-day scheduler recheck, no typed binding expiry or per-target scope |
| Valid typed service evidence | 0 | No proof supplied |
| Per-ASN explicit exceptions | 6 | EXPIRED_OR_MISSING_TTL of typed exclusion evidence (not assertion that scheduler dates expired) |
| Regional admission exclusions | 16 | checked_on 2026-11-13 to 2026-12-08, 90-day scheduler; explicit evidence TTL missing |
| IPv6 admission exclusions | 4 | checked_on 2026-11-15 to 2026-11-15, 90-day scheduler; explicit evidence TTL missing |
| Reviewed reachable CDN | 0 | distinct typed host contract, 60-day policy |
| Reviewed unreachable | 0 | distinct typed HOST/PREFIX contract, 90-day policy |

Regional exclusions are geography/origin claims, not SERVICE_BINDING. Their exact scope is retained; absence of a typed evidence TTL is not proof they should be removed. Separate checked_on/registry age from proof freshness. Service overlay checked stamp is advisory, AGE only after 90 days; `reviewed_at` is not a verified_at/expires_at proof pair. All six fail the proposed typed gate.

### Step 2 contract (proposal, not production behavior)

1. Claim types are separate: service binding, origin observation, origin authorization, geography, IP-layer denial and RF reachability. Evidence subject = canonical exact CIDR and AF, service identity, HOST or PREFIX scope, issuer, immutable source URL/digest, observation/verification timestamp, explicit expiry, collector/vantage/lineage. Never widen a HOST proof to a PREFIX. Prefix binding needs authoritative provider allocation/purpose evidence; DNS/SNI/HTTP of an endpoint only supports exact host/service, not the ASN or all tenants. Separate independent claim lineage, not URL count. Treat typed input validation as structural validation, not cryptographic proof of authenticity.
2. Reuse Wave 4 typed endpoint/scope, P1–P7 release-bound provenance, RF quorum after P7; require freshness, matching origin, no hard conflicts and stable exact scope. A BGP observation or RPKI VALID alone cannot renew. Changes in origin/scope/dedicated purpose lead to review, never automatic broaden/delete. Explicit conflict and absent/expired/ambiguous evidence produce EVIDENCE_INSUFFICIENT, not CONFIRMED.
3. Freeze last-good evidence and original expiry. If eligible under Wave 7A, HOLD starts once, at most 48h from its established start; repeated failure cannot restart/extend it. HOLD never bypasses PRIVATE, mandatory hard exclusions, Global Guard or other existing restrictions. No renewal on failure; after expiry, escalation/review and protected coverage A/B replay; no blanket removal.
4. Before Step 2, require P7 completion, Wave 7A contract, Wave 12 drift semantics and authoritative typed evidence/RF endpoints; exact paired fixed-input rebuild with/without each target and preserved client v41 parity. Keep all existing service and operator rows until authorized evidence-backed decision.

## F-012: operator prefix pins

Confirmed `build_v41_overlay.py:108–148,971,1057–1065` and `v42_review_schedule.py:81–92,1801–1824`: exact static country,prefix,origin_asn records, nonoverlap and size bounds; no verified_at/expires_at or claim-specific source, no origin revalidation in parser, absent from DATE_SPECS (count only). 121 rows, 120 IPv4 and one IPv6. 33536 IPv4 included, 33535 published and exclusive relative to positive provenance; one address masked by effective hard. IPv6 18446744073709551616 addresses = one /64 = 1/65536 /48, published and exclusive. Overlay intersection zero. F-048 overlap 256 IPv4 (local-netcrafters4); protect it from unexplained loss. No published private/hard intersection.

History depth: two pinned **selected-origin inventory**, not full RIB, snapshots: 2026-12-09T17:27:18.311513Z release ead523e196c5536362625d7cb1bc2e3698117bd3 (23800 non-static selected rows), 2026-12-11T18:08:49.238090Z fixed release (23836). These timestamps are manifest generation markers, not exact collector observation times. 0/121 pins overlap either inventory. All 121 current registry rows equal those at audit main 6340b66b305b9af2607fba1fde25c4e5cb9aef9f; registry persistence is not BGP stability. No global absence or drift claim; no verified full-RIB windows, no independent evidence or date/TTL for the pins, no usable VRP. Per-row history count = two examined selected-only windows, zero observations matching the pin, metadata and evidence age UNKNOWN; ROV UNKNOWN. These unknowns are not grounds for automated deletion or ASN expansion.

| Status | Count |
|---|---:|
| CORROBORATED_STABLE | 0 |
| VALID_BUT_SINGLE_SOURCE | 0 |
| EXPIRED_OR_STALE_NEEDS_RENEWAL | 0 |
| ORIGIN_DRIFT_OR_BGP_MISMATCH | 0 |
| UNANNOUNCED_OR_ABSENT_IN_BGP | 0 |
| INSUFFICIENT_METADATA_OR_HISTORY | 121 |

Per-record inventory follows. All rows share the explicit unknown metadata/history/RF/ROV status above. Published address count = raw canonical interval minus effective hard intersection; the aggregate DAT intersection equals this exactly. Since the positive provenance other than operators has zero intersection with their published range, each published count is also its provenance-relative exclusive contribution.

| Country | Prefix | Pinned origin | Published/exclusive addresses | F-048 panel |
|---|---|---|---:|---|
| RU | 153.52.151.0/24 | AS402931 | 256 | — |
| BY | 179.253.86.0/24 | AS207957 | 256 | — |
| KZ | 178.92.244.0/23 | AS215294 | 512 | — |
| RU | 2001:ad0:2000:1::/64 | AS3327 | 18446744073709551616 | — |
| RU | 2.26.8.0/24 | AS207957 | 256 | — |
| RU | 31.76.71.0/24 | AS207957 | 256 | — |
| RU | 77.239.107.0/24 | AS207957 | 256 | — |
| RU | 178.250.186.0/24 | AS207957 | 256 | — |
| RU | 193.109.246.0/23 | AS204343 | 512 | — |
| RU | 195.216.243.0/24 | AS204343 | 256 | — |
| RU | 193.187.93.0/24 | AS50867 | 256 | — |
| RU | 193.187.94.0/24 | AS50867 | 256 | — |
| RU | 185.174.138.0/24 | AS204997 | 255 | — |
| RU | 185.139.68.0/24 | AS204997 | 256 | — |
| RU | 185.189.15.0/24 | AS204997 | 256 | — |
| RU | 185.195.26.0/24 | AS204997 | 256 | — |
| RU | 147.78.66.0/24 | AS204997 | 256 | — |
| RU | 185.212.148.0/24 | AS204997 | 256 | — |
| RU | 185.244.173.0/24 | AS204997 | 256 | — |
| RU | 104.128.140.0/24 | AS204997 | 256 | — |
| RU | 139.28.223.0/24 | AS204997 | 256 | — |
| RU | 185.139.70.0/24 | AS204997 | 256 | — |
| RU | 193.124.184.0/24 | AS209641 | 256 | — |
| RU | 45.89.66.0/24 | AS209641 | 256 | — |
| RU | 45.89.67.0/24 | AS209641 | 256 | — |
| RU | 185.125.218.0/23 | AS209641 | 512 | — |
| RU | 94.142.140.0/24 | AS209641 | 256 | — |
| RU | 94.142.139.0/24 | AS209641 | 256 | — |
| RU | 45.130.151.0/24 | AS212913 | 256 | — |
| RU | 45.131.46.0/24 | AS212913 | 256 | — |
| RU | 94.103.183.0/24 | AS212913 | 256 | — |
| RU | 193.3.23.0/24 | AS212913 | 256 | — |
| RU | 185.188.183.0/24 | AS204997 | 256 | — |
| RU | 185.195.27.0/24 | AS204997 | 256 | — |
| RU | 185.252.147.0/24 | AS204997 | 256 | — |
| RU | 185.255.132.0/24 | AS204997 | 256 | — |
| RU | 185.255.133.0/24 | AS204997 | 256 | — |
| RU | 193.109.79.0/24 | AS204997 | 256 | — |
| RU | 185.105.116.0/23 | AS209641 | 512 | — |
| RU | 185.5.248.0/23 | AS209641 | 512 | — |
| RU | 185.5.250.0/23 | AS209641 | 512 | — |
| RU | 185.87.48.0/23 | AS209641 | 512 | — |
| RU | 185.87.50.0/23 | AS209641 | 512 | — |
| RU | 193.124.176.0/24 | AS209641 | 256 | — |
| RU | 193.124.177.0/24 | AS209641 | 256 | — |
| RU | 94.142.142.0/24 | AS209641 | 256 | — |
| RU | 95.81.114.0/24 | AS209641 | 256 | — |
| RU | 95.81.125.0/24 | AS209641 | 256 | — |
| RU | 2.26.10.0/24 | AS207957 | 256 | — |
| RU | 13.143.137.0/24 | AS207957 | 256 | — |
| RU | 31.76.65.0/24 | AS207957 | 256 | — |
| RU | 31.172.66.0/24 | AS48018 | 256 | — |
| RU | 31.172.67.0/24 | AS48018 | 256 | — |
| RU | 31.172.76.0/24 | AS48018 | 256 | — |
| RU | 89.127.217.0/24 | AS48018 | 256 | — |
| RU | 91.200.12.0/24 | AS205090 | 256 | — |
| RU | 95.81.121.0/24 | AS205090 | 256 | — |
| RU | 104.128.134.0/24 | AS205090 | 256 | — |
| RU | 157.228.137.0/24 | AS204997 | 256 | — |
| RU | 157.228.183.0/24 | AS205090 | 256 | — |
| RU | 185.86.95.0/24 | AS204343 | 256 | — |
| RU | 185.233.83.0/24 | AS205090 | 256 | — |
| KZ | 188.116.20.0/24 | AS58061 | 256 | — |
| RU | 204.62.123.0/24 | AS197789 | 256 | — |
| RU | 31.76.84.0/24 | AS207957 | 256 | — |
| RU | 31.172.64.0/24 | AS48018 | 256 | — |
| RU | 45.89.65.0/24 | AS205090 | 256 | — |
| RU | 130.17.2.0/24 | AS48018 | 256 | — |
| RU | 144.31.107.0/24 | AS207957 | 256 | — |
| RU | 146.19.128.0/24 | AS207957 | 256 | — |
| RU | 157.228.136.0/24 | AS204997 | 256 | — |
| RU | 179.254.190.0/24 | AS207957 | 256 | — |
| RU | 185.17.0.0/24 | AS204997 | 256 | — |
| RU | 185.103.109.0/24 | AS205090 | 256 | — |
| RU | 185.128.104.0/24 | AS205090 | 256 | — |
| RU | 185.232.169.0/24 | AS205090 | 256 | — |
| RU | 193.23.195.0/24 | AS207957 | 256 | — |
| RU | 213.193.198.0/24 | AS48018 | 256 | — |
| RU | 31.76.6.0/24 | AS207957 | 256 | — |
| RU | 45.90.216.0/23 | AS205090 | 512 | — |
| RU | 31.77.143.0/24 | AS207957 | 256 | — |
| RU | 45.90.218.0/23 | AS205090 | 512 | — |
| RU | 64.188.90.0/24 | AS207957 | 256 | — |
| RU | 84.252.74.0/23 | AS205090 | 512 | — |
| RU | 89.127.197.0/24 | AS48018 | 256 | — |
| RU | 144.31.50.0/24 | AS207957 | 256 | — |
| KZ | 45.80.208.0/24 | AS202422 | 256 | — |
| KZ | 89.44.193.0/24 | AS202422 | 256 | — |
| RU | 92.243.66.0/24 | AS57169 | 256 | — |
| RU | 192.121.171.0/24 | AS57169 | 256 | — |
| RU | 213.111.187.0/24 | AS57169 | 256 | — |
| RU | 213.183.56.0/24 | AS57169 | 256 | — |
| RU | 5.252.116.0/24 | AS207569 | 256 | — |
| RU | 31.76.227.0/24 | AS206134 | 256 | — |
| RU | 31.76.230.0/24 | AS215590 | 256 | — |
| RU | 85.209.135.0/24 | AS215590 | 256 | — |
| RU | 93.185.159.0/24 | AS216127 | 256 | — |
| RU | 144.31.201.0/24 | AS216127 | 256 | — |
| RU | 144.31.222.0/24 | AS202831 | 256 | — |
| RU | 5.252.176.0/24 | AS39798 | 256 | — |
| KZ | 104.238.24.0/24 | AS49791 | 256 | — |
| RU | 185.255.135.0/24 | AS204997 | 256 | — |
| RU | 212.212.88.0/24 | AS140666 | 256 | — |
| KZ | 38.180.207.0/24 | AS58061 | 256 | — |
| KZ | 38.244.134.0/24 | AS58061 | 256 | — |
| KZ | 38.244.135.0/24 | AS58061 | 256 | — |
| KZ | 38.244.178.0/24 | AS58061 | 256 | — |
| KZ | 38.244.179.0/24 | AS58061 | 256 | — |
| KZ | 38.244.206.0/24 | AS58061 | 256 | — |
| KZ | 149.33.0.0/24 | AS58061 | 256 | — |
| KZ | 149.33.35.0/24 | AS58061 | 256 | — |
| RU | 193.162.143.0/24 | AS205090 | 256 | — |
| RU | 45.86.78.0/24 | AS203273 | 256 | local-netcrafters4 |
| RU | 104.128.130.0/24 | AS205090 | 256 | — |
| RU | 132.243.16.0/24 | AS205090 | 256 | — |
| RU | 132.243.18.0/24 | AS205090 | 256 | — |
| RU | 132.243.19.0/24 | AS205090 | 256 | — |
| RU | 135.136.190.0/24 | AS205090 | 256 | — |
| RU | 135.136.191.0/24 | AS204997 | 256 | — |
| RU | 157.228.145.0/24 | AS209641 | 256 | — |
| RU | 157.228.191.0/24 | AS205090 | 256 | — |

## Reproduce the offline sidecar

The tool imports the existing F-048 interval/parser and F-024 ROV modules read-only. It accepts explicit local paths, refuses to overwrite existing outputs or write in .github, performs no network calls and emits aggregate JSON/Markdown (JSON includes only the scoped targets and operator entries). Inputs must be pinned to the same snapshot; it checks registry/provenance identities, reports provenance gaps, hashes all available explicit inputs. The optional normalized origin-history JSON schema is `wave13-origin-history-v1`, snapshots with observed_at/expires_at UTC, source, complete boolean (caller-attested complete inventory, not inferred from filtered BGP), routes [{prefix, origins:[ASn]}]. A selected-origin inventory is always incomplete and has no asserted TTL. ROV only reports non-UNKNOWN when a fresh exact route is observed and the existing VRP engine validates that pair. Optional evidence object service_evidence and operator_metadata: service evidence uses schema wave13-service-evidence-v1, claim_type SERVICE_BINDING, method OFFICIAL_SERVICE_PREFIX or MATCHED_DNS_SNI_ENDPOINT (HOST only, dns_name and sni required), subject, scope, service, issuer, lineage_id, source_url, observed_at, expires_at; operator metadata keyed by prefix with verified_at/expires_at and sources carrying claim_type OPERATOR_PREFIX, subject, lineage_id, source_url. These are normalized diagnostic inputs, not production evidence schema replacements; source authenticity and RF quorum remain external requirements. Explicit full RIB and VRP inputs absent at baseline must remain UNKNOWN.

From the PR source tree, place snapshot assets and separately retained previous selected-origin file in local directories SNAP and PREV, without modifying repository inputs. Example (fresh output directory):

```sh
python3 .github/scripts/audit_v42_wave13_service_overlay_operators.py \
  --as-of 2026-12-11T18:08:49.238090Z \
  --production-direct "$SNAP/geoip_RU.dat" \
  --provenance "$SNAP/geoip_RU_v41_prefix_provenance.tsv" \
  --overlay-registry .github/data/v42-verified-service-overlay.tsv \
  --operator-registry .github/data/v41-reviewed-operator-prefixes.tsv \
  --panel .github/eval/v42-ground-truth-panel.tsv \
  --hard-exclusions "$SNAP/geoip_RU_v41_blocked_ip_exclusions.txt" \
  --selected-bgp "2026-12-09T17:27:18.311513Z=$PREV/geoip_RU_BY_KZ_asn_bgp_prefixes.txt" \
  --selected-bgp "2026-12-11T18:08:49.238090Z=$SNAP/geoip_RU_BY_KZ_asn_bgp_prefixes.txt" \
  --renewal-exclusions .github/data/v41-regional-admission-exclusions.tsv \
  --renewal-exclusions .github/data/v41-reviewed-ipv6-admission-exclusions.tsv \
  --renewal-exclusions .github/data/v41-reviewed-unreachable.tsv \
  --renewal-exclusions .github/data/v41-reviewed-reachable-cdn.tsv \
  --json-out /tmp/wave13-baseline.json --md-out /tmp/wave13-baseline.md
python3 -m py_compile .github/scripts/audit_v42_wave13_service_overlay_operators.py \
  .github/scripts/test_audit_v42_wave13_service_overlay_operators.py
ruff check .github/scripts/audit_v42_wave13_service_overlay_operators.py \
  .github/scripts/test_audit_v42_wave13_service_overlay_operators.py
python3 -m unittest discover -s .github/scripts -p 'test_audit_v42_wave13_service_overlay_operators.py' -v
python3 -m unittest discover -s .github/scripts -p 'test_*.py' -v
```

If a separately pinned raw mandatory mask exists, pass --mandatory-exclusions; omission reports null, never zero. See docs/V41_OFFLINE_SNAPSHOT_REPLAY.md for fixed-input build/replay. For paired regression compare original and branch using identical snapshot, policy, date and tools, check both AF, exact DAT RU/SRS/MRS, PRIVATE DAT/SRS, mandatory hard and protected coverage, and zero additions/removals. No manual production workflow.

## Acceptance and Go/No-Go

- Baseline actual RU: 51982268 IPv4, 931592924575000302092059276214272 IPv6. API decoded DAT: RU intersect PRIVATE = 0 both AF; RU intersect effective blocks = 0 both AF. Baseline workflow build log reports exact RU/PRIVATE SRS verification against DAT and RU MRS exact IPv4/IPv6 parity with DAT and SRS. This is evidence for the pinned published baseline, not PR CI or post-change replay.
- Scope: three new files only; no existing production files changed by design; compare must confirm. Production coverage change by design zero; measured paired build delta requires passive CI/fixed-input replay. HOLD contract untouched; no new behavior in production.
- **GO** advisory inventory and targeted independent evidence collection after P7; prioritize both Qrator /32 scopes and shared mitigation binding, one NetCrafters panel overlap. Review all operator rows with full-RIB multi-window origin evidence and independent metadata.
- **NO-GO** blanket ASN deletion, operator purge, auto-admission/renewal from BGP/ROV, or implementing Step 2 before P7/Wave 7A with RF quorum and exact paired replay. No unexplained loss or expansion.
- Checklist at authoring: 1 baseline/F-IDs PASS; 2 branch created, compare pending; 3 offline tests added; syntax/Ruff and execution require CI/local run; 4 published baseline invariants PASS, PR replay pending; 5 PR metadata to include IDs, coverage and revert; 6 passive CI pending, no merge.
- Roll back the diagnostic commits (or eventual squash) with `git revert <commit>` in a separate branch/PR only. No manual edits to release/cdn; no production workflow dispatch.
