# Wave 12 — read-only MOAS and regional origin drift (F-009, F-037)

## Scope and baseline

Diagnostic step only. No production admission/removal, registry, workflow or output format changes. Base main `2f43fdd4ebd7e91a96bd6ae890d634af83f8113f`; release `e70296d59f57adf59c30ca64f4d05c8bd430883c`; cdn `38dfc6c69ebba85be72bab662a47099c57d18d90`. Snapshot `geoip-v41-snapshot-48776567458.1`, production run 48776567458, as-of 2026-12-11T12:00:00Z. F-009 and F-037 are addressed diagnostically, not closed as production fixes. F-024 ROV and F-048 panel are read-only inputs; P1–P7 and Wave 11 are out of scope. All reports enforce `proves_geolocation: false`, `allows_auto_admission: false`, `allows_auto_removal: false`.

## Actual pinned baseline run

GitHub Actions artifact 16518188330 contains the pinned source snapshot. Full `as-ip-blocks.tar.gz` SHA-256 `8ba1dae584835838c27ea8e66b237e071b211d832dd9466216b01ffc710a0da8` verified; 97,693 unique ASN records, 526,400 exact prefix/ASN pairs globally processed, 23,838 selected prefixes. Reconstructed all origins for the selected-prefix universe plus exact regional exclusions. All selected observed origin pairs matched; two static pins were kept separate from observations. This is a rolling up-to-90-day origin set, not simultaneous global MOAS or live RIB. Earlier selected-only result was 103 (94 IPv4, 9 IPv6); full-origin result is 144 (131 IPv4, 13 IPv6), 41 additional prefixes and 294 origin pairs. No raw global dump is included.

### F-009 classification and exact interval coverage

| Family | Category | Prefixes | Unique addresses | DIRECT | Mandatory hard | ROV UNKNOWN |
|---|---|---:|---:|---:|---:|---:|
| IPv4 | ANYCAST_OR_SHARED_INFRA | 7 | 2048 | 2048 | 0 | 7 |
| IPv4 | MIXED_RU_FOREIGN_ORIGIN | 19 | 195072 | 195072 | 0 | 19 |
| IPv4 | PURE_RU_MOAS | 67 | 462336 | 462334 | 2 | 67 |
| IPv4 | RU_PLUS_GLOBAL_CDN | 0 | 0 | 0 | 0 | 0 |
| IPv4 | UNCLASSIFIED_OR_UNKNOWN | 38 | 65280 | 65280 | 0 | 38 |
| IPv4 | ALL (union) | 131 | 724736 | 724734 | 2 | 131 |
| IPv6 | ANYCAST_OR_SHARED_INFRA | 1 | 2417851639229258349412352 | 2417851639229258349412352 | 0 | 1 |
| IPv6 | MIXED_RU_FOREIGN_ORIGIN | 2 | 633826509039934315377526308864 | 633826509039934315377526308864 | 0 | 2 |
| IPv6 | PURE_RU_MOAS | 0 | 0 | 0 | 0 | 0 |
| IPv6 | RU_PLUS_GLOBAL_CDN | 0 | 0 | 0 | 0 | 0 |
| IPv6 | UNCLASSIFIED_OR_UNKNOWN | 10 | 633861567888703139623592787968 | 633861567888703139623592787968 | 0 | 10 |
| IPv6 | ALL (union) | 13 | 1267690494780276684259468509184 | 1267690494780276684259468509184 | 0 | 13 |

Category unions may overlap: use ALL union, not the sum of category addresses. MOAS intersects PRIVATE 0/0, effective blocks 2/0, F-048 0 entries. Whole baseline RU intersects PRIVATE and mandatory hard 0/0 in both AF. ROV ALL_VALID, MIXED_VALID_INVALID, ALL_INVALID, NO_ROA all zero established; UNKNOWN 131/13 because no verified fresh dual-stack VRP export was available. Actual imported v42_rpki_rov returned SNAPSHOT_MISSING for every queried pair, not NOT_FOUND. No claim about actual valid/invalid ratios.

ASN evidence uses pinned ipverse authoritative countryCode/category/networkRole, RIR RU/BY/KZ registered lists, company policy from production artifact and base global guard registry (blob `4de3603426a5eb0b627c19dd29e3924ebdefadde`). RU requires RIR RU; contradictions become UNKNOWN. Foreign country requires authoritative non-RU metadata; BY/KZ contradictions become UNKNOWN. GLOBAL_CDN requires guard membership; SHARED requires company SHARED_INFRA and ipverse hosting; NETWORK requires known country and business/isp/education_research/government_admin with a role or CORE_CORPORATE. Other roles unknown. Group from company policy only. Category precedence RU+global, shared, pure RU/same group with RU, mixed known network countries, unknown. No global-guard ASN in measured MOAS; this is not proof of absence of every CDN. Shared classification is ASN role, not proof of prefix anycast. 154 relevant ASN metadata rows: 112 NETWORK, 34 UNKNOWN, 6 SHARED, 2 GLOBAL_CDN (exclusions only). 21 mixed RU/foreign rows have non-RU/BY/KZ origins. No bulk exclusion.

### Complete targeted MOAS decision table

P=PURE_RU_MOAS, G=RU_PLUS_GLOBAL_CDN, S=ANYCAST_OR_SHARED_INFRA, M=MIXED_RU_FOREIGN_ORIGIN, U=UNCLASSIFIED_OR_UNKNOWN. All rows ROV UNKNOWN, PRIVATE=0 and no panel hit. New=not visible as MOAS in selected-only file. All retain policy, no automatic action. Exact address counts per row; may overlap.

| Prefix | All observed ASN | Class | New | DIRECT | Mandatory hard |
|---|---|---|---|---:|---:|
| 5.42.211.0/24 | 43278, 214833 | U | yes | 256 | 0 |
| 5.45.192.0/18 | 13238, 208398 | M | yes | 16384 | 0 |
| 5.175.227.0/24 | 12586, 12695 | U | yes | 256 | 0 |
| 5.255.192.0/18 | 13238, 208398 | M | yes | 16384 | 0 |
| 31.57.117.0/24 | 200902, 213633 | U | yes | 256 | 0 |
| 31.77.163.0/24 | 197462, 219225 | U | yes | 256 | 0 |
| 31.131.80.0/21 | 42498, 56889 | P | no | 2048 | 0 |
| 31.132.240.0/20 | 15774, 20485 | P | no | 4096 | 0 |
| 31.172.192.0/19 | 12389, 15468 | P | no | 8192 | 0 |
| 37.9.64.0/18 | 13238, 208398 | M | yes | 16384 | 0 |
| 37.19.32.0/20 | 12389, 34267 | P | no | 4096 | 0 |
| 37.140.128.0/18 | 13238, 208398 | M | yes | 16384 | 0 |
| 45.132.16.0/24 | 57724, 59692 | S | yes | 256 | 0 |
| 45.139.41.0/24 | 50241, 208401 | U | no | 256 | 0 |
| 62.64.0.0/19 | 25159, 31133 | P | no | 8192 | 0 |
| 62.76.74.0/23 | 49199, 51408 | P | no | 510 | 2 |
| 62.233.47.0/24 | 20698, 29226 | U | no | 256 | 0 |
| 77.43.128.0/17 | 8359, 15640 | P | no | 32768 | 0 |
| 77.45.128.0/17 | 12389, 21017 | P | no | 32768 | 0 |
| 77.88.0.0/18 | 13238, 208398 | M | yes | 16384 | 0 |
| 77.234.0.0/19 | 12389, 13118 | P | no | 8192 | 0 |
| 77.243.0.0/20 | 42516, 44266, 47465 | P | no | 4096 | 0 |
| 80.242.48.0/22 | 35564, 44627 | P | no | 1024 | 0 |
| 80.242.59.0/24 | 43278, 214833 | U | yes | 256 | 0 |
| 81.4.192.0/18 | 15774, 24626 | P | no | 16384 | 0 |
| 84.252.160.0/19 | 13238, 208398 | M | yes | 8192 | 0 |
| 85.117.96.0/19 | 29555, 48503 | U | no | 8192 | 0 |
| 87.250.224.0/19 | 13238, 208398 | M | yes | 8192 | 0 |
| 89.22.164.0/23 | 60490, 209024 | U | no | 512 | 0 |
| 89.37.220.0/22 | 197556, 206026 | U | no | 1024 | 0 |
| 89.40.192.0/22 | 197556, 206026 | U | no | 1024 | 0 |
| 89.223.96.0/24 | 209667, 218516 | U | no | 256 | 0 |
| 90.156.247.0/24 | 57073, 201512 | P | no | 256 | 0 |
| 91.192.93.0/24 | 43278, 214833 | U | yes | 256 | 0 |
| 91.199.26.0/24 | 2854, 12668 | P | no | 256 | 0 |
| 91.202.216.0/22 | 44773, 196936 | U | no | 1024 | 0 |
| 91.204.144.0/22 | 42516, 44266, 47465 | P | no | 1024 | 0 |
| 91.205.144.0/22 | 47923, 197147 | P | no | 1024 | 0 |
| 91.217.194.0/24 | 35237, 47457 | P | no | 256 | 0 |
| 91.223.108.0/24 | 2854, 12389 | P | no | 256 | 0 |
| 91.229.48.0/24 | 52163, 56954 | P | no | 256 | 0 |
| 91.229.117.0/24 | 29226, 48347 | U | no | 256 | 0 |
| 91.231.134.0/24 | 28709, 47541 | P | no | 256 | 0 |
| 91.232.188.0/24 | 57531, 208720 | P | no | 256 | 0 |
| 91.237.144.0/24 | 41616, 58006 | P | no | 256 | 0 |
| 91.240.219.0/24 | 30936, 206850 | P | no | 256 | 0 |
| 92.37.128.0/17 | 12389, 34584 | P | no | 32768 | 0 |
| 92.39.208.0/20 | 8359, 39001 | P | no | 4096 | 0 |
| 92.255.112.0/20 | 13238, 208398 | M | yes | 4096 | 0 |
| 93.88.176.0/20 | 5468, 44868 | P | no | 4096 | 0 |
| 93.158.128.0/18 | 13238, 208398 | M | yes | 16384 | 0 |
| 93.181.240.0/20 | 12389, 13118 | P | no | 4096 | 0 |
| 94.75.128.0/18 | 12389, 34267 | P | no | 16384 | 0 |
| 94.131.190.0/23 | 215013, 219109 | S | no | 512 | 0 |
| 94.156.2.0/24 | 208626, 216475 | M | yes | 256 | 0 |
| 94.247.240.0/21 | 41733, 48532 | U | no | 2048 | 0 |
| 95.32.0.0/16 | 12389, 21017 | P | no | 65536 | 0 |
| 95.108.128.0/17 | 13238, 208398 | M | yes | 32768 | 0 |
| 95.158.192.0/18 | 12389, 35125 | P | no | 16384 | 0 |
| 95.179.0.0/17 | 8570, 12389 | P | no | 32768 | 0 |
| 95.215.0.0/22 | 34665, 44050 | U | no | 1024 | 0 |
| 109.61.128.0/17 | 12389, 41134 | P | no | 32768 | 0 |
| 109.196.96.0/24 | 29226, 196695 | U | no | 256 | 0 |
| 128.65.136.0/21 | 42516, 44266, 47465 | P | no | 2048 | 0 |
| 128.71.0.0/16 | 3216, 16345 | P | no | 65536 | 0 |
| 141.8.128.0/18 | 13238, 208398 | M | yes | 16384 | 0 |
| 151.249.128.0/17 | 42772, 44546 | U | yes | 32768 | 0 |
| 170.168.20.0/24 | 43278, 214833 | U | yes | 256 | 0 |
| 176.52.52.0/22 | 8359, 29194 | P | no | 1024 | 0 |
| 176.101.90.0/24 | 57073, 201513 | P | no | 256 | 0 |
| 176.104.160.0/21 | 15774, 20485 | P | no | 2048 | 0 |
| 176.122.206.0/23 | 41616, 58006 | P | no | 512 | 0 |
| 178.34.77.0/24 | 51668, 201851 | P | no | 256 | 0 |
| 178.75.64.0/18 | 12389, 13056 | P | no | 16384 | 0 |
| 178.130.130.0/24 | 49505, 50340 | S | no | 256 | 0 |
| 178.154.128.0/18 | 13238, 208398 | M | yes | 16384 | 0 |
| 179.254.81.0/24 | 219123, 219297 | U | no | 256 | 0 |
| 185.3.32.0/22 | 31133, 31163 | P | no | 1024 | 0 |
| 185.5.16.0/22 | 42516, 44266, 47465 | P | no | 1024 | 0 |
| 185.9.185.0/24 | 57724, 59692 | S | yes | 256 | 0 |
| 185.29.56.0/22 | 60569, 60596 | M | yes | 1024 | 0 |
| 185.32.187.0/24 | 13238, 208398 | M | yes | 256 | 0 |
| 185.46.153.0/24 | 49505, 50340 | S | no | 256 | 0 |
| 185.57.72.0/22 | 29555, 48503 | U | no | 1024 | 0 |
| 185.67.164.0/22 | 40966, 64249 | U | yes | 1024 | 0 |
| 185.160.36.0/22 | 57531, 208720 | P | no | 1024 | 0 |
| 185.169.100.0/22 | 12389, 28812 | P | no | 1024 | 0 |
| 185.189.255.0/24 | 43278, 214833 | U | yes | 256 | 0 |
| 185.207.214.0/24 | 43278, 214833 | U | yes | 256 | 0 |
| 185.231.56.0/24 | 29226, 35598 | U | no | 256 | 0 |
| 185.243.84.0/22 | 60283, 213075 | P | no | 1024 | 0 |
| 192.162.194.0/24 | 41616, 58006 | P | no | 256 | 0 |
| 193.105.40.0/24 | 2854, 196695 | U | no | 256 | 0 |
| 193.160.142.0/24 | 216334, 218261 | U | no | 256 | 0 |
| 193.200.250.0/24 | 60283, 213075 | P | no | 256 | 0 |
| 193.232.39.0/24 | 35021, 48009 | P | no | 256 | 0 |
| 193.232.74.0/24 | 42139, 42385 | U | no | 256 | 0 |
| 194.1.168.0/24 | 42498, 56889 | P | no | 256 | 0 |
| 194.1.170.0/23 | 42498, 56889 | P | no | 512 | 0 |
| 194.28.206.0/24 | 49505, 50340 | S | no | 256 | 0 |
| 194.34.244.0/24 | 43278, 214833 | U | yes | 256 | 0 |
| 194.87.174.0/23 | 28890, 41082 | P | no | 512 | 0 |
| 194.99.116.0/24 | 2854, 12389 | P | no | 256 | 0 |
| 194.147.90.0/24 | 43278, 214833 | U | yes | 256 | 0 |
| 194.149.64.0/24 | 3267, 8732 | P | no | 256 | 0 |
| 194.149.70.0/23 | 3267, 12389 | P | no | 512 | 0 |
| 194.190.32.0/22 | 50003, 57452 | P | no | 1024 | 0 |
| 194.190.53.0/24 | 2, 203794 | M | yes | 256 | 0 |
| 194.190.54.0/24 | 2, 203794 | M | yes | 256 | 0 |
| 194.190.143.0/24 | 3267, 41465 | P | no | 256 | 0 |
| 194.226.136.0/24 | 3267, 41465 | P | no | 256 | 0 |
| 195.2.240.0/23 | 34665, 44050 | U | no | 512 | 0 |
| 195.8.36.0/23 | 48257, 215031 | P | no | 512 | 0 |
| 195.18.27.0/24 | 43278, 214833 | U | yes | 256 | 0 |
| 195.19.21.0/24 | 50003, 57452 | P | no | 256 | 0 |
| 195.49.184.0/22 | 42516, 44266, 47465 | P | no | 1024 | 0 |
| 195.64.192.0/19 | 5563, 51604 | P | no | 8192 | 0 |
| 195.74.62.0/23 | 10, 48527 | M | yes | 512 | 0 |
| 195.80.136.0/24 | 49505, 50340 | S | no | 256 | 0 |
| 195.93.164.0/23 | 42516, 44266, 47465 | P | no | 512 | 0 |
| 195.178.4.0/23 | 44546, 204720 | U | yes | 512 | 0 |
| 195.191.192.0/23 | 41460, 212395 | P | no | 512 | 0 |
| 195.208.80.0/20 | 8595, 29226 | U | no | 4096 | 0 |
| 195.209.208.0/20 | 29226, 35598 | U | no | 4096 | 0 |
| 195.225.160.0/22 | 12714, 31195 | P | no | 1024 | 0 |
| 201.50.114.0/24 | 43278, 214833 | U | yes | 256 | 0 |
| 212.96.86.0/23 | 29555, 48503 | U | no | 512 | 0 |
| 212.106.32.0/19 | 12389, 15468 | P | no | 8192 | 0 |
| 213.154.160.0/19 | 20632, 31133 | P | no | 8192 | 0 |
| 213.180.192.0/19 | 13238, 208398 | M | yes | 8192 | 0 |
| 217.198.14.0/23 | 201757, 216322 | P | no | 512 | 0 |
| 2001:678:143c::/48 | 34411, 218215 | U | no | 1208925819614629174706176 | 0 |
| 2a00:b703:fff2::/48 | 207713, 215540 | U | yes | 1208925819614629174706176 | 0 |
| 2a02:6b8::/29 | 13238, 208398 | M | yes | 633825300114114700748351602688 | 0 |
| 2a02:2090::/47 | 39494, 48287 | S | no | 2417851639229258349412352 | 0 |
| 2a03:32c0::/45 | 29555, 48503 | U | no | 9671406556917033397649408 | 0 |
| 2a03:32c0:c::/47 | 29555, 48503 | U | no | 2417851639229258349412352 | 0 |
| 2a03:32c0:16::/47 | 29555, 48503 | U | no | 2417851639229258349412352 | 0 |
| 2a03:32c0:28::/45 | 29555, 48503 | U | no | 9671406556917033397649408 | 0 |
| 2a03:32c0:30::/46 | 29555, 48503 | U | no | 4835703278458516698824704 | 0 |
| 2a03:32c0:34::/47 | 29555, 48503 | U | no | 2417851639229258349412352 | 0 |
| 2a03:32c0:3010::/47 | 29555, 48503 | U | no | 2417851639229258349412352 | 0 |
| 2a0d:6c2::/48 | 213220, 400992 | M | yes | 1208925819614629174706176 | 0 |
| 2a13:9f00::/29 | 25159, 41095 | U | yes | 633825300114114700748351602688 | 0 |

## F-037 temporal evidence

20 exclusions (16 IPv4, 4 IPv6). Three full rolling ipverse archives (Nov 23, Dec 3, Dec 11); earlier Nov 13 selected-only export is not complete historical origin evidence. Five verified dual-stack RISwhois exports, plain ASN exact prefix and at least five peers, source hashes and byte/row counts checked against manifests. RISwhois is positive-only: missing, below visibility threshold, or non-exact does not prove withdrawal. 24h minimum independent temporal spacing chooses Dec 7, 9, 11 (3d 15h 32m); Dec 8, 10 corroborate. Same RIS lineage, not independent collectors. Rolling captures span 18 calendar days (not 30–90 day independent RIB history); Nov 13 selected-only comparison spans 28 calendar days but does not qualify. No persistent absence inferred.

| Scope | UTC capture/end | Artifact | SHA-256 of source archive | Independent |
|---|---|---|---|---|
| ROLLING_AGGREGATE | 2026-11-23T13:42:28.374408+00:00 | 14824460688 | `20f33bfed8f8e056f419fca15676cf557a73dfc10bfab1ed04f4d65b0929b2dc` | False |
| ROLLING_AGGREGATE | 2026-12-03T03:12:58.112459+00:00 | 15680869474 | `c0dfbfff937e4c13c02d2735056c28df5af58b6a8ee9fc90e8845f9b1b9ec3ee` | False |
| RISWHOIS_SNAPSHOT | 2026-12-07T20:17:06+00:00 | 16099647392 | `8eef98a870b94f17d297a998fdee576d5ee9ca2b45549ce017c675be3729b661` | True |
| RISWHOIS_SNAPSHOT | 2026-12-08T09:42:44+00:00 | 16156220285 | `9e42eeff4153b7b0c737bb28518300db85c20d18b7ef9324d04531a9e0def668` | False |
| RISWHOIS_SNAPSHOT | 2026-12-09T17:20:40+00:00 | 16313160534 | `16385ab1d83373ad30b747ad15389205f431c327ec035616eb9bfcee57df8592` | True |
| RISWHOIS_SNAPSHOT | 2026-12-10T08:41:53+00:00 | 16385091871 | `65eb2d54fe87b890adc6217c2e2e01e863310079cd6370e0e3fcf617f9bd3766` | False |
| RISWHOIS_SNAPSHOT | 2026-12-11T11:49:02+00:00 | 16518188330 | `e9a16b18f7ab2eecad586051fa7b5f0fc838abdd12d80028be25a582ad617f7f` | True |
| ROLLING_AGGREGATE | 2026-12-11T11:53:46.046078+00:00 | 16518188330 | `8ba1dae584835838c27ea8e66b237e071b211d832dd9466216b01ffc710a0da8` | False |

| Prefix | Registry ASN | Current rolling ASN | RIS Dec 7 / 8 / 9 / 10 / 11 | Status | Registry consistency | Review |
|---|---:|---|---|---|---|---|
| 31.204.8.0/21 | 209372 | 209372 | 209372 / 209372 / 209372 / 209372 / 209372 | STABLE_ORIGIN | MATCH | False |
| 31.204.16.0/21 | 213541 | 213541 | ? / ? / ? / ? / ? | INSUFFICIENT_HISTORY | UNKNOWN | False |
| 31.204.32.0/20 | 213541 | 9009,213541 | 9009 / 9009 / 9009 / 9009 / 9009 | STABLE_ORIGIN | CONFIRMED_MISMATCH | True |
| 31.204.56.0/21 | 213541 | 213541 | 213541 / 213541 / 213541 / 213541 / 213541 | STABLE_ORIGIN | MATCH | False |
| 31.223.200.0/21 | 16509 | ? | 16509 / 16509 / 16509 / 16509 / 16509 | STABLE_ORIGIN | MATCH | False |
| 80.87.206.0/24 | 16276 | 16276 | 16276 / 16276 / 16276 / 16276 / 16276 | STABLE_ORIGIN | MATCH | False |
| 109.238.168.0/21 | 26548 | ? | ? / ? / ? / ? / ? | INSUFFICIENT_HISTORY | UNKNOWN | False |
| 145.249.0.0/18 | 29256 | 29256 | ? / ? / ? / ? / ? | INSUFFICIENT_HISTORY | UNKNOWN | False |
| 145.249.64.0/19 | 29256 | 29256 | 29256 / 29256 / 29256 / 29256 / 29256 | STABLE_ORIGIN | MATCH | False |
| 145.249.96.0/21 | 211095 | 211095 | 211095 / 211095 / 211095 / 211095 / 211095 | STABLE_ORIGIN | MATCH | False |
| 185.17.120.0/22 | 28753 | 28753 | 28753 / 28753 / 28753 / 28753 / 28753 | STABLE_ORIGIN | MATCH | False |
| 185.49.68.0/22 | 28753 | 28753 | 28753 / 28753 / 28753 / 28753 / 28753 | STABLE_ORIGIN | MATCH | False |
| 185.162.233.0/24 | 16276 | 16276 | 16276 / 16276 / 16276 / 16276 / 16276 | STABLE_ORIGIN | MATCH | False |
| 194.76.36.0/23 | 16276 | 16276 | 16276 / 16276 / 16276 / 16276 / 16276 | STABLE_ORIGIN | MATCH | False |
| 195.54.32.0/23 | 28753 | 28753 | 28753 / 28753 / 28753 / 28753 / 28753 | STABLE_ORIGIN | MATCH | False |
| 212.124.106.0/24 | 47328 | ? | 47328 / 47328 / 47328 / 47328 / 47328 | STABLE_ORIGIN | MATCH | False |
| 2a0b:4e07:6300::/48 | 218750 | ? | 218750 / 218750 / 218750 / 218750 / 218750 | STABLE_ORIGIN | MATCH | False |
| 2a0b:4e07:6310::/48 | 218750 | 218750 | 218750 / 218750 / 218750 / 218750 / 218750 | STABLE_ORIGIN | MATCH | False |
| 2a0b:4e07:63f0::/48 | 218750 | ? | 218750 / 218750 / 218750 / 218750 / 218750 | STABLE_ORIGIN | MATCH | False |
| 2a0b:4e07:63f1::/48 | 218750 | ? | 218750 / 218750 / 218750 / 218750 / 218750 | STABLE_ORIGIN | MATCH | False |

17 STABLE_ORIGIN (13 IPv4, 4 IPv6), 3 INSUFFICIENT_HISTORY (IPv4). Stable means observed temporal consistency, not permanent route or geography. 16 match stored origin, one confirmed mismatch: 31.204.32.0/20, registry AS213541, all five RIS snapshots AS9009 (46 peers on Dec 11), rolling archive both AS9009/AS213541. Manual review only, KEEP_EXCLUSION; F-048 observe-ws4 is OBSERVE. Remaining three unknown. No established within-window transitions or persistent absence. All 20 KEEP_EXCLUSION. Exclusions union 44,800 IPv4 and 4,835,703,278,458,516,698,824,704 IPv6 addresses; DIRECT 0/0, mandatory hard 99/0. All 21 observed exclusion prefix/origin pairs ROV UNKNOWN.

## Reproduction and validation

Run from .github/scripts with local pinned files; no network fetch in diagnostic. Archive bytes from Actions artifact 16518188330; historical archives listed above. Normalize exact prefix-to-all-ASN pairs from all aggregated.json records, preserving selected universe and exclusion targets, with scope FULL_ORIGIN, source identifying pinned archive, as_of UTC. Prepare ASN TSV (asn,country,group,kind,evidence) using rules above; history JSON (start,end,scope,complete_af,source,source_sha256,routes) from verified artifacts as described. For RIS include positive observations only. Decode pinned DAT to exact RU.txt and PRIVATE.txt, verify totals; construct mandatory-hard list from 758 rows tagged reviewed-rkn-ip-record or runetfreedom-static-telegram in geoip_RU_blocked_ip_exact_and_legacy_hard.txt plus 14 Telegram official CIDRs; use effective blocks separately. Panel from pinned main. The actual local run used normalized BGP input, not a claim of successful direct archive mode (that mode exceeded local execution budget). Both executions completed with identical JSON and Markdown bytes.

```sh
python audit_v42_wave12_moas_origin_drift.py --as-of 2026-12-11T12:00:00Z \
  --selected SNAP/geoip_RU_BY_KZ_asn_bgp_prefixes.txt --bgp bgp.json \
  --asn-metadata asn-metadata.tsv --exclusions exclusions4.tsv --exclusions exclusions6.tsv \
  --history history-ipverse-14824460688.json --history history-ipverse-15680869474.json \
  --history history-ipverse-16518188330.json --history history-ris-16099647392.json \
  --history history-ris-16156220285.json --history history-ris-16313160534.json \
  --history history-ris-16385091871.json --history history-ris-16518188330.json \
  --direct RU.txt --private PRIVATE.txt --hard mandatory-hard.txt \
  --effective-blocks SNAP/geoip_RU_v41_blocked_ip_exclusions.txt --panel panel.tsv \
  --json-out baseline.json --md-out baseline.md
```

Actual effective-block input filename in the snapshot is recorded by the input SHA below; use the effective block list, not the raw hard list. No VRP argument (missing snapshot fail closed). Input/output hashes below are from actual CLI run. File paths are local working names; no extra files committed.

- `bgp.json`: `f040ea7bf7a4d69f23cb33578197dbe29d058c4ff1d7c1aa4cde2dc0217fc46c`
- `asn-metadata.tsv`: `37a9032cdf978762237c86e69c8b7ff3c1276b3bfdf8ea3f7e51b002b53da81a`
- `panel.tsv`: `44949858ea3e784117e8fb5668a057f0fd5dea87426435e7ce66db46ae0d6e6a`
- `RU.txt`: `8e2bee91478168c8a2c6465864b783d8086407cc7b28b3a946bee7b862fc7daa`
- `PRIVATE.txt`: `9eb0fe38e25d3eed1481a7da3265686eb98bb669d57c773f0739f911424d56a0`
- `mandatory-hard.txt`: `b7616d3f167c790dfae6f3ce53f83e765c8b51da67c4abc52925993016e6f9fa`
- `baseline-final.json`: `08d731ea91a80b17603dfc595af83c6962cd56b1d227859010a9cab12d3bfb9f`
- `baseline-final.md`: `ac8bc3084f827696ae7216d5f94ff68f549e5546d4103a99e74e94f05e0f2fc6`

Integration fix: F-048 supplies half-open intervals; convert to inclusive ranges exactly once at the adapter boundary. Regression tests cover /32 and /128 adjacency, top-of-address-space endpoints, no false overlaps, actual CLI determinism, RIS positive-only and thinned conflicting observations, registry mismatch with KEEP_EXCLUSION. `python -m py_compile` both files and `python -m unittest -v test_audit_v42_wave12_moas_origin_drift` passed (12 tests). Local Ruff unavailable. Prior PR head 589b7dff23d49aa58a4e1374fce8e6d9a80ff32e: lint 48781090104, corporate 48781090010, build 48781090001 passed; 808 tests, 1174 subtests, 6 skips, zero failures; full offline replay (artifact 16522483444) 8/8. Actual candidate DAT SHA matches published baseline `56c51c6839e792e07a71f27ff13f29f377b6a76d479b458f533e038485c5bc62`; exact DIRECT delta added/removed 0 both families; parity verified; PR publication skipped. New diagnostic commit requires fresh passive checks; prior CI is not a substitute.

## Decision and rollback

GO for read-only inventory/review, no automatic production decisions. Before Step 2: require P7 and Wave 7A completion, fresh validated VRP, prefix-specific evidence and multiple independent sources, adequate history (at least 30 days for persistent absence, verified complete RIB), manual review of registry mismatch and mixed origin. No-go on changes based on RPKI VALID, one disappearance, one origin change, shared ASN or rolling observations alone. Maintain mandatory hard/PRIVATE precedence, v41 client contract and HOLD <=48h. Revert diagnostic PR commit via git revert after merge if needed; no manual release/cdn intervention.
