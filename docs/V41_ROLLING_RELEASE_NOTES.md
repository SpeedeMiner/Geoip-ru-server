# GeoIP DIRECT RU+BY+KZ — production v42

The rolling release keeps its established tag `latest-geoip-client-v41` and client filenames for compatibility. Its current production policy is v42. `RU` is a DIRECT routing category, not a physical geolocation guarantee; `PRIVATE` is the separate local and special-purpose category. Both IPv4 and IPv6 are covered.

## Admission and routing policy

- **Authoritative Core:** delegated RIR RU/BY/KZ resources, selected regional ASN origins from ipverse, static overrides and reviewed operator prefixes. Registration and origin are evidence, not proof that every service is reachable from Russia.
- **Protected classes:** `CORE_CORPORATE`, `LOCAL_CLOUD` and verified `BYOIP`. `LOCAL_CLOUD` is an attribute of `SHARED_INFRA`; protection does not bypass `PRIVATE` or mandatory hard exclusions.
- **Verified Service Overlay:** Qrator Labs (`AS200449`, `AS209671`, `AS211112`), Kinescope (`AS202614`), StormWall (`AS59796`) and DDoS-Guard (`AS59692`, excluding six foreign `/24` ranges via `excluded_prefixes`), according to the [reviewed registry](https://github.com/SpeedeMiner/Geoip-ru-server/blob/main/.github/data/v42-verified-service-overlay.tsv).
- **`SHARED_INFRA` is `classification-only-v1`:** ordinary shared infrastructure provides classification and provenance, not admission on its own. Regional, protected or reviewed routes can still qualify independently.
- Production builds use the 100% Core-only `v42-core-v2` contract (IANA-only `PRIVATE`, zero third-party `.dat` inputs). Effective hard exclusions (`antifilter-subnet.lst`, reviewed direct-IP blocks and official Telegram CIDRs) retain precedence; `ipsum.lst` is never auto-carved.

The current company registry contains 282 entries: 169 `CORE_CORPORATE` and 113 `SHARED_INFRA` (14 `LOCAL_CLOUD`, 99 ordinary shared). With six overlay ASNs, 288 ASNs are monitored. The DNS/BGP audit registry contains 135 domains. The `geoip-v41-snapshot-51038006760.1` control release predates the current registry and recorded ipverse BGP data for 271 of its 278 company ASNs. The Hard Policy Gate reports 100% eligible protected IPv4/IPv6 coverage for `CORE_CORPORATE` and `LOCAL_CLOUD`. The separate six-ASN `VERIFIED_SERVICE_OVERLAY` contributes 17,920 IPv4 addresses in this snapshot. See the [ASN coverage passport](https://github.com/SpeedeMiner/Geoip-ru-server/blob/main/docs/Geoip-ru-server_v41_passport.md) for the class breakdown, pinned evidence, regional statistics and historical per-ASN coverage matrix.

## Quality gates and reproducibility

The Hard Policy Gate checks hard exclusions and protected coverage; missing protected addresses and CIDRs must be 0/0. The Global Infrastructure Guard enforces `v41-global-infrastructure-asns.tsv` (`DENY_GEOIP_ONLY`) and the `AS714` prohibition across the corporate registry and Verified Service Overlay. Golden Routing Fixtures cover 42 addresses. Telegram protection, the `PRIVATE` invariant (228-byte PRIVATE SRS on the baseline), and independent publication bounds also gate the candidate; no reviewed override is used for a normal run.

The workflow retains provenance, hashes and input archives in versioned snapshots. Offline replay checks all five client files against the recorded snapshot. A rolling tag is mutable, so use a versioned snapshot and its checksums when exact reproducibility matters. Publication to separate endpoints is not atomic; the workflow verifies public readback.

## Client downloads

The `release` branch contains the promoted published tree; the `cdn` branch provides the client-only jsDelivr channel. The rolling GitHub tag stays `latest-geoip-client-v41`.

| Client | GitHub Release | jsDelivr (`@cdn`) |
| --- | --- | --- |
| Xray/V2Ray DAT (`RU` and `PRIVATE`) | [DAT](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU.dat) | [DAT](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.dat) |
| sing-box RU | [RU SRS](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU.srs) | [RU SRS](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.srs) |
| sing-box PRIVATE | [PRIVATE SRS](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_PRIVATE.srs) | [PRIVATE SRS](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_PRIVATE.srs) |
| mihomo RU | [RU MRS](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU.mrs) | [RU MRS](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.mrs) |
| Router/firewall plaintext CIDRs | [geoip_RU.txt](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU.txt) | [geoip_RU.txt](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.txt) |
| IPv4-only plaintext CIDRs | [geoip_RU_v4.txt](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU_v4.txt) | [geoip_RU_v4.txt](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU_v4.txt) |
| IPv6-only plaintext CIDRs | [geoip_RU_v6.txt](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU_v6.txt) | [geoip_RU_v6.txt](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU_v6.txt) |

The CDN also carries the [RU MRS SHA-256](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.mrs.sha256sum) and the combined [plaintext CIDR SHA-256](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.txt.sha256sum). GitHub Releases provide checksum sidecars for all three plaintext lists; the IPv4-only and IPv6-only sidecars are not mirrored to jsDelivr. `geoip_PRIVATE.mrs` is not published: use the client's own PRIVATE GeoIP data as explained in the [MRS compatibility guide](https://github.com/SpeedeMiner/Geoip-ru-server/blob/main/docs/V41_MIHOMO_MRS_COMPATIBILITY.md).

Place domain rules for PROXY before IP-based DIRECT rules when a shared address hosts both types of service. The [project README](https://github.com/SpeedeMiner/Geoip-ru-server/blob/main/README.md) contains client examples, and the [documentation index](https://github.com/SpeedeMiner/Geoip-ru-server/blob/main/docs/README.md) links the passport and offline replay guide.

## Attribution and limitations

Preserve applicable upstream licence and attribution notices, including RIR/IANA registries, ipverse, and DB-IP (quality audit). RIR registration, BGP origin, service association and reachability are distinct signals. The dataset does not decide domain-level routing on shared IP addresses.
