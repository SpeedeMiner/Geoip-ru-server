# GeoIP DIRECT RU+BY+KZ CLIENT v41 — Regional and Service DIRECT

> Historical v41 and legacy-fallback notes follow. Production v42 admission, service overlay and classification-only SHARED_INFRA are documented in the [current README](../README.md) and [project passport](Geoip-ru-server_v41_passport.md).

## Routing policy
- Exactly two GeoIP categories are emitted: `RU` and `PRIVATE`. `RU` is the unified DIRECT bucket for RU+BY+KZ address resources and origins, plus reviewed service and Hydra DIRECT/WHITELIST intent.
- PRIVATE always wins. The full official Telegram prefix set, bounded Antifilter subnet input and separately reviewed direct IP/subnet records cannot be overridden by any DIRECT protection class.
- DNS-derived `ip.lst` and `ipresolve.lst` and unverified historical v38 records do not carve registered RU/BY/KZ resources, selected regional origins, CORE/SHARED origins eligible existing service masks or individually reviewed operator prefixes. They still apply outside these protections where applicable.
- REG.RU AS197695 is SHARED_INFRA, with no ASN-wide admission outside the existing regional selection. Corporate and shared prefixes retain exact-origin provenance, including MOAS.
- Regional eligibility relies on address registration and routing evidence, not a physical geolocation filter. The build separately excludes exact, reviewed foreign operational assignments. This is not RKN blocking and does not remove their parent allocations from the RIR inventory.
- See [v41 policy and exact regional evidence](https://github.com/SpeedeMiner/Geoip-ru-server/blob/main/docs/GEOIP_RU_V41_POLICY.md).

## Reviewed operator routes
- The exact reviewed-prefix table covers verified RU/BY/KZ assignments. Its protection is resolver-only and does not exempt an entire ASN. The overlay and independent publication validators check its digest and eligible coverage.
- The PR #27 evidence includes the [last two verified batches](https://github.com/SpeedeMiner/Geoip-ru-server/blob/main/docs/v41-geo-only-operator-rukz-20261114.json). Unconfirmed geography-only rows were not promoted.

## Service DIRECT outside geolocation
- Kyoresuas `ru-standard` service prefixes are imported with per-service category/name/ASN/domain provenance.
- W1ZARDZ service-direct and Escapingworm operator whitelist prefixes are separately attributed. HXEHEX host rows remain diagnostic-only and do not create DIRECT routes or resolver exemptions.
- These feeds are treated as service/availability intent, not geographic proof. Their prefixes are still subject to PRIVATE and RKN exclusions.
- Service-source coverage and exact address-space deltas are published in `geoip_RU_v41_source_metrics.tsv` and `geoip_RU_v41_prefix_provenance.tsv`.

## RKN blocked destinations
- DNS-derived host lists and historical inputs remain preserved for provenance. A domain/URL entry or shared DNS address does not establish a hard IP block.
- The reviewed direct-IP input includes 746 exact IPv4 hosts cross-checked against a dated public registry mirror. This is not a signed official export. Only the recorded IP scope is used, without expanding it to adjacent networks.
- Antifilter and Re-filter `ipsum.lst` and community suggestions remain review-only. The build does not automatically carve a /24 containing unrelated tenants.
- The [v41 public-source cross-check](https://github.com/SpeedeMiner/Geoip-ru-server/blob/feature/geoip-direct-rukzby-v41-integration/docs/V39_PUBLIC_RKN_SOURCE_CROSSCHECK.md) documents the pinned input lineage and its limitations. The workflow does not claim Antifilter community 65444:210 membership.
- GeoIP cannot distinguish unrelated domains on the same IP. Domain-only rules remain a separate client GeoSite layer.

## Audit outputs
- `geoip_RU_quality_report.txt` records final v41 address coverage and the exact new-vs-v37 delta after PRIVATE and RKN policy.
- `geoip_RU_v41_manifest.json` records immutable source refs, source hashes and output SHA-256.
- `geoip_RU_BY_KZ_rir_registered_prefixes.tsv` retains country, RIR and resource-status provenance.
- The final client file remains `geoip_RU.dat` with `geoip:RU` and `geoip:PRIVATE` only.
- `geoip_RU_company_asn_bgp_prefixes.txt` lists exact prefix-level company exceptions; it does not exempt whole ASNs outside the selected-origin snapshot.

## Source refresh and replay

- Each build resolves the latest stable asset or published branch for all routing feed publishers. Related files are fetched from the same resolved version.
- The versioned release retains the exact routing and official Telegram inputs in `v41-upstream-inputs.tar.gz`. The input provenance records resolved URLs, byte counts and SHA-256. Existing RIR/IANA and ipverse retention remains separate.
- Reviewed policy tables and the historical v38 evidence baseline are not rolling feeds.

## Xray, sing-box and mihomo files

- `geoip_RU.dat` is the sole GeoIP profile, with `RU` and `PRIVATE`.
- `geoip_RU.srs` and `geoip_PRIVATE.srs` are sing-box v1 exports from this same DAT. CI compiles and decompiles both and checks exact IPv4/IPv6 equality.
- `geoip_RU.mrs` is a mihomo `ipcidr` export of RU only. CI verifies its exact IPv4/IPv6 coverage against both the DAT and RU SRS. `geoip_PRIVATE.mrs` is not generated or published.
- Client downloads on jsDelivr are [Xray DAT](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.dat), [sing-box RU](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.srs), [sing-box PRIVATE](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_PRIVATE.srs) and [mihomo RU](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.mrs) with [MRS SHA-256](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.mrs.sha256sum).
- Existing client URLs for this repository should change only from `@release` to `@cdn`. GitHub Releases carry all checksums and audit files. The CDN also mirrors the RU MRS checksum. Match the checksum to the exact GitHub snapshot when using it as a fallback. See the [migration and verification guide](https://github.com/SpeedeMiner/Geoip-ru-server/blob/main/docs/V41_CDN_CACHE_REFRESH.md).

## Attribution and limitations
- Preserve v2fly/geoip CC-BY-SA-4.0 and DB-IP CC-BY-4.0 notices, plus upstream licenses/attributions for service feeds.
- RIR registration, BGP announcements, service association and RKN block evidence are distinct signals and are reported separately.
- No ASN or service protection overrides an effective hard block. The independent release gate verifies hard provenance and DIRECT disjointness before publication.

## Reproducible versioned releases

- New versioned snapshots retain the current and historical block feeds in
  `v41-block-inputs.tar.gz`. This includes the exact fallback file when an
  optional feed is unavailable, with its unavailable status preserved.
- `geoip_RU_v41_release_manifest.json` identifies the source commit and
  workflow run and records the size and SHA-256 of the DAT, both SRS files, RU MRS,
  checksum sidecars, provenance and input archives. The snapshot includes
  the provenance TSV needed to verify and restore all input bundles.
- The workflow reads the versioned assets from their public URLs and verifies
  them against the manifest committed in the snapshot Git tree before moving
  `release`. After updating the rolling release it also checks its core
  DAT/SRS/MRS files and checksums against the promoted release commit. Publication
  across separate endpoints is not atomic. A persistent mismatch fails the
  workflow rather than being reported as a successful update.
- Use the versioned download links for reproducibility. The rolling GitHub
  tag is a stable URL for mutable assets, not a source-code checkout of the
  newest artifact. For raw URLs, use the versioned snapshot commit or
  `release` for the current published tree.
