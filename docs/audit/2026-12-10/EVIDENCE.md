# Этап 1 — независимый архитектурный baseline

UTC 2026-12-10. Репозиторий SpeedeMiner/Geoip-ru-server. Ветка `audit/geoip-architecture-20261210`. Статус: частично выполнен, baseline зафиксирован; локальная Git/Python проверка недоступна. Контекст от 25 ноября — исторический, не актуальный источник.

## 1. SHA, версия, snapshots

| Ref | SHA |
|---|---|
| main | 6340b66b305b9af2607fba1fde25c4e5cb9aef9f |
| release | ead523e196c5536362625d7cb1bc2e3698117bd3 |
| cdn | 7afb934290911928942c69ff7d60738f195179af |
| snapshot geoip-v41-snapshot-48360861968.1 | ead523e196c5536362625d7cb1bc2e3698117bd3 |
| rolling Git tag latest-geoip-client-v41 | 4338b53b5de528519031c9eca213560f3e99151c |

Открытых PR 0. Latest snapshot published 2026-12-09 17:29:13 UTC, GitHub immutable=false (F-003); create-only по коду, но не серверно immutable. Rolling assets актуальны; published_at 2026-11-12 не является датой данных; rolling tag отдельно (F-007). Release manifest schema=3, source_commit=6340b66b305b9af2607fba1fde25c4e5cb9aef9f, run 48360861968 attempt 1; overlay manifest schema=2, source_profile=v42-authoritative-core, pipeline_contract=v42-normalized-v1. Generated_at 2026-12-09T17:27:18.311513+00:00; ASN stats 17:25:27.766646 UTC. RIR AFRINIC/APNIC/ARIN 2026-12-09, LACNIC/RIPE 2026-12-08 (build log). ipverse master archive SHA-256 4f58b14714ad947898947aa878057f4d6e3a98742065828d88fa1d407a6c1af5; snapshot_tag sidecar содержит тег выпуска, не upstream commit. RIS timestamp отдельно не извлечён. [Snapshot](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-48360861968.1), [rolling](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/latest-geoip-client-v41), [release manifest](https://github.com/SpeedeMiner/Geoip-ru-server/blob/ead523e196c5536362625d7cb1bc2e3698117bd3/geoip_RU_v41_release_manifest.json), [overlay manifest](https://github.com/SpeedeMiner/Geoip-ru-server/blob/ead523e196c5536362625d7cb1bc2e3698117bd3/geoip_RU_v41_manifest.json).

## 2. Активный production pipeline, политика

[README](https://github.com/SpeedeMiner/Geoip-ru-server/blob/6340b66b305b9af2607fba1fde25c4e5cb9aef9f/README.md) L26–47,116; [policy](https://github.com/SpeedeMiner/Geoip-ru-server/blob/6340b66b305b9af2607fba1fde25c4e5cb9aef9f/docs/GEOIP_RU_V41_POLICY.md) L1–38,91,250–252; [automation](https://github.com/SpeedeMiner/Geoip-ru-server/blob/6340b66b305b9af2607fba1fde25c4e5cb9aef9f/docs/V42_QUALITY_AUTOMATION.md) L3–48,52–68,127–168. v42 — актуальная архитектура, v41 — имя совместимости публикации.

| Этап | Файл и строки |
|---|---|
| Триггеры и режим | [.github/workflows/geoip-v41.yml](https://github.com/SpeedeMiner/Geoip-ru-server/blob/6340b66b305b9af2607fba1fde25c4e5cb9aef9f/.github/workflows/geoip-v41.yml) L4–30,42–45: cron 03:45 UTC, push main, PR, manual, default v42, legacy fallback; Go default, Python rollback |
| Входы | workflow L223–233 validate_v41_service_inventory.py → download_v41_build_inputs.sh, RIR/IANA, ipverse, Telegram, blocks, advisory, provenance |
| ASN/BGP | L237–306 extract_ru_asn_prefixes_v41.py / Go extractor, build_company_asn_prefix_classes_v41.py, build_company_asn_prefixes.py, v41_riswhois.py, Go geoip-v37-builder |
| Block | L306–328 prepare_blocked_sources_v41.py: exact/hard, resolver-only, review |
| Нормализация | L341–451, L382–385 Go extract, v42_reports.py, normalized manifest; Python policy L451 |
| Policy | build_v42_policy.py → build_v41_overlay.py, imports L23–27,866–867,924,934,1091–1107,1131: v42_shared_infra, v42_service_overlay, corporate priority, Global Guard, IPv6 guard |
| Validation | L529–688 validate_v41_base_artifacts.py, validate_v41_overlay.py, validate_v41_release_gate.py, validate_v41_telegram.py, validate_v41_publication_bounds.py; L1142 compile and verify SRS/MRS |
| Promotion | L1734–1864 independent bounds, IPv6 gate, snapshot tag, publish snapshot, verify/promote release, rolling assets, readback, jsDelivr purge |
| Maintenance | v42-production-health 04:30 daily, v42-daily-maintenance 05:15 daily, v42-quality-audit Sun 03:17, v42-asn-auto-admission Sun 04:45; persistent state v42-maintenance-state; corrective/admission PR, not direct policy mutation before merge |
| Legacy | geoip-v38-legacy.yml, geoip-v39.yml manual only; v41 sole publisher |

Authoritative Core: RIR RU/BY/KZ + selected regional origin + overrides + reviewed operators. CORE_CORPORATE, LOCAL_CLOUD, BYOIP protected by class; ordinary SHARED_INFRA classification-only-v1. Verified Service Overlay six ASNs. Hydra DIRECT/WHITELIST, W1ZARDZ advisory-only; HXEHEX, Kyoresuas, Escapingworm and others retired in production v42. PRIVATE, confirmed exact IP and Telegram highest priority; external subnet/resolver-only class exceptions. Global Guard, whole-CIDR IPv6 guard. Client domain PROXY → DIRECT → PRIVATE/RU → default PROXY. Registration/origin ≠ measured reachability.

### Wrapper (imports/calls)
```text
2: import os
3: from pathlib import Path
5: import build_v41_overlay as policy
6: from v42_legacy_compat import run
15: def main(*, observe=None):
19:         return policy.main(observe=observe)
25:         from v42_normalized_inputs import NormalizedInputs
26:         from v42_sources import EXTRACT_RETIRED
37:     raise SystemExit(main())
```
### Статическая карта вызовов workflow (включает legacy; не означает выполнение всех ветвей)
```text
226: python3 .github/scripts/validate_v41_service_inventory.py \
233: run: bash .github/scripts/download_v41_build_inputs.sh
248: python3 .github/scripts/extract_ru_asn_prefixes_v41.py --self-test "$COMPANY_ASN_REGISTRY" "$BY_KZ_ASN_REGISTRY"
249: python3 .github/scripts/extract_ru_asn_prefixes_v41.py "$IPVERSE_BGP_ARCHIVE" "$RU_ASN_REGISTRY" "$BY_KZ_ASN_REGISTRY" \
252: python3 .github/scripts/build_company_asn_prefix_classes_v41.py \
260: python3 .github/scripts/build_company_asn_prefixes.py \
273: timeout 600 python3 .github/scripts/v41_riswhois.py \
310: python3 .github/scripts/prepare_blocked_sources_v41.py \
383: /usr/bin/time -f "extract wall=%e s peak=%M KiB" /tmp/geoip-direct-ru-by-kz-v37-builder extract . "$NORMALIZED_DIR"
384: python3 .github/scripts/v42_reports.py
451: /usr/bin/time -f "policy wall=%e s peak=%M KiB" python3 .github/scripts/build_v42_policy.py \
542: python3 .github/scripts/validate_v41_base_artifacts.py --mode "$V42_PIPELINE_MODE" "${normalized_args[@]}" "$OUTPUT_FILE" "$ASN_MANIFEST" "$COMPANY_ASN_MANIFEST" "$ASN_STATS" "$RIR_STATS" "$SOURCE_COUNTS" "$QUALITY_REPORT" "$PROVENANCE_FILE" "$CATEGORY_AUDIT" "$BY_KZ_ASN_REGISTRY" "$BLOCKED_IP_INPUT" "$BLOCKED_REVIEW_INPUT" "$BLOCKED_STATS_INPUT" "$BLOCKED_CHECKSUMS_INPUT" "$INPUT_PROVENANCE"
606: python3 .github/scripts/validate_v41_overlay.py \
637: python3 .github/scripts/validate_v41_release_gate.py \
682: python3 .github/scripts/validate_v41_telegram.py \
688: python3 .github/scripts/validate_v41_publication_bounds.py \
697: python3 .github/scripts/audit_v41_direct_provenance.py \
706: python3 .github/scripts/audit_v41_prefix_candidates.py \
735: python3 .github/scripts/report_v41_pr_delta.py \
764: python3 .github/scripts/validate_v41_priority_loss.py --report-only \
778: python3 .github/scripts/validate_v41_source_health.py --report-only \
979: python3 .github/scripts/v41_corporate_review_report.py "${options[@]}" \
1004: python3 .github/scripts/v41_global_infrastructure_shadow.py \
1030: python3 .github/scripts/verify_v41_snapshot_replay.py \
1094: if ! python3 .github/scripts/check_v41_bgp_observations.py \
1114: python3 .github/scripts/verify_v41_ipverse_archive.py \
1121: python3 .github/scripts/bundle_v41_registry_inputs.py create \
1129: python3 .github/scripts/bundle_v41_registry_inputs.py \
1138: python3 .github/scripts/bundle_v41_registry_inputs.py --block-inputs create \
1151: python3 .github/scripts/build_v41_srs.py --sing-box "$compiler_dir/sing-box" \
1158: python3 .github/scripts/build_v41_mrs.py --mihomo "$compiler_dir/mihomo" \
1161: python3 .github/scripts/validate_v41_routing_matrix.py --dat "$V41_OUTPUT_FILE" \
1227: python3 .github/scripts/v41_release_manifest.py create . \
1234: python3 .github/scripts/v41_ipv6_evidence.py . "$RUNNER_TEMP/v41-riswhois/riswhoisdump.IPv6.gz" "$RUNNER_TEMP/evidence/current"
1262: python3 .github/scripts/download_v41_upstream_sources.py --profile reference \
1298: python3 .github/scripts/verify_v41_snapshot_replay.py \
1353: /usr/bin/env -i PATH=/usr/bin:/bin /bin/bash .github/scripts/replay_v41_offline.sh \
1383: python3 .github/scripts/verify_v41_snapshot_replay.py \
1389: python3 .github/scripts/v41_ipv6_evidence.py "$restore" "$restore/ris/riswhoisdump.IPv6.gz" "$RUNNER_TEMP/evidence/post70" || echo "::warning::Pinned diagnostic unavailable"
1408: python3 .github/scripts/verify_v41_snapshot_replay.py \
1415: /usr/bin/env -i PATH=/usr/bin:/bin /bin/bash .github/scripts/replay_v41_offline.sh \
1418: python3 .github/scripts/audit_v42_shared_infra.py "$old_restore" "$restore" "$RUNNER_TEMP/evidence/shared-infra-ab"
1593: python3 .github/scripts/audit_v41_block_feed_delta.py \
1632: tag="$(python3 .github/scripts/verify_v41_ipverse_archive.py \
1642: python3 .github/scripts/audit_v41_asn_regressions.py \
1658: python3 .github/scripts/audit_v41_direct_provenance.py \
```

## 3. Метрики release

[Categories](https://github.com/SpeedeMiner/Geoip-ru-server/blob/ead523e196c5536362625d7cb1bc2e3698117bd3/geoip_RU_categories.txt), [quality](https://github.com/SpeedeMiner/Geoip-ru-server/blob/ead523e196c5536362625d7cb1bc2e3698117bd3/geoip_RU_quality_report.txt), [ASN stats](https://github.com/SpeedeMiner/Geoip-ru-server/blob/ead523e196c5536362625d7cb1bc2e3698117bd3/geoip_RU_BY_KZ_asn_stats.txt), [source metrics](https://github.com/SpeedeMiner/Geoip-ru-server/blob/ead523e196c5536362625d7cb1bc2e3698117bd3/geoip_RU_v41_source_metrics.tsv), [input provenance](https://github.com/SpeedeMiner/Geoip-ru-server/blob/ead523e196c5536362625d7cb1bc2e3698117bd3/geoip_RU_input_provenance.tsv). IPv6 exact decimal strings, not rounded JS Numbers.

| Category | CIDR total | IPv4 CIDR | IPv6 CIDR | IPv4 addresses | IPv6 addresses |
|---|---:|---:|---:|---:|---:|
| RU | 14574 | 12011 | 2563 | 51975612 | 931513693994634398525207382851584 |
| PRIVATE | 151 | не измерено | не измерено | 592708862 | 4325545831231176725068219651071148031 |

RU /24–/32 IPv4 3577 (29.78%). Virtual base label v37: 15255 CIDR, 49235712 IPv4, 213384486194887355200742107381760 IPv6; gross additions reported 2740420 IPv4 and 718129212635450321782981974294528 IPv6 (не смешивать с net). RIR RU 13708, BY 143, KZ 793 records total 14644. Corporate ASN 275, observed 269; selected 5350; RU ASN 5786, BY/KZ 387, active BY/KZ 338; unique selected+static 23802; origin RU 21590, BY/KZ 2163, company 5299; core 604, shared 4695; global unique 521488; MOAS selected 102. ipverse observed up to 90 days, not live RIB. 

Blocked approved union 200596 CIDR, exact/legacy hard 826, resolver-only 128327, effective 420; exempted IPv4 199594 (DIRECT intersection after PRIVATE 11764, CORE 67, SHARED resolver-only 474). Effective blocked space IPv4 388746, IPv6 79232998217542796110242775040. ipsum 14891 unique /24, 11518 company-adjusted, review-only, potential additional affected 0/0. Telegram 14 input CIDR; reviewed unreachable effective 0; reviewed CDN 0. IPv6 guard applied, removed 0, regional-unobserved retained 1194 CIDR, overbroad RIS ignored 2. PRE_PUBLICATION_V41_HARD_POLICY_GATE PASS hard_direct=0, unprotected=0 both families. Protected eligible missing 0/0 CORE (594176 IPv4), LOCAL_CLOUD (1088256), overlay (17408), BYOIP empty. GLOBAL_INFRASTRUCTURE_GUARD_GATE PASS. Reported checks, not independent replay.

### Previous production delta
Previous snapshot geoip-v41-snapshot-48126430866.1 SHA eed3437780591f85bbb0ffc026b82e8a50932bb3 same source main. RU 14566 CIDR, 51965372 IPv4, 931672150319662927200394470752256 IPv6. Publish job 148511168484 17:28:57Z IPv4 added 11264, removed 1024, net +10240; IPv6 added 1208925819614629174706176, removed 158457533954348289816262606848, net -158456325028528675187087900672; CIDR +8; needs_review=false, PRIVATE unchanged; limits IPv4 259826, IPv6 9316721503196629272003944707522. Block feed unique counts ip.lst 38579→38866 (+287), ipresolve 154157→154157, subnet 68→68 all ok. Source-health 22 required, 0 advisory checked by gate, min 50% previous bytes + structural check, needs_review=false. No unavailable production input confirmed in inspected provenance.

### Source contribution (published aggregate TSV)
Rows overlap; new_after_policy is not exclusive marginal contribution, do not sum. Exact pairwise and unique-only not measured. Hydra valid raw 36747/6710, admitted 0/0; W1ZARDZ raw valid 1040, advisory filtered 1033, gaming excluded IPv4 262, admitted 0. F-001/F-002.
```tsv
admission_exclusions_sha256	admitted_input_cidrs	admitted_rows	advisory_filtered_cidrs	excluded_ipv4_addresses	input_sha256	invalid_rows	ipv4_addresses	ipv4_already_in_v37	ipv4_direct_overlap	ipv4_new_after_policy	ipv6_addresses	ipv6_already_in_v37	ipv6_direct_overlap	ipv6_new_after_policy	protection	raw_rows	role	source_id	status	unique_cidrs	valid_rows
							45302848	42867968		2395194	853842307570673058687879980515328	177471655853864793929138084773888		676370651716808264758741895741440				rir-RU		13708	
							1794560	1705472		88064	12597285093322947365148536340480	4644773996989319469375833505792		7952511096333627895772702834688				rir-BY		143	
							3387392	3175680		207499	43971637448971625052191940673536	10324068130226563635568856530944		33647569318745061416623084142592				rir-KZ		793	
							25019392	25015040		4352	31770356559602382921914382286848	31770349306047465234139334049792		7253554917687775048237056				corporate-company-asn-origins		5299	
					9df770faf3f574b7aa309e331ebc9279e7753667951301572df3ecdbc83a5d90		256	256		0	1208925819614629174706176	1208925819614629174706176		0				static-override		2	2
						0	49225472	49225472		0	213384452344964405991125215608832	213384452344964405991125215608832		0		23802		rir-rukzby-selected-origin-protected		23752	23802
						0	0	0		0	0	0		0				verified-service-exact-hosts		0	0
						0	17408	768		16640	158480503544920967770582024192	0		158480503544920967770582024192				verified-service-resolver-protected		54	54
							0	0		0	0	0		0				reviewed-reachable-cdn		0	
					a3b23016214e4a255a91439ec0a7cc00654155607dc28cfbe981fc813cd1b296		33536	0		33535	18446744073709551616	0		18446744073709551616	resolver_only_no_hard_override			reviewed-operator-prefixes		121	121
					ad7b4976e8029f6aa5d797616224d4bbacb4827734eb05dd9d802958b0924b86		17408	768		16640	158480503544920967770582024192	0		158480503544920967770582024192				verified-service-overlay		54	6
55814154a37db3c194bf23cd7347840079bd7838cd77fd9c8b47a2d0ff702e50	0		1033	262		0	0	0		0	0	0		0		1040	advisory-only	w1zardz-service-direct		0	1040
		0					0	0		0	0	0		0			advisory-only	hydra-direct		0	36747
		0					0	0		0	0	0		0			advisory-only	hydra-whitelist		0	6710
							0	0	0	0	0	0	0	0			diagnostic-only	hxehex-mobile-hosts	RETIRED	0
```
### Source versions and SHA-256 (published provenance)
```tsv
SOURCE	LOCAL_FILE	FETCH_URL	SHA256	BYTES	STATUS
ROLLING hydra-geoip.dat	hydra-geoip.dat	https://github.com/hydraponique/roscomvpn-geoip/releases/download/202612091629/geoip.dat	b30d28237d5e35de422292f44b5eb1955062f6797028b2cfd71c450fd87bc537	436152	downloaded
ROLLING loyalsoldier-by.dat	loyalsoldier-by.dat	https://raw.githubusercontent.com/Loyalsoldier/geoip/f056ef9baa0cfd2709f941d1eeabb72a136ca9a3/dat/by.dat	c1e4ab56f25a4c1e80a6e1b3a12a20987dbed7f7e61ae05f7e8757ad6181e4d4	12095	downloaded
ROLLING loyalsoldier-private.dat	loyalsoldier-private.dat	https://raw.githubusercontent.com/Loyalsoldier/geoip/f056ef9baa0cfd2709f941d1eeabb72a136ca9a3/dat/private.dat	4acc277c0425871bf1171a06302a60fec1d7ced5db204bb5b4090a5b6e0efe99	436	downloaded
ROLLING loyalsoldier-ru.dat	loyalsoldier-ru.dat	https://raw.githubusercontent.com/Loyalsoldier/geoip/f056ef9baa0cfd2709f941d1eeabb72a136ca9a3/dat/ru.dat	61b0f9974a26a4cafef2682e4ccaf1c6d74b305e85a3090f8eb0c14c747f1e79	401002	downloaded
ROLLING v2fly-geoip.dat	v2fly-geoip.dat	https://github.com/v2fly/geoip/releases/download/202612050636/geoip.dat	abfb82e23d03573848fd58c2504813a95ad409abec6e2b234f287a69bae54579	23429025	downloaded
ROLLING v2fly-geoip.dat.sha256sum	v2fly-geoip.dat.sha256sum	https://github.com/v2fly/geoip/releases/download/202612050636/geoip.dat.sha256sum	d2c1b12463e0cbf14927fc827e0ce2d1afdbd74804e5f8534f6c2242d25d6e8f	76	downloaded
ROLLING w1zardz-ru-ipv4.txt	w1zardz-ru-ipv4.txt	https://raw.githubusercontent.com/w1zardz/amnezia-vpn-russia-split-tunneling/66c21d08ce0891be5c7906cf8e82a09e482d1f6f/dist/ru-direct-ipv4.txt	f980ccd6d762e5196b4189ef30552aa14a6c26b8146cd915e27b4c1de399b4d8	17156	downloaded
TELEGRAM OFFICIAL CIDRS	telegram-official-cidrs.txt	https://core.telegram.org/resources/cidr.txt	3ecd072cedf72eceee6961b18a51e37f905d5ce4a656a5d24cf5fea63e6ec651	227	downloaded
AFRINIC DELEGATED STATS	delegated-afrinic-latest	https://ftp.apnic.net/pub/stats/afrinic/delegated-afrinic-latest	1213ca21851a6c8c4349e4f10f40f917b411e2c26f3f4b5d96523c82154be736	495954	downloaded
APNIC DELEGATED STATS	delegated-apnic-latest	https://ftp.apnic.net/pub/stats/apnic/delegated-apnic-latest	f81d5b707c04868bdc430553724537d4c81a3f866e195c783703053fef52da48	4370631	downloaded
ARIN DELEGATED STATS	delegated-arin-extended-latest	https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest	f0af429b1361465c145f8f818d3e6f2542ed9eb2a9f734bdb220fc57f8e4dc04	12953181	downloaded
LACNIC DELEGATED STATS	delegated-lacnic-latest	https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest	428536b1bdf5ffd21994cf272a365462590d6afc5968c247c882f982c86b86bf	4596775	downloaded
RIPE NCC DELEGATED STATS	delegated-ripencc-latest	https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest	7fb5a9eac4466d6bbb3bb33610f476bdc063ab6d02518c8b9be826453a30f75a	8330764	downloaded
IANA IPV4 SPECIAL REGISTRY	iana-ipv4-special-registry.csv	https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv	eb6a86019369dfaa928ce6122a9ffa64a60478654ea3122efd146892695d955b	2478	downloaded
IANA IPV6 SPECIAL REGISTRY	iana-ipv6-special-registry.csv	https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv	bf56772aef97fbf9b4a27c98b8511f2bb1ba96da4b9ccc12ab203a2496faba66	2300	downloaded
IPVERSE ASN/BGP ARCHIVE	as-ip-blocks.tar.gz	https://codeload.github.com/ipverse/as-ip-blocks/tar.gz/refs/heads/master	4f58b14714ad947898947aa878057f4d6e3a98742065828d88fa1d407a6c1af5	16316156	downloaded
ANTIFILTER EXACT BLOCKED IP LIST	antifilter-ip.lst	https://antifilter.download/list/ip.lst	c938897f2d1ac8baa5bfa51f8be5d7f088b9e1b26c7649ee681b2c8f32fe0c3d	548063	downloaded
ANTIFILTER IPRESOLVE LIST	antifilter-ipresolve.lst	https://antifilter.download/list/ipresolve.lst	8d8d11605a299da96006df6303a90b08b4ae25d35c1d1a199708cb83f84cdf44	2622450	downloaded
PINNED V38 APPROVED BLOCKED BASELINE	geoip_RU_v38_approved_blocked_baseline.txt	https://raw.githubusercontent.com/SpeedeMiner/Geoip-ru-server/3033248ea54cb298bafded25ddcd2805d5f0e7ac/geoip_RU_v38_blocked_ip_exclusions.txt	df909b12b985b23080075821cedc5e2f73b7b1f89abcd9950293b400ce1e4a5d	3290594	downloaded
PINNED V38 EXACT IP SOURCE	geoip_RU_v38_pinned_antifilter-ip.lst	https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v38/antifilter-ip.lst	c9c0656d0188f4afa740d71332b618d42b5606ab27e7561790f47b588781d1cb	716286	downloaded
PINNED V38 RESOLVER SOURCE (alias)	geoip_RU_v38_pinned_antifilter-ipresolve.lst	https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v38/antifilter-ipresolve.lst	8d8d11605a299da96006df6303a90b08b4ae25d35c1d1a199708cb83f84cdf44	2622450	downloaded
PINNED V38 SUBNET SOURCE	geoip_RU_v38_pinned_antifilter-subnet.lst	https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v38/antifilter-subnet.lst	2554552742bc0da516a321db66b36fa6cece28c4b3c64b66ff6d12320b33bdb6	1109	downloaded
ANTIFILTER SUBNET LIST	antifilter-subnet.lst	https://antifilter.download/list/subnet.lst	9e8267298be21d6c85011fe3ec4e62f687214e76912b59fb16ca660c19d1d25e	1079	downloaded
ANTIFILTER IPSUM IPV4 /24 SUMMARY	antifilter-ipsum.lst	https://antifilter.download/list/ipsum.lst	fced88ad897c4ce8687279d382dc72c9228578813f13b812fcdf6fe8a5bf0dfa	232724	downloaded
ANTIFILTER COMMUNITY CANDIDATES	antifilter-community.lst	https://community.antifilter.download/list/community.lst	b343b28a44805e46ff81457f30f8e7d700e56e099779b549ffd523fc2d57a1fc	14996	downloaded
RE-FILTER CANDIDATES	refilter-ipsum.lst	https://raw.githubusercontent.com/1andrevich/Re-filter-lists/refs/heads/main/ipsum.lst	5812c97fd18e82e9df9ed259f3204d02542ede8d7db3467895f665451f550eab	471886	downloaded
```
Release manifest SHA-256 per API asset metadata fc062ce3fb217ecf433b33b1a82e9ebf3829fbe91eb14978cab3eb8826f9212b. Normalized manifest b8771e685e8eb3089f841ac88c1d3c77780c91c6c127e2cd2af4e12d15f72a36. Hashes declared/verified by workflow, not locally recomputed.

## 4. Publication parity

| File | bytes | release blob SHA | CDN same blob | manifest SHA-256 | rolling and snapshot digests match |
|---|---:|---|---|---|---|
| geoip_RU.dat | 179587 | 2f10e4b507c7bd6d8baf01011f84453a771a6747 | true | baa02358f1e1c13dd9d4feae8342e733312acc0581a877a1c941aadaea703c1c | true |
| geoip_RU.srs | 64680 | b2b5d7f8c85989fb65e0d53f17a91b60d4413edc | true | 19410e26509bf80ce95d475aa93ee68eac6352f1429f0ddf68e910bc3c6fdf79 | true |
| geoip_PRIVATE.srs | 228 | 3e84cd6fbacccda683d81fc7653c7132b49e4c18 | true | b9ea6381ea61e286298aea76c10cb85a252ff0d20c49d6de3527be1353c107c4 | true |
| geoip_RU.mrs | 75500 | a9d25d5969115533ef93cb908907b2f206d836f4 | true | 8b54496e143eb1f50fcbde1cde850bfe95b60adb2b22c1a7e0b7a06c682b7bcd | true |
| geoip_RU.mrs.sha256sum | 79 | ffc3d45ff019252cf0fecb58cdc6395aa5dffa98 | true | cb8b9de4111dc4fe9c243b32e35c3aea314953e5ddd1c52a9883576b854ec82e | true |

Publish log 2026-12-09 17:29:46Z purge confirmed 5/5 failed=0; 17:29:49Z CDN status verified. Health run 48370887370 job 148542498400 HEALTHY 18:12:14Z. Git tree/asset digest parity independent of README; no direct CDN download or binary decoding. Snapshot tag points to release; source_commit matches main; rolling tag differs but actual assets match.

## 5. Actions: 30 recent runs

GET actions/runs?per_page=30. Duration = updated_at−created_at includes queue/finalization.
| ID | workflow | event | conclusion | head SHA | created UTC | updated UTC | seconds |
|---|---|---|---|---|---|---|---:|
| 48379303653 | GeoIP v42 Daily Due Maintenance Cycle | schedule | success | 6340b66b305b9af2607fba1fde25c4e5cb9aef9f | 2026-12-09T18:53:33Z | 2026-12-09T18:54:06Z | 33 |
| 48370887370 | GeoIP v42 Production Health Monitor | schedule | success | 6340b66b305b9af2607fba1fde25c4e5cb9aef9f | 2026-12-09T18:12:00Z | 2026-12-09T18:12:21Z | 21 |
| 48360861968 | Build Unified GeoIP DIRECT RU+BY+KZ CLIENT v41 | schedule | success | 6340b66b305b9af2607fba1fde25c4e5cb9aef9f | 2026-12-09T17:22:38Z | 2026-12-09T17:29:57Z | 439 |
| 48126826068 | GeoIP v42 Daily Due Maintenance Cycle | workflow_dispatch | success | 6340b66b305b9af2607fba1fde25c4e5cb9aef9f | 2026-12-08T18:09:31Z | 2026-12-08T18:09:55Z | 24 |
| 48126528663 | GeoIP v42 Daily Due Maintenance Cycle | workflow_dispatch | success | 6340b66b305b9af2607fba1fde25c4e5cb9aef9f | 2026-12-08T18:08:00Z | 2026-12-08T18:08:30Z | 30 |
| 48126430866 | Build Unified GeoIP DIRECT RU+BY+KZ CLIENT v41 | push | success | 6340b66b305b9af2607fba1fde25c4e5cb9aef9f | 2026-12-08T18:07:30Z | 2026-12-08T18:12:36Z | 306 |
| 48123519550 | GeoIP v41 workflow syntax and source lint | pull_request | success | 1fc1ad39d9f0bf1fd40dc5cb00ae5398a0743fa3 | 2026-12-08T17:52:45Z | 2026-12-08T17:53:19Z | 34 |
| 48123519524 | Build Unified GeoIP DIRECT RU+BY+KZ CLIENT v41 | pull_request | success | 1fc1ad39d9f0bf1fd40dc5cb00ae5398a0743fa3 | 2026-12-08T17:52:45Z | 2026-12-08T18:02:52Z | 607 |
| 48123519448 | Corporate CDN ASN evidence | pull_request | success | 1fc1ad39d9f0bf1fd40dc5cb00ae5398a0743fa3 | 2026-12-08T17:52:45Z | 2026-12-08T17:52:57Z | 12 |
| 48122305180 | GeoIP v42 Automated ASN Research & Admission | workflow_dispatch | success | be4992f18cbe271bbee56e4d08ae069defff92c1 | 2026-12-08T17:46:33Z | 2026-12-08T17:47:02Z | 29 |
| 48122089484 | GeoIP v42 Automated ASN Research & Admission | workflow_dispatch | success | be4992f18cbe271bbee56e4d08ae069defff92c1 | 2026-12-08T17:45:27Z | 2026-12-08T17:45:55Z | 28 |
| 48120865780 | GeoIP v42 Daily Due Maintenance Cycle | workflow_dispatch | failure | be4992f18cbe271bbee56e4d08ae069defff92c1 | 2026-12-08T17:39:16Z | 2026-12-08T17:39:37Z | 21 |
| 48118929411 | GeoIP v42 Weekly Quality & ASN Audit | workflow_dispatch | success | be4992f18cbe271bbee56e4d08ae069defff92c1 | 2026-12-08T17:29:42Z | 2026-12-08T17:38:42Z | 540 |
| 48118700693 | GeoIP v42 Production Health Monitor | workflow_dispatch | success | be4992f18cbe271bbee56e4d08ae069defff92c1 | 2026-12-08T17:28:30Z | 2026-12-08T17:28:56Z | 26 |
| 48114674711 | Build Unified GeoIP DIRECT RU+BY+KZ CLIENT v41 | push | success | be4992f18cbe271bbee56e4d08ae069defff92c1 | 2026-12-08T17:08:43Z | 2026-12-08T17:13:05Z | 262 |
| 48112342761 | Corporate CDN ASN evidence | pull_request | success | 0586e6e778d1282d802c9cbe95e950ba9bab60dd | 2026-12-08T16:57:27Z | 2026-12-08T16:57:44Z | 17 |
| 48112342754 | Build Unified GeoIP DIRECT RU+BY+KZ CLIENT v41 | pull_request | success | 0586e6e778d1282d802c9cbe95e950ba9bab60dd | 2026-12-08T16:57:27Z | 2026-12-08T17:06:35Z | 548 |
| 48112342328 | GeoIP v41 workflow syntax and source lint | pull_request | success | 0586e6e778d1282d802c9cbe95e950ba9bab60dd | 2026-12-08T16:57:27Z | 2026-12-08T16:57:57Z | 30 |
| 48109396364 | Build Unified GeoIP DIRECT RU+BY+KZ CLIENT v41 | push | success | 1e5577f82335e40490906cc8aa7d73518bce4261 | 2026-12-08T16:43:06Z | 2026-12-08T16:49:21Z | 375 |
| 48107363832 | Build Unified GeoIP DIRECT RU+BY+KZ CLIENT v41 | pull_request | success | a5f26d3313aff9033d9bb5608f1b9bd95889e353 | 2026-12-08T16:33:16Z | 2026-12-08T16:41:23Z | 487 |
| 48107363692 | Corporate CDN ASN evidence | pull_request | success | a5f26d3313aff9033d9bb5608f1b9bd95889e353 | 2026-12-08T16:33:16Z | 2026-12-08T16:33:29Z | 13 |
| 48107363601 | GeoIP v41 workflow syntax and source lint | pull_request | success | a5f26d3313aff9033d9bb5608f1b9bd95889e353 | 2026-12-08T16:33:16Z | 2026-12-08T16:33:42Z | 26 |
| 48103128487 | Build Unified GeoIP DIRECT RU+BY+KZ CLIENT v41 | push | success | 2a8dad98c9afc55760db6067794f5e6590b128c5 | 2026-12-08T16:12:59Z | 2026-12-08T16:18:17Z | 318 |
| 48100611561 | GeoIP v41 workflow syntax and source lint | pull_request | success | eceb2a096e137e089eaf75b4770f89168b364f05 | 2026-12-08T16:00:56Z | 2026-12-08T16:01:32Z | 36 |
| 48100611555 | Build Unified GeoIP DIRECT RU+BY+KZ CLIENT v41 | pull_request | success | eceb2a096e137e089eaf75b4770f89168b364f05 | 2026-12-08T16:00:56Z | 2026-12-08T16:11:06Z | 610 |
| 48100611509 | Corporate CDN ASN evidence | pull_request | success | eceb2a096e137e089eaf75b4770f89168b364f05 | 2026-12-08T16:00:56Z | 2026-12-08T16:01:09Z | 13 |
| 48087012067 | Build Unified GeoIP DIRECT RU+BY+KZ CLIENT v41 | schedule | success | 4102e86a5a11b1036e3727b2846a98315abb18a9 | 2026-12-08T14:54:27Z | 2026-12-08T15:01:58Z | 451 |
| 48084002784 | GeoIP v42 Weekly Quality & ASN Audit | workflow_dispatch | success | 4102e86a5a11b1036e3727b2846a98315abb18a9 | 2026-12-08T14:39:25Z | 2026-12-08T14:44:57Z | 332 |
| 48083993734 | GeoIP v42 Production Health Monitor | workflow_dispatch | success | 4102e86a5a11b1036e3727b2846a98315abb18a9 | 2026-12-08T14:39:23Z | 2026-12-08T14:39:40Z | 17 |
| 48083900643 | Build Unified GeoIP DIRECT RU+BY+KZ CLIENT v41 | push | success | 4102e86a5a11b1036e3727b2846a98315abb18a9 | 2026-12-08T14:38:54Z | 2026-12-08T14:44:39Z | 345 |

Latest production/scheduled production [48360861968](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48360861968) total 439s. Jobs changes 5s, build 357s, publish 70s, publish-preflight skipped. Download 117s, extract ASN/RIS 31s, build selected pipeline 101s (policy wall 46.34s peak 933500 KiB), hard gate 40s, compile 5s, independent bounds 5s, CDN purge/readback 19s. Jobs 148506783602 and 148511168484. Latest failed in window [48120865780](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48120865780) total 21s, old main SHA be4992f18cbe271bbee56e4d08ae069defff92c1; job 147670764530 TypeError: run_due_findings_recheck() got an unexpected keyword argument 'hard_nets', exit 1 at due findings/BGP; current signature accepts hard_nets, later daily success (F-005). Latest schedule any workflow 48379303653 daily success; health 48370887370 success. Node20 warning F-006. Schedule lag F-004. No production publication failure in window; no blocking reason observed. Older runs not enumerated. Existing logs filtered 4 jobs only, not 30 full logs; no new workflows.

## 6. Проверенные гипотезы и находки

H1 outdated main → refuted by manifest/run/snapshot. H2 legacy v41 active → refuted, v42-authoritative-core; F-001/F-002 reporting not routing. H3 CDN drift → not detected by Git blob, asset digest and logs; direct CDN not measured. H4 server immutable → API false, create-only script (F-003). H5 last failure persists → historical failure, current signature and later successes (F-005), no local tests. H6 actual schedule equals cron → refuted for two runs, cause unknown (F-004). H7 rolling Git tag = release SHA → refuted, asset parity correct (F-007). No confirmed P0 or mass wrong routing, not evidence of absence. Registry [FINDINGS.tsv](FINDINGS.tsv) IDs F-001…F-007.

## 7. Команды, прочитанные/непрочитанные файлы, ограничения

- Local read-only `git ls-remote https://github.com/SpeedeMiner/Geoip-ru-server.git refs/heads/main refs/heads/release refs/heads/cdn refs/heads/audit/geoip-architecture-20261210` → fatal Could not resolve host: github.com; `command -v gh` → absent; `ls /mnt/data` → context only. No local checkout, git status, Python, local tests, offline replay, direct CDN download.
- Alternative GitHub REST GET branches, git/trees recursive, pulls state open, releases list/tags, git/ref/tags, git/commits, actions/runs, jobs/steps, existing decoded job logs, pinned fetch_file. JS filtering before emitting selected aggregates; not local Python requested. No raw lists or archives to model.
- Branch created via API from main SHA; tree based on main, only two audit additions; create_commit parent main and non-force update_ref audit branch; pre-update tree comparison and post-update ref check substitute for git status/push. No temporary local audit files; no PR, production edits, merge, dispatch. Inspected trigger headers of 14 workflows; no push/create trigger for audit branch.
- Read/filtered README.md, docs/GEOIP_RU_V41_POLICY.md, docs/V42_QUALITY_AUTOMATION.md, geoip-v41.yml, all workflow trigger headers, build_v42_policy.py, build_v41_overlay.py, publish_v41_snapshot_release.sh, v42_findings.py signature; seven required aggregate files in release, ipverse snapshot tag, previous categories. Current passport, shared-infra classification and offline replay docs discovered but not fully read. Detailed transitive imports and policy review incomplete.
- Intentionally unread raw BGP/RIR/ASN-prefix dumps, normalized/manifest.json (potential large arrays), full prefix/blocked provenance TSV, all DAT/SRS/MRS/MMDB, archives, full Git history, full release diffs, vendor; no raw logs emitted to model. Tree paths/size only.
- Unmeasured: source-only unique contribution, pairwise overlaps/leave-one-out, PRIVATE CIDR by family, measured RF reachability and precision/recall, independent interval oracle, exact exclusion semantics across all classes, live CDN bytes, independent binary/replay, upstream RIS dates, all 30 run logs and full stage metrics, repository settings/tag protection, cause of schedule lag, transitive call graph, past deltas beyond previous. No invented values. Stage 1 partial due to network blocker; fill gaps before claiming full verification.

## 8. Main tree inventory
Tree ae3d13bb4a01acef90fcc097b4196da79626409d; truncated=false; 379 blobs, 5038914 bytes. Directory nodes omitted (no byte size). No file content.
```tsv
path	bytes	blob_sha
.gitattributes	137	fd9f9ee35e56f6a012e79d7a10960f84cd8ed0dc
.github/PROJECT_CHECKPOINTS.md	20540	5daba78eaec89f102d3c579cb31016725ce65db3
.github/audits/company_asn_legal_evidence_v37.tsv	40189	e3148deb5d05d524d6b58836319c154f0e2ccf72
.github/audits/company_asn_legal_evidence_v37_additions.tsv	3000	44320da8a8642a334746a1db2ea25c04e83ba2e6
.github/audits/priority_prefix_external_spot_checks_v37.tsv	13603	7a731f6e9a0e50a30edaf79b5fee57235bac136d
.github/audits/priority_prefix_rpki_invalid_assessment_v37.tsv	9455	fc915781057c6cbb45b5ca3be1edeb64b9baf98b
.github/data/geoip_RU_company_asn_policy.tsv	25797	a3e13f034cbb2a0112818fc4295a203cab043878
.github/data/geoip_RU_company_asns.tsv	23329	4c8464f29ae3ce5c354e8379b7f9edc840f469c0
.github/data/v41-audit-global-networks.json	2526	0e489b7b08aed06c8f2a2065f727264cf4e2df29
.github/data/v41-audit-priority-asns.tsv	5554	a24c308dd15e164dc01c076ad3dfeb73877a60de
.github/data/v41-coverage-candidates.tsv	343	2a034bee7ad6e910b5ebcb79665a540fb355d815
.github/data/v41-global-infrastructure-asns.tsv	3321	4de3603426a5eb0b627c19dd29e3924ebdefadde
.github/data/v41-legacy-retention.tsv	445	84bafdea7a89a24a5f6b180b1b490786a09b2379
.github/data/v41-priority-asns.txt	695	93d7435381d78bf2e750f93a6c088a8087e1b048
.github/data/v41-regional-admission-exclusions.tsv	720	897cf0a84afac1fabc013e241800dabcac43f7ae
.github/data/v41-reviewed-corporate-byoip.tsv	52	a9f81c001c37f137158c9cc58a9b31c483ffc69c
.github/data/v41-reviewed-ipv6-admission-exclusions.tsv	943	aed66aeb6f4e7cc66cd6004ad2b64239bb183bdc
.github/data/v41-reviewed-operator-prefixes.tsv	3365	7c495f96b8019384a484cbf63b5c5754a13d7625
.github/data/v41-reviewed-reachable-cdn.tsv	82	0d67a469d890c3f1dcb0cb6a8a4c90ccfabdf8d2
.github/data/v41-reviewed-rkn-ip-records.tsv	71420	7e1dc1e0f9f3708a1dd65958e048fc369630c9ec
.github/data/v41-reviewed-unreachable.tsv	44	940e0b905e1442b52a53beea15d078a5fb4c4894
.github/data/v41-routing-fixtures.tsv	5900	0199ce1337e92fb1adfd061656e9c20e8e37d1c1
.github/data/v41-service-inventory.tsv	3952	36e6211ad0222895436a702b118e5fc763cf1ac5
.github/data/v41-source-lock.json	4671	bfbfdef23c842610ec6101aa3984706c682681c7
.github/data/v41-static-overrides.tsv	260	56b9b4763031e45898a7e3c6f40e19f4be19265b
.github/data/v41-telegram-official-cidrs.txt	227	0512b4b0ab625b9d7e8c31f9f2b4b659e96f584e
.github/data/v41-temporary-release-retention.tsv	34	76bd8f4e5911d113d1ec1804be746d638d2343ad
.github/data/v41-upstream-sources.json	1649	a18d5ff821aae3ac62647247e7355b4394642222
.github/data/v41-w1zardz-gaming-exclusions.txt	577	495e27d6f0bcfdef0fe45d57d272df1a6f57fb72
.github/data/v42-asn-research-state.json	157810	20581756d45d548d500e2239113b9831c44054d4
.github/data/v42-dns-audit-domains.tsv	2924	2a9ac6db7002873f7e8dbfe04b3e10c8c71b8c31
.github/data/v42-legacy-source-health-458.tsv	8486	919d3f206dca3bb8d93c4aab539e5f85975e9d5f
.github/data/v42-verified-service-overlay.tsv	1161	4bc77616152ce19a90673aa188f67f0b06721d12
.github/reachability/EXACT_PROBE.md	5971	7f45d6eb8203d42a22fcd141453697dfd2a77c29
.github/scripts/audit_v41_asn_regressions.py	18480	643bab94b362ffa9eb324dc240aaac26c08e09e7
.github/scripts/audit_v41_block_feed_delta.py	18008	b234e6bb68dd77bc56383fb690c0b0ef7995b91b
.github/scripts/audit_v41_cdn_public.py	23464	c9e4fcb71bd2391c1de6b6a5c4763361867e1fab
.github/scripts/audit_v41_compaction.py	16601	282c0a0dac34ddd8a1e9732cef445b24bd7f9190
.github/scripts/audit_v41_direct_provenance.py	44392	cad7ae79f104195b752bc87f6caae4bb24dc7ac9
.github/scripts/audit_v41_prefix_candidates.py	5870	e3aec755e9d5b72688ff26605ce4ce9c4d471cc4
.github/scripts/audit_v42_core_and_loo.py	23076	208d9cbffcfdc6d3f01250283f3a03a591d70aec
.github/scripts/audit_v42_shared_infra.py	5259	83d509161bba37ece4d1680a18c59369aa2a3df0
.github/scripts/build_company_asn_prefix_classes_v41.py	11124	d4232303d9edbb5d24e1a1e73437d855bc090c8b
.github/scripts/build_company_asn_prefixes.py	9211	fd3d4d6e56887a4bc42a4e489e06f4ecb3226ea6
.github/scripts/build_company_prefix_review.py	22949	ae74ca6fe67b92395905dd8c2b5638a36a4ad57f
.github/scripts/build_priority_prefix_evidence.py	48241	66baba8ea693fd28f92fbd0206feccbe6f83b66f
.github/scripts/build_priority_prefix_triage.py	17445	30b89ef82400f0b96c95a9967429ab18f1c5da8a
.github/scripts/build_priority_prefix_worklist.py	12182	b3b6c741baccde550b1e45f3b1d12dbfe2526fdf
.github/scripts/build_priority_rpki_reconciliation.py	14042	a98c9fb0a242e216bd7856b6d46938046a2bc93e
.github/scripts/build_rir_rukzby_prefixes.py	7219	36aa7efd2becd0999324225c030745126b027b01
.github/scripts/build_selected_origin_prefix_review.py	14686	a623758ebfd24bdf57f1675945937c1810f18e36
.github/scripts/build_v38_overlay.py	36347	dd1ca8b6aedb289121910ccd5d3ab59e19a35579
.github/scripts/build_v39_overlay.py	43350	bbf8baad3b898a8180d19d5e59b1049aa64f2b19
.github/scripts/build_v41_iana_special_prefixes.py	4292	3b17e262c659bceac5463b0ecd5604f66e9ef07a
.github/scripts/build_v41_mrs.py	6049	5869ed307e188595d0ed02cb19f79968120629b4
.github/scripts/build_v41_overlay.py	88993	de9a47ddc5fb03a0bb0f897cd2dc0d5f92e24445
.github/scripts/build_v41_rir_legacy_inventory.py	9995	c982ec9c23b235a16a9e98962463a1441a6e5798
.github/scripts/build_v41_srs.py	4691	08a674c3beda3e4b35017b729ea40f71e38f823b
.github/scripts/build_v42_policy.py	1380	1ec5b8c5418c1d66940e2d3704f9d7972dc673bc
.github/scripts/bundle_v41_registry_inputs.py	11760	aa320ed6d0851da3750b1d7428694f3c16e67e7f
.github/scripts/check_v41_audit_timeout_artifact.py	6483	86cb2589df58fa66fb34be81b043cbec9956756a
.github/scripts/check_v41_bgp_observations.py	9757	59d0036383b6ed9bbec3a01432c8bd71dd0804d6
.github/scripts/check_v41_client_dns_local.py	14085	92d118c92af774b4934293d27aefc10d03b8aa0c
.github/scripts/deliver_v41_cdn.sh	2488	0176d6386175044c781e02af94514686838a049a
.github/scripts/download_v41_build_inputs.sh	17359	d619b04851259f899f78091f400348868d925654
.github/scripts/download_v41_locked_sources.py	2621	7793cd3efc16f147552ca4e84cdc618696e60903
.github/scripts/download_v41_upstream_sources.py	12007	ddf326dbfc86ff08fe56b71fec4b03ff8072ab23
.github/scripts/extract_ru_asn_prefixes_v41.py	32099	ba3145d849723e49e03ce8b5c2a2e9f7efed04da
.github/scripts/fetch_v41_audit_ipverse.sh	1848	30e4d66e16bb51836dedc2e8d461f05d6b22b31c
.github/scripts/geoip-v37-builder/advisory_test.go	871	ca007e4e57302e01f87c19b123732828dc364356
.github/scripts/geoip-v37-builder/bgp_index.go	39950	f7d2e2f83fa4d791adbb62bd6665f509ebccbd48
.github/scripts/geoip-v37-builder/bgp_index_test.go	17014	4b2860a9431e83d62cadff087399165e2ab36db4
.github/scripts/geoip-v37-builder/extract.go	7080	eacdc0cd2202dd06ac701c8828c27db5afeadd1e
.github/scripts/geoip-v37-builder/extract_test.go	4365	39b659b4e97e36a026e60fe488c7d443fb733084
.github/scripts/geoip-v37-builder/go.mod	265	86289df34787c39e12d684ae44774549b18b83f0
.github/scripts/geoip-v37-builder/go.sum	1334	b993e5d38489d029cb86000729e6749b140ecc75
.github/scripts/geoip-v37-builder/main.go	67923	3b957f2c7bd60f14d08807b319c764ca02783404
.github/scripts/geoip-v37-builder/main_test.go	10853	45e1de6d61ef0cc788b256b7a02885052a44aa65
.github/scripts/geoip-v37-builder/python_compat_test.go	3778	1ad4384f68c511599523d7415c4c56f8cf460bd1
.github/scripts/geoip-v37-builder/shadow_test.go	2624	151711f31070ba329a36f64fb4b463f224130e17
.github/scripts/install_v41_rule_compilers.sh	2140	e56a87fcc931059dcd82364da2e0089b5a92865a
.github/scripts/prepare_blocked_sources.py	11272	c89983ef12ab282fa5f46a839c87b18776f6179d
.github/scripts/prepare_blocked_sources_v39.py	13037	cbb26e77b823fb65d9c2f3732747637a1aa69670
.github/scripts/prepare_blocked_sources_v41.py	19736	765fb786672aaea2730b042d0c0f837164f20628
.github/scripts/promote_v41_release.sh	6269	e78c9f7a067251348df999e0922dc89f0b6d9d5f
.github/scripts/publish_v41_cdn_branch.sh	4285	d08436d4f411512092608a7b4490783d945346f6
.github/scripts/publish_v41_git_refs.sh	4207	0ddf9f03c09d8ec3730ef7b030270ba1ce156586
.github/scripts/publish_v41_snapshot_release.sh	2456	fa435573e534285eeea5d2246c005a015606a5fa
.github/scripts/purge_v41_jsdelivr.sh	2083	609ef4ed5fa6924f7ab63f2f06247139585cf5e6
.github/scripts/repair_v41_cdn.sh	710	b59909dcda255bcf4ea901d45472de8237e1a056
.github/scripts/replay_v41_offline.sh	10536	c1ee65c12172fcccbac24173d2a54b467d37a1b8
.github/scripts/report_v41_pr_delta.py	9251	1da7df3559fdd3fb0f5a9a6ec3976479147edf88
.github/scripts/requirements-ci-tests.txt	855	17cc034f53d4669a8449751551f96f463ea5e50f
.github/scripts/test_audit_v41_asn_regressions.py	9475	7e783f944b550a213b5f970f7c0493fc65eae82d
.github/scripts/test_audit_v41_block_feed_delta.py	11213	a3fb0a6d9f8ddc0d35d1f4976421adaeb81d798e
.github/scripts/test_audit_v41_compaction.py	3338	9ba37a4cbfdf2b86b16c319ee86e5ba7bcca83a5
.github/scripts/test_audit_v41_direct_provenance.py	16968	086750a7c5c82438d5e0441dbf971673d1f192cf
.github/scripts/test_audit_v41_prefix_candidates.py	3684	6edea6604d0cd1f24825b5d0369330f705e8824b
.github/scripts/test_build_company_asn_prefix_classes_v41.py	7646	7a0ff78ebf3bd641fe02e5ee2280d12163a6a216
.github/scripts/test_build_company_asn_prefixes.py	7003	9a07b6dbc43c08fca03f36c9a5436cde4a86dd2c
.github/scripts/test_build_company_prefix_review.py	12456	85a21f8aa314ed8917b65d4a9c2913616616075b
.github/scripts/test_build_priority_prefix_evidence.py	24752	a0805690bd7d6604ae9c8dfc853d6a2824fffc93
.github/scripts/test_build_priority_prefix_rpki_reconciliation.py	10603	f1296cfad5b6b07e455e11c98327b7d5fb2325cf
.github/scripts/test_build_priority_prefix_triage.py	6112	73f2b367cdd272854a4b0949353f54399457559d
.github/scripts/test_build_priority_prefix_worklist.py	6297	50296547a7c22113dece012cf3f0de8c10b7803e
.github/scripts/test_build_rir_rukzby_prefixes.py	5213	e8e2f070a076300d02d1541ee22a8893a6bc38ad
.github/scripts/test_build_selected_origin_prefix_review.py	8636	6d3ac8a3dec15e51cc0c27d7e31fa61686cc4dbc
.github/scripts/test_build_v38_overlay.py	5862	8400e15e98c856d2f6812cfa9aa80e92144e9741
.github/scripts/test_build_v39_overlay.py	5178	e38c37e465821324cfe30d0c8b067040378e7caf
.github/scripts/test_build_v41_iana_special_prefixes.py	3356	fbe30c3b23d450099845ba5e9f37497092e714cd
.github/scripts/test_build_v41_mrs.py	7912	708018b6eaa5a1f8de11ea7a7e843730a4547128
.github/scripts/test_build_v41_overlay.py	7821	d71eecd90857b5f509a2d7152af018e1d3116dc1
.github/scripts/test_build_v41_srs.py	2824	60d106408b50b05b5ce6161155b398988218fb63
.github/scripts/test_bundle_v41_registry_inputs.py	4971	921cf51cf8740c04d1115c9c4486c162a8ec3331
.github/scripts/test_check_v41_bgp_observations.py	11271	d03890b7102054db5ded220a8c392252ff66e6c6
.github/scripts/test_download_v41_locked_sources.py	1405	e422591dbc2d84809fccf17cb82b918b3fb39870
.github/scripts/test_download_v41_upstream_sources.py	6903	02fc380b2eb8e50b3717f04d5b16678a6cf71f38
.github/scripts/test_prepare_blocked_sources.py	4638	d47c19727b82e18b3735e4baaa0fec4b3216db9c
.github/scripts/test_prepare_blocked_sources_v39.py	6591	8fe0abbb14b56ec7119940ff4c1e7925924786e5
.github/scripts/test_prepare_blocked_sources_v41.py	17006	a0890e67a489e92487fb070d20664765ed4047e2
.github/scripts/test_report_v41_pr_delta.py	5483	fb4fb5ab2a73a6d27373e3a17fbdcd4f1ad5d3be
.github/scripts/test_reviewed_operator_prefixes.py	4266	8be68e10cb914d13fe9e5b703197a05dea4b0a12
.github/scripts/test_v41_cdn_client_links.py	3924	8fbe3ec98d56bf08fe4e791f9ecff77563a38aab
.github/scripts/test_v41_cdn_delivery_integration.py	11716	150d14e71d10a901b2bae904d954c8799a6eeedb
.github/scripts/test_v41_cdn_ip_advisory.py	12045	39157d8d65a03f57647fe96a8a3b6de029b90219
.github/scripts/test_v41_cdn_public_audit.py	23134	76f26ea98c0404d565164c713deca5c53bc663e1
.github/scripts/test_v41_cdn_publication.py	21326	40f6a2ac1f95e877f9d67260980048f7d0e32eb6
.github/scripts/test_v41_cdn_repair.py	5772	f9476ee4143236250ba252e98c6012d84e3ae99a
.github/scripts/test_v41_corporate_byoip.py	1264	1b1747de5232ea0ba9e5352cf5874d358be6cb64
.github/scripts/test_v41_corporate_priority.py	2412	cc2b59b5503c4c1192b0d2eb2d3cf8425877c22e
.github/scripts/test_v41_corporate_review_report.py	2948	7ec1d7406c2663acf821229059404cf94cc528e0
.github/scripts/test_v41_corporate_ris_audit.py	1502	461c9f4455e87cfdce0a8c1b0e08618d565a94ff
.github/scripts/test_v41_diagnostic_sources.py	7984	8a36a480050d443618ba4243632df7965e5068aa
.github/scripts/test_v41_direct_admission.py	2549	a41e62816f02781381b59d361d7ee492bd121899
.github/scripts/test_v41_global_guard.py	8421	4d58bd63aebc46e242f5a48a25c29f33cfe94d78
.github/scripts/test_v41_global_infrastructure_shadow.py	11560	e86b319c9c242c4bb59f2ef16802e65ec08018a6
.github/scripts/test_v41_hydra_coverage.py	2704	c44db5c600eb83b1a648aaf273f1d4739d4c6501
.github/scripts/test_v41_interval_oracle.py	2699	b20568d6a0d643a3a22208b6ad6bac8ea999655f
.github/scripts/test_v41_ipv6_evidence.py	2118	fda208d5d2d2687e5725624aeb76da6a9fec3eac
.github/scripts/test_v41_jsdelivr_purge.py	3266	44ebea7c7bbf754b37b87c01b03e95f172619b58
.github/scripts/test_v41_policy_integration.py	5575	5cd96ca1baae00df64773f95de3bfd7a5b434c7e
.github/scripts/test_v41_protobuf_compat.py	1386	24b70d6f5e9cbeb92e55bdff0e7e26b3ea0dc505
.github/scripts/test_v41_publication_candidate.py	9000	39ab2641aa246462faa5f197dfb5a8464f9ca61e
.github/scripts/test_v41_publication_workflow.py	25454	f601fae06d428e8843853e36828eaf4244ffe3a1
.github/scripts/test_v41_reachability_integration.py	12217	818571554dd3e39ff37db9fe76ac800492b26959
.github/scripts/test_v41_regional_admission.py	4745	34d45067eab9216515dd9496af65e5d8643503cc
.github/scripts/test_v41_release_manifest.py	5651	c0a80351ee2c3c9390ee4b4eb3f850d019ce53a5
.github/scripts/test_v41_reviewed_ipv6_admission.py	8504	46354b37bd0fbbb776646e0de135e65d6665cd41
.github/scripts/test_v41_reviewed_unreachable.py	2961	3dc9e0cfa71791e2339f10cea7b7d7a69b649c61
.github/scripts/test_v41_riswhois.py	4827	60fc3cebf51a50186a553bc38e6684a6dcf880ac
.github/scripts/test_v41_source_counts.py	1113	eb313aa5d5c15727620cbb8e941cc3330c55a6b5
.github/scripts/test_v41_staged_mirrors.py	6599	30707788193bfd755fc85f5ab6cdbc92e2b701dd
.github/scripts/test_v41_static_overrides.py	2005	3074f4854c94a2942a0e709ab72b411d2755b86d
.github/scripts/test_v41_temporary_retention.py	4473	7073b85a6bee57f13f9edcd287f4083682620f01
.github/scripts/test_v41_unobserved_ipv6_guard.py	7168	07742dac98ccc6726d508b9025934b3e57b57015
.github/scripts/test_v41_upstream_prefix_normalization.py	2056	9175e75b857dc09c7ba24654ad2277efe73af508
.github/scripts/test_v41_vpn_exact_probe.py	6090	64bedab028fefe723d126ea728012b23829f8215
.github/scripts/test_v41_vpn_gate.py	10282	ad64dc4f2840ca8c555409c37b6d9244f914d53f
.github/scripts/test_v41_w1zardz_gaming_policy.py	4364	1c96b274aa77ca3ba6d4c729916a9cb3258e3b44
.github/scripts/test_v42_admission_lifecycle.py	20325	f760ec91cb5779998a784a7d43bdc24c07bba253
.github/scripts/test_v42_asn_admission.py	7646	7f0d99abcb542ad22710c4791561a0f846d1e23c
.github/scripts/test_v42_asn_research.py	20217	234f4c52c3b50f8a1bfa0532d47c7009b163e49e
.github/scripts/test_v42_contract.py	2059	62efe1778cafdaa82184ed38f841b663d2a9b2cd
.github/scripts/test_v42_findings_p1.py	25486	576351947c0a14ab38eb1d8743a9b8f5fb89fbc1
.github/scripts/test_v42_geoip_admission.py	1445	a30b3b400bfe52edd435b99b4db8b1589cd9367c
.github/scripts/test_v42_go_bgp_index_parity.py	33648	4e6e5754b2b4bb88ac7d6c8d4fcb8a4eb8597e7c
.github/scripts/test_v42_legacy_compat.py	959	b14ddc1624330f7b20ad815e50818539738e16c4
.github/scripts/test_v42_normalized_inputs.py	2166	400694f23e71f631ef9be931b810c1d27cbf8600
.github/scripts/test_v42_policy.py	2091	e9bae2ee7fdb05dfac4d9a9f15a744a98dc35b4b
.github/scripts/test_v42_pr_c_maintenance_and_review.py	36630	09cb361013d2a74c3faa5d4b0b917c55706aba96
.github/scripts/test_v42_production_health_p0.py	10002	601d2b85e646e77378d8b0da42774b36e8b01186
.github/scripts/test_v42_pruning.py	1935	13afa9a8c8b7cea8dea40a550f78745911032ce2
.github/scripts/test_v42_quality_audit.py	17061	1a32dc2d6d2b62fe1f452b4611c2fff97947f2ee
.github/scripts/test_v42_shadow_parity.py	865	b4d6ddf1814042c2139509a4c7d181f6979dd334
.github/scripts/test_v42_shared_infra.py	3375	a71f9d13d919f201bd11f69d2314bdbadfa2ce2e
.github/scripts/test_v42_stage_a_reliability.py	14268	b2f2e8e689ce558f00d24b2915bf5dfe3985dba6
.github/scripts/test_v42_stage_b_findings.py	8290	d9e2881c11a967fe4d63c3bb601633fd68b9038a
.github/scripts/test_v42_stage_c_review_schedule.py	5355	d147bcaca44912d49c819fc27960c27581e3582d
.github/scripts/test_v42_stage_d_health.py	5319	0f3ff4bf4fbfd2c482883cf4b4fa6c44bd7879cb
.github/scripts/test_v42_state_sync_p1.py	12913	ecc436463eafa4a7e1b881ad9fadddf70dd65c03
.github/scripts/test_validate_v41_block_feed_counts.py	4134	160b6ec4bf3234fc1315a9672b0f91f93b2e0c49
.github/scripts/test_validate_v41_download.py	7548	2df5cfc42e85cc41e246ef78dcb2e35c9d9d67f5
.github/scripts/test_validate_v41_priority_loss.py	4795	a4f26ca50dddded378213b9b38f5af9b86e1c3f5
.github/scripts/test_validate_v41_publication_bounds.py	2544	b6c042706faa62ef2c1f04a535c3ccf5f6557c86
.github/scripts/test_validate_v41_release_gate.py	8766	d810407966ac2ba7f69d091e9a8191c2fdbe00d0
.github/scripts/test_validate_v41_routing_matrix.py	6221	82a08efd04f8aef1538bfb2d608b015036316e78
.github/scripts/test_validate_v41_service_inventory.py	1379	96ef938b433e7d9f33696ab781e4dd23e89f364f
.github/scripts/test_validate_v41_services_input.py	998	0c0c488b7c369eac387b84ce9339d8e2a4c4465a
.github/scripts/test_validate_v41_source_health.py	6617	bbe6e110a33dc456cca85d3aa038fd95bbe80d74
.github/scripts/test_validate_v41_telegram.py	4798	84d31b9ef6f38d7b930a849157a1eba708cf9b97
.github/scripts/test_verify_v41_ipverse_archive.py	5997	31e5b8f85ad1f3bc0b9887a47189c0160fd35b53
.github/scripts/test_verify_v41_snapshot_replay.py	14116	eff0a8be9ceb13bd98e0892483594f881e9f02b0
.github/scripts/v41_asn_observations.py	1027	ddb77e8691554eca87e3886fa281373ae69778e4
.github/scripts/v41_cdn_files.sh	538	543620e9aec1d802b8bf4b3e5996c99f7679ca78
.github/scripts/v41_cdn_ip_advisory.py	4177	863e08b6388a0475a88e3775d10f1055eea7f7f8
.github/scripts/v41_corporate_byoip.py	1875	413f719a8afeac4b6f8a6a908e3b56429687a825
.github/scripts/v41_corporate_priority.py	4328	b2e7e388afefb1dbfff4d0b1a313642ddfebe5bc
.github/scripts/v41_corporate_review_report.py	10350	4b95f7b73c72227ddef7c98a671998a389d5cf9c
.github/scripts/v41_corporate_ris_audit.py	4229	dce2b2ca9c2c78fa9d5dc6f72902aaa7a2a1165b
.github/scripts/v41_diagnostic_sources.py	3403	5111d35ba0a47169c8f5cd9d45a966db8b92bf9a
.github/scripts/v41_direct_admission.py	3236	c53e958388541b14a7ba9b3c87501d3fb988bfd6
.github/scripts/v41_global_guard.py	1765	37132323fc0149c2885569cd0940ddf03f4ee5bc
.github/scripts/v41_global_infrastructure_guard.py	10923	8bb5a71f96ac6df477cb8aca566381ee962eaf02
.github/scripts/v41_global_infrastructure_shadow.py	26598	349aa7fb3fb1399e21fc31c17762e99535d1470d
.github/scripts/v41_ipv6_evidence.py	5319	83c762ba0975255a00b18901ea9f937b29e6761c
.github/scripts/v41_parallel_pair.sh	1439	6f788416dea4ca01579f88f79cba33e8d9733b61
.github/scripts/v41_release_manifest.py	6181	f6f1de8c4934a80e0180bd29ae008190eb9b7046
.github/scripts/v41_reviewed_ipv6_admission.py	6549	595fefefe38b75014bbf957d5de1166b14d28708
.github/scripts/v41_reviewed_unreachable.py	2169	ea1e6ff01d835ece07837b4ae86d11b7500716b4
.github/scripts/v41_riswhois.py	10602	b0dc3784c74efa492bc863fb8bf767044c3c3b3f
.github/scripts/v41_source_counts.py	1371	7ef52eee8272394ef306eb16b88b1bbd2b65c225
.github/scripts/v41_static_overrides.py	3244	bbb416fc377ba0d742839dfee3ba2f870ea75eab
.github/scripts/v41_unobserved_ipv6_guard.py	14186	5bf28337d34ff7790164f7882f7b815f7979ae63
.github/scripts/v41_vpn_exact_probe.py	7876	907e546da09bbe326a06211a97e7bcd41ae70608
.github/scripts/v41_vpn_gate.py	25026	a6da41b2273128e1c0d43738ad3f358f41735529
.github/scripts/v41_vpn_netns_exec.sh	2412	1358d2dd8ba141a280088ba6df295f3c9c47d4ab
.github/scripts/v41_vpn_watchdog_preflight.py	6864	37ccefe74021cd709febd33822c932a388eb873f
.github/scripts/v42_admission_pr.py	39028	7417bfa44bf2b6a2546664b99a16c3210173c059
.github/scripts/v42_asn_admission.py	55945	d7ae132998172beac904040d0b6a5a2a4d622ec6
.github/scripts/v42_asn_audit.py	54192	76463450163a4633cfc8251e5a1cf74f92a82fa3
.github/scripts/v42_asn_research.py	46801	56a3a847bdfc8813fd0b94b2c1d8aab5da7b667d
.github/scripts/v42_dns_bgp_audit.py	16164	ad5127dd78a84c790cbcf35a96535c4202693c8a
.github/scripts/v42_findings.py	78847	a23bae9d201b2d21a8306472e3eac7cfcee7ef76
.github/scripts/v42_geoip_admission.py	3368	6355c1ead361ddf8c375577bb0914c444bc79a37
.github/scripts/v42_legacy_compat.py	5622	de01b7d0638bdd280cc49e0eea1df8415ca98fea
.github/scripts/v42_maintenance_actions.py	49430	f6f52181acf8190e2ec9f4078ef368767986edd2
.github/scripts/v42_normalized_inputs.py	3242	5b706d072cb66a6b824c1643bd364fc7c02fce7b
.github/scripts/v42_production_health.py	36999	d45f858edb7d86cdae01c171ec828f951daf7e41
.github/scripts/v42_reports.py	3943	4d6ec07e64005435e1acdb4844f20553f584527e
.github/scripts/v42_review_schedule.py	77675	9cf3e6a0e01929f2538af86c5721cc4ae83eb9d5
.github/scripts/v42_service_overlay.py	11213	51f750eeaa3b832c663c73ea42a1f7cd789100de
.github/scripts/v42_shadow_parity.py	14565	c569985b81d2847a2d43e375eef2fa7dab8c339d
.github/scripts/v42_shared_infra.py	4360	ecc8c59d8692d18c4a62fd00b671a3c1297df50d
.github/scripts/v42_sources.py	1536	cb1aebe044e2e1cd38a876c730cbd2220d0484cc
.github/scripts/v42_state_sync.py	39635	cdf89e290c80928cf15e9b24caa894557dd1b7c8
.github/scripts/validate_v41_base_artifacts.py	18246	ebadffe655db65392e5cdf4b515dccb14b4fddd9
.github/scripts/validate_v41_block_feed_counts.py	6340	7182cd1478f43aa6598679b0d13f47eeda25df36
.github/scripts/validate_v41_cdn_workflows.py	3550	599e503d11fd5de966584703568cc93840c0eff0
.github/scripts/validate_v41_download.py	8238	772a177e44c22c0f6a102fb14bdc13d8d73bb3ea
.github/scripts/validate_v41_overlay.py	28400	a047e20aef1637f03e7767432426fa848aa737a4
.github/scripts/validate_v41_priority_loss.py	6917	ff1ca7c51cf34719858c68b7ed1cdde7673ff9b9
.github/scripts/validate_v41_publication_bounds.py	6569	7c2f92517b9e64456c3d8fbb06fa20d0dd4f2c22
.github/scripts/validate_v41_release_gate.py	23847	38228e43716190065bc14a340471ffaf93ecad6e
.github/scripts/validate_v41_routing_matrix.py	8060	f30235c42e890267bd991217b45edd16f739dba6
.github/scripts/validate_v41_service_inventory.py	3555	40fc2eb3cb2090420679061d3a304e7850af5425
.github/scripts/validate_v41_services_input.py	881	0cacc9920f86efe69de6ed5ade40f2c18f100f3b
.github/scripts/validate_v41_source_health.py	7050	6993f9c826d17b3742dc7847e9689907ef85a854
.github/scripts/validate_v41_telegram.py	2185	7fb8a03651f91ef00f2d61bfe2ce22cd2d22cb0d
.github/scripts/verify_v41_cdn_github_release.sh	3430	89b77bf691799ac50962375d5de5a7cf359dfa80
.github/scripts/verify_v41_cdn_readback.sh	2970	a847cad5dc6fef11a869fa99ddf7c37275e75ce7
.github/scripts/verify_v41_ipverse_archive.py	7445	6c474f55103c6422f79f0a6197326d58d74d5ad6
.github/scripts/verify_v41_publication_candidate.sh	5721	e667dba1a57bf5a1284710ebb438f5c1836a2659
.github/scripts/verify_v41_rolling_release.sh	1874	8d8f5866f85687b25c008edac4c1656825b0a0d0
.github/scripts/verify_v41_snapshot_replay.py	11294	c7d2b3eeea6e7817d6fac45393cba758d1abe0ce
.github/workflows/compare-v34-v41.yml	7269	f10153bdf0ffe045a48f88f3a9010061bf878900
.github/workflows/geoip-v38-legacy.yml	194906	1995c516bca8978b971ad8bb63aefcd66671bbe4
.github/workflows/geoip-v39.yml	198106	bb6ff46ca984d0049e8c2b1171f8fdf78e037d3a
.github/workflows/geoip-v41-cdn-repair.yml	901	b7319466f20e99a7583ff173779a78e5fd8f7144
.github/workflows/geoip-v41-lint.yml	2962	3b81a0675560d64ae7f7b253f38c79fc5e073133
.github/workflows/geoip-v41.yml	105098	3cb34ebba592d91d4983d16e6eed5bd4fc9091ae
.github/workflows/prefix-audit-validation.yml	51710	4d8f95e47cb43f180a36bf512a02268a65026898
.github/workflows/v41-cdn-asn-evidence.yml	1933	3f9f5c42cd60c0571dd14f897bae656ccf2e1589
.github/workflows/v41-client-dns-validation.yml	3101	2019e87710ce68d596aac37c83df6b6ac6c4a412
.github/workflows/v41-ru-vpn-exact-probe.yml	4113	cb0d4d68e77c59d2d38826b1b1414d666c85c9a6
.github/workflows/v42-asn-auto-admission.yml	13783	bd2d80f767d167b7a0ff63218c8ec325cfba32a0
.github/workflows/v42-daily-maintenance.yml	13026	0ac408eb094a28e7a55d41771b330eaec719854b
.github/workflows/v42-production-health.yml	10032	a5eff7602b94397635022d66dbb1e5a6be7d9752
.github/workflows/v42-quality-audit.yml	10039	ca0b5a87c28805a811df0b24832f9fcded3fb87f
.gitignore	51	55fb7193704d2e77fcb607c98386cbb99b1e3443
README.md	18957	8ec660fef818e53484bfdf8a04915ed0c6cf6e01
docs/GEOIP_RU_V39_SOURCE_REGISTRY.tsv	6914	eb2c8e0ec599373af50bef61984cbeb67adb16f4
docs/GEOIP_RU_V41_POLICY.md	50640	f318fd11761e9abb65d402a0984ec75fe94d7f48
docs/Geoip-ru-server_v41_passport.md	22806	5c2e1baa351af3d1bcdc8a2c9d9ae864d5d601e1
docs/README.md	6430	dc911f1af877ffa6a59f7756db8540026d6955fa
docs/V39_PUBLIC_RKN_SOURCE_CROSSCHECK.md	9639	a96d4b0a530ae5bd04c14076bc6c916084ca244e
docs/V41_CDN_CACHE_REFRESH.md	8325	9c4692a892f96a3b97466c17377d68f211eba3dd
docs/V41_EXECUTION_JOURNAL.md	1936	34f618ffdef190ca7db6c305acddc1abbbdd62d1
docs/V41_MIHOMO_MRS_COMPATIBILITY.md	5031	4c1638554defe2e0576345293f5dc4ac42bf2459
docs/V41_OBSERVABILITY_REVIEW.md	3770	59a27b716e1e1d460ea14d11b55843c93c6d0154
docs/V41_OFFLINE_SNAPSHOT_REPLAY.md	4657	5c705c5688800548a81048801214a9c320d7f001
docs/V41_RELEASE_HARDENING.md	9255	831371d330076528662a5228a0cd13e7ee9c1a63
docs/V41_ROLLING_RELEASE_NOTES.md	5447	592e7f233ea7f0d33894d12d04cf98031762a80b
docs/V42_QUALITY_AUTOMATION.md	21848	34ae7401b1646c5599623369d8197b64af11d092
docs/V42_SHARED_INFRA_CLASSIFICATION.md	2366	71bbf9c07b2c28603210e26adc2fa62ba58ada97
docs/archive/README.md	26668	6f196663971eb59450c1f20567c6367742669207
docs/archive/v38/GEOIP_RU_V38_BGP_65444_210_CHECKPOINT.md	9565	4c9c4ab5a247ab23c2f7c19ab8471c52bcd2ee3e
docs/archive/v38/GEOIP_RU_V38_POLICY.md	9757	787fffa96a17cf7127b3357ee82b5aa72356db97
docs/archive/v38/GEOIP_RU_V38_SOURCE_REGISTRY.tsv	5877	f9590cae21669fb03ab8ea14a43620662802cc7b
docs/archive/v38/RKN_DIRECT_IP_BGP_CAPTURE.md	4803	6ce59d3d7eb78cfb7b0792efca96dcffe6b234d5
docs/archive/v38/V38_PUBLIC_RKN_SOURCE_CROSSCHECK.md	8061	67ed685ecc7d594ec17d317a051058e178279d20
docs/archive/v39/GEOIP_RU_V39_POLICY.md	6348	b27e464f278b74a9dcaf19904040b870bdd59a1c
docs/archive/v39/V39_EXECUTION_JOURNAL.md	10840	077ed1e8db14820b4989955fde452ba561280d04
docs/archive/v39/V39_PR12_RECOVERY_20261112.md	7286	0c69a5faa58450194d85e7953aa2ef3882d9c01d
docs/archive/v41/asn/V41_ASN_COVERAGE_EVIDENCE_20261115.tsv	9685	ae9758d6e38e5bb4abb8d34b6a241531d3035af8
docs/archive/v41/asn/V41_ASN_COVERAGE_REVIEW_20261115.md	11436	0654d3d482bf4b38e989d220980c7ca6605c28aa
docs/archive/v41/asn/V41_BY_BANK_ASN_REVIEW_20261116.md	2564	855ece1cbfceeda74ade7ebbd4418873936a012e
docs/archive/v41/asn/V41_KZ_BANK_ASN_REVIEW_20261116.md	4599	fc7147e7936409b4056718b034be26eeb5732aa6
docs/archive/v41/asn/V41_OPERATOR_ASN_EVIDENCE_20261115.tsv	4756	0aef6f2034ff0a25791a992fc59c8f8aaad05a38
docs/archive/v41/asn/V41_OPERATOR_ASN_REVIEW_20261115.md	6085	f339fefe402599bf219ee637b08c05cf3a211292
docs/archive/v41/asn/v41-additional-reviewed-operator-release-20261114.json	18620	955f7f5d78578fa99883406993ef6d4580110895
docs/archive/v41/asn/v41-geo-only-exact-ip-evidence-20261113.json	1767	36adf26ec5f634d9a3d118c1f0f0babcb5588d31
docs/archive/v41/asn/v41-geo-only-operator-arin-kz-20261114.json	12314	9bef70745d789f1cdc6f72b165fcce195bbe6392
docs/archive/v41/asn/v41-geo-only-operator-deferred-confirmation-20261114.json	5394	e95d636ba354b8fc5313909d373ad9d0eed61835
docs/archive/v41/asn/v41-geo-only-operator-evidence-20261114.json	14945	d31e753e9edae576fbe2ce133806e85d52ec19a3
docs/archive/v41/asn/v41-geo-only-operator-followup-20261114.json	14210	24ca5c2a01fbb527c7e6417f8f3064f1e1594a93
docs/archive/v41/asn/v41-geo-only-operator-gcore-edis-20261114.json	13378	e8bfdf16f22e766c6d9157c2425f60971d81ad2d
docs/archive/v41/asn/v41-geo-only-operator-mixed-origin-20261114.json	7605	404bb75f399c43e101a0d633858a86ef97582915
docs/archive/v41/asn/v41-geo-only-operator-post-release-20261114.json	8980	8883edb3248cebf8bdf23dfc19b80d70d7f252fd
docs/archive/v41/asn/v41-geo-only-operator-ripe-rescreen-20261114.json	10690	fa39824e46f7bf9a4ecac159dae2265841e8323c
docs/archive/v41/asn/v41-geo-only-operator-rukz-20261114.json	30698	bc77287058450a256fd98a1bb9652f3832a67f56
docs/archive/v41/asn/v41-geo-only-queue-closure-20261114.json	7164	bb92a2665e1f6b0ecceb33464b1434d454a54254
docs/archive/v41/asn/v41-geo-only-queue-decisions-20261114.tsv	49597	0e20e0b7d55db359703008279600bf428a505f7d
docs/archive/v41/bgp/V41_ADDITIONS_RIS_RDAP_REVIEW_20261117.md	13037	a1256c87a06145d5d4b1e16bcfe3a8e8290364a8
docs/archive/v41/bgp/V41_BGP_ADVISORY_REPLAY_20261117.json	862	541dfe8b3d91c7d3104052e57cd459c8a6cb394e
docs/archive/v41/bgp/V41_BLOCK_FEED_DELTA_20261115.md	2709	39166350769f6e83f475b7a367b0031406e09868
docs/archive/v41/bgp/V41_BLOCK_FEED_QUALITY.md	3166	1eafdec37635397729f12c1cbbd6a5f59c9c7144
docs/archive/v41/bgp/V41_CANDIDATE_ADDITIONS_REVIEW_20261117.md	4157	63c1a16450ed964df72d89521344db4ca16a8c1e
docs/archive/v41/bgp/V41_CANDIDATE_PROVENANCE_AUDIT_20261112.md	4060	b86f9fadd22d8d11468d8054a8a33f7086b3ceac
docs/archive/v41/bgp/V41_REVIEWED_IP_LIST_HOSTS.md	3347	649aa7e92e7501d3c3f63d5ba39a8d864a9cee51
docs/archive/v41/bgp/V41_RIR_HISTORICAL_REPLAY.md	2439	838bf15433310c38fb3bc488c44bd8927da54445
docs/archive/v41/bgp/V41_RISWHOIS_GLOBAL_GUARD.md	3966	dcdcf4e66d68d604b4c925d23cf26144e6533c2d
docs/archive/v41/bgp/V41_RIS_AND_REGISTRY_REVIEW_20261117.md	12384	b4ebb37fb3723b54b440774cd87ef3e094cc186e
docs/archive/v41/bgp/V41_RIS_FULL_WINDOW_20261117.json	6496	6cef0104d7c9d473baa0e67549812ed2b006ca7f
docs/archive/v41/bgp/V41_RIS_PRIORITY_ASNS_20261117.json	7019	37d9211f9236b0987c87141691b251635dd92c9d
docs/archive/v41/bgp/v41-additions-ris-rdap-20261117.tsv	8951	33f134b5faa5151e9229ccedf24ce0863bf86584
docs/archive/v41/bgp/v41-reviewed-ip-list-hosts.txt	1250	9e9606057140437811dd53a27fbd62196ff8ed05
docs/archive/v41/cdn/V41_CDN_CANDIDATE_DRIFT_20261115.json	14941	3cc45b8d923a2ca32266d71d9bf017c9114bfbbb
docs/archive/v41/cdn/V41_CDN_CUTOVER_EVIDENCE_20261115.json	4376	53417489c2ee4a989623f01afcb1096a565f9ef0
docs/archive/v41/cdn/V41_CDN_CUTOVER_RUNBOOK.md	4568	ea0982168e35d5f74994dfe1d00de4fed1fde100
docs/archive/v41/cdn/V41_CDN_FILE_INVENTORY_20261115.json	1012	4576731af2e7c6ffbbe1b1fffd4ede90db773ca1
docs/archive/v41/cdn/V41_CDN_ORIGIN_GATE_EVIDENCE_20261115.json	2861	073fe365c4760156792f4fb34e207c4a6103c50a
docs/archive/v41/cdn/V41_CDN_PUBLICATION_JOURNAL_20261115.md	74864	5690931ffb89504bceee6616d447491f33bae5ae
docs/archive/v41/cdn/V41_CDN_PUBLIC_READBACK_20261115.json	19634	2a03d66456c0c24119acac88690398b02be370b2
docs/archive/v41/cdn/V41_CDN_REACHABILITY_QUEUE_20261117.md	13590	597e28e49eacb9be3c981bc42a4269a6e41b8984
docs/archive/v41/cdn/V41_CDN_REPAIR_EVIDENCE_20261115.json	2059	00b08e09e9d3587068a50fce805e434cedfe5447
docs/archive/v41/integration/V41_COMPACTION_AND_COVERAGE_AUDIT.md	19847	91b6259c39b0f58eead827a6ab3e552d7d12c415
docs/archive/v41/integration/V41_LEGACY_HARD_EVIDENCE_AUDIT_20261112.md	19976	356b3d89b5f3480d798bee61f8e87c8196dc3a5e
docs/archive/v41/integration/V41_PR35_42_FIXED_INPUT_INTEGRATION_20261115.json	32108	d3d37baa487250eb634c448f97255260e57d85ff
docs/archive/v41/integration/V41_PR41_LIVE_DELTA_20261115.md	10944	4f70006743fb6ef52f55b1d1799dfaa7d7c0dbe6
docs/archive/v41/integration/V41_PR41_LIVE_ORIGINS_20261115.json	9379	42f118064c2f172b23aaa85b7807b8c259b9d287
docs/archive/v41/integration/V41_PR43_CI_INTEGRATION_20261115.json	21257	dfe9b2874a294a5a2454bbfe2cb2f227c9d5a0d6
docs/archive/v41/integration/V41_PR56_DIRECT_DELTA_20261116.json	4890	31acd37deabfcb1848a1e0bbca23b5eb3bfc1801
docs/archive/v41/integration/V41_PR56_SCOPED_DIRECT_DELTA_20261117.json	1271	73b13c031e53cf5d36b8cee21e25f5580b9287f8
docs/archive/v41/integration/V41_PR56_WHITELIST_RELEASE_DELTA_20261117.json	948	2d487adbd781d2c6b1b3df4e42bc6c91d14cb203
docs/archive/v41/integration/V41_PR56_WHITELIST_REVIEW_20261117.json	2516	dc97a16704ffdcae960d0a3011d5db989dd017bc
docs/archive/v41/integration/V41_PR57_INDEPENDENT_REVIEW_20261117.md	6918	4503f9b5ad3aa6ab371ed642d422ee302bb93618
docs/archive/v41/integration/V41_PROVENANCE_READBACK_20261117.md	4288	cd2e2acb2faca2f83fc676b17106bf7b6dc4ce62
docs/archive/v41/integration/v41-pr26-direct-ip-evidence-20261113.json	41144	323774e48d0214080f572151b1b97a25a94106b6
docs/archive/v41/integration/v41-pr57-independent-review-20261117.json	16047	91bb2901e83fb8b807ec3b2d7f3518023bf2e1c1
docs/archive/v41/integration/v41-pr57-retention-readback-20261117.json	2136	91f5017641009706a083261e575c28a39b3bcc51
docs/archive/v41/integration/v41-provenance-readback-20261117.json	2235	0516429ee71e6452933a0a9ea719dad44291d2ef
docs/archive/v41/ipv6/V41_AS218750_IPV6_SHADOW_20261115.md	6672	d69271da7595af3885c3111925fe6926f95b3ff3
docs/archive/v41/ipv6/V41_IPV6_ADMISSION_EVIDENCE_20261115.json	21869	ace6dc67bbaa0de186440a9378723b046e5774c8
docs/archive/v41/ipv6/V41_IPV6_ADMISSION_JOURNAL_20261115.md	25176	e779cba50f51cff93d5b9bc48809d1497190d66c
docs/archive/v41/ipv6/V41_IPV6_NL_DE_EVIDENCE_20261115.json	62967	7f8afdd4e1d8fbdce7608a76304f7f32ca7cc186
docs/archive/v41/journals/V41_IANA_AND_PREFIX_METRICS_20261114.md	746	8a626eec54745614fee82d4846bb13b5b4c7430b
docs/archive/v41/reachability/V41_CERTIFICATE_LEAD_156_224_80_166_20261117.md	3927	c32e5c10b963216bd5bef156538a020feec00396
docs/archive/v41/reachability/V41_CLIENT_DNS_VALIDATION_20261117.md	4208	52e42289a2b6fe1d8c3dc86981e8cfe96157f74a
docs/archive/v41/reachability/V41_EXACT_REACHABILITY_ORIGIN_REVIEW_20261117.md	13934	b736ad46a7391d3a037ae980e89f03791fc7e3d6
docs/archive/v41/reachability/V41_LIVE_CIDR24_156_224_80_20261117.md	7260	9a87851ca69f6398534dabeec6dad00ead7164cb
docs/archive/v41/reachability/V41_LIVE_CIDR24_156_241_186_20261117.md	11349	a3edececad5dbb4ee23ac3747eeaee167882b7ca
docs/archive/v41/reachability/V41_LIVE_CIDR24_177_122_107_20261117.md	2543	8bbcec9384ddd3dbfe0c60d577bd35097c84b810
docs/archive/v41/reachability/V41_LIVE_CIDR24_177_122_160_20261117.md	1820	3d03876928f6dcf58799828f3e92749b6385fcea
docs/archive/v41/reachability/V41_LIVE_CIDR24_177_166_21_20261117.md	3484	8520014c9a7ff6da4ffbaa0af15b937b9e983fa5
docs/archive/v41/reachability/V41_LIVE_CIDR24_177_29_246_20261117.md	9203	519c82fd12420a7da5a386204715015bbdca3596
docs/archive/v41/reachability/V41_SERVICE_LEADS_SOURCE_TRACE_20261117.md	10157	c93bcc96ddc8f173747019472cda479a31321617
docs/archive/v41/reachability/V41_SIX_PREFIX_RECOVERY_PROOF_20261117.md	7188	b6cab9813d2892b9f7929abf95a74ab04dfbbf48
docs/archive/v41/reachability/V41_SIX_PREFIX_RETENTION_PR57_20261117.md	4865	efcf086cee7d5a09639f411888e1d7d74d883285
docs/archive/v41/reachability/V41_VPNOBRATNO_CONTROL_MEASUREMENT_20261117.md	3968	6321138fedeb1a326d3819fa1f26675f7c80cc04
docs/archive/v41/reachability/V41_YANDEX_VPN_DNS_MEASUREMENTS_20261117.md	6799	72ac44e990036eb1b71a0fc82fbb97024f8f4052
docs/archive/v41/reachability/v41-certificate-lead-156-224-80-166-20261117.json	6739	f323ed746102861031be52d08195403b5a73c354
docs/archive/v41/reachability/v41-cidr24-review-progress-20261117.json	18157	98434724301253ae558ccde4cce41654ed224e3b
docs/archive/v41/reachability/v41-client-dns-fixtures-20261117.json	7982	1f3b7c14caf77f5b08017924af00c1356799df7a
docs/archive/v41/reachability/v41-live-cidr24-156-224-80-20261117.json	104868	b1e1bdfd77340069ade94e1aa15f436e98eab10c
docs/archive/v41/reachability/v41-live-cidr24-156-241-186-20261117.json	122911	e80182390e8c94202e78006173794ef9ad791d3a
docs/archive/v41/reachability/v41-service-leads-source-trace-20261117.json	66856	7840ea249b719080be32cd35d14d0bcde7718cb5
docs/archive/v41/reachability/v41-vpnobratno-controls-20261117.json	4567	29ad3bbc32e240bfd4e593201377ef9fbc80f45a
docs/archive/v41/reachability/v41-yandex-vpn-dns-20261117.json	23387	1eae3f66bbfc1fa9ed7639e067731778541be50e
geoip_RU_company_asns.txt	23499	000ccf2ce8f81c3fa2469e2d87d924671b861cea
```

## 9. Этап 2 — статическая транзитивная карта и дополнительные доказательства (2026-12-10)

Source commit: `6340b66b305b9af2607fba1fde25c4e5cb9aef9f`; audit parent: `a225ead93b177f166fb97079aad6554099e0b89e`. Stage 1 §1–8 сохранены без изменений. Действия: GitHub contents API по закреплённому commit, фильтрация текста в JS до вывода, выборки строк и счётчики реестров. Никаких clone, raw dumps, бинарников, новых Actions logs или повторной проверки исходных SHA. Для точного разбора противоречий повторно извлечены только необходимые участки уже известного overlay/workflow: branch conditions, shell invocation map, mask/interval semantics. Служебные чтения EVIDENCE/FINDINGS для append через Contents API не являются переаудитом production.

### 9.1. Дополнение статической карты production pipeline

Все пути относительно исходного commit, ссылки на [scripts](https://github.com/SpeedeMiner/Geoip-ru-server/tree/6340b66b305b9af2607fba1fde25c4e5cb9aef9f/.github/scripts), [data](https://github.com/SpeedeMiner/Geoip-ru-server/tree/6340b66b305b9af2607fba1fde25c4e5cb9aef9f/.github/data), [workflows](https://github.com/SpeedeMiner/Geoip-ru-server/tree/6340b66b305b9af2607fba1fde25c4e5cb9aef9f/.github/workflows). L = строки в данном SHA. Указание импорта означает возможную зависимость, не обязательно исполнение всех функций. Runtime default подтверждён ранее в §2/§3; ветвь PR/rollback отделена ниже.

| Caller / phase | Callee, evidence and role |
|---|---|
| geoip-v41.yml L208–233 | install_v41_rule_compilers.sh L11–21 pinned archive hashes; validate_v41_service_inventory.py L14–56; download_v41_build_inputs.sh L62,157,272–296 → validate_v41_download.py L26–33,89–126; download_v41_upstream_sources.py L14,74,152 → v41_diagnostic_sources.py L56, v42_sources.py L34–40; validate_v41_services_input.py L10–17; validate_v41_telegram.py L12–41; build_v41_rir_legacy_inventory.py L7 → build_rir_rukzby_prefixes.py L25–46,54–140; build_v41_iana_special_prefixes.py L20–64. Legacy-only branch at download L304. |
| workflow L237–306 | v41_parallel_pair.sh; Go geoip-v37-builder/main.go L1080–1095 dispatch extract/bgp-index, bgp_index.go L243–303,371–395,580,734; extract_ru_asn_prefixes_v41.py L10–13,173–280 → v41_asn_observations.py L5–32, v41_global_guard.py L12–47, v41_static_overrides.py L12–56, verify_v41_ipverse_archive.py L47,91; build_company_asn_prefix_classes_v41.py L12,26–58,124–200 → guard; build_company_asn_prefixes.py L12,25–79 → guard; v41_riswhois.py L14–15,32–71 → check_v41_bgp_observations.py L13,33,131 → builder intervals; v41_corporate_ris_audit.py L16,36 → crosscheck. Python extractor branch L210; actual default Go index path workflow L246,293–298. |
| workflow L310–328 | prepare_blocked_sources_v41.py L48,72,97,127–397: pinned historical baseline classification, bounded subnet, reviewed exact, resolver and review-only; hashes. |
| workflow L341–451 | Go extract.go L139–250 → main.go trie/load helpers L121–182,346–368; v42_reports.py L7–9,29–75 → v42_sources.py, v42_geoip_admission.py, v42_normalized_inputs.py L20–77. build_v42_policy.py (Stage 1 wrapper) → v42_legacy_compat.py L2–7,18–85,88–116 → builder; v42_shared_infra.py L6–8,18–65 → company registry/policy, RIR ASNs, static overrides. |
| build_v41_overlay.py | L865–988,1009–1087 → v41_corporate_byoip.py L15–37, v41_corporate_priority.py L10–29,33–85, v41_static_overrides.py L12–36, v41_direct_admission.py L22–64, v41_reviewed_unreachable.py L13–39, v41_reviewed_ipv6_admission.py L28,64,73, v42_service_overlay.py L17–20,67–107,110–231 → asn observations, guard, riswhois, archive verifier and builder. L1088–1112 → v41_global_infrastructure_guard.py L13–15,28–36,102–180 → v41_global_infrastructure_shadow.py L11–15,93,155–237,353,446–450 → audit_v41_direct_provenance.py L17–24,227,246,316 → v41_cdn_ip_advisory, guard, validators; v41_unobserved_ipv6_guard.py L15–21,50,135,184,220–280 → v41_ipv6_evidence.py L10–13,20–58,88, RIR header, RIS, ASN observations, archive verify. |
| workflow L529–688 | validate_v41_base_artifacts.py L4–6,73,130 → diagnostics/static overrides/source counts/v42 reports; validate_v41_overlay.py L13–19,72,100–130,249; validate_v41_release_gate.py L16–23,59,74–93,305–389 → overlay, hard evidence, shared/overlay registry, global guard, legacy contract; shared builder arithmetic; validate_v41_telegram.py L7,12–41 → independent bounds read; validate_v41_publication_bounds.py L9–14,78,143–160. Parallel pair L591. |
| workflow L979–1234 | dated advisory v41_corporate_review_report.py L10–15,22,86 → builder/static/IPv6 registry/BGP/blocked feed/BYOIP; verify_v41_ipverse_archive.py; bundle_v41_registry_inputs.py L19,63,152–213 → diagnostics/source profile; build_v41_srs.py L11,18–81 → builder; build_v41_mrs.py L12–15,34–92 → SRS/dat check/routing matrix/manifest; validate_v41_routing_matrix.py L11–12,25,77–92; v41_release_manifest.py L66,87,110 → RIS bundle; v41_ipv6_evidence.py L88. Client DNS isolated checks PR L1182–1204, not same as everyday live traffic. |
| workflow L1702,1739–1871 | verify_v41_publication_candidate.sh L3–28,51–86 → SRS, compiler install, MRS verify-only, manifest, registry/block/upstream bundle and ipverse verification, Telegram, validate_v41_block_feed_counts.py L100–109, bounds, validate_v41_priority_loss.py L11–12,124, validate_v41_source_health.py L9,28–33,111; v41_reviewed_ipv6_admission.py. publish_v41_git_refs.sh L3 → v41_cdn_files.sh L4–5; publish_v41_snapshot_release.sh (Stage 1); promote_v41_release.sh L8–9,46–72,92 → input verification and manifest; verify_v41_rolling_release.sh L7,20; deliver_v41_cdn.sh L13–29 → verify_v41_cdn_github_release.sh L10,50–64, publish_v41_cdn_branch.sh L7,59–85, verify_v41_cdn_readback.sh L6,26–28, purge_v41_jsdelivr.sh L5; shared CDN asset list. Publication conditional main/non-PR L1706. |

PR-only/historical: workflow L497,692–778,1000–1106,1182–1204,1237–1262,1298–1459,1478–1492,1586–1672,1702. Includes audit_v41_direct_provenance, audit_v41_prefix_candidates, report_v41_pr_delta, priority/source-health report, global shadow, BGP crosscheck, check_v41_client_dns_local, reference-only download, verify_v41_snapshot_replay.py L20–25,118,163–173,205 (bundle/manifest/archive/RIS), replay_v41_offline.sh L27–96,159–204 (same core build + export), audit_v42_shared_infra, v42_shadow_parity, audit_v42_core_and_loo, audit_v41_block_feed_delta, audit_v41_asn_regressions. Not all PR-only implementations inspected; not inferred as production. Old v38/v39 manual workflows and vendor dependencies not reread. Legacy mode is supported fallback; audit focuses default v42, not all rollback branch internals.

### 9.2. Maintenance / monitoring map

- v42-production-health.yml L36,78,120,183 → v42_state_sync.py L21,516–517,869; v42_production_health.py L15,60–61,239,695,785 → v42_asn_research.py L17,279 (state/intervals); default max release/schedule age 30h (Stage 1 F-004 covers lag).
- v42-daily-maintenance.yml L62,97,130–250 → state_sync; v42_admission_pr.py L14,27–28,807 → v42_asn_admission.py L15–18,37,142,1181 and v42_maintenance_actions.py L14–28,188,263,328–334,682–686,1154; v42_asn_audit.py L24–39,880,931–932,1067,1101–1102 → v42_asn_research, v42_findings.py L15–17,1889–1893, service overlay; v42_review_schedule.py L16–19,32–178,1172–1278,1294–1400,1465 → review investigators/ASN evidence; maintenance actions generate PR with tests/checks; persistent state separately.
- v42-quality-audit.yml L48,87,102,128,188 → state_sync, review_schedule, asn_audit, v42_dns_bgp_audit.py L19,84,230,349 → bounded HTTP client/builder. v42-asn-auto-admission.yml L62,97,130,150,188,219–269 → state_sync, admission_pr, ASN audit/admission and tests. Maintenance source inspections are import/target-function level; not full dynamic network graph.

### 9.3. Newly read policy files (compact aggregate)

All files .github/data/ at fixed SHA, numbers are counts of data rows from contents API text, not distinct address counts. No raw lists emitted in evidence.

| File | Evidence |
|---|---|
| v41-upstream-sources.json L2–13 | Catalog includes legacy sources; v42_sources.select filters profile. |
| geoip_RU_company_asn_policy.tsv L1–276 | 275 records: 167 CORE_CORPORATE, 108 SHARED_INFRA; note LOCAL_CLOUD used in code. |
| v41-static-overrides.tsv L1–3 | 2 Yandex Turkey IPv4/IPv6 pins, review 2027-02-16. |
| v41-regional-admission-exclusions.tsv L1–17 | 16 exact reviewed IPv4 exclusions with delegated/assignment country, origin and checked date; e.g. KZ→CA, RU→NL; no claim of physical server location. |
| v41-reviewed-ipv6-admission-exclusions.tsv L1–5 | 4 AS218750 foreign assignment IPv6 entries; RDAP and geofeed URLs. |
| v41-reviewed-operator-prefixes.tsv L1–122 | 121 rows, schema country/prefix/origin_asn, no row-level dates; parser L109–141 in overlay. |
| v41-legacy-retention.tsv L1–7 | 6 historical /24 review 2026-12-17; review_schedule L67,80–88 says unused in v42, no renewal. |
| v41-temporary-release-retention.tsv L1 | Header only. |
| v41-reviewed-reachable-cdn.tsv; v41-reviewed-unreachable.tsv L1 | Both header only; exact host and evidence dates supported, no current active rows. |
| v42-verified-service-overlay.tsv L1–7 | 6 ASNs from Qrator Labs, Kinescope, StormWall, DDoS-Guard; 6 excluded /24 for AS59692; foreign countries CZ/AE/NL/SK; reviewed Dec 6–8, no review_after field (scheduled review exists). |
| v41-global-infrastructure-asns.tsv L1–18 | 17 DENY_GEOIP_ONLY ASNs; v41_global_guard.py separately handles AS714. |
| v41-reviewed-rkn-ip-records.tsv L1–747 | 746 data rows, small sample only shown; not verified individually. |
| v41-service-inventory.tsv L1–24 | 23 domain-oriented entries, RU/BY/KZ government, financial, payment, PKI; domain review not bulk IP admission. |

Additional focused tests read/filtered: test_v41_interval_oracle.py L14,36 (small address sets and large IPv6 boundaries); test_v42_shared_infra.py L16,54–58 (SHARED classification and service registry); test_v42_legacy_compat.py L12,18 (quorum/carve); test_v41_unobserved_ipv6_guard.py L12–96 (whole-CIDR partial protection, fail-open, malformed input). Tests exist; none executed. No need to reread historical MRS documentation for this aspect: current code build_v41_mrs.py L34–92 imports reject_private_mrs and performs coverage parity. Offline replay code checked for F-019, not executed.

### 9.4. Hypotheses checked / new findings

F-008 RIR standalone yes; foreign assignment exception list demonstrates difference between delegation and assignment; magnitude unknown. F-009 origin selected by RIR registry not metadata country; MOAS any positive CORE/regional accepted, needs per-origin measurement. F-010 overlay union all observed selected ASN routes minus exclusions, no independent per-prefix RF success requirement in extractor. F-011 lifecycle has review schedule but investigator can renew based on announcements + limited PeeringDB class test, not explicit fresh service verification. F-012 operator pin schema has no dates/evidence and no DATE_SPECS entry; other findings detection coverage not established. F-013 empty static registry rejected in both reader and maintenance. F-014 exact collapse safe by construction, whole-CIDR IPv6 guard retains partial evidence (test exists). F-015 v42 ignores active resolver-only mask; mandatory vs class-exempt external split clarified. F-016 reviewed unreachable is subtracted against protected core, currently empty. F-017 advisory imports/read/check remain production dependencies; LOO and cost not measured. F-018 branch-specific historical PR checks still in workflow, useful generic replay/rollback retained. F-019 as-of not forwarded to CDN/unreachable; latent issue with future nonempty expired registries. F-020 routing matrix is IP-only; DNS client PR tests exist but no cross-repo live contract test performed. F-021 unobserved IPv6 guard explicitly fail-open skipped on missing evidence; long-term degraded monitoring not independently traced.

### 9.5. Limitations / next stages

Static API inspection only, no local Git due to DNS as instructed, no local replay, no test execution, no runtime tracing or fresh source/measurement acquisition. Main tree from Stage 1 reused; no new Actions metadata queries, no raw BGP/RIR/CIDR dumps or binaries emitted. Large code files examined via function/signature/line filters; nondefault legacy paths, some PR-only diagnostics, nested Go/maintenance functions and external tools not fully traversed at instruction level. Source lock details, BYOIP data body, exact inventory of operator drift checks and full lifecycle thresholds beyond selected functions remain to verify; not claimed exhaustive dynamic call graph. Need independent interval oracle/replay, LOO, pairwise overlap, MOAS conflict distribution, partial IPv6 unsupported residual, DNS-derived/hard block differential, RF multi-vantage IPv4/IPv6, Geosite-ru-light pinned cross-repo test, actual stage costs. No measured false-routing address counts fabricated. Production changes are not part of the audit. Findings F-008…F-021 contain 13 TSV columns, no internal newlines; all new IDs contiguous. Post-write compare is separate API verification; cannot assert its result before it runs.

## 10. Этапы 3–4 — source evaluation, discovery and exact pinned DAT coverage (2026-12-10)

Parent audit b9ef3df465188b8276d2524cc189951e274ae86f; pinned main/release unchanged by audit. Read previous EVIDENCE (compact sections 2–3,9), ARCHITECTURE_AUDIT key conclusions, FINDINGS tail and full content only for append. No repeated Actions or clone. New inspections: main .github/data/v41-coverage-candidates.tsv L1–2 (Kaspi); .github/data/v42-asn-research-state.json (programmatic JSON aggregate 48, 41 ADMITTED zero gain, 7 inactive, 0 positive; snapshot 08.12, not live state); .github/scripts/v42_asn_audit.py L139–155,333–347,637–755,754–836; .github/scripts/v42_asn_research.py L133–148,524–670,689–696,744–756,1004–1022; .github/scripts/v42_asn_admission.py L142–184 and relevant function map; .github/scripts/audit_v41_prefix_candidates.py L1–end; .github/scripts/download_v41_build_inputs.sh L53–100 (new targeted re-read justified by cache question); .github/data/v41-upstream-sources.json L1–15 (catalog role crosscheck). Release tree metadata and manifest assets (target identification, not SHA/Actions re-audit); selected origin lists geoip_RU_BY_KZ_asn_bgp_prefixes.txt and geoip_RU_company_asn_bgp_prefixes.txt programmatically filtered, 23805/5305 lines incl comments; geoip_RU_v41_blocked_ip_exclusions.txt 424 lines incl comments/blank, geoip_RU_blocked_ip_exact_and_legacy_hard.txt 828 incl comments (exact string checks only on latter; not complete intersection); geoip_RU_v41_prefix_provenance.tsv header and one row only, no full dump. DAT base64 fetched through GitHub connector and decoded inside isolated JS execution; no raw bytes emitted into context. No local Python/clone. DAT blob 2f10e4b507c7bd6d8baf01011f84453a771a6747, 179587 B, protobuf varint/length-delimited field parser, CIDR IP bytes and prefix length, BigInt interval canonical validation and merge; totals match RU/PRIVATE baseline; independent address-space counts, not compiler parity nor SHA256 recomputation. Six registry/state prefixes and nine official Yandex examples tested, all fully RU, zero PRIVATE/effective mask intersection and zero unique gain. Exact rows and selected BGP observations in SOURCES_AND_COVERAGE.md; current global origin and RF availability unknown. No extrapolation to untested ranges.

External sources read via public search/docs: NRO delegated stats, RIPEstat API/terms, RIS collector docs, RouteViews API docs, RIPE DB terms, RIPE ROV docs, RFC 8805/9632, ipverse README, v2fly and Loyalsoldier README/license search, Yandex Cloud official public IP and security list. Links in SOURCE_EVALUATION.tsv/SOURCES_AND_COVERAGE.md. No live RIPEstat/RDAP/RIS/RouteViews/Geofeed feeds or RF probes verified, external page versions not pinned, full licensing review not done. Sample purpose and direction verified against official docs. Verified hypotheses: advisory admission zero ≠ exclusive value zero; current/pinned resolver alias same digest; inspected curl path unconditional; prefix WHOIS/ROV samples at most 2 and IPv4 first; RIPE handle discovery skips generic >100; candidate sample FULL. Findings F-022–F-028 with classifications and testable acceptance. Limitations: no normalized source-set LOO or pairwise intersections, no complete category recall, full global origin and admission-only masks not computed, no measured upstream license compliance, no measured latency/network cost, no live maintenance-state read. No confirmed new missing eligible CIDR. No PR/workflow/merge or production changes. Atomic tree commit intended only four files below audit directory; compare before ref update and after update separately; commit SHA/compare returned in chat (not circularly embedded in commit).

## 11. Этапы 5–6 — inclusion/exclusion and reachability (2026-12-10)

Parent audit 69a57d9d08f38c7edfd8a8689f9e094f23d7de6a; previous FINDINGS header/tail F-028 validated, prior EVIDENCE §2–3,9–10 and SOURCES_AND_COVERAGE key claims reused (F-023 lineage, F-024 RPKI sample, F-026 BGP window, F-028 zero net-new sample). No clone, no repeated Actions metadata, no release binary or bulk CIDR downloads. Main pinned 6340b66b305b9af2607fba1fde25c4e5cb9aef9f. New/targeted rereads justified by 15 conflict cases and probe implementation: .github/scripts/build_v41_overlay.py L151–178,517–520,582–635,766–821,865–1135; v41_corporate_priority.py L13–85; v42_shared_infra.py L18–65,75–88; v42_geoip_admission.py L14–26; v42_legacy_compat.py L18–85,110–116; v42_service_overlay.py L168–213; v41_static_overrides.py L12–53; prepare_blocked_sources_v41.py L48–64,121–124,208–284; v41_reviewed_unreachable.py L9–39; validate_v41_release_gate.py L144–173,216–220,274–275. .github/reachability/EXACT_PROBE.md L1–69; .github/scripts/v41_vpn_exact_probe.py L1–173 (blob 907e546da09bbe326a06211a97e7bcd41ae70608); v41_vpn_gate.py L32–33,50–65,105–217 (filtered),269–310 (function map),316–407,433–523; v41_vpn_netns_exec.sh L2,46–80 (filtered); .github/workflows/v41-ru-vpn-exact-probe.yml L3–111 (blob cb0d4d68e77c59d2d38826b1b1414d666c85c9a6); .github/scripts/v42_review_schedule.py L31–76,90–155,770–938,1290,1338–1351,1479,1686,1826–1862; .github/workflows/v42-daily-maintenance.yml L39,178–198; v42-quality-audit.yml L22,87–93; geoip-v41.yml L451–478. Historical v41 reachability docs not reread: EVIDENCE §9.3 establishes legacy six /24 unused in v42 and empty current retention; no historic measurement treated as fresh RF. Tried v41_reviewed_reachable_cdn.py and two guessed maintenance .py paths, 404; actual CDN handling found in overlay and review_schedule; no inference from missing names.

Focused tests inspected (not executed): test_v41_corporate_priority.py L24–52, test_prepare_blocked_sources_v41.py L53–94,184–212,254–293 (function/assert filters), test_v41_reachability_integration.py L21–119 (selected asserts), test_v41_temporary_retention.py L49–80, test_v42_policy.py L10–47, test_v41_vpn_exact_probe.py L27–108, test_v41_vpn_gate.py L30–157 (function map). Prior shared infra/IPv6 test evidence reused. All 15 requested scenarios traced to actual branches, not execution of Python/Go. Independent finite Boolean point oracle used in JS execution: 26 assertions passed over actual set precedence abstraction (private/mandatory/external, geographic C/H exceptions, unreachable K, guards, regional/static/retention/advisory); no runtime pipeline, CIDR parser, live probe, health or compiler execution. Guard predicates treated as given; no test counts from production invented. New hypotheses: F-029 unannounced and missing reachable renew; F-030 bool truthiness/default provider and BGP unavailable vs retirement; F-031 CLI no regional_probe_evidence; F-032 v4 only; F-033 public DNS; F-034 HEAD transport; F-035 one VPN exit/metadata provenance; F-036 retention due continues positive and pending carve fails; F-037 regional origin metadata not applied as conditional mask; F-038 arbitrary public tuple (bounded manual); F-039 nondefault CIDR evidence URL not scope proof. Current registries empty for reviewed unreachable/reachable and temporary retention per §9.3; no observed current misroute attributed to latent issues. Existing source and BGP limitations carried forward rather than duplicated.

External documentation checked: Atlas user-defined/API definitions, OONI interpretation and web-connectivity spec search, Globalping API spec and terms, GitHub secure runner reference; links in REACHABILITY_AND_VALIDATION.md §6. No live Atlas/OONI/Globalping query, no own RU/foreign probe access, no runner registration or actual RF/v6 tests, no price/credit availability or operator sampling validation. Proposed budgets/quorum/grace are design defaults, not observations. No historical RFC/host measurement assumed current. No actual production code/test execution (connector API only), no measured false routing, no local Git. Full 15 scenario traces and design, all 9 queue triggers and 7 claims, test plan and explicit Stage 10 stub in REACHABILITY_AND_VALIDATION.md. F-029…F-039 13 columns, contiguous; all existing lines preserved. Atomic tree commit limited to three audit files; compare before ref update and after update separately. No PR/merge/workflow dispatch. Final compare and SHA reported in chat.

## 12. Этапы 7–9 / раздел 18 — lifecycle, automation, reliability (2026-12-10)

Parent audit 21699076a61c1721a126f09d15c1067d3827f546; pinned main 6340b66b305b9af2607fba1fde25c4e5cb9aef9f, release ead523e196c5536362625d7cb1bc2e3698117bd3, cdn 7afb934290911928942c69ff7d60738f195179af. Previous EVIDENCE, FINDINGS tail F-039 and architecture/reachability key sections reused; no repeated Actions metadata, no clone. Contents API directory names for .github/scripts and workflows used to find actual files. Targeted rereads justified by publication/security/fallback/parity scope. Source file/line evidence:
- workflows/geoip-v41.yml L25–39,139–140,184–245,358–377,487–595,1123–1169,1191–1197,1700–1916 (selected lines); v42-daily-maintenance.yml L4–5,29–51,76–84,187–250; v42-asn-auto-admission.yml L4–5,29–51,76–84; v42-quality-audit.yml L4–5,13–32,67–76; v42-production-health.yml L1–119,120–190 selected; geoip-v41-cdn-repair.yml L6–32; geoip-v41-lint.yml L11–17,45–52; prefix-audit-validation.yml L6–19,181–211; v41-cdn-asn-evidence.yml L8–9,23,42; v41-client-dns-validation.yml L12–25,37–44,68; compare-v34-v41.yml L10–20,41,132; legacy geoip-v38/v39 headers and selected action/download lines only, no full legacy re-audit. Manual RF workflow from §11 reused.
- scripts/download_v41_build_inputs.sh L29–105,130–164,260–300; validate_v41_download.py L26–85,89–121,139–157; build_rir_rukzby_prefixes.py L37–42,73–86; validate_v41_source_health.py L27–59,65–108,111–130; validate_v41_publication_bounds.py L10–120,128–160; requirements-ci-tests.txt L3–16; install_v41_rule_compilers.sh L3–31; verify_v41_publication_candidate.sh L3–34,39–87.
- scripts/build_v41_srs.py L15–81; build_v41_mrs.py L19–92,115–120; test_build_v41_srs.py L13,42–55; test_build_v41_mrs.py L21–63,77–101; test_v41_publication_workflow.py L188–250; test_v41_cdn_repair.py L88–113. Tests inspected by selected function/assert lines, not executed.
- scripts/publish_v41_git_refs.sh L3–82; publish_v41_snapshot_release.sh L4–37; promote_v41_release.sh L19–98; verify_v41_rolling_release.sh L14–43; deliver_v41_cdn.sh L4–65; publish_v41_cdn_branch.sh L19–89; verify_v41_cdn_readback.sh L17–87; purge_v41_jsdelivr.sh L7–71; repair_v41_cdn.sh L12; v42_production_health.py L60–62,239–347,354–535; v42_state_sync.py selected L124–226,392–415,430–539,637–701. Earlier review and state evidence §9/11 reused. Guessed installer/test paths returned 404; actual install_v41_rule_compilers.sh and test_build_v41_{srs,mrs}.py found through directory listing; missing names not findings.
- Hypotheses: F-040 release promoted before rolling, mismatch warning not transaction resume; current health only bounded retry/repair in inspected path; F-041 dispatch/latest-run race; F-042 active_pr_locked gates entire maintenance batch; F-043 byte guard <50% not semantic comparison; F-044 required mirror exhaustion fails (RIR age -1..14 days), compiler cache not verified source fallback; F-045 write permissions across maintenance/health job; F-046 unhashed ruff and system-site environment; F-047 allowed manual v41.N conflicts with health run-specific tag identity. No actual current misroute, security incident, partial publication or manual-tag incident inferred. F-003/004/007/019/027/029–039 not duplicated. All eight new findings 13 columns. No measured performance/false routing/availability/cost, no test execution/offline replay, no live CDN/rolling bytes, source freshness or GitHub quota/settings verification, no local Git, no raw binary/large CIDR dump output. Static code only; historical nondefault writers not exhaustively traced. Proposed TTL/quorum/budget/SLO and rollback authority require calibration/approval, no production implementation. All 26 directions covered in AUTOMATION_ROADMAP.md, architecture cross-linked. Atomic audit-only tree commit and compare before/after ref update; final SHA/compare in chat, not circular in committed content. No PR, workflow dispatch, merge or production ref updates.

## 13. Этапы 10–11 — метрики и внешние решения (2026-12-10)

Parent audit c823855277a94fe90d3d9460da5268ca6870759d; pinned main 6340b66b305b9af2607fba1fde25c4e5cb9aef9f, release ead523e196c5536362625d7cb1bc2e3698117bd3, cdn 7afb934290911928942c69ff7d60738f195179af. Contents API prior EVIDENCE, SOURCE_EVALUATION, FINDINGS header/tail and ID/title map, REACHABILITY_AND_VALIDATION §6–7.1/stub, AUTOMATION_ROADMAP §7–8/18, SOURCES_AND_COVERAGE sections. No repeated main reads, Actions metadata, clone, raw CIDR/BGP dumps or binary reads. Existing evidence citations reused; not claiming exhaustive new code inspection. Stage10 21 metrics M01–21 with formulas, data, automated computation, meaning, limitations, warning/block; independent stratified panel and confidence/unknown method. No actual precision/recall/cost/latency measurements, no sample collected, no new test execution. F-049 audit design inconsistency 7/30d versus 48h max; conservative 48h chosen for proposed design only, not current production or calibrated policy. No newly confirmed production error; F-048/050/051/052 limitations or hypotheses. F-048–052 contiguous 13 columns, prior findings preserved.

External evidence via web search/open 2026-12-10 (indexed documentation, not live endpoint tests; results may be cached). E01 [RIS Live](https://ris-live.ripe.net/manual/): Official current docs, same RIS lineage.
E02 [RouteViews API](https://api.routeviews.org/docs/): Official API docs current.
E03 [BGPKIT Parser](https://github.com/bgpkit/bgpkit-parser/releases): Release page found; repository activity Nov 2026 surfaced.
E04 [IPinfo Lite](https://ipinfo.io/developers/lite-api): Official Lite API docs indexed; token/terms verify.
E05 [CAIDA AS Rank](https://asrank.caida.org/doc): Official API docs current.
E06 [PeeringDB API](https://docs.peeringdb.com/api_specs/): Official API documentation reachable.
E07 [MaxMind GeoLite](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/): Official docs current.
E08 [RFC 9632](https://www.rfc-editor.org/rfc/rfc9632.html): IETF standard published; replaces earlier discovery spec.
E09 [Routinator](https://routinator.docs.nlnetlabs.nl/en/stable/): NLnet Labs stable docs recently indexed.
E10 [RIPE Atlas](https://atlas.ripe.net/docs/getting-started/user-defined-measurements/): Official docs current; actual RU probes/credits unknown.
E11 [Globalping](https://globalping.io/): Official site reachable; probe availability not verified.
E12 [OONI data](https://docs.ooni.org/data): Official data docs current; actual RU records not queried.
E13 [AWS service/region ranges](https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-ranges.html): Official docs current, JSON feed not fetched.
E14 [Cloudflare IP documentation](https://developers.cloudflare.com/fundamentals/concepts/cloudflare-ip-addresses/): Official docs recently updated; range feed not fetched.
E15 [IANA RDAP bootstrap + RIR RDAP](https://www.iana.org/numbers/registries): Official bootstrap registry and ARIN RDAP docs available.
E16 [NRO transfer statistics candidate](https://www.nro.net/about/rirs/statistics/transfer-statistics/): UNVERIFIED: URL inaccessible via web tool.
E17 [DuckDB / Parquet](https://duckdb.org/docs/stable/data/parquet/overview): Official stable docs current.
E18 [Hypothesis](https://hypothesis.readthedocs.io/en/latest/): Official docs reachable and changelog; pin chosen version/hashes.
E19 [Tranco](https://tranco-list.eu/): Official research site accessible with archived list IDs.
E20 [CAIDA AS Classification methodology](https://www.caida.org/catalog/datasets/as-classification/): Historical methodology accessible; ongoing dataset freshness/support NOT verified. Additional official docs: [CAIDA BGPStream](https://bgpstream.caida.org/data), [Routinator manual](https://routinator.docs.nlnetlabs.nl/en/stable/manual-page.html), [Atlas API](https://atlas.ripe.net/docs/apis/), [OONI interpretation](https://ooni.org/support/interpreting-ooni-data/), [ARIN RDAP](https://www.arin.net/resources/registry/whois/rdap/), [AWS JSON schema](https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-syntax.html). BGPKIT repo activity surfaced Nov 16 2026 and release listing, no release version asserted. CAIDA classification historical methodology uses old Alexa inputs; no current dataset release confirmed. NRO proposed transfer-statistics URL inaccessible via web tool: E16 unverified, requires actual authoritative endpoint discovery, no integration claim. 19/20 documentation accessible; 0/20 operational endpoints/data sets tested live; E20 ongoing support unverified separately. No live BGP/RPKI/geofeed/RDAP queries, no source downloads, no RU/foreign probes, no real API quota/terms/licensing or cost validation. External dependencies not installed. All proposals conditional on license/terms, data freshness, pilot and explicit approval. Source TSV additions retain 14 columns and mark advisory/shadow. No PR, workflow dispatch, merge or production changes. Compare main...candidate and main...audit after ref update; results reported in chat, not asserted in this commit.

## 14. Финальная документальная сверка (2026-12-10)

Parent audit 2e2a05cce4ffe2671b2b8278320a8e7cfec3fd13. Через GitHub Contents API прочитаны семь audit-файлов, без повторного чтения production sources/дампов или запуска тестов. F-049 сохранён как исторически найденное противоречие: прежнее предложение 7/30 дней отменено; единый проектный HOLD <=48h для всех классов, без расширения scope, stale mandatory evidence или отсрочки hard exclusions. Обе §7.1 и калибровка согласованы. Счётчик матрицы актуализирован с 36 до 50 после Этапа 11; исправлен якорь §6 sources. Заглушка Этапа 10 заменена полноценной спецификацией 21 метрики на предыдущем этапе; упоминания прежнего stub в §13 — журнал выполненных действий, не незавершённая задача. FINDINGS.tsv и SOURCE_EVALUATION.tsv без изменений: 52 ID, P0=0, P1=26, P2=25, P3=1; 13/14 полей; 50 source rows. README содержит 6 групп рекомендаций, ссылки на семь документов и ограничения. Итоговый compare, production refs и PR/пассивный CI проверяются после коммита и сообщаются отдельно, без самоссылки на SHA будущего коммита. Точный исходный текст раздела 21 ТЗ не доступен; сверка по явно перечисленным требованиям пользователя, без утверждения о проверке неизвестных пунктов.
