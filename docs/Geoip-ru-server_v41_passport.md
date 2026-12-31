# Паспорт GeoIP DIRECT RU + BY + KZ: production v42

Этот документ описывает текущее состояние `main`. Версия production-контракта — `v42-core-v2`, профиль источников — `v42-authoritative-core`, `core_blocks=true`. Нормализованный manifest использует schema `v42-core-v2`. Изменения этого документа и политики документационные и не меняют `geoip_RU.dat`.

## Назначение

`RU` — категория маршрутизации DIRECT для отобранных сетей RU/BY/KZ, проверенных корпоративных и сервисных маршрутов и разрешённых статических префиксов. Категория не гарантирует физическую геолокацию адреса или доступность любого сервиса. `PRIVATE` содержит локальные и специальные адреса и имеет приоритет над `RU`.

Клиентские форматы:

- `geoip_RU.dat` — Xray/V2Ray, содержит категории `RU` и `PRIVATE`;
- `geoip_RU.srs` и `geoip_PRIVATE.srs` — sing-box rule sets;
- `geoip_RU.mrs` — mihomo `ipcidr` rule provider;
- `geoip_RU.txt`, `geoip_RU_v4.txt`, `geoip_RU_v6.txt` — текстовые CIDR-представления.

Инструкции по подключению находятся в [README](../README.md).

## Архитектура

Production-сборка и контроль качества — Go workflow и Go-инструменты `geoip-ctl`. Основной workflow: [`.github/workflows/geoip-v41.yml`](../.github/workflows/geoip-v41.yml). Активен единый профиль `v42-core-v2` и `v42-authoritative-core`. Release manifest и normalized manifest связывают входы, provenance и выходы хешами.

```mermaid
flowchart TD
    A[Закреплённые upstream и registry inputs] --> B[Нормализация и BGP index]
    B --> C[Authoritative Core v42]
    D[Block inputs и reviewed exclusions] --> C
    E[Корпоративные registry и service overlay] --> C
    C --> F[geoip-ctl build]
    F --> G[DAT, SRS, MRS и CIDR]
    F --> H[Manifest, provenance и отчёты]
    G --> I[Release snapshot и CDN]
    H --> J[PR gates, quality audit и production health]
```

Quality Audit и Daily Maintenance — отдельные workflow для оценки качества и обслуживания очередей. Они используют опубликованный артефакт и не меняют контракт production-сборки напрямую. Корректирующие изменения проходят PR проверки.

## Источники и политика

Authoritative Core включает делегированные ресурсы RIR RU/BY/KZ и IANA, выбранные региональные origin ASN, статические overrides, проверенные operator prefixes и защищённые классы. `CORE_CORPORATE`, `LOCAL_CLOUD` и reviewed `BYOIP` проходят coverage gates. Обычный `SHARED_INFRA` классифицируется как `classification-only-v1` и самостоятельно не разрешает включение в `RU`. `VERIFIED_SERVICE_OVERLAY` допускает проверенные сервисные маршруты по отдельному реестру.

`PRIVATE`, точные reviewed RKN блокировки и официальные Telegram CIDR исключаются из `RU`. Общие subnet exclusions ограничены политикой; защищённые классы сохраняют допустимое покрытие. Географические exclusions применяются по своим reviewed реестрам. Полные правила приведены в [GEOIP_RU_V41_POLICY.md](GEOIP_RU_V41_POLICY.md).

## Release outputs и артефакты

Production snapshot содержит клиентские файлы и sidecar checksum, manifests, provenance, нормализованные inputs и отчёты. В актуальном workflow output inventory включает:

- клиентские файлы: `geoip_RU.dat`, `geoip_RU.srs`, `geoip_PRIVATE.srs`, `geoip_RU.mrs`, `geoip_RU.txt`, `geoip_RU_v4.txt`, `geoip_RU_v6.txt` и checksum sidecars;
- ASN/RIR результаты: `geoip_RU_BY_KZ_asn_bgp_prefixes.txt`, `geoip_RU_BY_KZ_asn_manifest.txt`, `geoip_RU_BY_KZ_asn_stats.txt`, `geoip_RU_BY_KZ_rir_registered_prefixes.tsv`, `geoip_RU_BY_KZ_rir_stats.txt`, корпоративные ASN prefixes/manifests/policy, `geoip_RU_global_bgp_prefixes.txt` и `geoip_RU_shared_infrastructure_bgp_prefixes.txt`;
- block outputs: `geoip_RU_blocked_ip_exclusions.txt`, `geoip_RU_blocked_ip_exclusions.txt.sha256sum`, `geoip_RU_blocked_review_candidates.tsv`, `geoip_RU_blocked_source_stats.txt`, `geoip_RU_blocked_sources.sha256`;
- manifests и provenance: `normalized/manifest.json`, нормализованные gzip inputs, `geoip_RU_v41_manifest.json`, `geoip_RU_input_provenance.tsv`, `geoip_RU_v41_prefix_provenance.tsv`, `geoip_RU_v41_blocked_provenance.tsv` и `geoip_RU_v41_source_metrics.tsv`;
- quality и source reports: `geoip_RU_quality_report.txt`, `geoip_RU_category_audit.tsv`, `geoip_RU_categories.txt`, `geoip_RU_source_counts.txt`, `geoip_RU_sources.txt`, `geoip_RU_registered_asns.txt`, `geoip_RU_rir_registered_prefixes.txt`;
- release-bound block files: `geoip_RU_v41_blocked_ip_exclusions.txt` и checksum, alongside `geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt`.

Workflow may also attach pinned source archives and checksum files used to reproduce the build. The workflow inventory is authoritative for the exact snapshot contents.

## Проверки и публикация

Pre-publication gates проверяют контракт и source health, provenance, hard exclusions, `PRIVATE`/`RU` disjointness, protected coverage, output formats and manifest-bound hashes. Format parity checks compare address intervals represented by DAT, SRS and MRS. Pull request runs validate candidates but do not publish. Production publishes from `main` or its schedule to a versioned GitHub Release and client branches; use the versioned snapshot for replay and rollback.

Offline replay uses `geoip-ctl restore-snapshot` and `geoip-ctl replay` with a pinned release manifest. The workflow retains versioned inputs and outputs needed for deterministic verification. For quality automation see [V42_QUALITY_AUTOMATION.md](V42_QUALITY_AUTOMATION.md).

## Ограничения

- Включение в `RU` не доказывает физическое расположение адреса.
- Общие CDN и cloud IP могут обслуживать разные домены; клиентские доменные правила должны идти выше IP-категорий.
- DNS/BGP мониторинг оценивает выбранные проверочные наборы и не является доказательством глобальной полноты или достижимости.
