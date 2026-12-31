# Политика маршрутизации GeoIP DIRECT RU, BY и KZ

## Действующий контракт

Ветка `main` использует единый production-контракт: `pipeline_contract=v42-core-v2`, `source_profile=v42-authoritative-core`, `core_blocks=true`. Контракт подтверждается нормализованным манифестом `normalized/manifest.json` и release manifest `geoip_RU_v41_manifest.json`. Сборка и проверки реализованы в Go; входы, манифесты и выходы связываются контрольными суммами.

`RU` — категория маршрутизации DIRECT. Она объединяет основания из Authoritative Core, проверенные корпоративные и сервисные маршруты. Это не утверждение о физическом расположении каждого адреса. `PRIVATE` — отдельная категория со специальными и локальными адресами и абсолютным приоритетом над `RU`.

## Допуск в RU

Authoritative Core (`v42-authoritative-core`) формируется из нормализованных источников:

- делегированные ресурсы RIR для RU/BY/KZ и IANA special-purpose данных;
- выбранные региональные origin ASN RU/BY/KZ из закреплённого BGP-снимка;
- утверждённые статические маршруты из [`v41-static-overrides.tsv`](../.github/data/v41-static-overrides.tsv);
- проверенные операторские маршруты из [`v41-reviewed-operator-prefixes.tsv`](../.github/data/v41-reviewed-operator-prefixes.tsv);
- защищённые корпоративные классы `CORE_CORPORATE`, `LOCAL_CLOUD` и проверенный `BYOIP`;
- кураторский `VERIFIED_SERVICE_OVERLAY` из [`v42-verified-service-overlay.tsv`](../.github/data/v42-verified-service-overlay.tsv).

`SHARED_INFRA`, кроме явно классифицированного `LOCAL_CLOUD`, имеет режим `classification-only-v1`: сам по себе этот класс не разрешает маршрут в `RU`. Для допуска требуется независимое основание. Подробности класса приведены в [V42_SHARED_INFRA_CLASSIFICATION.md](V42_SHARED_INFRA_CLASSIFICATION.md).

## Исключения и порядок приоритетов

1. `PRIVATE` не пересекается с `RU` и имеет наивысший приоритет.
2. Подтверждённые точные IP/CIDR-блокировки из [`v41-reviewed-rkn-ip-records.tsv`](../.github/data/v41-reviewed-rkn-ip-records.tsv) и официальные CIDR Telegram из [`v41-telegram-official-cidrs.txt`](../.github/data/v41-telegram-official-cidrs.txt) исключаются из `RU`, включая защищённые классы.
3. Внешние subnet-маски применяются только в допустимых границах политики; `CORE_CORPORATE`, проверенный `BYOIP` и `LOCAL_CLOUD` защищены от общих внешних масок. Географические admission exclusions и проверенные исключения по недоступности применяются согласно своим реестрам.
4. `CORE_CORPORATE`, `BYOIP` и `LOCAL_CLOUD` проходят coverage gates: допустимые адреса защищённого множества не должны теряться. `LOCAL_CLOUD` также подчинён явным географическим исключениям.
5. Global Infrastructure Guard запрещает неразрешённые инфраструктурные ASN в защищённых реестрах и сервисном overlay. IPv6 guard ограничивает включение ненаблюдаемых нерегиональных маршрутов.

В клиентских конфигурациях доменные правила предшествуют IP-категориям. Затем `PRIVATE` и `RU` направляются в DIRECT, оставшийся трафик — по правилам клиента. См. [README](../README.md#4-порядок-правил-в-xray-sing-box-и-mihomo).

## Блок-входы и артефакты

Активный входной набор содержит `antifilter-subnet.lst`, reviewed RKN records и официальные CIDR Telegram. DNS-производные списки не являются самостоятельным основанием допуска. Итоговые exact/hard exclusions выпускаются отдельным набором:

- `geoip_RU_blocked_ip_exclusions.txt` и `geoip_RU_blocked_ip_exclusions.txt.sha256sum` — канонический hard exclusion output и его checksum;
- `geoip_RU_blocked_review_candidates.tsv` — записи для ревью;
- `geoip_RU_blocked_source_stats.txt` и `geoip_RU_blocked_sources.sha256` — статистика и fingerprints блок-источников;
- `geoip_RU_v41_blocked_ip_exclusions.txt`, `geoip_RU_v41_blocked_ip_exclusions.txt.sha256sum` и `geoip_RU_v41_blocked_provenance.tsv` — release-bound exclusions и provenance.

Основные публикуемые клиентские файлы: `geoip_RU.dat`, `geoip_RU.srs`, `geoip_PRIVATE.srs`, `geoip_RU.mrs`, `geoip_RU.txt`, `geoip_RU_v4.txt` и `geoip_RU_v6.txt`; для файлов выдаются sidecar checksum. Сопутствующие отчёты и данные сборки включают `geoip_RU_v41_manifest.json`, `geoip_RU_v41_prefix_provenance.tsv`, `geoip_RU_v41_source_metrics.tsv`, `geoip_RU_input_provenance.tsv`, `geoip_RU_quality_report.txt`, `geoip_RU_category_audit.tsv`, `geoip_RU_source_counts.txt`, `geoip_RU_sources.txt`, ASN/RIR manifests и statistics, а также `normalized/manifest.json` и нормализованные gzip inputs. Production workflow хранит в snapshot полный актуальный inventory.

## Сборка и публикация

`geoip-ctl build` собирает только контракт `v42-core-v2` с профилем `v42-authoritative-core`. Release manifest связывает клиентские выходы, входную provenance и нормализованный manifest. PR checks проверяют сборку, политику и публикационный preflight; PR-сборки не публикуют клиентские файлы. Публикация выполняется production workflow из `main` или по расписанию, с versioned snapshot, release branch и CDN branch. Для восстановления следует использовать versioned snapshot, а не rolling-ссылку.

Подробности аудита и обслуживания: [V42_QUALITY_AUTOMATION.md](V42_QUALITY_AUTOMATION.md). Архитектурный обзор: [паспорт production](Geoip-ru-server_v41_passport.md).
