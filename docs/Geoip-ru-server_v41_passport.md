# Паспорт GeoIP DIRECT RU + BY + KZ: production v42

Актуальный паспорт проекта и архитектуры для `main` (зафиксированный кодовый базовый коммит `f8437b11613dbb92ae91a1209417fe432c78b2ec`, PR #94–100). Контрольные количественные показатели приведены по опубликованному снимку `geoip-v41-snapshot-48039325241.1` и не являются неизменными размерами ежедневных сборок. Исторический паспорт v41 и его исходные свидетельства сохранены [в истории Git](https://github.com/SpeedeMiner/Geoip-ru-server/blob/985f2ea22281e0dc636c03264d21f4a841b79ba1/docs/Geoip-ru-server_v41_passport.md).

## Назначение и семантика

`RU` — категория маршрутизации DIRECT, а не база физической геолокации. В неё входят сети RU/BY/KZ, выбранные анонсы региональных и корпоративных ASN, проверенные сервисные маршруты и явно разрешённые статические/операторские префиксы. `PRIVATE` содержит локальные и специальные адреса и всегда имеет приоритет над `RU`.

Для клиентов публикуются:
- `geoip_RU.dat` (Xray/V2Ray) — содержит только `RU` и `PRIVATE`;
- `geoip_RU.srs` и `geoip_PRIVATE.srs` (sing-box) — бинарные rule-set, эквивалентные категориям DAT;
- `geoip_RU.mrs` (mihomo) — бинарный `ipcidr` rule-provider для `RU` (`geoip_PRIVATE.mrs` не публикуется из-за поведения `Unmap()` в mihomo для `::ffff:0:0/96`; см. [совместимость MRS](V41_MIHOMO_MRS_COMPATIBILITY.md)).

Инструкции по подключению и клиентские URL приведены в [README](../README.md).

## Архитектура production v42 и Quality Audit

Система состоит из двух изолированных контуров: ежедневного production-конвейера (`.github/workflows/geoip-v41.yml`, `V42_PIPELINE_MODE=v42`) и еженедельного read-only аудита качества (`.github/workflows/v42-quality-audit.yml`).

```mermaid
flowchart TD
    subgraph PROD["Production v42 (geoip-v41.yml)"]
        P1["Проверенные источники и реестры<br/>RIR RU/BY/KZ, ipverse, RISwhois,<br/>корпоративные ASN, Service Overlay, блоки"]
        P2["Go BGP extractor<br/>(V42_BGP_INDEX_ENGINE=go)"]
        P3["Python v42 policy builder<br/>(build_v42_policy.py + build_v41_overlay.py)"]
        P4["Сборка допуска и приоритеты<br/>Authoritative Core, CORE_CORPORATE, LOCAL_CLOUD,<br/>проверенный BYOIP, Verified Service Overlay"]
        P5["Защитные слои и исключения<br/>Global Guard, IPv6 Guard,<br/>PRIVATE, Telegram, Hard Exclusions"]
        P6["Production Gates и Format Parity<br/>Hard Policy Gate, Golden Fixtures, Bounds, DAT=SRS=MRS"]
        P7["Клиентские артефакты<br/>DAT / RU SRS / PRIVATE SRS / RU MRS"]
        P8["Публикация<br/>GitHub Release (release / snapshot) + jsDelivr (@cdn)"]

        P1 --> P2 --> P3 --> P4 --> P5 --> P6 --> P7 --> P8
    end

    subgraph AUDIT["Quality Audit — Read Only (v42-quality-audit.yml)"]
        A1["Внешние исследовательские API<br/>RIPEstat, RIPE DB, DoH (dns.google)"]
        A2["ASN Monitoring<br/>(234 корпоративных + 6 Overlay)"]
        A3["ASN Discovery<br/>(ORG/MNT, ротация курсора)"]
        A4["DNS/BGP Recall & Precision<br/>(47 контрольных доменов)"]
        A5["Review Schedule<br/>(сроки пересмотра TSV)"]
        A6["Отчёты и кэш<br/>JSON / Markdown / Baseline (30 дней)"]
        A7["Ручное ревью оператором"]
        A8["Валидированный PR + CI"]

        A1 --> A2
        A1 --> A3
        A1 --> A4
        A2 --> A6
        A3 --> A6
        A4 --> A6
        A5 --> A6
        A6 --> A7 --> A8
    end

    P8 -. "Published inputs (read-only, SHA-256)" .-> A4
    P1 -. "Read-only реестры" .-> A2
    P1 -. "Даты пересмотра" .-> A5
    A8 -. "Подтверждённые изменения политики" .-> P1
```

**Ключевые границы изоляции:**
- Production не обращается к исследовательским API (`RIPEstat`, `RIPE DB inverse search`, `dns.google`) и не зависит от них.
- Quality Audit работает с правами `contents: read`, не изменяет production-реестры и ничего не публикует.
- `DNS/BGP Recall & Precision` проверяет именно опубликованный `geoip_RU.dat` из ветки `release` (предварительно сверяя SHA-256 с `geoip_RU_v41_release_manifest.json`).
- Новые кандидаты ASN исследуются автоматически ([`v42_asn_research.py`](../.github/scripts/v42_asn_research.py)) и при выполнении всех детерминированных критериев передаются в автоматический PR-контур ([`v42-asn-auto-admission.yml`](../.github/workflows/v42-asn-auto-admission.yml)) через валидированный PR и CI; недостаточно исследованные кандидаты автоматически перепроверяются по расписанию без ручного участия владельца.

## Источники данных, сборка и порядок политики

1. **Нормализация и извлечение BGP:**
   - **Go BGP extractor** (`V42_BGP_INDEX_ENGINE=go`, Python-реализация сохранена для отката) индексирует архив `as-ip-blocks.tar.gz` (ipverse `aggregated.json`, окно наблюдений до 90 дней) и извлекает origin-префиксы.
   - **Python v42 policy builder** ([`build_v42_policy.py`](../.github/scripts/build_v42_policy.py) и [`build_v41_overlay.py`](../.github/scripts/build_v41_overlay.py)) в режиме `V42_PIPELINE_MODE=v42` использует сокращённый профиль входов без legacy-базы v37 на диске и без временного production-retention (`v41-temporary-release-retention.tsv` пуст).
2. **Authoritative и Advisory источники:**
   - **Authoritative Core:** делегированные ресурсы RIR (RU/BY/KZ) и IANA, выбранные региональные origin ASN (RU/BY/KZ) из ipverse, статические overrides ([`v41-static-overrides.tsv`](../.github/data/v41-static-overrides.tsv)), проверенные операторские префиксы ([`v41-reviewed-operator-prefixes.tsv`](../.github/data/v41-reviewed-operator-prefixes.tsv), лимит 121 запись), защищённые корпоративные классы и `Verified Service Overlay`.
   - **Advisory / Evidence-only:** `SHARED_INFRA` (кроме `LOCAL_CLOUD`) в режиме `classification-only-v1`, а также фиды Hydra (`DIRECT`/`WHITELIST`), W1ZARDZ, `ipsum.lst` и исторические списки (не дают самостоятельного допуска в `RU`).
3. **Последовательность применения политики и приоритеты:**
   - `PRIVATE` имеет абсолютный приоритет над `RU` и всеми исключениями.
   - Обязательные точные IP/CIDR-блокировки ([`v41-reviewed-rkn-ip-records.tsv`](../.github/data/v41-reviewed-rkn-ip-records.tsv)) и официальный Telegram ([`v41-telegram-official-cidrs.txt`](../.github/data/v41-telegram-official-cidrs.txt)) вычитаются из `RU` даже для защищённых классов.
   - `CORE_CORPORATE`, проверенный `BYOIP` и `LOCAL_CLOUD` защищены от внешних subnet-масок (`subnet.lst`, авто-вычитание не шире `/16` IPv4 и `/112` IPv6) и DNS-производных (`ip.lst`, `ipresolve.lst`). `LOCAL_CLOUD` остаётся подчинён явным географическим admission-исключениям.
   - Явные географические admission-исключения ([`v41-regional-admission-exclusions.tsv`](../.github/data/v41-regional-admission-exclusions.tsv), [`v41-reviewed-ipv6-admission-exclusions.tsv`](../.github/data/v41-reviewed-ipv6-admission-exclusions.tsv)) и подтверждённая IP-недоступность ([`v41-reviewed-unreachable.tsv`](../.github/data/v41-reviewed-unreachable.tsv)) применяются с сохранением защищённого ядра.
   - Подробнее приоритеты и исключения описаны в [политике v42](GEOIP_RU_V41_POLICY.md) и [политике SHARED_INFRA](V42_SHARED_INFRA_CLASSIFICATION.md).

## Защитные механизмы

- **Global Guard ([`v41_global_guard.py`](../.github/scripts/v41_global_guard.py) и [`v41_global_infrastructure_guard.py`](../.github/scripts/v41_global_infrastructure_guard.py)):** запрещает попадание `AS714` и записей `DENY_GEOIP_ONLY` из [`v41-global-infrastructure-asns.tsv`](../.github/data/v41-global-infrastructure-asns.tsv) в корпоративный реестр, политику, `Verified Service Overlay` и `RU` без независимого подтверждения.
- **Unobserved Non-Regional IPv6 Guard (`v41_unobserved_ipv6_guard.py`):** предотвращает неконтролируемое расширение ненаблюдаемых нерегиональных IPv6-маршрутов.
- **Hard Exclusions и Telegram protection:** гарантируют отсутствие пересечения `RU` с `PRIVATE`, официальным Telegram и подтверждёнными точными блокировками.
- **Hard Policy Gate, Golden Routing Fixtures (36 сценариев / 88 маршрутов) и Format Parity:** проверяют 0/0 потерь допустимого защищённого пространства, корректность клиентских маршрутов и тождественность IPv4/IPv6-интервалов между DAT, RU SRS и RU MRS.
- **Publication Bounds:** контролируют максимальные пороги размера и прироста/убыли адресов относительно предыдущего `release` без override для штатных сборок.

## Корпоративный реестр ASN и гарантия покрытия

Авторский реестр фиксирует конкретные origin ASN организаций и инфраструктурных провайдеров, включая зарубежные сети российских компаний. Это не список всех ASN страны и не рекурсивный импорт соседей, upstream или клиентов.

| Класс | ASN в реестре | Роль |
| --- | ---: | --- |
| `CORE_CORPORATE` | 133 | Защищённый корпоративный допуск |
| `SHARED_INFRA` (включая `LOCAL_CLOUD`) | 101 | — |
| ↳ в том числе `LOCAL_CLOUD` | 14 | Защищённый облачный допуск (атрибут `SHARED_INFRA`) |
| ↳ обычный `SHARED_INFRA` | 87 | Классификация и provenance (`classification-only-v1`), без самостоятельного допуска |
| **Всего корпоративных ASN** | **234** | Реестр [geoip_RU_company_asns.tsv](../.github/data/geoip_RU_company_asns.tsv) и [geoip_RU_company_asn_policy.tsv](../.github/data/geoip_RU_company_asn_policy.tsv) |
| `VERIFIED_SERVICE_OVERLAY` (отдельный реестр) | 6 | Сервисные ASN ([v42-verified-service-overlay.tsv](../.github/data/v42-verified-service-overlay.tsv)) |

`LOCAL_CLOUD` (14 ASN) входит в состав `SHARED_INFRA` (101 ASN) и не суммируется повторно.

**Различие между ipverse и живым мониторингом RIPEstat:**
- По закреплённому BGP-снимку ipverse (релиз `dfcee8e4bf69ac16d012e41401ab7c38d24db0fe`) BGP-данные наблюдаются для **228** из 234 корпоративных ASN (6 ASN не имеют наблюдаемых префиксов в окне ipverse).
- Живой еженедельный мониторинг `v42-quality-audit.yml` через RIPEstat проверяет **240** целевых ASN суммарно (**234** корпоративных ASN + **6** ASN из `Verified Service Overlay`). Эти метрики относятся к разным источникам и не взаимозаменяемы.

**Hard Policy Gate (снимок `geoip-v41-snapshot-48039325241.1`) — PASS:**

| Защищённый класс | Допустимые IPv4 | Покрытие IPv4 | Покрытие IPv6 | Потери адресов / CIDR |
| --- | ---: | ---: | ---: | --- |
| `CORE_CORPORATE` | 582 400 | 100% | 100% | 0 / 0 |
| `LOCAL_CLOUD` | 1 088 256 | 100% | 100% | 0 / 0 |
| `VERIFIED_SERVICE_OVERLAY` | 17 408 | 100% | 100% | 0 / 0 |
| Проверенный `BYOIP` | 0 | н/п | н/п | 0 / 0 (пустой реестр) |

Числа `eligible` относятся к проверяемым множествам Hard Policy Gate после обязательных исключений, а не к полному сырому BGP-инвентарю и не к уникальному вкладу класса. Гарантия 100% означает отсутствие потерь допустимого защищённого пространства в итоговом `RU`, а не доступность каждого сервиса из РФ.

## Verified Service Overlay

Отдельный кураторский реестр [`.github/data/v42-verified-service-overlay.tsv`](../.github/data/v42-verified-service-overlay.tsv) для российских сервисных инфраструктур на зарубежных ASN. Префиксы извлекаются из закреплённых BGP-инвентарей (ipverse и RISwhois с порогом видимости пиров `>= 5`).

| ASN | Сервис | Страна RIR | Дата ревью | `excluded_prefixes` | IPv4 в снимке `48039325241.1` |
| --- | --- | :---: | :---: | --- | ---: |
| `AS200449` | Qrator Labs | `CZ` | `2026-12-06` | `-` | 2 560 |
| `AS209671` | Qrator Labs | `CZ` | `2026-12-06` | `-` | 1 792 |
| `AS211112` | Qrator Labs | `AE` | `2026-12-06` | `-` | 768 |
| `AS202614` | Kinescope | `NL` | `2026-12-06` | `-` | 256 |
| `AS59796` | StormWall | `SK` | `2026-12-07` | `-` | 4 608 |
| `AS59692` | DDoS-Guard / IQWeb | `AE` | `2026-12-08` | 6 сторонних `/24` | 7 424 |
| **Всего** | **6 ASN** | — | — | **6 `/24` на `AS59692`** | **17 408** |

**Точечные исключения `excluded_prefixes` для `AS59692` (PR #96):**
- `31.57.152.0/24`
- `45.135.239.0/24`
- `89.125.171.0/24`
- `89.219.1.0/24`
- `93.171.200.0/24`
- `181.214.208.0/24`

Эти шесть сторонних зарубежных сетей исключены из сервисного допуска конкретного `AS59692` (внутри `v42-verified-service-overlay.tsv`), но **не** внесены в глобальные жёсткие исключения (`blocked_ip_exclusions`), чтобы не блокировать возможные независимые законные маршруты.

## Публикация, CDN, Quality Audit и Offline Replay

- **Публикация:** выполняется только при сборках из `main` или по расписанию (`45 3 * * *` UTC). Сначала создаётся версионированный тег и Release (`geoip-v41-snapshot-<run>.<attempt>`), проверяется обратное чтение архивов, затем fast-forward обновляется ветка `release`, rolling-релиз `latest-geoip-client-v41` и клиентская ветка `cdn` (4 бинарника + `geoip_RU.mrs.sha256sum`) с best-effort сбросом и проверкой jsDelivr ([подробнее о CDN](V41_CDN_CACHE_REFRESH.md)).
- **Quality Audit:** еженедельный (`17 3 * * 0` UTC) и ручной read-only workflow [`.github/workflows/v42-quality-audit.yml`](../.github/workflows/v42-quality-audit.yml) ([документация](V42_QUALITY_AUTOMATION.md)).
- **Offline Replay:** утилита [`.github/scripts/verify_v41_snapshot_replay.py`](../.github/scripts/verify_v41_snapshot_replay.py) позволяет восстановить 38 входных файлов по закреплённому манифесту и независимо сверить 4 клиентских файла и их суммы ([инструкция](V41_OFFLINE_SNAPSHOT_REPLAY.md)).

## Контрольные показатели и статистика

### Базовый снимок production v42 (после PR #96–#99)

- **Snapshot tag:** [`geoip-v41-snapshot-48039325241.1`](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-48039325241.1)
- **Дата и время публикации:** `2026-12-08T10:29:09Z` (отчёт качества `10:27:14Z`, статистика ASN `10:25:28Z`)
- **Production run ID:** [`48039325241`](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48039325241)
- **Source commit:** `73881ec5a19f8b7be94b1054f3d3b5ca7fbcd8f7`
- **Release branch SHA:** `dfcee8e4bf69ac16d012e41401ab7c38d24db0fe`
- **CDN branch SHA:** `752ef90414281ec36f983ad603b766a7531919c9`
- **Источники статистики:** [`geoip_RU_v41_manifest.json`](https://github.com/SpeedeMiner/Geoip-ru-server/blob/dfcee8e4bf69ac16d012e41401ab7c38d24db0fe/geoip_RU_v41_manifest.json), [`geoip_RU_quality_report.txt`](https://github.com/SpeedeMiner/Geoip-ru-server/blob/dfcee8e4bf69ac16d012e41401ab7c38d24db0fe/geoip_RU_quality_report.txt), [`geoip_RU_BY_KZ_asn_stats.txt`](https://github.com/SpeedeMiner/Geoip-ru-server/blob/dfcee8e4bf69ac16d012e41401ab7c38d24db0fe/geoip_RU_BY_KZ_asn_stats.txt).

| Показатель | Значение контрольного снимка |
| --- | ---: |
| IPv4-адресов RU | 51 965 372 |
| IPv4 CIDR | 12 001 |
| IPv6 CIDR | 2 565 |
| Всего RU CIDR | 14 566 |
| `geoip_RU.dat` | 179 531 Б |
| `geoip_RU.srs` | 64 674 Б |
| `geoip_PRIVATE.srs` | 228 Б |
| `geoip_RU.mrs` | 75 106 Б |
| `Verified Service Overlay` IPv4 | 17 408 |
| `AS59692` IPv4 после исключений | 7 424 |

### Региональная статистика RIR и ipverse (снимок `48039325241.1`)

| Показатель | Значение |
| --- | ---: |
| Зарегистрированные RIR ASN RU | 5 786 |
| Зарегистрированные RIR ASN BY/KZ | 388 |
| Выбранные региональные или корпоративные ASN с BGP-данными | 5 346 |
| Зарегистрированные BY/KZ ASN с анонсами | 337 |
| Корпоративные ASN в реестре / с BGP-данными ipverse | 234 / 228 |
| Уникальные RU-origin CIDR | 21 563 |
| Уникальные BY/KZ-origin CIDR | 2 157 |
| Уникальные корпоративные origin CIDR (ipverse + static overrides) | 5 203 |
| IPv4 в сыром корпоративном origin-инвентаре | 24 979 968 |

Слои пересекаются: счётчики нельзя складывать и считать итоговым `DIRECT` или уникальным вкладом. Наблюдения ipverse `aggregated.json` охватывают окно до 90 дней и не являются полной текущей RIB. RIR отражает регистрацию, а не физическую геолокацию.

### Исторический срез покрытия ключевых организаций (PR #78, архив)

Ниже приведена историческая матрица `ipverse ∩ DIRECT` из [PR #78](https://github.com/SpeedeMiner/Geoip-ru-server/pull/78) (не пересчитывается поасеново при каждой сборке; на том срезе 100% означает полное покрытие наблюдаемых IPv4 перечисленных ASN). После перехода обычного `SHARED_INFRA` в `classification-only` сохранение покрытия StormWall `AS59796` через `VERIFIED_SERVICE_OVERLAY` подтверждено в [PR #80](https://github.com/SpeedeMiner/Geoip-ru-server/pull/80).

| Организация / сервис | Проверенные ASN | IPv4 DIRECT / наблюдаемые (срез PR #78) |
| --- | --- | --- |
| НСПК / СБП | `AS50339`, `AS21292`, `AS41185`, `AS41187`, `AS60967` | 100% у каждого |
| Сбербанк / ВТБ / Альфа-Банк / Т-Банк / Газпромбанк | `AS35237`, `AS41551`, `AS15632`, `AS43399`, `AS35022` | 3 584 / 512 / 3 584 / 3 328 / 768 (100%) |
| Банки РБ и РК (Белинвестбанк, Сбербанк РБ, Kaspi, Halyk, БЦК, Процессинг РК) | `AS51365`, `AS62170`, `AS35673`, `AS39433`, `AS43601`, `AS44288` | 256 / 256 / 1 024 / 1 536 / 512 / 256 (100%) |
| Qrator Labs / Kinescope / StormWall / Servicepipe | `AS197068`, `AS200449`, `AS209671`, `AS211112`, `AS202614`, `AS43298`, `AS59796`, `AS201706` | 100% у каждого |
| DDoS-Guard (исторический срез PR #78) | `AS57724` | 9 214 / 9 216 (99,978%, 2 IPv4 в hard exclusions) |

## Ограничения

- Попадание в `RU` не доказывает физическую геолокацию в РФ и не гарантирует доступность каждого сервиса на общем IP.
- На общих CDN/облачных адресах доменные правила клиента (`PROXY`/`DIRECT`) должны идти выше IP-правил `RU`.
- Измерения выборочного DNS/BGP-аудита (47 доменов) контролируют регрессии на контрольной группе, а не глобальную точность GeoIP.
