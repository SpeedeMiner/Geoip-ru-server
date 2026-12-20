# Паспорт GeoIP DIRECT RU + BY + KZ: production v42

Актуальный паспорт проекта и архитектуры для `main` (зафиксированный кодовый базовый коммит `be4992f18cbe271bbee56e4d08ae069defff92c1`, PR #106–#115). Контрольные количественные показатели приведены по опубликованному снимку `geoip-v41-snapshot-48114674711.1` и не являются неизменными размерами ежедневных сборок. Исторический паспорт v41 и его исходные свидетельства сохранены [в истории Git](https://github.com/SpeedeMiner/Geoip-ru-server/blob/985f2ea22281e0dc636c03264d21f4a841b79ba1/docs/Geoip-ru-server_v41_passport.md).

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
    subgraph PROD["Production & Health"]
        C1["1. Production Build & Publication<br/>(geoip-v41.yml, 03:45 UTC)"]
        C2["2. Production Health<br/>(v42-production-health.yml, 04:30 UTC)"]
        C12["12. Continuous Monitoring<br/>(DNS/BGP + CDN parity)"]
        C1 --> C2
        C2 -->|CDN_STALE bounded repair| C1
        C1 --> C12
    end

    subgraph MAINT["Autonomous Maintenance & Quality"]
        C3["3. Weekly Quality Audit<br/>(v42-quality-audit.yml, Sun 03:17 UTC)"]
        D1["4. Daily Due Maintenance<br/>(v42-daily-maintenance.yml, 05:15 UTC)"]
        C4["ASN Discovery & Monitoring<br/>(v42_asn_audit.py)"]
        C5["Automated Research<br/>(v42-auto-research-v2)"]
        C6["Persistent State<br/>(v42-maintenance-state)"]
        C7["Findings Lifecycle<br/>(v42-findings-v2)"]
        C8["Review Schedule<br/>(10 dated registries)"]
        C9["Admission & Corrective PR<br/>(v42_asn_admission.py / v42_maintenance_actions.py)"]
        C10["Mandatory PR CI<br/>(build, lint, evidence, publish-preflight)"]
        C11["Auto Merge<br/>(AUTO_ADMISSION_TOKEN)"]

        C3 --> C4 --> C5 --> C6
        C3 --> C7 --> C6
        C3 --> C8 --> C6
        D1 --> C7
        D1 --> C8
        C6 --> C9 --> C10
        C10 -->|PASS| C11
        C10 -->|FAIL| C6
    end

    C1 -. "Published DAT SHA-256" .-> C3
    C1 -. "Published DAT SHA-256" .-> D1
    C12 --> C7
    C11 --> C1
```

**Ключевые границы изоляции:**
- Production не обращается к исследовательским API (`RIPEstat`, `RIPE DB inverse search`, `dns.google`) и не зависит от них.
- Quality Audit (`v42-quality-audit.yml`) и Daily Due Maintenance (`v42-daily-maintenance.yml`) синхронизируют постоянную очередь, lifecycle предупреждений (`v42_findings.py`), результаты `v42_review_schedule.py` (10 реестров) и очередь corrective actions (`v42_maintenance_actions.py`) в изолированную служебную ветку `v42-maintenance-state` (без триггера production-сборки на `main`).
- Production Health (`v42-production-health.yml`) ежедневно контролирует статус сборки/публикации, возраст релиза (`<= 30ч`) и SHA-256 всех 5 клиентских файлов на GitHub Release, ветках `release`/`cdn` и `cdn.jsdelivr.net/@cdn` с ограниченным 1x автовосстановлением.
- `DNS/BGP Recall & Precision` проверяет именно опубликованный `geoip_RU.dat` из ветки `release` (предварительно сверяя SHA-256 с `geoip_RU_v41_release_manifest.json`).
- Новые кандидаты ASN (`v42-asn-auto-admission.yml`) и корректирующие действия (`v42-daily-maintenance.yml`) проходят детерминированную валидацию и передаются в PR-контур (`v42_admission_pr.py`) с обязательными PR checks и `AUTO_ADMISSION_TOKEN`; при недоступности или истечении токена состояние сохраняется в `BLOCKED_AUTHORIZATION` без потери очереди.

## Источники данных, сборка и порядок политики

1. **Нормализация и извлечение BGP:**
   - **Go BGP extractor** (`V42_BGP_INDEX_ENGINE=go`, Python-реализация сохранена для отката) индексирует архив `as-ip-blocks.tar.gz` (ipverse `aggregated.json`, окно наблюдений до 90 дней) и извлекает origin-префиксы.
   - **Python v42 policy builder** ([`build_v42_policy.py`](../.github/scripts/build_v42_policy.py) и [`build_v41_overlay.py`](../.github/scripts/build_v41_overlay.py)) в режиме `V42_PIPELINE_MODE=v42` использует сокращённый профиль входов без legacy-базы v37 на диске и без временного production-retention (`v41-temporary-release-retention.tsv` пуст).
2. **Authoritative и Advisory источники:**
   - **Authoritative Core:** делегированные ресурсы RIR (RU/BY/KZ) и IANA, выбранные региональные origin ASN (RU/BY/KZ) из ipverse, статические overrides ([`v41-static-overrides.tsv`](../.github/data/v41-static-overrides.tsv)), проверенные операторские префиксы ([`v41-reviewed-operator-prefixes.tsv`](../.github/data/v41-reviewed-operator-prefixes.tsv), непустой реестр без количественного лимита; IPv4 не шире `/23`, кроме шести точных CIDR/origin из [Tier 1 review](audit/2026-12-10/implementation/crimea-tier1-reviewed-admission.md) и девяти точных CIDR/origin из [regional Tier 1 review](audit/2026-12-10/implementation/regional-origin-donbas-zaporizhzhia-kherson-report.md#71-критические-ограничения-политики-r2-internalpolicypolicy_inputgo) и 18 точных CIDR/origin из [upstream Tier 1 #213](https://github.com/SpeedeMiner/Geoip-ru-server/blob/6bd9d2a42414640a9f5db8b8230e52db4ec85b0c/docs/audit/2026-12-10/implementation/v2fly-ru-coverage-gap-report.md)), защищённые корпоративные классы и `Verified Service Overlay`.
   - **Advisory / Evidence-only:** `SHARED_INFRA` (кроме `LOCAL_CLOUD`) в режиме `classification-only-v1`. Сторонние `.dat` (`v2fly`, `loyalsoldier`, `hydra`), W1ZARDZ, `ipsum.lst` и DNS-списки (`ip.lst`, `ipresolve.lst`) выведены из production-сборки `v42-core-v2`.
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
| `CORE_CORPORATE` | 167 | Защищённый корпоративный допуск |
| `SHARED_INFRA` (включая `LOCAL_CLOUD`) | 108 | — |
| ↳ в том числе `LOCAL_CLOUD` | 14 | Защищённый облачный допуск (атрибут `SHARED_INFRA`) |
| ↳ обычный `SHARED_INFRA` | 94 | Классификация и provenance (`classification-only-v1`), без самостоятельного допуска |
| **Всего корпоративных ASN** | **275** | Реестр [geoip_RU_company_asns.tsv](../.github/data/geoip_RU_company_asns.tsv) и [geoip_RU_company_asn_policy.tsv](../.github/data/geoip_RU_company_asn_policy.tsv) |
| `VERIFIED_SERVICE_OVERLAY` (отдельный реестр) | 6 | Сервисные ASN ([v42-verified-service-overlay.tsv](../.github/data/v42-verified-service-overlay.tsv)) |

`LOCAL_CLOUD` (14 ASN) входит в состав `SHARED_INFRA` (108 ASN) и не суммируется повторно.

**Различие между ipverse и живым мониторингом RIPEstat:**
- По закреплённому BGP-снимку ipverse (релиз `02780d96ba49756a1502887ae55c16c8b255e61b`) BGP-данные наблюдаются для **269** из 275 корпоративных ASN (6 ASN не имеют наблюдаемых префиксов в окне ipverse).
- Живой мониторинг `v42-quality-audit.yml` через RIPEstat проверяет **281** целевой ASN суммарно (**275** корпоративных ASN + **6** ASN из `Verified Service Overlay`). Эти метрики относятся к разным источникам и не взаимозаменяемы.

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

### Контрольный снимок production v42 (после PR #115)

- **Snapshot tag:** [`geoip-v41-snapshot-48114674711.1`](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-48114674711.1)
- **Дата и время публикации:** `2026-12-08T17:11:12Z`
- **Production run ID:** [`48114674711`](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48114674711)
- **Source commit:** `be4992f18cbe271bbee56e4d08ae069defff92c1`
- **Release branch SHA:** `02780d96ba49756a1502887ae55c16c8b255e61b`
- **CDN branch SHA:** `752ef90414281ec36f983ad603b766a7531919c9`
- **Источники статистики:** [`geoip_RU_v41_manifest.json`](https://github.com/SpeedeMiner/Geoip-ru-server/blob/02780d96ba49756a1502887ae55c16c8b255e61b/geoip_RU_v41_manifest.json), [`geoip_RU_quality_report.txt`](https://github.com/SpeedeMiner/Geoip-ru-server/blob/02780d96ba49756a1502887ae55c16c8b255e61b/geoip_RU_quality_report.txt), [`geoip_RU_BY_KZ_asn_stats.txt`](https://github.com/SpeedeMiner/Geoip-ru-server/blob/02780d96ba49756a1502887ae55c16c8b255e61b/geoip_RU_BY_KZ_asn_stats.txt).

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
