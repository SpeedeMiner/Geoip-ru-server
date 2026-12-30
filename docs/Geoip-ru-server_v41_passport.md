# Паспорт GeoIP DIRECT RU + BY + KZ: production v42

Актуальный паспорт проекта и архитектуры для `main` (кодовый базовый коммит `c18bf8afe6fb5ae5294ae0b25924a09941170ee7`, [PR #286](https://github.com/SpeedeMiner/Geoip-ru-server/pull/286)). Контрольные количественные показатели приведены по опубликованному снимку `geoip-v41-snapshot-51038006760.1` и не являются неизменными размерами ежедневных сборок. Исторический паспорт v41 и его исходные свидетельства сохранены [в истории Git](https://github.com/SpeedeMiner/Geoip-ru-server/blob/985f2ea22281e0dc636c03264d21f4a841b79ba1/docs/Geoip-ru-server_v41_passport.md).

## Назначение и семантика

`RU` — категория маршрутизации DIRECT, а не база физической геолокации. В неё входят сети RU/BY/KZ, выбранные анонсы региональных и корпоративных ASN, проверенные сервисные маршруты и явно разрешённые статические/операторские префиксы. `PRIVATE` содержит локальные и специальные адреса и всегда имеет приоритет над `RU`.

Для клиентов публикуются:
- `geoip_RU.dat` (Xray/V2Ray) — содержит только `RU` и `PRIVATE`;
- `geoip_RU.srs` и `geoip_PRIVATE.srs` (sing-box) — бинарные rule-set, эквивалентные категориям DAT;
- `geoip_RU.mrs` (mihomo) — бинарный `ipcidr` rule-provider для `RU` (`geoip_PRIVATE.mrs` не публикуется из-за поведения `Unmap()` в mihomo для `::ffff:0:0/96`; см. [совместимость MRS](V41_MIHOMO_MRS_COMPATIBILITY.md)).

Инструкции по подключению и клиентские URL приведены в [README](../README.md).

## Архитектура production v42 и Quality Audit

Система состоит из двух изолированных контуров: ежедневного production-конвейера (`.github/workflows/geoip-v41.yml`, `V42_PIPELINE_MODE=v42`) и ежедневного read-only аудита качества (`.github/workflows/v42-quality-audit.yml`).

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
        C3["3. Daily Quality Audit<br/>(v42-quality-audit.yml, 06:05 UTC)"]
        D1["4. Daily Due Maintenance + ASN Admission<br/>(v42-daily-maintenance.yml, 05:45 UTC)"]
        C4["ASN Discovery & Monitoring<br/>(geoip-ctl maint asn-audit)"]
        C5["Automated Research<br/>(v42-auto-research-v2)"]
        C6["Persistent State<br/>(v42-maintenance-state)"]
        C7["Findings Lifecycle<br/>(v42-findings-v2)"]
        C8["Review Schedule<br/>(10 dated registries)"]
        C9["Admission & Corrective PR<br/>(geoip-ctl maint asn-admission / actions)"]
        C10["Mandatory PR CI<br/>(build, lint, evidence, publish-preflight)"]
        C11["Merge after CI<br/>(separate PR action)"]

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
- Quality Audit (`v42-quality-audit.yml`) и Daily Due Maintenance (`v42-daily-maintenance.yml`) синхронизируют постоянную очередь, lifecycle предупреждений ([`internal/maint/asn/findings.go`](../internal/maint/asn/findings.go)), результаты пересмотра 10 реестров ([`internal/maint/review_investigate.go`](../internal/maint/review_investigate.go)) и очередь corrective actions (`geoip-ctl maint actions`) в изолированную служебную ветку `v42-maintenance-state` (без триггера production-сборки на `main`).
- Production Health (`v42-production-health.yml`) ежедневно контролирует статус сборки/публикации, возраст релиза (`<= 30ч`) и SHA-256 всех 5 клиентских файлов на GitHub Release, ветках `release`/`cdn` и `cdn.jsdelivr.net/@cdn` с ограниченным 1x автовосстановлением.
- `DNS/BGP Recall & Precision` проверяет именно опубликованный `geoip_RU.dat` из ветки `release` (предварительно сверяя SHA-256 с `geoip_RU_v41_release_manifest.json`).
- Новые кандидаты ASN (`v42-daily-maintenance.yml`) и корректирующие действия (`v42-daily-maintenance.yml`) проходят детерминированную валидацию и передаются в PR-контур (`geoip-ctl maint admission-pr`, [`internal/maint/pr/pr_orchestrator.go`](../internal/maint/pr/pr_orchestrator.go)) с обязательными PR checks и `AUTO_ADMISSION_TOKEN`; при недоступности или истечении токена состояние сохраняется в `BLOCKED_AUTHORIZATION` без потери очереди.

## Источники данных, сборка и порядок политики

1. **Нормализация и извлечение BGP:**
   - **Go BGP extractor** (`V42_BGP_INDEX_ENGINE=go`) индексирует архив `as-ip-blocks.tar.gz` (ipverse `aggregated.json`, окно наблюдений до 90 дней) и извлекает origin-префиксы через [`internal/policy/policy_bgp.go`](../internal/policy/policy_bgp.go).
   - **Go policy builder** (`geoip-ctl build`, [`internal/policy/policy.go`](../internal/policy/policy.go), [`internal/policy/build.go`](../internal/policy/build.go)) использует профиль `v42-core-v2` без legacy-базы v37 на диске и без временного production-retention (`v41-temporary-release-retention.tsv` пуст).
2. **Authoritative и Advisory источники:**
   - **Authoritative Core:** делегированные ресурсы RIR (RU/BY/KZ) и IANA, выбранные региональные origin ASN (RU/BY/KZ) из ipverse, статические overrides ([`v41-static-overrides.tsv`](../.github/data/v41-static-overrides.tsv)), проверенные операторские префиксы ([`v41-reviewed-operator-prefixes.tsv`](../.github/data/v41-reviewed-operator-prefixes.tsv), непустой реестр без количественного лимита; IPv4 не шире `/23`, кроме шести точных CIDR/origin из [Tier 1 review](https://github.com/SpeedeMiner/Geoip-ru-server/blob/064cf929feeeb157b56dfb2ee382d74d7e88d3f4/docs/audit/2026-12-10/implementation/crimea-tier1-reviewed-admission.md) и девяти точных CIDR/origin из [regional Tier 1 review](https://github.com/SpeedeMiner/Geoip-ru-server/blob/064cf929feeeb157b56dfb2ee382d74d7e88d3f4/docs/audit/2026-12-10/implementation/regional-origin-donbas-zaporizhzhia-kherson-report.md#71-критические-ограничения-политики-r2-internalpolicypolicy_inputgo) и 18 точных CIDR/origin из [upstream Tier 1 #213](https://github.com/SpeedeMiner/Geoip-ru-server/pull/213)), защищённые корпоративные классы и `Verified Service Overlay`.
   - **Advisory / Evidence-only:** `SHARED_INFRA` (кроме `LOCAL_CLOUD`) в режиме `classification-only-v1`. Сторонние `.dat` (`v2fly`, `loyalsoldier`, `hydra`), W1ZARDZ, `ipsum.lst` и DNS-списки (`ip.lst`, `ipresolve.lst`) выведены из production-сборки `v42-core-v2`.
3. **Последовательность применения политики и приоритеты:**
   - `PRIVATE` имеет абсолютный приоритет над `RU` и всеми исключениями.
   - Обязательные точные IP/CIDR-блокировки ([`v41-reviewed-rkn-ip-records.tsv`](../.github/data/v41-reviewed-rkn-ip-records.tsv)) и официальный Telegram ([`v41-telegram-official-cidrs.txt`](../.github/data/v41-telegram-official-cidrs.txt)) вычитаются из `RU` даже для защищённых классов.
   - `CORE_CORPORATE`, проверенный `BYOIP` и `LOCAL_CLOUD` защищены от внешних subnet-масок (`subnet.lst`, авто-вычитание не шире `/16` IPv4 и `/112` IPv6) и DNS-производных (`ip.lst`, `ipresolve.lst`). `LOCAL_CLOUD` остаётся подчинён явным географическим admission-исключениям.
   - Явные географические admission-исключения ([`v41-regional-admission-exclusions.tsv`](../.github/data/v41-regional-admission-exclusions.tsv), [`v41-reviewed-ipv6-admission-exclusions.tsv`](../.github/data/v41-reviewed-ipv6-admission-exclusions.tsv)) и подтверждённая IP-недоступность ([`v41-reviewed-unreachable.tsv`](../.github/data/v41-reviewed-unreachable.tsv)) применяются с сохранением защищённого ядра.
   - Подробнее приоритеты и исключения описаны в [политике v42](GEOIP_RU_V41_POLICY.md) и [политике SHARED_INFRA](V42_SHARED_INFRA_CLASSIFICATION.md).

## Защитные механизмы

- **Global Guard ([`internal/policy/policy.go`](../internal/policy/policy.go), `geoip-ctl validate`):** запрещает попадание `AS714` и записей `DENY_GEOIP_ONLY` из [`v41-global-infrastructure-asns.tsv`](../.github/data/v41-global-infrastructure-asns.tsv) в корпоративный реестр и `Verified Service Overlay`; проверяет итоговую политику.
- **Unobserved Non-Regional IPv6 Guard** ([`internal/policy/policy_bgp.go`](../internal/policy/policy_bgp.go)): предотвращает неконтролируемое расширение ненаблюдаемых нерегиональных IPv6-маршрутов.
- **Hard Exclusions и Telegram protection:** гарантируют отсутствие пересечения `RU` с `PRIVATE`, официальным Telegram и подтверждёнными точными блокировками.
- **Hard Policy Gate, Golden Routing Fixtures (42 адреса) и Format Parity:** проверяют 0/0 потерь допустимого защищённого пространства, корректность клиентских маршрутов и тождественность IPv4/IPv6-интервалов между DAT, RU SRS и RU MRS.
- **Publication Bounds:** контролируют максимальные пороги размера и прироста/убыли адресов относительно предыдущего `release` без override для штатных сборок.

## Корпоративный реестр ASN и гарантия покрытия

Авторский реестр фиксирует конкретные origin ASN организаций и инфраструктурных провайдеров, включая зарубежные сети российских компаний. Это не список всех ASN страны и не рекурсивный импорт соседей, upstream или клиентов.

| Класс | ASN в реестре | Роль |
| --- | ---: | --- |
| `CORE_CORPORATE` | 169 | Защищённый корпоративный допуск |
| `SHARED_INFRA` (включая `LOCAL_CLOUD`) | 113 | — |
| ↳ в том числе `LOCAL_CLOUD` | 14 | Защищённый облачный допуск (атрибут `SHARED_INFRA`) |
| ↳ обычный `SHARED_INFRA` | 99 | Классификация и provenance (`classification-only-v1`), без самостоятельного допуска |
| **Всего корпоративных ASN** | **282** | Реестр [geoip_RU_company_asns.tsv](../.github/data/geoip_RU_company_asns.tsv) и [geoip_RU_company_asn_policy.tsv](../.github/data/geoip_RU_company_asn_policy.tsv) |
| `VERIFIED_SERVICE_OVERLAY` (отдельный реестр) | 6 | Сервисные ASN ([v42-verified-service-overlay.tsv](../.github/data/v42-verified-service-overlay.tsv)) |

`LOCAL_CLOUD` (14 ASN) входит в состав `SHARED_INFRA` (113 ASN) и не суммируется повторно.

Текущий [DNS/BGP реестр](../.github/data/v42-dns-audit-domains.tsv) содержит 135 доменов.

**Различие между ipverse и живым мониторингом RIPEstat:**
- На контрольном снимке `51038006760.1` BGP-данные ipverse наблюдались для **271** из 278 корпоративных ASN. Добавленный в PR #286 `AS47586` в этот снимок не входит.
- Живой мониторинг `v42-quality-audit.yml` через RIPEstat использует **288** целевых ASN суммарно (**282** корпоративных ASN + **6** ASN из `Verified Service Overlay`). Эти метрики относятся к разным источникам и не взаимозаменяемы.

**Hard Policy Gate (снимок `geoip-v41-snapshot-51038006760.1`) — PASS:**

| Защищённый класс | Допустимые IPv4 | Покрытие IPv4 | Покрытие IPv6 | Потери адресов / CIDR |
| --- | ---: | ---: | ---: | --- |
| `CORE_CORPORATE` | 596 224 | 100% | 100% | 0 / 0 |
| `LOCAL_CLOUD` | 1 102 592 | 100% | 100% | 0 / 0 |
| Проверенный `BYOIP` | 0 | н/п | н/п | 0 / 0 (пустой реестр) |

Числа `eligible` относятся к проверяемым множествам Hard Policy Gate после обязательных исключений, а не к полному сырому BGP-инвентарю и не к уникальному вкладу класса. Гарантия 100% означает отсутствие потерь допустимого защищённого пространства в итоговом `RU`, а не доступность каждого сервиса из РФ.

## Verified Service Overlay

Отдельный кураторский реестр [`.github/data/v42-verified-service-overlay.tsv`](../.github/data/v42-verified-service-overlay.tsv) для российских сервисных инфраструктур на зарубежных ASN. Префиксы извлекаются из закреплённых BGP-инвентарей (ipverse и RISwhois с порогом видимости пиров `>= 5`).

| ASN | Сервис | Страна RIR | Дата ревью | `excluded_prefixes` | IPv4 в снимке `51038006760.1` |
| --- | --- | :---: | :---: | --- | ---: |
| `AS200449` | Qrator Labs | `CZ` | `2026-12-06` | `-` | 2 560 |
| `AS209671` | Qrator Labs | `CZ` | `2026-12-06` | `-` | 1 792 |
| `AS211112` | Qrator Labs | `AE` | `2026-12-06` | `-` | 1 280 |
| `AS202614` | Kinescope | `NL` | `2026-12-06` | `-` | 256 |
| `AS59796` | StormWall | `SK` | `2026-12-07` | `-` | 4 608 |
| `AS59692` | DDoS-Guard / IQWeb | `AE` | `2026-12-08` | 6 сторонних `/24` | 7 424 |
| **Всего** | **6 ASN** | — | — | **6 `/24` на `AS59692`** | **17 920** |

**Точечные исключения `excluded_prefixes` для `AS59692` (PR #96):**
- `31.57.152.0/24`
- `45.135.239.0/24`
- `89.125.171.0/24`
- `89.219.1.0/24`
- `93.171.200.0/24`
- `181.214.208.0/24`

Эти шесть сторонних зарубежных сетей исключены из сервисного допуска конкретного `AS59692` (внутри `v42-verified-service-overlay.tsv`), но **не** внесены в глобальные жёсткие исключения (`blocked_ip_exclusions`), чтобы не блокировать возможные независимые законные маршруты.

## Публикация, CDN, Quality Audit и Offline Replay

- **Публикация:** выполняется только при сборках из `main` или по расписанию (`45 3 * * *` UTC). Сначала создаётся версионированный тег и Release (`geoip-v41-snapshot-<run>.<attempt>`), проверяется обратное чтение архивов, затем fast-forward обновляется ветка `release`, rolling-релиз `latest-geoip-client-v41` и клиентская ветка `cdn` (4 бинарника + plaintext CIDR + RU MRS и text sidecars) с best-effort сбросом и проверкой jsDelivr ([подробнее о CDN](V41_CDN_CACHE_REFRESH.md)).
- **Quality Audit:** ежедневный (`5 6 * * *` UTC, 06:05) и ручной read-only workflow [`.github/workflows/v42-quality-audit.yml`](../.github/workflows/v42-quality-audit.yml) ([документация](V42_QUALITY_AUTOMATION.md)).
- **Offline Replay:** `geoip-ctl restore-snapshot` ([`internal/replay/restore_snapshot.go`](../internal/replay/restore_snapshot.go)) восстанавливает входы по закреплённому манифесту; `geoip-ctl replay` позволяет сверить 4 клиентских файла и их суммы ([инструкция](V41_OFFLINE_SNAPSHOT_REPLAY.md)).

## Контрольные показатели и статистика

### Контрольный снимок production v42 (после PR #285)

После PR #286 опубликован [`geoip-v41-snapshot-51109135799.1`](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-51109135799.1). Таблицы ниже сохраняют контрольный срез `51038006760.1`.

- **Snapshot tag:** [`geoip-v41-snapshot-51038006760.1`](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-51038006760.1)
- **Время создания снимка:** `2026-12-22T10:52:11Z`, GitHub Release опубликован в `10:53:11Z`
- **Production run ID:** [`51038006760`](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/51038006760)
- **Source commit:** `ad431b151deae643f3b440389334661a533b07d3`
- **Release branch SHA:** `b1dfa4fd2f21e705f46a1fcbe46860b70729b0bc`
- **CDN branch SHA:** `6a85680e377ca027c026bbee7a2c007cf7f78f55`
- **Источники статистики:** [`geoip_RU_v41_manifest.json`](https://github.com/SpeedeMiner/Geoip-ru-server/blob/b1dfa4fd2f21e705f46a1fcbe46860b70729b0bc/geoip_RU_v41_manifest.json), [`geoip_RU_quality_report.txt`](https://github.com/SpeedeMiner/Geoip-ru-server/blob/b1dfa4fd2f21e705f46a1fcbe46860b70729b0bc/geoip_RU_quality_report.txt), [`geoip_RU_BY_KZ_asn_stats.txt`](https://github.com/SpeedeMiner/Geoip-ru-server/blob/b1dfa4fd2f21e705f46a1fcbe46860b70729b0bc/geoip_RU_BY_KZ_asn_stats.txt).

| Показатель | Значение контрольного снимка |
| --- | ---: |
| IPv4-адресов RU | 52 000 445 |
| Всего RU CIDR | 14 969 |
| `geoip_RU.dat` | 184 305 Б |
| `geoip_RU.srs` | 65 304 Б |
| `geoip_PRIVATE.srs` | 228 Б |
| `geoip_RU.mrs` | 76 687 Б |
| `Verified Service Overlay` IPv4 | 17 920 |
| `AS59692` IPv4 после исключений | 7 424 |
| `AS211112` IPv4 | 1 280 |
| Корпоративные ASN + `VERIFIED_SERVICE_OVERLAY` | 278 + 6 = 284 |
| Global Infrastructure Guard ASN | 47 |
| Golden Routing Fixtures | 42 адреса |
| DNS/BGP audit | 114 доменов |

### Региональная статистика RIR и ipverse (снимок `51038006760.1`)

| Показатель | Значение |
| --- | ---: |
| Зарегистрированные RIR ASN RU | 5 788 |
| Зарегистрированные RIR ASN BY/KZ | 387 |
| Выбранные региональные или корпоративные ASN с BGP-данными | 5 344 |
| Зарегистрированные BY/KZ ASN с анонсами | 335 |
| Корпоративные ASN в реестре / с BGP-данными ipverse | 278 / 271 |
| Уникальные RU-origin CIDR | 21 617 |
| Уникальные BY/KZ-origin CIDR | 2 164 |
| Уникальные корпоративные origin CIDR (ipverse + static overrides) | 5 342 |
| IPv4 в сыром корпоративном origin-инвентаре | 25 122 048 |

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
- Измерения выборочного DNS/BGP-аудита (135 доменов) контролируют регрессии на контрольной группе, а не глобальную точность GeoIP.
