# GeoIP v42 — Автоматизация контроля качества, исследования и допуска ASN

Документ описывает контур автоматического контроля качества ([`v42-quality-audit.yml`](../.github/workflows/v42-quality-audit.yml)) и автоматического исследования и включения новых ASN ([`v42-asn-auto-admission.yml`](../.github/workflows/v42-asn-auto-admission.yml)), полностью изолированные от ежедневной production-сборки (`geoip-v41.yml`).

В штатном режиме цикл обнаружения, сбора доказательств, классификации и подготовки PR на включение подтверждённых ASN больше **не требует ручного исследования каждого кандидата** владельцем репозитория.

## 1. Архитектура цикла обнаружения, исследования и допуска

```mermaid
flowchart TD
    A[ASN Discovery] --> B[Persistent Candidate Queue]
    B --> C[Automated Evidence Collection]
    C --> D[Ownership and Regional Classification]
    D --> E[Infrastructure Classification]
    E --> F[Exact DAT Coverage and Policy Risk]
    F --> G{Automatic Admission Criteria}

    G -->|Sufficient evidence| H[Registry Change Generator]
    G -->|Insufficient evidence| I[Automatic Recheck Queue]
    G -->|Policy conflict| J[Rejected or Monitoring]

    I --> C
    H --> K[Automated PR]
    K --> L[Production CI and Policy Gates]
    L -->|PASS| M[Auto Merge]
    L -->|FAIL| I
    M --> N[Existing Production Workflow]
    N --> O[Release and CDN]
    O --> P[Continuous ASN Monitoring]
    P --> C
```

### Изоляция контуров и права

- **Контур A — Quality Audit ([`v42-quality-audit.yml`](../.github/workflows/v42-quality-audit.yml)):**
  - Права: `contents: read` (без изменения production-реестров и без публикации).
  - Расписание: еженедельно (`17 3 * * 0` UTC) и `workflow_dispatch`.
  - Выполняет мониторинг существующих ASN, DNS/BGP Recall & Precision, аудит сроков пересмотра и read-only discovery/research.
- **Контур B — Automated ASN Research & Admission ([`v42-asn-auto-admission.yml`](../.github/workflows/v42-asn-auto-admission.yml)):**
  - Права: `contents: write`, `pull-requests: write` (без административного bypass; ветка PR — `auto/v42-asn-admission`).
  - Расписание: еженедельно (`45 4 * * 0` UTC) и `workflow_dispatch` (поддерживает `dry_run`).
  - Не выполняет прямой push изменений политики в `main`.
  - *Ограничение GitHub Actions:* PR, созданный встроенным `GITHUB_TOKEN`, не запускает `pull_request`-workflow автоматически (защита от рекурсии), и репозиторий по умолчанию может иметь `allow_auto_merge=false`. Для полностью автоматического слияния через GitHub UI/CI необходимы секрет `AUTO_ADMISSION_TOKEN` (PAT/GitHub App с минимальными правами) и включённый `allow_auto_merge` на репозитории; до их настройки workflow выполняет локальные pre-PR gates и создаёт/обновляет единый PR без дубликатов.
- **Production (`geoip-v41.yml`):** не зависит от исследовательских API (`RIPEstat`, `RIPE DB`, `RDAP`, `PeeringDB`, `dns.google`).

## 2. Ограничения по времени и HTTP-клиент

| Параметр | Значение | Область действия |
| --- | ---: | --- |
| Общий timeout workflow | 40 минут | `v42-quality-audit.yml` и `v42-asn-auto-admission.yml` |
| Бюджет ASN-аудита | 25 минут | `v42_asn_audit.py` (`timeout 25m` + `--budget-seconds 1500`) |
| Параллельных обработчиков | 4 | `monitor_existing_asns` (`ThreadPoolExecutor(max_workers=4)`) |
| HTTP timeout / retry / rate | 8 с / 1 retry / 0,25 с | `BoundedHttpClient` (429/502/503/504 и сетевые сбои) |
| Прогресс и checkpoints | каждые 10 / 20 ASN | Атомарное сохранение в `asn_audit.json` / `asn_audit.md` |
| Хранение состояния очереди | Git + Cache | [`.github/data/v42-asn-research-state.json`](../.github/data/v42-asn-research-state.json) |

## 3. Автоматическое исследование ASN ([`v42_asn_research.py`](../.github/scripts/v42_asn_research.py))

### Источники и независимость доказательств

Для каждого кандидата собираются сведения из независимых семейств источников (два зеркала одного RIR, например RIPE RDAP и RIPEstat WHOIS, считаются **одним** семейством `RIPE_DB_REGISTRATION`):

| Семейство | Источники | Назначение |
| --- | --- | --- |
| `RIR_DELEGATED_STATS` | `ripestat:rir-stats-country` | Страна распределения ASN в RIR |
| `RIPE_DB_REGISTRATION` | `rdap:ripe-autnum`, `ripestat:whois`, `ripestat:whois-org` | Юридическое лицо, `ORG-*-RIPE`, адреса, домены |
| `BGP_ROUTING` | `ripestat:as-overview`, `ripestat:announced-prefixes` | Держатель, активные IPv4/IPv6-префиксы |
| `PREFIX_WHOIS` | `ripestat:prefix-whois` | Страна регистрации префиксов, `geofeed` |
| `PEERINGDB` | `peeringdb:net` | Тип сети (`Enterprise`, `NSP`, `ISP` и др.), сайт |
| `RPKI` | `ripestat:rpki-validation` | Авторизация origin (не доказывает географию) |
| `DISCOVERY_SIGNAL` | `ripe-db:inverse-org`, `ripe-db:inverse-mnt-by` | Повод обнаружения (`org` сильнее `mnt-by`) |

### Разделение статусов и детерминированная классификация

- **`registration_country = UNKNOWN` не является отказом или поводом для `false_direct_risk = LOW`:** при неизвестной стране регистрации региональная принадлежность (`RU`/`BY`/`KZ`) может быть подтверждена совокупностью других независимых семейств (`PREFIX_WHOIS`, `PEERINGDB`, `RIPE_DB_REGISTRATION`).
- **Самостоятельные организации:** обнаружение через общий `mnt-by` (например, `MNT-RETNRU`, `CIREX-MNT`, `BY-GLOBALONE`) создаёт самостоятельную корпоративную группу (`organization_relationship = INDEPENDENT`), не приписывая организацию к исходной группе discovery.
- **Точное покрытие DAT (`compute_exact_dat_coverage`):** вычисляется целочисленными интервальными операциями (без потери точности для 128-битного IPv6) по опубликованному `geoip_RU.dat`, предварительно проверенному по `geoip_RU_v41_release_manifest.json` SHA-256. Учитываются пересечения с `PRIVATE`, жёсткими исключениями и admission-исключениями. Нулевая адресная дельта (`zero_gain_protected_shift: true`) не является причиной отказа при подтверждённой принадлежности.
- **Неактивные ASN:** при отсутствии активных анонсов кандидат переводится в `INACTIVE_MONITORING` с экспоненциальной задержкой перепроверки (`1, 3, 7, 14, 30` дней).

### Жизненный цикл кандидатов и критерии автоматического допуска

Статусы: `NEW`, `RESEARCH_PENDING`, `RESEARCH_IN_PROGRESS`, `EVIDENCE_INSUFFICIENT`, `EVIDENCE_CONFLICTING`, `SOURCE_UNAVAILABLE`, `INACTIVE_MONITORING`, `AUTO_APPROVED`, `PR_PENDING`, `VALIDATION_FAILED`, `ADMITTED`, `REJECTED_POLICY`, `RECHECK_PENDING`.

Автоматический допуск (`AUTO_APPROVED`) разрешён **только** при одновременном выполнении всех условий:
1. ASN не входит в Global Infrastructure Guard (`v41-global-infrastructure-asns.tsv` / `AS714`).
2. `announcement_status == "ACTIVE"` (есть активные BGP-префиксы).
3. `evidence_status == "SUFFICIENT"` (нет конфликтов, минимум 2 независимых семейства источников).
4. `ownership_confidence == "HIGH"` и `regional_confidence == "HIGH"`.
5. `regional_affiliation in {"RU", "BY", "KZ"}`.
6. `recommended_class in {"CORE_CORPORATE", "SHARED_INFRA", "LOCAL_CLOUD"}` (для `CORE_CORPORATE` и `LOCAL_CLOUD` дополнительно требуется `false_direct_risk == "LOW"`; для `SHARED_INFRA` сохраняется `classification-only-v1`).

## 4. Детерминированный генератор реестров ([`v42_asn_admission.py`](../.github/scripts/v42_asn_admission.py))

- Проверяет свежесть доказательств (`max_evidence_age_days = 14`), совпадение `rules_version` и отсутствие конфликтов.
- Ограничивает размер одного пакета (`max_batch_asns = 25`, `max_batch_ipv4_ips = 2_000_000`, `max_batch_ipv6_prefixes = 100`) и бюджет отдельного ASN (`max_asn_ipv4_ips = 1_000_000`; превышение переводит ASN в `VALIDATION_FAILED` без дробления).
- Синхронно обновляет [`.github/data/geoip_RU_company_asns.tsv`](../.github/data/geoip_RU_company_asns.tsv), [`.github/data/geoip_RU_company_asn_policy.tsv`](../.github/data/geoip_RU_company_asn_policy.tsv) и [`geoip_RU_company_asns.txt`](../geoip_RU_company_asns.txt).
- Идемпотентен: повторный запуск на том же состоянии не создаёт изменений и дублирующего PR.

## 5. DNS/BGP-аудит и Review Schedule

- **DNS/BGP Recall & Precision ([`v42_dns_bgp_audit.py`](../.github/scripts/v42_dns_bgp_audit.py)):** 47 контрольных доменов в [`.github/data/v42-dns-audit-domains.tsv`](../.github/data/v42-dns-audit-domains.tsv).
- **Контроль сроков пересмотра ([`v42_review_schedule.py`](../.github/scripts/v42_review_schedule.py)):** `v41-legacy-retention.tsv` (`2026-12-17`, `advisory_only: true`), `AS212066` (`2027-02-16`).
