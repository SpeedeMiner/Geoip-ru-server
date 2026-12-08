# GeoIP v42 — Автоматизация контроля качества и сопровождения

Документ описывает неблокирующий read-only контур автоматического контроля качества (`PR #97–#100`), отделённый от ежедневной production-сборки (`geoip-v41.yml`).

## 1. Архитектура, права и параметры выполнения

- **Workflow**: [`.github/workflows/v42-quality-audit.yml`](../.github/workflows/v42-quality-audit.yml)
- **Расписание**: еженедельно (`17 3 * * 0` UTC) и ручной запуск (`workflow_dispatch` с параметром `max_discovery_queries`, по умолчанию `20`).
- **Права и изоляция**: `contents: read`; production-пайплайн (`geoip-v41.yml`) не зависит от исследовательских API; аудит не изменяет реестры и не публикует релизы/ветки.
- **Сверка входов**: DNS/BGP-аудит скачивает опубликованные артефакты с ветки `release` и сверяет SHA-256 `geoip_RU.dat` с `geoip_RU_v41_release_manifest.json` до запуска проверок.

### Ограничения по времени и HTTP-клиент

| Параметр | Значение | Область действия |
| --- | ---: | --- |
| Общий timeout workflow | 40 минут | Весь job `quality-audit` |
| Бюджет ASN-аудита | 25 минут | Только `v42_asn_audit.py` (`timeout 25m` + `--budget-seconds 1500`) |
| Параллельных обработчиков | 4 | Только `monitor_existing_asns` (`ThreadPoolExecutor(max_workers=4)`) |
| HTTP timeout | 8 секунд | `BoundedHttpClient` (ASN-аудит и DNS/BGP-аудит) |
| Повторных попыток HTTP | 1 | `BoundedHttpClient` (`max_retries=1` при 429/502/503/504 и сетевых сбоях) |
| Минимальный интервал HTTP | 0,25 секунды | Общий потокобезопасный rate limiter (`_rate_lock`) |
| Вывод прогресса | Каждые 10 ASN | `ASN monitoring: X/N processed` (`flush=True`) |
| Промежуточное сохранение | Начало + каждые 20 ASN | Атомарный checkpoint в `asn_audit.json` / `asn_audit.md` |
| Хранение артефактов | 30 дней | `v42-quality-audit-reports` (`*.json`, `*.md`) |

Этап `v42_dns_bgp_audit.py` не ограничен 25-минутным бюджетом ASN-аудита (`deadline=None`), но использует тот же `BoundedHttpClient` (`timeout=8.0`, `max_retries=1`, `min_interval=0.25`) и общий workflow-лимит 40 минут.

## 2. Компоненты

### 1. Мониторинг и поиск корпоративных ASN ([`v42_asn_audit.py`](../.github/scripts/v42_asn_audit.py))

- **Мониторинг (240 целей: 234 корпоративных ASN + 6 Verified Service Overlay):** проверяет записи [`.github/data/geoip_RU_company_asns.tsv`](../.github/data/geoip_RU_company_asns.tsv) и [`.github/data/v42-verified-service-overlay.tsv`](../.github/data/v42-verified-service-overlay.tsv) через RIPEstat (`as-overview`, `announced-prefixes`, `prefix-overview`).
- Фиксирует смену владельца (`OWNER_CHANGED`), смену страны RIR (`COUNTRY_CHANGED_SIGNAL` — сигнал к проверке, не авто-исключение), исчезновение анонсов (`BGP_ANNOUNCEMENTS_DISAPPEARED`), появление новых префиксов (`NEW_PREFIXES_DETECTED`, с учётом `excluded_prefixes` на `AS59692`), `MOAS_OR_ORIGIN_CHANGE`, аномальный рост префиксов (`ANOMALOUS_ROUTE_SPIKE`), признаки смешанного хостинга (`POSSIBLE_MIXED_HOSTING`), пересечения с Global Guard и жёсткими исключениями (`HARD_EXCLUSION_OVERLAP`).
- При исчерпании 25-минутного бюджета (`AuditBudgetExpired` / код возврата `124` при наличии непустого `asn_audit.json`) сохраняется последний checkpoint со статусом `PARTIAL_BUDGET`, а workflow продолжает выполнение DNS/BGP-аудита.
- **ASN Discovery (PR #98–#99):**
  - При отсутствии встроенных ORG/MNT-хэндлов в тексте реестра динамически разрешает `org` (`ORG-*-RIPE`) и `mnt-by` через RIPEstat WHOIS для ротируемого среза корпоративных групп (`max_groups = max(1, max_discovery_queries // 2)`, т.е. 10 групп при `max_discovery_queries=20`; всего 118 групп).
  - Детерминированно вращает курсор (`start_cursor` → `next_cursor` в baseline JSON) между запусками.
  - Отфильтровывает общие RIR-maintainer (`RIPE-NCC-*`, `ARIN-*`, `APNIC-*`, `LACNIC-*`, `AFRINIC-*`) и пропускает общие `mnt-by` с **более чем 100** результатами в RIPE DB inverse lookup.
  - Дедуплицирует найденные ASN, исключает уже известные и Global Guard, и ограничивает обогащение через RIPEstat первыми **50** отсортированными кандидатами (`sorted(candidates_by_asn)[:50]`). Этот лимит ограничивает время API-запросов и не гарантирует полного охвата всех возможных кандидатов свыше 50 за один прогон.
  - Вычисляет 16-символьный SHA-256 fingerprint (`NEW` / `CHANGED` / `UNCHANGED`) и всегда выставляет `manual_review_required: true`.

### 2. Регулярный DNS/BGP-аудит Recall и Precision ([`v42_dns_bgp_audit.py`](../.github/scripts/v42_dns_bgp_audit.py))

- Контрольная выборка: [`.github/data/v42-dns-audit-domains.tsv`](../.github/data/v42-dns-audit-domains.tsv) (**47 доменов** по категориям: банки, госсервисы, маркетплейсы, облака, CDN, анти-DDoS, видео, зарубежные контрольные сервисы, Telegram и др.).
- Разрешает `A`, `AAAA`, `CNAME` через DoH (`dns.google`) и сопоставляет origin ASN (RIPEstat `network-info`) с опубликованным `geoip_RU.dat`.
- Считает отдельно для IPv4 и IPv6: `TP`, `TN`, `FP`, `FN`, `UNKNOWN`, `Recall`, `Precision`, `Specificity`, `FPR` (при нулевом знаменателе возвращает `null`).
- Домены `DOMAIN_POLICY` (включая Telegram) и `NO_AAAA` не считаются ошибкой GeoIP (`FN`). Показатели выборки из 47 доменов контролируют регрессии контрольной группы и не являются глобальной точностью GeoIP.

### 3. Контроль сроков пересмотра ([`v42_review_schedule.py`](../.github/scripts/v42_review_schedule.py))

- Проверяет `review_on`, `review_after`, `checked_on`, `reviewed_at` во всех реестрах `.github/data/`.
- **Legacy retention** ([`v41-legacy-retention.tsv`](../.github/data/v41-legacy-retention.tsv), дата `2026-12-17`): в `V42_PIPELINE_MODE=v42` не используется, помечается `advisory_only: true`, не блокирует CI и не возвращает префиксы в production автоматически.
- **Yandex Turkey** ([`v41-static-overrides.tsv`](../.github/data/v41-static-overrides.tsv), `AS212066`): плановый пересмотр `2027-02-16`.

## 3. Baseline, кэш и статусы

- **Восстановление и сохранение baseline:** предыдущий отчёт восстанавливается из `actions/cache` (`v42-audit-prev`). При отсутствии или истечении кэша выставляется `MISSING_OR_EXPIRED` без сбоя запуска. Запись отчётов выполняется атомарно (`NamedTemporaryFile` + `replace`).
- **Защита истории от частичных сбоев:**
  - при `monitoring.status == "PARTIAL_BUDGET"` предыдущий полный baseline мониторинга сохраняется и не перезаписывается неполным отчётом;
  - при `SOURCE_UNAVAILABLE` для отдельного ASN сохраняется его последний подтверждённый `snapshot`;
  - `discovery` обновляет курсор и накопленный словарь fingerprint кандидатов только при `discovery.status == "PASS"`;
  - HTTP-кэш (`$RUNNER_TEMP/v42-audit-cache`) действует только внутри одного запуска и не переносится между недельными прогонами.

### Классификация статусов

- **Результат проверки:** `PASS`, `REVIEW_REQUIRED` (есть находки риска `HIGH`/`MEDIUM` или `FP`/`FN` > 0), `ADVISORY` (например, приближающийся срок `DUE_SOON` только по advisory-реестру), `REVIEW_DUE` (просроченный обязательный срок в `review_schedule.py`), `UNKNOWN`.
- **Полнота и доступность источников:** `SOURCE_UNAVAILABLE` (все запросы/источники недоступны), `PARTIAL_SOURCE_UNAVAILABLE` (часть запросов завершилась ошибкой), `PARTIAL_BUDGET` (исчерпан 25-минутный бюджет ASN-аудита).
- **Состояние baseline:** `FOUND`, `MISSING_OR_EXPIRED`.

## 4. Эксплуатация и контрольный запуск после PR #100

- **Команда ручного запуска:**
  ```bash
  gh workflow run v42-quality-audit.yml \
    --repo SpeedeMiner/Geoip-ru-server \
    --ref main
  ```
- **Чтение артефактов:** скачать `v42-quality-audit-reports` и последовательно проверить `review_schedule.md`, `asn_audit.md`/`asn_audit.json`, `dns_bgp_audit.md`/`dns_bgp_audit.json`.
- **Диагностика длительного выполнения и HTTP 429:** в логах шага `Run corporate ASN monitoring & discovery audit` каждые 10 ASN печатается прогресс; при HTTP 429/502/503/504 клиент делает 1 повтор после паузы (`2s`), при повторной ошибке фиксирует `SOURCE_UNAVAILABLE` без зависания. Если срабатывает `timeout 25m` (`PARTIAL_BUDGET`), workflow сохраняет последний checkpoint (каждые 20 ASN) и переходит к DNS/BGP-аудиту.
- **Подтверждение кандидатов:** кандидаты из `asn_audit.md` всегда имеют `manual_review_required: true` и добавляются в [`geoip_RU_company_asns.tsv`](../.github/data/geoip_RU_company_asns.tsv) и [`geoip_RU_company_asn_policy.tsv`](../.github/data/geoip_RU_company_asn_policy.tsv) только вручную через PR и CI.

### Контрольный запуск после PR #100

Контрольный прогон [`48045603787`](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48045603787) на `main` (`f8437b11613dbb92ae91a1209417fe432c78b2ec`, `2026-12-08T11:01:32Z`) подтвердил сокращение общего времени выполнения с **9m53s** ([`48039336460`](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48039336460)) до **5m12s** при сохранении 100% полноты:

| Метрика | До PR #100 (`48039336460`) | После PR #100 (`48045603787`) |
| --- | ---: | ---: |
| Время выполнения workflow | 9m53s | 5m12s (ASN: 3m40s, DNS/BGP: 1m17s) |
| Проверено ASN | 240/240 | 240/240 |
| Недоступные источники | 0 | 0 |
| Найдено кандидатов (срез) | 50 | 48 (`NEW: 48`, курсор `10 -> 20` из 118 групп) |
| IPv4 Recall / Precision / Specificity (47 доменов) | 100% / 100% / 100% | 100% / 100% / 100% |
| IPv6 Recall / Precision / Specificity (47 доменов) | 100% / 100% / 100% | 100% / 100% / 100% |
| IPv4 FP / FN | 0 / 0 | 0 / 0 |
| IPv6 FP / FN | 0 / 0 | 0 / 0 |
| Baseline | `FOUND` | `FOUND` |
| Review Schedule | — | `ADVISORY` (`DUE_SOON=6` по `v41-legacy-retention.tsv`, `OVERDUE=0`, `OK=64`) |
