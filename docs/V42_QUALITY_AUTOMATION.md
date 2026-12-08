# GeoIP v42 — Автоматизация контроля качества и сопровождения

Документ описывает неблокирующий контур автоматического контроля качества (`PR B`), отделённый от ежедневной production-сборки (`geoip-v41.yml`).

## 1. Архитектура и изоляция от production

- **Workflow**: [`.github/workflows/v42-quality-audit.yml`](../.github/workflows/v42-quality-audit.yml)
- **Расписание**: еженедельно (`17 3 * * 0` UTC) и по ручному запуску (`workflow_dispatch`).
- **Права**: минимальные `contents: read`.
- **Изоляция**: production-пайплайн (`geoip-v41.yml`) не зависит от исследовательских API; аудит не изменяет production-реестры и не публикует релизы/ветки.
- **Статусы**: различаются `PASS`, `REVIEW_REQUIRED` / `ADVISORY`, `UNKNOWN`, `SOURCE_UNAVAILABLE` и `PARTIAL_SOURCE_UNAVAILABLE` (недоступность API никогда не маскируется под `PASS`).

## 2. Компоненты

1. **Мониторинг и поиск корпоративных ASN** ([`.github/scripts/v42_asn_audit.py`](../.github/scripts/v42_asn_audit.py))
   - Проверяет все записи `.github/data/geoip_RU_company_asns.tsv` и `.github/data/v42-verified-service-overlay.tsv` через RIPEstat (`as-overview`, `announced-prefixes`) и RIPE DB inverse lookup (`org`, `mnt-by`) с кэшированием, таймаутами, ограниченными повторами и контролем rate limits.
   - Сигнализирует о смене владельца, смене страны RIR (сигнал к проверке, не авто-исключение), исчезновении BGP-анонсов, аномальном росте префиксов, признаках смешанного хостинга, пересечении с Global Guard и жёсткими исключениями.
   - Дедуплицирует кандидатов по SHA-256 fingerprint относительно предыдущего кэшированного отчёта (`NEW` / `CHANGED` / `UNCHANGED`). Все кандидаты требуют ручной проверки (`manual_review_required: true`).

2. **Регулярный DNS/BGP-аудит Recall и Precision** ([`.github/scripts/v42_dns_bgp_audit.py`](../.github/scripts/v42_dns_bgp_audit.py))
   - Контрольная выборка: [`.github/data/v42-dns-audit-domains.tsv`](../.github/data/v42-dns-audit-domains.tsv) (банки, госсервисы, маркетплейсы, ритейл, облака, российские CDN, анти-DDoS, видео, логистика, авторизация, API, статика, зарубежные контрольные сервисы, глобальные CDN/облака, Telegram).
   - Разрешает `A`, `AAAA`, `CNAME` через DoH (`dns.google`), сопоставляет origin ASN (RIPEstat `network-info`) и проверяет вхождение в `geoip_RU.dat`.
   - Считает отдельно для IPv4 и IPv6: `TP`, `TN`, `FP`, `FN`, `UNKNOWN`, долю разрешённых доменов, `Recall`, `Precision`, `Specificity`, `FPR`.
   - Домены `DOMAIN_POLICY` (включая Telegram и смешанные CDN под управлением Geosite) учитываются отдельно и не считаются ошибочным промахом GeoIP (`FN`). Метрики выборки не являются глобальной точностью базы.

3. **Контроль сроков пересмотра** ([`.github/scripts/v42_review_schedule.py`](../.github/scripts/v42_review_schedule.py))
   - Проверяет `review_on`, `review_after`, `checked_on`, `reviewed_at` во всех реестрах `.github/data/`.
   - **Legacy retention** (`v41-legacy-retention.tsv`, срок `2026-12-17`): не используется в `V42_PIPELINE_MODE=v42`, помечается как `advisory_only: true`, не блокирует CI и не возвращается в production без новых доказательств.
   - **Yandex Turkey** (`v41-static-overrides.tsv`, `AS212066`): сохраняется до планового пересмотра `2027-02-16`.

## 3. Архитектурные решения P2 (без изменений кода)

- **Корпоративный реестр**: синхронизация между `.github/data/geoip_RU_company_asns.tsv`, `.github/data/geoip_RU_company_asn_policy.tsv` и `geoip_RU_company_asns.txt` уже строго проверяется тестом `test_production_corporate_registry_policy_and_legacy_txt_are_in_sync`; legacy TXT сохраняется из-за активных зависимостей.
- **Лимит операторских префиксов (`MAX_REVIEWED_OPERATOR_PREFIXES = 121`)**: сохранён без произвольного повышения. При возникновении практической потребности расширения рекомендуется заменить фиксированный лимит на многофакторный контроль (лимит нового IP-покрытия за PR, минимальная длина CIDR, обязательное доказательство происхождения, проверка дизъюнктности с исключениями и обязательное ревью).
