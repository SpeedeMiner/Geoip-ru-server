# Исторический архив документации GeoIP DIRECT RU+BY+KZ

> [!WARNING]
> Материалы в каталоге `docs/archive/` являются **историческими исследованиями, журналами завершённых этапов и машиночитаемыми доказательствами** (v38, v39, v41).
> Они **не являются действующей политикой** и не должны использоваться вместо актуальной документации production v42.

## Актуальная документация (Production v42)

- [Паспорт проекта и архитектура v42](../Geoip-ru-server_v41_passport.md) — актуальная архитектура, источники, реестры, гейты и контрольные метрики.
- [Действующая политика v42](../GEOIP_RU_V41_POLICY.md) — правила допуска, приоритеты, Global Guard и legacy retention.
- [Автоматизация контроля качества (Quality Audit)](../V42_QUALITY_AUTOMATION.md) — расписание, бюджеты, ASN Discovery и read-only аудит.
- [Project Checkpoints (2026-12)](PROJECT_CHECKPOINTS_2026-12.md) — архивный ручной журнал. Актуальными источниками состояния служат `git log`, PR и Issues.

## Структура архива

```text
docs/archive/
├── README.md              # Этот индекс
├── v38/                   # Историческая политика, реестр источников и BGP-снимки v38 (5 файлов)
├── v39/                   # Историческая политика и журналы v39 (3 файла)
└── v41/
    ├── asn/               # Аудиты корпоративных, операторских, банковских ASN и geo-only очереди (19 файлов)
    ├── bgp/               # RIPE RIS, RDAP, RPKI, RIR replay, block-feed, Antifilter ip.lst (v41.3) и Global Guard rollout (14 файлов)
    ├── cdn/               # Переход CDN на jsDelivr, drift, origin gate и readback (9 файлов)
    ├── ipv6/              # Точечные IPv6-исключения и shadow-аудиты (4 файла)
    ├── reachability/      # Замеры доступности /24, VPNObratno, Яндекс DNS и 6 retention-префиксов (22 файла)
    ├── integration/       # Интеграционные проверки PR #26, #35–43, #56–57, compaction и provenance (16 файлов)
    └── journals/          # Датированные журналы этапов v41 (1 файл)
```

## Связи ключевых отчётов и машиночитаемых доказательств (JSON / TSV)

| Тема | Отчёт (Markdown) | Доказательства (JSON / TSV) |
|---|---|---|
| Политика и источники v38 | [GEOIP_RU_V38_POLICY.md](v38/GEOIP_RU_V38_POLICY.md) | [GEOIP_RU_V38_SOURCE_REGISTRY.tsv](v38/GEOIP_RU_V38_SOURCE_REGISTRY.tsv) |
| Покрытие корпоративных ASN | [V41_ASN_COVERAGE_REVIEW_20261115.md](v41/asn/V41_ASN_COVERAGE_REVIEW_20261115.md) | [V41_ASN_COVERAGE_EVIDENCE_20261115.tsv](v41/asn/V41_ASN_COVERAGE_EVIDENCE_20261115.tsv) |
| Операторские ASN | [V41_OPERATOR_ASN_REVIEW_20261115.md](v41/asn/V41_OPERATOR_ASN_REVIEW_20261115.md) | [V41_OPERATOR_ASN_EVIDENCE_20261115.tsv](v41/asn/V41_OPERATOR_ASN_EVIDENCE_20261115.tsv) |
| Очередь geo-only операторов | — | `v41/asn/v41-geo-only-*.json`, [v41-geo-only-queue-decisions-20261114.tsv](v41/asn/v41-geo-only-queue-decisions-20261114.tsv) |
| Дополнения RIS / RDAP / RPKI | [V41_ADDITIONS_RIS_RDAP_REVIEW_20261117.md](v41/bgp/V41_ADDITIONS_RIS_RDAP_REVIEW_20261117.md) | [v41-additions-ris-rdap-20261117.tsv](v41/bgp/v41-additions-ris-rdap-20261117.tsv) |
| Полное окно RIS и реестры | [V41_RIS_AND_REGISTRY_REVIEW_20261117.md](v41/bgp/V41_RIS_AND_REGISTRY_REVIEW_20261117.md) | [V41_RIS_FULL_WINDOW_20261117.json](v41/bgp/V41_RIS_FULL_WINDOW_20261117.json), [V41_RIS_PRIORITY_ASNS_20261117.json](v41/bgp/V41_RIS_PRIORITY_ASNS_20261117.json), [V41_BGP_ADVISORY_REPLAY_20261117.json](v41/bgp/V41_BGP_ADVISORY_REPLAY_20261117.json) |
| Переход и публикация CDN | [V41_CDN_PUBLICATION_JOURNAL_20261115.md](v41/cdn/V41_CDN_PUBLICATION_JOURNAL_20261115.md), [V41_CDN_CUTOVER_RUNBOOK.md](v41/cdn/V41_CDN_CUTOVER_RUNBOOK.md) | `v41/cdn/V41_CDN_*.json` |
| IPv6-допуски | [V41_IPV6_ADMISSION_JOURNAL_20261115.md](v41/ipv6/V41_IPV6_ADMISSION_JOURNAL_20261115.md) | [V41_IPV6_ADMISSION_EVIDENCE_20261115.json](v41/ipv6/V41_IPV6_ADMISSION_EVIDENCE_20261115.json), [V41_IPV6_NL_DE_EVIDENCE_20261115.json](v41/ipv6/V41_IPV6_NL_DE_EVIDENCE_20261115.json) |
| Замеры /24, DNS и VPNObratno | `v41/reachability/V41_LIVE_CIDR24_*.md`, [V41_CLIENT_DNS_VALIDATION_20261117.md](v41/reachability/V41_CLIENT_DNS_VALIDATION_20261117.md), [V41_YANDEX_VPN_DNS_MEASUREMENTS_20261117.md](v41/reachability/V41_YANDEX_VPN_DNS_MEASUREMENTS_20261117.md), [V41_VPNOBRATNO_CONTROL_MEASUREMENT_20261117.md](v41/reachability/V41_VPNOBRATNO_CONTROL_MEASUREMENT_20261117.md) | `v41/reachability/v41-*.json` |
| Сертификат и trace 6 префиксов | [V41_CERTIFICATE_LEAD_156_224_80_166_20261117.md](v41/reachability/V41_CERTIFICATE_LEAD_156_224_80_166_20261117.md), [V41_SERVICE_LEADS_SOURCE_TRACE_20261117.md](v41/reachability/V41_SERVICE_LEADS_SOURCE_TRACE_20261117.md) | [v41-certificate-lead-156-224-80-166-20261117.json](v41/reachability/v41-certificate-lead-156-224-80-166-20261117.json), [v41-service-leads-source-trace-20261117.json](v41/reachability/v41-service-leads-source-trace-20261117.json) |
| Интеграция PR #35–43, #56–57 | [V41_PR41_LIVE_DELTA_20261115.md](v41/integration/V41_PR41_LIVE_DELTA_20261115.md), [V41_PR57_INDEPENDENT_REVIEW_20261117.md](v41/integration/V41_PR57_INDEPENDENT_REVIEW_20261117.md), [V41_PROVENANCE_READBACK_20261117.md](v41/integration/V41_PROVENANCE_READBACK_20261117.md) | `v41/integration/V41_PR*.json`, `v41/integration/v41-pr*.json`, [v41-provenance-readback-20261117.json](v41/integration/v41-provenance-readback-20261117.json) |
| Исторический обзор Antifilter `ip.lst` (v41.3, 63 IPv4) | [V41_REVIEWED_IP_LIST_HOSTS.md](v41/bgp/V41_REVIEWED_IP_LIST_HOSTS.md) | [v41-reviewed-ip-list-hosts.txt](v41/bgp/v41-reviewed-ip-list-hosts.txt) (`HISTORICAL_ONLY`, SHA-256 `785969affbac3d2a55744fc37db8a193b9db93439acfaf186af2b46c93554029`) |

## Исторические и совместимые файлы, оставленные на исходных путях

Следующие файлы остались в корне `docs/` из-за подтверждённых зависимостей workflow, данных или совместимости:

| Файл | Причина сохранения исходного пути |
|---|---|
| [docs/GEOIP_RU_V39_SOURCE_REGISTRY.tsv](../GEOIP_RU_V39_SOURCE_REGISTRY.tsv) | Включён в `pull_request.paths` workflow `.github/workflows/geoip-v41.yml` |
| [docs/V39_PUBLIC_RKN_SOURCE_CROSSCHECK.md](../V39_PUBLIC_RKN_SOURCE_CROSSCHECK.md) | Включён в `pull_request.paths` workflow `.github/workflows/geoip-v41.yml` |
| [docs/V41_EXECUTION_JOURNAL.md](../V41_EXECUTION_JOURNAL.md) | Включён в `pull_request.paths` workflow `.github/workflows/geoip-v41.yml`; упоминается в архивных JSON |
| [docs/V41_OFFLINE_SNAPSHOT_REPLAY.md](../V41_OFFLINE_SNAPSHOT_REPLAY.md) | Действующая эксплуатационная инструкция для offline replay и fallback (ссылка из `README.md`) |

> [!NOTE]
> Исторический реестр 63 IPv4 `/32` (`.github/data/v41-reviewed-ip-list-hosts.txt`) и документ `docs/V41_REVIEWED_IP_LIST_HOSTS.md` перенесены в `docs/archive/v41/bgp/` после подтверждения статуса `HISTORICAL_ONLY` (в актуальной политике v42 допустимые host-записи `antifilter-ip.lst` и `antifilter-ipresolve.lst` уже классифицируются как resolver-only в `prepare_blocked_sources_v41.py`, а программные, legacy и replay-зависимости от TXT отсутствуют). Внутри `v41-reviewed-ip-list-hosts.txt` байтово сохранён исходный комментарий `# See docs/V41_REVIEWED_IP_LIST_HOSTS.md for evidence and scope.`; актуальное расположение документа — [`docs/archive/v41/bgp/V41_REVIEWED_IP_LIST_HOSTS.md`](v41/bgp/V41_REVIEWED_IP_LIST_HOSTS.md).

## Таблица соответствия путей перемещённых документов (93 файла)

| Старый путь | Новый путь | Категория |
|---|---|---|
| `docs/GEOIP_RU_V38_BGP_65444_210_CHECKPOINT.md` | [docs/archive/v38/GEOIP_RU_V38_BGP_65444_210_CHECKPOINT.md](v38/GEOIP_RU_V38_BGP_65444_210_CHECKPOINT.md) | HISTORICAL, SUPERSEDED |
| `docs/GEOIP_RU_V38_POLICY.md` | [docs/archive/v38/GEOIP_RU_V38_POLICY.md](v38/GEOIP_RU_V38_POLICY.md) | HISTORICAL, SUPERSEDED |
| `docs/GEOIP_RU_V38_SOURCE_REGISTRY.tsv` | [docs/archive/v38/GEOIP_RU_V38_SOURCE_REGISTRY.tsv](v38/GEOIP_RU_V38_SOURCE_REGISTRY.tsv) | HISTORICAL, SUPERSEDED, EVIDENCE |
| `docs/RKN_DIRECT_IP_BGP_CAPTURE.md` | [docs/archive/v38/RKN_DIRECT_IP_BGP_CAPTURE.md](v38/RKN_DIRECT_IP_BGP_CAPTURE.md) | HISTORICAL, SUPERSEDED |
| `docs/V38_PUBLIC_RKN_SOURCE_CROSSCHECK.md` | [docs/archive/v38/V38_PUBLIC_RKN_SOURCE_CROSSCHECK.md](v38/V38_PUBLIC_RKN_SOURCE_CROSSCHECK.md) | HISTORICAL, SUPERSEDED |
| `docs/GEOIP_RU_V39_POLICY.md` | [docs/archive/v39/GEOIP_RU_V39_POLICY.md](v39/GEOIP_RU_V39_POLICY.md) | HISTORICAL, SUPERSEDED |
| `docs/V39_EXECUTION_JOURNAL.md` | [docs/archive/v39/V39_EXECUTION_JOURNAL.md](v39/V39_EXECUTION_JOURNAL.md) | JOURNAL, SUPERSEDED |
| `docs/V39_PR12_RECOVERY_20261112.md` | [docs/archive/v39/V39_PR12_RECOVERY_20261112.md](v39/V39_PR12_RECOVERY_20261112.md) | JOURNAL, SUPERSEDED |
| `docs/V41_ASN_COVERAGE_EVIDENCE_20261115.tsv` | [docs/archive/v41/asn/V41_ASN_COVERAGE_EVIDENCE_20261115.tsv](v41/asn/V41_ASN_COVERAGE_EVIDENCE_20261115.tsv) | HISTORICAL, EVIDENCE |
| `docs/V41_ASN_COVERAGE_REVIEW_20261115.md` | [docs/archive/v41/asn/V41_ASN_COVERAGE_REVIEW_20261115.md](v41/asn/V41_ASN_COVERAGE_REVIEW_20261115.md) | HISTORICAL |
| `docs/V41_BY_BANK_ASN_REVIEW_20261116.md` | [docs/archive/v41/asn/V41_BY_BANK_ASN_REVIEW_20261116.md](v41/asn/V41_BY_BANK_ASN_REVIEW_20261116.md) | HISTORICAL |
| `docs/V41_KZ_BANK_ASN_REVIEW_20261116.md` | [docs/archive/v41/asn/V41_KZ_BANK_ASN_REVIEW_20261116.md](v41/asn/V41_KZ_BANK_ASN_REVIEW_20261116.md) | HISTORICAL |
| `docs/V41_OPERATOR_ASN_EVIDENCE_20261115.tsv` | [docs/archive/v41/asn/V41_OPERATOR_ASN_EVIDENCE_20261115.tsv](v41/asn/V41_OPERATOR_ASN_EVIDENCE_20261115.tsv) | HISTORICAL, EVIDENCE |
| `docs/V41_OPERATOR_ASN_REVIEW_20261115.md` | [docs/archive/v41/asn/V41_OPERATOR_ASN_REVIEW_20261115.md](v41/asn/V41_OPERATOR_ASN_REVIEW_20261115.md) | HISTORICAL |
| `docs/v41-additional-reviewed-operator-release-20261114.json` | [docs/archive/v41/asn/v41-additional-reviewed-operator-release-20261114.json](v41/asn/v41-additional-reviewed-operator-release-20261114.json) | HISTORICAL, EVIDENCE |
| `docs/v41-geo-only-exact-ip-evidence-20261113.json` | [docs/archive/v41/asn/v41-geo-only-exact-ip-evidence-20261113.json](v41/asn/v41-geo-only-exact-ip-evidence-20261113.json) | HISTORICAL, EVIDENCE |
| `docs/v41-geo-only-operator-arin-kz-20261114.json` | [docs/archive/v41/asn/v41-geo-only-operator-arin-kz-20261114.json](v41/asn/v41-geo-only-operator-arin-kz-20261114.json) | HISTORICAL, EVIDENCE |
| `docs/v41-geo-only-operator-deferred-confirmation-20261114.json` | [docs/archive/v41/asn/v41-geo-only-operator-deferred-confirmation-20261114.json](v41/asn/v41-geo-only-operator-deferred-confirmation-20261114.json) | HISTORICAL, EVIDENCE |
| `docs/v41-geo-only-operator-evidence-20261114.json` | [docs/archive/v41/asn/v41-geo-only-operator-evidence-20261114.json](v41/asn/v41-geo-only-operator-evidence-20261114.json) | HISTORICAL, EVIDENCE |
| `docs/v41-geo-only-operator-followup-20261114.json` | [docs/archive/v41/asn/v41-geo-only-operator-followup-20261114.json](v41/asn/v41-geo-only-operator-followup-20261114.json) | HISTORICAL, EVIDENCE |
| `docs/v41-geo-only-operator-gcore-edis-20261114.json` | [docs/archive/v41/asn/v41-geo-only-operator-gcore-edis-20261114.json](v41/asn/v41-geo-only-operator-gcore-edis-20261114.json) | HISTORICAL, EVIDENCE |
| `docs/v41-geo-only-operator-mixed-origin-20261114.json` | [docs/archive/v41/asn/v41-geo-only-operator-mixed-origin-20261114.json](v41/asn/v41-geo-only-operator-mixed-origin-20261114.json) | HISTORICAL, EVIDENCE |
| `docs/v41-geo-only-operator-post-release-20261114.json` | [docs/archive/v41/asn/v41-geo-only-operator-post-release-20261114.json](v41/asn/v41-geo-only-operator-post-release-20261114.json) | HISTORICAL, EVIDENCE |
| `docs/v41-geo-only-operator-ripe-rescreen-20261114.json` | [docs/archive/v41/asn/v41-geo-only-operator-ripe-rescreen-20261114.json](v41/asn/v41-geo-only-operator-ripe-rescreen-20261114.json) | HISTORICAL, EVIDENCE |
| `docs/v41-geo-only-operator-rukz-20261114.json` | [docs/archive/v41/asn/v41-geo-only-operator-rukz-20261114.json](v41/asn/v41-geo-only-operator-rukz-20261114.json) | HISTORICAL, EVIDENCE |
| `docs/v41-geo-only-queue-closure-20261114.json` | [docs/archive/v41/asn/v41-geo-only-queue-closure-20261114.json](v41/asn/v41-geo-only-queue-closure-20261114.json) | HISTORICAL, EVIDENCE |
| `docs/v41-geo-only-queue-decisions-20261114.tsv` | [docs/archive/v41/asn/v41-geo-only-queue-decisions-20261114.tsv](v41/asn/v41-geo-only-queue-decisions-20261114.tsv) | HISTORICAL, EVIDENCE |
| `docs/V41_ADDITIONS_RIS_RDAP_REVIEW_20261117.md` | [docs/archive/v41/bgp/V41_ADDITIONS_RIS_RDAP_REVIEW_20261117.md](v41/bgp/V41_ADDITIONS_RIS_RDAP_REVIEW_20261117.md) | HISTORICAL |
| `docs/V41_BGP_ADVISORY_REPLAY_20261117.json` | [docs/archive/v41/bgp/V41_BGP_ADVISORY_REPLAY_20261117.json](v41/bgp/V41_BGP_ADVISORY_REPLAY_20261117.json) | HISTORICAL, EVIDENCE |
| `docs/V41_BLOCK_FEED_DELTA_20261115.md` | [docs/archive/v41/bgp/V41_BLOCK_FEED_DELTA_20261115.md](v41/bgp/V41_BLOCK_FEED_DELTA_20261115.md) | HISTORICAL |
| `docs/V41_BLOCK_FEED_QUALITY.md` | [docs/archive/v41/bgp/V41_BLOCK_FEED_QUALITY.md](v41/bgp/V41_BLOCK_FEED_QUALITY.md) | HISTORICAL |
| `docs/V41_CANDIDATE_ADDITIONS_REVIEW_20261117.md` | [docs/archive/v41/bgp/V41_CANDIDATE_ADDITIONS_REVIEW_20261117.md](v41/bgp/V41_CANDIDATE_ADDITIONS_REVIEW_20261117.md) | HISTORICAL |
| `docs/V41_CANDIDATE_PROVENANCE_AUDIT_20261112.md` | [docs/archive/v41/bgp/V41_CANDIDATE_PROVENANCE_AUDIT_20261112.md](v41/bgp/V41_CANDIDATE_PROVENANCE_AUDIT_20261112.md) | HISTORICAL |
| `docs/V41_RIR_HISTORICAL_REPLAY.md` | [docs/archive/v41/bgp/V41_RIR_HISTORICAL_REPLAY.md](v41/bgp/V41_RIR_HISTORICAL_REPLAY.md) | HISTORICAL, LEGACY_REQUIRED |
| `docs/V41_RISWHOIS_GLOBAL_GUARD.md` | [docs/archive/v41/bgp/V41_RISWHOIS_GLOBAL_GUARD.md](v41/bgp/V41_RISWHOIS_GLOBAL_GUARD.md) | HISTORICAL, SUPERSEDED |
| `docs/V41_RIS_AND_REGISTRY_REVIEW_20261117.md` | [docs/archive/v41/bgp/V41_RIS_AND_REGISTRY_REVIEW_20261117.md](v41/bgp/V41_RIS_AND_REGISTRY_REVIEW_20261117.md) | HISTORICAL |
| `docs/V41_RIS_FULL_WINDOW_20261117.json` | [docs/archive/v41/bgp/V41_RIS_FULL_WINDOW_20261117.json](v41/bgp/V41_RIS_FULL_WINDOW_20261117.json) | HISTORICAL, EVIDENCE |
| `docs/V41_RIS_PRIORITY_ASNS_20261117.json` | [docs/archive/v41/bgp/V41_RIS_PRIORITY_ASNS_20261117.json](v41/bgp/V41_RIS_PRIORITY_ASNS_20261117.json) | HISTORICAL, EVIDENCE |
| `docs/V41_REVIEWED_IP_LIST_HOSTS.md` | [docs/archive/v41/bgp/V41_REVIEWED_IP_LIST_HOSTS.md](v41/bgp/V41_REVIEWED_IP_LIST_HOSTS.md) | HISTORICAL, SUPERSEDED |
| `.github/data/v41-reviewed-ip-list-hosts.txt` | [docs/archive/v41/bgp/v41-reviewed-ip-list-hosts.txt](v41/bgp/v41-reviewed-ip-list-hosts.txt) | HISTORICAL_ONLY, EVIDENCE |
| `docs/v41-additions-ris-rdap-20261117.tsv` | [docs/archive/v41/bgp/v41-additions-ris-rdap-20261117.tsv](v41/bgp/v41-additions-ris-rdap-20261117.tsv) | HISTORICAL, EVIDENCE |
| `docs/V41_CDN_CANDIDATE_DRIFT_20261115.json` | [docs/archive/v41/cdn/V41_CDN_CANDIDATE_DRIFT_20261115.json](v41/cdn/V41_CDN_CANDIDATE_DRIFT_20261115.json) | HISTORICAL, EVIDENCE |
| `docs/V41_CDN_CUTOVER_EVIDENCE_20261115.json` | [docs/archive/v41/cdn/V41_CDN_CUTOVER_EVIDENCE_20261115.json](v41/cdn/V41_CDN_CUTOVER_EVIDENCE_20261115.json) | HISTORICAL, EVIDENCE |
| `docs/V41_CDN_CUTOVER_RUNBOOK.md` | [docs/archive/v41/cdn/V41_CDN_CUTOVER_RUNBOOK.md](v41/cdn/V41_CDN_CUTOVER_RUNBOOK.md) | HISTORICAL, SUPERSEDED |
| `docs/V41_CDN_FILE_INVENTORY_20261115.json` | [docs/archive/v41/cdn/V41_CDN_FILE_INVENTORY_20261115.json](v41/cdn/V41_CDN_FILE_INVENTORY_20261115.json) | HISTORICAL, EVIDENCE |
| `docs/V41_CDN_ORIGIN_GATE_EVIDENCE_20261115.json` | [docs/archive/v41/cdn/V41_CDN_ORIGIN_GATE_EVIDENCE_20261115.json](v41/cdn/V41_CDN_ORIGIN_GATE_EVIDENCE_20261115.json) | HISTORICAL, EVIDENCE |
| `docs/V41_CDN_PUBLICATION_JOURNAL_20261115.md` | [docs/archive/v41/cdn/V41_CDN_PUBLICATION_JOURNAL_20261115.md](v41/cdn/V41_CDN_PUBLICATION_JOURNAL_20261115.md) | HISTORICAL, JOURNAL |
| `docs/V41_CDN_PUBLIC_READBACK_20261115.json` | [docs/archive/v41/cdn/V41_CDN_PUBLIC_READBACK_20261115.json](v41/cdn/V41_CDN_PUBLIC_READBACK_20261115.json) | HISTORICAL, EVIDENCE |
| `docs/V41_CDN_REACHABILITY_QUEUE_20261117.md` | [docs/archive/v41/cdn/V41_CDN_REACHABILITY_QUEUE_20261117.md](v41/cdn/V41_CDN_REACHABILITY_QUEUE_20261117.md) | HISTORICAL |
| `docs/V41_CDN_REPAIR_EVIDENCE_20261115.json` | [docs/archive/v41/cdn/V41_CDN_REPAIR_EVIDENCE_20261115.json](v41/cdn/V41_CDN_REPAIR_EVIDENCE_20261115.json) | HISTORICAL, EVIDENCE |
| `docs/V41_COMPACTION_AND_COVERAGE_AUDIT.md` | [docs/archive/v41/integration/V41_COMPACTION_AND_COVERAGE_AUDIT.md](v41/integration/V41_COMPACTION_AND_COVERAGE_AUDIT.md) | HISTORICAL |
| `docs/V41_LEGACY_HARD_EVIDENCE_AUDIT_20261112.md` | [docs/archive/v41/integration/V41_LEGACY_HARD_EVIDENCE_AUDIT_20261112.md](v41/integration/V41_LEGACY_HARD_EVIDENCE_AUDIT_20261112.md) | HISTORICAL |
| `docs/V41_PR35_42_FIXED_INPUT_INTEGRATION_20261115.json` | [docs/archive/v41/integration/V41_PR35_42_FIXED_INPUT_INTEGRATION_20261115.json](v41/integration/V41_PR35_42_FIXED_INPUT_INTEGRATION_20261115.json) | HISTORICAL, EVIDENCE |
| `docs/V41_PR41_LIVE_DELTA_20261115.md` | [docs/archive/v41/integration/V41_PR41_LIVE_DELTA_20261115.md](v41/integration/V41_PR41_LIVE_DELTA_20261115.md) | HISTORICAL |
| `docs/V41_PR41_LIVE_ORIGINS_20261115.json` | [docs/archive/v41/integration/V41_PR41_LIVE_ORIGINS_20261115.json](v41/integration/V41_PR41_LIVE_ORIGINS_20261115.json) | HISTORICAL, EVIDENCE |
| `docs/V41_PR43_CI_INTEGRATION_20261115.json` | [docs/archive/v41/integration/V41_PR43_CI_INTEGRATION_20261115.json](v41/integration/V41_PR43_CI_INTEGRATION_20261115.json) | HISTORICAL, EVIDENCE |
| `docs/V41_PR56_DIRECT_DELTA_20261116.json` | [docs/archive/v41/integration/V41_PR56_DIRECT_DELTA_20261116.json](v41/integration/V41_PR56_DIRECT_DELTA_20261116.json) | HISTORICAL, EVIDENCE |
| `docs/V41_PR56_SCOPED_DIRECT_DELTA_20261117.json` | [docs/archive/v41/integration/V41_PR56_SCOPED_DIRECT_DELTA_20261117.json](v41/integration/V41_PR56_SCOPED_DIRECT_DELTA_20261117.json) | HISTORICAL, EVIDENCE |
| `docs/V41_PR56_WHITELIST_RELEASE_DELTA_20261117.json` | [docs/archive/v41/integration/V41_PR56_WHITELIST_RELEASE_DELTA_20261117.json](v41/integration/V41_PR56_WHITELIST_RELEASE_DELTA_20261117.json) | HISTORICAL, EVIDENCE |
| `docs/V41_PR56_WHITELIST_REVIEW_20261117.json` | [docs/archive/v41/integration/V41_PR56_WHITELIST_REVIEW_20261117.json](v41/integration/V41_PR56_WHITELIST_REVIEW_20261117.json) | HISTORICAL, EVIDENCE |
| `docs/V41_PR57_INDEPENDENT_REVIEW_20261117.md` | [docs/archive/v41/integration/V41_PR57_INDEPENDENT_REVIEW_20261117.md](v41/integration/V41_PR57_INDEPENDENT_REVIEW_20261117.md) | HISTORICAL |
| `docs/V41_PROVENANCE_READBACK_20261117.md` | [docs/archive/v41/integration/V41_PROVENANCE_READBACK_20261117.md](v41/integration/V41_PROVENANCE_READBACK_20261117.md) | HISTORICAL |
| `docs/v41-pr26-direct-ip-evidence-20261113.json` | [docs/archive/v41/integration/v41-pr26-direct-ip-evidence-20261113.json](v41/integration/v41-pr26-direct-ip-evidence-20261113.json) | HISTORICAL, EVIDENCE |
| `docs/v41-pr57-independent-review-20261117.json` | [docs/archive/v41/integration/v41-pr57-independent-review-20261117.json](v41/integration/v41-pr57-independent-review-20261117.json) | HISTORICAL, EVIDENCE |
| `docs/v41-pr57-retention-readback-20261117.json` | [docs/archive/v41/integration/v41-pr57-retention-readback-20261117.json](v41/integration/v41-pr57-retention-readback-20261117.json) | HISTORICAL, EVIDENCE |
| `docs/v41-provenance-readback-20261117.json` | [docs/archive/v41/integration/v41-provenance-readback-20261117.json](v41/integration/v41-provenance-readback-20261117.json) | HISTORICAL, EVIDENCE |
| `docs/V41_AS218750_IPV6_SHADOW_20261115.md` | [docs/archive/v41/ipv6/V41_AS218750_IPV6_SHADOW_20261115.md](v41/ipv6/V41_AS218750_IPV6_SHADOW_20261115.md) | HISTORICAL |
| `docs/V41_IPV6_ADMISSION_EVIDENCE_20261115.json` | [docs/archive/v41/ipv6/V41_IPV6_ADMISSION_EVIDENCE_20261115.json](v41/ipv6/V41_IPV6_ADMISSION_EVIDENCE_20261115.json) | HISTORICAL, EVIDENCE |
| `docs/V41_IPV6_ADMISSION_JOURNAL_20261115.md` | [docs/archive/v41/ipv6/V41_IPV6_ADMISSION_JOURNAL_20261115.md](v41/ipv6/V41_IPV6_ADMISSION_JOURNAL_20261115.md) | HISTORICAL, JOURNAL |
| `docs/V41_IPV6_NL_DE_EVIDENCE_20261115.json` | [docs/archive/v41/ipv6/V41_IPV6_NL_DE_EVIDENCE_20261115.json](v41/ipv6/V41_IPV6_NL_DE_EVIDENCE_20261115.json) | HISTORICAL, EVIDENCE |
| `docs/V41_IANA_AND_PREFIX_METRICS_20261114.md` | [docs/archive/v41/journals/V41_IANA_AND_PREFIX_METRICS_20261114.md](v41/journals/V41_IANA_AND_PREFIX_METRICS_20261114.md) | JOURNAL, HISTORICAL |
| `docs/V41_CERTIFICATE_LEAD_156_224_80_166_20261117.md` | [docs/archive/v41/reachability/V41_CERTIFICATE_LEAD_156_224_80_166_20261117.md](v41/reachability/V41_CERTIFICATE_LEAD_156_224_80_166_20261117.md) | HISTORICAL |
| `docs/V41_CLIENT_DNS_VALIDATION_20261117.md` | [docs/archive/v41/reachability/V41_CLIENT_DNS_VALIDATION_20261117.md](v41/reachability/V41_CLIENT_DNS_VALIDATION_20261117.md) | HISTORICAL |
| `docs/V41_EXACT_REACHABILITY_ORIGIN_REVIEW_20261117.md` | [docs/archive/v41/reachability/V41_EXACT_REACHABILITY_ORIGIN_REVIEW_20261117.md](v41/reachability/V41_EXACT_REACHABILITY_ORIGIN_REVIEW_20261117.md) | HISTORICAL |
| `docs/V41_LIVE_CIDR24_156_224_80_20261117.md` | [docs/archive/v41/reachability/V41_LIVE_CIDR24_156_224_80_20261117.md](v41/reachability/V41_LIVE_CIDR24_156_224_80_20261117.md) | HISTORICAL |
| `docs/V41_LIVE_CIDR24_156_241_186_20261117.md` | [docs/archive/v41/reachability/V41_LIVE_CIDR24_156_241_186_20261117.md](v41/reachability/V41_LIVE_CIDR24_156_241_186_20261117.md) | HISTORICAL |
| `docs/V41_LIVE_CIDR24_177_122_107_20261117.md` | [docs/archive/v41/reachability/V41_LIVE_CIDR24_177_122_107_20261117.md](v41/reachability/V41_LIVE_CIDR24_177_122_107_20261117.md) | HISTORICAL |
| `docs/V41_LIVE_CIDR24_177_122_160_20261117.md` | [docs/archive/v41/reachability/V41_LIVE_CIDR24_177_122_160_20261117.md](v41/reachability/V41_LIVE_CIDR24_177_122_160_20261117.md) | HISTORICAL |
| `docs/V41_LIVE_CIDR24_177_166_21_20261117.md` | [docs/archive/v41/reachability/V41_LIVE_CIDR24_177_166_21_20261117.md](v41/reachability/V41_LIVE_CIDR24_177_166_21_20261117.md) | HISTORICAL |
| `docs/V41_LIVE_CIDR24_177_29_246_20261117.md` | [docs/archive/v41/reachability/V41_LIVE_CIDR24_177_29_246_20261117.md](v41/reachability/V41_LIVE_CIDR24_177_29_246_20261117.md) | HISTORICAL |
| `docs/V41_SERVICE_LEADS_SOURCE_TRACE_20261117.md` | [docs/archive/v41/reachability/V41_SERVICE_LEADS_SOURCE_TRACE_20261117.md](v41/reachability/V41_SERVICE_LEADS_SOURCE_TRACE_20261117.md) | HISTORICAL |
| `docs/V41_SIX_PREFIX_RECOVERY_PROOF_20261117.md` | [docs/archive/v41/reachability/V41_SIX_PREFIX_RECOVERY_PROOF_20261117.md](v41/reachability/V41_SIX_PREFIX_RECOVERY_PROOF_20261117.md) | HISTORICAL |
| `docs/V41_SIX_PREFIX_RETENTION_PR57_20261117.md` | [docs/archive/v41/reachability/V41_SIX_PREFIX_RETENTION_PR57_20261117.md](v41/reachability/V41_SIX_PREFIX_RETENTION_PR57_20261117.md) | HISTORICAL |
| `docs/V41_VPNOBRATNO_CONTROL_MEASUREMENT_20261117.md` | [docs/archive/v41/reachability/V41_VPNOBRATNO_CONTROL_MEASUREMENT_20261117.md](v41/reachability/V41_VPNOBRATNO_CONTROL_MEASUREMENT_20261117.md) | HISTORICAL |
| `docs/V41_YANDEX_VPN_DNS_MEASUREMENTS_20261117.md` | [docs/archive/v41/reachability/V41_YANDEX_VPN_DNS_MEASUREMENTS_20261117.md](v41/reachability/V41_YANDEX_VPN_DNS_MEASUREMENTS_20261117.md) | HISTORICAL |
| `docs/v41-certificate-lead-156-224-80-166-20261117.json` | [docs/archive/v41/reachability/v41-certificate-lead-156-224-80-166-20261117.json](v41/reachability/v41-certificate-lead-156-224-80-166-20261117.json) | HISTORICAL, EVIDENCE |
| `docs/v41-cidr24-review-progress-20261117.json` | [docs/archive/v41/reachability/v41-cidr24-review-progress-20261117.json](v41/reachability/v41-cidr24-review-progress-20261117.json) | HISTORICAL, EVIDENCE |
| `docs/v41-client-dns-fixtures-20261117.json` | [docs/archive/v41/reachability/v41-client-dns-fixtures-20261117.json](v41/reachability/v41-client-dns-fixtures-20261117.json) | HISTORICAL, EVIDENCE |
| `docs/v41-live-cidr24-156-224-80-20261117.json` | [docs/archive/v41/reachability/v41-live-cidr24-156-224-80-20261117.json](v41/reachability/v41-live-cidr24-156-224-80-20261117.json) | HISTORICAL, EVIDENCE |
| `docs/v41-live-cidr24-156-241-186-20261117.json` | [docs/archive/v41/reachability/v41-live-cidr24-156-241-186-20261117.json](v41/reachability/v41-live-cidr24-156-241-186-20261117.json) | HISTORICAL, EVIDENCE |
| `docs/v41-service-leads-source-trace-20261117.json` | [docs/archive/v41/reachability/v41-service-leads-source-trace-20261117.json](v41/reachability/v41-service-leads-source-trace-20261117.json) | HISTORICAL, EVIDENCE |
| `docs/v41-vpnobratno-controls-20261117.json` | [docs/archive/v41/reachability/v41-vpnobratno-controls-20261117.json](v41/reachability/v41-vpnobratno-controls-20261117.json) | HISTORICAL, EVIDENCE |
| `docs/v41-yandex-vpn-dns-20261117.json` | [docs/archive/v41/reachability/v41-yandex-vpn-dns-20261117.json](v41/reachability/v41-yandex-vpn-dns-20261117.json) | HISTORICAL, EVIDENCE |
