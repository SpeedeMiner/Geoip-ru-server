# GeoIP v42 — Автоматизация сопровождения, контроля качества, исследования и допуска ASN

Документ описывает контур автономного сопровождения GeoIP v42:
- **Production Build & Publication** ([`geoip-v41.yml`](../.github/workflows/geoip-v41.yml));
- **Production Health Monitor** ([`v42-production-health.yml`](../.github/workflows/v42-production-health.yml), `geoip-ctl maint health` / [`internal/maint/health/health.go`](../internal/maint/health/health.go));
- **Daily Due Maintenance Cycle** ([`v42-daily-maintenance.yml`](../.github/workflows/v42-daily-maintenance.yml), `geoip-ctl maint asn-audit`, `actions from-reports` / [`internal/maint/daily_maintenance.go`](../internal/maint/daily_maintenance.go));
- **Daily Quality & ASN Audit** ([`v42-quality-audit.yml`](../.github/workflows/v42-quality-audit.yml), `geoip-ctl maint dns-bgp-audit` / [`internal/maint/asn/asn_audit.go`](../internal/maint/asn/asn_audit.go), [`internal/maint/asn/findings.go`](../internal/maint/asn/findings.go));
- **Automated ASN Research & Admission** (the separate `asn-auto-admission` job in [`v42-daily-maintenance.yml`](../.github/workflows/v42-daily-maintenance.yml), `geoip-ctl maint asn-admission` / `admission-pr`, [`internal/maint/asn/asn_research.go`](../internal/maint/asn/asn_research.go), [`internal/maint/planning/admission_plan.go`](../internal/maint/planning/admission_plan.go), [`internal/maint/pr/pr_orchestrator.go`](../internal/maint/pr/pr_orchestrator.go));
- **Единое постоянное состояние** на служебной ветке `v42-maintenance-state` ([`internal/maint/state/merge.go`](../internal/maint/state/merge.go)).

Контуры сопровождения изолированы от ежедневной production-сборки (`geoip-v41.yml`), но все изменения реестров защищены локальными pre-PR проверками и обязательными CI-проверками ветки `main`.

## 1. Архитектура GeoIP v42 Autonomous Maintenance

```mermaid
flowchart TD
    C1["1. Production Build & Publication<br/>(geoip-v41.yml, 03:45 UTC)"] --> C2["2. Production Health<br/>(v42-production-health.yml, 04:30 UTC)"]
    C2 -->|CDN_STALE bounded 1x repair with repair_identity + repair_nonce| C1
    C2 -->|Confirmed transient build 1x retry| C1
    C1 -->|Published release & DAT SHA-256| D1["3. Daily Due Maintenance + ASN Admission<br/>(v42-daily-maintenance.yml, 05:05 UTC)"]
    C1 -->|Published release & DAT SHA-256| C3["4. Daily Quality Audit<br/>(v42-quality-audit.yml, workflow_run / 07:30 UTC)"]
    C3 --> C4["ASN Discovery & Monitoring<br/>(geoip-ctl maint asn-audit)"]
    C4 --> C5["Automated Research<br/>(internal/maint/asn/asn_research.go, v42-auto-research-v2)"]
    C3 --> C7["Findings Lifecycle<br/>(internal/maint/asn/findings.go, v42-findings-v2)"]
    C3 --> C8["Review Schedule<br/>(geoip-ctl maint review-schedule, 10 registries)"]
    D1 --> C7
    D1 --> C8
    C5 --> C6["Persistent State<br/>(v42-maintenance-state, 7 JSON files)"]
    C7 --> C6
    C8 --> C6
    C2 --> C6
    C6 --> C9["Admission & Corrective PR<br/>(geoip-ctl maint asn-admission / actions)"]
    C9 -->|geoip-ctl maint admission-pr + AUTO_ADMISSION_TOKEN| C10["Mandatory PR CI<br/>(build, lint, evidence, publish-preflight)"]
    C10 -->|PASS + merge| C1
    C10 -->|FAIL / CI_FAILED| C6
    C1 --> C12["DNS/BGP Recall & Precision + CDN Parity"]
    C12 --> C7
```

## 2. Расписание workflows (UTC) и изоляция прав

| Workflow | Файл | Расписание (UTC) | Основные задачи и права |
| --- | --- | --- | --- |
| Production Build & Publication | [`geoip-v41.yml`](../.github/workflows/geoip-v41.yml) | Ежедневно `45 3 * * *` (`push` на `main`, `pull_request`, `workflow_dispatch`) | Сборка RU/PRIVATE, Hard Policy Gate, Global Guard, публикация `release`, `cdn` и GitHub Releases; **не зависит** от исследовательских API |
| Production Health Monitor | [`v42-production-health.yml`](../.github/workflows/v42-production-health.yml) | Ежедневно `30 4 * * *`, `workflow_dispatch` | Проверка сборок, возраста rolling-релиза (`<= 30ч`), 7 клиентских файлов и CDN-паритета; ограниченный 1x retry / CDN repair; alert issue с дедупликацией (`production-health`) |
| Daily Due Maintenance and ASN Admission | [`v42-daily-maintenance.yml`](../.github/workflows/v42-daily-maintenance.yml) | Ежедневно `5 5 * * *` (05:05 UTC), `workflow_dispatch` | Один build и preflight; reconcile PR (`auto/v42-asn-admission`, `auto/v42-maintenance-actions`), due-recheck findings (`--due-recheck`), due-review 10 реестров (`--due-only`), ASN discovery/research and admission planning, serialized managed PR publication |
| Daily Quality & ASN Audit | [`v42-quality-audit.yml`](../.github/workflows/v42-quality-audit.yml) | `workflow_run` после `v42-daily-maintenance.yml`, резервный cron `30 7 * * *` (07:30 UTC), `workflow_dispatch` | Мониторинг 300 ASN (294 корпоративных + 6 overlay), discovery по ORG/MNT, DNS/BGP Recall & Precision (296 доменов из [реестра](../.github/data/v42-dns-audit-domains.tsv)), полный review schedule, запись в `v42-maintenance-state`; запуск после due maintenance |
| Weekly ipset fuzzing | [`v42-fuzz-ipset.yml`](../.github/workflows/v42-fuzz-ipset.yml) | Еженедельно `37 3 * * 0` (воскресенье, 03:37 UTC), `pull_request`, `workflow_dispatch` | Fuzz-проверки операций и алгебры IPv4/IPv6 в `internal/ipset` |
| Toolchain Update | [`v42-toolchain-update.yml`](../.github/workflows/v42-toolchain-update.yml) | Ежемесячно `15 2 1 * *` (02:15 UTC), `workflow_dispatch` | Обновление версии Go toolchain |
| Dependabot auto-merge | [`v42-dependabot-automerge.yml`](../.github/workflows/v42-dependabot-automerge.yml) | `workflow_run` после `GeoIP v41 workflow syntax and source lint` | Проверка Dependabot PR и включение auto-merge при выполнении условий |
| Обязательные PR-проверки | `geoip-v41.yml`, `geoip-v41-lint.yml` | `pull_request` (`main`) | Контексты branch protection: `build`, `lint`, `publish-preflight` (`strict: true`, `enforce_admins: true`, `allow_auto_merge: true`); CDN ASN evidence workflow архивирован |

### Контролируемый импорт внешних ASN (PR #221)

Для уже импортированных кандидатов предусмотрен ручной режим `company_gap_research=true` в `v42-daily-maintenance.yml`. `geoip-ctl maint asn-audit --state <checkpoint> --import-candidates <TSV>` проверяет формат таблицы и сохраняет происхождение записей (SHA-256 и исходный ряд) в существующей очереди. Повторный импорт идемпотентен, исследовательские свидетельства формируются из независимых источников. `--research-imported` обрабатывает только ожидающие проверки импортированные ASN, с лимитом 1–50 в workflow и бюджетом 1200 секунд. Состояние сохраняется после каждого кандидата; публикация состояния использует штатный CAS/semantic merge на `main`. Режим `dry_run=true` позволяет проверить исследование на ветке PR без записи управляемого состояния. В этом режиме формирования admission PR нет. Обычный admission planner также удерживает импортированные записи для отдельного ручного допуска. Явный `--research-imported --finalize-covered-imported --max-research 0` сохраняет `ALREADY_COVERED` для подтверждённой SHARED_INFRA с точным нулевым приростом и назначает повторную проверку через 14 дней. [Отчёт и воспроизводимые команды в PR #222](https://github.com/SpeedeMiner/Geoip-ru-server/pull/222).

### Матрица действий и discovery (этапы 2–3)

Централизованная [матрица](../internal/maint/pr/automerge_policy.go) оценивает 11 типов действий: `RENEW_REVIEW_DATE`, `SYNC_TELEGRAM_OFFICIAL_CIDRS`, `ADD_ASN`, `REMOVE_STALE_RULE`, `ADJUST_STATIC_OVERRIDE`, `UPDATE_VERIFIED_PREFIXES`, `UPDATE_CORPORATE_GROUP`, `RECLASSIFY_POLICY_CLASS`, `ADD_LOCAL_CLOUD`, `REMOVE_LOCAL_CLOUD`, `UPDATE_OVERLAY_EXCLUSIONS`. Уровни решения — `AUTO_MERGE`, `AUTO_INVESTIGATE`, `EVIDENCE_PREP`, `OWNER_APPROVAL_REQUIRED`; сам уровень ещё не отменяет проверки конкретного действия и PR. Для mandatory hard exclusions auto-merge запрещён. Обновления регрессионных панелей также требуют управляемого PR без auto-merge. Очередь и состояние PR хранятся в `v42-maintenance-actions-state.json`: `reconcile-maintenance` сверяет существующий PR, `publish-maintenance` публикует планируемые изменения.

Кроме RIPE DB ORG/MNT, PeeringDB IXP и CAIDA, discovery учитывает новые BGP routes и смены origin, RIR allocations/transfers, официальные публикации и корпоративные группы. Daily workflow передаёт `--caida-as-rel` и `--rir-delegated` при успешной загрузке; `--bgp-baseline`, `--bgp-current`, `--rir-transfers` и `--official-publications-dir` подключаются при наличии соответствующих входов релиза. Чистая дельта покрытия считается после исключений; кандидаты без полезного прироста могут остаться `MONITORING_ONLY`, что подавляет шумовые PR.

### RU-пробы доступности (этап 4 и фаза В)

`GlobalpingSource` работает анонимно либо с опциональным `GLOBALPING_TOKEN`; токен передаётся как секрет и защищён от утечки. Нативные `VPNGateSource` и `ObratnoSource` используют изолированный Linux netns через [vpn_netns_exec.sh](../.github/scripts/vpn_netns_exec.sh), `geoip-ctl maint ru-vpn-worker`, `openvpn` и iptables kill-switch `OUTPUT DROP`. `ExitReceipt` фиксирует pre/post canary и BGP origin выхода. Консенсус требует как минимум двух независимых RU ASN; при одном отказе действует непродлеваемый HOLD до 48 часов, затем ручная проверка без автоматического исключения. При отсутствии `/dev/net/tun` или `openvpn` нативная проба мягко пропускается. Флаг `--ru-vpn-tunnel` включает этот advisory-контур в daily и quality workflows; RU-пробы строго изолированы от `geoip-v41.yml`.

### Устаревание и паритет IPv6 (этапы 5–6)

В [cleanup](../internal/maint/cleanup/detectors.go) работают восемь детекторов: смена владельца диапазона, миграция origin, исчезновение BGP-анонсов, переход dedicated в shared hosting, устаревшее исключение оператора, устаревший static override, ошибочная или устаревшая блокировка и дублирующее правило. [cidr_split.go](../internal/maint/cleanup/cidr_split.go) позволяет частично вычесть CIDR, сохранив разрешённую часть; mandatory hard exclusions защищены, а требующие решения случаи попадают в `owner_review_queue` в `quality-alert`.

Для IPv4/IPv6 отдельно учитываются `NO_AAAA` и `UNKNOWN`; `missing_aaaa_routes` выявляет пропущенные AAAA-маршруты, `ipv6_more_specifics` анализирует более специфичные BGP IPv6, а `confirmed_ipv6_subprefixes` и `foreign_ipv6_more_specifics` сохраняют соответствующие подтверждённые подпрефиксы и зарубежные more-specifics.

### Регрессионный контроль (этап 7 и фаза Б)

Контрольная [ground truth панель](../.github/eval/v42-ground-truth-panel.tsv) содержит 104 записи, а [DNS/BGP реестр](../.github/data/v42-dns-audit-domains.tsv) — 296 доменов (без заголовков). `maint regression-fixtures` готовит предложения, `maint actions from-reports` передаёт их в управляемый PR для этих панелей; auto-merge обновлений панелей запрещён. Precision/Recall сопровождаются `sample_size` и `unknown_share`, чтобы неизвестные наблюдения и размер выборки были видны при интерпретации.

## 3. Постоянное состояние (`v42-maintenance-state`) и бюджеты

`v42-asn-research-state.json` записывается компактным JSON. При сохранении для `ADMITTED`, `PUBLISHED`, `REJECTED_POLICY`, `ALREADY_COVERED`, `INACTIVE_MONITORING`, `EVIDENCE_INSUFFICIENT` и `EVIDENCE_CONFLICTING` полные списки активных префиксов заменяются счётчиками. Fingerprint, сроки повторной проверки, данные решения и пакеты допуска сохраняются. Для кандидатов на рассмотрении полные активные префиксы остаются доступны планировщику. Дублирующиеся списки в `research_evidence` удаляются при сохранении. После смены масок покрытие записей без полных списков требует нового исследования.

Еженедельный IXP discovery выполняется в обычном `asn-audit` и сохраняет время успешного прохода в `peeringdb_ixp_last_run_at`. PeeringDB `netixlan` запрашивается с паузой 1,5 с, таймаутом 15 с и пределом 8 МиБ на ответ. При 429/5xx проход остаётся незавершённым и повторяется в следующем запуске. До 25 новых ASN за проход получают источник `peeringdb:ixp:<IX_NAME>` после проверки RIR-страны и исключения реестров и global guard.

Запрошенные ID 268, 450 и 1060 не вернули участников в проверке 2026-12-22 UTC. Для SPB-IX и PITER-IX добавлены актуальные записи 107 и 2149. Исторический DATAIX проверяется также по записи 358, которая сейчас называется GNM-IX. Имя обмена в ответе проверяется перед использованием. [PeeringDB API](https://docs.peeringdb.com/api_specs/)

Зарубежные IXP-кандидаты с активными префиксами остаются в `MANUAL_REVIEW` для отдельной проверки service overlay. Планировщик блокирует их прямой допуск в CORE/DIRECT. `quality-alert --research-state` добавляет до 15 строк `IXP Overlay Candidate` в общий quality issue. После появления ASN в overlay, корпоративном реестре или global guard либо перехода в `REJECTED_POLICY` строка исчезает. При отсутствии остальных находок issue закрывается.

[`internal/maint/state/merge.go`](../internal/maint/state/merge.go) хранит 7 JSON-файлов на изолированной ветке `v42-maintenance-state` (`pull_state` / `push_state` с оптимистичной конкурентностью fetch -> semantic merge -> push с 3 попытками и восстановлением повреждённого JSON из git-истории):

1. `v42-asn-research-state.json` — кандидаты, `discovery_cursor`, `research_cursor` + `cycle_generation`, `retry_handles` + `completed_handles` (завершённые не возвращаются в очередь), `admission_batches`.
2. `v42-findings-state.json` — постоянные предупреждения (`v42-findings-v2`).
3. `v42-review-state.json` — состояния пересмотра 10 датированных реестров.
4. `v42-maintenance-actions-state.json` — очередь и PR-состояние corrective actions (`auto/v42-maintenance-actions`).
5. `v42-production-health-state.json` — активный инцидент, `retry_count`, `cdn_repair_count`, история и последний здоровый релиз.
6. `asn_audit_prev.json` — baseline мониторинга ASN.
7. `dns_bgp_audit_prev.json` — baseline DNS/BGP Recall & Precision.

| Параметр | Значение | Область действия |
| --- | ---: | --- |
| Checkpoints | После обработанного discovery handle и при синхронизации | `geoip-ctl maint asn-audit` и `state-sync` ([`internal/maint/asn/asn_audit.go`](../internal/maint/asn/asn_audit.go), [`internal/maint/state/merge.go`](../internal/maint/state/merge.go)) |
| Бюджет ASN-аудита | 25 минут | `geoip-ctl maint asn-audit` (`timeout 25m` в workflow) |
| Бюджет due-проверок | 10 минут / 20 findings; 10 минут / 25 review | `v42-daily-maintenance.yml` |
| HTTP timeout / retry / rate | 8 с / до 1 retry / от 0,25 с | Параметры зависят от источника; `internal/maint/dns_bgp.go` |

## 4. Жизненный цикл кандидатов и допуска ASN (`internal/maint`)

```mermaid
stateDiagram-v2
    [*] --> NEW
    NEW --> RESEARCH_PENDING
    RESEARCH_PENDING --> INACTIVE_MONITORING: "Нет BGP-анонсов (recheck 1d)"
    RESEARCH_PENDING --> EVIDENCE_INSUFFICIENT: "Недостаточно семейств/назначения"
    RESEARCH_PENDING --> REJECTED_POLICY: "Global Guard / нерегиональный / >1M IPv4"
    RESEARCH_PENDING --> AUTO_APPROVED: "v42-auto-research-v2 PASS (>=2 семейств, <=14д)"
    INACTIVE_MONITORING --> RECHECK_PENDING: "Наступил next_recheck_at"
    EVIDENCE_INSUFFICIENT --> RECHECK_PENDING: "Наступил next_recheck_at"
    RECHECK_PENDING --> AUTO_APPROVED
    AUTO_APPROVED --> ADMISSION_PLANNED: "batch <= 25 ASN, base_sha=origin/main"
    AUTO_APPROVED --> BLOCKED_AUTHORIZATION: "Нет/истёк AUTO_ADMISSION_TOKEN (кандидат сохранён)"
    BLOCKED_AUTHORIZATION --> AUTO_APPROVED: "Токен восстановлен при reconcile"
    ADMISSION_PLANNED --> VALIDATION_PENDING
    VALIDATION_PENDING --> VALIDATION_FAILED: "Локальные Go tests FAIL"
    VALIDATION_FAILED --> RECHECK_PENDING
    VALIDATION_PENDING --> PR_CREATED: "git push --force-with-lease + gh pr create"
    PR_CREATED --> CI_PENDING: "Ожидание проверок текущего HEAD"
    CI_PENDING --> CI_FAILED: "Обязательный CI FAIL"
    CI_FAILED --> RECHECK_PENDING
    CI_PENDING --> MERGE_PENDING: "Все 4 checks PASS"
    MERGE_PENDING --> PUBLICATION_PENDING: "Merged на main, ждём release"
    PUBLICATION_PENDING --> PUBLISHED: "Подтверждено manifest + geoip_RU.dat"
    PUBLISHED --> ADMITTED
```

- **Классификация (`v42-auto-research-v2`):** для `CORE_CORPORATE` и `LOCAL_CLOUD` требуется независимое подтверждение владельца, региональной принадлежности (`>= 2` независимых семейств) и назначения инфраструктуры (формы `LLC`/`JSC` и голое слово `cloud` недостаточны).
- **Реализация:** [`internal/maint/asn/asn_research.go`](../internal/maint/asn/asn_research.go), [`internal/maint/planning/admission_plan.go`](../internal/maint/planning/admission_plan.go) и [`internal/maint/pr/pr_orchestrator.go`](../internal/maint/pr/pr_orchestrator.go) вызываются через `geoip-ctl maint asn-audit`, `asn-admission plan` и `admission-pr`.
- **Защита PR и merge:** `geoip-ctl maint admission-pr` проверяет отсутствие чужого открытого PR на управляемой ветке (`github-actions[bot]`, `app/github-actions`, `SpeedeMiner`), соответствие `baseRefOid == origin/main` (иначе перепланирование на новом `main`) и ожидаемый HEAD, использует `--force-with-lease`. Для admission PR с полным согласованным набором ASN без явных блокеров разрешён squash auto-merge, если каждый ASN относится к `SHARED_INFRA` или к `CORE_CORPORATE` с риском `LOW`. `LOCAL_CLOUD` остаётся на ручном слиянии. Maintenance PR допускается к squash auto-merge для батча из `RENEW_REVIEW_DATE` и/или `SYNC_TELEGRAM_OFFICIAL_CIDRS` без блокеров и защищённых файлов. Продление меняет только даты существующих строк. Синхронизация проверяет свежий официальный HTTPS-отчёт и точное содержимое staged-файла относительно base. Ошибка прав или настроек GitHub сохраняет PR без auto-merge и отражается в `auto_merge_reason`. Для слияния используются обязательные проверки, настроенные в GitHub.
- Батч только из `SHARED_INFRA` с нулевым `batch_uncovered_v4_ips` откладывается до пяти ASN или до возраста старейшего готового кандидата свыше семи дней. Время первого подтверждения сохраняется в состоянии кандидата и сбрасывается при изменении класса, организации или префиксов. `has_changes=false` и `reason=deferred_shared_infra_batch` означают отсутствие PR.
- **Проверки:** `go vet ./...` и `go test -race ./...` доступны для локальной проверки. Production CI выполняет `go vet ./...` и `go test -mod=readonly -race -count=1 ./internal/... ./cmd/...`. Перед созданием автоматического PR workflow запускает Go tests для `internal/maint`, `cmd/geoip-ctl` и `internal/ciguard`.

## 5. Жизненный цикл предупреждений ([`internal/maint/asn/findings.go`](../internal/maint/asn/findings.go), `v42-findings-v2`)

- **Статусы (`FINDING_LIFECYCLE_STATUSES`):** `NEW`, `RESEARCH_PENDING`, `INVESTIGATING`, `CONFIRMED`, `EXPECTED`, `RESOLVED`, `RECHECK_PENDING`, `SOURCE_UNAVAILABLE`, `EVIDENCE_INSUFFICIENT`, `POLICY_VIOLATION`.
- **Обработчики всех типов:** `HARD_EXCLUSION_OVERLAP`, `BGP_ANNOUNCEMENTS_DISAPPEARED`, `POSSIBLE_MIXED_HOSTING`, `GLOBAL_GUARD_OVERLAP`, `NEW_PREFIXES_DETECTED`, `OWNER_CHANGED`, `ANOMALOUS_ROUTE_SPIKE`, `MOAS_OR_ORIGIN_CHANGE`. Неизвестные типы не зависают в `INVESTIGATING`.
- **Категоризованная проверка `HARD_EXCLUSION_OVERLAP`:** `investigate_hard_exclusion_overlap` разделяет слои (`private`, `telegram`, `mandatory_hard`, `external_subnet`, `admission_exclusion`, `global_guard`, `resolver_only`, `reviewed_unreachable`). `CORE_CORPORATE`, `LOCAL_CLOUD` и `BYOIP` могут перекрывать только `external_subnet`, но **утечка** в `mandatory_hard`, `telegram` или `private` (`leaked_hard_ips > 0`) **никогда не подавляется** и получает статус `POLICY_VIOLATION` (`HIGH`).
- **Смешанный хостинг (`POSSIBLE_MIXED_HOSTING`):** `PeeringDB info_type='Content'` классифицируется как `OWN_CONTENT` (собственная инфраструктура), а не как доказательство `SHARED_INFRA` / стороннего хостинга (подтверждено на `AS24638` Rambler).
- **Исчезновение BGP (`BGP_ANNOUNCEMENTS_DISAPPEARED`):** перепроверка по графику `1 -> 7 -> 30 -> 90` дней (`ACTIVE_CONFIRMED`, `TEMPORARILY_UNOBSERVED`, `INACTIVE_MONITORING`, `MIGRATION_DETECTED` с постановкой новых origin ASN в очередь исследований, `OWNERSHIP_CHANGED`, `SOURCE_UNAVAILABLE`).

## 6. Автоматический Review Schedule (10 реестров) и Corrective Actions

[`internal/maint/review_investigate.go`](../internal/maint/review_investigate.go) содержит индивидуальные обработчики для всех 10 датированных реестров из `DATE_SPECS`:
1. `v41-reviewed-operator-prefixes.tsv` (`review_after`)
2. `v41-temporary-release-retention.tsv` (`review_on`)
3. `v41-static-overrides.tsv` (`review_after`) — в том числе Yandex Turkey `AS212066` (`2027-02-16`, `DUE_SOON` за 14 дней с `2027-02-02`, поддерживает `--as-of` для проверки без правки дат). Решения: `RETAIN_AND_RENEW`, `REDUNDANT_OVERRIDE`, `EVIDENCE_INSUFFICIENT`, `OWNERSHIP_CHANGED`.
4. `v41-reviewed-corporate-byoip.tsv` (`review_after`)
5. `v41-reviewed-reachable-cdn.tsv` (`review_after`)
6. `v41-reviewed-unreachable.tsv` (`review_after`)
7. `v41-routing-fixtures.tsv` (`review_after`)
8. `v41-regional-admission-exclusions.tsv` (`checked_on`)
9. `v41-reviewed-ipv6-admission-exclusions.tsv` (`checked_on`)
10. `v42-verified-service-overlay.tsv` (`reviewed_at`)

При ошибке источника или недостатке данных (`EVIDENCE_INSUFFICIENT`, `SOURCE_UNAVAILABLE`) правило не удаляется, а планируется на повтор по backoff `1 -> 3 -> 7 -> 14` дней.

[`internal/maint/planning/maintenance_plan.go`](../internal/maint/planning/maintenance_plan.go) преобразует подтверждённые findings и результаты review schedule в безопасный batch (лимит 25 действий) для ветки `auto/v42-maintenance-actions`.
- Поддерживаемые типы (`MAINTENANCE_ACTION_TYPES`): `ADD_ASN`, `ADD_LOCAL_CLOUD`, `ADJUST_STATIC_OVERRIDE`, `RECLASSIFY_POLICY_CLASS`, `REMOVE_LOCAL_CLOUD`, `REMOVE_STALE_RULE`, `RENEW_REVIEW_DATE`, `UPDATE_CORPORATE_GROUP`, `SYNC_TELEGRAM_OFFICIAL_CIDRS`, `UPDATE_OVERLAY_EXCLUSIONS`, `UPDATE_VERIFIED_PREFIXES`.
- **Неизменяемые файлы (`PROTECTED_IMMUTABLE_FILES`):** `v41-global-infrastructure-asns.tsv`, `v41-reviewed-rkn-ip-records.tsv` никогда не модифицируются автоматически.

## 7. Production Health: условия retry, остановки и проверки 7 файлов

[`internal/maint/health/health.go`](../internal/maint/health/health.go) проверяет:
- свежесть scheduled-сборки (`<= 30ч`) и rolling-релиза (`<= 30ч` по минимальному `updatedAt` всех 7 активов);
- статус и логи последнего `geoip-v41.yml` (`build` и `publish` jobs);
- SHA-256 всех **7 клиентских файлов** (`geoip_RU.dat`, `geoip_RU.srs`, `geoip_PRIVATE.srs`, `geoip_RU.mrs`, `geoip_RU.txt`, `geoip_RU_v4.txt`, `geoip_RU_v6.txt`) в `geoip_RU_v41_release_manifest.json`, ветках `release` и `cdn`, GitHub Rolling Release, версионированном Snapshot Release и на `cdn.jsdelivr.net/@cdn` (при ошибке источника статус `SOURCE_UNAVAILABLE`, а не `HEALTHY`).

| Условие | Действие и лимит | Условие остановки / эскалация |
| --- | --- | --- |
| `CDN_STALE` (origin здоров, `cdn` или jsDelivr устарел) | Максимум **1** автоматический dispatch `geoip-v41.yml` (`repair-generation` с `repair_identity` и `repair_nonce`) + обязательный `--readback` | Если `cdn_repair_count >= 1` или идёт активная сборка -> остановка (`NONE`), `notify_owner=true`, issue с меткой `production-health` |
| Подтверждённый временный сбой сборки (`NETWORK_TIMEOUT`, `UPSTREAM_HTTP_TRANSIENT`, `UPSTREAM_TEMPORARY_UNAVAILABLE`) | Максимум **1** повтор `geoip-v41.yml` (`RETRY_PENDING` -> `RETRY_BUILD`) | Если `retry_count >= 1` или идёт активный run -> `BUILD_FAILED`, `NONE`, `notify_owner=true` |
| `POLICY_VIOLATION`, `AUTHORIZATION_ERROR`, `PUBLISH_FAILED`, `UNKNOWN_FAILURE` | **Никаких** автоматических повторов и обходов (`recovery_action=NONE`) | Немедленное уведомление владельца (1 дедуплицированное issue с меткой `production-health`, закрывается автоматически при возврате `HEALTHY`) |

## 8. Секреты и переменные окружения

- `GLOBALPING_TOKEN` — необязательный секрет Globalping; без него используется анонимный режим. Не выводите значение в журналы.
- `V42_RU_VPN_NETNS_SCRIPT` задаёт путь к скрипту netns для нативного worker; `V42_RU_VPN_TUNNEL` управляет включением туннеля в поддерживающем его окружении. В workflows используется также `--ru-vpn-tunnel`.

### Работа при отсутствии / истечении `AUTO_ADMISSION_TOKEN` и инструкция по ротации

- Перед созданием PR `geoip-ctl maint admission-pr preflight` проверяет наличие и права `AUTO_ADMISSION_TOKEN`.
- При отсутствии токена (`missing_auto_admission_token`) или ошибке `401`/`403` (`token_expired_or_revoked_401`, `token_insufficient_permissions_403`):
  1. Исследование, классификация, due-recheck и сохранение состояния в `v42-maintenance-state` **продолжаются штатно**.
  2. Кандидаты и corrective actions **не теряются** — переводятся в `BLOCKED_AUTHORIZATION` до восстановления токена.
  3. Секрет никогда не выводится в stdout/stderr или логи.
- **Ротация `AUTO_ADMISSION_TOKEN`:**
  1. Создайте новый Fine-Grained PAT в GitHub с доступом **только** к репозиторию `SpeedeMiner/Geoip-ru-server`.
  2. Выдайте минимальные права репозитория: `Contents: Read and write` и `Pull requests: Read and write`.
  3. Обновите секрет `AUTO_ADMISSION_TOKEN` в `Settings -> Secrets and variables -> Actions`.
  4. Запустите `v42-daily-maintenance.yml` вручную с `dry_run=true` и убедитесь, что `auth_preflight.json` возвращает `{"token_ok": true, "reason": "ok"}`.

## 9. Подтверждённые автоматические возможности и границы

- **Подтверждено в живых GitHub Actions и локальных интеграционных тестах:**
  - Ежедневная сборка и публикация 7 клиентских файлов (`geoip-v41.yml`).
  - Ежедневный мониторинг Production Health (`v42-production-health.yml`: `HEALTHY`, сверка 7 файлов, дедупликация issue).
  - Quality Audit (`v42-quality-audit.yml`): текущий список содержит 300 ASN и 296 DNS/BGP доменов. Ранее подтверждены `AS24638 -> EXPECTED`, `AS9123`/`AS48282`/`AS57724` `EXPECTED_POLICY_OVERLAP`, `AS197695`/`AS51115` `RESOLVED` и DNS/BGP 47/47 `PASS` на прежней контрольной группе.
  - Последовательные запуски `v42-daily-maintenance.yml` с сохранением очереди и продвижением курсоров в `v42-maintenance-state`. Живое создание PR через `AUTO_ADMISSION_TOKEN` подтверждено [PR #286](https://github.com/SpeedeMiner/Geoip-ru-server/pull/286) на `auto/v42-asn-admission`.
  - Автоматический due-пересмотр (включая `as_of=2027-02-05` для Yandex Turkey `AS212066`).
- **Подтверждено модульными/интеграционными тестами (без провокации реальной аварии в production):**
  - Ограничение retry budget (`max 1`), отказ от авто-повторов при `POLICY_VIOLATION`/`AUTHORIZATION_ERROR`, обнаружение утечки `mandatory_hard` на `CORE_CORPORATE`, восстановление повреждённого JSON из git-истории, блокировка дублирующих PR и устаревшего `baseRefOid`, все 10 `REGISTRY_INVESTIGATORS` и 11 `MAINTENANCE_ACTION_TYPES`.
- **Внешнее ограничение / не проверено в production без искусственного изменения политики:**
  - [PR #286](https://github.com/SpeedeMiner/Geoip-ru-server/pull/286) создан автоматически и слит как `c18bf8afe6fb5ae5294ae0b25924a09941170ee7`. Публикация подтверждена [production run](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/51109135799) и [снимком](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-51109135799.1). Для `auto/v42-maintenance-actions` живой сквозной проход отдельно не подтверждён.
  - Вторичные edge-узлы jsDelivr (`fastly.jsdelivr.net`, `gcore.jsdelivr.net`) и rolling directory API могут отставать от основного `cdn.jsdelivr.net/@cdn` из-за внешнего кеширования провайдера.

Пакет `internal/maint` сохраняет корневые фасады для совместимости. Реализация разделена на `asn` (исследования и findings), `planning` (планы), `pr` (жизненный цикл PR), `health` (состояние), `state` (синхронизация) и `ghclient` (доступ к GitHub).

### Синхронизация и проверка входов

- `locked-inputs-cas` хранит до 30 автоматических снимков; за запуск удаляется не более 20. `ApprovedSeedPins` защищены от удаления. См. `internal/cas/cas.go`.
- `fetch_v41_release_file.sh` загружает файлы закреплённого release SHA через HTTPS с повторами. При временной недоступности raw.githubusercontent.com используется изолированный bare Git cache с `fetch --depth=1`. Общий helper применяется при проверке кандидата публикации и в daily maintenance, ASN auto-admission и quality audit.
- Source Health вызывает `internal/sourcehealth/worker` в процессе Go. Overlay ASN подтверждаются маршрутами RIS; `overlayPrefixExcluded` проверяет пересечение префиксов через `Overlaps`, включая вложенные сети.
