# Независимый аудит GeoIP — 2026-12-10

**Статус на дату исходного аудита (2026-12-10):** этапы 1–11, финальная документальная сверка; предложения на тот момент не реализованы. Текущий ход реализации — в [Project Checkpoints](../../../.github/PROJECT_CHECKPOINTS.md) и [implementation/](implementation/); исходные выводы ниже сохранены. Цель — точный, свежий и практически полезный DIRECT для инфраструктуры/сервисов РФ, минимизация ложного DIRECT и ложного PROXY, а не максимум CIDR. BY/KZ и явно разрешённые зарубежные сервисы — отдельные policy classes.

## Исследованный baseline

| Объект | Фиксация |
|---|---|
| main | `6340b66b305b9af2607fba1fde25c4e5cb9aef9f` |
| release | `ead523e196c5536362625d7cb1bc2e3698117bd3` |
| cdn | `7afb934290911928942c69ff7d60738f195179af` |
| Snapshot | [geoip-v41-snapshot-48360861968.1](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-48360861968.1), run 48360861968 attempt 1, опубликован 09.12.2026 17:29:13 UTC |
| Rolling | [latest-geoip-client-v41](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/latest-geoip-client-v41); Git tag `4338b53b5de528519031c9eca213560f3e99151c` не равен release, assets совпали по проверенным digest (F-007) |

Действующий профиль **v42 Authoritative Core** (`v42-authoritative-core`, contract `v42-normalized-v1`); v41 — совместимый внешний контракт публикации, v37 — промежуточный baseline. RU: 14 574 CIDR (12 011 IPv4, 2 563 IPv6), 51 975 612 IPv4 и 931513693994634398525207382851584 IPv6 адресов; PRIVATE отдельно: 151 CIDR (21/130). Источник: [EVIDENCE.md](EVIDENCE.md) §1–4; [coverage](SOURCES_AND_COVERAGE.md) §3. Адресное покрытие не равно доступности из РФ.

## Основные выводы

- Сильные стороны: authoritative regional/origin core, классы CORE/LOCAL_CLOUD/shared, hard/PRIVATE и protected-eligible gates, bounds, DAT/SRS/MRS interval parity, snapshot-first/CAS/readback, provenance, автоматические maintenance/health/quality контуры. В зафиксированных отчётах hard-policy и global guard прошли; parity по Git blobs и asset digests подтверждена, прямой CDN readback аудитом не повторён.
- Главные риски (P1, не доказанный массовый misroute): RIR country и positive origin/MOAS не доказывают назначение; foreign overlay/IPv6 guard могут допускать scope шире свидетельства; reviewer смешивает BGP, доступность и неполный evidence (F-008–F-016, F-023/F-024/F-026, F-029–F-032, F-036/F-037/F-039). Риски freshness, semantic source drift/fallback и partial publication (F-003/F-004/F-040/F-043/F-044/F-047). F-049 — противоречие проектных рекомендаций, не production defect: единый HOLD <=48 часов, только прежний scope, hard exclusions немедленно, grace не разрешает stale mandatory evidence; fresh independent basis отдельно.
- Расширение: 15 проверенных кандидатов уже FULL в pinned DAT, 0 net-new; stored ASN state 41 admitted zero gain, 7 inactive monitoring (F-025/F-028). Не подтверждён новый безопасный CIDR. Приоритет — независимый discovery новых/сменивших origin/assignment сетей, региональных ISP, mobile, corporate/education, cloud/service endpoints и IPv6, не blanket ASN/GeoIP/CDN inclusion.
- Доступность: typed DNS/TCP/TLS/HTTP/application evidence по service/AF, matched controls; спорные endpoints — две независимые RU access networks × два окна и подходящий foreign control. UNKNOWN не success и не failure; не выводить whole-prefix verdict из одного host. 21 метрика, independent stratified reference panel, calibration/holdout до policy automation (F-031–F-035, F-038/F-039, F-048–F-051).
- Зрелость (качественная оценка): высокая автоматизация сборки и delivery verification, частичная discovery/lifecycle и health recovery; независимая RF/dual-stack проверка, качество решений, scoped automatic correction и transactional resume не замкнуты. Цель — расширить существующий v42 state/review path, shadow → typed decisions → bounded scoped PR → deterministic safety gates → verified publication → reconcile, без второго policy engine.

## Реестр находок

| P0 | P1 | P2 | P3 | Всего |
|---:|---:|---:|---:|---:|
| 0 | 26 | 25 | 1 | 52 |

[FINDINGS.tsv](FINDINGS.tsv): 52 непрерывных ID F-001–F-052, 13 полей; это находки разных статусов, не 52 доказанные ошибки. [SOURCE_EVALUATION.tsv](SOURCE_EVALUATION.tsv): 50 записей, 14 полей.

## Классификация рекомендаций (раздел 16 ТЗ)

Группы 1–5 — основная классификация всех 52 ID без пропусков/дублей; группа 6 — отвергнутые варианты со ссылками на находки (не дополнительные ID). Impact, complexity, risk и acceptance criteria — в TSV; очередность фаз A–F — в [AUTOMATION_ROADMAP.md](AUTOMATION_ROADMAP.md).

| Группа | Рекомендация и условия | ID |
|---|---|---|
| 1. Quick wins | Исправить metrics/manifest и rolling docs; deprecated action; единый as-of; typed reviewer/expiry/origin checks, correlation repair и snapshot identity; согласовать HOLD. Сначала fixtures/shadow. | F-001, F-002, F-006, F-007, F-019, F-029, F-030, F-036, F-037, F-041, F-047, F-049 |
| 2. Необходимые архитектурные изменения | Claim-level lineage/ROV/BGP/assignment, exact scope и class precedence, lifecycle/policy schema, IPv6 interval guard, RF evidence inbox + v6 probe, scoped exclusion, generation journal/reconcile, scoped authority, semantic input validation/verified fallback, least privilege. Не переписывать builder. | F-008, F-009, F-010, F-011, F-012, F-013, F-014, F-015, F-016, F-021, F-023, F-024, F-026, F-031, F-032, F-039, F-040, F-042, F-043, F-044, F-045 |
| 3. Избыточные компоненты — кандидаты на удаление | Изолировать обязательный legacy/advisory normalization и исторические branch-specific checks. Удалять лишь после exact full-vs-without parity, dependency/diagnostic/guard audit, воспроизводимости и сохранения rollback. | F-017, F-018 |
| 4. Без изменения архитектуры | Snapshot protection, наблюдение schedule, регрессия исправленного due job, cross-repo/client fixtures, LOO/cost accounting, conditional fetch/dedup bytes с сохранением ролей, DNS/HTTP/vantage/probe safety, pinned toolchain. | F-003, F-004, F-005, F-020, F-022, F-027, F-033, F-034, F-035, F-038, F-046 |
| 5. Долгосрочные исследования | Independent ASN/service discovery и marginal coverage, reference panel, candidate-level telemetry, calibration и external pilots (20 направлений). До измерений — advisory/shadow, license/quota check, без auto-admission. | F-025, F-028, F-048, F-050, F-051, F-052 |
| 6. Нецелесообразные идеи | Не расширять по одной стране/ASN/ROA/GeoIP/CDN или одному endpoint; не считать UNKNOWN блокировкой; не делать бессрочный HOLD; не отключать safety gates, не запускать массовые probes, не добавлять большой источник без уникальной пользы и не вводить classifier auto-writes без holdout. Не включать PRIVATE MRS без доказанной mapped-v6 safety (roadmap §9.4). Причины: false DIRECT/PROXY, unsafe scope, лишние расходы/непроверяемость. | F-008, F-009, F-010, F-014, F-022, F-023, F-024, F-028, F-029, F-035, F-038, F-039, F-043, F-044, F-048, F-049, F-051, F-052 |

## Ограничения

GitHub API, pinned source/release, выборочные code/registry/metadata и компактные агрегаты; ранее выполнена ограниченная DAT interval проверка 15 целей и JS point-oracle, не полный production replay. Нет локального Git (DNS), выполненных production tests/compilers, живых RU/foreign DNS/TLS/HTTP IPv4/IPv6 замеров, независимой полной RIB/ROV/LOO, репрезентативного ground truth, runtime cross-repo клиентских тестов, live CDN readback или фактических cost/quota/license измерений. 19/20 внешних документаций доступны по прежнему исследованию, 0/20 operational endpoints/datasets испытаны; E16 unverified. Пороговые/SLO/бюджетные предложения требуют калибровки; отсутствующие измерения не ноль. Отсутствие P0 не гарантирует отсутствие ошибки. Подробно [EVIDENCE.md](EVIDENCE.md) §7, §9–14.

## Навигация

| Документ | Содержание |
|---|---|
| [ARCHITECTURE_AUDIT.md](ARCHITECTURE_AUDIT.md) | Концепция, pipeline, 12 аспектов, конфликты и целевой контур |
| [SOURCES_AND_COVERAGE.md](SOURCES_AND_COVERAGE.md) | Источники, lineage, candidate sample и внешние пилоты |
| [REACHABILITY_AND_VALIDATION.md](REACHABILITY_AND_VALIDATION.md) | 15 сценариев, exact probe, decision contract, 21 метрика и reference panel |
| [AUTOMATION_ROADMAP.md](AUTOMATION_ROADMAP.md) | Lifecycle, 26 направлений, delivery recovery, security, фазы A–F и QA |
| [FINDINGS.tsv](FINDINGS.tsv) | 52 ID, факт/статус/доказательство/impact/recommendation/acceptance |
| [SOURCE_EVALUATION.tsv](SOURCE_EVALUATION.tsv) | Матрица 50 источников/направлений, 14 полей |
| [EVIDENCE.md](EVIDENCE.md) | Пинованные доказательства, проверки, ограничения и финальная сверка |

Аудит только в `docs/audit/2026-12-10/`: не изменяет production-логику, данные, workflow, конфиги или клиентские контракты. PR для рассмотрения, без merge и ручных Actions.
