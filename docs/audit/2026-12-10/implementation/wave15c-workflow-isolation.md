# Волна 15C.2 — развести CI Production и еженедельный Discovery

> Для исполнения по шагам используйте `superpowers:executing-plans`, если навык доступен. Отмечайте выполненные проверки на текущем SHA.

**Цель.** Запускать Production и Discovery независимо по расписанию, с минимальными правами и отдельной диагностикой.

**Контекст.** [F-017](../FINDINGS.tsv#L18), [Wave 7C](wave7c_loo_raw_isolation.md) и [контрольный снимок](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-49033687449.1).

Publisher сегодня объединяет blocking download/normalize/health и часть необязательной диагностики. Изоляция требует проверки DAG и фактических чтений, одного continue-on-error недостаточно.

**Зависимости.** Волна 15B.4, Волна 15C.1. Ссылки находятся в теле PR.

## Границы изменений

`.github/workflows/geoip-v41.yml`, новый `.github/workflows/v42-independent-discovery.yml` либо выделенный read-only job в `.github/workflows/v42-quality-audit.yml`, `v42-production-health.yml`, `v42-daily-maintenance.yml`, `v42-asn-auto-admission.yml`, тесты workflow/publication.

## Задачи

- [ ] Удержать текущие Production schedule 03:45 UTC, main push/dispatch, pending queue и repair semantics. Подключить shadow Core validation. У publisher нет `needs`, output, cache key, artifact requirement или live HTTP read, связанных с Discovery.
- [ ] Добавить недельный Discovery на pinned verified release SHA (предлагаемое окно воскресенье 03:17 UTC). Read-only sources, раздельные adapter jobs с capped retries, timeout и отдельными content-addressed cache keys. Aggregator с `if: always()` публикует AVAILABLE/UNAVAILABLE/CORRUPT/STALE. Применить TTL, digest на cache restore и retention агрегатов 14/30 дней. Согласовать egress и secrets в пилоте.
- [ ] Изолировать исторический `locked-inputs-cas` от Discovery cache по namespace, правам, credentials, триггерам, TTL и жизненному циклу. CAS writer запускается отдельным авторизованным service dispatch на `main`. Контрактный тест DAG и путей данных отклоняет зависимость Production, Discovery, Admission или HOLD от CAS через `needs`, output, cache key, обязательный артефакт, live HTTP read или fallback. Проверить прохождение staging при недоступном CAS на валидных обязательных входах. Проверить, что результаты health и freshness, момент оценки политики и граница HOLD в 48 часов совпадают с контрольным прогоном. [Контракт #167](https://github.com/SpeedeMiner/Geoip-ru-server/blob/db2cc83cd5efb4725cbea2e28a6c1addb4bb7afd/docs/audit/2026-12-10/implementation/v42_locked_inputs_cas.md#L42-L52)
- [ ] Проверить реально публичную видимость репозитория. Отделить временные данные лицензируемых адаптеров от exporter, uploader и Core caches/inputs. В публичные Actions artifacts и Issues принимать только утверждённую aggregate schema из #164. Тест DAG/security contract должен падать при upload/cache path на raw или реконструируемый derived output, при неизвестной lineage, при обходе allowlist и при любом пути из таких данных в Publisher/HOLD. Проверить attribution для публичных дайджестов и отсутствие секретов в выводе.

- [ ] Выделить алерт с наименьшими правами либо выдавать Actions summary. Дедупликация по source/status/last healthy identity. Отсутствующий отчёт не влияет на Core health или HOLD. Подключения к auto-admission и daily maintenance могут вести только на review, без передачи Discovery evidence в eligibility.
- [ ] Пересечь изменения workflow с существующим CI-hardening PR #158, если он ещё актуален. Сохранить pin-ы actions, настройки concurrency и permissions. Гарантировать отсутствие дубля еженедельных jobs и отсутствия artifact path collisions.

## Проверки и критерии готовности

Статические contract tests DAG, permissions, schedule, cache policy, failure propagation и неподходящих triggers; `python3 -m pytest -q .github/scripts/test_v41_publication_workflow.py .github/scripts/test_v42_production_health_p0.py .github/scripts/test_v42_asn_admission.py`. Для H–J Discovery деградирует отдельно, Core candidate достигает staging без запросов к advisory. Только shadow, cutover в 15D.

## Общие ограничения

- Core не принимает сторонние country/ASN labels как основание для DIRECT, hard policy или HOLD. Сохраняются PRIVATE, mandatory, effective P08, P09–P11, protected eligible coverage и клиентские имена v41.
- При сравнении использовать одинаковые pinned Core inputs, source/manifest SHA, UTC as-of и tool digests. Нужен двусторонний exact interval diff по обеим AF, а также отдельная byte parity клиентских файлов. Нулевой net count, SKIPPED, UNKNOWN и timeout не дают PASS.
- Использовать hash-verified Python CI requirements, Ruff 0.17.6, закреплённые Go и компиляторы из CI. Не отправлять raw feeds, большие архивы или credentials в PR. Не менять release, cdn и snapshot tags из рабочего PR.

## Продолжение из чата с GitHub API

1. Перед реализацией каждого PR прочитать актуальный SHA `main`, текущий `head.sha` и статус зависимостей. Запросить `GET /compare/{main_sha}...{head_sha}` и записать оба SHA и `behind_by`. При `behind_by=0` ветка уже синхронизирована. При `behind_by>0` сначала перенести работу на свежий `main`: rebase для локальной ветки, которая ещё не опубликована, или согласованное обновление опубликованной ветки. В API-режиме при разрешённой политике использовать `PUT /pulls/{number}/update-branch` с `expected_head_sha`. Для rebase опубликованной ветки получить разрешение мейнтейнера на переписывание истории, сохранить чужие коммиты и сверить ожидаемый head. После синхронизации заново подтвердить `behind_by=0` и проверить diff, включая этот план в `docs/audit/`. При конфликте или требовании линейной истории, которое невозможно выполнить через API, зафиксировать блокер. Номер PR сохраняется.
2. Добавлять реализацию и тесты в **эту head-ветку**, небольшими проверяемыми коммитами. Поддерживаемый API-путь включает Git trees/commits/refs или Contents API с текущим blob SHA. Перед обновлением ref повторно прочитать head и использовать fast-forward, без force. При изменившемся head сверить правки перед новой попыткой.
3. Для каждого пункта проверить отказ до исправления и успех после него, когда это применимо. В API-режиме подтвердить CI через `GET /commits/{sha}/check-runs`, `GET /actions/runs/{id}/jobs` и metadata с digest итоговых artifacts. Запуск без требуемого теста или шага отметить как skipped/unrun. При необходимости запускать соответствующий диагностический workflow только при доступном workflow и разрешении на запуск.
4. Обновить тело этого PR с результатами и SHA/run IDs, отметить выполненные пункты в плане. Учитывать актуальный main и зависимости, заново проверять изменившийся head. Перед переводом из draft проверить все условия приёмки, разрешить review comments и записать блокеры. Слияние и включение production default остаются отдельными решениями мейнтейнера.
