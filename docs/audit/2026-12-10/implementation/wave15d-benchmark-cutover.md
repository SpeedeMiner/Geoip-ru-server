# Волна 15D — завершить 14-дневный benchmark и подготовить управляемый cutover

> Для исполнения по шагам используйте `superpowers:executing-plans`, если навык доступен. Отмечайте выполненные проверки на текущем SHA.

**Цель.** Накопить измеримое доказательство безопасности/экономии, зафиксировать решение go/no-go и подготовить обратимый перевод default на Core.

**Контекст.** [F-017](../FINDINGS.tsv#L18), [Wave 7C](wave7c_loo_raw_isolation.md) и [контрольный снимок](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-49033687449.1).

Локальный snapshot replay доказывает воспроизводимость одного поколения и одиночные LOO. Загрузка сети, p95 и экономия на production пути пока не измерены; эти значения нельзя переносить из объёма raw или unit tests.

**Зависимости.** Волна 15C.2. Ссылки находятся в теле PR.

## Границы изменений

Новые `.github/scripts/audit_v42_wave15d_benchmark.py` и `test_audit_v42_wave15d_benchmark.py`, benchmark job/report schema, `docs/V41_EXECUTION_JOURNAL.md`, изменения publisher default отдельным финальным коммитом в этом или последующем PR.

## Задачи

- [ ] Определить агрегат пар по UTC-дню с control/variant на одинаковых Core input digests, toolchain, runner и predecessor. Хранить run ID/attempt, snapshot/source SHA, validated gate markers, per-stage timing, CPU, RSS, peak disk, network bytes/retries, storage/caches и input freshness. Пропущенная пара продлевает окно.
- [ ] Закрепить один транспорт восстановления для control и variant каждой пары и записать его в отчёт. Проверить, что агрегатор отклоняет пару со смешанным транспортом.
- [ ] Измерять `locked-inputs-cas` отдельно от 14-дневного Core/Discovery benchmark. Записать cold и warm transfer bytes, объём исходных и уникальных по digest объектов, число API-запросов с аутентификацией, редиректов и попыток передачи, wall time, runner minutes с ожиданиями и retries и фактический прирост хранилища. Теоретический dedup, локальный fixture и измерения работающего сервиса указывать отдельно. При отсутствии замеров сервиса ставить `NOT_MEASURED`. Рассчитывать экономию и решение GO по Core/Discovery по сопоставимым парам с фиксированным транспортом. Существующие Release assets учитывать как занятое хранилище. [Контракт #167](https://github.com/SpeedeMiner/Geoip-ru-server/blob/db2cc83cd5efb4725cbea2e28a6c1addb4bb7afd/docs/audit/2026-12-10/implementation/v42_locked_inputs_cas.md#L42-L52)
- [ ] За 14 последовательных UTC-дней набрать минимум 14 полных сопоставимых пар и две недельные Discovery-выгрузки. У каждого pair candidate измерить exact intervals и client parity. Посчитать paired median/p95 на cold и отдельно warm run, quality на frozen holdout IPv4/IPv6/MOAS, unique verified leads/precision@K/recall/UNKNOWN. Timing без recorded stage — NOT_MEASURED. Публичный benchmark report использует только разрешённые нереконструируемые метрики из #164/#165, с attribution источников и без построчных кандидатных данных.
- [ ] Условия GO: 0 необоснованных DIRECT изменений, 0 protected losses, 0 отличий PRIVATE/mandatory/P08–P11 на тех же входах, 0 Core advisory IO/сбоев, 0 discovery-induced HOLD, reproducible historical replay, active guards, v41 clients и URLs неизменны. Снижение median cold bytes и wall без p95-регрессии. Любое исключение к quality/стоимости требует записанного решения мейнтейнера.
- [ ] Риск и rollback: на mask/client/guard discrepancy остановить promotion, сохранить pinned pair и последний verified выпуск. Partial publication ремонтировать compare-and-swap и readback закреплённого поколения. Дефект реализации откатывать PR и выпускать проверенное содержание через publisher. Snapshot tags не перемещать. Scoped HOLD максимум 48 ч. Провести офлайн rehearsal с manifest и stale pending.
- [ ] Зафиксировать GO/NO-GO в журнале и в PR. Менять default только после GO и review. K/L сохраняют текущие PRIVATE и ipverse до отдельных предложений, прошедших K/L; вынесенные GeoIP-пилоты не получают DIRECT authority. Retire отдельного фида — отдельное решение на основании verified discovery yield.

## Проверки и критерии готовности

`python3 -m pytest -q .github/scripts/test_audit_v42_wave15d_benchmark.py .github/scripts/test_v41_publication_workflow.py`. Проверить aggregator на непарные и повторные runs, retries, UTC boundaries, отсутствие контрольных артефактов, нарушение client hashes и guard SKIPPED. Acceptance — ссылки на 14 дневных пар, два Discovery дайджеста и rollback rehearsal, с явными conclusions.

## Общие ограничения

- Core не принимает сторонние country/ASN labels как основание для DIRECT, hard policy или HOLD. Сохраняются PRIVATE, mandatory, effective P08, P09–P11, protected eligible coverage и клиентские имена v41.
- При сравнении использовать одинаковые pinned Core inputs, source/manifest SHA, UTC as-of и tool digests. Нужен двусторонний exact interval diff по обеим AF, а также отдельная byte parity клиентских файлов. Нулевой net count, SKIPPED, UNKNOWN и timeout не дают PASS.
- Использовать hash-verified Python CI requirements, Ruff 0.17.6, закреплённые Go и компиляторы из CI. Не отправлять raw feeds, большие архивы или credentials в PR. Не менять release, cdn и snapshot tags из рабочего PR.

## Продолжение из чата с GitHub API

1. Перед реализацией каждого PR прочитать актуальный SHA `main`, текущий `head.sha` и статус зависимостей. Запросить `GET /compare/{main_sha}...{head_sha}` и записать оба SHA и `behind_by`. При `behind_by=0` ветка уже синхронизирована. При `behind_by>0` сначала перенести работу на свежий `main`: rebase для локальной ветки, которая ещё не опубликована, или согласованное обновление опубликованной ветки. В API-режиме при разрешённой политике использовать `PUT /pulls/{number}/update-branch` с `expected_head_sha`. Для rebase опубликованной ветки получить разрешение мейнтейнера на переписывание истории, сохранить чужие коммиты и сверить ожидаемый head. После синхронизации заново подтвердить `behind_by=0` и проверить diff, включая этот план в `docs/audit/`. При конфликте или требовании линейной истории, которое невозможно выполнить через API, зафиксировать блокер. Номер PR сохраняется.
2. Добавлять реализацию и тесты в **эту head-ветку**, небольшими проверяемыми коммитами. Поддерживаемый API-путь включает Git trees/commits/refs или Contents API с текущим blob SHA. Перед обновлением ref повторно прочитать head и использовать fast-forward, без force. При изменившемся head сверить правки перед новой попыткой.
3. Для каждого пункта проверить отказ до исправления и успех после него, когда это применимо. В API-режиме подтвердить CI через `GET /commits/{sha}/check-runs`, `GET /actions/runs/{id}/jobs` и metadata с digest итоговых artifacts. Запуск без требуемого теста или шага отметить как skipped/unrun. При необходимости запускать соответствующий диагностический workflow только при доступном workflow и разрешении на запуск.
4. Обновить тело этого PR с результатами и SHA/run IDs, отметить выполненные пункты в плане. Учитывать актуальный main и зависимости, заново проверять изменившийся head. Перед переводом из draft проверить все условия приёмки, разрешить review comments и записать блокеры. Слияние и включение production default остаются отдельными решениями мейнтейнера.
