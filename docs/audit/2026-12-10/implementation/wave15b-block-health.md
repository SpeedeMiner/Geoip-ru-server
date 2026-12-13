# Волна 15B.3 — вывести DNS-derived Antifilter из обязательных Core-проверок

> Для исполнения по шагам используйте `superpowers:executing-plans`, если навык доступен. Отмечайте выполненные проверки на текущем SHA.

**Цель.** Core P08 получает только current bounded subnet и проверенные mandatory источники, а диагнозы DNS-derived и historical данных не блокируют новый Core.

**Контекст.** [F-017](../FINDINGS.tsv#L18), [Wave 7C](wave7c_loo_raw_isolation.md) и [контрольный снимок](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-49033687449.1).

Historical F-043 пропускал ограниченную семантическую деградацию ip.lst, включая публикацию с потерей 22,725648%, при сохранении integrity gate. Реальные прогоны подтверждают ценность P08 и возможность нулевого routing diff с raw ipresolve fallback, который ещё зависит от pinned v38.

**Зависимости.** Волна 15B.2. Ссылки находятся в теле PR.

## Границы изменений

`.github/scripts/download_v41_build_inputs.sh`, `prepare_blocked_sources_v41.py`, `validate_v41_block_feed_counts.py`, `validate_v41_source_health.py`, `verify_v41_publication_candidate.sh`, `v41_diagnostic_sources.py`, тесты prep/health.

## Задачи

- [ ] Строго выделить обязательный Core prep из current `subnet.lst`, reviewed RKN direct IP/subnet и Telegram. Сохранить provenance labels, AF/width floors, non-exempt precedence и исключения CORE/BYOIP/LOCAL_CLOUD. Тест на исчезновение subnet требует ненулевой дельты P08 даже при нуле RU.
- [ ] Вывести live ip.lst/ipresolve, ipsum, Community/Re-filter, v38 baseline и DNS/history aliases из Core fetch/prep/health. Сохранить full historical parsing, exact alias digest и schema для прежних выпусков. Отдельный diagnostic prep может вернуть unavailable; отсутствие источника нельзя интерпретировать как отрицательное evidence.
- [ ] Перенести advisory historical comparison, F-043 last-healthy и last-observed в отдельный diagnostic state. Critical policy сохраняет FAIL_CLOSED по size/hash/schema/freshness и защищённому покрытию. Отсутствие либо подмена subnet/RKN/Telegram блокируют staging.
- [ ] Прогнать имеющиеся `test_inclusive_48h_and_expiry` и `test_repeat_failure_does_not_renew` из `test_v42_hold.py` и добавить проверку стыка health → HOLD на целевом Core-профиле. Для уже одобренного exact scope с pinned last-good ожидать допуск в `T+47:59:59` и `T+48:00:00`, отказ в `T+48:00:01`. Повторный, advisory-only или stale сигнал не меняет исходный `first_failed_at` и не открывает новый HOLD. При invalid/missing context и mandatory hard conflict действует fail-closed. Пустой ledger production-снимка не засчитывается как проверка границы.

- [ ] Прогнать F–J на том же Core identity; отдельно проверить repeated outage, same-size valid-shape corruption, stale captured digest, legacy recovery и hard-supported controls. Тест offline IO должен обнаруживать любой Core advisory request.

## Проверки и критерии готовности

`python3 -m pytest -q .github/scripts/test_prepare_blocked_sources_v41.py .github/scripts/test_validate_v41_source_health.py .github/scripts/test_v42_hold.py .github/scripts/test_v41_publication_candidate.py`. F–J дают ZERO DIFF на границе prep/policy/health при исправном Core; полную publisher staging-приёмку выполняет 15B.4; критичная подмена должна завершаться отказом до staging. HOLD по-прежнему максимум 48 ч от первичного сбоя и с неизменными масками.

## Общие ограничения

- Core не принимает сторонние country/ASN labels как основание для DIRECT, hard policy или HOLD. Сохраняются PRIVATE, mandatory, effective P08, P09–P11, protected eligible coverage и клиентские имена v41.
- При сравнении использовать одинаковые pinned Core inputs, source/manifest SHA, UTC as-of и tool digests. Нужен двусторонний exact interval diff по обеим AF, а также отдельная byte parity клиентских файлов. Нулевой net count, SKIPPED, UNKNOWN и timeout не дают PASS.
- Использовать hash-verified Python CI requirements, Ruff 0.17.6, закреплённые Go и компиляторы из CI. Не отправлять raw feeds, большие архивы или credentials в PR. Не менять release, cdn и snapshot tags из рабочего PR.

## Продолжение из чата с GitHub API

1. Перед реализацией каждого PR прочитать актуальный SHA `main`, текущий `head.sha` и статус зависимостей. Запросить `GET /compare/{main_sha}...{head_sha}` и записать оба SHA и `behind_by`. При `behind_by=0` ветка уже синхронизирована. При `behind_by>0` сначала перенести работу на свежий `main`: rebase для локальной ветки, которая ещё не опубликована, или согласованное обновление опубликованной ветки. В API-режиме при разрешённой политике использовать `PUT /pulls/{number}/update-branch` с `expected_head_sha`. Для rebase опубликованной ветки получить разрешение мейнтейнера на переписывание истории, сохранить чужие коммиты и сверить ожидаемый head. После синхронизации заново подтвердить `behind_by=0` и проверить diff, включая этот план в `docs/audit/`. При конфликте или требовании линейной истории, которое невозможно выполнить через API, зафиксировать блокер. Номер PR сохраняется.
2. Добавлять реализацию и тесты в **эту head-ветку**, небольшими проверяемыми коммитами. Поддерживаемый API-путь включает Git trees/commits/refs или Contents API с текущим blob SHA. Перед обновлением ref повторно прочитать head и использовать fast-forward, без force. При изменившемся head сверить правки перед новой попыткой.
3. Для каждого пункта проверить отказ до исправления и успех после него, когда это применимо. В API-режиме подтвердить CI через `GET /commits/{sha}/check-runs`, `GET /actions/runs/{id}/jobs` и metadata с digest итоговых artifacts. Запуск без требуемого теста или шага отметить как skipped/unrun. При необходимости запускать соответствующий диагностический workflow только при доступном workflow и разрешении на запуск.
4. Обновить тело этого PR с результатами и SHA/run IDs, отметить выполненные пункты в плане. Учитывать актуальный main и зависимости, заново проверять изменившийся head. Перед переводом из draft проверить все условия приёмки, разрешить review comments и записать блокеры. Слияние и включение production default остаются отдельными решениями мейнтейнера.
