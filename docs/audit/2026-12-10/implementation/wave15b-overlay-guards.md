# Волна 15B.2 — отделить Hydra и W1ZARDZ от Core overlay и P10

> Для исполнения по шагам используйте `superpowers:executing-plans`, если навык доступен. Отмечайте выполненные проверки на текущем SHA.

**Цель.** Core policy и независимый валидатор используют только авторитетные входы, а атрибуция Hydra/W1ZARDZ доступна Discovery отдельно.

**Контекст.** [F-017](../FINDINGS.tsv#L18), [Wave 7C](wave7c_loo_raw_isolation.md) и [контрольный снимок](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-49033687449.1).

Guard сейчас читает Hydra и сверяет provenance в reduced-режиме. Одиночные Hydra/W1ZARDZ LOO не изменили маски. На актуальном снимке снятие RIS изменило RU и перевело IPv6 Guard в SKIPPED — необходим отдельный положительный контроль.

**Зависимости.** Волна 15B.1. Ссылки находятся в теле PR.

## Границы изменений

`.github/scripts/build_v41_overlay.py`, `v42_legacy_compat.py`, `v42_geoip_admission.py`, `v41_global_infrastructure_guard.py`, `validate_v41_overlay.py`, `validate_v41_release_gate.py`, `v41_reviewed_ipv6_admission.py`, `test_v41_reviewed_ipv6_admission.py`, соответствующие тесты Hydra, W1ZARDZ, P10/P11.


Обязательный publisher step до staging сейчас передаёт `--hydra`: CLI требует аргумент, сверяет SHA-256 и разбирает файл; у прежнего `v42-authoritative-core` результат разбора уже не участвует в исключениях. [Publish workflow:1614–1622](https://github.com/SpeedeMiner/Geoip-ru-server/blob/922b0c7a2a47dd5dc67e7f3dc1fd2162ebda7907/.github/workflows/geoip-v41.yml#L1614-L1622) · [Validator:81–119](https://github.com/SpeedeMiner/Geoip-ru-server/blob/922b0c7a2a47dd5dc67e7f3dc1fd2162ebda7907/.github/scripts/v41_reviewed_ipv6_admission.py#L81-L119)

## Задачи

- [x] Добавить тест непустого provider overlap с independent admission, ambiguity/MOAS и Hydra DIRECT/WHITELIST. Сравнить exact deny union и категорию атрибуции отдельно. Global guard в shadow Core не читает/не хеширует Hydra, а critical provider/RIS/ipverse/registry evidence остаются provenance-bound.
- [x] Разделить `compute()` deny-mask и Hydra report. Реализовать Core path overlay и validators с необязательными для Core raw Hydra/W1ZARDZ аргументами; для original/legacy paths оставить существующие требования и interpretation. Держать WHITELIST и gaming-exclusions в Discovery/legacy диагностиках.
- [x] Сделать CLI `v41_reviewed_ipv6_admission.py` профильным. Для **нового** Core-поколения выбирать ветку по явно поддержанной и связанной с manifest версии контракта (#160/#163). Разрешить вызов без `--hydra` и не открывать, не хешировать и не разбирать этот файл, не требовать `input_sha256.hydra_geoip` и не добавлять исключения Hydra. Для legacy и прежнего v42-контракта сохранить обязательный `--hydra`, SHA-256 и parse; legacy сохраняет исключения DIRECT/WHITELIST, прежний reduced — только CDN/CORE/BYOIP. Не выводить профиль из наличия файла. Смешанный или неподдержанный профиль отклонять. Сохранить привязку DAT, таблиц IPv4/IPv6, CDN, CORE и BYOIP и exact foreign admission disjointness. Добавить CLI regression tests на Core без файла/аргумента, missing и tampered Hydra в исторических профилях, смешанный профиль и отказ при регрессии reviewed exclusions даже без Hydra. Publish caller меняется в #163.

- [x] Проверить порядок PRIVATE→P08/P09→P10→P11, protected eligible sets, даты reviewed policy и HOLD вне independent guard mask. Сохранить правила `UNKNOWN/SKIPPED` как видимые результаты, не принимать их в равенстве со здоровым baseline.
- [ ] Выполнить C–E на runner #159 с отдельным legacy-контролем `47549538380.1` и реальным Core/reduced контролем, где eligible BYOIP > 0 и exact P10 непуста. Для legacy воспроизвести published P10 и штатный pinned Hydra audit, для Core проверить exact P10 и protected BYOIP до и после удаления Hydra. При отсутствии совместного реального контроля приложить отдельно доступные результаты, оставить `BLOCKED_NO_VERIFIED_POSITIVE_FIXTURE` и не закрывать приёмку. Unit-тесты проверяют алгоритм, но не заменяют production fixture. Приложить обе AF deltas, guard statuses и четыре client SHA.

Реализационные пункты отмечены по CI HEAD `5caaaf3ec26d67f7ccf751149bb6b11c76c746cb` и проверенному pinned artifact `17028757524`: `global_guard_verified=true`, reviewed gate, exact P07–P12/mandatory/BYOIP ZERO DIFF. Это не приёмка C–E; positive fixture и legacy-контроль остаются обязательными.

## Проверки и критерии готовности

`python3 -m pytest -q .github/scripts/test_v41_hydra_coverage.py .github/scripts/test_v41_w1zardz_gaming_policy.py .github/scripts/test_v41_global_infrastructure_shadow.py .github/scripts/test_v41_unobserved_ipv6_guard.py .github/scripts/test_validate_v41_release_gate.py .github/scripts/test_v41_reviewed_ipv6_admission.py`. У C–E ноль в обе стороны по обеим AF, P10/P11 applied, legacy restore/client parity. Ошибка независимого критичного guard input блокирует кандидат.

## Общие ограничения

- Core не принимает сторонние country/ASN labels как основание для DIRECT, hard policy или HOLD. Сохраняются PRIVATE, mandatory, effective P08, P09–P11, protected eligible coverage и клиентские имена v41.
- При сравнении использовать одинаковые pinned Core inputs, source/manifest SHA, UTC as-of и tool digests. Нужен двусторонний exact interval diff по обеим AF, а также отдельная byte parity клиентских файлов. Нулевой net count, SKIPPED, UNKNOWN и timeout не дают PASS.
- Использовать hash-verified Python CI requirements, Ruff 0.17.6, закреплённые Go и компиляторы из CI. Не отправлять raw feeds, большие архивы или credentials в PR. Не менять release, cdn и snapshot tags из рабочего PR.

## Продолжение из чата с GitHub API

1. Перед реализацией каждого PR прочитать актуальный SHA `main`, текущий `head.sha` и статус зависимостей. Запросить `GET /compare/{main_sha}...{head_sha}` и записать оба SHA и `behind_by`. При `behind_by=0` ветка уже синхронизирована. При `behind_by>0` сначала перенести работу на свежий `main`: rebase для локальной ветки, которая ещё не опубликована, или согласованное обновление опубликованной ветки. В API-режиме при разрешённой политике использовать `PUT /pulls/{number}/update-branch` с `expected_head_sha`. Для rebase опубликованной ветки получить разрешение мейнтейнера на переписывание истории, сохранить чужие коммиты и сверить ожидаемый head. После синхронизации заново подтвердить `behind_by=0` и проверить diff, включая этот план в `docs/audit/`. При конфликте или требовании линейной истории, которое невозможно выполнить через API, зафиксировать блокер. Номер PR сохраняется.
2. Добавлять реализацию и тесты в **эту head-ветку**, небольшими проверяемыми коммитами. Поддерживаемый API-путь включает Git trees/commits/refs или Contents API с текущим blob SHA. Перед обновлением ref повторно прочитать head и использовать fast-forward, без force. При изменившемся head сверить правки перед новой попыткой.
3. Для каждого пункта проверить отказ до исправления и успех после него, когда это применимо. В API-режиме подтвердить CI через `GET /commits/{sha}/check-runs`, `GET /actions/runs/{id}/jobs` и metadata с digest итоговых artifacts. Запуск без требуемого теста или шага отметить как skipped/unrun. При необходимости запускать соответствующий диагностический workflow только при доступном workflow и разрешении на запуск.
4. Обновить тело этого PR с результатами и SHA/run IDs, отметить выполненные пункты в плане. Учитывать актуальный main и зависимости, заново проверять изменившийся head. Перед переводом из draft проверить все условия приёмки, разрешить review comments и записать блокеры. Слияние и включение production default остаются отдельными решениями мейнтейнера.
